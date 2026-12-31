"""OnionPHE prototype: post-quantum password hardening with offline rotation.

Implements the candidate in research/04-oblivious-hardening.md sections 3-4.
There is no networking: method calls stand for messages between the rate
limiter R and the web server S, orchestrated by OnionProtocol. Each party
stores only its own state in its attributes and receives peer references only
transiently (arguments / driver locals), so ``copy.deepcopy(party)`` steals
exactly one party's state — tests rely on this.

The POPRF is oblivious (OBLIVIOUS=True): see ``gc_poprf`` for the
garbled-circuit construction (semi-honest garbler R, malicious evaluator S,
ML-KEM-1024 OT). R receives only ``uid`` and the client's OT message1 --
never ``x`` or anything derived from ``x`` other than that message -- and
S derives ``y`` itself after evaluating the garbled AES-256 circuit.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass

from ..hashing import Argon2Params, OWASP_MIN, argon2id_hash
from .gc_poprf import GcPoprfClient, GcPoprfServer

__all__ = [
    "OBLIVIOUS",
    "OnionPHE",
    "OnionProtocol",
    "RateLimiter",
    "Record",
    "WebServer",
    "combined_mask",
    "compute_h",
    "compute_login_tag",
    "mask_g",
]

# The POPRF in gc_poprf is a real post-quantum partially oblivious PRF
# (Yao garbled AES-256 with free-XOR/half-gates, ML-KEM-1024 endemic OT).
OBLIVIOUS = True

_KEY_LEN = 32
_SALT_LEN = 16
_VERSION_LEN = 16
_NONCE_LEN = 16


def _as_bytes(value: bytes | str) -> bytes:
    if isinstance(value, str):
        return value.encode()
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    raise TypeError(f"expected bytes or str, got {type(value).__name__}")


def _lp(part: bytes) -> bytes:
    """Length-prefix (4-byte BE) so concatenated fields are unambiguous."""
    return len(part).to_bytes(4, "big") + part


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _xor(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("xor operands must have equal length")
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def compute_h(k_s: bytes, uid: bytes, x: bytes, y: bytes) -> bytes:
    """h = HMAC-SHA256(k_S, len-prefixed uid || x || y)."""
    return _hmac(k_s, _lp(uid) + _lp(x) + _lp(y))


def mask_g(z: bytes, uid: bytes, v: bytes) -> bytes:
    """G(Z_t, uid || v) = HMAC-SHA256(Z_t, len-prefixed uid || v).

    ``v`` is the random 16-byte version chosen by R (never a counter).
    """
    return _hmac(z, _lp(_as_bytes(uid)) + _lp(_as_bytes(v)))


def compute_login_tag(key: bytes, nonce: bytes, uid: bytes, c: int, v: bytes) -> bytes:
    """T = HMAC-SHA256(key, nonce || uid || c || v), fields length-prefixed.

    S uses key = Rec XOR h, R uses key = M_{c,e}(uid, v). ``c`` is encoded
    as decimal text so a tampered out-of-range ``c`` encodes without raising
    (R rejects it on the range guard before comparing tags).
    """
    return _hmac(
        _as_bytes(key),
        _lp(_as_bytes(nonce)) + _lp(_as_bytes(uid)) + _lp(str(c).encode()) + _lp(_as_bytes(v)),
    )


def combined_mask(epoch_keys: list[bytes], c: int, e: int, uid: bytes, v: bytes) -> bytes:
    """M_{c,e}(uid, v): XOR of G(Z_t, uid||v) for t = c..e inclusive."""
    if not (0 <= c <= e < len(epoch_keys)):
        raise ValueError("epoch range outside retained keys")
    out = b"\x00" * _KEY_LEN
    for t in range(c, e + 1):
        out = _xor(out, mask_g(epoch_keys[t], uid, v))
    return out


@dataclass
class Record:
    """What S stores per user: (uid, salt, c, v, Rec)."""

    uid: bytes
    salt: bytes
    c: int  # creation epoch
    v: bytes  # random 16-byte password version chosen by R
    rec: bytes  # Rec = h XOR M_{c,e}(uid, v) at the current epoch e


@dataclass
class _UserState:
    """R's per-user state: current version, failure counter, pending nonce.

    This state must be durable: rollback rejection relies on R remembering
    the current version. Losing it fails closed (see begin_registration).
    """

    version: bytes
    failures: int = 0
    session_nonce: bytes | None = None


class RateLimiter:
    """R: holds k_R and every epoch mask key Z_t, and per-user state.

    Stores no x and no password. ``poprf_evaluations`` and ``login_checks``
    count every query R answers, so tests can show each guess costs one of
    each. A login is one R session: evaluate_poprf opens it (throttled per
    uid at the POPRF itself, counting as an attempt immediately) and
    check_login consumes its single-use nonce; a successful check resets
    the failure counter. (Re)registration does not reset that counter
    (see evaluate_poprf_for_registration / begin_registration) and picks
    a fresh random version.
    """

    def __init__(self, *, max_consecutive_failures: int = 5):
        if max_consecutive_failures < 1:
            raise ValueError("max_consecutive_failures must be at least 1")
        self.k_R = secrets.token_bytes(_KEY_LEN)
        self.poprf: GcPoprfServer = GcPoprfServer(self.k_R)
        self.epoch_keys: list[bytes] = [secrets.token_bytes(_KEY_LEN)]  # Z_0, Z_1, ...
        self.users: dict[bytes, _UserState] = {}
        self.max_consecutive_failures = max_consecutive_failures
        self.poprf_evaluations = 0
        self.login_checks = 0

    @property
    def epoch(self) -> int:
        return len(self.epoch_keys) - 1

    @property
    def total_queries(self) -> int:
        return self.poprf_evaluations + self.login_checks

    def is_locked(self, uid: bytes) -> bool:
        state = self.users.get(_as_bytes(uid))
        return state is not None and state.failures >= self.max_consecutive_failures

    def _spend_attempt(self, uid_b: bytes, *, require_known: bool) -> _UserState | None:
        """Charge one POPRF attempt for uid_b (lock check + counters).

        A known uid is charged one failure (and refused when locked);
        an unknown uid is refused when ``require_known`` (login path) or
        charges only the ``poprf_evaluations`` counter when not
        (registration path, where no per-user state exists yet).
        """
        state = self.users.get(uid_b)
        if state is None:
            if require_known:
                raise PermissionError(f"POPRF refused: unknown uid {uid_b!r}")
            self.poprf_evaluations += 1
            return None
        if state.failures >= self.max_consecutive_failures:
            if require_known:
                raise PermissionError(f"POPRF refused: uid {uid_b!r} is locked")
            raise PermissionError("uid is locked")
        state.failures += 1
        self.poprf_evaluations += 1
        return state

    def evaluate_poprf(self, uid: bytes, msg1: bytes) -> tuple[bytes, bytes]:
        """Open a login session: answer one POPRF query; return (msg2, nonce).

        ``msg1`` is the client's garbled-circuit OT message (see gc_poprf);
        R never receives ``x``. Throttled per uid at the POPRF itself:
        opening a session counts as an attempt (the failure counter is
        incremented immediately) and a locked (or unknown) uid is refused
        with PermissionError. The fresh 16-byte nonce replaces any pending
        one, so a new session expires the previous nonce. A malformed
        msg1 raises ValueError from the POPRF server (after the attempt
        has been charged).
        """
        uid_b = _as_bytes(uid)
        state = self._spend_attempt(uid_b, require_known=True)
        assert state is not None
        nonce = secrets.token_bytes(_NONCE_LEN)
        state.session_nonce = nonce
        return self.poprf.respond(uid_b, msg1), nonce

    def evaluate_poprf_for_registration(self, uid: bytes, msg1: bytes) -> bytes:
        """POPRF for (re)registration / password change; return msg2 for msg1.

        S finishes msg2 (gc_poprf) to obtain y. The caller must follow with
        begin_registration, which picks a fresh
        random version. For an EXISTING user this query still counts against
        the same per-uid budget as login sessions (refused when locked), and
        begin_registration does not reset that budget: otherwise a
        compromised server holding a captured record and mask could obtain y
        for unlimited guesses through this path. Only a successful login
        check resets the budget. For an unknown uid there is no per-user
        state to throttle against yet (no budget is counted until
        begin_registration creates that state), which is why R's per-user
        state must be durable — see research/04 section 3.
        """
        uid_b = _as_bytes(uid)
        self._spend_attempt(uid_b, require_known=False)
        return self.poprf.respond(uid_b, msg1)

    def begin_registration(self, uid: bytes) -> tuple[bytes, int, bytes]:
        """Pick a fresh random 16-byte version for uid; return (v, epoch, base mask).

        Keeps an existing user's failure counter (only a successful login
        resets it) and drops any pending session nonce.
        Versions are random, not counters: if R's per-user state is lost,
        re-registration picks an unrelated version, so an old record (even
        re-masked, even with its v rewritten) no longer matches — state
        loss fails closed. Rollback protection therefore requires this
        per-user state to be durable.
        """
        uid_b = _as_bytes(uid)
        version = secrets.token_bytes(_VERSION_LEN)
        previous = self.users.get(uid_b)
        self.users[uid_b] = _UserState(version=version)
        if previous is not None:
            self.users[uid_b].failures = previous.failures
        e = self.epoch
        return version, e, mask_g(self.epoch_keys[e], uid_b, version)

    def check_login(self, uid: bytes, nonce: bytes, c: int, v: bytes, t: bytes) -> bool:
        """Check T for a login session; consume the session nonce (single-use).

        Recomputes T = HMAC(key=M_{c,e}(uid, v), msg=nonce||uid||c||v) with
        the nonce this session issued. Any check consumes the pending
        nonce, so a replayed T fails and does not reset the counter. A
        successful check resets the failure counter (already incremented by
        evaluate_poprf when the session opened). Malformed attempts —
        unknown uid, stale/wrong nonce, wrong version, out-of-range c,
        wrong-length T — return False and never raise.
        """
        self.login_checks += 1
        try:
            uid_b = _as_bytes(uid)
        except TypeError:
            return False
        state = self.users.get(uid_b)
        if state is None:
            return False
        pending = state.session_nonce
        state.session_nonce = None  # consumed by this attempt, success or not
        try:
            presented = _as_bytes(nonce)
            vb = _as_bytes(v)
            tb = _as_bytes(t)
        except TypeError:
            return False
        if pending is None or not hmac.compare_digest(presented, pending):
            return False
        if vb != state.version or not isinstance(c, int) or isinstance(c, bool) or not (0 <= c <= self.epoch):
            return False
        if len(tb) != _KEY_LEN:
            return False
        expected = compute_login_tag(
            combined_mask(self.epoch_keys, c, self.epoch, uid_b, state.version),
            presented,
            uid_b,
            c,
            state.version,
        )
        ok = hmac.compare_digest(tb, expected)
        if ok:
            state.failures = 0
        return ok

    def rotate(self) -> bytes:
        """Draw Z_{e+1}, keep it forever (append), return it as the token for S."""
        z_new = secrets.token_bytes(_KEY_LEN)
        self.epoch_keys.append(z_new)
        return z_new


class WebServer:
    """S: holds k_S and the record database. Nothing else.

    In particular S stores no POPRF key, no Z_t epoch keys and no rotation
    tokens: apply_rotation_token drops its only reference to the token.
    """

    def __init__(
        self,
        *,
        argon_params: Argon2Params = OWASP_MIN,
        server_key: bytes | None = None,
    ):
        self.k_S = (
            secrets.token_bytes(_KEY_LEN) if server_key is None else _as_bytes(server_key)
        )
        self.argon_params = argon_params
        self.records: dict[bytes, Record] = {}

    def compute_x(self, pw: bytes, salt: bytes) -> bytes:
        return argon2id_hash(_as_bytes(pw), _as_bytes(salt), self.argon_params)

    def compute_h(self, uid: bytes, x: bytes, y: bytes) -> bytes:
        return compute_h(self.k_S, _as_bytes(uid), _as_bytes(x), _as_bytes(y))

    def store_record(self, record: Record) -> None:
        self.records[_as_bytes(record.uid)] = record

    def prepare_login(
        self,
        uid: bytes,
        pw: bytes,
        respond_poprf: Callable[[bytes, bytes], tuple[bytes, bytes]],
    ) -> tuple[bytes, int, bytes, bytes]:
        """Compute T for a typed password in one login session; return (T, c, v, nonce).

        ``respond_poprf`` is R's login-session entry point,
        ``RateLimiter.evaluate_poprf``: it takes the client's msg1 and
        returns ``(msg2, nonce)``. S builds msg1 from ``x`` locally,
        finishes msg2 to obtain ``y``, and R never receives ``x``.
        ``T = HMAC(key=Rec XOR h, msg=nonce||uid||c||v)``.
        A record with a wrong-length Rec (or otherwise unusable field)
        yields a zero tag instead of raising, so the attempt still reaches
        R, fails there, and consumes the session nonce.
        """
        uid_b = _as_bytes(uid)
        record = self.records[uid_b]
        x = self.compute_x(pw, record.salt)
        client = GcPoprfClient()
        state, msg1 = client.request(uid_b, x)
        msg2, nonce = respond_poprf(uid_b, msg1)
        y = client.finish(state, msg2)
        h = self.compute_h(uid_b, x, y)
        try:
            t = compute_login_tag(_xor(record.rec, h), nonce, uid_b, record.c, record.v)
        except (TypeError, ValueError, OverflowError):
            t = b"\x00" * _KEY_LEN
        return t, record.c, record.v, nonce

    def apply_rotation_token(self, token: bytes) -> None:
        """XOR G(token, uid||v) into every record, then delete the token.

        ``del token`` drops S's only reference; the driver drops its own
        reference after this call. (Python bytes are immutable, so this is
        reference deletion, not a memory wipe. R keeps its own copy in
        epoch_keys, by design.)
        """
        token = _as_bytes(token)
        for record in self.records.values():
            record.rec = _xor(record.rec, mask_g(token, record.uid, record.v))
        del token


class OnionProtocol:
    """Tiny driver: register / change_password / login / rotate.

    Holds both parties; the parties themselves hold no reference to each
    other, so deepcopy of one party steals only that party.
    """

    def __init__(
        self,
        *,
        argon_params: Argon2Params = OWASP_MIN,
        max_consecutive_failures: int = 5,
    ):
        self.rate_limiter = RateLimiter(max_consecutive_failures=max_consecutive_failures)
        self.server = WebServer(argon_params=argon_params)

    def _enroll(self, uid: bytes, pw: bytes) -> Record:
        # Enrollment is throttled identically to a login session for an
        # existing user (see evaluate_poprf_for_registration); only a
        # previously unknown uid has no budget yet.
        uid_b = _as_bytes(uid)
        salt = secrets.token_bytes(_SALT_LEN)
        x = self.server.compute_x(pw, salt)
        client = GcPoprfClient()
        state, msg1 = client.request(uid_b, x)
        msg2 = self.rate_limiter.evaluate_poprf_for_registration(uid_b, msg1)
        y = client.finish(state, msg2)
        h = self.server.compute_h(uid_b, x, y)
        version, epoch, base_mask = self.rate_limiter.begin_registration(uid_b)
        record = Record(
            uid=uid_b, salt=salt, c=epoch, v=version, rec=_xor(h, base_mask)
        )
        self.server.store_record(record)
        return record

    def register(self, uid: bytes, pw: bytes) -> Record:
        return self._enroll(uid, pw)

    def change_password(self, uid: bytes, pw: bytes) -> Record:
        """Set a new password: new salt, and R picks a fresh random version."""
        if _as_bytes(uid) not in self.server.records:
            raise KeyError(f"unknown uid: {uid!r}")
        return self._enroll(uid, pw)

    def login(self, uid: bytes, pw: bytes) -> bool:
        uid_b = _as_bytes(uid)
        if uid_b not in self.server.records:
            return False
        try:
            t, c, v, nonce = self.server.prepare_login(
                uid_b, pw, self.rate_limiter.evaluate_poprf
            )
        except PermissionError:
            return False  # R refused a session: locked out, or R has no such user
        return self.rate_limiter.check_login(uid_b, nonce, c, v, t)

    def rotate(self) -> int:
        """Rotate e -> e+1: R issues Z_{e+1}; S applies it and deletes it."""
        token = self.rate_limiter.rotate()
        self.server.apply_rotation_token(token)
        del token
        return self.rate_limiter.epoch


OnionPHE = OnionProtocol
