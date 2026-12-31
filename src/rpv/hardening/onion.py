"""OnionPHE prototype: post-quantum password hardening with offline rotation.

Implements the candidate in research/04-oblivious-hardening.md sections 3-4.
There is no networking: method calls stand for messages between the rate
limiter R and the web server S, orchestrated by OnionProtocol. Each party
stores only its own state in its attributes and receives peer references only
transiently (arguments / driver locals), so ``copy.deepcopy(party)`` steals
exactly one party's state — tests rely on this.

WARNING — the POPRF here is a NON-OBLIVIOUS stand-in. R sees ``x`` in its
evaluate call (see NonObliviousHmacPoprfServer and OBLIVIOUS=False). A real
post-quantum partially oblivious PRF (e.g. LeOPaRd or Pool) would blind that
input; obliviousness and post-quantum security are claimed only for such a
replacement, not for this stand-in.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from ..hashing import Argon2Params, OWASP_MIN, argon2id_hash

__all__ = [
    "OBLIVIOUS",
    "HmacPoprfStandIn",
    "NonObliviousHmacPoprfServer",
    "OnionPHE",
    "OnionProtocol",
    "PoprfClient",
    "PoprfServer",
    "RateLimiter",
    "Record",
    "WebServer",
    "combined_mask",
    "compute_h",
    "mask_g",
]

# The reference POPRF below is HMAC-SHA256, not oblivious and not
# post-quantum. Set this only when a real PQ POPRF replaces it.
OBLIVIOUS = False

_KEY_LEN = 32
_SALT_LEN = 16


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


def _poprf_stand_in_y(k_r: bytes, uid: bytes, x: bytes) -> bytes:
    return _hmac(k_r, _lp(uid) + _lp(x))


def compute_h(k_s: bytes, uid: bytes, x: bytes, y: bytes) -> bytes:
    """h = HMAC-SHA256(k_S, len-prefixed uid || x || y)."""
    return _hmac(k_s, _lp(uid) + _lp(x) + _lp(y))


def mask_g(z: bytes, uid: bytes, v: int) -> bytes:
    """G(Z_t, uid || v) = HMAC-SHA256(Z_t, len-prefixed uid || v as 8-byte BE)."""
    return _hmac(z, _lp(uid) + int(v).to_bytes(8, "big"))


def combined_mask(epoch_keys: list[bytes], c: int, e: int, uid: bytes, v: int) -> bytes:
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
    v: int  # password version
    rec: bytes  # Rec = h XOR M_{c,e}(uid, v) at the current epoch e


@dataclass
class _UserState:
    """R's per-user state: current version and consecutive-failure counter."""

    version: int
    failures: int = 0


class PoprfServer(Protocol):
    """R-side POPRF interface: evaluate(uid, x) -> y = POPRF(k_R; uid, x)."""

    def evaluate(self, uid: bytes, x: bytes) -> bytes: ...


class NonObliviousHmacPoprfServer:
    """NON-OBLIVIOUS stand-in for a post-quantum POPRF (e.g. LeOPaRd/Pool).

    y = HMAC-SHA256(k_R, len-prefixed uid || x). R necessarily sees x in
    this call, and with a real POPRF it would not. evaluate() stores
    nothing: x lives only in the call frame.
    """

    def __init__(self, key: bytes):
        self._key = _as_bytes(key)

    def evaluate(self, uid: bytes, x: bytes) -> bytes:
        return _poprf_stand_in_y(self._key, _as_bytes(uid), _as_bytes(x))


HmacPoprfStandIn = NonObliviousHmacPoprfServer


class PoprfClient:
    """S-side POPRF wrapper around a transient evaluate(uid, x) callable.

    The callable is handed in per operation by the driver and is not part
    of S's stored state.
    """

    def __init__(self, evaluate: Callable[[bytes, bytes], bytes]):
        self._evaluate = evaluate

    def evaluate(self, uid: bytes, x: bytes) -> bytes:
        return self._evaluate(_as_bytes(uid), _as_bytes(x))


class RateLimiter:
    """R: holds k_R and every epoch mask key Z_t, and per-user state.

    Stores no x and no password. ``poprf_evaluations`` and ``login_checks``
    count every query R answers, so tests can show each guess costs one of
    each. Lockout (after ``max_consecutive_failures`` consecutive failed
    login checks) is enforced in check_login; a successful check, and any
    (re)registration / password change via begin_registration, reset the
    failure counter.
    """

    def __init__(self, *, max_consecutive_failures: int = 5):
        if max_consecutive_failures < 1:
            raise ValueError("max_consecutive_failures must be at least 1")
        self.k_R = secrets.token_bytes(_KEY_LEN)
        self.poprf: PoprfServer = NonObliviousHmacPoprfServer(self.k_R)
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

    def evaluate_poprf(self, uid: bytes, x: bytes) -> bytes:
        """Answer one POPRF query. Counted; x is not stored.

        With the non-oblivious stand-in this is the one place R sees x. Lockout is
        enforced at check_login, so evaluate always answers (and counts).
        """
        self.poprf_evaluations += 1
        return self.poprf.evaluate(_as_bytes(uid), _as_bytes(x))

    def begin_registration(self, uid: bytes) -> tuple[int, int, bytes]:
        """Increment uid's version, reset failures, return (v, epoch, base mask)."""
        uid = _as_bytes(uid)
        state = self.users.get(uid)
        version = 1 if state is None else state.version + 1
        self.users[uid] = _UserState(version=version)
        e = self.epoch
        return version, e, mask_g(self.epoch_keys[e], uid, version)

    def check_login(self, uid: bytes, c: int, v: int, t: bytes) -> bool:
        """Check T == SHA-256(M_{c,e}(uid, v)) for a login attempt; update counter."""
        self.login_checks += 1
        state = self.users.get(_as_bytes(uid))
        if state is None or state.failures >= self.max_consecutive_failures:
            return False
        if v != state.version or not (0 <= c <= self.epoch):
            state.failures += 1
            return False
        expected = hashlib.sha256(
            combined_mask(self.epoch_keys, c, self.epoch, _as_bytes(uid), v)
        ).digest()
        ok = hmac.compare_digest(_as_bytes(t), expected)
        if ok:
            state.failures = 0
        else:
            state.failures += 1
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
        self, uid: bytes, pw: bytes, poprf: PoprfClient
    ) -> tuple[bytes, int, int]:
        """Compute T = SHA-256(Rec XOR h) for a typed password; return (T, c, v)."""
        uid = _as_bytes(uid)
        record = self.records[uid]
        x = self.compute_x(pw, record.salt)
        y = poprf.evaluate(uid, x)
        h = self.compute_h(uid, x, y)
        t = hashlib.sha256(_xor(record.rec, h)).digest()
        return t, record.c, record.v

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

    def _poprf_client(self) -> PoprfClient:
        return PoprfClient(self.rate_limiter.evaluate_poprf)

    def _enroll(self, uid: bytes, pw: bytes) -> Record:
        uid_b = _as_bytes(uid)
        salt = secrets.token_bytes(_SALT_LEN)
        x = self.server.compute_x(pw, salt)
        y = self._poprf_client().evaluate(uid_b, x)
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
        """Set a new password: new salt, and R increments the version."""
        if _as_bytes(uid) not in self.server.records:
            raise KeyError(f"unknown uid: {uid!r}")
        return self._enroll(uid, pw)

    def login(self, uid: bytes, pw: bytes) -> bool:
        uid_b = _as_bytes(uid)
        if uid_b not in self.server.records:
            return False
        t, c, v = self.server.prepare_login(uid_b, pw, self._poprf_client())
        return self.rate_limiter.check_login(uid_b, c, v, t)

    def rotate(self) -> int:
        """Rotate e -> e+1: R issues Z_{e+1}; S applies it and deletes it."""
        token = self.rate_limiter.rotate()
        self.server.apply_rotation_token(token)
        del token
        return self.rate_limiter.epoch


OnionPHE = OnionProtocol
