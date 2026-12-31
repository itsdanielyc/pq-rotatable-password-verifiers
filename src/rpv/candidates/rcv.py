"""RCV (RecomputeVerifier): deterministic LWEUE with exact-recomputation verify.

Idea: at login the key holder is given the candidate plaintext ``x``, so it
need not decrypt a stored record -- doing so with a noisy lattice scheme
would let the stored record leak the secret key through login answers.  It
instead recomputes the exact record it expects and compares byte for byte,
so any modified record is rejected regardless of how it would decrypt.
That needs deterministic encryption and deterministic, publicly
reproducible updates, both built here on top of LWEUE (Jiang, ASIACRYPT
2020; see ``rpv.lattice.lweue`` for the base scheme).

Record layout: ``version (1 byte, 0x01) || creation epoch c (8 bytes BE)
|| LWEUE record body (as updated)``.  The creation epoch never changes
under ``apply``; ``refresh`` replaces a record with a fresh one created at
the current epoch.

Deterministic derivations (this scheme, not in the paper):

* protect (epoch ``e`` key ``s_e``): ``k_fo =
  SHA-256(b"rpv-rcv-fo" || serialised s_e)``;
  ``rho = HMAC-SHA256(k_fo, len(uid)_8BE || uid || x)``;
  encrypt ``m = SHA-256(len(uid)_8BE || uid || x)`` (as in LWEUE) with a
  NumPy Generator seeded from ``rho``.
* apply (DB side, no key): as LWEUE, ``C1' = C1 + C1f`` and
  ``c2' = c2 + ds^T.C1 + c2f`` where ``(C1f, c2f)`` is a fresh encryption
  of zero under ``p_new`` from the token, but the randomness is derived
  from public data: ``seed = SHA-256(b"rpv-rcv-upd" || token ||
  c (8 bytes BE) || SHA-256(record body))``.

Randomness prototype shortcut (as in LWEUE): the seeded NumPy PCG64
generator is not a CSPRNG; PCG64 streams are used here only to turn the
hash-derived seeds above into a reproducible sample sequence, exactly as
LWEUE's test-only ``seed=`` path does.

LWEUE's public ``protect``/``apply`` draw fresh randomness internally and
expose no deterministic-encryption hook, so this module wraps the inner
instance and calls its public wrapper seams (``encrypt_bits`` /
``update_with_rng`` and the ``pack_u32`` / ``message_bits`` helpers)
with explicit Generators.  Those seams are
documented on LWEUE as wrapper seams for derived schemes (RCV); not
part of the VerifierScheme interface.

Caveats, plainly: deterministic protect means two records for the same
``(key epoch, uid, x)`` are byte-identical, so a storage observer sees
equality of logins under one epoch.  The base LWEUE update is
bi-directional (a reverse token exists), so RCV is not unidirectional.
Keeping every epoch key (see ``RCVKey``) costs forward security.
``verify`` recomputes one encryption plus one deterministic update per
epoch since the record was created or refreshed, so its cost grows
linearly with that age; use ``refresh`` at login to keep it small.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any

import numpy as np

from ..interface import X_LEN, SchemeInfo
from ..lattice.lweue import LWEUE, LWEUEKey, message_bits, pack_u32

__all__ = ["RCVKey", "RecomputeVerifier"]

_VERSION = 1
_HEADER_LEN = 1 + 8  # version byte || creation epoch (8 bytes BE)
_FO_DOMAIN = b"rpv-rcv-fo"
_UPD_DOMAIN = b"rpv-rcv-upd"


def _len_prefixed(uid: bytes) -> bytes:
    return len(uid).to_bytes(8, "big") + uid


def _generator(seed: bytes) -> np.random.Generator:
    """NumPy Generator seeded from a hash digest (PCG64 prototype shortcut)."""
    return np.random.Generator(np.random.PCG64(int.from_bytes(seed, "little")))


def _copy_key(key: LWEUEKey) -> LWEUEKey:
    return LWEUEKey(s=key.s.copy(), p=key.p.copy(), epoch=key.epoch)


def _bytes_like(value: Any, what: str) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{what} must be bytes-like")


@dataclass(frozen=True)
class RCVKey:
    """Immutable RCV key for the current epoch ``epoch``.

    It holds the LWEUE keys for every epoch ``0..epoch`` plus every token
    issued so far, i.e. everything needed to recompute any record created
    at an epoch ``c <= epoch`` and updated up to ``epoch``:
    ``lweue_keys[i]`` is the epoch-``i`` LWEUE key and
    ``issued_tokens[i]`` is the token linking epoch ``i`` to ``i+1``
    (so ``len(issued_tokens) == epoch``).

    Forward security, plainly: with LWEUE's tokens the old secret keys
    are derivable from the current key plus the tokens anyway
    (``s_old = s_new - ds``, where ``ds`` is the token's first half, and
    likewise down the chain), so keeping every old LWEUE key here adds
    no secret information beyond keeping the tokens.  It still costs
    forward security: if the key holder is compromised at epoch ``e``,
    old database snapshots from any epoch ``<= e`` are exposed.
    """

    epoch: int
    lweue_keys: tuple[LWEUEKey, ...]
    issued_tokens: tuple[bytes, ...]

    @property
    def current(self) -> LWEUEKey:
        """The LWEUE key of this key's own epoch."""
        return self.lweue_keys[self.epoch]


def _history_ok(key: RCVKey) -> bool:
    return (
        len(key.lweue_keys) == key.epoch + 1
        and len(key.issued_tokens) == key.epoch
        and all(k.epoch == i for i, k in enumerate(key.lweue_keys))
    )


class RecomputeVerifier:
    """RCV over LWEUE: deterministic encryption/updates, exact verify."""

    info = SchemeInfo(
        name="RCV over LWEUE",
        ciphertext_independent=True,
        post_quantum=True,
        integrity=True,
        unidirectional=False,
        notes=(
            "Integrity comes from exact recomputation: verify rebuilds the "
            "one record the key holder expects for (uid, x) -- deterministic "
            "encryption at the record's creation epoch, then the "
            "deterministic public update for every token up to the key's "
            "epoch -- and compares byte for byte, so any tampered, skipped "
            "or wrongly updated record is rejected however it decrypts. "
            "unidirectional is False in the key sense: with LWEUE's tokens an "
            "old key plus a token gives the next key (s_new = s_old + ds), and "
            "the new secret plus the token gives the old secret, so an expired-key leak plus the stored tokens exposes "
            "current records. (RCV's own tokens() refuses reverse key pairs, "
            "and a reverse-applied record fails exact verification, but that "
            "does not protect the keys.) A unidirectional base scheme with "
            "deterministic updates would make it True. "
            "Forward-security cost: the key carries every epoch's LWEUE "
            "key and token (redundant secrecy -- old s values follow from "
            "the current s and the tokens, s_old = s_new - ds) so that if "
            "the key holder is compromised at epoch e, old database "
            "snapshots from any epoch <= e are exposed. Verify cost grows "
            "linearly with the epochs since a record was created or "
            "refreshed; refresh() at login keeps it small. "
            "Not prevented: rollback -- a database that keeps an old record "
            "and applies the later tokens it receives produces a valid "
            "record for the OLD password after a password change (needs "
            "key-holder state, research/02-threat-model.md section 4.3). "
            "Determinism leak: resetting to the same password within an "
            "epoch yields a byte-identical record. Deployment precondition: "
            "database and key holder must use the same public matrix A and "
            "the same sampler (pinned NumPy PCG64 streams), or honest "
            "records stop verifying. Verification never decrypts, so it is "
            "unaffected by LWEUE's update bound, but records updated past "
            "that bound may no longer be decryptable."
        ),
    )

    def __init__(self, **kwargs: Any) -> None:
        """Wrap an inner LWEUE; keyword arguments pass through to it."""
        self._lweue = LWEUE(**kwargs)
        self._chain_keys: list[LWEUEKey] = []
        self._chain_tokens: list[bytes] = []

    @property
    def lweue(self) -> LWEUE:
        """The wrapped LWEUE instance (for params/public matrix access)."""
        return self._lweue

    @property
    def params(self) -> Any:
        """The inner LWEUE parameters."""
        return self._lweue.params

    # -- VerifierScheme protocol ------------------------------------------

    def keygen(self) -> RCVKey:
        """Return the next epoch's key.

        The token from the previous key is taken from the inner LWEUE
        chain and stored into the new key's history, along with copies
        of every LWEUE key up to the new epoch.
        """
        lk = self._lweue.keygen()
        if lk.epoch != len(self._chain_keys):
            raise RuntimeError("inner LWEUE key chain desynchronised")
        stored = _copy_key(lk)
        if self._chain_keys:
            token = self._lweue.tokens(self._chain_keys[-1], stored, [b""])[0]
            self._chain_tokens.append(token)
        self._chain_keys.append(stored)
        return RCVKey(
            epoch=stored.epoch,
            lweue_keys=tuple(_copy_key(k) for k in self._chain_keys),
            issued_tokens=tuple(self._chain_tokens),
        )

    def protect(self, key: RCVKey, uid: bytes, x: bytes) -> bytes:
        """Deterministic record for (uid, x) created at ``key.epoch``."""
        if not isinstance(key, RCVKey):
            raise TypeError("key must be an RCVKey from this scheme's keygen()")
        if not _history_ok(key):
            raise ValueError("RCVKey history is not consecutive from epoch 0")
        uid = _bytes_like(uid, "uid")
        x = _bytes_like(x, "x")
        body = self._deterministic_encrypt(key.current, uid, x)
        return self._build(key.epoch, body)

    def verify(self, key: RCVKey, uid: bytes, x: bytes, record: bytes) -> bool:
        """Exact-recomputation check.  Returns False on any malformation
        and never raises."""
        try:
            return self._verify(key, uid, x, record)
        except Exception:
            return False

    def header(self, record: bytes) -> bytes:
        return b""

    def tokens(self, old_key: RCVKey, new_key: RCVKey, headers: list[bytes]) -> list[bytes]:
        """The single stored token linking ``old_key`` to ``new_key``,
        repeated once per header.  Non-consecutive keys are rejected."""
        if not isinstance(old_key, RCVKey) or not isinstance(new_key, RCVKey):
            raise TypeError("keys must be RCVKeys from this scheme's keygen()")
        if not _history_ok(old_key) or not _history_ok(new_key):
            raise ValueError("RCVKey history is not consecutive from epoch 0")
        if new_key.epoch != old_key.epoch + 1:
            raise ValueError(
                f"non-consecutive keys: epoch {old_key.epoch} -> {new_key.epoch}"
            )
        token = new_key.issued_tokens[old_key.epoch]
        # Must be exactly the token keygen stored, and must link these keys.
        derived = self._lweue.tokens(
            old_key.current, new_key.current, [b""]
        )[0]
        if not hmac.compare_digest(token, derived):
            raise ValueError("keys are not consecutive keys from the same chain")
        return [token] * len(headers)

    def apply(self, token: bytes, record: bytes) -> bytes:
        """DB side of rotation: LWEUE update with public deterministic
        zero-encryption randomness; no key needed, creation epoch kept."""
        token = _bytes_like(token, "token")
        prm = self.params
        if len(token) != prm.token_size:
            raise ValueError(f"expected {prm.token_size} token bytes, got {len(token)}")
        parsed = self._parse(record)
        if parsed is None:
            raise ValueError("malformed record")
        c, body = parsed
        seed = hashlib.sha256(
            _UPD_DOMAIN
            + token
            + c.to_bytes(8, "big")
            + hashlib.sha256(body).digest()
        ).digest()
        return self._build(c, self._lweue.update_with_rng(token, body, _generator(seed)))

    def refresh(self, key: RCVKey, uid: bytes, x: bytes, record: bytes) -> bytes | None:
        """If ``record`` verifies, return a fresh record created at
        ``key.epoch`` (used at login to keep verify cost small);
        otherwise return None."""
        if not self.verify(key, uid, x, record):
            return None
        return self.protect(key, uid, x)

    # -- internals ----------------------------------------------------------

    def _verify(self, key: RCVKey, uid: bytes, x: bytes, record: bytes) -> bool:
        if not isinstance(key, RCVKey) or not _history_ok(key):
            return False
        uid = _bytes_like(uid, "uid")
        x = _bytes_like(x, "x")
        if len(x) != X_LEN:
            return False
        record = _bytes_like(record, "record")
        parsed = self._parse(record)
        if parsed is None:
            return False
        c, _body = parsed
        if c > key.epoch or c >= len(key.lweue_keys):
            return False
        current = self._deterministic_encrypt(key.lweue_keys[c], uid, x)
        for epoch in range(c, key.epoch):
            updated = self.apply(key.issued_tokens[epoch], self._build(c, current))
            current = updated[_HEADER_LEN:]
        return hmac.compare_digest(self._build(c, current), record)

    def _deterministic_encrypt(self, lk: LWEUEKey, uid: bytes, x: bytes) -> bytes:
        """LWEUE encryption of the (uid, x) message under ``lk`` with
        randomness ``rho = HMAC(k_fo, len(uid) || uid || x)``."""
        bits = np.unpackbits(
            np.frombuffer(message_bits(uid, x), dtype=np.uint8)
        ).astype(np.int64)
        k_fo = hashlib.sha256(_FO_DOMAIN + pack_u32(lk.s)).digest()
        rho = hmac.new(k_fo, _len_prefixed(uid) + x, hashlib.sha256).digest()
        c1, c2 = self._lweue.encrypt_bits(lk.p, bits, _generator(rho))
        return pack_u32(c1) + pack_u32(c2)

    @staticmethod
    def _build(c: int, body: bytes) -> bytes:
        return bytes([_VERSION]) + c.to_bytes(8, "big") + body

    def _parse(self, record: Any) -> tuple[int, bytes] | None:
        """Strict parse: (creation epoch, body), or None if malformed."""
        if not isinstance(record, (bytes, bytearray, memoryview)):
            return None
        rec = bytes(record)
        if len(rec) != _HEADER_LEN + self.params.record_size:
            return None
        if rec[0] != _VERSION:
            return None
        return int.from_bytes(rec[1:9], "big"), rec[_HEADER_LEN:]
