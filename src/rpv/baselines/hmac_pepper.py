"""HMAC pepper baseline: record = HMAC-SHA256(key, len(uid) || uid || x).

This is the common "pepper" practice: the key holder stores a keyed hash of
the Argon2id output. Rotation is impossible without re-running login, because
the stored value is a one-way function of x under the old key; there is no
update token that turns HMAC(k1, .) records into HMAC(k2, .) records.

Encoding is unambiguous: an 8-byte big-endian length prefix on uid, followed
by uid and then the fixed 32-byte x, so no (uid, x) pair can alias another.
"""

from __future__ import annotations

import hashlib
import hmac
import os

from ..interface import X_LEN, RotationNotSupported, SchemeInfo

_KEY_LEN = 32


def _check_key(key: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != _KEY_LEN:
        raise ValueError(f"key must be {_KEY_LEN} bytes")
    return bytes(key)


class HmacPepper:
    """HMAC-SHA256 pepper. No key rotation without the password."""

    info = SchemeInfo(
        name="HMAC pepper",
        ciphertext_independent=False,
        post_quantum=False,
        integrity=True,
        unidirectional=False,
        notes=(
            "No rotation mechanism exists, so ciphertext_independent and "
            "unidirectional are False (there is no token at all). integrity "
            "is True because verify recomputes the HMAC and compares in "
            "constant time; any tampered, truncated or extended record "
            "fails that comparison. post_quantum is False: there is no "
            "update mechanism to be quantum-resistant, and rotation would "
            "require presenting the password (to recompute x) at the KH."
        ),
    )

    def keygen(self) -> bytes:
        return os.urandom(_KEY_LEN)

    def _mac(self, key: bytes, uid: bytes, x: bytes) -> bytes:
        msg = len(uid).to_bytes(8, "big") + uid + x
        return hmac.new(key, msg, hashlib.sha256).digest()

    def protect(self, key: bytes, uid: bytes, x: bytes) -> bytes:
        key = _check_key(key)
        if len(x) != X_LEN:
            raise ValueError(f"x must be {X_LEN} bytes")
        return self._mac(key, uid, x)

    def verify(self, key: bytes, uid: bytes, x: bytes, record: bytes) -> bool:
        try:
            if isinstance(key, (bytes, bytearray, memoryview)):
                key = bytes(key)
            if isinstance(uid, (bytes, bytearray, memoryview)):
                uid = bytes(uid)
            if isinstance(x, (bytes, bytearray, memoryview)):
                x = bytes(x)
            if isinstance(record, (bytes, bytearray, memoryview)):
                record = bytes(record)
            key = _check_key(key)
            if len(x) != X_LEN or len(record) != 32:
                return False
            expected = self._mac(key, uid, x)
            return hmac.compare_digest(expected, record)
        except (TypeError, ValueError, AttributeError):
            return False

    def header(self, record: bytes) -> bytes:
        raise RotationNotSupported(
            "HMAC pepper records cannot be rotated without the password"
        )

    def tokens(self, old_key: bytes, new_key: bytes, headers: list[bytes]) -> list[bytes]:
        raise RotationNotSupported(
            "HMAC pepper records cannot be rotated without the password"
        )

    def apply(self, token: bytes, record: bytes) -> bytes:
        raise RotationNotSupported(
            "HMAC pepper records cannot be rotated without the password"
        )
