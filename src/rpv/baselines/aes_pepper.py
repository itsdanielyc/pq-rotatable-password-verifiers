"""AES pepper baseline (Dropbox-style "encrypted pepper").

Record = uid_len || uid || nonce || AES-256-GCM(key, x, AD=uid).

The KH holds the pepper key inside an HSM and stores the encryption of the
Argon2id output x under that key. Rotation is done entirely inside the KH:
tokens() decrypts each record under the old key and re-encrypts under the
new key, so the KH sees x during rotation. The token returned by tokens()
is simply the new record, and apply() is the identity on it.

uid is stored in the clear at the front of the record. That is necessary
for rotation to work through this interface: tokens() receives only the
header (here the whole record) and cannot decrypt the GCM ciphertext
without the associated data. In deployment the DB already knows which row
belongs to which uid, so this leaks nothing the DB does not already know,
but it is recorded here as part of the design.
"""

from __future__ import annotations

import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..interface import X_LEN, SchemeInfo

_KEY_LEN = 32
_NONCE_LEN = 12
_TAG_LEN = 16
_UID_LEN_BYTES = 4


def _check_key(key: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != _KEY_LEN:
        raise ValueError(f"key must be {_KEY_LEN} bytes")
    return bytes(key)


def _parse(record: bytes) -> tuple[bytes, bytes, bytes] | None:
    """Return (uid, nonce, ciphertext) or None if the record is malformed."""
    if len(record) < _UID_LEN_BYTES + _NONCE_LEN + X_LEN + _TAG_LEN:
        return None
    uid_len = int.from_bytes(record[:_UID_LEN_BYTES], "big")
    total = _UID_LEN_BYTES + uid_len + _NONCE_LEN + X_LEN + _TAG_LEN
    if total != len(record):
        return None
    uid = record[_UID_LEN_BYTES : _UID_LEN_BYTES + uid_len]
    nonce = record[_UID_LEN_BYTES + uid_len : _UID_LEN_BYTES + uid_len + _NONCE_LEN]
    ct = record[_UID_LEN_BYTES + uid_len + _NONCE_LEN :]
    return uid, nonce, ct


class AesPepper:
    """AES-256-GCM encrypted pepper. KH sees x during rotation."""

    info = SchemeInfo(
        name="AES pepper (encrypted pepper, KH re-encrypts)",
        ciphertext_independent=False,
        post_quantum=True,
        integrity=True,
        unidirectional=True,
        notes=(
            "ciphertext_independent is False: header() is the whole record "
            "and tokens() produces one freshly encrypted record per row. "
            "integrity is True: AES-GCM authentication tags reject any "
            "tampered, truncated or extended record. unidirectional is "
            "True in the narrow sense that a token (a record under the new "
            "key) cannot be turned back into a record under an old key "
            "without that old key and knowledge of x; note however that "
            "the KH itself performs the re-encryption and sees x, which is "
            "the weakness this baseline is meant to expose. "
            "post_quantum is True: rotation uses only AES-256-GCM, which "
            "keeps about 128-bit security against Grover's algorithm (NIST "
            "PQC FAQ); no public-key assumption is involved."
        ),
    )

    def keygen(self) -> bytes:
        return os.urandom(_KEY_LEN)

    def _encrypt(self, key: bytes, uid: bytes, x: bytes) -> bytes:
        nonce = os.urandom(_NONCE_LEN)
        ct = AESGCM(key).encrypt(nonce, x, uid)
        return len(uid).to_bytes(_UID_LEN_BYTES, "big") + uid + nonce + ct

    def protect(self, key: bytes, uid: bytes, x: bytes) -> bytes:
        key = _check_key(key)
        if len(x) != X_LEN:
            raise ValueError(f"x must be {X_LEN} bytes")
        return self._encrypt(key, uid, x)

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
            if len(x) != X_LEN:
                return False
            parsed = _parse(record)
            if parsed is None:
                return False
            stored_uid, nonce, ct = parsed
            if not hmac.compare_digest(stored_uid, uid):
                return False
            try:
                pt = AESGCM(key).decrypt(nonce, ct, uid)
            except InvalidTag:
                return False
            return hmac.compare_digest(pt, x)
        except (TypeError, ValueError, AttributeError):
            return False

    def header(self, record: bytes) -> bytes:
        return record

    def tokens(self, old_key: bytes, new_key: bytes, headers: list[bytes]) -> list[bytes]:
        old_key = _check_key(old_key)
        new_key = _check_key(new_key)
        out: list[bytes] = []
        for hdr in headers:
            parsed = _parse(hdr)
            if parsed is None:
                raise ValueError("AesPepper: malformed record passed to tokens()")
            uid, nonce, ct = parsed
            try:
                x = AESGCM(old_key).decrypt(nonce, ct, uid)
            except InvalidTag as e:
                raise ValueError("AesPepper: record does not decrypt under old key") from e
            # The KH sees x here: this is re-encryption inside the HSM.
            out.append(self._encrypt(new_key, uid, x))
        return out

    def apply(self, token: bytes, record: bytes) -> bytes:
        # The token already is the record re-protected under the new key.
        return token
