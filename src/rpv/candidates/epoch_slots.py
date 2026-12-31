"""EpochSlots: post-quantum rotatable verifier with a window of future slots.

Idea: at protect time, encrypt a fresh random data key ``d`` under the
ML-KEM-768 public keys of the next ``window`` epochs. Rotation needs no
secret token: the token is just the new epoch number, and apply() drops
expired slots. The KH can refresh() a record (recovering ``d`` from the
current slot, no ``x`` needed) to give it a fresh window before it expires.

Record layout (all integers big-endian)::

    offset  size  field
    0       1     version (0x01)
    1       8     start epoch (epoch of the DEM; fixed for the record's life)
    9       8     first slot epoch (current epoch after rotation)
    17      1     number of slots n
    18      12    DEM nonce
    30      48    DEM ciphertext: AES-256-GCM(d, x) incl. 16-byte tag
    78      ...   n slots, each 1168 bytes, in epoch order from first epoch:
                    kc       1088  ML-KEM-768 encapsulate() ciphertext
                    wrapped    48  AES-256-GCM(w_t, d) incl. tag, zero nonce
                    slot_mac   32  HMAC-SHA256(d, ...) over the slot (see below)

Header is 78 bytes; a window-12 record is 78 + 12*1168 = 14094 bytes.

Two additions to the plain slot scheme, both needed for its stated goals:
verify() only accepts a record whose first slot epoch equals the key's
epoch (so the DB must apply rotation before the new epoch verifies; this
is also what makes a stale pre-rotation snapshot reject as "wrong key"),
and each slot carries an HMAC under ``d`` so tampering with *inactive*
slots (which the current key cannot decapsulate) is still detected.

The instance simulates an offline root holding a 32-byte master secret;
epoch t's key pair is derived deterministically from it. keygen() hands
out only epoch t's private key plus future public keys, so a key object
cannot open slots of other epochs.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..interface import X_LEN, SchemeInfo

_VERSION = 1
_EPOCH_BYTES = 8
_UID_LEN_BYTES = 8
_DEM_NONCE_LEN = 12
_WRAP_NONCE = b"\x00" * 12  # safe: each wrap key w_t is single-use
_D_LEN = 32
_X_CT_LEN = X_LEN + 16  # AES-GCM ciphertext plus tag
_KC_LEN = 1088  # ML-KEM-768 ciphertext (FIPS 203)
_WRAPPED_LEN = _D_LEN + 16
_MAC_LEN = 32
_SLOT_LEN = _KC_LEN + _WRAPPED_LEN + _MAC_LEN  # 1168
_HEADER_LEN = 1 + 8 + 8 + 1 + _DEM_NONCE_LEN + _X_CT_LEN  # 78


def _u64(n: int) -> bytes:
    return n.to_bytes(_EPOCH_BYTES, "big")


def _len_prefixed(uid: bytes) -> bytes:
    return len(uid).to_bytes(_UID_LEN_BYTES, "big") + uid


def _hkdf(material: bytes, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(material)


def _dem_ad(uid: bytes, start: int) -> bytes:
    return b"rpv-es-dem" + _len_prefixed(uid) + _u64(start)


def _wrap_info(uid: bytes, t: int, kc: bytes) -> bytes:
    return b"rpv-es-wrap" + _len_prefixed(uid) + _u64(t) + kc


def _slot_ad(uid: bytes, t: int) -> bytes:
    return b"rpv-es-slot" + uid + _u64(t)


def _slot_mac(
    d: bytes, uid: bytes, start: int, t: int, last: int, kc: bytes, wrapped: bytes
) -> bytes:
    # `last` (the final slot epoch) is invariant under apply(), which only drops
    # slots from the front; binding it makes trailing-slot truncation detectable.
    msg = (
        b"rpv-es-slotmac" + _len_prefixed(uid) + _u64(start) + _u64(t) + _u64(last)
        + kc + wrapped
    )
    return hmac.new(d, msg, hashlib.sha256).digest()


def _all_macs_ok(d: bytes, uid: bytes, parsed: "_Parsed") -> bool:
    last = parsed.first + len(parsed.slots) - 1
    ok = True
    for i, slot in enumerate(parsed.slots):
        kc = slot[:_KC_LEN]
        wrapped = slot[_KC_LEN : _KC_LEN + _WRAPPED_LEN]
        mac = slot[_KC_LEN + _WRAPPED_LEN :]
        expected = _slot_mac(d, uid, parsed.start, parsed.first + i, last, kc, wrapped)
        ok &= hmac.compare_digest(mac, expected)
    return ok


@dataclass(frozen=True)
class EpochKey:
    """Key for one epoch: that epoch's private key and window public keys.

    ``public_keys[i]`` belongs to epoch ``epoch + i``. No other epoch's
    private key is present.
    """

    epoch: int
    private_key: mlkem.MLKEM768PrivateKey
    public_keys: tuple[mlkem.MLKEM768PublicKey, ...]


@dataclass(frozen=True)
class _Parsed:
    start: int
    first: int
    dem_nonce: bytes
    dem_ct: bytes
    slots: tuple[bytes, ...]


def _parse(record: bytes) -> _Parsed | None:
    """Strict structural parse; None on any length/format mismatch."""
    try:
        record = bytes(record)
    except (TypeError, ValueError):
        return None
    if len(record) < _HEADER_LEN:
        return None
    if record[0] != _VERSION:
        return None
    start = int.from_bytes(record[1:9], "big")
    first = int.from_bytes(record[9:17], "big")
    n = record[17]
    if n == 0 or len(record) != _HEADER_LEN + n * _SLOT_LEN:
        return None
    dem_nonce = record[18:30]
    dem_ct = record[30:_HEADER_LEN]
    base = _HEADER_LEN
    slots = tuple(
        record[base + i * _SLOT_LEN : base + (i + 1) * _SLOT_LEN] for i in range(n)
    )
    return _Parsed(start, first, dem_nonce, dem_ct, slots)


def _build(start: int, first: int, dem_nonce: bytes, dem_ct: bytes, slots: list[bytes]) -> bytes:
    return (
        bytes([_VERSION])
        + _u64(start)
        + _u64(first)
        + bytes([len(slots)])
        + dem_nonce
        + dem_ct
        + b"".join(slots)
    )


def _check_key(key: EpochKey) -> EpochKey:
    if not isinstance(key, EpochKey) or not (1 <= len(key.public_keys) <= 255):
        raise ValueError("not an EpochSlots key")
    return key


def _make_slots(
    d: bytes,
    uid: bytes,
    start: int,
    first: int,
    public_keys: tuple[mlkem.MLKEM768PublicKey, ...],
) -> list[bytes]:
    slots: list[bytes] = []
    last = first + len(public_keys) - 1
    for i, pk in enumerate(public_keys):
        t = first + i
        ss, kc = pk.encapsulate()  # (shared secret, ciphertext)
        w = _hkdf(ss, _wrap_info(uid, t, kc), 32)
        wrapped = AESGCM(w).encrypt(_WRAP_NONCE, d, _slot_ad(uid, t))
        if len(kc) != _KC_LEN or len(wrapped) != _WRAPPED_LEN:
            raise ValueError("unexpected ML-KEM/AES output length")
        slots.append(kc + wrapped + _slot_mac(d, uid, start, t, last, kc, wrapped))
    return slots


def _recover_d(
    private_key: mlkem.MLKEM768PrivateKey, uid: bytes, t: int, slot: bytes
) -> bytes:
    """Unwrap d from one slot. Raises ValueError on any failure."""
    kc = slot[:_KC_LEN]
    wrapped = slot[_KC_LEN : _KC_LEN + _WRAPPED_LEN]
    try:
        ss = private_key.decapsulate(kc)
    except ValueError as e:  # wrong-length ct (valid-length bad ct: implicit rejection)
        raise ValueError("decapsulation failed") from e
    w = _hkdf(ss, _wrap_info(uid, t, kc), 32)
    try:
        d = AESGCM(w).decrypt(_WRAP_NONCE, wrapped, _slot_ad(uid, t))
    except InvalidTag as e:
        raise ValueError("slot unwrap failed") from e
    if len(d) != _D_LEN:
        raise ValueError("unwrapped key has wrong length")
    return d


class EpochSlots:
    """Window-of-future-epochs verifier; see module docstring for the layout."""

    info = SchemeInfo(
        name="EpochSlots (ML-KEM-768, window T)",
        ciphertext_independent=True,
        post_quantum=True,
        integrity=True,
        unidirectional=True,
        notes=(
            "One public token for all records: the new epoch number (8 bytes); "
            "apply() needs no key and only drops slots below that epoch. "
            "Integrity: DEM AES-GCM tag plus a per-slot HMAC under d, so any "
            "tampered byte (including in inactive slots) is rejected; "
            "verify() accepts only records whose first slot epoch is the "
            "key's epoch. Known weakness: a record snapshot taken at epoch "
            "e0 still contains slots for epochs < e0+window, so anyone later "
            "holding an epoch t private key (t < e0+window) can decapsulate "
            "that stolen copy offline and recover d and x -- the database "
            "dropping slots does not affect stolen copies, so protection "
            "against 'old snapshot + later key' is weaker than token-based "
            "updatable encryption. Records also expire window epochs after "
            "protect/refresh unless the KH refresh()es them. "
            "Integrity ASSUMES THE EPOCH PUBLIC KEYS ARE KEPT SECRET by the key "
            "holder and offline root: anyone holding the public key of the "
            "current epoch can choose its own d and build a record that "
            "verifies (and refresh() would extend it). So the public keys must "
            "never be given to the database or registration services, and a "
            "key-holder compromise at epoch e allows forging records that "
            "verify for epochs up to e+window-1 (integrity heals only after "
            "the window). Rollback of password changes is not prevented (needs "
            "key-holder state, see research/02-threat-model.md section 4.3)."
        ),
    )

    def __init__(self, window: int = 12) -> None:
        if not isinstance(window, int) or isinstance(window, bool) or not (1 <= window <= 255):
            raise ValueError("window must be an int in 1..255")
        self.window = window
        self._master = os.urandom(32)
        self._next_epoch = 0

    def _private_for_epoch(self, t: int) -> mlkem.MLKEM768PrivateKey:
        # Only for keygen(): epoch key pairs derive deterministically from
        # the offline root's master secret.
        seed = _hkdf(self._master, b"rpv-es-epoch" + _u64(t), 64)
        return mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)

    def keygen(self) -> EpochKey:
        t = self._next_epoch
        self._next_epoch += 1
        privates = [self._private_for_epoch(t + i) for i in range(self.window)]
        return EpochKey(
            epoch=t,
            private_key=privates[0],
            public_keys=tuple(pk.public_key() for pk in privates),
        )

    def protect(self, key: EpochKey, uid: bytes, x: bytes) -> bytes:
        key = _check_key(key)
        uid = bytes(uid)
        if len(x) != X_LEN:
            raise ValueError(f"x must be {X_LEN} bytes")
        d = os.urandom(_D_LEN)
        dem_nonce = os.urandom(_DEM_NONCE_LEN)
        dem_ct = AESGCM(d).encrypt(dem_nonce, bytes(x), _dem_ad(uid, key.epoch))
        slots = _make_slots(d, uid, key.epoch, key.epoch, key.public_keys)
        return _build(key.epoch, key.epoch, dem_nonce, dem_ct, slots)

    def verify(self, key: EpochKey, uid: bytes, x: bytes, record: bytes) -> bool:
        try:
            return self._verify(key, uid, x, record)
        except Exception:
            return False

    def _verify(self, key: EpochKey, uid: bytes, x: bytes, record: bytes) -> bool:
        if not isinstance(key, EpochKey) or len(x) != X_LEN:
            return False
        uid = bytes(uid)
        parsed = _parse(record)
        if parsed is None or parsed.first != key.epoch:
            return False
        idx = key.epoch - parsed.first  # 0 given the check above; kept general
        if not (0 <= idx < len(parsed.slots)):
            return False
        try:
            d = _recover_d(key.private_key, uid, key.epoch, parsed.slots[idx])
        except ValueError:
            return False
        # Every slot (including inactive ones) must carry a valid MAC under d.
        if not _all_macs_ok(d, uid, parsed):
            return False
        try:
            pt = AESGCM(d).decrypt(parsed.dem_nonce, parsed.dem_ct, _dem_ad(uid, parsed.start))
        except InvalidTag:
            return False
        return hmac.compare_digest(pt, bytes(x))

    def header(self, record: bytes) -> bytes:
        return b""

    def tokens(self, old_key: EpochKey, new_key: EpochKey, headers: list[bytes]) -> list[bytes]:
        new_key = _check_key(new_key)
        token = _u64(new_key.epoch)
        return [token] * len(headers)

    def apply(self, token: bytes, record: bytes) -> bytes:
        """Drop slots below the token's epoch; no key needed, never raises.

        Older/equal epochs are a no-op. A record with no slots left at or
        after the token epoch is returned unchanged (expired; verify fails).
        """
        try:
            token = bytes(token)
        except (TypeError, ValueError):
            return record
        if len(token) != _EPOCH_BYTES:
            return record
        parsed = _parse(record)
        if parsed is None:
            return record
        epoch = int.from_bytes(token, "big")
        if epoch <= parsed.first:
            return record
        if epoch > parsed.first + len(parsed.slots) - 1:
            return record
        drop = epoch - parsed.first
        return _build(
            parsed.start,
            epoch,
            parsed.dem_nonce,
            parsed.dem_ct,
            list(parsed.slots[drop:]),
        )

    def refresh(self, key: EpochKey, uid: bytes, record: bytes) -> bytes:
        """KH-side renewal for records near expiry; needs no x.

        Recovers d from key's epoch slot and returns a fresh record with
        slots for [key.epoch, key.epoch+window), same DEM (same start epoch,
        nonce and ciphertext). This is per-record KH work, needed at most
        once every ``window`` epochs for each record. Raises ValueError if
        the record is malformed or has no usable slot for key's epoch.
        """
        key = _check_key(key)
        uid = bytes(uid)
        parsed = _parse(record)
        if parsed is None:
            raise ValueError("malformed record")
        idx = key.epoch - parsed.first
        if not (0 <= idx < len(parsed.slots)):
            raise ValueError("no slot for key epoch (record expired or not yet current)")
        slot = parsed.slots[idx]
        d = _recover_d(key.private_key, uid, key.epoch, slot)
        if not _all_macs_ok(d, uid, parsed):
            raise ValueError("slot MAC mismatch")
        try:
            AESGCM(d).decrypt(parsed.dem_nonce, parsed.dem_ct, _dem_ad(uid, parsed.start))
        except InvalidTag as e:
            raise ValueError("DEM authentication failed") from e
        slots = _make_slots(d, uid, parsed.start, key.epoch, key.public_keys)
        return _build(parsed.start, key.epoch, parsed.dem_nonce, parsed.dem_ct, slots)
