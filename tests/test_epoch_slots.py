"""EpochSlots-specific tests beyond tests/test_conformance.py."""

from __future__ import annotations

import dataclasses
import os

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cryptography.hazmat.primitives.asymmetric import mlkem

from rpv.candidates.epoch_slots import EpochSlots

X = os.urandom(32)
ALICE = b"alice"


def _rotate(s, old, new, record: bytes) -> bytes:
    tok = s.tokens(old, new, [s.header(record)])[0]
    return s.apply(tok, record)


def test_expires_after_window_without_refresh_and_refresh_revives():
    s = EpochSlots(window=3)
    keys = [s.keygen()]
    rec = s.protect(keys[0], ALICE, X)
    for _ in range(2):  # epochs 1, 2: last slot of the original window
        keys.append(s.keygen())
        rec = _rotate(s, keys[-2], keys[-1], rec)
    assert s.verify(keys[-1], ALICE, X, rec)

    keys.append(s.keygen())  # epoch 3: beyond the original window
    expired = _rotate(s, keys[-2], keys[-1], rec)
    assert not s.verify(keys[-1], ALICE, X, expired)

    # Refresh at epoch 2 (last usable slot) gives a fresh window 2..4.
    refreshed = s.refresh(keys[-2], ALICE, rec)
    rec3 = _rotate(s, keys[-2], keys[-1], refreshed)
    assert s.verify(keys[-1], ALICE, X, rec3)
    keys.append(s.keygen())  # epoch 4
    assert s.verify(keys[-1], ALICE, X, _rotate(s, keys[-2], keys[-1], rec3))


def test_refresh_does_not_need_x():
    s = EpochSlots(window=3)
    k0, k1 = s.keygen(), s.keygen()
    rec = s.protect(k0, ALICE, X)
    rec = _rotate(s, k0, k1, rec)
    # refresh() takes only (key, uid, record): the KH never sees x here.
    refreshed = s.refresh(k1, ALICE, rec)
    assert s.verify(k1, ALICE, X, refreshed)
    with pytest.raises(ValueError):
        s.refresh(k1, ALICE, b"not a record")


def test_stolen_snapshot_decryptable_by_later_epoch_key():
    # Known weakness, documented in SchemeInfo.notes: a snapshot from
    # epoch e0 still holds a slot for e0+1, so the e0+1 private key can
    # decapsulate it offline (no verify() call needed) and recover x.
    # verify() itself rejects the stale snapshot under the next key
    # because its first slot epoch is not the key's epoch -- the DB must
    # apply rotation first -- but that is an API-state check, not secrecy:
    # whoever holds the private key can ignore verify() and decrypt.
    s = EpochSlots(window=3)
    k0, k1 = s.keygen(), s.keygen()
    snapshot = s.protect(k0, ALICE, X)
    assert not s.verify(k1, ALICE, X, snapshot)

    header_len, slot_len, kc_len, wrapped_len = 78, 1168, 1088, 48
    slot1 = snapshot[header_len + slot_len : header_len + 2 * slot_len]
    kc, wrapped = slot1[:kc_len], slot1[kc_len : kc_len + wrapped_len]
    ss = k1.private_key.decapsulate(kc)
    info = (
        b"rpv-es-wrap"
        + len(ALICE).to_bytes(8, "big")
        + ALICE
        + (1).to_bytes(8, "big")
        + kc
    )
    w = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ss)
    d = AESGCM(w).decrypt(b"\x00" * 12, wrapped, b"rpv-es-slot" + ALICE + (1).to_bytes(8, "big"))
    dem_nonce = snapshot[18:30]
    dem_ct = snapshot[30:header_len]
    dem_ad = b"rpv-es-dem" + len(ALICE).to_bytes(8, "big") + ALICE + (0).to_bytes(8, "big")
    assert AESGCM(d).decrypt(dem_nonce, dem_ct, dem_ad) == X


def test_apply_needs_no_key_and_is_idempotent():
    s = EpochSlots(window=3)
    k0, k1, k2 = s.keygen(), s.keygen(), s.keygen()
    rec = s.protect(k0, ALICE, X)
    tok1 = s.tokens(k0, k1, [b""])[0]
    once = s.apply(tok1, rec)
    assert s.apply(tok1, once) == once  # idempotent
    assert s.apply(s.tokens(k1, k0, [b""])[0], once) == once  # older epoch: no-op
    assert once != rec and s.verify(k1, ALICE, X, once)
    # Applying past the last slot leaves the (expired) record unchanged.
    far = s.apply((9).to_bytes(8, "big"), rec)
    assert far == rec
    assert s.apply(b"short", rec) == rec  # malformed token/record: unchanged


def test_slot_pasted_from_other_user_rejected():
    s = EpochSlots(window=3)
    k = s.keygen()
    alice_rec = bytearray(s.protect(k, ALICE, X))
    mallory_rec = bytearray(s.protect(k, b"mallory", os.urandom(32)))
    slot_len = 1168
    alice_rec[78 : 78 + slot_len] = mallory_rec[78 : 78 + slot_len]
    assert not s.verify(k, ALICE, X, bytes(alice_rec))


def test_key_exposes_no_other_epoch_private_key():
    s = EpochSlots(window=4)
    k0 = s.keygen()
    k1 = s.keygen()
    assert (k0.epoch, k1.epoch) == (0, 1)
    assert [f.name for f in dataclasses.fields(k0)] == ["epoch", "private_key", "public_keys"]
    assert len(k0.public_keys) == 4
    assert len(k0.private_key.private_bytes_raw()) == 64  # ML-KEM-768 seed
    # The e0 private key cannot unwrap the e0+1 slot of a record.
    rec = s.protect(k0, ALICE, X)
    slot1 = rec[78 + 1168 : 78 + 2 * 1168]
    kc, wrapped = slot1[:1088], slot1[1088 : 1088 + 48]
    ss = k0.private_key.decapsulate(kc)  # implicit rejection: wrong secret
    info = (
        b"rpv-es-wrap"
        + len(ALICE).to_bytes(8, "big")
        + ALICE
        + (1).to_bytes(8, "big")
        + kc
    )
    w = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ss)
    with pytest.raises(InvalidTag):
        AESGCM(w).decrypt(b"\x00" * 12, wrapped, b"rpv-es-slot" + ALICE + (1).to_bytes(8, "big"))


def test_inactive_slot_tamper_rejected_and_malformed_verify_false():
    s = EpochSlots(window=3)
    k = s.keygen()
    rec = bytearray(s.protect(k, ALICE, X))
    rec[-1] ^= 1  # last byte: inactive final slot
    assert not s.verify(k, ALICE, X, bytes(rec))
    good = s.protect(k, ALICE, X)
    for bad in (b"", b"\x01", good[:-1], good + b"\x00", os.urandom(len(good))):
        assert not s.verify(k, ALICE, X, bad)


def test_record_size_window_12(capsys):
    s = EpochSlots(window=12)
    k = s.keygen()
    rec = s.protect(k, ALICE, X)
    expected = 78 + 12 * 1168
    print(f"EpochSlots window=12 record size: {len(rec)} bytes (expected {expected})")
    assert len(rec) == expected


_HDR = 78  # header length; see module docstring layout
_SLOT = 1168


def _with_slots(record: bytes, slots: list[bytes]) -> bytes:
    hdr = bytearray(record[:_HDR])
    hdr[17] = len(slots)
    return bytes(hdr) + b"".join(slots)


def _slots(record: bytes) -> list[bytes]:
    body = record[_HDR:]
    return [body[i : i + _SLOT] for i in range(0, len(body), _SLOT)]


def test_trailing_slot_truncation_rejected():
    s = EpochSlots(window=4)
    k = s.keygen()
    x = os.urandom(32)
    r = s.protect(k, b"alice", x)
    for keep in (1, 2, 3):
        assert not s.verify(k, b"alice", x, _with_slots(r, _slots(r)[:keep]))


def test_inactive_slot_swap_and_duplicate_rejected():
    s = EpochSlots(window=4)
    k = s.keygen()
    x = os.urandom(32)
    r = s.protect(k, b"alice", x)
    sl = _slots(r)
    assert not s.verify(k, b"alice", x, _with_slots(r, [sl[0], sl[2], sl[1], sl[3]]))
    assert not s.verify(k, b"alice", x, _with_slots(r, sl[:3] + [sl[2]]))


def test_refresh_rejects_tampered_inactive_slot_and_dem():
    s = EpochSlots(window=4)
    k = s.keygen()
    x = os.urandom(32)
    r = s.protect(k, b"alice", x)
    bad_slot = bytearray(r)
    bad_slot[_HDR + 2 * _SLOT + 5] ^= 1
    bad_dem = bytearray(r)
    bad_dem[40] ^= 1
    for bad in (bad_slot, bad_dem):
        with pytest.raises(ValueError):
            s.refresh(k, b"alice", bytes(bad))


def test_public_keys_allow_forgery_documented_limitation():
    """KNOWN LIMITATION: anyone holding the epoch public keys can build a record
    that verifies, for a password of their choice. Integrity therefore assumes the
    public keys are kept secret by the root and key holder. If a future change
    claims otherwise, this test must be updated deliberately."""
    import dataclasses as _dc

    s = EpochSlots(window=4)
    k = s.keygen()
    forger_key = _dc.replace(k, private_key=mlkem.MLKEM768PrivateKey.generate())  # no real private key
    attacker_x = os.urandom(32)
    forged = s.protect(forger_key, b"alice", attacker_x)  # uses only the public keys
    assert s.verify(k, b"alice", attacker_x, forged)
