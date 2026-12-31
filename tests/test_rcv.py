"""Tests for rpv.candidates.rcv.RecomputeVerifier (RCV over LWEUE).

Records are ~1 MB at the default LWEUE parameters, so these tests use a
handful of records each and fresh scheme instances per test.
"""

from __future__ import annotations

import os

import pytest

from rpv.candidates.rcv import RecomputeVerifier

_HEADER_LEN = 9  # version byte || creation epoch (8 bytes BE)


def _x() -> bytes:
    return os.urandom(32)


def _creation_epoch(record: bytes) -> int:
    return int.from_bytes(record[1:9], "big")


def _rotate_one(scheme, old_key, new_key, record: bytes) -> bytes:
    token = scheme.tokens(old_key, new_key, [scheme.header(record)])[0]
    return scheme.apply(token, record)


def test_protect_is_deterministic():
    scheme = RecomputeVerifier()
    key = scheme.keygen()
    x = _x()
    r1 = scheme.protect(key, b"alice", x)
    r2 = scheme.protect(key, b"alice", x)
    assert r1 == r2
    assert _creation_epoch(r1) == key.epoch == 0
    assert scheme.verify(key, b"alice", x, r1)
    assert scheme.protect(key, b"mallory", x) != r1


def test_apply_is_deterministic_keyless_and_keeps_creation_epoch():
    scheme = RecomputeVerifier()
    k0, k1 = scheme.keygen(), scheme.keygen()
    x = _x()
    record = scheme.protect(k0, b"alice", x)
    token = scheme.tokens(k0, k1, [b""])[0]
    # DB side only: apply(token, record), no key anywhere.
    a1 = scheme.apply(token, record)
    a2 = scheme.apply(token, record)
    assert a1 == a2
    assert _creation_epoch(a1) == _creation_epoch(record) == 0
    assert a1 != record
    assert scheme.verify(k1, b"alice", x, a1)


def test_verify_after_one_and_five_rotations():
    scheme = RecomputeVerifier()
    keys = [scheme.keygen()]
    x = _x()
    record = scheme.protect(keys[0], b"alice", x)
    keys.append(scheme.keygen())
    record = _rotate_one(scheme, keys[0], keys[1], record)
    assert scheme.verify(keys[1], b"alice", x, record)
    for _ in range(4):  # epochs 2..5
        keys.append(scheme.keygen())
        record = _rotate_one(scheme, keys[-2], keys[-1], record)
    assert scheme.verify(keys[5], b"alice", x, record)
    assert not scheme.verify(keys[5], b"alice", _x(), record)


def test_created_at_epoch2_rotated_to5_verifies_at5_only():
    scheme = RecomputeVerifier()
    keys = [scheme.keygen() for _ in range(6)]  # epochs 0..5
    x = _x()
    record = scheme.protect(keys[2], b"alice", x)
    assert _creation_epoch(record) == 2
    for e in (2, 3, 4):
        record = _rotate_one(scheme, keys[e], keys[e + 1], record)
    assert scheme.verify(keys[5], b"alice", x, record)
    # Not yet updated to epoch 5 from the epoch-4 key's point of view.
    assert not scheme.verify(keys[4], b"alice", x, record)
    # Epoch 6 key, but the record was not updated to it: rejected.
    k6 = scheme.keygen()
    assert not scheme.verify(k6, b"alice", x, record)
    record6 = _rotate_one(scheme, keys[5], k6, record)
    assert scheme.verify(k6, b"alice", x, record6)


def test_refresh_resets_creation_epoch():
    scheme = RecomputeVerifier()
    keys = [scheme.keygen() for _ in range(3)]  # epochs 0..2
    x = _x()
    record = scheme.protect(keys[0], b"alice", x)
    record = _rotate_one(scheme, keys[0], keys[1], record)
    record = _rotate_one(scheme, keys[1], keys[2], record)
    refreshed = scheme.refresh(keys[2], b"alice", x, record)
    assert refreshed is not None
    assert _creation_epoch(refreshed) == 2
    assert refreshed == scheme.protect(keys[2], b"alice", x)
    assert scheme.verify(keys[2], b"alice", x, refreshed)
    assert scheme.refresh(keys[2], b"alice", _x(), record) is None
    tampered = bytearray(record)
    tampered[-1] ^= 1
    assert scheme.refresh(keys[2], b"alice", x, bytes(tampered)) is None


def test_single_coefficient_c2_perturbations_rejected():
    scheme = RecomputeVerifier()
    key = scheme.keygen()
    x = _x()
    record = scheme.protect(key, b"alice", x)
    assert scheme.verify(key, b"alice", x, record)
    prm = scheme.params
    q = prm.q
    c2_base = _HEADER_LEN + prm.n * prm.t * 4
    for idx in (0, prm.t // 2, prm.t - 1):
        off = c2_base + idx * 4
        orig = int.from_bytes(record[off : off + 4], "little")
        for delta in (1, q // 4):  # +1 would survive plain LWE decryption
            bad = bytearray(record)
            bad[off : off + 4] = ((orig + delta) % q).to_bytes(4, "little")
            assert not scheme.verify(key, b"alice", x, bytes(bad)), (
                f"c2[{idx}] += {delta} accepted"
            )


def test_verify_rejects_creation_epoch_beyond_key_epoch():
    scheme = RecomputeVerifier()
    k0, k1 = scheme.keygen(), scheme.keygen()
    x = _x()
    record_at_1 = scheme.protect(k1, b"alice", x)
    assert not scheme.verify(k0, b"alice", x, record_at_1)  # c=1 > epoch 0
    forged = bytearray(record_at_1)
    forged[1:9] = (99).to_bytes(8, "big")
    assert not scheme.verify(k1, b"alice", x, bytes(forged))  # c=99 > epoch 1


def test_tokens_match_keygen_and_reject_nonconsecutive():
    scheme = RecomputeVerifier()
    k0, k1, k2 = scheme.keygen(), scheme.keygen(), scheme.keygen()
    token = scheme.tokens(k0, k1, [b""])[0]
    assert token == k1.issued_tokens[0]  # exactly what keygen stored
    assert scheme.tokens(k1, k2, [b""])[0] == k2.issued_tokens[1]
    with pytest.raises(ValueError):
        scheme.tokens(k0, k2, [b""])  # skips an epoch
    with pytest.raises(ValueError):
        scheme.tokens(k1, k0, [b""])  # backwards
    with pytest.raises(ValueError):
        scheme.tokens(k1, k1, [b""])  # same epoch


def test_verify_malformed_records_never_raise():
    scheme = RecomputeVerifier()
    key = scheme.keygen()
    x = _x()
    record = scheme.protect(key, b"alice", x)
    assert not scheme.verify(key, b"alice", x, record[:-1])
    assert not scheme.verify(key, b"alice", x, record + b"\x00")
    assert not scheme.verify(key, b"alice", x, b"")
    bad_version = bytearray(record)
    bad_version[0] ^= 1
    assert not scheme.verify(key, b"alice", x, bytes(bad_version))
    assert not scheme.verify(key, b"alice", b"short", record)


def test_database_forgery_with_public_key_only_rejected():
    """A record minted with the public key decrypts correctly but must not verify."""
    scheme = RecomputeVerifier()
    key = scheme.keygen()
    attacker_x = _x()
    forged_body = scheme.lweue.protect(key.current, b"alice", attacker_x)  # uses p only
    assert scheme.lweue.verify(key.current, b"alice", attacker_x, forged_body)
    forged = bytes([1]) + key.epoch.to_bytes(8, "big") + forged_body
    assert not scheme.verify(key, b"alice", attacker_x, forged)


def test_database_forgery_with_public_fo_key_rejected():
    """Deterministic mint using only public data: FO key derived from p, not s.

    If RCV ever derived its FO key from public values, this forgery would verify.
    """
    import hashlib
    import hmac as _hmac

    import numpy as np

    from rpv.candidates import rcv as rm
    from rpv.lattice.lweue import _message_bits, _pack_u32

    scheme = RecomputeVerifier()
    key = scheme.keygen()
    attacker_x = _x()
    lk = key.current
    bits = np.unpackbits(np.frombuffer(_message_bits(b"alice", attacker_x), dtype=np.uint8)).astype(np.int64)
    k_fo_public = hashlib.sha256(rm._FO_DOMAIN + _pack_u32(lk.p)).digest()
    rho = _hmac.new(k_fo_public, rm._len_prefixed(b"alice") + attacker_x, hashlib.sha256).digest()
    c1, c2 = scheme.lweue._encrypt(lk.p, bits, rm._generator(rho))
    forged = bytes([1]) + key.epoch.to_bytes(8, "big") + _pack_u32(c1) + _pack_u32(c2)
    assert scheme.lweue.verify(lk, b"alice", attacker_x, forged[_HEADER_LEN:])
    assert not scheme.verify(key, b"alice", attacker_x, forged)


def test_first_c1_coefficient_tamper_rejected():
    scheme = RecomputeVerifier()
    key = scheme.keygen()
    x = _x()
    record = scheme.protect(key, b"alice", x)
    for value in (0, 0xFFFFFFFF):
        bad = bytearray(record)
        bad[_HEADER_LEN : _HEADER_LEN + 4] = value.to_bytes(4, "little")
        if bytes(bad) != record:
            assert not scheme.verify(key, b"alice", x, bytes(bad))


def test_tokens_reject_mixed_chains():
    a, b = RecomputeVerifier(), RecomputeVerifier()
    a0 = a.keygen()
    b.keygen()
    b1 = b.keygen()
    with pytest.raises(ValueError):
        a.tokens(a0, b1, [b""])


def test_update_randomness_differs_between_records():
    import numpy as np

    scheme = RecomputeVerifier()
    k0 = scheme.keygen()
    k1 = scheme.keygen()
    ra = scheme.protect(k0, b"alice", _x())
    rb = scheme.protect(k0, b"bob", _x())
    tok = scheme.tokens(k0, k1, [b"", b""])[0]
    n_c1 = scheme.params.n * scheme.params.t

    def c1_delta(r):
        before = np.frombuffer(r[_HEADER_LEN:], dtype="<u4")[:n_c1].astype(np.int64)
        after = np.frombuffer(scheme.apply(tok, r)[_HEADER_LEN:], dtype="<u4")[:n_c1].astype(np.int64)
        return (after - before) % scheme.params.q

    assert not np.array_equal(c1_delta(ra), c1_delta(rb))
