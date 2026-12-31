"""Baseline-specific tests beyond tests/test_conformance.py."""

from __future__ import annotations

import os

import pytest

from rpv.baselines.aes_pepper import AesPepper
from rpv.baselines.hmac_pepper import HmacPepper
from rpv.baselines.nested import NestedUE, UpdateBoundExceeded
from rpv.interface import X_LEN, RotationNotSupported


def _x() -> bytes:
    return os.urandom(X_LEN)


def _rotate(scheme, old_key, new_key, records):
    hdrs = [scheme.header(r) for r in records]
    toks = scheme.tokens(old_key, new_key, hdrs)
    return toks, [scheme.apply(t, r) for t, r in zip(toks, records)]


# ---------------------------------------------------------------- NestedUE


def test_nested_default_bound_is_50():
    assert NestedUE().max_updates == 50


def test_nested_update_bound_enforced_by_tokens():
    scheme = NestedUE(max_updates=2)
    k0, k1, k2, k3 = (scheme.keygen() for _ in range(4))
    x = _x()
    records = [scheme.protect(k0, b"alice", x)]

    _t, records = _rotate(scheme, k0, k1, records)
    assert scheme.verify(k1, b"alice", x, records[0])
    _t, records = _rotate(scheme, k1, k2, records)
    assert scheme.verify(k2, b"alice", x, records[0])

    # Third rotation would exceed the bound of 2.
    with pytest.raises(UpdateBoundExceeded, match="bound"):
        scheme.tokens(k2, k3, [scheme.header(records[0])])
    # The failed rotation must not have damaged the record.
    assert scheme.verify(k2, b"alice", x, records[0])
    assert not scheme.verify(k3, b"alice", x, records[0])


def test_nested_apply_works_without_any_key():
    # A fresh instance has never seen a key; apply() is pure DB work and
    # must still transform the record using only the token.
    scheme = NestedUE()
    keyless_db = NestedUE()
    k0, k1 = scheme.keygen(), scheme.keygen()
    x = _x()
    record = scheme.protect(k0, b"alice", x)

    toks = scheme.tokens(k0, k1, [scheme.header(record)])
    rotated = keyless_db.apply(toks[0], record)

    assert rotated != record
    assert scheme.verify(k1, b"alice", x, rotated)
    assert not scheme.verify(k0, b"alice", x, rotated)


def test_nested_header_does_not_contain_body():
    scheme = NestedUE()
    record = scheme.protect(scheme.keygen(), b"alice", _x())

    hlen = int.from_bytes(record[:4], "big")
    header = scheme.header(record)
    body = record[4 + hlen :]

    assert header == record[4 : 4 + hlen]
    assert len(header) == hlen
    assert len(body) > 0
    assert header != record
    assert len(header) < len(record)
    # The padded body (the bulk of the record) is not part of the header
    # the KH receives: after a few rotations the body is far longer
    # than any header, so it cannot be a substring of it.
    assert body not in header


def test_nested_many_rotations_then_verify():
    scheme = NestedUE(max_updates=50)
    keys = [scheme.keygen()]
    x = _x()
    records = [scheme.protect(keys[0], b"alice", x)]
    for _ in range(10):
        keys.append(scheme.keygen())
        _t, records = _rotate(scheme, keys[-2], keys[-1], records)
    assert scheme.verify(keys[-1], b"alice", x, records[0])
    # Record length is constant regardless of age (padding absorbs layers).
    assert len(records[0]) == len(scheme.protect(keys[-1], b"alice", x))


def test_nested_rejects_bad_constructor_bound():
    with pytest.raises(ValueError):
        NestedUE(max_updates=0)


# ---------------------------------------------------------------- AesPepper


def _aes_nonce(record: bytes) -> bytes:
    uid_len = int.from_bytes(record[:4], "big")
    start = 4 + uid_len
    return record[start : start + 12]


def test_aespepper_nonce_uniqueness_across_rotations():
    scheme = AesPepper()
    keys = [scheme.keygen()]
    x = _x()
    records = [scheme.protect(keys[0], b"alice", x)]
    nonces = [_aes_nonce(records[0])]

    for _ in range(5):
        keys.append(scheme.keygen())
        _t, records = _rotate(scheme, keys[-2], keys[-1], records)
        nonces.append(_aes_nonce(records[0]))
        assert scheme.verify(keys[-1], b"alice", x, records[0])

    assert len(set(nonces)) == len(nonces)


def test_aespepper_header_is_whole_record_and_token_is_new_record():
    scheme = AesPepper()
    k0, k1 = scheme.keygen(), scheme.keygen()
    x = _x()
    record = scheme.protect(k0, b"alice", x)
    assert scheme.header(record) == record
    toks = scheme.tokens(k0, k1, [scheme.header(record)])
    assert scheme.apply(toks[0], record) == toks[0]
    assert scheme.verify(k1, b"alice", x, toks[0])


# ---------------------------------------------------------------- HmacPepper


def test_hmacpepper_rotation_not_supported_everywhere():
    scheme = HmacPepper()
    k0, k1 = scheme.keygen(), scheme.keygen()
    record = scheme.protect(k0, b"alice", _x())
    with pytest.raises(RotationNotSupported):
        scheme.header(record)
    with pytest.raises(RotationNotSupported):
        scheme.tokens(k0, k1, [record])
    with pytest.raises(RotationNotSupported):
        scheme.apply(b"token", record)


def test_hmacpepper_uid_encoding_unambiguous():
    scheme = HmacPepper()
    k = scheme.keygen()
    x = _x()
    # Different (uid, x) splits must not produce the same MAC input: the
    # length prefix separates uid "ab"|x from uid "a"|"b"+x[:31] etc.
    r1 = scheme.protect(k, b"ab", x)
    r2 = scheme.protect(k, b"a", b"b" + x[:31])
    assert r1 != r2
