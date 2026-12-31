"""Conformance tests every verifier scheme must pass.

Owned by the Chief. Builders must not edit this file. A scheme listed here whose
module does not exist yet is skipped.
"""

from __future__ import annotations

import importlib
import os

import pytest

from rpv.interface import X_LEN, RotationNotSupported, VerifierScheme

SCHEMES = [
    "rpv.baselines.hmac_pepper:HmacPepper",
    "rpv.baselines.aes_pepper:AesPepper",
    "rpv.baselines.nested:NestedUE",
    "rpv.lattice.lweue:LWEUE",
    "rpv.candidates.epoch_slots:EpochSlots",
    "rpv.candidates.rcv:RecomputeVerifier",
    "rpv.candidates.mrcv:ModuleRCV",
]


def _load(path: str):
    mod_name, cls_name = path.split(":")
    try:
        mod = importlib.import_module(mod_name)
    except ModuleNotFoundError as e:
        if e.name and mod_name.startswith(e.name):
            pytest.skip(f"{mod_name} not built yet")
        raise
    return getattr(mod, cls_name)()


@pytest.fixture(params=SCHEMES)
def scheme(request) -> VerifierScheme:
    s = _load(request.param)
    assert isinstance(s, VerifierScheme)
    return s


def _x() -> bytes:
    return os.urandom(X_LEN)


def _rotate(s, old, new, records):
    hdrs = [s.header(r) for r in records]
    toks = s.tokens(old, new, hdrs)
    assert len(toks) == len(records)
    if s.info.ciphertext_independent:
        assert all(h == b"" for h in hdrs)
        assert len(set(toks)) == 1
    return [s.apply(t, r) for t, r in zip(toks, records)]


def test_roundtrip(scheme):
    k = scheme.keygen()
    x = _x()
    r = scheme.protect(k, b"alice", x)
    assert scheme.verify(k, b"alice", x, r)
    assert not scheme.verify(k, b"alice", _x(), r)


def test_record_bound_to_user(scheme):
    k = scheme.keygen()
    x = _x()
    r = scheme.protect(k, b"alice", x)
    assert not scheme.verify(k, b"mallory", x, r)


def test_wrong_key_rejects(scheme):
    k1, k2 = scheme.keygen(), scheme.keygen()
    x = _x()
    r = scheme.protect(k1, b"alice", x)
    assert not scheme.verify(k2, b"alice", x, r)


@pytest.mark.parametrize("rounds", [1, 5])
def test_rotation(scheme, rounds):
    keys = [scheme.keygen()]
    users = [(f"user{i}".encode(), _x()) for i in range(4)]
    try:
        records = [scheme.protect(keys[0], u, x) for u, x in users]
        for _ in range(rounds):
            keys.append(scheme.keygen())
            records = _rotate(scheme, keys[-2], keys[-1], records)
    except RotationNotSupported:
        pytest.skip(f"{scheme.info.name} cannot rotate")
    for (u, x), r in zip(users, records):
        assert scheme.verify(keys[-1], u, x, r)
        assert not scheme.verify(keys[-1], u, _x(), r)
        for old in keys[:-1]:
            assert not scheme.verify(old, u, x, r)


def test_tamper_rejected_if_integrity_claimed(scheme):
    if not scheme.info.integrity:
        pytest.skip("scheme does not claim integrity")
    k = scheme.keygen()
    x = _x()
    r = scheme.protect(k, b"alice", x)
    positions = sorted(set([0, len(r) - 1] + [int.from_bytes(os.urandom(4), "big") % len(r) for _ in range(30)]))
    for p in positions:
        bad = bytearray(r)
        bad[p] ^= 1 << (p % 8)
        assert not scheme.verify(k, b"alice", x, bytes(bad)), f"bit flip at byte {p} accepted"
    assert not scheme.verify(k, b"alice", x, r[:-1])
    assert not scheme.verify(k, b"alice", x, r + b"\x00")


def test_verify_malformed_inputs_return_false_never_raise(scheme):
    k = scheme.keygen()
    x = _x()
    r = scheme.protect(k, b"alice", x)
    assert scheme.verify(k, b"alice", x, r)
    for bad_record in (None, 123, {}, r[:-1]):
        assert scheme.verify(k, b"alice", x, bad_record) is False
    for bad_uid in (None, 123):
        assert scheme.verify(k, bad_uid, x, r) is False
    for bad_x in (None, b"short"):
        assert scheme.verify(k, b"alice", bad_x, r) is False
    assert scheme.verify(None, b"alice", x, r) is False
