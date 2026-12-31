"""Tests for rpv.lattice.lweue.LWEUE (Jiang ASIACRYPT 2020, Figs. 19-20)."""

from __future__ import annotations

import hashlib
import math
import os

import numpy as np
import pytest

from rpv.lattice.lweue import LWEUE, LWEUEKey, LWEUEParams, _mul_mod

UPDATES = 10
RECORDS_10 = 200


def _x() -> bytes:
    return os.urandom(32)


def _rotate(scheme, old, new, records):
    toks = scheme.tokens(old, new, [scheme.header(r) for r in records])
    assert len(set(toks)) == 1  # ciphertext-independent: one shared token
    return [scheme.apply(toks[0], r) for r in records]


def test_correctness_after_10_updates_200_records():
    scheme = LWEUE()
    keys = [scheme.keygen()]
    users = [(f"user{i}".encode(), _x()) for i in range(RECORDS_10)]
    records = [scheme.protect(keys[0], u, x) for u, x in users]
    for _ in range(UPDATES):
        keys.append(scheme.keygen())
        records = _rotate(scheme, keys[-2], keys[-1], records)
    failures = [(u, scheme.decrypt_bits(keys[-1], r))
                for (u, x), r in zip(users, records)
                if not scheme.verify(keys[-1], u, x, r)]
    assert failures == [], f"{len(failures)} decryption failures after {UPDATES} updates"


def test_measured_noise_below_bound():
    scheme = LWEUE()
    keys = [scheme.keygen()]
    users = [(f"noise{i}".encode(), _x()) for i in range(6)]
    records = [scheme.protect(keys[0], u, x) for u, x in users]
    done = 0
    for target in (0, 1, 5, 10):
        while done < target:
            keys.append(scheme.keygen())
            records = _rotate(scheme, keys[-2], keys[-1], records)
            done += 1
        bound = scheme.params.noise_bound(target)
        worst = 0
        for (u, x), r in zip(users, records):
            expected = hashlib.sha256(len(u).to_bytes(8, "big") + u + x).digest()
            err = scheme.decryption_error(keys[-1], r, expected)
            worst = max(worst, int(abs(err).max()))
        print(f"updates={target}: max |noise| observed={worst} bound={bound} "
              f"(sigma={scheme.params.noise_sigma(target):.3g})")
        assert worst < bound


def test_token_works_for_every_record():
    scheme = LWEUE()
    k_old, k_new = scheme.keygen(), scheme.keygen()
    users = [(f"u{i}".encode(), _x()) for i in range(5)]
    records = [scheme.protect(k_old, u, x) for u, x in users]
    assert all(scheme.header(r) == b"" for r in records)
    toks = scheme.tokens(k_old, k_new, [b""] * len(records))
    assert len(set(toks)) == 1
    for (u, x), r in zip(users, records):
        assert scheme.verify(k_new, u, x, scheme.apply(toks[0], r))
        # also: the same token applied twice more (chained epochs) still works
    k3 = scheme.keygen()
    tok2 = scheme.tokens(k_new, k3, [b""] * len(records))[0]
    for (u, x), r in zip(users, records):
        r2 = scheme.apply(tok2, scheme.apply(toks[0], r))
        assert scheme.verify(k3, u, x, r2)


def test_update_moves_record_to_new_key_only():
    scheme = LWEUE()
    key_a, key_b = scheme.keygen(), scheme.keygen()  # chained epochs 0, 1
    x = _x()
    record = scheme.protect(key_a, b"alice", x)
    assert scheme.verify(key_a, b"alice", x, record)
    assert not scheme.verify(key_b, b"alice", x, record)
    token = scheme.tokens(key_a, key_b, [scheme.header(record)])[0]
    updated = scheme.apply(token, record)
    assert scheme.verify(key_b, b"alice", x, updated)
    assert not scheme.verify(key_a, b"alice", x, updated)
    assert scheme.decrypt_bits(key_b, updated) == scheme.decrypt_bits(key_a, record)


def test_token_is_bidirectional():
    # Fig. 20 TG is symmetric in the two keys: TG(new, old) undoes the update.
    scheme = LWEUE()
    key_a, key_b = scheme.keygen(), scheme.keygen()
    x = _x()
    record = scheme.protect(key_a, b"alice", x)
    fwd = scheme.tokens(key_a, key_b, [b""])[0]
    back = scheme.tokens(key_b, key_a, [b""])[0]
    restored = scheme.apply(back, scheme.apply(fwd, record))
    assert scheme.verify(key_a, b"alice", x, restored)


def test_decrypt_bits_is_sha256_binding():
    scheme = LWEUE()
    key = scheme.keygen()
    x = _x()
    record = scheme.protect(key, b"alice", x)
    expect = hashlib.sha256(len(b"alice").to_bytes(8, "big") + b"alice" + x).digest()
    assert scheme.decrypt_bits(key, record) == expect
    assert len(record) == scheme.params.record_size == 1_049_600
    token = scheme.tokens(key, scheme.keygen(), [b""])[0]
    assert len(token) == scheme.params.token_size == 22_884


def test_params_meet_stated_design():
    p = LWEUE().params
    assert p.noise_bound(p.max_updates) < p.q // 8
    margin = (p.q / 8) / p.noise_sigma(p.max_updates)
    print(f"default params: m={p.m} kappa at {p.max_updates} updates = {margin:.1f}")
    assert margin >= 12.0


def test_malformed_inputs():
    scheme = LWEUE()
    key = scheme.keygen()
    x = _x()
    record = scheme.protect(key, b"alice", x)
    assert not scheme.verify(key, b"alice", x, record[:-1])
    with pytest.raises(ValueError):
        scheme.decrypt_bits(key, record[:-1])
    with pytest.raises(ValueError):
        scheme.apply(b"short", record)
    with pytest.raises(ValueError):
        scheme.protect(key, b"alice", b"too short")
    with pytest.raises(ValueError):
        LWEUE(q=4294967295)  # even, and 2^32-1 is not prime either
    with pytest.raises(ValueError):
        LWEUE(m=100)  # violates Jiang's entropy condition at default n, q, B
    # verify() never raises on bad x/uid/key; protect() keeps raising.
    assert not scheme.verify(key, b"alice", b"too short", record)
    assert not scheme.verify(key, "alice", x, record)  # type: ignore[arg-type]
    assert not scheme.verify(object(), b"alice", x, record)  # type: ignore[arg-type]
    bad_shape = LWEUEKey(s=np.zeros(3, dtype=np.int64), p=np.zeros(3, dtype=np.int64))
    with pytest.raises((TypeError, ValueError)):
        scheme.protect(bad_shape, b"alice", x)
    assert not scheme.verify(bad_shape, b"alice", x, record)
    bad_range_s = key.s.copy()
    bad_range_s[0] = scheme.params.q
    bad_range = LWEUEKey(s=bad_range_s, p=key.p.copy(), epoch=key.epoch)
    with pytest.raises(ValueError):
        scheme.protect(bad_range, b"alice", x)
    assert not scheme.verify(bad_range, b"alice", x, record)
    # _mul_mod checks inner dimensions even for all-zero operands.
    with pytest.raises(ValueError):
        _mul_mod(np.zeros((2, 3)), np.zeros((4, 5)), scheme.params.q)


def _centred_residual(scheme, s, p) -> np.ndarray:
    """p - A.s centred into (-q/2, q/2], via exact object arithmetic."""
    q = scheme.params.q
    resid = (p.astype(object) - (scheme.A.astype(object) @ s.astype(object)) % q) % q
    resid = np.where(resid > q // 2, resid - q, resid)
    return resid.astype(np.float64)


def test_key_chaining_noise_grows_and_differences_are_fresh():
    # (a) Chained keys: err_e has sigma sqrt(e+1)*sigma_pub, and each
    # consecutive-key difference is a fresh pair with sigma_pub noise.
    # Independent per-epoch keys would keep err_e at sigma_pub (no growth)
    # and give difference noise sqrt(2)*sigma_pub.
    scheme = LWEUE(n=16, sigma_pub=512.0, max_updates=8, seed=1234)
    keys = [scheme.keygen() for _ in range(9)]  # epochs 0..8
    rms = []
    for e, key in enumerate(keys):
        err = _centred_residual(scheme, key.s, key.p)
        rms_e = float(np.sqrt(np.mean(err**2)))
        rms.append(rms_e)
        predicted = math.sqrt(e + 1) * scheme.params.sigma_pub
        assert 0.65 <= rms_e / predicted <= 1.45, f"epoch {e}: rms={rms_e:.3g} predicted={predicted:.3g}"
    assert rms[-1] > 2.0 * rms[0]
    diff_sq = []
    for prev, cur in zip(keys, keys[1:]):
        q = scheme.params.q
        ds = (cur.s - prev.s) % q
        dp = (cur.p - prev.p) % q
        diff_sq.append(_centred_residual(scheme, ds, dp))
    diff_rms = float(np.sqrt(np.mean(np.concatenate(diff_sq) ** 2)))
    assert 0.8 <= diff_rms / scheme.params.sigma_pub <= 1.25


def test_noise_sigma_closed_form():
    # (b) noise_sigma must match the docstring variance formula, including
    # the (start_epoch + i + 1) factor on the public-key term.
    params = LWEUEParams(n=16, m=200, sigma_pub=100.0, sigma_ct=10.0, r_bound=4)
    var_r = 4 * 5 / 3.0  # B(B+1)/3, recomputed independently
    for updates, start_epoch in [(0, 0), (0, 5), (1, 0), (3, 7), (10, 0), (10, 54)]:
        var = sum(
            (start_epoch + i + 1) * params.m * params.sigma_pub**2 * var_r
            + params.sigma_ct**2
            for i in range(updates + 1)
        )
        assert params.noise_sigma(updates, start_epoch) == pytest.approx(
            math.sqrt(var), rel=1e-12
        )


def test_decryption_interval_boundaries():
    # (c) With C1 = 0 the raw value is c2 itself, so c2 at distance
    # b = floor((q-1)/8) from a centre decrypts and b+1 fails, where b is
    # the largest offset with 8*b < q.
    scheme = LWEUE(n=8, seed=7)
    key = scheme.keygen()
    prm = scheme.params
    q = prm.q
    offset = (q - 1) // 2
    b = (q - 1) // 8
    assert b * 8 < q <= (b + 1) * 8

    def record(v: int) -> bytes:
        c1 = np.zeros((prm.n, prm.t), dtype=np.int64)
        c2 = np.full(prm.t, v, dtype=np.int64)
        return c1.astype("<u4").tobytes() + c2.astype("<u4").tobytes()

    zeros, ones = b"\x00" * (prm.t // 8), b"\xff" * (prm.t // 8)
    for v, expected in [
        (b, zeros),
        (b + 1, None),
        (q - b, zeros),
        (q - b - 1, None),
        (offset - b, ones),
        (offset - b - 1, None),
        (offset + b, ones),
        (offset + b + 1, None),
    ]:
        if expected is None:
            with pytest.raises(ValueError):
                scheme.decrypt_bits(key, record(v))
        else:
            assert scheme.decrypt_bits(key, record(v)) == expected


def test_ciphertext_error_present_at_epoch0():
    # (d) Empirical epoch-0 decryption-error std must include e':
    # predicted sigma is params.noise_sigma(0, 0); without e' it would be
    # sqrt(sigma^2 - sigma_ct^2), roughly half as large here.
    scheme = LWEUE(n=16, sigma_pub=32.0, sigma_ct=20000.0, max_updates=10, seed=99)
    key = scheme.keygen()
    assert key.epoch == 0
    chunks = []
    for i in range(200):
        uid = f"d{i}".encode()
        x = hashlib.sha256(f"x{i}".encode()).digest()
        record = scheme.protect(key, uid, x)
        expected = hashlib.sha256(len(uid).to_bytes(8, "big") + uid + x).digest()
        chunks.append(scheme.decryption_error(key, record, expected))
    emp_std = float(np.concatenate(chunks).std(ddof=1))
    predicted = scheme.params.noise_sigma(0, 0)
    without_ct = math.sqrt(predicted**2 - scheme.params.sigma_ct**2)
    print(f"epoch0: empirical={emp_std:.3g} predicted={predicted:.3g} without_e={without_ct:.3g}")
    assert emp_std == pytest.approx(predicted, rel=0.07)
    assert emp_std > 1.4 * without_ct


def test_verify_returns_false_for_mapping_and_other_non_bytes_records():
    from collections import OrderedDict

    scheme = LWEUE(n=16, seed=3)
    key = scheme.keygen()
    x = bytes(32)
    for bad in ({}, OrderedDict(), [], None, 3, "record"):
        assert scheme.verify(key, b"alice", x, bad) is False
