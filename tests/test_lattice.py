"""Tests for rpv.lattice.lweue.LWEUE (Jiang ASIACRYPT 2020, Figs. 19-20)."""

from __future__ import annotations

import hashlib
import os

import pytest

from rpv.lattice.lweue import LWEUE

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
