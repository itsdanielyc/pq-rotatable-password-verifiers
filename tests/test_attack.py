"""Tests for the LWEUE login-oracle attack (rpv.attacks.login_oracle).

Reduced n (64) keeps the suite fast; the attack itself is generic in
(n, q, t) from the public parameters.
"""

from __future__ import annotations

import hashlib
import importlib
import math

import numpy as np
import pytest

from rpv.attacks.login_oracle import check_no_signal, recover_secret, run_demo
from rpv.lattice.lweue import LWEUE

N = 64
SLACK = 16


def _login_bound(n: int, q: int) -> int:
    return n * math.ceil(math.log2(q)) + SLACK


@pytest.fixture(scope="module")
def demo():
    return run_demo(n=N, seed=12345, rotations=0, n_victims=3, dictionary_size=1000)


@pytest.fixture(scope="module")
def demo_rotated():
    return run_demo(n=N, seed=54321, rotations=1, n_victims=3, dictionary_size=1000)


def test_attack_recovers_exact_secret(demo):
    # True key is compared only here, in the test, after the attack returned.
    assert demo.equations == N
    assert np.array_equal(demo.recovered_s, demo.true_s)


def test_victims_cracked_with_recovered_key(demo):
    assert demo.cracked == demo.expected
    assert len(demo.cracked) == 3


def test_logins_reported_and_bounded(demo):
    assert demo.logins > 0
    assert demo.logins < _login_bound(demo.n, demo.q)


def test_attack_works_after_one_rotation(demo_rotated):
    assert np.array_equal(demo_rotated.recovered_s, demo_rotated.true_s)
    assert demo_rotated.cracked == demo_rotated.expected
    assert 0 < demo_rotated.logins < _login_bound(demo_rotated.n, demo_rotated.q)


def test_direct_oracle_only_recovery():
    # recover_secret gets only params, own record/uid/x and the oracle;
    # the true key object stays in this test until after it returns.
    scheme = LWEUE(n=32, seed=99)
    key = scheme.keygen()
    uid = b"mallory"
    x = hashlib.sha256(b"mallory-x").digest()
    record = scheme.protect(key, uid, x)
    result = recover_secret(
        scheme.params, [record], uid, x,
        lambda rec: scheme.verify(key, uid, x, rec),
    )
    assert result.equations == 32
    assert np.array_equal(result.s, key.s)
    assert 0 < result.logins < _login_bound(32, scheme.params.q)


def test_no_signal_zero_for_integrity_schemes_present():
    checked = []
    for path in ("rpv.candidates.rcv:RecomputeVerifier", "rpv.candidates.epoch_slots:EpochSlots"):
        mod_name, cls_name = path.split(":")
        try:
            mod = importlib.import_module(mod_name)
        except (ModuleNotFoundError, ImportError):
            continue
        scheme = getattr(mod, cls_name)()
        if not scheme.info.integrity:
            continue
        result = check_no_signal(scheme, max_positions=24)
        assert result.tried > 0
        assert result.accepted == 0, f"{scheme.info.name}: {result.accepted} perturbations accepted"
        checked.append(scheme.info.name)
    if not checked:
        pytest.skip("no integrity-claiming candidate scheme present")
