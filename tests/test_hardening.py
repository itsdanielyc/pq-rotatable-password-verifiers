"""OnionPHE tests: one test per row of the property table in research/04 section 3."""

from __future__ import annotations

import copy

from rpv.hashing import TEST_ONLY, argon2id_hash
from rpv.hardening.onion import (
    OBLIVIOUS,
    OnionProtocol,
    combined_mask,
    mask_g,
)

ALICE = b"alice"
BOB = b"bob"
PW1 = b"correct horse battery staple"
PW2 = b"Tr0ub4dor&3-new-password"
WRONG1 = b"hunter2"
WRONG2 = b"letmein"
DICTIONARY = [WRONG1, WRONG2, PW1]


def _system(max_failures: int = 5) -> OnionProtocol:
    return OnionProtocol(
        argon_params=TEST_ONLY, max_consecutive_failures=max_failures
    )


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def _offline_crack(stolen_s, stolen_r, uid: bytes, dictionary, *, s_epoch: int):
    """Offline attacker holding copies of both parties' states.

    Verifies a guess pw' iff Rec XOR h(pw') equals M_{c,s_epoch}(uid, v),
    which needs k_R (for y), k_S (for h) and Z_c..Z_{s_epoch}. If the stolen
    R copy ends before s_epoch those masks cannot be computed, so no guess
    can be verified and this returns None.
    """
    record = stolen_s.records[uid]
    if stolen_r.epoch < s_epoch:
        return None
    expected = combined_mask(stolen_r.epoch_keys, record.c, s_epoch, uid, record.v)
    for guess in dictionary:
        x = argon2id_hash(guess, record.salt, stolen_s.argon_params)
        y = stolen_r.evaluate_poprf(uid, x)
        h = stolen_s.compute_h(uid, x, y)
        if _xor(record.rec, h) == expected:
            return guess
    return None


def _offline_crack_s_only(stolen_s, uid: bytes, dictionary, *, assumed_y: bytes):
    """Attacker holding only S's state: no k_R (so y is unknowable) and no
    Z_t (so the mask is unknowable). The zero targets below are arbitrary
    stand-ins for both unknowns; no guess, right or wrong, can match them.
    """
    record = stolen_s.records[uid]
    for guess in dictionary:
        x = argon2id_hash(guess, record.salt, stolen_s.argon_params)
        h = stolen_s.compute_h(uid, x, assumed_y)
        if _xor(record.rec, h) == b"\x00" * 32:
            return guess
    return None


# 1. Correctness -----------------------------------------------------------------


def test_1_correctness_register_login_rotations_and_password_change():
    proto = _system(max_failures=10)
    proto.register(ALICE, PW1)

    assert proto.login(ALICE, PW1)
    assert not proto.login(ALICE, WRONG1)
    assert proto.login(ALICE, PW1)  # success resets the failure counter

    for expected_epoch in range(1, 6):
        assert proto.rotate() == expected_epoch
        assert proto.login(ALICE, PW1)
        assert not proto.login(ALICE, WRONG2)
        assert proto.login(ALICE, PW1)

    proto.change_password(ALICE, PW2)
    assert proto.login(ALICE, PW2)
    assert not proto.login(ALICE, PW1)
    assert proto.login(ALICE, PW2)


# 2. Throttling -------------------------------------------------------------------


def test_2_throttling_locks_after_n_failures_and_counts_every_query():
    proto = _system(max_failures=3)
    proto.register(ALICE, PW1)
    poprf_before = proto.rate_limiter.poprf_evaluations
    checks_before = proto.rate_limiter.login_checks

    for i in range(1, 4):
        assert not proto.login(ALICE, WRONG1)
        # Every guess costs exactly one POPRF evaluation and one login check.
        assert proto.rate_limiter.poprf_evaluations == poprf_before + i
        assert proto.rate_limiter.login_checks == checks_before + i

    assert proto.rate_limiter.users[ALICE].failures == 3
    assert proto.rate_limiter.is_locked(ALICE)
    assert not proto.login(ALICE, PW1)  # locked: even the right password fails

    # A success before the limit resets the counter.
    proto2 = _system(max_failures=3)
    proto2.register(ALICE, PW1)
    assert not proto2.login(ALICE, WRONG1)
    assert not proto2.login(ALICE, WRONG2)
    assert proto2.login(ALICE, PW1)
    assert proto2.rate_limiter.users[ALICE].failures == 0
    assert not proto2.login(ALICE, WRONG1)
    assert proto2.login(ALICE, PW1)


# 3. Integrity --------------------------------------------------------------------


def test_3_integrity_tampering_rec_c_v_or_copying_a_record_fails():
    proto = _system(max_failures=20)
    proto.register(ALICE, PW1)
    proto.register(BOB, PW2)
    proto.rotate()  # epoch 1, so c can be tampered 0 -> 1 within range
    assert proto.login(ALICE, PW1)

    original_alice = copy.deepcopy(proto.server.records[ALICE])
    original_bob = copy.deepcopy(proto.server.records[BOB])

    # Any tampered byte of Rec.
    for index in (0, len(original_alice.rec) - 1):
        record = proto.server.records[ALICE]
        mutated = bytearray(record.rec)
        mutated[index] ^= 0x01
        record.rec = bytes(mutated)
        assert not proto.login(ALICE, PW1)
        proto.server.records[ALICE] = copy.deepcopy(original_alice)

    # Tampered creation epoch c.
    proto.server.records[ALICE].c = 1
    assert not proto.login(ALICE, PW1)
    proto.server.records[ALICE] = copy.deepcopy(original_alice)

    # Tampered version v.
    proto.server.records[ALICE].v += 1
    assert not proto.login(ALICE, PW1)
    proto.server.records[ALICE] = copy.deepcopy(original_alice)

    assert proto.login(ALICE, PW1)

    # Another user's record copied over Bob's slot.
    proto.server.records[BOB] = copy.deepcopy(original_alice)
    assert not proto.login(BOB, PW1)
    assert not proto.login(BOB, PW2)
    proto.server.records[BOB] = original_bob
    assert proto.login(BOB, PW2)


# 4. Rollback ---------------------------------------------------------------------


def test_4_rollback_old_record_fails_after_password_change_even_re_masked():
    proto = _system(max_failures=10)
    proto.register(ALICE, PW1)
    old_record = copy.deepcopy(proto.server.records[ALICE])

    # The attacker sees the rotation tokens sent to S and keeps them.
    tokens_seen: list[bytes] = []
    original_rotate = proto.rate_limiter.rotate

    def capturing_rotate():
        token = original_rotate()
        tokens_seen.append(token)
        return token

    proto.rate_limiter.rotate = capturing_rotate  # type: ignore[method-assign]

    proto.change_password(ALICE, PW2)  # version 1 -> 2, new salt and record
    proto.rotate()
    proto.rotate()
    assert len(tokens_seen) == 2
    current_record = copy.deepcopy(proto.server.records[ALICE])

    # Attacker restores the old record and applies every later token it saw,
    # so Rec is correctly re-masked to the current epoch — for version 1.
    restored = copy.deepcopy(old_record)
    for token in tokens_seen:
        restored.rec = _xor(restored.rec, mask_g(token, restored.uid, restored.v))
    proto.server.records[ALICE] = restored

    # R rejects it on the stale version, before any mask comparison.
    assert not proto.login(ALICE, PW1)

    proto.server.records[ALICE] = current_record
    assert proto.login(ALICE, PW2)


# 5. Hiding after S compromise ----------------------------------------------------


def test_5_hiding_after_s_compromise_every_guess_costs_an_r_query():
    assert OBLIVIOUS is False  # stand-in POPRF; see test 8 for its one leak
    proto = _system(max_failures=10)
    proto.register(ALICE, PW1)
    stolen_s = copy.deepcopy(proto.server)

    # The stolen copy has S's secrets (k_S, database) but no k_R and no Z_t.
    assert stolen_s.k_S == proto.server.k_S
    assert not hasattr(stolen_s, "k_R")
    assert not hasattr(stolen_s, "epoch_keys")

    # Without R the attacker cannot compute y (or the mask), so its offline
    # check identifies nothing — not even the correct password in the list.
    assert _offline_crack_s_only(stolen_s, ALICE, DICTIONARY, assumed_y=b"\x00" * 32) is None
    assert _offline_crack_s_only(stolen_s, ALICE, DICTIONARY, assumed_y=b"\xff" * 32) is None

    # The online path costs exactly one POPRF evaluation + one login check
    # per guess.
    poprf_before = proto.rate_limiter.poprf_evaluations
    checks_before = proto.rate_limiter.login_checks
    for guess, expected in ((WRONG1, False), (WRONG2, False), (PW1, True)):
        assert proto.login(ALICE, guess) is expected
        poprf_before += 1
        checks_before += 1
        assert proto.rate_limiter.poprf_evaluations == poprf_before
        assert proto.rate_limiter.login_checks == checks_before


# 6. Healing after R compromise ---------------------------------------------------


def test_6_healing_after_r_compromise_old_r_plus_new_s_cannot_crack():
    proto = _system(max_failures=10)
    proto.register(ALICE, PW1)
    e0 = proto.rate_limiter.epoch
    stolen_r_old = copy.deepcopy(proto.rate_limiter)
    stolen_s_old = copy.deepcopy(proto.server)

    proto.rotate()
    proto.rotate()
    e1 = proto.rate_limiter.epoch
    assert (e0, e1) == (0, 2)
    stolen_s_new = copy.deepcopy(proto.server)  # tokens were deleted by S
    for z_t in proto.rate_limiter.epoch_keys:
        assert all(z_t not in stored for stored in _stored_bytes(stolen_s_new))

    # Contrast: both parties stolen at the same epoch e0 is a trivial win.
    assert _offline_crack(stolen_s_old, stolen_r_old, ALICE, DICTIONARY, s_epoch=e0) == PW1

    # Old R (keys up to e0) + new S (epoch e1): the current mask needs
    # Z_{e0+1} and Z_{e0+2}, which S deleted and old R never had.
    assert _offline_crack(stolen_s_new, stolen_r_old, ALICE, DICTIONARY, s_epoch=e1) is None

    # Concretely, even the correct guess's candidate mask matches none of
    # the masks the old R state can compute.
    record = stolen_s_new.records[ALICE]
    x = argon2id_hash(PW1, record.salt, stolen_s_new.argon_params)
    y = stolen_r_old.evaluate_poprf(ALICE, x)  # k_R never rotates
    candidate = _xor(record.rec, stolen_s_new.compute_h(ALICE, x, y))
    partial_mask = combined_mask(stolen_r_old.epoch_keys, record.c, e0, ALICE, record.v)
    assert candidate != partial_mask


# 7. Documented failure: no healing in the S-then-R direction --------------------


def test_KNOWN_FAILURE_documented_limitation_s_then_r_compromise_offline_cracking_succeeds():
    """KNOWN LIMITATION (research/04 section 3): OnionPHE does not heal when
    S is compromised first and R later, because R keeps every Z_t. This test
    asserts the attack succeeds; a future change claiming healing here must
    update this test deliberately.
    """
    proto = _system(max_failures=10)
    proto.register(ALICE, PW1)
    e0 = proto.rate_limiter.epoch
    stolen_s_old = copy.deepcopy(proto.server)

    proto.rotate()
    proto.rotate()
    stolen_r_new = copy.deepcopy(proto.rate_limiter)  # holds Z_0..Z_2

    # R's later state still contains Z_c..Z_e0, so the stolen e0 database
    # unmasks offline: dictionary cracking finds the correct password.
    assert _offline_crack(stolen_s_old, stolen_r_new, ALICE, DICTIONARY, s_epoch=e0) == PW1
    assert _offline_crack(stolen_s_old, stolen_r_new, ALICE, [WRONG1, WRONG2], s_epoch=e0) is None


# 8. R never sees x or the password (except the stand-in's evaluate) -------------


class _RecordingRateLimiter:
    """Proxy recording every argument R receives, delegating to the real R."""

    def __init__(self, inner):
        self._inner = inner
        self.calls: list[tuple[str, tuple]] = []

    def evaluate_poprf(self, uid, x):
        self.calls.append(("evaluate_poprf", (uid, x)))
        return self._inner.evaluate_poprf(uid, x)

    def begin_registration(self, uid):
        self.calls.append(("begin_registration", (uid,)))
        return self._inner.begin_registration(uid)

    def check_login(self, uid, c, v, t):
        self.calls.append(("check_login", (uid, c, v, t)))
        return self._inner.check_login(uid, c, v, t)

    def rotate(self):
        self.calls.append(("rotate", ()))
        return self._inner.rotate()

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _stored_bytes(obj, _seen=None):
    if _seen is None:
        _seen = set()
    if id(obj) in _seen:
        return []
    _seen.add(id(obj))
    if isinstance(obj, (bytes, bytearray)):
        return [bytes(obj)]
    if isinstance(obj, dict):
        out: list[bytes] = []
        for key, value in obj.items():
            out += _stored_bytes(key, _seen)
            out += _stored_bytes(value, _seen)
        return out
    if isinstance(obj, (list, tuple, set, frozenset)):
        out = []
        for item in obj:
            out += _stored_bytes(item, _seen)
        return out
    if hasattr(obj, "__dict__"):
        return _stored_bytes(vars(obj), _seen)
    return []


def test_8_rate_limiter_never_sees_password_and_x_only_in_poprf_stand_in():
    assert OBLIVIOUS is False
    proto = _system()
    real_r = proto.rate_limiter
    proxy = _RecordingRateLimiter(real_r)
    proto.rate_limiter = proxy

    proto.register(ALICE, PW1)
    assert not proto.login(ALICE, WRONG1)
    assert proto.login(ALICE, PW1)
    proto.rotate()

    record = proto.server.records[ALICE]
    x_correct = argon2id_hash(PW1, record.salt, TEST_ONLY)

    saw_x_in_evaluate = False
    for name, args in proxy.calls:
        for arg in args:
            if not isinstance(arg, (bytes, bytearray)):
                continue
            assert PW1 not in bytes(arg)  # the password never reaches R
            if name == "evaluate_poprf" and bytes(arg) == x_correct:
                saw_x_in_evaluate = True
            if name != "evaluate_poprf":
                assert x_correct not in bytes(arg)
    # The one unavoidable leak of the NON-OBLIVIOUS stand-in: evaluate()
    # receives x in the clear. A real PQ POPRF (LeOPaRd/Pool) removes it —
    # x would be blinded before R sees anything. The password itself never
    # appears, not even here.
    assert saw_x_in_evaluate

    # Nothing R stored contains x or the password either (the POPRF server
    # object holds only its key).
    assert set(vars(real_r.poprf)) == {"_key"}
    for stored in _stored_bytes(real_r):
        assert PW1 not in stored
        assert x_correct not in stored
