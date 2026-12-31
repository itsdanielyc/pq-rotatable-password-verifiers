"""OnionPHE tests: one test per row of the property table in research/04 section 3."""

from __future__ import annotations

import copy
import hashlib

import pytest

from rpv.hashing import TEST_ONLY, argon2id_hash
from rpv.hardening.gc_poprf import GcPoprfClient, reference_y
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


def _fresh_msg1(uid: bytes, x: bytes) -> bytes:
    _, msg1 = GcPoprfClient().request(uid, x)
    return msg1


def _y_via_registration(rate_limiter, uid: bytes, x: bytes) -> bytes:
    """Run the oblivious POPRF through R's registration entry point."""
    client = GcPoprfClient()
    state, msg1 = client.request(uid, x)
    msg2 = rate_limiter.evaluate_poprf_for_registration(uid, msg1)
    return client.finish(state, msg2)


def _y_via_login(rate_limiter, uid: bytes, x: bytes) -> tuple[bytes, bytes]:
    """Run the oblivious POPRF through R's login-session entry point."""
    client = GcPoprfClient()
    state, msg1 = client.request(uid, x)
    msg2, nonce = rate_limiter.evaluate_poprf(uid, msg1)
    return client.finish(state, msg2), nonce


def _offline_crack(stolen_s, stolen_r, uid: bytes, dictionary, *, s_epoch: int):
    """Offline attacker holding copies of both parties' states.

    Verifies a guess pw' iff Rec XOR h(pw') equals M_{c,s_epoch}(uid, v),
    which needs k_R (for y), k_S (for h) and Z_c..Z_{s_epoch}. If the stolen
    R copy ends before s_epoch those masks cannot be computed, so no guess
    can be verified and this returns None.

    The stolen R copy is used offline, so y is computed from its stolen
    POPRF key ``k_R`` directly (``reference_y``: owning k_R makes the AES
    evaluation available offline), bypassing the throttled entry points
    on the live R.
    """
    record = stolen_s.records[uid]
    if stolen_r.epoch < s_epoch:
        return None
    expected = combined_mask(stolen_r.epoch_keys, record.c, s_epoch, uid, record.v)
    for guess in dictionary:
        x = argon2id_hash(guess, record.salt, stolen_s.argon_params)
        y = reference_y(stolen_r.k_R, uid, x)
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

    # Tampered version v (now a random 16-byte value, so flip a byte).
    record = proto.server.records[ALICE]
    record.v = bytes([record.v[0] ^ 0x01]) + record.v[1:]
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

    proto.change_password(ALICE, PW2)  # new random version, new salt and record
    proto.rotate()
    proto.rotate()
    assert len(tokens_seen) == 2
    current_record = copy.deepcopy(proto.server.records[ALICE])

    # Attacker restores the old record and applies every later token it saw,
    # so Rec is correctly re-masked to the current epoch — for the old version.
    restored = copy.deepcopy(old_record)
    for token in tokens_seen:
        restored.rec = _xor(restored.rec, mask_g(token, restored.uid, restored.v))
    proto.server.records[ALICE] = restored

    # R rejects it on the stale version, before any mask comparison.
    assert not proto.login(ALICE, PW1)

    proto.server.records[ALICE] = current_record
    assert proto.login(ALICE, PW2)


def _capture_rotation_tokens(proto):
    """Attacker at S sees every rotation token sent to it; return the list."""
    tokens_seen: list[bytes] = []
    original_rotate = proto.rate_limiter.rotate

    def capturing_rotate():
        token = original_rotate()
        tokens_seen.append(token)
        return token

    proto.rate_limiter.rotate = capturing_rotate  # type: ignore[method-assign]
    return tokens_seen


def test_4a_combined_rollback_re_masked_and_v_rewritten_still_fails():
    """Rollback even when the attacker also rewrites v to the current version.

    The restored record is re-masked with every observed token (for the old
    version, as S would have rotated it) and its v field is rewritten to
    the current version, so R's version check passes. Login with the old
    password must still fail, because the mask binds v: Rec XOR h_old is
    the old-version mask, not M(uid, current_v). Under a mutation where
    the mask ignores v this login would succeed.
    """
    proto = _system(max_failures=10)
    proto.register(ALICE, PW1)
    old_record = copy.deepcopy(proto.server.records[ALICE])
    tokens_seen = _capture_rotation_tokens(proto)

    proto.change_password(ALICE, PW2)  # fresh random version
    proto.rotate()
    proto.rotate()
    assert len(tokens_seen) == 2
    current_record = copy.deepcopy(proto.server.records[ALICE])

    restored = copy.deepcopy(old_record)
    for token in tokens_seen:
        restored.rec = _xor(restored.rec, mask_g(token, restored.uid, restored.v))
    restored.v = current_record.v  # pass R's version check
    proto.server.records[ALICE] = restored

    assert not proto.login(ALICE, PW1)

    proto.server.records[ALICE] = current_record
    assert proto.login(ALICE, PW2)


def test_4b_server_keeps_no_usable_rotation_material():
    """After rotations, S's entire object graph holds no Z_t and no increment.

    Walks every attribute of the WebServer recursively (dicts, lists,
    tuples, bytes) and asserts no stored bytes value equals any epoch key
    Z_t or any mask increment G(Z_t, uid||v) for any user. Under a mutation
    where S caches derived increments in apply_rotation_token, those cached
    bytes are found here.
    """
    proto = _system(max_failures=10)
    proto.register(ALICE, PW1)
    proto.register(BOB, PW2)
    for _ in range(3):
        proto.rotate()

    stored = set(_stored_bytes(proto.server))
    # Sanity: the walk really reaches S's state, so the check is not vacuous.
    assert proto.server.k_S in stored
    for record in proto.server.records.values():
        assert record.rec in stored

    forbidden: set[bytes] = set()
    for z_t in proto.rate_limiter.epoch_keys:
        forbidden.add(z_t)
        for uid, record in proto.server.records.items():
            forbidden.add(mask_g(z_t, uid, record.v))
    assert stored.isdisjoint(forbidden)


def test_4c_poprf_itself_throttles_and_evaluate_alone_locks():
    """Throttling lives at the POPRF: locked uids are refused there, and
    opening N login sessions via evaluate_poprf alone locks the user."""
    proto = _system(max_failures=3)
    proto.register(ALICE, PW1)
    for _ in range(3):
        assert not proto.login(ALICE, WRONG1)
    assert proto.rate_limiter.is_locked(ALICE)
    with pytest.raises(PermissionError):
        proto.rate_limiter.evaluate_poprf(ALICE, _fresh_msg1(ALICE, b"x" * 32))

    proto2 = _system(max_failures=3)
    proto2.register(ALICE, PW1)
    for i in range(3):
        y, nonce = _y_via_login(
            proto2.rate_limiter, ALICE, f"guess-{i}".encode()
        )
        assert len(y) == 32
        assert len(nonce) == 16
    assert proto2.rate_limiter.users[ALICE].failures == 3
    assert proto2.rate_limiter.is_locked(ALICE)
    with pytest.raises(PermissionError):
        proto2.rate_limiter.evaluate_poprf(
            ALICE, _fresh_msg1(ALICE, b"x" * 32)
        )
    assert not proto2.login(ALICE, PW1)  # locked at the POPRF, even for the right password


def test_4c2_registration_path_is_throttled_too():
    """A compromised server must not get unlimited y values through the
    registration POPRF, and re-registering must not reset the budget."""
    proto = _system(max_failures=3)
    proto.register(ALICE, PW1)
    r = proto.rate_limiter
    for i in range(3):
        _y_via_registration(r, ALICE, f"guess-{i}".encode())
        r.begin_registration(ALICE)  # must not reset the counter
    assert r.is_locked(ALICE)
    with pytest.raises(PermissionError):
        r.evaluate_poprf_for_registration(ALICE, _fresh_msg1(ALICE, b"x" * 32))
    with pytest.raises(PermissionError):
        r.evaluate_poprf(ALICE, _fresh_msg1(ALICE, b"x" * 32))


def test_4d_replayed_successful_tag_and_nonce_fail_and_do_not_reset():
    """A captured successful T with its nonce fails on reuse (nonces are
    single-use) and does not reset the failure counter; a nonce also
    expires when a new session opens."""
    proto = _system(max_failures=10)
    proto.register(ALICE, PW1)
    respond = proto.rate_limiter.evaluate_poprf

    t, c, v, nonce = proto.server.prepare_login(ALICE, PW1, respond)
    assert len(nonce) == 16
    assert proto.rate_limiter.check_login(ALICE, nonce, c, v, t)
    assert proto.rate_limiter.users[ALICE].failures == 0

    # Immediate reuse: the nonce was consumed by the successful check.
    assert not proto.rate_limiter.check_login(ALICE, nonce, c, v, t)
    assert proto.rate_limiter.users[ALICE].failures == 0

    # A fresh failure moves the counter; replay still fails and leaves it.
    assert not proto.login(ALICE, WRONG1)
    assert proto.rate_limiter.users[ALICE].failures == 1
    assert not proto.rate_limiter.check_login(ALICE, nonce, c, v, t)
    assert proto.rate_limiter.users[ALICE].failures == 1

    # A new session supersedes (expires) a still-pending nonce.
    t2, c2, v2, nonce2 = proto.server.prepare_login(ALICE, PW1, respond)
    _y_via_login(proto.rate_limiter, ALICE, b"another-guess")
    assert not proto.rate_limiter.check_login(ALICE, nonce2, c2, v2, t2)
    assert proto.rate_limiter.users[ALICE].failures == 3


def test_4e_out_of_range_c_and_wrong_length_rec_fail_without_raising():
    """Malformed records: c negative / beyond the current epoch and
    wrong-length Rec return False from login, never raise."""
    proto = _system(max_failures=20)
    proto.register(ALICE, PW1)
    proto.rotate()
    proto.rotate()
    original = copy.deepcopy(proto.server.records[ALICE])

    for bad_c in (-1, proto.rate_limiter.epoch + 1, 999):
        record = copy.deepcopy(original)
        record.c = bad_c
        proto.server.records[ALICE] = record
        assert not proto.login(ALICE, PW1)

    for bad_rec in (b"", b"short", b"\x00" * 31, b"\x00" * 33):
        record = copy.deepcopy(original)
        record.rec = bad_rec
        proto.server.records[ALICE] = record
        assert not proto.login(ALICE, PW1)

    proto.server.records[ALICE] = original
    assert proto.login(ALICE, PW1)


def test_4f_state_loss_and_reregistration_fail_closed_for_old_record():
    """If R's per-user state is lost and the user re-registers (fresh random
    version), a restored old record — old v, re-masked — no longer logs in."""
    proto = _system(max_failures=10)
    proto.register(ALICE, PW1)
    old_record = copy.deepcopy(proto.server.records[ALICE])
    tokens_seen = _capture_rotation_tokens(proto)
    proto.rotate()

    restored = copy.deepcopy(old_record)
    for token in tokens_seen:
        restored.rec = _xor(restored.rec, mask_g(token, restored.uid, restored.v))

    proto.rate_limiter.users.clear()  # R loses all per-user state
    proto.register(ALICE, PW1)  # same password, but a new random version/record
    current_record = copy.deepcopy(proto.server.records[ALICE])
    assert current_record.v != old_record.v
    assert proto.rate_limiter.users[ALICE].version == current_record.v

    proto.server.records[ALICE] = restored  # old v, re-masked to current epoch
    assert not proto.login(ALICE, PW1)

    proto.server.records[ALICE] = current_record
    assert proto.login(ALICE, PW1)


def test_4g_check_login_non_bytes_uid_returns_false_and_does_not_raise():
    """check_login returns False (never raises) for a non-bytes uid."""
    proto = _system(max_failures=10)
    proto.register(ALICE, PW1)
    r = proto.rate_limiter
    for bad_uid in (123, None, [ALICE]):
        assert r.check_login(bad_uid, b"\x00" * 16, 0, b"\x00" * 16, b"\x00" * 32) is False
    assert proto.login(ALICE, PW1)  # genuine login unaffected


# 5. Hiding after S compromise ----------------------------------------------------


def test_5_hiding_after_s_compromise_every_guess_costs_an_r_query():
    assert OBLIVIOUS is True  # garbled-circuit POPRF; see test 8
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


def test_5b_hiding_with_captured_mask_guess_still_costs_victim_budget():
    """Attacker with stolen S plus the victim's true current mask M still
    cannot verify any guess without spending one budget unit of the
    victim's uid per guess, and y is bound to both uid and x.

    Uses the real compute_h path against M (not a zero target): the
    correct guess verifies only with y for (victim uid, correct x);
    y for an attacker-owned uid, or y for a different guess, does not
    verify. Every y obtainable for the victim uid increments that uid's
    counter and locks after N, on both POPRF paths.
    """
    proto = _system(max_failures=6)
    proto.register(ALICE, PW1)
    proto.register(BOB, PW2)  # attacker-owned account
    r = proto.rate_limiter
    stolen_s = copy.deepcopy(proto.server)
    record = stolen_s.records[ALICE]
    true_mask = combined_mask(r.epoch_keys, record.c, r.epoch, ALICE, record.v)

    def verifies(guess: bytes, y: bytes) -> bool:
        x = argon2id_hash(guess, record.salt, stolen_s.argon_params)
        h = stolen_s.compute_h(ALICE, x, y)
        return _xor(record.rec, h) == true_mask

    x_correct = argon2id_hash(PW1, record.salt, stolen_s.argon_params)
    x_wrong = argon2id_hash(WRONG1, record.salt, stolen_s.argon_params)
    assert r.users[ALICE].failures == 0

    # Positive control: correct guess + its own y verifies; wrong guess not.
    y_correct = _y_via_registration(r, ALICE, x_correct)
    assert r.users[ALICE].failures == 1
    assert verifies(PW1, y_correct)
    assert not verifies(WRONG1, y_correct)

    # (b) y obtained under a different (attacker-owned) uid does not verify
    # the victim's record, and does not spend the victim's budget.
    y_bob = _y_via_registration(r, BOB, x_correct)
    assert r.users[BOB].failures == 1
    assert r.users[ALICE].failures == 1
    assert not verifies(PW1, y_bob)

    # (c) y for one guess does not verify a different guess.
    y_wrong = _y_via_registration(r, ALICE, x_wrong)
    assert r.users[ALICE].failures == 2
    assert not verifies(PW1, y_wrong)
    assert not verifies(WRONG1, y_wrong)

    # (a) The login-session POPRF path also spends one victim budget unit
    # per y, and both paths lock after N.
    y_login, _nonce = _y_via_login(r, ALICE, x_correct)
    assert r.users[ALICE].failures == 3
    assert verifies(PW1, y_login)
    while not r.is_locked(ALICE):
        _y_via_registration(r, ALICE, x_correct)
    assert r.users[ALICE].failures == r.max_consecutive_failures
    with pytest.raises(PermissionError):
        r.evaluate_poprf(ALICE, _fresh_msg1(ALICE, x_correct))
    with pytest.raises(PermissionError):
        r.evaluate_poprf_for_registration(ALICE, _fresh_msg1(ALICE, x_correct))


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
    y = reference_y(stolen_r_old.k_R, ALICE, x)  # offline with stolen k_R (never rotates)
    candidate = _xor(record.rec, stolen_s_new.compute_h(ALICE, x, y))
    partial_mask = combined_mask(stolen_r_old.epoch_keys, record.c, e0, ALICE, record.v)
    assert candidate != partial_mask


def test_6b_healing_no_xor_combination_of_stolen_s_graph_reconstructs_mask():
    """Healing against *any* material in S, not only raw-byte equality.

    Attacker holds old R state (epoch e0) and the full stolen S object
    graph at e2. It tries XOR combinations (single values, pairs, each
    also XORed with the one mask computable from old R) of every 32-byte
    value in S's graph as candidate current masks, and must crack no
    dictionary guess. If S cached the accumulated XOR of rotation
    increments, ``partial XOR cache`` is the true current mask and this
    succeeds — unlike test_4b, which only forbids individual values.
    """
    proto = _system(max_failures=10)
    proto.register(ALICE, PW1)
    e0 = proto.rate_limiter.epoch
    stolen_r_old = copy.deepcopy(proto.rate_limiter)
    stolen_s_old = copy.deepcopy(proto.server)

    proto.rotate()
    proto.rotate()
    e2 = proto.rate_limiter.epoch
    assert (e0, e2) == (0, 2)
    stolen_s_new = copy.deepcopy(proto.server)

    # Sanity: the walk reaches S's state, so the search is not vacuous,
    # and the same-epoch contrast case really does crack.
    candidates = {b for b in _stored_bytes(stolen_s_new) if len(b) == 32}
    assert stolen_s_new.k_S in candidates
    assert stolen_s_new.records[ALICE].rec in candidates
    assert _offline_crack(stolen_s_old, stolen_r_old, ALICE, DICTIONARY, s_epoch=e0) == PW1

    record = stolen_s_new.records[ALICE]
    partial_mask = combined_mask(stolen_r_old.epoch_keys, record.c, e0, ALICE, record.v)
    cand_list = sorted(candidates)
    hypotheses: set[bytes] = {partial_mask}
    for cand in cand_list:
        hypotheses.add(cand)
        hypotheses.add(_xor(partial_mask, cand))
    for i, first in enumerate(cand_list):
        for second in cand_list[i + 1 :]:
            pair_xor = _xor(first, second)
            hypotheses.add(pair_xor)
            hypotheses.add(_xor(partial_mask, pair_xor))

    cracked: list[bytes] = []
    for guess in DICTIONARY:
        x = argon2id_hash(guess, record.salt, stolen_s_new.argon_params)
        y = reference_y(stolen_r_old.k_R, ALICE, x)  # offline with stolen k_R (never rotates)
        h = stolen_s_new.compute_h(ALICE, x, y)
        if _xor(record.rec, h) in hypotheses:
            cracked.append(guess)
    assert cracked == []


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


# 8. R never sees x, P or the password ------------------------------------------


class _RecordingRateLimiter:
    """Proxy recording every argument R receives, delegating to the real R."""

    def __init__(self, inner):
        self._inner = inner
        self.calls: list[tuple[str, tuple]] = []

    def evaluate_poprf(self, uid, msg1):
        self.calls.append(("evaluate_poprf", (uid, msg1)))
        return self._inner.evaluate_poprf(uid, msg1)

    def evaluate_poprf_for_registration(self, uid, msg1):
        self.calls.append(("evaluate_poprf_for_registration", (uid, msg1)))
        return self._inner.evaluate_poprf_for_registration(uid, msg1)

    def begin_registration(self, uid):
        self.calls.append(("begin_registration", (uid,)))
        return self._inner.begin_registration(uid)

    def check_login(self, uid, nonce, c, v, t):
        self.calls.append(("check_login", (uid, nonce, c, v, t)))
        return self._inner.check_login(uid, nonce, c, v, t)

    def rotate(self):
        self.calls.append(("rotate", ()))
        return self._inner.rotate()

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _stored_bytes(obj, _seen=None):
    """Every bytes value in obj's whole object graph: all attributes
    (``__dict__`` and ``__slots__``) recursively, through dicts, lists,
    tuples and sets."""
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
    out = []
    if hasattr(obj, "__dict__"):
        out += _stored_bytes(vars(obj), _seen)
    for slot in getattr(type(obj), "__slots__", ()) or ():
        if slot in ("__dict__", "__weakref__"):
            continue
        try:
            value = getattr(obj, slot)
        except AttributeError:
            continue
        out += _stored_bytes(value, _seen)
    return out


def test_8_rate_limiter_never_sees_password_x_or_p():
    assert OBLIVIOUS is True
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
    p_correct = hashlib.sha256(
        b"rpv-gc-poprf-in" + len(ALICE).to_bytes(4, "big") + ALICE + x_correct
    ).digest()[:16]

    saw_msg1_in_evaluate = False
    for name, args in proxy.calls:
        # The POPRF entry points receive only the OT msg1 (large); R sees
        # uid there, and nothing derived from x anywhere else either.
        is_poprf = name.startswith("evaluate_poprf")
        for arg in args:
            if not isinstance(arg, (bytes, bytearray)):
                continue
            assert PW1 not in bytes(arg)  # the password never reaches R
            assert x_correct not in bytes(arg)
            assert p_correct not in bytes(arg)
            if is_poprf and len(bytes(arg)) > 100000:
                saw_msg1_in_evaluate = True
    assert saw_msg1_in_evaluate

    # Nothing R stored contains x, P or the password either (the POPRF
    # server object holds only its key).
    assert set(vars(real_r.poprf)) == {"_key"}
    for stored in _stored_bytes(real_r):
        assert PW1 not in stored
        assert x_correct not in stored
        assert p_correct not in stored
