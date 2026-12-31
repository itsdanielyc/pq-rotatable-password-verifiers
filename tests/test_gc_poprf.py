"""GC-POPRF tests: correctness, privacy of msg1, OT branch security,
tamper hygiene, malformed-input handling, freshness, and rate-limiter
budget accounting for the garbled-circuit POPRF in rpv.hardening.gc_poprf.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import secrets

import pytest
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from rpv.hashing import TEST_ONLY
from rpv.hardening import gc_poprf
from rpv.hardening.gc_poprf import GcPoprfClient, GcPoprfServer, reference_y
from rpv.hardening.onion import OnionProtocol

K_R = bytes(range(32, 64))
UID = b"alice"
X = bytes(range(32))


def _p_for(uid: bytes, x: bytes) -> bytes:
    return hashlib.sha256(
        b"rpv-gc-poprf-in" + len(uid).to_bytes(4, "big") + uid + x
    ).digest()[:16]


def _expected_from_p(k_r: bytes, uid: bytes, p: bytes) -> bytes:
    """The PRF output for a given private circuit input P, from the spec."""
    k_uid = hmac.new(
        k_r, b"rpv-gc-poprf-key" + len(uid).to_bytes(4, "big") + uid, hashlib.sha256
    ).digest()
    encryptor = Cipher(algorithms.AES(k_uid), modes.ECB()).encryptor()
    cipher_text = encryptor.update(p) + encryptor.finalize()
    return hashlib.sha256(
        b"rpv-gc-poprf-out" + len(uid).to_bytes(4, "big") + uid + cipher_text
    ).digest()


def _evaluate(k_r: bytes, uid: bytes, x: bytes):
    client = GcPoprfClient()
    state, msg1 = client.request(uid, x)
    msg2 = GcPoprfServer(k_r).respond(uid, msg1)
    return client, state, msg1, msg2, client.finish(state, msg2)


def _ot1_record(msg1: bytes, index: int) -> bytes:
    parsed = gc_poprf._parse_msg1(msg1)
    base = index * gc_poprf._OT_RECORD_BYTES
    return parsed.ot_section[base : base + gc_poprf._OT_RECORD_BYTES]


def _ot2_record(msg2: bytes, index: int) -> bytes:
    parsed = gc_poprf._parse_msg2(msg2)
    base = index * gc_poprf._OT_RESP_BYTES
    return parsed.ot_section[base : base + gc_poprf._OT_RESP_BYTES]


# Circuit in the clear ----------------------------------------------------------


def test_circuit_in_clear_matches_aes256_fips197_c3_and_random_vectors():
    key = bytes(range(32))
    plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    assert (
        gc_poprf._eval_circuit_plain(key, plain).hex()
        == "8ea2b7ca516745bfeafc49904b496089"  # FIPS-197 Appendix C.3
    )
    for _ in range(2):
        key, plain = secrets.token_bytes(32), secrets.token_bytes(16)
        encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        expected = encryptor.update(plain) + encryptor.finalize()
        assert gc_poprf._eval_circuit_plain(key, plain) == expected


# Correctness -------------------------------------------------------------------


@pytest.mark.parametrize(
    "uid,x",
    [
        (b"alice", bytes(range(32))),
        (b"", b"\xff" * 32),
        (b"u" * 300, bytes(32)),
        (b"alice", b""),
    ],
)
def test_output_equals_reference(uid, x):
    _, _, _, _, y = _evaluate(K_R, uid, x)
    assert y == reference_y(K_R, uid, x)
    assert len(y) == 32


def test_msg1_structure_is_independent_of_x_and_contains_neither_x_nor_p():
    client = GcPoprfClient()
    _, msg1_a = client.request(UID, X)
    x_other = bytes(range(31, -1, -1))
    _, msg1_b = client.request(UID, x_other)
    _, msg1_short = client.request(UID, b"short")

    parsed_a = gc_poprf._parse_msg1(msg1_a)
    parsed_b = gc_poprf._parse_msg1(msg1_b)
    # Same fixed structure and size whatever x is (x only enters via P).
    assert len(msg1_a) == len(msg1_b) == len(msg1_short)
    assert msg1_a[:5] == msg1_b[:5] == msg1_short[:5]  # magic + version
    assert msg1_a[37:45] == msg1_b[37:45] == msg1_short[37:45]  # layout fields
    assert parsed_a.request_id != parsed_b.request_id

    for msg1, x in ((msg1_a, X), (msg1_b, x_other)):
        assert x not in msg1
        assert _p_for(UID, x) not in msg1


# OT branch security ------------------------------------------------------------


def test_malicious_s_cannot_obtain_both_labels_of_an_input_wire():
    client, state, msg1, msg2, y = _evaluate(K_R, UID, X)
    parsed1 = gc_poprf._parse_msg1(msg1)
    p_bits = gc_poprf._bits_le(state.p_bytes)

    # White-box: exactly the chosen branch's server-side pk is S's real
    # ML-KEM public key; the unchosen branch's pk is not. Decapsulating
    # the unchosen ciphertext under S's private key therefore cannot
    # reproduce the server's shared secret (ML-KEM implicit rejection),
    # so the unchosen label stays masked.
    for index in range(128):
        rec = _ot1_record(msg1, index)
        r0_packed, r1_packed, rho = (
            rec[: gc_poprf._T_BYTES],
            rec[gc_poprf._T_BYTES : 2 * gc_poprf._T_BYTES],
            rec[2 * gc_poprf._T_BYTES :],
        )
        r0 = gc_poprf._decode12(r0_packed)
        r1 = gc_poprf._decode12(r1_packed)
        ht0 = gc_poprf._hash_t(r0_packed, parsed1.request_id, index)
        ht1 = gc_poprf._hash_t(r1_packed, parsed1.request_id, index)
        pk0 = (
            gc_poprf._encode12([(r0[j] + ht1[j]) % gc_poprf._Q for j in range(1024)])
            + rho
        )
        pk1 = (
            gc_poprf._encode12([(r1[j] + ht0[j]) % gc_poprf._Q for j in range(1024)])
            + rho
        )
        real_pk = (
            MLKEM1024PrivateKey.from_seed_bytes(state.seeds[index])
            .public_key()
            .public_bytes_raw()
        )
        if p_bits[index] == 0:
            assert pk0 == real_pk
            assert pk1 != real_pk
        else:
            assert pk1 == real_pk
            assert pk0 != real_pk

    # Behavioural: flipping a choice bit in the client state makes finish()
    # decapsulate the unchosen branch; that must not yield the flipped
    # input's correct output (if both labels were obtainable, it would).
    for index in (0, 63, 127):
        p_int = int.from_bytes(state.p_bytes, "big") ^ (1 << index)
        p_flipped = p_int.to_bytes(16, "big")
        flipped_state = dataclasses.replace(state, p_bytes=p_flipped)
        y_attempt = client.finish(flipped_state, msg2)
        assert y_attempt != _expected_from_p(K_R, UID, p_flipped)
        assert y_attempt != y


def test_two_real_public_keys_as_r0_r1_give_no_working_branch():
    # A cheating receiver who skips the H_t relation and offers two real
    # public keys' t-vectors as (r0, r1) gets server pks
    # pk0 = t_A + H_t(t_B), pk1 = t_B + H_t(t_A) -- neither is a key the
    # receiver holds, so neither branch decapsulates.
    request_id = secrets.token_bytes(32)
    records = bytearray()
    pk_a_list, pk_b_list = [], []
    seeds_a, seeds_b = [], []
    for _index in range(128):
        priv_a, priv_b = MLKEM1024PrivateKey.generate(), MLKEM1024PrivateKey.generate()
        pk_a, pk_b = priv_a.public_key().public_bytes_raw(), priv_b.public_key().public_bytes_raw()
        pk_a_list.append(pk_a)
        pk_b_list.append(pk_b)
        seeds_a.append(priv_a.private_bytes_raw())
        seeds_b.append(priv_b.private_bytes_raw())
        records += pk_a[: gc_poprf._T_BYTES] + pk_b[: gc_poprf._T_BYTES] + pk_a[gc_poprf._T_BYTES :]
    header = (
        gc_poprf._MSG1_MAGIC
        + bytes((gc_poprf._VERSION,))
        + request_id
        + (128).to_bytes(4, "big")
        + gc_poprf._OT_RECORD_BYTES.to_bytes(4, "big")
    )
    msg1 = header + bytes(records)

    parsed = gc_poprf._parse_msg1(msg1)
    for index in range(128):
        rec = _ot1_record(msg1, index)
        r0_packed, r1_packed, rho = (
            rec[: gc_poprf._T_BYTES],
            rec[gc_poprf._T_BYTES : 2 * gc_poprf._T_BYTES],
            rec[2 * gc_poprf._T_BYTES :],
        )
        r0, r1 = gc_poprf._decode12(r0_packed), gc_poprf._decode12(r1_packed)
        ht0 = gc_poprf._hash_t(r0_packed, parsed.request_id, index)
        ht1 = gc_poprf._hash_t(r1_packed, parsed.request_id, index)
        pk0 = gc_poprf._encode12([(r0[j] + ht1[j]) % gc_poprf._Q for j in range(1024)]) + rho
        pk1 = gc_poprf._encode12([(r1[j] + ht0[j]) % gc_poprf._Q for j in range(1024)]) + rho
        assert pk0 not in (pk_a_list[index], pk_b_list[index])
        assert pk1 not in (pk_a_list[index], pk_b_list[index])

    msg2 = GcPoprfServer(K_R).respond(UID, msg1)
    client = GcPoprfClient()
    for p_bytes, seeds in (
        (bytes(16), seeds_a),
        (bytes(16), seeds_b),
        (b"\xff" * 16, seeds_a),
        (b"\xff" * 16, seeds_b),
    ):
        state = gc_poprf._ClientState(
            uid=UID, request_id=request_id, seeds=tuple(seeds), p_bytes=p_bytes
        )
        assert client.finish(state, msg2) != _expected_from_p(K_R, UID, p_bytes)


# Tamper hygiene and malformed input --------------------------------------------


def test_tampered_msg2_makes_finish_return_wrong_random_looking_y():
    client, state, _msg1, msg2, y = _evaluate(K_R, UID, X)
    parsed = gc_poprf._parse_msg2(msg2)
    r_labels_off = gc_poprf._MSG2_HEADER_LEN + len(parsed.tables)
    ot_off = r_labels_off + len(parsed.r_labels)
    chosen_bit = gc_poprf._bits_le(state.p_bytes)[0]

    def flip(offset: int) -> bytes:
        mutated = bytearray(msg2)
        mutated[offset] ^= 0x01
        return bytes(mutated)

    ct_off = ot_off + chosen_bit * gc_poprf._CT_BYTES + 10
    masked_off = (
        ot_off + 2 * gc_poprf._CT_BYTES + chosen_bit * gc_poprf._KAPPA_BYTES + 3
    )
    for mutated in (
        flip(r_labels_off + 5),  # a garbler input label
        flip(ct_off),  # the chosen branch's OT ciphertext
        flip(masked_off),  # the chosen branch's masked label
        msg2[:-1],  # truncated
    ):
        y_tampered = client.finish(state, mutated)  # must not raise
        assert isinstance(y_tampered, bytes)
        assert len(y_tampered) == 32
        assert y_tampered != y


def test_malformed_msg1_raises_valueerror_and_nothing_else():
    server = GcPoprfServer(K_R)
    _state, honest = GcPoprfClient().request(UID, X)

    def bad_coeff_msg1() -> bytes:
        parsed = gc_poprf._parse_msg1(honest)
        section = bytearray(parsed.ot_section)
        r0 = gc_poprf._decode12(bytes(section[: gc_poprf._T_BYTES]))
        r0[0] = 4000  # >= q = 3329, still fits in 12 bits
        section[: gc_poprf._T_BYTES] = gc_poprf._encode12(r0)
        return honest[: gc_poprf._MSG1_HEADER_LEN] + bytes(section)

    bad_record_len = bytearray(honest)
    bad_record_len[41:45] = (9999).to_bytes(4, "big")

    cases = [
        b"",
        b"\x00" * 10,
        bytes(len(honest)),
        honest[:-1],
        honest + b"extra",
        bytes([honest[0] ^ 1]) + honest[1:],
        bytes(bad_record_len),
        bad_coeff_msg1(),
        None,
        123,
        "not bytes",
    ]
    for junk in cases:
        with pytest.raises(ValueError):
            server.respond(UID, junk)  # type: ignore[arg-type]
    # The server is undamaged: an honest message still works afterwards.
    assert isinstance(server.respond(UID, honest), bytes)


# Freshness ---------------------------------------------------------------------


def test_fresh_labels_and_session_per_evaluation():
    server = GcPoprfServer(K_R)
    client = GcPoprfClient()
    state_a, msg1_a = client.request(UID, X)
    msg2_a = server.respond(UID, msg1_a)
    state_b, msg1_b = client.request(UID, X)
    msg2_b = server.respond(UID, msg1_b)

    assert msg1_a != msg1_b
    assert msg2_a != msg2_b
    parsed_a, parsed_b = gc_poprf._parse_msg2(msg2_a), gc_poprf._parse_msg2(msg2_b)
    assert parsed_a.session_id != parsed_b.session_id
    assert parsed_a.tables != parsed_b.tables
    assert parsed_a.r_labels != parsed_b.r_labels
    # Same input, same output, regardless of fresh garbling.
    assert client.finish(state_a, msg2_a) == client.finish(state_b, msg2_b)


# Rate-limiter budget -----------------------------------------------------------


def test_rate_limiter_budget_counts_each_evaluation():
    proto = OnionProtocol(argon_params=TEST_ONLY, max_consecutive_failures=5)
    proto.register(UID, b"pw-for-budget-test")
    rate_limiter = proto.rate_limiter
    before = rate_limiter.poprf_evaluations

    client = GcPoprfClient()
    state, msg1 = client.request(UID, secrets.token_bytes(32))
    _msg2, _nonce = rate_limiter.evaluate_poprf(UID, msg1)
    assert rate_limiter.poprf_evaluations == before + 1

    state, msg1 = client.request(UID, secrets.token_bytes(32))
    rate_limiter.evaluate_poprf_for_registration(UID, msg1)
    assert rate_limiter.poprf_evaluations == before + 2

    # A malformed msg1 is charged too (the attempt is spent before the
    # POPRF server validates it).
    with pytest.raises(ValueError):
        rate_limiter.evaluate_poprf(UID, b"junk")
    assert rate_limiter.poprf_evaluations == before + 3


# -- pinning tests for invariants a checker's mutants slipped past (Robin) --


def test_delta_and_session_are_fresh_per_respond(monkeypatch):
    seen = []
    real = gc_poprf._garble_circuit

    def spy(k_uid, session_id, delta):
        seen.append((session_id, delta))
        return real(k_uid, session_id, delta)

    monkeypatch.setattr(gc_poprf, "_garble_circuit", spy)
    server = GcPoprfServer(secrets.token_bytes(32))
    client = GcPoprfClient()
    for _ in range(2):
        _state, msg1 = client.request(b"alice", secrets.token_bytes(32))
        server.respond(b"alice", msg1)
    (s1, d1), (s2, d2) = seen
    assert d1 != d2 and s1 != s2
    assert d1 & 1 and d2 & 1
    assert d1.bit_length() > 200 and d2.bit_length() > 200  # full-width random


def test_hash_t_is_uniform_rejection_sampling():
    # Known answer: H_t equals the first 1024 accepted 12-bit values (< q) of
    # SHAKE-256 over the documented input; a mod-q sampler would differ.
    packed = bytes(range(256)) * 6
    rid = b"\x07" * 32
    got = gc_poprf._hash_t(packed, rid, 5)
    stream = hashlib.shake_256(b"rpv-gc-ot-ht" + rid + (5).to_bytes(4, "big") + packed).digest(4800)
    want = []
    for i in range(0, len(stream) - 2, 3):
        b0, b1, b2 = stream[i : i + 3]
        for v in (b0 | ((b1 & 0x0F) << 8), (b1 >> 4) | (b2 << 4)):
            if v < 3329 and len(want) < 1024:
                want.append(v)
    assert got == want
    # Distribution: the fraction of values <= 766 is ~0.23 for uniform mod
    # 3329, but ~0.37 for a "% 3329" sampler over 12-bit values.
    vals = []
    for idx in range(40):
        vals += gc_poprf._hash_t(packed, rid, idx)
    frac = sum(v <= 766 for v in vals) / len(vals)
    assert 0.21 < frac < 0.25


def test_label_hash_tweaks_are_domain_separated():
    lab = secrets.randbits(256)
    sid_a, sid_b = b"\x01" * 32, b"\x02" * 32
    base = gc_poprf._hash_label(lab, sid_a, 7, 0)
    assert base != gc_poprf._hash_label(lab, sid_b, 7, 0)  # session
    assert base != gc_poprf._hash_label(lab, sid_a, 8, 0)  # gate
    assert base != gc_poprf._hash_label(lab, sid_a, 7, 1)  # slot
