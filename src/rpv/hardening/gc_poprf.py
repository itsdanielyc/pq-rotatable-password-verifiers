"""Post-quantum partially oblivious PRF via garbled circuits (GC-POPRF).

This replaces the former non-oblivious HMAC stand-in in ``onion``.  The
construction is the garbled-circuit OPRF pattern of Faller, A. Ottenhues
and J. Ottenhues (ePrint 2023/1176).  The garbler is R (the rate limiter, holding the PRF key) and
the evaluator is S (the web server, holding the private input).  R garbles an
AES-256 circuit whose key input is derived from ``k_R`` and whose plaintext
input is supplied obliviously by S through ML-KEM-1024 oblivious transfer; S
evaluates the garbled circuit and derives the POPRF output itself.  R
therefore never sees ``x`` or the value derived from it that enters the
circuit, and a malicious S learns only one label per input wire of S, hence
can evaluate the circuit for only one plaintext per (rate-limited) query.

Security model (see research/04-oblivious-hardening.md for the honest
limits): the garbler R is honest-but-curious and the evaluator S may be
malicious.  This is the semi-honest-garbler / malicious-evaluator setting of
the cited garbled-circuit POPRF construction, with free-XOR and half-gates.
No UC/QROM proof is claimed for plain Yao garbling plus this ML-KEM OT.

PRF definition (exactly as specified for OnionPHE)::

    k_uid = HMAC-SHA256(k_R, b"rpv-gc-poprf-key" || len(uid)_4BE || uid)
    P     = SHA-256(b"rpv-gc-poprf-in" || len(uid)_4BE || uid || x)[:16]
    y     = SHA-256(b"rpv-gc-poprf-out" || len(uid)_4BE || uid ||
                    AES-256_{k_uid}(P))

``reference_y`` computes that directly with ``cryptography`` AES and is for
tests / offline key holders only; the protocol path never calls it.

Message flow (two moves)::

    state, msg1 = GcPoprfClient().request(uid, x)
    msg2        = GcPoprfServer(k_r).respond(uid, msg1)   # ValueError only
    y           = GcPoprfClient().finish(state, msg2)     # random y on error

``msg1`` contains, per input bit of ``P``, an ML-KEM endemic-OT receiver
message (two t-vectors and a rho) making the branch matching the bit equal
to a freshly generated real ML-KEM-1024 public key.  ``msg2`` contains the
server session id, the half-gate garbled tables, R's AES-key input labels,
the 128 OT responses (two ciphertexts and two masked labels each) and the
output permute bits.  All sections have fixed sizes recorded in the header.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM1024PrivateKey,
    MLKEM1024PublicKey,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

__all__ = ["GcPoprfClient", "GcPoprfServer", "reference_y"]

_KAPPA_BYTES = 32  # 256-bit labels / Delta: post-quantum margin
_KEY_BITS = 256
_AES_BITS = 128
_Q = 3329  # ML-KEM modulus
_COEFFS = 1024  # ML-KEM-1024: k=4 polynomials of 256 coefficients
_T_BYTES = 1536  # 1024 coefficients x 12 bits, FIPS 203 ByteEncode12
_RHO_BYTES = 32
_PK_BYTES = _T_BYTES + _RHO_BYTES
_CT_BYTES = 1568  # ML-KEM-1024 ciphertext size from `cryptography`
_SS_BYTES = 32
_OT_RECORD_BYTES = 2 * _T_BYTES + _RHO_BYTES
_OT_RESP_BYTES = 2 * _CT_BYTES + 2 * _KAPPA_BYTES
_MSG1_MAGIC = b"RGC1"
_MSG2_MAGIC = b"RGC2"
_VERSION = 1
_MSG1_HEADER_LEN = 4 + 1 + 32 + 4 + 4
_MSG2_HEADER_LEN = 4 + 1 + 32 + 4 + 4 + 4 + 4
_CIRCUIT_PATH = Path(__file__).with_name("circuits") / "aes_256.txt"

# Gate opcodes in the parsed circuit.
_OP_XOR = 0
_OP_AND = 1
_OP_INV = 2


def _as_bytes(value: bytes | str) -> bytes:
    if isinstance(value, str):
        return value.encode()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"expected bytes or str, got {type(value).__name__}")


def _lp4(part: bytes) -> bytes:
    return len(part).to_bytes(4, "big") + part


def _derive_k_uid(k_r: bytes, uid: bytes) -> bytes:
    return hmac.new(
        _as_bytes(k_r),
        b"rpv-gc-poprf-key" + _lp4(_as_bytes(uid)),
        hashlib.sha256,
    ).digest()


def _derive_p(uid: bytes, x: bytes) -> bytes:
    """S's private circuit input: the first 128 bits of a domain-tagged hash."""
    return hashlib.sha256(
        b"rpv-gc-poprf-in" + _lp4(_as_bytes(uid)) + _as_bytes(x)
    ).digest()[:16]


def _derive_y(uid: bytes, cipher_text: bytes) -> bytes:
    return hashlib.sha256(
        b"rpv-gc-poprf-out" + _lp4(_as_bytes(uid)) + _as_bytes(cipher_text)
    ).digest()


def reference_y(k_r: bytes, uid: bytes, x: bytes) -> bytes:
    """Direct AES-256 evaluation of the GC-POPRF function.  Tests only."""
    uid_b = _as_bytes(uid)
    k_uid = _derive_k_uid(k_r, uid_b)
    p = _derive_p(uid_b, x)
    encryptor = Cipher(algorithms.AES(k_uid), modes.ECB()).encryptor()
    cipher_text = encryptor.update(p) + encryptor.finalize()
    return _derive_y(uid_b, cipher_text)


def _bits_le(data: bytes) -> list[int]:
    """Bit ``i`` of the big-endian integer (wire order in the Bristol circuit)."""
    value = int.from_bytes(data, "big")
    return [(value >> i) & 1 for i in range(8 * len(data))]


def _bytes_from_bits_le(bits: list[int] | tuple[int, ...]) -> bytes:
    value = 0
    for i, bit in enumerate(bits):
        value |= (bit & 1) << i
    return value.to_bytes(len(bits) // 8, "big")


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


# ---------------------------------------------------------------------------
# Bristol Fashion AES-256 circuit
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _Circuit:
    gates: tuple[tuple[int, int, int, int], ...]  # (op, in1, in2|-1, out)
    num_wires: int
    input_sizes: tuple[int, ...]  # (256 key wires, 128 plaintext wires)
    output_wires: tuple[int, ...]
    and_count: int


_CIRCUIT: _Circuit | None = None


def _load_circuit() -> _Circuit:
    global _CIRCUIT
    if _CIRCUIT is not None:
        return _CIRCUIT
    lines = [
        line.strip()
        for line in _CIRCUIT_PATH.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    num_gates, num_wires = (int(tok) for tok in lines[0].split())
    head = [int(tok) for tok in lines[1].split()]
    input_sizes = tuple(head[1 : 1 + head[0]])
    head = [int(tok) for tok in lines[2].split()]
    output_sizes = tuple(head[1 : 1 + head[0]])
    if (
        input_sizes != (_KEY_BITS, _AES_BITS)
        or output_sizes != (_AES_BITS,)
        or len(lines) - 3 != num_gates
    ):
        raise ValueError("unexpected AES-256 circuit header")
    opcodes = {"XOR": _OP_XOR, "AND": _OP_AND, "INV": _OP_INV}
    gates: list[tuple[int, int, int, int]] = []
    and_count = 0
    for line in lines[3:]:
        tok = line.split()
        op = opcodes.get(tok[-1])
        if op is None or int(tok[1]) != 1:
            raise ValueError(f"unsupported circuit gate: {line!r}")
        nin = int(tok[0])
        ins = [int(t) for t in tok[2 : 2 + nin]]
        out = int(tok[2 + nin])
        if op == _OP_INV:
            if len(ins) != 1:
                raise ValueError(f"bad INV gate: {line!r}")
            gates.append((op, ins[0], -1, out))
        else:
            if len(ins) != 2:
                raise ValueError(f"bad two-input gate: {line!r}")
            gates.append((op, ins[0], ins[1], out))
            if op == _OP_AND:
                and_count += 1
    output_wires = tuple(range(num_wires - _AES_BITS, num_wires))
    _CIRCUIT = _Circuit(tuple(gates), num_wires, input_sizes, output_wires, and_count)
    return _CIRCUIT


def _eval_circuit_plain(key: bytes, plain: bytes) -> bytes:
    """Evaluate the vendored circuit in the clear (test helper).

    Bit order, determined empirically against FIPS-197 Appendix C.3 and
    ``cryptography`` AES-256: wire offset ``i`` of each value carries bit
    ``i`` of its big-endian integer.  Output wires are the last 128 wires,
    in increasing wire order, read with the same convention.
    """
    key_b, plain_b = _as_bytes(key), _as_bytes(plain)
    if len(key_b) != 32 or len(plain_b) != 16:
        raise ValueError("clear AES circuit needs a 32-byte key and 16-byte block")
    circuit = _load_circuit()
    wires = [0] * circuit.num_wires
    wires[:_KEY_BITS] = _bits_le(key_b)
    wires[_KEY_BITS : _KEY_BITS + _AES_BITS] = _bits_le(plain_b)
    for op, a, b, out in circuit.gates:
        if op == _OP_XOR:
            wires[out] = wires[a] ^ wires[b]
        elif op == _OP_AND:
            wires[out] = wires[a] & wires[b]
        else:  # INV
            wires[out] = wires[a] ^ 1
    return _bytes_from_bits_le([wires[w] for w in circuit.output_wires])


# ---------------------------------------------------------------------------
# Garbling: free-XOR + half-gates (Zahur-Rosulek-Evans) with point-and-permute
# ---------------------------------------------------------------------------


def _hash_label(label: int, session_id: bytes, gate_index: int, slot: int) -> int:
    """``H(label, tweak)``: SHA-256(session || gate_index || slot || label)."""
    data = (
        session_id
        + gate_index.to_bytes(4, "big")
        + bytes((slot,))
        + label.to_bytes(_KAPPA_BYTES, "big")
    )
    return int.from_bytes(hashlib.sha256(data).digest(), "big")


def _garble_and(
    la0: int, lb0: int, session_id: bytes, gate_index: int, delta: int
) -> tuple[int, int, int]:
    """Half-gate garbling of one AND gate; returns (table0, table1, out0).

    The evaluator's output label is either ``out0`` (logical 0) or
    ``out0 ^ delta`` (logical 1), computed without knowing delta.
    """
    ha0 = _hash_label(la0, session_id, gate_index, 0)
    ha1 = _hash_label(la0 ^ delta, session_id, gate_index, 0)
    hb0 = _hash_label(lb0, session_id, gate_index, 1)
    hb1 = _hash_label(lb0 ^ delta, session_id, gate_index, 1)
    pa, pb = la0 & 1, lb0 & 1  # point-and-permute bits (LSBs of the 0-labels)
    table0 = ha0 ^ ha1 ^ (delta if pb else 0)
    tmp = hb0 ^ hb1
    table1 = tmp ^ la0
    out0 = ha0 ^ (table0 if pa else 0) ^ hb0 ^ (tmp if pb else 0)
    return table0, table1, out0


def _eval_and(
    label_a: int,
    label_b: int,
    table0: int,
    table1: int,
    session_id: bytes,
    gate_index: int,
) -> int:
    out = _hash_label(label_a, session_id, gate_index, 0) ^ _hash_label(
        label_b, session_id, gate_index, 1
    )
    if label_a & 1:
        out ^= table0
    if label_b & 1:
        out ^= table1 ^ label_a
    return out


def _garble_circuit(
    k_uid: bytes, session_id: bytes, delta: int
) -> tuple[bytes, bytes, bytes, list[int]]:
    """Garble AES-256 under ``k_uid`` with fresh labels for this session.

    Returns (garbled AND tables, R's key-input labels, output permute bits,
    S-input 0-labels).  XOR is free (labels XOR) and INV is free by the
    swapped-label convention: an inverted wire's 0-label is its input's
    1-label, so the evaluator carries the same label integer through an INV.
    """
    circuit = _load_circuit()
    labels0 = [0] * circuit.num_wires
    random_labels = secrets.token_bytes(_KEY_BITS * _KAPPA_BYTES)
    for w in range(_KEY_BITS):
        labels0[w] = int.from_bytes(
            random_labels[w * _KAPPA_BYTES : (w + 1) * _KAPPA_BYTES], "big"
        )
    # The evaluator's input wires also get fresh 0-labels here; S learns only
    # the one selected by its OT choice bit for each wire.
    random_labels = secrets.token_bytes(_AES_BITS * _KAPPA_BYTES)
    for i in range(_AES_BITS):
        labels0[_KEY_BITS + i] = int.from_bytes(
            random_labels[i * _KAPPA_BYTES : (i + 1) * _KAPPA_BYTES], "big"
        )

    tables = bytearray()
    for gate_index, (op, a, b, out) in enumerate(circuit.gates):
        if op == _OP_XOR:
            labels0[out] = labels0[a] ^ labels0[b]
        elif op == _OP_INV:
            labels0[out] = labels0[a] ^ delta
        else:
            table0, table1, out0 = _garble_and(
                labels0[a], labels0[b], session_id, gate_index, delta
            )
            labels0[out] = out0
            tables += table0.to_bytes(_KAPPA_BYTES, "big")
            tables += table1.to_bytes(_KAPPA_BYTES, "big")

    key_bits = _bits_le(k_uid)
    r_labels = b"".join(
        (labels0[w] ^ (delta if key_bits[w] else 0)).to_bytes(_KAPPA_BYTES, "big")
        for w in range(_KEY_BITS)
    )
    permute = bytearray(_AES_BITS // 8)
    for j, wire in enumerate(circuit.output_wires):
        if labels0[wire] & 1:
            permute[j // 8] |= 1 << (j % 8)
    s_labels0 = [labels0[_KEY_BITS + i] for i in range(_AES_BITS)]
    return bytes(tables), r_labels, bytes(permute), s_labels0


def _eval_garbled_circuit(
    session_id: bytes,
    tables: bytes,
    r_labels: bytes,
    s_labels: list[int],
    permute_bits: bytes,
) -> bytes:
    circuit = _load_circuit()
    labels = [0] * circuit.num_wires
    for w in range(_KEY_BITS):
        labels[w] = int.from_bytes(
            r_labels[w * _KAPPA_BYTES : (w + 1) * _KAPPA_BYTES], "big"
        )
    labels[_KEY_BITS : _KEY_BITS + _AES_BITS] = s_labels
    offset = 0
    for gate_index, (op, a, b, out) in enumerate(circuit.gates):
        if op == _OP_XOR:
            labels[out] = labels[a] ^ labels[b]
        elif op == _OP_INV:
            labels[out] = labels[a]  # swapped-label convention (see _garble_circuit)
        else:
            table0 = int.from_bytes(tables[offset : offset + _KAPPA_BYTES], "big")
            offset += _KAPPA_BYTES
            table1 = int.from_bytes(tables[offset : offset + _KAPPA_BYTES], "big")
            offset += _KAPPA_BYTES
            labels[out] = _eval_and(
                labels[a], labels[b], table0, table1, session_id, gate_index
            )
    out_bits = []
    for j, wire in enumerate(circuit.output_wires):
        permute_bit = (permute_bits[j // 8] >> (j % 8)) & 1
        out_bits.append(0 if (labels[wire] & 1) == permute_bit else 1)
    return _bytes_from_bits_le(out_bits)


# ---------------------------------------------------------------------------
# ML-KEM-1024 endemic OT (Masny-Rindal pattern) for S's 128 choice bits
# ---------------------------------------------------------------------------


def _decode12(data: bytes) -> list[int]:
    """FIPS 203 ByteDecode12 for one t-vector (4x256 coefficients, q=3329)."""
    if len(data) != _T_BYTES:
        raise ValueError("t-vector encoding has the wrong length")
    out = [0] * _COEFFS
    j = 0
    for i in range(0, _T_BYTES, 3):
        b0, b1, b2 = data[i], data[i + 1], data[i + 2]
        out[j] = b0 | ((b1 & 0x0F) << 8)
        out[j + 1] = (b1 >> 4) | (b2 << 4)
        j += 2
    return out


def _encode12(values: list[int] | tuple[int, ...]) -> bytes:
    """FIPS 203 ByteEncode12; every value must fit in 12 bits."""
    if len(values) != _COEFFS:
        raise ValueError("t-vector has the wrong number of coefficients")
    out = bytearray(_T_BYTES)
    j = 0
    for i in range(0, _COEFFS, 2):
        v0, v1 = values[i], values[i + 1]
        if not (0 <= v0 < 4096 and 0 <= v1 < 4096):
            raise ValueError("coefficient does not fit in 12 bits")
        out[j] = v0 & 0xFF
        out[j + 1] = ((v0 >> 8) & 0x0F) | ((v1 & 0x0F) << 4)
        out[j + 2] = (v1 >> 4) & 0xFF
        j += 3
    return bytes(out)


def _hash_t(packed_t: bytes, request_id: bytes, index: int) -> list[int]:
    """``H_t``: a uniform t-vector by rejection sampling from SHAKE-256.

    12-bit values are drawn from SHAKE-256 domain-separated with the
    client-chosen per-request session identifier and the OT index, and
    values ``>= q`` are rejected (as in FIPS 203 SampleNTT) -- coefficients
    are never taken modulo q from raw bytes.
    """
    shake = hashlib.shake_256(
        b"rpv-gc-ot-ht" + request_id + index.to_bytes(4, "big") + packed_t
    )
    out: list[int] = []
    length = 3 * 1600  # expected need is well under this; grow if unlucky
    while len(out) < _COEFFS:
        out = []  # SHAKE prefixes are consistent: restart on the longer stream
        stream = shake.digest(length)
        for i in range(0, length - 2, 3):
            b0, b1, b2 = stream[i], stream[i + 1], stream[i + 2]
            v0 = b0 | ((b1 & 0x0F) << 8)
            if v0 < _Q:
                out.append(v0)
                if len(out) == _COEFFS:
                    return out
            v1 = (b1 >> 4) | (b2 << 4)
            if v1 < _Q:
                out.append(v1)
                if len(out) == _COEFFS:
                    return out
        length *= 2
    return out


def _sample_uniform_t() -> list[int]:
    """A uniform t-vector (coefficients in [0, q)) by rejection sampling."""
    out: list[int] = []
    while len(out) < _COEFFS:
        stream = secrets.token_bytes(3 * 1600)
        for i in range(0, len(stream) - 2, 3):
            b0, b1, b2 = stream[i], stream[i + 1], stream[i + 2]
            v0 = b0 | ((b1 & 0x0F) << 8)
            if v0 < _Q:
                out.append(v0)
                if len(out) == _COEFFS:
                    return out
            v1 = (b1 >> 4) | (b2 << 4)
            if v1 < _Q:
                out.append(v1)
                if len(out) == _COEFFS:
                    return out
    return out


def _ot_mask(session_id: bytes, index: int, branch: int, shared_secret: bytes) -> bytes:
    return hashlib.shake_256(
        b"rpv-gc-ot"
        + session_id
        + index.to_bytes(4, "big")
        + bytes((branch,))
        + shared_secret
    ).digest(_KAPPA_BYTES)


# Serialisation ----------------------------------------------------------------


@dataclass(frozen=True)
class _Msg1:
    request_id: bytes
    ot_section: bytes


def _parse_msg1(msg1: bytes) -> _Msg1:
    if isinstance(msg1, str) or not isinstance(msg1, (bytes, bytearray, memoryview)):
        raise ValueError("malformed POPRF message 1")
    data = bytes(msg1)
    if len(data) < _MSG1_HEADER_LEN:
        raise ValueError("truncated POPRF message 1")
    if data[:4] != _MSG1_MAGIC or data[4] != _VERSION:
        raise ValueError("bad POPRF message 1 header")
    ot_count = int.from_bytes(data[37:41], "big")
    record_len = int.from_bytes(data[41:45], "big")
    if ot_count != _AES_BITS or record_len != _OT_RECORD_BYTES:
        raise ValueError("bad POPRF message 1 layout")
    if len(data) != _MSG1_HEADER_LEN + ot_count * record_len:
        raise ValueError("wrong POPRF message 1 length")
    return _Msg1(
        request_id=data[5:37],
        ot_section=data[_MSG1_HEADER_LEN:],
    )


@dataclass(frozen=True)
class _Msg2:
    session_id: bytes
    tables: bytes
    r_labels: bytes
    ot_section: bytes
    permute_bits: bytes


def _parse_msg2(msg2: bytes) -> _Msg2:
    if isinstance(msg2, str) or not isinstance(msg2, (bytes, bytearray, memoryview)):
        raise ValueError("malformed POPRF message 2")
    data = bytes(msg2)
    if len(data) < _MSG2_HEADER_LEN:
        raise ValueError("truncated POPRF message 2")
    if data[:4] != _MSG2_MAGIC or data[4] != _VERSION:
        raise ValueError("bad POPRF message 2 header")
    pos = 37
    lengths = []
    for _ in range(4):
        lengths.append(int.from_bytes(data[pos : pos + 4], "big"))
        pos += 4
    circuit = _load_circuit()
    expected = [
        circuit.and_count * 2 * _KAPPA_BYTES,
        _KEY_BITS * _KAPPA_BYTES,
        _AES_BITS * _OT_RESP_BYTES,
        _AES_BITS // 8,
    ]
    if lengths != expected or len(data) != _MSG2_HEADER_LEN + sum(expected):
        raise ValueError("wrong POPRF message 2 length")
    sections = []
    for length in lengths:
        sections.append(data[pos : pos + length])
        pos += length
    return _Msg2(data[5:37], sections[0], sections[1], sections[2], sections[3])


# Client -----------------------------------------------------------------------


@dataclass(frozen=True)
class _ClientState:
    """S-side state for one request: never sent to R."""

    uid: bytes
    request_id: bytes
    seeds: tuple[bytes, ...]  # one ML-KEM seed per OT, in bit order
    p_bytes: bytes  # S's private circuit input P (choice bits are its bits)


class GcPoprfClient:
    """S side: builds OT messages for ``P(uid, x)`` and finishes evaluations."""

    def request(self, uid: bytes, x: bytes) -> tuple[_ClientState, bytes]:
        uid_b = _as_bytes(uid)
        p = _derive_p(uid_b, x)
        # The request identifier is chosen here, before msg1 exists, because
        # H_t domain separation is computed by S while forming msg1.  R's own
        # fresh session id (chosen in respond, carried in msg2) binds the
        # garbling hashes and the OT label masks instead.
        request_id = secrets.token_bytes(32)
        p_bits = _bits_le(p)
        records = bytearray()
        seeds: list[bytes] = []
        for index in range(_AES_BITS):
            priv = MLKEM1024PrivateKey.generate()
            seeds.append(priv.private_bytes_raw())
            pk = priv.public_key().public_bytes_raw()
            t_star = _decode12(pk[:_T_BYTES])
            rho = pk[_T_BYTES:]
            r_unchosen = _sample_uniform_t()
            ht = _hash_t(_encode12(r_unchosen), request_id, index)
            r_chosen = [(t_star[j] - ht[j]) % _Q for j in range(_COEFFS)]
            if p_bits[index] == 0:
                r0, r1 = r_chosen, r_unchosen
            else:
                r0, r1 = r_unchosen, r_chosen
            records += _encode12(r0)
            records += _encode12(r1)
            records += rho
        header = (
            _MSG1_MAGIC
            + bytes((_VERSION,))
            + request_id
            + _AES_BITS.to_bytes(4, "big")
            + _OT_RECORD_BYTES.to_bytes(4, "big")
        )
        state = _ClientState(
            uid=uid_b,
            request_id=request_id,
            seeds=tuple(seeds),
            p_bytes=p,
        )
        return state, header + bytes(records)

    def finish(self, state: _ClientState, msg2: bytes) -> bytes:
        """decapsulate the chosen branch, evaluate, and return ``y``.

        Any failure (malformed or tampered msg2, failed decapsulation,
        failed evaluation) returns a fresh random 32-byte ``y`` instead of
        raising, so a cheating R cannot learn from S's behaviour which
        input bit made evaluation fail (selective-failure hygiene); the
        resulting login simply fails to verify.
        """
        try:
            return self._finish(state, msg2)
        except Exception:
            return secrets.token_bytes(32)

    def _finish(self, state: _ClientState, msg2: bytes) -> bytes:
        parsed = _parse_msg2(msg2)
        p_bits = _bits_le(state.p_bytes)
        s_labels: list[int] = []
        for index in range(_AES_BITS):
            base = index * _OT_RESP_BYTES
            sec = parsed.ot_section
            ct_chosen = sec[base : base + _CT_BYTES] if p_bits[index] == 0 else sec[
                base + _CT_BYTES : base + 2 * _CT_BYTES
            ]
            masked_chosen = (
                sec[base + 2 * _CT_BYTES : base + 2 * _CT_BYTES + _KAPPA_BYTES]
                if p_bits[index] == 0
                else sec[
                    base + 2 * _CT_BYTES + _KAPPA_BYTES : base + _OT_RESP_BYTES
                ]
            )
            priv = MLKEM1024PrivateKey.from_seed_bytes(state.seeds[index])
            shared_secret = priv.decapsulate(ct_chosen)
            if len(shared_secret) != _SS_BYTES:
                raise ValueError("bad shared secret length")
            mask = _ot_mask(parsed.session_id, index, p_bits[index], shared_secret)
            s_labels.append(
                int.from_bytes(_xor_bytes(masked_chosen, mask), "big")
            )
        cipher_text = _eval_garbled_circuit(
            parsed.session_id,
            parsed.tables,
            parsed.r_labels,
            s_labels,
            parsed.permute_bits,
        )
        return _derive_y(state.uid, cipher_text)


# Server -----------------------------------------------------------------------


class GcPoprfServer:
    """R side: garbles AES-256 under the per-uid key and answers OT messages.

    Holds only ``k_R``.  ``respond`` raises ``ValueError`` -- and nothing
    else -- on any malformed ``msg1``.
    """

    def __init__(self, k_r: bytes):
        self._key = _as_bytes(k_r)
        if not self._key:
            raise ValueError("POPRF key must not be empty")

    def respond(self, uid: bytes, msg1: bytes) -> bytes:
        try:
            return self._respond(uid, msg1)
        except ValueError:
            raise
        except Exception:
            raise ValueError("malformed POPRF message 1") from None

    def _respond(self, uid: bytes, msg1: bytes) -> bytes:
        uid_b = _as_bytes(uid)
        parsed = _parse_msg1(msg1)
        # Fresh per evaluation: session id, global Delta and every wire label.
        session_id = secrets.token_bytes(32)
        delta = int.from_bytes(secrets.token_bytes(_KAPPA_BYTES), "big") | 1
        k_uid = _derive_k_uid(self._key, uid_b)
        tables, r_labels, permute_bits, s_labels0 = _garble_circuit(
            k_uid, session_id, delta
        )

        ot_section = bytearray()
        for index in range(_AES_BITS):
            base = index * _OT_RECORD_BYTES
            rec = parsed.ot_section[base : base + _OT_RECORD_BYTES]
            r0_packed = rec[:_T_BYTES]
            r1_packed = rec[_T_BYTES : 2 * _T_BYTES]
            rho = rec[2 * _T_BYTES :]
            r0 = _decode12(r0_packed)
            r1 = _decode12(r1_packed)
            if any(v >= _Q for v in r0) or any(v >= _Q for v in r1):
                raise ValueError("OT t-vector coefficient out of range")
            ht0 = _hash_t(r0_packed, parsed.request_id, index)
            ht1 = _hash_t(r1_packed, parsed.request_id, index)
            pk0 = _encode12([(r0[j] + ht1[j]) % _Q for j in range(_COEFFS)]) + rho
            pk1 = _encode12([(r1[j] + ht0[j]) % _Q for j in range(_COEFFS)]) + rho
            ss0, ct0 = MLKEM1024PublicKey.from_public_bytes(pk0).encapsulate()
            ss1, ct1 = MLKEM1024PublicKey.from_public_bytes(pk1).encapsulate()
            if (
                len(ss0) != _SS_BYTES
                or len(ss1) != _SS_BYTES
                or len(ct0) != _CT_BYTES
                or len(ct1) != _CT_BYTES
            ):
                raise ValueError("unexpected ML-KEM encapsulation size")
            label0 = s_labels0[index].to_bytes(_KAPPA_BYTES, "big")
            label1 = (s_labels0[index] ^ delta).to_bytes(_KAPPA_BYTES, "big")
            masked0 = _xor_bytes(label0, _ot_mask(session_id, index, 0, ss0))
            masked1 = _xor_bytes(label1, _ot_mask(session_id, index, 1, ss1))
            ot_section += ct0 + ct1 + masked0 + masked1

        header = (
            _MSG2_MAGIC
            + bytes((_VERSION,))
            + session_id
            + len(tables).to_bytes(4, "big")
            + len(r_labels).to_bytes(4, "big")
            + len(ot_section).to_bytes(4, "big")
            + len(permute_bits).to_bytes(4, "big")
        )
        return header + tables + r_labels + bytes(ot_section) + permute_bits
