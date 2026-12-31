"""Login-oracle key recovery against LWEUE (no integrity => plaintext oracle).

Hypothesis demonstrated: LWEUE is only CPA-secure, so a record can be
rewritten at will.  An attacker who registers its own account, writes its
own database row, and can repeatedly log in with its own password gets a
``login(record) -> bool`` oracle.  For one coordinate ``j`` of its own
record, adding ``delta`` to ``c2[j]`` shifts the decrypted value by
``delta``.  Login still succeeds iff the shifted value stays within the
rounding radius ``R = (q-1)//8`` of the known centre
``offset*m[j]`` (``offset = (q-1)//2``, ``m`` the attacker's own
SHA-256 binding bits).  The predicate is monotone in ``delta`` on
``[0, 2R+1]``, so binary search finds the first failing ``delta*``
``= R - noise[j] + 1``, hence ``noise[j]`` exactly, hence the exact
linear equation ``<s, C1[:,j]> = c2[j] - noise[j] - offset*m[j] (mod q)``.
Collecting ``n`` independent coordinates and solving mod the prime
``q`` recovers the global secret ``s`` from login answers alone; every
other user's record can then be decrypted offline and dictionary-cracked.

Structural separation: :func:`recover_secret` receives only public
parameters (``params.n/q/t``), the attacker's own uid/x and own
records, and the login oracle.  It never sees a key object and calls no
scheme decryption helper.  Only the demo orchestrator (:func:`run_demo`),
after the attack has returned, decrypts victims' records -- with the
*recovered* key.

Run as ``python -m rpv.attacks.login_oracle`` for a printed summary.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

import numpy as np

from ..hashing import TEST_ONLY, argon2id_hash
from ..lattice.lweue import LWEUE, LWEUEKey

__all__ = [
    "AttackResult",
    "DemoResult",
    "PerturbationResult",
    "candidate_no_signal_checks",
    "check_no_signal",
    "count_accepted_perturbations",
    "recover_secret",
    "run_demo",
]

LoginOracle = Callable[[bytes], bool]


class _PublicParams(Protocol):
    """The only parameter fields the attack may read."""

    n: int
    q: int
    t: int


@dataclass(frozen=True)
class AttackResult:
    s: np.ndarray  # recovered secret, shape (n,), entries in [0, q)
    logins: int  # login-oracle queries used (incl. one sanity check per probed record)
    equations: int  # independent coordinates probed (= n on success)
    records_used: int  # distinct own records probed


@dataclass(frozen=True)
class DemoResult:
    recovered_s: np.ndarray
    true_s: np.ndarray  # ground truth for demo reporting only; attack never sees it
    logins: int
    equations: int
    attack_seconds: float
    total_seconds: float
    cracked: dict[bytes, str]
    expected: dict[bytes, str]
    rotations: int
    n: int
    q: int

    @property
    def key_recovered(self) -> bool:
        return bool(np.array_equal(self.recovered_s, self.true_s))


@dataclass(frozen=True)
class PerturbationResult:
    scheme_name: str
    accepted: int
    tried: int


# --------------------------------------------------------------------------
# Modular linear algebra mod prime q (numpy uint64: products of residues
# are < (2^32)^2 <= 2^64, hence exact in uint64 before reduction mod q).
# --------------------------------------------------------------------------


def _forward_eliminate(mat: np.ndarray, q: int, n_pivot_cols: int, perm: np.ndarray) -> list[tuple[int, int, int]]:
    """In-place forward elimination; returns (row, col, original_row) pivots."""
    rows = mat.shape[0]
    pivots: list[tuple[int, int, int]] = []
    r = 0
    for c in range(n_pivot_cols):
        if r >= rows:
            break
        nz = np.flatnonzero(mat[r:, c])
        if nz.size == 0:
            continue
        p = r + int(nz[0])
        if p != r:
            mat[[r, p]] = mat[[p, r]]
            perm[[r, p]] = perm[[p, r]]
        inv = pow(int(mat[r, c]), -1, q)
        if inv != 1:
            mat[r] = ((mat[r].astype(np.uint64) * np.uint64(inv)) % np.uint64(q)).astype(np.int64)
        if r + 1 < rows:
            factors = mat[r + 1 :, c].copy()
            if np.any(factors):
                upd = (factors[:, None].astype(np.uint64) * mat[r][None, :].astype(np.uint64)) % np.uint64(q)
                mat[r + 1 :] = np.mod(mat[r + 1 :] - upd.astype(np.int64), q)
        pivots.append((r, c, int(perm[r])))
        r += 1
    return pivots


def _solve_mod(a_mat: np.ndarray, b_vec: np.ndarray, q: int) -> np.ndarray:
    """Solve A s = b (mod q) for square invertible A, via elimination + back-substitution."""
    n = a_mat.shape[0]
    mat = np.hstack([a_mat, b_vec.reshape(-1, 1)]).astype(np.int64)
    perm = np.arange(n)
    pivots = _forward_eliminate(mat, q, n, perm)
    if [c for _, c, _ in pivots] != list(range(n)):
        raise ValueError("coefficient matrix is singular mod q")
    sol = np.zeros(n, dtype=np.int64)
    for i in range(n - 1, -1, -1):
        acc = int(mat[i, n]) - sum(int(mat[i, j]) * int(sol[j]) for j in range(i + 1, n))
        sol[i] = acc % q
    return sol


# --------------------------------------------------------------------------
# The attack.  Inputs are exactly the attacker capabilities from the brief.
# --------------------------------------------------------------------------


def _own_binding_bits(my_uid: bytes, my_x: bytes, t: int) -> list[int]:
    digest = hashlib.sha256(len(my_uid).to_bytes(8, "big") + bytes(my_uid) + bytes(my_x)).digest()
    return [(digest[j // 8] >> (7 - j % 8)) & 1 for j in range(t)]


def _parse_own_record(record: bytes, n: int, t: int, q: int) -> tuple[np.ndarray, np.ndarray]:
    """Public record layout: C1 (n x t, row-major LE uint32) || c2 (t)."""
    if len(record) != (n * t + t) * 4:
        raise ValueError(f"own record has length {len(record)}, expected {(n * t + t) * 4}")
    flat = np.frombuffer(bytes(record), dtype="<u4").astype(np.int64)
    c1 = (flat[: n * t].reshape(n, t) % q).astype(np.int64)
    c2 = (flat[n * t :] % q).astype(np.int64)
    return c1, c2


def recover_secret(
    params: _PublicParams,
    records: list[bytes] | tuple[bytes, ...],
    my_uid: bytes,
    my_x: bytes,
    login: LoginOracle,
) -> AttackResult:
    """Recover the current global secret ``s`` using only login answers.

    ``params`` needs only ``.n/.q/.t``. ``records`` are the attacker's own
    current records; ``login(record_bytes)`` models writing the record into
    the attacker's own row and logging in with its own password.
    """
    n, q, t = int(params.n), int(params.q), int(params.t)
    if n < 1 or t < 1 or q < 3 or q > 2**32:
        raise ValueError("need n>=1, t>=1 and 3<=q<=2^32 (residues must fit uint64 products)")
    offset = (q - 1) // 2
    radius = (q - 1) // 8  # dist*8 < q  <=>  dist <= radius, for integer dist
    hi = 2 * radius + 1  # first-failing delta lies in [1, hi]; predicate monotone on [0, hi]
    if hi > offset:
        raise ValueError("rounding radius too large for binary search")
    bits = _own_binding_bits(my_uid, my_x, t)
    parsed = [_parse_own_record(rec, n, t, q) for rec in records]
    if not parsed:
        raise ValueError("at least one own record is required")

    # Choose n independent C1 columns *before* spending any logins: the
    # columns are public (they sit in the attacker's own records).
    cand_rows = [c1.T for c1, _ in parsed]
    cand_meta = [(ri, j) for ri in range(len(parsed)) for j in range(t)]
    cand = np.vstack(cand_rows).astype(np.int64) if cand_rows else np.zeros((0, n), dtype=np.int64)
    perm = np.arange(cand.shape[0])
    pivots = _forward_eliminate(cand, q, n, perm)
    if len(pivots) < n:
        raise ValueError(
            f"own records give only rank {len(pivots)} < n={n}; supply more own records"
        )
    selected = [cand_meta[orig] for _, _, orig in pivots[:n]]
    by_record: dict[int, list[int]] = {}
    for ri, j in selected:
        by_record.setdefault(ri, []).append(j)

    logins = 0

    def counted(rec: bytes) -> bool:
        nonlocal logins
        logins += 1
        return bool(login(rec))

    a_rows: list[np.ndarray] = []
    b_vals: list[int] = []
    for ri, cols in by_record.items():
        base = bytes(records[ri])
        if not counted(base):
            raise ValueError(f"own record {ri} does not verify; oracle/search assumptions fail")
        template = bytearray(base)
        c2_pos = n * t * 4
        c1, c2 = parsed[ri]
        for j in cols:
            orig_c2 = int(c2[j])
            pos = c2_pos + 4 * j
            lo, hi_j = 0, hi  # login(lo) true, login(hi_j) false (invariant)
            while hi_j - lo > 1:
                mid = (lo + hi_j) // 2
                template[pos : pos + 4] = ((orig_c2 + mid) % q).to_bytes(4, "little")
                if counted(bytes(template)):
                    lo = mid
                else:
                    hi_j = mid
            template[pos : pos + 4] = orig_c2.to_bytes(4, "little")
            noise = radius - hi_j + 1  # delta* = radius - noise + 1
            a_rows.append(c1[:, j].copy())
            b_vals.append((orig_c2 - noise - offset * bits[j]) % q)

    secret = _solve_mod(np.array(a_rows, dtype=np.int64), np.array(b_vals, dtype=np.int64), q)

    # Free self-check with the recovered candidate only (no oracle, no key):
    # it must decrypt every probed own record to the attacker's binding bits.
    for ri in by_record:
        c1, c2 = parsed[ri]
        for j in range(t):
            dot = sum(int(secret[i]) * int(c1[i, j]) for i in range(n)) % q
            v = (int(c2[j]) - dot) % q
            d0 = min(v, q - v)
            gap1 = abs(v - offset)
            d1 = min(gap1, q - gap1)
            in0, in1 = d0 <= radius, d1 <= radius
            if in0 == in1 or (1 if in1 else 0) != bits[j]:
                raise RuntimeError("recovered candidate fails own-record self-check")
    return AttackResult(s=secret, logins=logins, equations=len(selected), records_used=len(by_record))


# --------------------------------------------------------------------------
# Generic no-signal check: perturbing a record must never be accepted by a
# scheme with integrity.
# --------------------------------------------------------------------------


def _default_positions(length: int, max_positions: int) -> list[int]:
    if length <= 0 or max_positions <= 0:
        return []
    step = max(1, length // max_positions)
    pos = list(range(0, length, step))[:max_positions]
    if pos[-1] != length - 1:
        pos.append(length - 1)
    return pos


def count_accepted_perturbations(
    record: bytes,
    login: LoginOracle,
    *,
    positions: list[int] | None = None,
    masks: tuple[int, ...] = (0x01,),
    max_positions: int = 32,
) -> PerturbationResult:
    record = bytes(record)
    if not login(record):
        raise ValueError("base record does not verify under the login oracle")
    if positions is None:
        positions = _default_positions(len(record), max_positions)
    accepted = tried = 0
    for pos in positions:
        for mask in masks:
            bad = bytearray(record)
            bad[pos] ^= mask
            tried += 1
            if login(bytes(bad)):
                accepted += 1
    return PerturbationResult(scheme_name="", accepted=accepted, tried=tried)


def check_no_signal(scheme, *, max_positions: int = 32) -> PerturbationResult:
    """Perturb-and-login against any VerifierScheme; integrity => accepted 0."""
    uid = b"alice"
    x = hashlib.sha256(b"rpv-no-signal-check-x").digest()
    key = scheme.keygen()
    record = scheme.protect(key, uid, x)

    def login(rec: bytes) -> bool:
        return bool(scheme.verify(key, uid, x, rec))

    result = count_accepted_perturbations(record, login, max_positions=max_positions)
    return PerturbationResult(
        scheme_name=str(getattr(scheme.info, "name", type(scheme).__name__)),
        accepted=result.accepted,
        tried=result.tried,
    )


def candidate_no_signal_checks(*, max_positions: int = 32) -> list[PerturbationResult]:
    """Run the no-signal check for candidate schemes that import."""
    results: list[PerturbationResult] = []
    for path in (
        "rpv.candidates.rcv:RecomputeVerifier",
        "rpv.candidates.epoch_slots:EpochSlots",
        "rpv.candidates.mrcv:ModuleRCV",
    ):
        mod_name, cls_name = path.split(":")
        try:
            mod = importlib.import_module(mod_name)
        except (ModuleNotFoundError, ImportError):
            continue
        scheme = getattr(mod, cls_name)()
        results.append(check_no_signal(scheme, max_positions=max_positions))
    return results


# --------------------------------------------------------------------------
# Demo orchestrator.  Everything here except the recover_secret() call may
# use the scheme/key; the cracking phase uses only the recovered key.
# --------------------------------------------------------------------------


def _dictionary(size: int) -> list[bytes]:
    words = [
        "password", "qwerty", "dragon", "monkey", "shadow", "sunshine",
        "princess", "football", "welcome", "master", "freedom", "hello",
        "summer", "winter", "coffee", "garden", "river", "mountain",
        "purple", "silver", "golden", "happy", "secret", "banana",
        "orange", "violet", "harbor", "meadow", "falcon", "ember",
        "willow", "cobalt", "marble", "velvet", "saffron", "juniper",
        "atlantis", "horizon", "monsoon", "cascade",
    ]
    return [f"{words[i % len(words)]}{i // len(words):04d}".encode() for i in range(size)]


def _salt(label: bytes) -> bytes:
    return hashlib.sha256(label).digest()[:16]


def run_demo(
    *,
    n: int = 128,
    seed: int = 20240601,
    rotations: int = 0,
    n_victims: int = 3,
    dictionary_size: int = 1000,
) -> DemoResult:
    if rotations < 0 or n_victims < 1 or dictionary_size < n_victims:
        raise ValueError("need rotations>=0, n_victims>=1, dictionary_size>=n_victims")
    start = time.perf_counter()
    scheme = LWEUE(n=n, seed=seed)
    dictionary = _dictionary(dictionary_size)
    key = scheme.keygen()

    victim_uids = [f"victim{i}".encode() for i in range(n_victims)]
    victim_picks = [((i * dictionary_size) // n_victims + 3) % dictionary_size for i in range(n_victims)]
    victim_passwords = {uid: dictionary[pick] for uid, pick in zip(victim_uids, victim_picks)}
    victim_salts = {uid: _salt(b"victim-salt-" + uid) for uid in victim_uids}
    victim_records = {
        uid: scheme.protect(key, uid, argon2id_hash(pw, victim_salts[uid], TEST_ONLY))
        for uid, pw in victim_passwords.items()
    }

    atk_uid = b"mallory"
    atk_x = argon2id_hash(b"mallory-choice-1", _salt(b"attacker-salt"), TEST_ONLY)
    n_atk_records = (n + scheme.params.t - 1) // scheme.params.t + 1
    atk_records = [scheme.protect(key, atk_uid, atk_x) for _ in range(n_atk_records)]

    for _ in range(rotations):
        new_key = scheme.keygen()
        all_records = list(victim_records.values()) + atk_records
        toks = scheme.tokens(key, new_key, [scheme.header(r) for r in all_records])
        victim_records = {
            uid: scheme.apply(toks[i], rec) for i, (uid, rec) in enumerate(victim_records.items())
        }
        atk_records = [scheme.apply(toks[len(victim_records) + i], r) for i, r in enumerate(atk_records)]
        key = new_key

    def login(rec: bytes) -> bool:
        return bool(scheme.verify(key, atk_uid, atk_x, rec))

    attack_start = time.perf_counter()
    result = recover_secret(scheme.params, atk_records, atk_uid, atk_x, login)
    attack_seconds = time.perf_counter() - attack_start

    # Offline phase: decrypt with the RECOVERED secret only (decrypt_bits
    # reads only key.s, so p is left zero) and dictionary-crack each victim.
    recovered_key = LWEUEKey(
        s=result.s.copy(), p=np.zeros(scheme.params.m, dtype=np.int64), epoch=key.epoch
    )
    cracked: dict[bytes, str] = {}
    for uid in victim_uids:
        target = scheme.decrypt_bits(recovered_key, victim_records[uid])
        for cand in dictionary:
            cand_x = argon2id_hash(cand, victim_salts[uid], TEST_ONLY)
            digest = hashlib.sha256(len(uid).to_bytes(8, "big") + uid + cand_x).digest()
            if digest == target:
                cracked[uid] = cand.decode()
                break

    return DemoResult(
        recovered_s=result.s,
        true_s=key.s.copy(),
        logins=result.logins,
        equations=result.equations,
        attack_seconds=attack_seconds,
        total_seconds=time.perf_counter() - start,
        cracked=cracked,
        expected={uid: pw.decode() for uid, pw in victim_passwords.items()},
        rotations=rotations,
        n=n,
        q=scheme.params.q,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="LWEUE login-oracle attack demo")
    parser.add_argument("--n", type=int, default=128, help="LWE dimension (default 128; 1024 is the prototype default)")
    parser.add_argument("--rotations", type=int, default=0)
    parser.add_argument("--victims", type=int, default=3)
    parser.add_argument("--dictionary-size", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=20240601)
    parser.add_argument("--skip-candidate-checks", action="store_true")
    args = parser.parse_args(argv)

    res = run_demo(
        n=args.n, seed=args.seed, rotations=args.rotations,
        n_victims=args.victims, dictionary_size=args.dictionary_size,
    )
    print(f"LWEUE login-oracle attack (n={res.n}, q={res.q}, rotations={res.rotations})")
    print(f"  logins used:        {res.logins} ({res.equations} equations)")
    print(f"  attack time:        {res.attack_seconds:.2f}s (total {res.total_seconds:.2f}s)")
    print(f"  secret recovered:   {res.key_recovered}")
    print(f"  cracked passwords:  {len(res.cracked)}/{len(res.expected)}")
    for uid in sorted(res.cracked):
        print(f"    {uid.decode()}: {res.cracked[uid]}")
    if not res.key_recovered or res.cracked != res.expected:
        print("  DEMO FAILED: recovery or cracking mismatch")
        return 1
    if not args.skip_candidate_checks:
        for check in candidate_no_signal_checks():
            print(f"  no-signal {check.scheme_name}: accepted {check.accepted}/{check.tried} perturbations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
