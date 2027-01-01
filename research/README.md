# Research: post-quantum rotatable password verifiers

Status page for the proposal *Post-Quantum Rotatable Password Verifiers*.
Work is on branch `research/rotatable-verifiers` (one commit per accepted
step; `git log` shows which checker reviewed what).

## Findings, in one page (2026-12-31)

1. **The problem is real but mostly solved in practice.**
   - Changing an HMAC pepper forces password resets (OWASP), and NIST gives
     no rotation method.
   - Encrypting the Argon2id output with AES and re-encrypting inside an HSM
     (proposal §4) is already published practice, and it is already
     post-quantum.
   - [01](01-novelty-and-prior-art.md)
2. **The open gap is narrow.** No published scheme found is post-quantum,
   rotates with a single token, *and* has both integrity and one-way
   updates. Two independent literature checks confirmed this.
   [01](01-novelty-and-prior-art.md)
3. **New result: login is a key-recovery oracle.** Every published
   post-quantum single-token updatable encryption scheme with one-way
   updates is CPA-only, so it gives no guarantee when used as a password
   verifier.
   - For LWEUE, anyone who can register and write their own row recovers
     the organisation's whole key from login answers: **30,724 logins at
     full parameters (about 2.5 minutes); exact key; victims' passwords
     cracked.**
   - The attack needs several of the attacker's own records and about
     `30·n` logins without lockout.
   - It was not run against the other schemes. They share LWEUE's noisy
     decryption, so it is expected to apply.
   - The technique is known (key-mismatch and IND-CPA^D attacks); the
     application to password verifiers was not found in the literature.
   - [02](02-threat-model.md), [03 §1](03-attack-and-candidates.md)
4. **Rollback protection needs trusted state** at the key holder. This is
   inherent whenever the database applies the tokens.
   [02 §4.3](02-threat-model.md)
5. **Version 2: candidate schemes**, each closing the gap with a
   stated trade-off. [03 §2–3](03-attack-and-candidates.md)
   - **EpochSlots** (ML-KEM-768 + AES): tokenless rotation, integrity and
     one-way updates from NIST-standard primitives; 14 KB per record.
     Trade-offs:
     - stolen snapshots stay open to epoch keys for a window of `T`
       epochs;
     - the epoch public keys must stay secret.
   - **RecomputeVerifier** (generic adapter): the key holder recomputes the
     expected record from the candidate password and compares bytes, so a
     tampered record reveals nothing. Trade-offs:
     - the key holder keeps the token history, which costs forward
       security;
     - login cost grows with epochs since the record was created.
   - **ModuleRCV** (Module-LWE version of RCV, done): the same exact
     recomputation over Module-LWE key switching, so records are about
     4.6 KB (not 1 MB) and updates are one-way — an old key plus a token
     does not give the new key. Caveats, plainly: it is
     backward-leak unidirectional (the new key plus the tokens
     re-derives every older key, so a key-holder compromise at epoch
     `e` exposes every older snapshot); same-uid-and-password records
     within an epoch are byte-identical (determinism leak); rollback is
     not prevented (needs key-holder state, [02 §4.3](02-threat-model.md));
     the security level is an estimate by analogy (same `q` and secret
     distribution as ML-DSA, module rank 5, `n = 1280`), not run through
     the lattice estimator; noise grows by roughly 3,970 (std) per
      rotation, accumulating as about 3,970·sqrt(t) (about 28k at 50,
      about 56k at 200 rotations, `q/4` margin about 2.1 million), and
      rekey resets the noise, so decryption stays correct for thousands
     of rotations. A retired secret stays sensitive for records created
     at or before its epoch (offline dictionary attacks and forgeries
     claiming that creation epoch) until those records are rekeyed to
     the current epoch and old creation epochs retired.
6. **Version 1: measurements** of the benchmarked schemes (the six
   version-1 schemes plus ModuleRCV) are in
   [03 §4](03-attack-and-candidates.md). The AES-in-HSM baseline is very
   hard to beat on cost. Plain-LWE updatable encryption costs about 1 MB
   per password.
7. **Version 3: post-quantum hardening with rotation (OnionPHE).**
   [04](04-oblivious-hardening.md)
   - The barrier is confirmed in the literature: no exact key-homomorphic
     post-quantum PRF, and no hash into isogeny sets.
   - The candidate keeps hiding, rate limiting, single-token rotation,
     healing after a rate-limiter compromise, and rollback protection.
   - Its documented gap: no healing when the server is compromised first
     and the rate limiter later.
   - The prototype now implements a real post-quantum POPRF: a
     garbled AES-256 circuit (R garbles, S evaluates) with ML-KEM-1024
     OT for S's input bits — about 397 KB + 983 KB of messages and
     0.36 s per evaluation in Python, with the proof limits stated in
     [04 §4](04-oblivious-hardening.md).

## Documents

| | Content | Status |
|---|---|---|
| [01](01-novelty-and-prior-art.md) | Literature review and novelty | checked twice (Birch, Cedar) |
| [02](02-threat-model.md) | Threat model and definitions | draft; Fern checked the attack's novelty |
| [03](03-attack-and-candidates.md) | Attack, versions 1 and 2, measurements | draft; every result checked (see the file) |
| [04](04-oblivious-hardening.md) | Version 3 design and barrier | draft; barrier checked (Olive); prototype attacked (Pine, Rue) |

## What is not done or not proven

- **No independent human review.** All design and checking was done by AI
  agents. Treat every construction here as unaudited.
- **No formal security proofs.** Everything is an argument plus tests.
- **ModuleRCV and OnionPHE parameters not run through the lattice
  estimator** (ModuleRCV is sized by analogy to ML-DSA); no UC/QROM proof
  for the garbled-circuit + ML-KEM OT combination.
- **LWEUE security level not checked with the lattice estimator.**
  - The code aims at about 128-bit classical security, by analogy.
  - A checker's replica of the estimator's primal attack (2026-12-31; not
    in this repo) gave about 200-bit core-SVP.
  - Dual and hybrid attacks were not run.
- **Python prototypes.** Timings show orders of magnitude only. The older
  prototypes (LWEUE, RCV) use PCG64 sampling; ModuleRCV and the GC-POPRF
  use SHAKE/`secrets`. No constant-time guarantees beyond `compare_digest`.
  The [rotapass](https://github.com/itsdanielyc/rotapass) service adds
  production-style engineering around ModuleRCV, not a security audit.
- **Not implemented:**
  - multi-recipient KEM compression for EpochSlots (about 4 KB per record).

## Code

- `src/rpv/interface.py`: the scheme interface.
- `src/rpv/baselines/`: HMAC pepper, AES pepper, Nested.
- `src/rpv/lattice/`: LWEUE.
- `src/rpv/candidates/`: EpochSlots, RCV, and a re-export of ModuleRCV
  from the rotapass package, which owns its code and tests.
- `src/rpv/attacks/`: the login-oracle attack.
- `src/rpv/hardening/`: OnionPHE and the garbled-circuit POPRF.
- `tests/`: `test_conformance.py` is the acceptance suite every scheme must
  pass.
- `bench/run.py`: the benchmark; results are in `bench/results/`.

Run:

```
uv sync
uv run pytest -q                              # all tests, about 2 minutes
uv run python -m rpv.attacks.login_oracle     # attack demo
uv run python bench/run.py --n 200 --out bench/results/<name>.json
```
