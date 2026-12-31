# Phase 3: the login-oracle attack, two candidate schemes, and measurements

Draft, 2026-12-31. Builds on [01](01-novelty-and-prior-art.md) and
[02](02-threat-model.md). Every number here comes from code in this
repository; how to reproduce it is at the end. Status of independent
checks is listed per result.

## 1. Result: CPA-secure lattice UE leaks the whole key through logins

**Claim (hypothesis H1 in 02).** When the lattice updatable encryption
scheme LWEUE [Jiang20] stores password verifiers, an attacker who can
register an account and write its own database row recovers the
organisation's global secret key from login answers alone. With that key
it decrypts every other user's record and cracks their passwords offline.

**Demonstration** (`src/rpv/attacks/login_oracle.py`, `tests/test_attack.py`).
The attack function receives only public parameters, the attacker's own
uid, Argon2id output and records, and a login oracle returning a boolean.
For one coefficient `j` of its own record it adds an offset `δ` to
`c2_j` and binary-searches the smallest `δ` that makes login fail. That
boundary gives the noise exactly, hence one exact linear equation
`⟨s, C1[:, j]⟩ = c2_j − noise_j − ⌊q/2⌉·m_j (mod q)`. After `n` independent
equations it solves for `s` by Gaussian elimination mod `q`.

| Parameter set | Logins | Time | Outcome |
|---|---|---|---|
| Full LWEUE parameters (n = 1024, q ≈ 2^32) | 30,724 (< n·⌈log₂ q⌉ = 32,768) | ~150 s on a laptop | exact secret key; 3/3 victim passwords cracked |
| Test scale (n = 64), including after a key rotation | ~1,921 | ~2 s | exact secret key; victims cracked |

One detail: the accept/reject predicate is not monotone over the whole of
`[0, q)` (a second accepting arc wraps round near `q`), so the search runs
over `[0, 2R+1]` with `R = (q−1)/8`. That interval is below 2^30, so each
coordinate costs at most 30 logins. The total is `30·n` plus one sanity
login per own record used.

*Assumptions.* The attacker:
- can read and write its own row;
- has several of its own records under the current key (4 at n = 1024, so
  it needs re-registration, password resets, or several accounts);
- can make about `30·n` logins on its own accounts without being locked
  out.

Offline cracking also assumes the victims' salts are known (they are
stored in the clear) and that their passwords are in the dictionary.
Records must be updated to the current epoch. A stale record fails loudly
rather than corrupting the result.

**What is new and what is not.** The technique is the known key-mismatch,
plaintext-checking and IND-CPA^D boundary search (references in
[02 §6](02-threat-model.md)). What is new is that *password verification
hands this oracle to anyone who can register*.

*Scope of the claim.* The attack is demonstrated against LWEUE only.

- Every published post-quantum single-token UE scheme with one-way updates
  is CPA-only ([01](01-novelty-and-prior-art.md)). CPA-only means no
  integrity guarantee, not a demonstrated attack.
- The other lattice schemes decrypt by rounding a noisy value, just like
  LWEUE. So we *expect* the same boundary search to apply to them, but it
  was not run against them.
- The isogeny CCA schemes are a different case: they are CCA-secure, but
  not one-way.

The conclusion we can state is narrower: **a CPA-only noisy scheme gives
no guarantee in this setting, and for LWEUE the key falls. Integrity, or
an exact-match verification, is therefore a requirement, not an option.**

**Against the two candidates below** the attack had no signal. At default
parameters, 33 sampled single-bit perturbations each were all rejected. At
small parameters (EpochSlots with T = 2; RCV with n = 16), every byte of
the record was flipped at two bit positions, and every flip was rejected
(`tests/test_attack.py`).

Check status: reviewed by checker Larch, who reproduced 30,724 logins at
n = 1024 independently and found no use of forbidden information. Test
hardening Larch requested has been added: an independent login counter, cracking that fails with a wrong key, and the
exhaustive small-parameter sweep with an independently counted oracle and a
positive control. Provenance (the attack reads no key material) rests on
code review by Larch, not on a sandbox.

## 2. Candidate A: EpochSlots (pre-encryption to future epoch keys)

`src/rpv/candidates/epoch_slots.py`.

**Construction.** An offline root derives one ML-KEM-768 key pair per
epoch. The root, the key holder and the database are assumed to be
separate trust domains. The prototype simulates all three in one object,
which does not enforce that separation. A record holds `x` under a random key `d` (AES-256-GCM, uid as
associated data), plus one *slot* per epoch in a window of `T` future
epochs. Each slot wraps `d` for that epoch's public key, and carries an
HMAC under `d` binding the uid, the epoch, and the window's last epoch.
The key holder (KH) holds only the current epoch's private key. Rotation
needs **no secret token at all**: the database drops slots for past epochs.
Verification decapsulates the current slot, checks every slot MAC and the
data tag, and compares `x` in constant time.

**Why it resists the login oracle:** ML-KEM decapsulation is CCA-secure
(implicit rejection), and every byte is authenticated, so a tampered
record is rejected however it decrypts.

**Properties.** Single public token: yes. Post-quantum: yes (ML-KEM-768,
FIPS 203; AES-256). Integrity: yes, *under an assumption*. One-way: yes
(nothing can restore dropped slots). Standard assumptions only.

**Weaknesses (documented in code and tests):**

1. **Snapshot window.** A copy of the database stolen at epoch `e0` can
   still be opened by any epoch key `t < e0 + T`. Token-based UE does not
   have this weakness when tokens are kept from the thief.
2. **Public keys must stay secret.** Anyone holding the current epoch's
   public key can create a valid record with its own `d`, so the public
   keys must never reach the database. Consequence: after a KH compromise,
   records can be forged for up to `T` epochs.
3. **Expiry.** A record must be refreshed by the KH (without `x`) at least
   once every `T` epochs. This is per-record KH work, but `T` times rarer
   than re-encryption baselines.
4. **No rollback protection** (inherent without KH state; [02 §4.3](02-threat-model.md)).

This is consistent with the PKE barrier: single-token rotation with
post-compromise security needs public-key encryption [AMP19]. Here the
public-key primitive is ML-KEM, a NIST standard.

Check status: reviewed by Ilex; trailing-slot truncation was found and fixed
(final epoch now bound into the MACs); fix under review by Linden.

## 3. Candidate B: RecomputeVerifier (exact recomputation)

`src/rpv/candidates/rcv.py`.

**Observation.** In password verification the KH is given the candidate
plaintext at login. So it does not need to decrypt the stored record (the
step that leaks, §1). It can *recompute the record it expects* and compare
bytes. That needs (a) deterministic encryption: the randomness is an HMAC
of `(uid, x)` under a key derived from the epoch secret, as in the
Fujisaki–Okamoto transform; and (b) deterministic, keyless updates: the
update randomness is derived from public data, so the database and the KH
compute identical bytes.

**Properties.** Single token: yes (the base scheme's token). Post-quantum:
yes (LWE, inherited). Integrity: yes, by exact comparison. A database that
used the public key `p` from a token to mint a correctly *decrypting*
record for a victim was still rejected. One-way: inherits the base scheme.
LWEUE is bi-directional; a unidirectional base with deterministic updates
(for example Nishimaki's or Jurkiewicz–Prabucka's, derandomised) would make
RCV one-way. The construction is generic: it applies to any CI UE scheme
whose updates can be derandomised.

**Costs:**

1. **Forward security.** The KH keeps every token (equivalently every old
   key), so a KH compromise exposes all older snapshots. Expired-key leaks
   still do not expose current records only if the base is unidirectional.
2. **Verification cost grows** with epochs since the record was created or
   last refreshed: 35 ms fresh, 445 ms after 10 epochs, in this prototype.
   The deployment must call `refresh()` after each successful login and
   store the result to keep the cost small. `verify()` does not do this
   itself.
3. **Determinism.** Resetting to the same password within an epoch produces
   an identical record. This is visible to the database, and is documented.
4. **No rollback protection** (inherent; [02 §4.3](02-threat-model.md)).
5. **Deployment precondition.** The database and the KH must share the
   public matrix and the exact sampler (pinned NumPy version), or honest
   records stop verifying.

Check status: reviewed by Kauri: nothing blocks; documentation caveats and
regression tests requested (being added).

## 4. Measurements (RQ4, RQ5)

Laptop, Intel Core (16 logical CPUs), Windows 11, Python 3.14.5,
cryptography 51.0.1, NumPy 2.6.0. These are single-threaded **Python
prototypes**, so compare orders of magnitude, not exact values. Median of
5 timed batches after one warm-up batch. Argon2id at OWASP minimum
parameters takes **about 24 ms** per hash (21–28 ms across runs). That
dominates every login below except RCV's, which is about as slow.

| Scheme | Single token | PQ update | Integrity | One-way | Record | Token per rotation | Verify | KH rotation work per record | DB update per record | Verify after 10 rotations |
|---|---|---|---|---|---|---|---|---|---|---|
| HMAC pepper (today) | – | – | yes | – | 32 B | rotation impossible | 0.003 ms | – | – | – |
| AES pepper, re-encrypt in KH | no | yes | yes | yes | 70 B | 70 B × N | 0.002 ms | 0.003 ms (KH sees x) | ~0 | 0.002 ms |
| Nested UE [BEKS20] | no | yes | yes | yes | 6.5 KB | 327 B × N | 0.59 ms | 0.010 ms | 0.57 ms | 0.44 ms |
| LWEUE [Jiang20] | yes | yes | **no: key falls in 31k logins** | no | 1.0 MB | 22.9 KB once | 4.9 ms | ~0 | 37 ms | 5.2 ms |
| **EpochSlots (A)**, T = 12 | yes (public) | yes | yes* | yes | 14.1 KB | 8 B once | 0.18 ms | 0 (refresh every T epochs: 0.6 ms) | 0.01 ms | 0.13 ms |
| **RCV over LWEUE (B)** | yes | yes | yes | inherits (no) | 1.0 MB | 22.9 KB once | 35 ms | ~0 | 41 ms | 445 ms |

\* assuming epoch public keys stay secret (§2); see
`test_public_keys_allow_forgery_documented_limitation`.

"PQ update: yes" means the update mechanism uses only primitives believed
post-quantum. For AES and Nested this is the Grover argument (NIST PQC
FAQ); for EpochSlots it is ML-KEM-768 (FIPS 203). For LWEUE and RCV it is
an LWE parameter estimate that was **not** checked with the lattice
estimator (see [README](README.md)). These are arguments, not tests.

The full-size attack figure is not part of the automated tests (they use
n ≤ 64 to stay fast). Reproduce it with
`uv run python -m rpv.attacks.login_oracle --n 1024`, which takes about
3 minutes.

LWEUE and RCV were measured on 20 and 8 records (1 MB each). The others
used 200.

**Reading the table:**

- **The simple baseline is very strong.** AES re-encryption inside an HSM
  is post-quantum, tiny and fast. Its only weaknesses are per-record KH
  work at every rotation and the KH seeing `x` during rotation, and the KH
  sees `x` at every login anyway. Any new scheme must justify itself
  against this, not against HMAC.
- **EpochSlots** gives single-token, keyless rotation with integrity from
  NIST-standard primitives, at 14 KB per record (about 4 KB with a
  multi-recipient KEM [KKPP20], not implemented). It trades away
  protection of stolen snapshots within the window.
- **Plain-LWE UE is impractically large** (1 MB per password). A
  ring/module-LWE instantiation would be much smaller. For scale, an
  ML-KEM-768 ciphertext carries a 256-bit message in 1,088 bytes, which is
  about 1,000× smaller. A module-LWE UE ciphertext would be somewhat larger
  than that, because updates need noise headroom. This estimate has not
  been derived for a concrete scheme. That is not implemented here, and is the obvious next step
  for RCV.

## 5. Where this leaves the research questions

- **RQ1** (rotate without password or hash). Yes, by several routes. With
  integrity and single-token rotation together: yes, for both candidates,
  each with a stated trade-off.
- **RQ2** (adapt PQ UE to passwords). Published PQ single-token UE cannot
  be used as is (§1). Exact recomputation (RCV) is a generic adapter for
  schemes with derandomisable updates.
- **RQ3** (snapshots, expired keys, tokens). See each candidate's
  weaknesses. Neither candidate achieves everything ideal UE would. The
  open target remains a scheme with integrity, one-way updates, *and*
  forward security, from standard assumptions.
- **RQ4 / RQ5.** See §4.

## Reproduce

```
uv sync
uv run pytest -q                                  # all tests (about 2 minutes)
uv run python -m rpv.attacks.login_oracle         # attack demo (reduced n)
uv run python bench/run.py --n 200 --out bench/results/<name>.json
```

## References

As in [01](01-novelty-and-prior-art.md) and [02](02-threat-model.md), plus
[KKPP20] Katsumata, Kwiatkowski, Pintore, Prest. *Scalable Ciphertext
Compression Techniques for Post-Quantum KEMs and their Applications.*
ASIACRYPT 2020. https://eprint.iacr.org/2020/1107
