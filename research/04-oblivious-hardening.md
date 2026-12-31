# Phase 4 (version 3): post-quantum password hardening with offline rotation

Draft, 2026-12-31. This is the riskiest direction (see
[01 §3, gap 2](01-novelty-and-prior-art.md)). This note states the barrier,
then a candidate that gets most of the way, and exactly what it gives up.

## 1. Setting (password hardening, as in Pythia and PHE)

- **Web server S:** stores the records and a long-term secret `k_S`.
- **Rate limiter R:** holds hardening keys. It answers one query per
  password guess and throttles per user. It must learn nothing about
  passwords.

Goals, after Pythia [Pythia] and PHE [PHE]:

1. **Hiding:** stealing S's database *and* S's secrets still forces one R
   query per guess.
2. **Obliviousness:** R learns nothing about passwords.
3. **Offline rotation:** R's keys change; S updates every record with one
   token, without passwords or users.
4. **Healing:** after R is compromised and keys rotate, a *later* theft from
   S gives no offline attack. The same should hold with the roles swapped.
5. **Post-quantum** throughout.

## 2. The barrier

Pythia rotates by raising every stored value to `Δ = k'/k`. That works
because its PRF has an **input-independent key update**:
`F_{k'}(x) = T_Δ(F_k(x))`. Post-quantum candidates fail at exactly this
point:

- **Lattice (LWE/LWR) key-homomorphic PRFs** are additive and only
  approximately so: `F_{k+Δ}(x) ≈ F_k(x) + F_Δ(x)`. Applying `F_Δ(x)` needs
  the secret input `x` ([BP14], [BLMR13]). The rounding error also rules out
  exact verification.
- **Isogeny group actions** would give `F_k(x) = k ⋆ H(x)` and the update
  `Δ ⋆ Y`, but only with a hash `H` into the set of curves whose relation to
  a base curve is unknown. No such hash is known for CSIDH-type sets. With
  the Naor–Reingold form instead, updating every key component again
  depends on `x`. (Analysis by the Chief; to be checked against the
  isogeny OPRF literature.)
- **Post-quantum OPRFs** (Pool, LeOPaRd, 2Hash, Albrecht–Gur, Beasley)
  offer no rotation token ([01 §3](01-novelty-and-prior-art.md)).

**Working conjecture:** the missing primitive is an *exact,
input-independent key-updatable PRF* (or an oblivious hash into a
group-action set). Without one, a post-quantum scheme must give up one of
the goals. The candidate below keeps 1, 2, 3 and 5. It keeps half of 4: it
heals after R is compromised, which is Pythia's main use case. In exchange
the rate limiter keeps per-epoch state.

## 3. Candidate: OnionPHE

Ingredients:
- a post-quantum *partially oblivious* PRF `y = F_{k_R}(uid; x)`, with `uid`
  public to R for throttling (for example LeOPaRd, or Pool with a per-user
  derived key);
- HMAC-SHA256;
- a PRF `G` (HMAC-SHA256) for masks.

R's epoch-mask keys are `Z_0, Z_1, …`. Define the mask of a record for user
`u` at version `v`, created at epoch `c`, at epoch `e`:

```
M_{c,e}(u, v) = G(Z_c, u‖v) ⊕ G(Z_{c+1}, u‖v) ⊕ … ⊕ G(Z_e, u‖v)
```

**Register / change password (epoch e).** S computes
`x = Argon2id(pw, salt)`. It runs the POPRF with R to get `y`, and sets
`h = HMAC(k_S, u‖x‖y)`. R increments the user's version `v` and returns the
base mask `G(Z_e, u‖v)`. S stores `(u, salt, c = e, v, Rec = h ⊕ G(Z_e, u‖v))`.

**Login.** S recomputes `h` from the typed password (one POPRF query,
throttled by R). It sends `T = SHA-256(Rec ⊕ h)` with `(u, c, v)`. R checks
that `v` is the user's current version, computes `M_{c,e}(u, v)`, and
answers `T == SHA-256(M)`.

**Rotate (e → e+1).** R draws `Z_{e+1}` and sends it to S as the token.
S sets `Rec ← Rec ⊕ G(Z_{e+1}, u‖v)` for every record, then deletes the
token. R keeps `Z_{e+1}`.

**Properties (arguments, not proofs):**

| Goal | Holds? | Why |
|---|---|---|
| Hiding | yes | Testing a guess needs `y`, so one throttled POPRF query per guess. Masks and `k_S` do not change that. |
| Obliviousness | yes, given a post-quantum POPRF | R sees `uid`, a hash of a pseudorandom value, and the success bit. Without `k_S` it cannot test guesses, even with salts. |
| Offline rotation, single token | yes | One 32-byte token per epoch; S applies it to every record using only public `(u, v)`. |
| Healing after R compromise at `e0` | yes | A later S theft at `e1 > e0` needs `Z_{e0+1..e1}` to unmask, and S deleted them. Old `k_R` alone is useless. `k_R` itself never rotates. |
| Healing after S compromise at `e0`, then R compromise at `e1` | **no** | R keeps every `Z_t`, so the stolen `e0` database can be unmasked, and `k_S` and `k_R` are then both known. This is the price of having no exact key-homomorphic PRF. It can be limited by refreshing records at login and dropping `Z_t` older than the oldest live record. |
| Integrity / no login oracle | yes | Exact equality of hashes. No decryption and no noise, so nothing like the [03 §1](03-attack-and-candidates.md) attack. |
| **Rollback** (proposal property 12) | **yes** | R already keeps per-user state for throttling, so it also keeps the current version `v`. Old records fail the version check. This is the trusted state that [02 §4.3](02-threat-model.md) shows is required. |
| Post-quantum | yes, given a PQ POPRF | Everything else is symmetric. |

**Relation to the barrier.** If an exact key-homomorphic PRF with public
input existed post-quantum, R could keep one cumulative key per epoch
instead of every `Z_t`. That would close the remaining healing gap. The
gap sits exactly where the missing primitive would go.

## 4. Prototype plan

`src/rpv/hardening/`, outside the single-key-holder `VerifierScheme`
interface, because this architecture has two parties:

- `RateLimiter`, `WebServer` and a protocol driver.
- The POPRF sits behind an interface. The reference implementation is a
  **non-oblivious HMAC stand-in, clearly labelled**. Obliviousness and
  post-quantum cost come from the literature (Pool: about 12 kB and under
  2 ms per query, semi-honest [Pool]). A real post-quantum POPRF in Python
  is out of scope for a few days' work.
- Tests: correctness across rotations; throttling; tamper rejection;
  rollback rejection after a password change; healing after R compromise;
  hiding after S compromise (every guess costs an R query); and a test that
  documents the failing case (S compromise followed by R compromise).
