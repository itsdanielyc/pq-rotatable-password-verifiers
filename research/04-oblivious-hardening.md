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
  a base curve is unknown. That hash is a recognised open problem. Boneh,
  Kogan and Woo: "there is no known way to construct a hash function that
  maps its inputs to uniformly sampled elements in an isogeny class, without
  learning additional information about the output elements" [BKW20]. Castryck, Panny and Vercauteren:
  "how to hash into a supersingular isogeny graph without revealing a path
  to a known base curve … remains open both in the SIDH … and the CSIDH
  setting" [CPV20]. See also [BBD+24]. Meers and Riepel state that an
  updatable PRF "requires hashing into the group … still an open question
  for isogeny-based group actions" [MR24]. CSIDH OPRFs therefore use the
  Naor–Reingold form [BKW20], [HHM+24]. For that form, updating every key
  component again depends on `x`. The OPRF survey: "none of the
  non-hash-based OPRFs, namely the NR/DY-based ones, provide updatability"
  [CHL22].
- **Post-quantum OPRFs** (Pool, LeOPaRd, 2Hash, Albrecht–Gur, Beasley)
  offer no rotation token ([01 §3](01-novelty-and-prior-art.md)). The survey
  says "the literature does not provide any definition or construction of a
  UC-secure OPRF with key rotation", and calls an updatable UC-secure OPRF
  "an interesting open problem" [CHL22].
- **Exact key homomorphism is ruled out over abelian groups.** "Unbounded
  (or exact) key-homomorphic weak PRFs over abelian groups are impossible in
  the quantum world" [AMP19]. The result assumes abelian input and output
  groups, so it does not cover set-valued group-action outputs; that is the
  isogeny case above.

**Working conjecture (consistent with every source above):** the missing primitive is an *exact,
input-independent key-updatable PRF* (or an oblivious hash into a
group-action set). Without one, a post-quantum scheme must give up one of
the goals. The candidate below keeps 1, 2, 3 and 5. It keeps half of 4: it
heals after R is compromised, which is Pythia's main use case. In exchange
the rate limiter keeps per-epoch state.

## 3. Candidate: OnionPHE

Ingredients:
- a post-quantum *partially oblivious* PRF `y = F_{k_R}(uid; x)`, with `uid`
  public to R for throttling. The prototype implements one (Section 4,
  "Garbled-circuit POPRF as implemented") from a garbled AES-256 circuit
  plus ML-KEM-1024 OT; LeOPaRd or Pool with a per-user derived key would
  be alternatives for the same slot;
- HMAC-SHA256;
- a PRF `G` (HMAC-SHA256) for masks.

R's epoch-mask keys are `Z_0, Z_1, …`. Define the mask of a record for user
`u` at version `v`, created at epoch `c`, at epoch `e`:

```
M_{c,e}(u, v) = G(Z_c, u‖v) ⊕ G(Z_{c+1}, u‖v) ⊕ … ⊕ G(Z_e, u‖v)
```

**Register / change password (epoch e).** S computes
`x = Argon2id(pw, salt)`. It runs the POPRF with R to get `y`, and sets
`h = HMAC(k_S, u‖x‖y)`. For an existing user this enrollment query counts
against the same per-user budget as a login session (it increments the
failure counter immediately and is refused once locked), and the
following registration step does not reset that budget — only a
successful login check does — so a compromised S holding a captured
record and mask cannot obtain `y` for unlimited guesses through this
path either. (Side effect: a legitimate password change also uses
budget, so a change attempted near lockout can lock the account.) R
then chooses a fresh random 16-byte version `v` (not a counter), stores
it as the user's current version, and returns the base mask
`G(Z_e, u‖v)` for the new version only. S stores
`(u, salt, c = e, v, Rec = h ⊕ G(Z_e, u‖v))`.

**Login (one R session).** S opens a session by sending R the POPRF's
first message for `(u, x)` (an OT message that does not reveal `x` or the
value derived from it inside the circuit). R throttles per user at the
POPRF itself: it refuses a locked user, counts opening the session as an
attempt (incrementing the failure counter immediately), and returns the
POPRF's second message plus a fresh single-use 16-byte nonce. S finishes
the second message to obtain `y` itself, recomputes `h` from the typed
password, and sends
`T = HMAC-SHA256(key = Rec ⊕ h, msg = nonce‖u‖c‖v)` with
`(u, nonce, c, v)`. R checks that `v` is the user's current version,
`0 ≤ c ≤ e`, and that the nonce is the one it issued for the pending
session; it consumes the nonce (a nonce expires when consumed, or when a
new session opens), recomputes the tag with key `M_{c,e}(u, v)` and the
same nonce, and answers whether they match. Success resets the failure
counter; a replayed `T` fails and does not reset it. Malformed attempts
(out-of-range `c`, wrong-length `Rec`/`T`) are rejected without raising.

**Rotate (e → e+1).** R draws `Z_{e+1}` and sends it to S as the token.
S sets `Rec ← Rec ⊕ G(Z_{e+1}, u‖v)` for every record, then deletes the
token. R keeps `Z_{e+1}`.

**Properties (arguments, not proofs):**

| Goal | Holds? | Why |
|---|---|---|
| Hiding | yes, if R's per-user state is durable | Testing a guess needs `y`, so one throttled POPRF query per guess. Throttling is at the POPRF itself (a login session that counts as an attempt and is refused once locked), not only at the final check, so holding the mask does not help crack offline. The enrollment path for an existing user counts against the same budget and does not reset it, and registration always changes `v` and returns only a mask for the new version. Masks and `k_S` do not change that. Durability qualification: if R loses its per-user state, the uid is unknown to R and enrollment queries for it get no budget until re-registration creates new state, so with a captured mask the old record could then be attacked through enrollment queries; hence R's per-user state must be durable, or enrollment for unknown uids needs separate throttling. |
| Obliviousness | yes, in the model of Section 4 (malicious S, honest-but-curious R) | R sees `uid`, the client's OT message1, and the success bit, but not `x` or the circuit input derived from it. Without `k_S` it cannot test guesses, even with salts. Limits: no UC/QROM proof for the instantiated OT, and a malicious R (out of model) could mount selective-failure attacks; see Section 4. |
| Offline rotation, single token | yes | One 32-byte token per epoch; S applies it to every record using only public `(u, v)`. |
| Healing after R compromise at `e0` | yes, for snapshot compromises with an honest S that deletes tokens between them | A later S theft at `e1 > e0` needs `Z_{e0+1..e1}` to unmask, and an honest S deleted them as it applied each rotation. Old `k_R` alone is useless; `k_R` itself never rotates. A *persistently* compromised S that keeps each token as it arrives sees every `Z_t` and is outside this claim. |
| Healing after S compromise at `e0`, then R compromise at `e1` | **no** | R keeps every `Z_t`, so the stolen `e0` database can be unmasked, and `k_S` and `k_R` are then both known. This is the price of having no exact key-homomorphic PRF. It could be limited by refreshing records at login and dropping `Z_t` older than the oldest live record. This is not implemented. |
| Integrity / no login oracle | yes | Exact equality of HMAC tags bound to the single-use session nonce (`nonce‖u‖c‖v`), so a captured successful `T` cannot be replayed to reset throttling. No decryption and no noise, so nothing like the [03 §1](03-attack-and-candidates.md) attack. |
| **Rollback** (proposal property 12) | **yes, if R's per-user state is durable; fails closed on loss** | R already keeps per-user state for throttling, so it also keeps the current version `v` — a random 16-byte value, not a counter. Old records fail the version check, and because the mask binds `v`, even a re-masked old record with its `v` rewritten to the current one fails. This is the trusted state that [02 §4.3](02-threat-model.md) shows is required, and it must be durable: if it is lost and the user re-registers, R picks an unrelated random version, so old records do not match the new one — loss fails closed rather than reviving an old record. |
| Post-quantum | yes for the primitives used, with the stated proof limits | Everything else is symmetric (AES-256/HMAC/SHA-256), and the POPRF's OT is ML-KEM-1024. No QROM/UC proof is claimed for plain Yao garbling plus Masny–Rindal OT (Section 4). |

**Deployment assumptions.** The claims above assume: an authenticated
S–R channel, and only S calls R; enrollment and password change happen
only behind an authenticated user session (the prototype driver's
`register`/`change_password` do not authenticate, so a deployment must
add that check — otherwise anyone could re-enroll an existing uid,
subject only to that uid's budget); a lockout recovery policy, which is
out of scope; the in-flight session `(nonce, T)` is protected by the
S–R channel; and "rejected without raising" applies to the inputs of
`check_login` as presented to R, not to a corrupted stored salt on S
(`prepare_login` computes Argon2id with the stored salt before its
guard, so a corrupt salt may still raise there).

**Relation to the barrier.** If an exact key-homomorphic PRF with public
input existed post-quantum, R could keep one cumulative key per epoch
instead of every `Z_t`. That would close the remaining healing gap. The
gap sits exactly where the missing primitive would go.

## 3a. Closest prior work

No scheme found keeps the rate limiter's PRF key fixed and heals through a
rotatable mask layer, or uses the rate limiter's per-user state for
rollback (negative web search, 2026-12-31).

- **HildeGUARD** [BGS25] encrypts records under a server symmetric key, but
  rotates the rate limiter's discrete-log PRF key too. Not post-quantum.
- **UC-PHE** [AB+25] keeps `k_S + k_R` constant across rotations, using
  bilinear groups. Not post-quantum.
- **PW-Hero** [JWW22] uses a discrete-log token. It keeps per-user
  rate-limit counters, but no rollback check was found.
- **Poddar et al.** [Poddar26] is lattice-based, but rotates **per user**:
  about 2.3 kB and 1.3 ms per user, sent online by the secure server.
  OnionPHE's token is 32 bytes for all users.

Post-quantum *partially oblivious* PRFs for the POPRF slot: LeOPaRd
(malicious security, about 138 kB, per-tag query bound by counting)
[LeOPaRd]; Pool (semi-honest, 11.9 kB, under 2 ms) [Pool]; and the Torus
POPRF (amortised 10 kB plus a 2.5 MB setup) [ADDG24]. Any OPRF can also be
turned into a POPRF with per-tag derived keys [CHL22].

## 4. Prototype plan

`src/rpv/hardening/`, outside the single-key-holder `VerifierScheme`
interface, because this architecture has two parties:

- `RateLimiter`, `WebServer` and a protocol driver.
- The POPRF is implemented for real in `src/rpv/hardening/gc_poprf.py`:
  a garbled-circuit POPRF (below), about 0.36 s and about 1.4 MB of
  messages per evaluation in this Python prototype. (For scale, the
  literature's Pool is about 12 kB and under 2 ms per query, semi-honest
  [Pool]; the garbled-circuit route trades that efficiency for
  malicious-evaluator security from symmetric cryptography plus ML-KEM.)
- Tests: correctness across rotations; throttling; tamper rejection;
  rollback rejection after a password change; healing after R compromise;
  hiding after S compromise (every guess costs an R query); and a test that
  documents the failing case (S compromise followed by R compromise).

**Garbled-circuit POPRF as implemented (`src/rpv/hardening/gc_poprf.py`).**
This is the construction of Faller, Ottenhues and Ottenhues [FOO23] (R
garbles, S evaluates), with the semi-honest garbler / malicious evaluator
split used here: **R is honest-but-curious, S may be malicious**. The PRF
is, with `len(uid)` a 4-byte big-endian length,

```
k_uid = HMAC-SHA256(k_R, "rpv-gc-poprf-key" || len(uid) || uid)
P     = SHA-256("rpv-gc-poprf-in" || len(uid) || uid || x)[:16]
y     = SHA-256("rpv-gc-poprf-out" || len(uid) || uid || AES-256_{k_uid}(P))
```

R derives `k_uid` and garbles the vendored Bristol Fashion AES-256 circuit
(8,832 AND gates; `src/rpv/hardening/circuits/`, BSD-2-clause licence
therein; wire offset `i` carries bit `i` of the big-endian integer, checked
against FIPS-197 C.3) with free-XOR and half-gates [ZRE15] and
point-and-permute. Labels are 256-bit Python ints under a fresh global
`Delta` (odd) and fresh 32-byte server session id per evaluation, with
`H(label) = SHA-256(session_id || gate_index || slot || label)`; a garbled
circuit is never reused. S supplies the 128 bits of `P` by 128
Masny–Rindal endemic OTs [MR19] over ML-KEM-1024: per bit S generates a
fresh ML-KEM-1024 keypair, sends a uniform unchosen t-vector `r_{1-b}`
and `r_b = t* - H_t(r_{1-b}) (mod 3329)` with one rho for both branches
(lossless 12-bit t); R checks every coefficient is below 3329, forms
`pk_0 = r_0 + H_t(r_1)` and `pk_1 = r_1 + H_t(r_0)`, encapsulates under
both and sends each label masked with
`SHAKE-256("rpv-gc-ot" || session_id || index || branch || ss)`. `H_t`
is rejection sampling of 12-bit values from SHAKE-256 (reject `>= 3329`,
never bytes mod 3329) domain-separated by a per-request client identifier
and the OT index — that identifier must be S-chosen because S computes
`H_t` while forming msg1, before R's session id exists; R's session id
instead binds the garbling hashes and OT label masks in msg2. The flow
is two moves (`request`/`respond`/`finish`, `ValueError` only from
`respond` on malformed msg1); `finish` returns a random `y` on any
failure instead of revealing how it failed.

Measured on this machine (Windows, Python 3.14, `cryptography` 51):
msg1 is 397,357 bytes and msg2 is 983,109 bytes (565,248 bytes of
half-gate tables, 409,600 bytes of OT responses, 8,192 bytes of R input
labels, plus headers and 16 permute bytes); one evaluation takes about
0.36 s in total (request about 0.12 s, respond about 0.18 s, finish about
0.06 s). Each login and each enrollment costs one such evaluation, on top
of Argon2id.

Honest limits. (i) *No QROM/UC proof exists for plain Yao garbling plus
Masny–Rindal ML-KEM OT as instantiated here*: Bartusek and Januzelli
[eprint 2026/2280] show Masny–Rindal OT is not UC-secure in the QROM,
while establishing game-based security notions for it; the claim made
here is therefore only the game-based one (a malicious S gets one label
per input wire per counted query; an honest-but-curious R does not learn
the choice bits), not a UC simulation claim. (ii) A *malicious* R is out
of model and could garble a wrong circuit to mount selective-failure
attacks on bits of `P(x)`; S's no-reveal behaviour in `finish` (random
`y`, login continues and simply fails) mitigates this only to the extent
that nothing observable distinguishes the failure — it does not prevent
the attack in principle. (iii) This is a Python prototype: no
constant-time guarantees, and the per-login bandwidth and time above are
three orders of magnitude worse than dedicated POPRFs such as Pool.

## References

Opened by the Olive scout, 2026-12-31, unless they appear in [01](01-novelty-and-prior-art.md):

- [AB+25] Abdolmaleki, Baecker, Gerhart, Graf, Khalili, Rausch, Schröder. *Universally Composable Password-Hardened Encryption.* ASIACRYPT 2025. https://eprint.iacr.org/2025/1647
- [ADDG24] Albrecht, Davidson, Deo, Gardham. *Crypto Dark Matter on the Torus: Oblivious PRFs from shallow PRFs and TFHE.* EUROCRYPT 2024. https://eprint.iacr.org/2023/232
- [AMP19] Alamati, Montgomery, Patranabis. *Symmetric Primitives with Structured Secrets.* CRYPTO 2019. https://eprint.iacr.org/2019/608
- [BBD+24] Booher et al. *Failing to hash into supersingular isogeny graphs.* arXiv:2205.00135. https://arxiv.org/abs/2205.00135
- [BGS25] Baecker, Gerhart, Schröder. *Password-Hardened Encryption Revisited.* ASIACRYPT 2025. https://eprint.iacr.org/2025/1453
- [BKW20] Boneh, Kogan, Woo. *Oblivious Pseudorandom Functions from Isogenies.* ASIACRYPT 2020. https://eprint.iacr.org/2020/1532
- [BJ26] Bartusek, Januzelli. *Natural Barriers to Quantum Extraction: On the Post-Quantum (In)security of (O)EKE and Masny-Rindal OT.* ePrint 2026/2280. https://eprint.iacr.org/2026/2280
- [CHL22] Casacuberta, Hesse, Lehmann. *SoK: Oblivious Pseudorandom Functions.* https://eprint.iacr.org/2022/302
- [CPV20] Castryck, Panny, Vercauteren. *Rational isogenies from irrational endomorphisms.* EUROCRYPT 2020. https://eprint.iacr.org/2019/1202
- [FOO23] Faller, Ottenhues, Ottenhues. *Composable Oblivious Pseudo-Random Functions via Garbled Circuits.* ePrint 2023/1176. https://eprint.iacr.org/2023/1176
- [HHM+24] Heimberger, Hennerbichler, Meisingseth, Ramacher, Rechberger. *OPRFs from Isogenies: Designs and Analysis.* AsiaCCS 2024. https://eprint.iacr.org/2023/639
- [JWW22] Jia, Wu, Wang. *Reliable Password Hardening Service with Opt-Out* (the PW-Hero scheme). SRDS 2022. https://eprint.iacr.org/2022/792
- [MR19] Masny, Rindal. *Endemic Oblivious Transfer.* CCS 2019. https://eprint.iacr.org/2019/706
- [MR24] Meers, Riepel. *CCA Secure Updatable Encryption from Non-Mappable Group Actions.* PQCrypto 2024. https://eprint.iacr.org/2024/499
- [ZRE15] Zahur, Rosulek, Evans. *Two Halves Make a Whole: Reducing Data Transfer in Garbled Circuits Using Half Gates.* EUROCRYPT 2015. https://eprint.iacr.org/2015/756
- [Pythia], [PHE], [Pool], [LeOPaRd], [BP14], [BLMR13], [Poddar26]: see 01.
