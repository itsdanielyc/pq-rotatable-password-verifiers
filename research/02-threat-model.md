# Phase 2: System model, threat model and security definitions

Draft, 2026-12-31. Builds on [01-novelty-and-prior-art.md](01-novelty-and-prior-art.md).
Notation follows the updatable encryption (UE) literature [LT18], [EPRS17],
adapted to password verification. Proofs are not given here. Where a claim
is an argument rather than a proof it says so.

## 1. Parties and data

| Party | Holds | Trust |
|---|---|---|
| **User** | password `pw` | honest, or the adversary for accounts it registers |
| **Login server (LS)** | nothing secret; computes `X = Argon2id(pw, salt)` | honest; may be compromised (sees passwords as typed, out of scope) |
| **Key holder (KH)** | current epoch key `k_e`; optionally a small trusted state `σ` | honest; can be *corrupted at a given epoch* (key exposure) |
| **Database server (DB)** | records `(uid, salt, params, e, C)`; receives tokens | untrusted: can be read (snapshot) or written (tamper) |

The **record** of user `uid` at epoch `e` is `C ← Protect(k_e, uid, X)`.
`X` is the 32-byte Argon2id output. Argon2id parameters and the salt are
stored in the clear, as in NIST SP 800-63B-4 §3.1.1.2.

## 2. Syntax

A rotatable password verifier (RPV) scheme is a tuple:

- `KG() → k_0`, and `Next(k_e) → (k_{e+1}, Δ_{e+1})`, run by KH. `Δ` is the
  **token** (for ciphertext-dependent schemes, `Δ` is a function that turns
  a record header `Hdr(C)` into a per-record token).
- `Protect(k_e, uid, X) → C`, run by KH.
- `Verify(k_e, uid, X, C) → {0,1}`, run by KH. LS sends `(uid, X, C)`.
- `Upd(Δ_{e+1}, C) → C'`, run by DB without any key.

**Correctness:** for all `uid, X` and every honest sequence of epochs,
`Verify(k_e, uid, X, Upd(Δ_e, … Upd(Δ_{c+1}, Protect(k_c, uid, X)))) = 1`,
except with probability at most `2^-λ_corr` (decryption failure). For
noisy lattice schemes `λ_corr` must be large (≥ 64, ideally ≥ 128),
because decryption failures can themselves leak the key (§6, H1).

The prototype interface (`src/rpv/interface.py`) implements exactly this:
`keygen` ≈ `Next` without the token, `tokens(old, new, headers)` ≈ the
token, and `apply` ≈ `Upd`.

## 3. Adversary

Classical or quantum polynomial-time. Honest parties are classical, so all
oracles are classical. The adversary may call:

| Oracle | Gives | Models |
|---|---|---|
| `Reg(uid, pw)` | creates an honest user; the adversary learns nothing | normal users |
| `RegA(uid, pw)` | creates a user whose password the adversary chose | adversary's own accounts (it knows their `X`) |
| `Snap()` | all records at the current epoch | database leak / backup theft |
| `Write(uid, C)` | replaces a record | DB compromise with write access |
| `Login(uid, pw)` | `Verify(k_e, uid, Argon2id(pw, salt_uid), C_uid)` on the record as currently stored, *including records the adversary wrote* | the public login interface |
| `CorrK(e)` | `k_e` for current or past `e` | key-holder compromise, expired-key leak |
| `CorrT(e)` | `Δ_e` | token leak from the DB |
| `Next()` | advances the epoch; DB applies the token | rotation |

**What is new compared with UE models:** `Login` on records the adversary
has *modified* is a **plaintext-checking oracle**: the adversary submits a
chosen ciphertext and a plaintext it knows, and learns whether they match.
Standard UE confidentiality (IND-ENC, IND-UPD, IND-UE) is defined without
any decryption oracle, so CPA-secure UE gives no guarantee in this setting.

## 4. Security goals

### 4.1 Confidentiality: offline guessing resistance (IND-RPV)

*Game.* The adversary chooses a challenge user `uid*` and two passwords
`pw_0, pw_1`. The challenger protects `X_b = Argon2id(pw_b, salt*)` for a
random bit `b`. The adversary interacts with all oracles and outputs `b'`.

*Excluded trivial wins.* Let `K*` be the set of epochs whose key is known
or derivable (closure of `CorrK` under the corrupted tokens and the
scheme's directionality, as in [LT18] and the model of Boyd et al. [BDGJ20]). Let `C*`
be the epochs in which the adversary saw the challenge record (by `Snap`,
or derivable from an earlier snapshot through corrupted tokens). The
adversary must have `K* ∩ C* = ∅`, and must not call `Login(uid*, pw_0)` or
`Login(uid*, pw_1)`.

*Requirement.* `|Pr[b' = b] − 1/2|` is negligible.

This captures proposal properties 1, 2, 3 (records of different
organisations or users are unlinkable), 6, 8 and 9. **Unlike UE notions, the
`Login` oracle is available on modified records** (§3).

Note on directionality. With bi-directional tokens, `CorrK(e)` plus
`CorrT(e+1)` exposes `k_{e+1}` and `k_e` from each other. With
*backward-leak unidirectional* tokens, `Δ_{e+1}` plus `k_{e+1}` reveals
`k_e`, but `Δ_{e+1}` plus `k_e` does not reveal `k_{e+1}`. So an **expired key**
leaking (`CorrK(e)` after rotation) does not expose current records even to
a DB that holds every token. This is why proposal property 7 matters in
practice: it is the difference between "a leaked backup HSM key from last
year is harmless" and "it decrypts today's database".

### 4.2 Integrity: no impersonation (INT-RPV)

The adversary wins if `Login(uid*, pw') = 1` for an honest user `uid*` and
a password `pw'` it chose, where `pw'` is not `uid*`'s current password.
Excluded: the current epoch's key is in `K*` (then the adversary can simply
`Protect` a new record).

Online guessing is always possible, so the bound is the **guessing bound**:
`Pr[win] ≤ q_Login / |D| + negl` for passwords drawn from a dictionary `D`.
Proposal property 11.

Argument (not a proof) for why a weaker notion than INT-CTXT might suffice
here: an additively malleable scheme lets the adversary turn `Enc(m)` into
`Enc(m ⊕ δ)`. But to make `uid*` accept `pw'` it needs
`m ⊕ δ = H(uid*, Argon2id(pw', salt*))`, so it must know `m`, which means it
has guessed the honest password. **However,** malleability still enables
the oracle attack in §6, H1. In the prototypes we therefore treat integrity
as necessary.

### 4.3 Rollback (ROLL-RPV)

The adversary wins if `Login(uid*, pw_old) = 1` where `pw_old` was `uid*`'s
password before a password change.

**Observation (inherent).** If the DB applies the tokens and the KH keeps no
per-user state, rollback cannot be prevented. A DB that kept the old record
`C_old` from epoch `c` has received every token `Δ_{c+1}, …, Δ_e`, because
it applied them. It can compute
`Upd(Δ_e, … Upd(Δ_{c+1}, C_old))`, which is a valid current-epoch record
for `pw_old`. This holds for any directionality. Proposal property 12
therefore needs **trusted state at the KH**. Options: a per-user version
counter (state linear in the number of users), or a Merkle root over all
records (32 bytes of state, with an authentication path sent at each
login). This is a design requirement, not an optional extra.

Key-version rollback (presenting a record that was never updated to the
current key) is harmless under correctness. It fails to verify, so the
worst outcome is denial of service, which DB write access allows anyway.

### 4.4 Efficiency (proposal property 10; RQ4)

Measured per scheme: record size; token size; KH work per rotation (O(1)
for ciphertext-independent schemes, O(N) for others); DB work per record;
login latency excluding Argon2id; maximum number of updates. See
`bench/run.py`.

## 5. Inherent limitations

1. **Snapshot plus same-epoch key:** offline guessing is always possible
   (proposal §11; the trivial-win rule `K* ∩ C* = ∅`).
2. **Online guessing** cannot be prevented by any storage scheme. Rate
   limiting is out of scope.
3. **Rollback needs KH state** (§4.3).
4. **Verification needs the key.** No scheme in the literature lets anyone
   compare stored values without the key. Deterministic (PRF-style)
   verifiers cannot be rotated without `X` (lattice key-homomorphic PRFs are
   only approximately additive). So `Verify` runs inside the KH.
5. **The PKE barrier.** "Any ciphertext-independent updatable encryption
   scheme that is forward and post-compromise secure implies PKE" [AMP19,
   abstract]. Precisely: the LT18 adaptive IND-UPD notion with randomised
   updates implies IND-CPA public-key encryption (Thm 4.3). So no purely
   symmetric construction meets the full goal with a single token. A
   post-quantum public-key primitive is needed (lattices, isogenies, or
   ML-KEM). The result says nothing about CPA versus CCA.

## 6. Hypotheses to test in Phase 3

**H1 (verification-oracle key recovery).** For a noisy lattice UE scheme
such as LWEUE [Jiang20] used as an RPV, an adversary with `RegA`, `Write`
and `Login` recovers the global key in about `n · log q` logins. It perturbs
one coordinate of its own record, binary-searches the decryption boundary to
learn that coordinate's noise, and so obtains an exact linear equation in
the secret. This would show that **IND-RPV with a Login oracle is strictly
stronger than IND-UE**, and that all published post-quantum unidirectional
ciphertext-independent UE schemes (which are CPA-only) are insecure as
password verifiers without a further defence. Status: to be demonstrated
in code.

*Novelty (checked 2026-12-31).* The oracle technique is well known:
key-mismatch and key-reuse attacks on RLWE key exchange [Flu16], [DAR+17],
[BGRR19], [QCD19], [QCZ+21]; key recovery under plaintext-checking attacks
on CPA versions of NIST KEMs [BDH+19]; and the boundary search that turns
learned noise into linear equations in the key, against "exact" FHE under
IND-CPA^D [CSBB24], [CCP+24]. The IND-CPA^D notion itself comes from a
passive attack on approximate CKKS, where decryption results reveal the
noise directly [LM21]. Klooß, Lehmann and Rupp already argue
that CPA-only UE lets the host "alter or inject ciphertexts arbitrarily"
[KLR19]. Boneh et al. note that a decryption oracle lets an adversary probe
UE ciphertext noise, but use this only to leak ciphertext age [BEKS20]. No
paper found applies the attack to updatable encryption used as a password
verifier, where every user who can register has the needed oracle. So the
claim to make is the *application and its consequence*: post-quantum
single-token UE needs ciphertext integrity, or verification by exact
recomputation, before it can store password verifiers. The attack technique
itself is not new.

*Proxy re-encryption is no way around it.* No post-quantum proxy
re-encryption scheme was found that is unidirectional, multi-hop and
CCA-secure under standard assumptions. Lattice multi-hop schemes are
HRA-secure, which assumes honestly re-encrypted ciphertexts and so does not
model a database that writes records [WWXW25], [CCL+24], [YZD+25]. CCA2
results are single-hop: bounded CCA2 [SS24] and restricted CCA2 (rCCA2) [YZ26].

**H2 (what a fix needs).** A defence must make every modified record
rejected *regardless of whether its decryption changed*. A check after
decryption (for example comparing a hash of the decrypted value) does not
suffice, because "the decryption did not change" is exactly what leaks the
noise. This points to (a) CCA-style ciphertext integrity, (b) authenticated
records via KH state, which §4.3 needs anyway, or (c) a design whose
verification is an exact check, such as KEM-based designs with implicit
rejection.

## 7. Proposal properties covered

| # | Proposal property | Where |
|---|---|---|
| 1 | Password irreversibility | Argon2id + IND-RPV |
| 2 | Offline dictionary resistance after a DB leak | IND-RPV with `K* ∩ C* = ∅` |
| 3 | No cross-organisation correlation | IND-RPV (records under independent keys are indistinguishable) |
| 4 | Rotation without password recovery | syntax: `Upd` needs no `X` |
| 5 | Rotation without exposing the hash | `Upd` runs at DB with no key; IND-RPV holds against CorrT |
| 6 | Confidentiality of old and new keys | token security inside IND-RPV |
| 7 | Unidirectional updates | directionality in the `K*` closure (§4.1) |
| 8 | Post-compromise security | IND-RPV across epochs |
| 9 | Quantum resistance | QPT adversary; PQ assumptions only |
| 10 | Efficient deployment | §4.4 |
| 11 | No unauthorised modification | INT-RPV (§4.2) |
| 12 | No key-version rollback | §4.3: needs KH state for password rollback; key-version rollback harmless |

## References

See [01-novelty-and-prior-art.md](01-novelty-and-prior-art.md). Additional
(opened by the Fern scout, 2026-12-31):

- [AMP19] Alamati, Montgomery, Patranabis. *Symmetric Primitives with Structured Secrets.* CRYPTO 2019. https://eprint.iacr.org/2019/608
- [BDGJ20] Boyd, Davies, Gjøsteen, Jiang. *Fast and Secure Updatable Encryption.* CRYPTO 2020. https://eprint.iacr.org/2019/1457
- [BDH+19] Băetu, Durak, Huguenin-Dumittan, Talayhan, Vaudenay. *Misuse Attacks on Post-Quantum Cryptosystems.* EUROCRYPT 2019. https://eprint.iacr.org/2019/525
- [BGRR19] Bauer, Gilbert, Renault, Rossi. *Assessment of the Key-Reuse Resilience of NewHope.* CT-RSA 2019. https://eprint.iacr.org/2019/075
- [CCL+24] Cohen et al. *HRA-Secure Homomorphic Lattice-Based Proxy Re-Encryption with Tight Security.* ePrint 2024/681. https://eprint.iacr.org/2024/681
- [CCP+24] Cheon, Choe, Passelègue, Stehlé, Suvanto. *Attacks Against the IND-CPA-D Security of Exact FHE Schemes.* CCS 2024. https://eprint.iacr.org/2024/127
- [CSBB24] Checri, Sirdey, Boudguiga, Bultel. *On the practical CPAD security of "exact" and threshold FHE schemes and libraries.* CRYPTO 2024. https://eprint.iacr.org/2024/116
- [DAR+17] Ding, Alsayigh, Saraswathy, Fluhrer, Lin. *Leakage of Signal function with reused keys in RLWE key exchange.* ICC 2017. https://eprint.iacr.org/2016/1176
- [Flu16] Fluhrer. *Cryptanalysis of ring-LWE based key exchange with key share reuse.* ePrint 2016/085. https://eprint.iacr.org/2016/085
- [KLR19] Klooß, Lehmann, Rupp. *(R)CCA Secure Updatable Encryption with Integrity Protection.* EUROCRYPT 2019. https://eprint.iacr.org/2019/222
- [LM21] Li, Micciancio. *On the Security of Homomorphic Encryption on Approximate Numbers.* EUROCRYPT 2021. https://eprint.iacr.org/2020/1533
- [QCD19] Qin, Cheng, Ding. *An Efficient Key Mismatch Attack on the NIST Second Round Candidate Kyber.* ePrint 2019/1343. https://eprint.iacr.org/2019/1343
- [QCZ+21] Qin, Cheng, Zhang, Pan, Hu, Ding. *A Systematic Approach and Analysis of Key Mismatch Attacks on Lattice-Based NIST Candidate KEMs.* ASIACRYPT 2021. https://eprint.iacr.org/2021/123
- [SS24] Sato, Shikata. *Bounded CCA2 Secure Proxy Re-encryption Based on Kyber.* ePrint 2024/1977. https://eprint.iacr.org/2024/1977
- [WWXW25] Wan, Wang, Xue, Wang. *Unbounded Multi-Hop Proxy Re-Encryption with HRA Security: An LWE-Based Optimization.* ACISP 2025. https://eprint.iacr.org/2025/656
- [YZ26] Yin, Zhang. *Chosen-Ciphertext Security for Nested Proxy Re-Encryption with Restricted Key Exposure.* ePrint 2026/2979. https://eprint.iacr.org/2026/2979
- [YZD+25] Yin, Zhang, Dong, Wojtczak, Lim. *Lattice-Based Proxy Re-Encryption: Reconstruction Attacks and HRA-Secure Constructions.* ePrint 2025/704. https://eprint.iacr.org/2025/704
