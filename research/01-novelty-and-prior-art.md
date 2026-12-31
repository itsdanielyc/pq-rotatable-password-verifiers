# Phase 1: Is this problem real, already solved, or still open?

Literature review for the proposal *Post-Quantum Rotatable Password Verifiers*.
Written 2026-12-31. Status: **draft; citations independently checked 2026-12-31 (all 29 references resolve; corrections applied).**

## Verdict in one paragraph

The problem is real: OWASP still tells organisations that changing a pepper
forces every user to reset, and NIST SP 800-63B-4 recommends a secret key but
says nothing about rotating it. Most of what the proposal describes is,
however, already solved. Section 4 (encrypt the Argon2id output under AES and
re-encrypt to rotate) is published industry practice (Dropbox, 2016) and is
already post-quantum, because Grover only halves symmetric key strength.
Rotation with no password and no user involvement was solved classically by
password-hardening services (Pythia 2015, Phoenix 2017, PHE 2018), but every
one of them rests on discrete logarithms or pairings, which Shor's algorithm
breaks. Updating per record without decrypting is also available
post-quantum today from symmetric-only "ciphertext-dependent" updatable
encryption (Nested 2020, PUE 2025). Single-token post-quantum schemes also
exist, but none combines integrity with one-way updates. **What remains open
is narrower:** a post-quantum password verifier that a database server can
rotate with one compact token, learning neither the password hash nor any
key, with integrity against tampering *and* one-way (unidirectional) updates
and rollback protection, under standard assumptions and at a practical size,
proven in a model with adaptive key and token corruption. The closest
post-quantum work (Poddar et al., 2026) does not meet that model. A second
open gap is a post-quantum *oblivious* hardening service with Pythia-style
key-update tokens: no post-quantum oblivious PRF supports offline rotation.

## 1. Is the problem real?

Yes.

- **OWASP Password Storage Cheat Sheet:** "Peppers cannot be changed without
  knowledge of a user's password. Therefore changing a pepper will require
  forcing all users whose passwords were protected by the previous pepper to
  reset their passwords." [OWASP]
- **NIST SP 800-63B-4 §3.1.1.2:** verifiers SHOULD apply "an additional
  iteration of a keyed hashing or encryption operation using a secret key
  known only to the verifier", stored separately and ideally in an HSM or TEE.
  The section contains no guidance on rotating that key. [NIST-63B]
- **NIST SP 800-57 Pt 1 §5.3, §5.5:** every key needs a cryptoperiod, and a
  compromised key must stop being used and be replaced under a documented
  re-keying plan. [NIST-57] So the standards require rotation and give no
  method for password peppers. Keyed HMAC peppers cannot satisfy both.
- **RFC 9106 §3.1–3.2:** Argon2's optional secret input K (listed in §3.1)
  enters the initial hash H₀ with the password (§3.2), so changing it also
  needs the password. [RFC9106]
- **Recent proposals still rotate only at login.** CAYENNE+ (Research Square
  preprint, October 2026) derives per-user HMAC peppers and renews them only
  when the password is available at a successful login; inactive accounts
  "may instead require forced credential reset". [CAYENNE]

Note: NIST's wording, "keyed hashing **or encryption**", already allows the
encryption approach of proposal §4.

## 2. What is already solved

| Proposal element | Status | Evidence |
|---|---|---|
| §4: `C = AES-GCM(K, Argon2id(P,S))`, rotate by decrypt and re-encrypt | **Solved, deployed, and already post-quantum** (AES-256 has about 128-bit security against Grover). The hash is visible inside the trusted re-encryption service. | Dropbox 2016 [Dropbox]; NIST PQC FAQ on Grover [NIST-FAQ] |
| Rotation without password or user, with the updater learning nothing about the password | **Solved classically**, not post-quantum | Pythia: token Δ = k'/k, stored Y ← Y^Δ [Pythia]; Phoenix [Phoenix]; PHE [PHE]; threshold PHE [TPHE]; PW-Hero [PWHero]; UOKMS for data keys [UOKMS]. PERKS (SAC 2022) names a post-quantum version of this rotation as future work [PERKS] |
| Update a ciphertext under a new key without decrypting, post-quantum | **Solved for general data, per record** (the key holder makes a token for each record after reading a short header), with caveats | Nested AES-GCM: at most about 50 updates, CPA-level, no token corruption [BEKS20]. PUE-One: CCA and ciphertext integrity, unlimited updates, but assumes tokens are never corrupted. PUE-List: tolerates token corruption, with an update limit set by a parameter (benchmarked at 50) [PUE]. Benchmark code exists for both papers; the authors label it for benchmarking only |
| Same, with one token for all records (ciphertext-independent), post-quantum | **Partly solved; no scheme has both integrity and one-way updates** | Lattice schemes are CPA-only (no integrity) [Jiang20], [Nishimaki22], [GP23], [JP24]; Nishimaki22, GP23 and JP24 are unidirectional (backward-leak), and Nishimaki22 and JP24 keep sizes constant across updates, GP23's grow with epochs, and Jiang20's noise limits updates. Isogeny schemes reach CCA but are not unidirectional: COM-UE rests on a new assumption (DLAI, algebraic group action model) [MR24], estimated by DINE's authors at 22,528 B per ciphertext and token for a 28 B message and about 3.5 s per operation [DINE]; DINE is compact (480 B) but relies on new assumptions and, at the parameters presented, fits only 28-byte messages [DINE]. TOGA-UE is compact and unbounded but CPA-only [TOGA] |
| Post-quantum password scheme with transparent key rotation | **Claimed, in a weak model** | Poddar, Konduru, Mishra, *Sci. Rep.* 2026 [Poddar26]: needs an online secure server sending per-user values (about 2.3 KB per user at rotation); the website can recover h+s; both servers assumed honest; input is a fast SHA-3 hash, not Argon2id |
| Lattice password schemes with server key updates | **Adjacent, not the same problem** | Threshold SSO with updatable server keys refreshes key *shares* while the master key and stored values stay unchanged [JWZC22]; QPASE re-randomises passwords for searchable encryption (abstract only checked) [QPASE] |

Two cautions from the classical line:

- Rotation security is easy to get wrong. *Password-Hardened Encryption
  Revisited* (ASIACRYPT 2025) shows the original Simple PHE can be broken
  offline, in practice, once rotation and sequential corruption are modelled
  [PHE-Rev]. A UC treatment with rotation appeared the same year [UC-PHE].
- Schneider et al. (CCS 2016) was shown by the Phoenix authors to allow an
  offline attack after a single validation query [Phoenix].

## 3. What is still open

1. **Compact, ciphertext-independent, post-quantum rotation with both
   integrity and one-way updates, specialised to password verifiers.** The
   post-quantum single-token schemes found split in two: the lattice ones are
   unidirectional but CPA-only (no integrity), and the isogeny ones have
   integrity (CCA) but bi-directional updates, new assumptions, and either
   very large sizes or a 28-byte message limit at the parameters presented.
   No scheme found has both properties. A 32-byte Argon2id output is a small
   fixed-size plaintext that may permit a simpler or tighter construction
   than general updatable encryption. This matches proposal §5 and RQ2.
2. **Post-quantum oblivious hardening with offline key rotation.** The
   Pythia-style token relies on multiplicative structure (exponentiation).
   Lattice key-homomorphic PRFs are only *additively, approximately*
   homomorphic, so rotating a stored F_K(X) still needs F_Δ(X), which needs X.
   The post-quantum OPRFs found, including Pool (CCS 2025, about 12 kB and
   under 2 ms, semi-honest only) [Pool], LeOPaRd [LeOPaRd], Albrecht–Gur
   [AG24] and Beasley (2026 preprint) [Beasley], offer no rotation token.
3. **A threat model and proofs for verifiers specifically.** The updatable
   encryption models offer pieces: EPRS17 has integrity but largely static
   corruption [EPRS17]; LT18 has adaptive corruption but CPA-type games only
   [LT18]; the Boyd-style models used by SHINE and PUE add CCA and integrity
   with adaptive corruption [PUE]. None reviewed covers integrity,
   unidirectionality and rollback of verifier versions (proposal properties
   7, 11 and 12) together for password verification.

## 4. Things the proposal should change

- **Equality-checkable stored values are impossible here.** No updatable
  encryption scheme has deterministic encryption; "det" in the literature
  means deterministic *update*. Verification must decrypt and compare with
  the key, so `Verify` needs the key in a trusted environment (HSM, TEE or a
  key service). The proposal should state this.
- **Justify the single-token model against the simple baseline.** An HSM can
  re-encrypt inside itself, and a ciphertext-dependent symmetric scheme lets
  the HSM issue per-record tokens. Both already keep X away from the database
  server. The research must say what the single-token model buys: fewer HSM
  operations, an offline key holder, or bulk updates by an untrusted host.
  RQ4 and RQ5 should measure it against these two baselines, not only
  against HMAC peppering.
- **Be precise about "post-quantum".** AES-256, SHA-512 and KMAC256 are
  adequate against Grover per NIST [NIST-FAQ]. NIST says nothing about
  Argon2id; Grover gives at most a square-root speed-up in guesses, each of
  which is a full memory-hard evaluation, and no practical quantum attack on
  memory-hard hashing was found. Quantum attacks matter mainly for the update
  mechanism (proposal §5), so the PQ claim belongs there.
- **§11's fundamental limitation is confirmed** by both updatable encryption
  models: a snapshot together with that epoch's key is a "trivial win" and is
  excluded by definition [LT18], [EPRS17] (section numbers differ between
  versions).
- **Corrections to §12 references:** eprint 2020/222 is Boneh, Eskandarian,
  Kim, Shih (ASIACRYPT 2020, Nested and an RLWE key-homomorphic PRF). The SHINE
  scheme is eprint 2019/1457. arXiv 1908.09032 is by Sehrawat and Desmedt
  (CANS 2019).

## 5. Suggested sharpened research questions

- **RQ1′:** Can a post-quantum scheme let an untrusted database server rotate
  password verifiers with one compact token, while achieving
  confidentiality, ciphertext integrity *and* unidirectional updates under
  adaptive key and token corruption, from standard assumptions?
- **RQ2′:** Does fixing the plaintext to a short, uniformly distributed
  Argon2id output allow a construction that is smaller or faster than
  general post-quantum updatable encryption ([GP23], [JP24], [DINE])?
- **RQ5′:** Against which baselines (HMAC pepper with forced reset, AES pepper
  with HSM re-encryption [Dropbox], symmetric per-record updatable
  encryption [PUE]) does it win, on what cost?

## References

URLs were opened by the research agents unless marked otherwise.

- [AG24] Albrecht, Gur. *Verifiable Oblivious Pseudorandom Functions from Lattices: Practical-ish and Thresholdisable.* ASIACRYPT 2024. https://eprint.iacr.org/2024/1459
- [Beasley] Li, Wang, Zhang. *Beasley: Efficient Zero-Knowledge Proofs for Lattice-based Round-Optimal Oblivious Pseudorandom Functions.* ePrint 2026/2010. https://eprint.iacr.org/2026/2010
- [BEKS20] Boneh, Eskandarian, Kim, Shih. *Improving Speed and Security in Updatable Encryption Schemes.* ASIACRYPT 2020. https://eprint.iacr.org/2020/222
- [CAYENNE] Adjadeh, Prima, Narita. *CAYENNE+: HMAC-Derived Peppers for Compartmentalized Password Hashing.* Research Square preprint, 2026. https://doi.org/10.21203/rs.3.rs-11227406/v1
- [BLMR13] Boneh, Lewi, Montgomery, Raghunathan. *Key Homomorphic PRFs and Their Applications.* CRYPTO 2013. https://eprint.iacr.org/2015/220
- [BP14] Banerjee, Peikert. *New and Improved Key-Homomorphic Pseudorandom Functions.* CRYPTO 2014. https://eprint.iacr.org/2014/074
- [CGL23] Chen, Galteland, Liang. *CCA-1 Secure Updatable Encryption with Adaptive Security.* ASIACRYPT 2023. https://eprint.iacr.org/2022/1339
- [DINE] Leroux, Roméas. *Compact, Efficient and CCA-Secure Updatable Encryption from Isogenies.* ePrint 2025/1853. https://eprint.iacr.org/2025/1853
- [Dropbox] Akhawe. *How Dropbox securely stores your passwords.* 2016. https://dropbox.tech/security/how-dropbox-securely-stores-your-passwords
- [EPRS17] Everspaugh, Paterson, Ristenpart, Scott. *Key Rotation for Authenticated Encryption.* CRYPTO 2017. https://eprint.iacr.org/2017/527
- [GP23] Galteland, Pan. *Backward-Leak Uni-Directional Updatable Encryption from (Homomorphic) Public Key Encryption.* PKC 2023. https://eprint.iacr.org/2022/324
- [Jiang20] Jiang. *The Direction of Updatable Encryption does not Matter Much.* ASIACRYPT 2020. https://eprint.iacr.org/2020/622
- [JP24] Jurkiewicz, Prabucka. *Unidirectional Key Update in Updatable Encryption, Revisited.* arXiv:2410.03948. https://arxiv.org/abs/2410.03948
- [JWZC22] Jiang, Wang, Zhang, Chen. *Quantum-Resistant Password-Based Threshold Single-Sign-On Authentication with Updatable Server Private Key.* ESORICS 2022. https://eprint.iacr.org/2022/989
- [LeOPaRd] Esgin, Steinfeld, Tairi, Xu. *Towards Practical Post-Quantum OPRFs via the 2HashDH Paradigm* (title abbreviated; take the exact wording from ePrint before citing). ePrint 2024/1615. https://eprint.iacr.org/2024/1615
- [LT18] Lehmann, Tackmann. *Updatable Encryption with Post-Compromise Security.* EUROCRYPT 2018. https://eprint.iacr.org/2018/118
- [MR24] Meers, Riepel. *CCA Secure Updatable Encryption from Non-Mappable Group Actions.* PQCrypto 2024. https://eprint.iacr.org/2024/499
- [NIST-57] NIST SP 800-57 Part 1 Rev. 5. https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- [NIST-63B] NIST SP 800-63B-4. https://pages.nist.gov/800-63-4/sp800-63b.html
- [NIST-FAQ] NIST Post-Quantum Cryptography FAQs. https://csrc.nist.gov/projects/post-quantum-cryptography/faqs
- [Nishimaki22] Nishimaki. *The Direction of Updatable Encryption Does Matter.* PKC 2022. https://eprint.iacr.org/2021/221 (its iO-based scheme was retracted in 2024)
- [OWASP] OWASP Password Storage Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- [PHE] Lai, Egger, Reinert, Chow, Maffei, Schröder. *Simple Password-Hardened Encryption Services.* USENIX Security 2018. https://www.usenix.org/conference/usenixsecurity18/presentation/lai
- [PHE-Rev] Baecker, Gerhart, Schröder. *Password-Hardened Encryption Revisited.* ASIACRYPT 2025. https://eprint.iacr.org/2025/1453
- [PERKS] Davies, Pijnenburg. *PERKS: Persistent and Distributed Key Acquisition for Secure Storage from Passwords.* SAC 2022. https://eprint.iacr.org/2022/1017
- [Phoenix] Lai, Egger, Schröder, Chow. *Phoenix: Rebirth of a Cryptographic Password-Hardening Service.* USENIX Security 2017. https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/lai
- [Poddar26] Poddar, Konduru, Mishra. *Post-quantum secure server-aided password-based authentication using Module-LWE.* Scientific Reports 16, 32529 (2026). https://www.nature.com/articles/s41598-026-61825-8
- [Pool] Davidson, Deo, Thibault. *Pool: A Practical OT-based OPRF from Learning with Rounding.* CCS 2025. https://eprint.iacr.org/2025/1816
- [PUE] Andreeva, Weninger. *PRGUE Schemes* (PUE-One, PUE-List). AsiaCCS 2026. https://eprint.iacr.org/2025/2265
- [PWHero] Jia, Wu, Wang. *PW-Hero: Reliable Password Hardening Service with Opt-Out.* SRDS 2022. https://eprint.iacr.org/2022/792
- [Pythia] Everspaugh, Chatterjee, Scott, Juels, Ristenpart. *The Pythia PRF Service.* USENIX Security 2015. https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/everspaugh
- [QPASE] *QPASE: Quantum-Resistant Password-Authenticated Searchable Encryption for Cloud Storage.* IEEE TIFS 2024. https://ieeexplore.ieee.org/document/10458707 (abstract only checked)
- [RFC9106] Biryukov et al. *Argon2 Memory-Hard Function.* RFC 9106. https://www.rfc-editor.org/rfc/rfc9106
- [SONG23] Song et al. MLWE-based updatable encryption, SPACE 2023. https://link.springer.com/chapter/10.1007/978-3-031-51583-5_2
- [TOGA] Leroux, Roméas. *Updatable Encryption from Group Actions.* PQCrypto 2024. https://eprint.iacr.org/2022/739
- [TPHE] Brost, Egger, Lai, Schmid, Schröder, Zoppelt. *Threshold Password-Hardened Encryption Services.* CCS 2020. https://eprint.iacr.org/2020/1552
- [UC-PHE] Abdolmaleki et al. *Universally Composable Password-Hardened Encryption.* ASIACRYPT 2025. https://eprint.iacr.org/2025/1647
- [UOKMS] Jarecki, Krawczyk, Resch. *Updatable Oblivious Key Management for Storage Systems.* CCS 2019. https://eprint.iacr.org/2019/1275

## Not yet checked

- The search used the open web, not Google Scholar or paywalled libraries.
  Absence of a result is not proof that none exists.
- Poddar et al.'s proof and parameters were not audited.
- QPASE was checked from its abstract only (paywalled).
- The search for a scheme with integrity *and* one-way single-token updates
  was repeated by a second checker (2026-12-31); no counterexample was found.
  Near-misses: Chen–Galteland–Liang CCA-1 is ciphertext-dependent [CGL23];
  Song et al.'s MLWE and NTRU schemes are unidirectional but CPA-only [SONG23].
