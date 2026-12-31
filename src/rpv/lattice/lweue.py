"""LWEUE: Jiang's LWE-based updatable encryption, as a password verifier.

Source of the construction (read before changing anything here):
Yao Jiang, "The Direction of Updatable Encryption does not Matter Much",
ASIACRYPT 2020 / ePrint 2020/622, Section 4 (LWEPKE, Fig. 19), Section 5
(LWEUE, Fig. 20), Section 5.2 (why key generation is chained) and
Section 5.3 (correctness / noise growth). Faithfulness notes:

* There is NO gadget decomposition in Jiang's scheme. It is plain LWE with
  one bit per ciphertext coordinate and small bounded encryption randomness.
  (Gadget/key-switching variants are later schemes, e.g. Nishimaki PKC 2022.)
* LWEPKE: public matrix A (m x n over Z_q) is fixed at setup. A key is
  (s, p = A.s + e), s uniform mod q, e ~ D_{Z,alpha}^m. Encryption of
  bits m_i in {0,1}: R has t columns sampled from D_r (here uniform on
  {-B..B}^m), C1 = A^T.R, c2 = p^T.R + e' + (q/2).m, e' ~ D_{Z,beta}^t.
  Decryption: d = c2 - s^T.C1; bit 0 if d is within q/8 of 0, bit 1 if
  within q/8 of q/2, else failure (paper returns bottom; we raise). Our q
  is odd, so the bit-1 offset is (q-1)//2 and both rounding intervals are
  applied as circular distances mod q (see _raw_values).
* LWEUE key generation is CHAINED (Fig. 20, and Sec. 5.2 is explicit that
  independently generated epoch keys leak through consecutive tokens):
  epoch 0 is a fresh LWEPKE key; each later key adds a fresh LWEPKE pair
  (ds, dp), so s_e = s_{e-1} + ds and p_e = p_{e-1} + dp. Hence the error
  inside p_e is the SUM of e_0..e_e. The interface's keygen() takes no
  previous key, so this class keeps the chain head as instance state and
  every keygen() call advances it by one epoch. Call reset_key_chain()
  to start again at epoch 0. Keys are self-contained (s, p, epoch);
  protect/verify/tokens for an old key keep working after the chain moves.
* Update token for e -> e+1 (Fig. 20 TG): (ds, p_{e+1}) with ds =
  s_{e+1} - s_e. Update (Fig. 20 Upd) re-randomizes with a fresh encryption
  of 0 under p_{e+1}: (C1f, c2f) <- Enc(p_{e+1}, 0);
  C1' = C1 + C1f; c2' = c2 + ds^T.C1 + c2f (all mod q). No key is needed
  to apply a token, and the token does not depend on any record, so the
  scheme is ciphertext-independent: header() is b"" and one token serves
  every record. TG is symmetric in the two keys, i.e. a reverse token
  exists, so updates are bi-directional (info.unidirectional=False);
  Jiang's equivalence theorem is why the paper settles for this.
* Security claimed by the paper is randIND-UE-CPA only. There is no
  integrity (info.integrity=False) and no decryption-failure defence:
  decryption simply rounds each coordinate to the nearest of {0, q/2}.

Verifier binding (this project, not in the paper): the 256-bit plaintext is
m = SHA-256(len(uid)_8BE || uid || x) with x the 32-byte Argon2id output.
verify() decrypts and compares with m in constant time (hmac.compare_digest).

Parameters (defaults; override only via constructor keyword arguments):
    n=1024 (LWE dimension), q=4294967291 (prime just below 2^32; paper
    requires prime q), t=256 (one coordinate per plaintext bit), B=64
    (R uniform on {-64..64}), sigma_pub (paper alpha) = 1024,
    sigma_ct (paper beta) = 2^22, max_updates=10.
    m (rows of A / length of p) is derived, not free: Jiang requires the
    randomness distribution D_r to have enough min-entropy for the leftover
    hash lemma, k >= n.log2(q) + 2.log2(1/eps) + O(1) per column. With
    R uniform on {-B..B}, k = m.log2(2B+1); we take eps=2^-64 and 32 bits
    of slack, giving m=4697 at the defaults. Supplying a smaller m raises.
    The per-column eps=2^-64 statistical distance is multiplied by the
    t=256 columns, for ~=2^-56 total.

Noise / correctness (Sec. 5.3 made concrete): "errors grow with updates
and only a limited number of updates are supported". Exactly, if a record
is encrypted at epoch 0 and updated U times, its decryption error per
coordinate is sum_{i=0..U} (E_i^T.R_i + e'_i), where E_i is the cumulative
public-key error sum_{k<=i} e_k (variance (i+1).sigma_pub^2 per entry) and
each Var(R entry) = B(B+1)/3. So
    Var = sum_{i=0..U} [(i+1).m.sigma_pub^2.B(B+1)/3 + sigma_ct^2].
At the defaults and U=10, sigma_total ~= 2.54e7 while correct rounding
needs |error| < q/8 ~= 5.37e8, a margin of ~21 sigma (per-coordinate tail
~10^-99 ~= 2^-327; union over 256 coordinates is far below the 2^-40/record
target). That target holds for records created at epoch 0 with up to 10
updates; creating at epoch >=54 then applying 10 updates, or applying
>=33 updates from epoch 0, exceeds the 2^-40 failure target.
noise_sigma()/noise_bound() on LWEUEParams expose this bound (kappa=12
in noise_bound). The paper's asymptotic side conditions (beta <=
q/(8.sqrt(l)) for epoch bound l, and alpha.B/beta negligible) are met in
spirit (beta = 2^22 << q/(8.sqrt(11)); alpha.B/beta = 1/64) but are NOT
literally satisfiable as negligible quantities at concrete sizes; the
variance bound above is what actually guarantees correctness here.

Security level: PLAINLY AN ESTIMATE, NOT CHECKED WITH A LATTICE ESTIMATOR
(no estimator is available in this project). n=1024 with the q/alpha and
q/beta ratios above was chosen aiming at roughly 128-bit classical
security for the LWE instances in public keys and ciphertexts, by analogy
with published plain-LWE sizes of comparable dimension. Treat records and
keys from this prototype as breakable until someone runs an estimator.

Randomness: PROTOTYPE SHORTCUT. Sampling uses a NumPy PCG64 generator
re-seeded from secrets.token_bytes(32) before every sampling operation
(A is public; s, errors and R are not). PCG64 is not a CSPRNG; fresh
256-bit OS seeds per operation are the mitigation, and the constructor's
seed= argument (deterministic, test-only) disables it entirely. Discrete
Gaussians D_{Z,sigma} are sampled as round(N(0, sigma)).

Serialisation (all integers are little-endian uint32, values mod q):
    record: C1 (n x t, row-major) || c2 (t)          -- 1,049,600 bytes
    token:  ds (n) || p_new (m)                      --   22,884 bytes
    key:    not serialised; LWEUEKey exposes .s (n,), .p (m,), .epoch.
Reading parameters for a later attack demo: scheme.params (LWEUEParams,
including noise_sigma/noise_bound), scheme.A (public matrix, a copy),
key.s/key.p, decrypt_bits(key, record), and
decryption_error(key, record, expected_bits) for raw per-coordinate noise.
Records, keys and tokens are only meaningful within the scheme instance
(same A) that produced them.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import warnings
from dataclasses import dataclass

import numpy as np

from ..interface import X_LEN, SchemeInfo

__all__ = ["LWEUE", "LWEUEKey", "LWEUEParams"]

_PLAIN_BITS = 256  # SHA-256 output; one LWE coordinate per bit (paper: t)
_EXACT_LIMIT = 2**53  # integers below this are exact in float64


def _is_prime_u32(n: int) -> bool:
    """Deterministic Miller-Rabin for n < 2^32 (bases 2, 7, 61)."""
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for a in (2, 7, 61):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _min_m(n: int, q: int, r_bound: int, eps_log2: int = 64, slack_bits: int = 32) -> int:
    """Smallest m satisfying Jiang's leftover-hash entropy condition."""
    need_bits = n * math.log2(q) + 2 * eps_log2 + slack_bits
    return math.ceil(need_bits / math.log2(2 * r_bound + 1))


@dataclass(frozen=True)
class LWEUEParams:
    """Concrete LWEUE parameters plus derived sizes and noise bounds."""

    n: int = 1024
    q: int = 4294967291
    m: int = 4697
    t: int = _PLAIN_BITS
    sigma_pub: float = 1024.0  # paper alpha: std of public-key errors e_i
    sigma_ct: float = float(2**22)  # paper beta: std of ciphertext errors e'
    r_bound: int = 64  # B: encryption randomness uniform on {-B..B}
    max_updates: int = 10
    lhl_eps_log2: int = 64

    @property
    def var_r(self) -> float:
        return self.r_bound * (self.r_bound + 1) / 3.0

    @property
    def record_size(self) -> int:
        return (self.n * self.t + self.t) * 4

    @property
    def token_size(self) -> int:
        return (self.n + self.m) * 4

    def noise_sigma(self, updates: int, start_epoch: int = 0) -> float:
        """Std dev of per-coordinate decryption error (see module docstring)."""
        var = 0.0
        for i in range(updates + 1):
            var += (start_epoch + i + 1) * self.m * self.sigma_pub**2 * self.var_r
            var += self.sigma_ct**2
        return math.sqrt(var)

    def noise_bound(self, updates: int, start_epoch: int = 0, kappa: float = 12.0) -> int:
        """Stated bound: observed |error| should stay below kappa * sigma."""
        return int(math.ceil(kappa * self.noise_sigma(updates, start_epoch)))


@dataclass(eq=False)
class LWEUEKey:
    """Epoch key (paper: (s_e, p_e)). Arrays are mod-q int64, do not mutate."""

    s: np.ndarray  # (n,) secret
    p: np.ndarray  # (m,) public: A.s + cumulative error
    epoch: int = 0


def mul_mod(X: np.ndarray, Y: np.ndarray, q: int) -> np.ndarray:
    """Wrapper seam for derived schemes (RCV); not part of the VerifierScheme interface.

    (X @ Y) % q exactly, for int64 inputs with entries < 2^32 in magnitude
    (call sites reduce mod q first; R entries are small and signed).

    float64 matmul is exact while every partial sum stays below 2^53, so we
    use it directly when the bound allows, 16-bit limb splitting when both
    operands are full-size mod-q values, and blocked float matmul otherwise.
    """
    X = np.asarray(X, dtype=np.int64)
    Y = np.asarray(Y, dtype=np.int64)
    if X.ndim != 2 or Y.ndim != 2:
        raise ValueError(f"operands must be 2-D, got shapes {X.shape} and {Y.shape}")
    if X.shape[1] != Y.shape[0]:
        raise ValueError(f"inner dimensions mismatch: {X.shape} @ {Y.shape}")
    a, k = X.shape
    b = Y.shape[1]
    if k == 0 or a == 0 or b == 0:
        return np.zeros((a, b), dtype=np.int64)
    xmax = int(np.abs(X).max())
    ymax = int(np.abs(Y).max())
    if xmax == 0 or ymax == 0:
        return np.zeros((a, b), dtype=np.int64)
    if k * xmax * ymax < _EXACT_LIMIT:
        return (X.astype(np.float64) @ Y.astype(np.float64)).astype(np.int64) % q
    if X.min() >= 0 and Y.min() >= 0 and xmax < 2**32 and ymax < 2**32 and k < 2**21:
        x0 = (X & 0xFFFF).astype(np.float64)
        x1 = (X >> 16).astype(np.float64)
        y0 = (Y & 0xFFFF).astype(np.float64)
        y1 = (Y >> 16).astype(np.float64)
        p00 = (x0 @ y0).astype(np.int64) % q
        p01 = (x0 @ y1).astype(np.int64) % q
        p10 = (x1 @ y0).astype(np.int64) % q
        p11 = (x1 @ y1).astype(np.int64) % q
        c32 = (2**32) % q
        c48 = (2**48) % q
        res = (p00 + ((p01 + p10) % q) * 65536 % q) % q
        res = (res + (p11 & 0xFFFF) * c32 % q + (p11 >> 16) * c48 % q) % q
        return res
    if xmax * ymax >= _EXACT_LIMIT:
        raise ValueError("operand magnitudes too large for exact modular matmul")
    blk = max(1, (2**52) // (xmax * ymax))
    acc = np.zeros((a, b), dtype=np.int64)
    for s in range(0, k, blk):
        prod = (X[:, s : s + blk].astype(np.float64) @ Y[s : s + blk].astype(np.float64)).astype(np.int64)
        acc = (acc + prod % q) % q
    return acc


_mul_mod = mul_mod


def pack_u32(arr: np.ndarray) -> bytes:
    """Wrapper seam for derived schemes (RCV); not part of the VerifierScheme interface."""
    return np.asarray(arr, dtype=np.int64).astype("<u4").tobytes()


_pack_u32 = pack_u32


def unpack_u32(data: bytes, count: int) -> np.ndarray:
    """Wrapper seam for derived schemes (RCV); not part of the VerifierScheme interface."""
    if len(data) != count * 4:
        raise ValueError(f"expected {count * 4} bytes, got {len(data)}")
    return np.frombuffer(data, dtype="<u4").astype(np.int64)


_unpack_u32 = unpack_u32


def message_bits(uid: bytes, x: bytes) -> bytes:
    """Wrapper seam for derived schemes (RCV); not part of the VerifierScheme interface."""
    if len(x) != X_LEN:
        raise ValueError(f"x must be {X_LEN} bytes (Argon2id output)")
    return hashlib.sha256(len(uid).to_bytes(8, "big") + uid + x).digest()


_message_bits = message_bits


class LWEUE:
    """Jiang's LWEUE (Fig. 20) instantiated as a password-verifier scheme.

    Epoch scope (at the defaults): the correctness bound and its 2^-40
    per-record failure target hold for a record created at epoch 0 and
    updated up to 10 times. A record created at epoch >=54 and then
    updated 10 times, or one updated >=33 times from epoch 0, exceeds
    that target because the cumulative public-key noise grows with the
    epoch. Nothing raises outside this scope; use
    ``params.noise_sigma(updates, start_epoch)`` to check a case.
    """

    def __init__(
        self,
        *,
        n: int = 1024,
        q: int = 4294967291,
        m: int | None = None,
        t: int = _PLAIN_BITS,
        sigma_pub: float = 1024.0,
        sigma_ct: float = float(2**22),
        r_bound: int = 64,
        max_updates: int = 10,
        seed: int | bytes | None = None,
    ) -> None:
        if not _is_prime_u32(q) or q < 17 or q >= 2**32:
            raise ValueError("q must be an odd prime with 17 <= q < 2^32")
        if t != _PLAIN_BITS:
            raise ValueError("t is fixed at 256: the plaintext is a SHA-256 digest, one bit per coordinate")
        if n < 1 or r_bound < 1 or sigma_pub <= 0 or sigma_ct <= 0 or max_updates < 0:
            raise ValueError("need n>=1, r_bound>=1, sigma_pub>0, sigma_ct>0, max_updates>=0")
        m_min = _min_m(n, q, r_bound)
        if m is None:
            m = m_min
        elif m < m_min:
            raise ValueError(f"m={m} violates Jiang's entropy condition (need m>={m_min})")
        self.params = LWEUEParams(
            n=n, q=q, m=m, t=t, sigma_pub=float(sigma_pub), sigma_ct=float(sigma_ct),
            r_bound=r_bound, max_updates=max_updates,
        )
        sigma_max = self.params.noise_sigma(max_updates)
        kappa = (q / 8) / sigma_max
        if kappa < 12.0:
            warnings.warn(
                f"LWEUE noise margin at {max_updates} updates is only kappa={kappa:.1f} "
                "(<12); decryption failures may exceed 2^-40 per record",
                UserWarning, stacklevel=2,
            )
        self.info = SchemeInfo(
            name="LWEUE (Jiang ASIACRYPT 2020)",
            ciphertext_independent=True,
            post_quantum=True,  # update mechanism rests on LWE only
            integrity=False,  # randIND-UE-CPA only; no integrity in the paper
            unidirectional=False,  # bi-directional per Fig. 20 TG; see docstring
            notes="Plain-LWE re-randomising UE; chained keys; noise-limited "
                  f"updates (designed for <={max_updates} updates from epoch 0; "
                  "2^-40 target exceeded if created at epoch >=54 then updated "
                  "10 times, or >=33 updates from epoch 0); prototype, "
                  "security level is an unchecked estimate.",
        )
        # Deterministic test-only RNG if seed given, else fresh secrets seed
        # per sampling operation (see module docstring "Randomness").
        self._det_rng: np.random.Generator | None = None
        if seed is not None:
            s_int = seed if isinstance(seed, int) else int.from_bytes(bytes(seed), "little")
            self._det_rng = np.random.Generator(np.random.PCG64(s_int))
        rng = self._rng()
        self._A = rng.integers(0, q, size=(m, n), dtype=np.int64)
        self._At_f: np.ndarray | None = None  # cached float64 A^T for Enc
        self._chain_s: np.ndarray | None = None
        self._chain_p: np.ndarray | None = None
        self._chain_epoch = -1

    # -- parameters / public material for later attack demos -------------

    @property
    def A(self) -> np.ndarray:
        """The public matrix (copy); shape (m, n), entries mod q."""
        return self._A.copy()

    def reset_key_chain(self) -> None:
        """Restart chained key generation at epoch 0 (Fig. 20 KG base case)."""
        self._chain_s = self._chain_p = None
        self._chain_epoch = -1

    # -- sampling ---------------------------------------------------------

    def _rng(self) -> np.random.Generator:
        if self._det_rng is not None:
            return self._det_rng
        return np.random.Generator(np.random.PCG64(int.from_bytes(secrets.token_bytes(32), "little")))

    @staticmethod
    def _gauss(rng: np.random.Generator, sigma: float, size) -> np.ndarray:
        return np.rint(rng.normal(0.0, float(sigma), size)).astype(np.int64)

    def _fresh_pair(self, rng: np.random.Generator) -> tuple[np.ndarray, np.ndarray]:
        """LWEPKE.KG: s uniform mod q, p = A.s + e, e ~ D_{Z,sigma_pub}^m."""
        prm = self.params
        s = rng.integers(0, prm.q, size=prm.n, dtype=np.int64)
        p = (_mul_mod(self._A, s[:, None], prm.q)[:, 0] + self._gauss(rng, prm.sigma_pub, prm.m)) % prm.q
        return s, p

    # -- VerifierScheme protocol ------------------------------------------

    def keygen(self) -> LWEUEKey:
        """Next epoch key. Chained per Fig. 20: epoch 0 fresh, later epochs
        add a fresh LWEPKE pair to the previous key (instance chain head)."""
        rng = self._rng()
        ds, dp = self._fresh_pair(rng)
        if self._chain_s is None:
            s, p, epoch = ds, dp, 0
        else:
            s = (self._chain_s + ds) % self.params.q
            p = (self._chain_p + dp) % self.params.q
            epoch = self._chain_epoch + 1
        self._chain_s, self._chain_p, self._chain_epoch = s.copy(), p.copy(), epoch
        return LWEUEKey(s=s.copy(), p=p.copy(), epoch=epoch)

    def protect(self, key: LWEUEKey, uid: bytes, x: bytes) -> bytes:
        """LWEPKE.Enc(key.p, SHA-256(len(uid)||uid||x)) serialised as a record."""
        self._check_key(key)
        bits = np.unpackbits(np.frombuffer(_message_bits(uid, x), dtype=np.uint8)).astype(np.int64)
        c1, c2 = self._encrypt(key.p, bits, self._rng())
        return _pack_u32(c1) + _pack_u32(c2)

    def verify(self, key: LWEUEKey, uid: bytes, x: bytes, record: bytes) -> bool:
        """Decrypt and compare with SHA-256(len(uid)||uid||x), constant time.

        Returns False (never raises) on a non-key/wrong-shaped key, a
        wrong-length or non-bytes ``x``/``uid``, or a malformed record.
        """
        try:
            self._check_key(key)
            expected = _message_bits(uid, x)
            got = self.decrypt_bits(key, record)
        except (TypeError, ValueError, AttributeError):
            return False
        return hmac.compare_digest(expected, got)

    def header(self, record: bytes) -> bytes:
        return b""  # ciphertext-independent: KH needs nothing from records

    def tokens(self, old_key: LWEUEKey, new_key: LWEUEKey, headers: list[bytes]) -> list[bytes]:
        """Fig. 20 TG: single shared token (ds = s_new - s_old, p_new) per record."""
        self._check_key(old_key)
        self._check_key(new_key)
        ds = (new_key.s - old_key.s) % self.params.q
        token = _pack_u32(ds) + _pack_u32(new_key.p)
        return [token] * len(headers)

    def apply(self, token: bytes, record: bytes) -> bytes:
        """Fig. 20 Upd: re-randomise under p_new from the token; no key needed."""
        return self.update_with_rng(token, record, self._rng())

    def update_with_rng(
        self, token: bytes, record: bytes, rng: np.random.Generator
    ) -> bytes:
        """Wrapper seam for derived schemes (RCV); not part of the VerifierScheme interface.

        Fig. 20 Upd as in ``apply``, but the fresh encryption of zero
        under ``p_new`` draws its randomness from ``rng`` instead of
        this instance's generator, so a derived scheme can make the
        update publicly reproducible.
        """
        prm = self.params
        ds = unpack_u32(token[: prm.n * 4], prm.n)
        p_new = unpack_u32(token[prm.n * 4 :], prm.m)
        c1, c2 = self.parse_record(record)
        c1f, c2f = self.encrypt_bits(p_new, np.zeros(prm.t, dtype=np.int64), rng)
        c1_new = (c1 + c1f) % prm.q
        shift = mul_mod(ds[None, :], c1, prm.q)[0]
        c2_new = (c2 + shift + c2f) % prm.q
        return pack_u32(c1_new) + pack_u32(c2_new)

    # -- decryption helpers (also the attack-demo surface) -----------------

    def decrypt_bits(self, key: LWEUEKey, record: bytes) -> bytes:
        """Raw decrypted 256-bit message. Raises ValueError on malformed
        records or coordinates outside both rounding intervals (paper's _|_)."""
        self._check_key(key)
        c1, c2 = self._parse_record(record)
        v = self._raw_values(key.s, c1, c2)  # in [0, q); distances are circular
        prm = self.params
        offset = (prm.q - 1) // 2
        dist0 = np.minimum(v, prm.q - v)
        gap1 = np.abs(v - offset)
        dist1 = np.minimum(gap1, prm.q - gap1)
        dist0 = dist0 * 8 < prm.q
        dist1 = dist1 * 8 < prm.q
        if not bool(np.all(dist0 | dist1)):
            raise ValueError("decryption failure: coordinate outside rounding intervals")
        return np.packbits(dist1.astype(np.uint8)).tobytes()

    def decryption_error(self, key: LWEUEKey, record: bytes, expected_bits: bytes) -> np.ndarray:
        """Per-coordinate (decrypted centre - offset*bit), signed int64 in
        (-q/2, q/2]. Raw noise for correctness checks and later attacks."""
        if len(expected_bits) * 8 != self.params.t:
            raise ValueError(f"expected_bits must be {self.params.t // 8} bytes")
        self._check_key(key)
        c1, c2 = self._parse_record(record)
        v = self._raw_values(key.s, c1, c2)
        bits = np.unpackbits(np.frombuffer(expected_bits, dtype=np.uint8)).astype(np.int64)
        shifted = (v - ((self.params.q - 1) // 2) * bits) % self.params.q
        half = (self.params.q - 1) // 2
        return np.where(shifted > half, shifted - self.params.q, shifted)

    # -- internals ----------------------------------------------------------

    def _check_key(self, key: object) -> None:
        if not isinstance(key, LWEUEKey):
            raise TypeError("key must be an LWEUEKey from this scheme's keygen()")
        prm = self.params
        s = np.asarray(key.s)
        p = np.asarray(key.p)
        if s.shape != (prm.n,) or p.shape != (prm.m,):
            raise ValueError(
                f"key shapes must be s{(prm.n,)} and p{(prm.m,)}, "
                f"got s{s.shape} and p{p.shape}"
            )
        if s.dtype.kind not in "iu" or p.dtype.kind not in "iu":
            raise TypeError("key entries must be integers")
        if (s.size and (int(s.min()) < 0 or int(s.max()) >= prm.q)) or (
            p.size and (int(p.min()) < 0 or int(p.max()) >= prm.q)
        ):
            raise ValueError("key entries must lie in [0, q)")

    def parse_record(self, record: bytes) -> tuple[np.ndarray, np.ndarray]:
        """Wrapper seam for derived schemes (RCV); not part of the VerifierScheme interface."""
        if not isinstance(record, (bytes, bytearray, memoryview)):
            raise ValueError("record must be bytes-like")
        prm = self.params
        c1 = unpack_u32(record[: prm.n * prm.t * 4], prm.n * prm.t).reshape(prm.n, prm.t)
        c2 = unpack_u32(record[prm.n * prm.t * 4 :], prm.t)
        return c1, c2

    def _parse_record(self, record: bytes) -> tuple[np.ndarray, np.ndarray]:
        return self.parse_record(record)

    def _raw_values(self, s: np.ndarray, c1: np.ndarray, c2: np.ndarray) -> np.ndarray:
        """(c2 - s^T.C1) mod q, in [0, q). Bit centres are 0 and (q-1)//2;
        with odd q the bit-1 centre lies on the wrap boundary (paper uses
        q/2 for even q), so callers must use circular distances mod q."""
        prm = self.params
        return (c2 - _mul_mod(s[None, :], c1, prm.q)[0]) % prm.q

    def encrypt_bits(self, p: np.ndarray, bits: np.ndarray, rng: np.random.Generator) -> tuple[np.ndarray, np.ndarray]:
        """Wrapper seam for derived schemes (RCV); not part of the VerifierScheme interface.

        LWEPKE.Enc(p, bits): C1 = A^T.R, c2 = p^T.R + e' + offset.bits,
        with randomness drawn from ``rng``.
        """
        prm = self.params
        R = rng.integers(-prm.r_bound, prm.r_bound + 1, size=(prm.m, prm.t), dtype=np.int64)
        if prm.m * prm.q * prm.r_bound < _EXACT_LIMIT:
            if self._At_f is None:
                self._At_f = np.ascontiguousarray(self._A.T.astype(np.float64))
            c1 = (self._At_f @ R.astype(np.float64)).astype(np.int64) % prm.q
        else:
            c1 = mul_mod(self._A.T, R, prm.q)
        e2 = self._gauss(rng, prm.sigma_ct, prm.t)
        offset = (prm.q - 1) // 2
        c2 = (mul_mod(p[None, :], R, prm.q)[0] + e2 + offset * bits) % prm.q
        return c1, c2

    def _encrypt(self, p: np.ndarray, bits: np.ndarray, rng: np.random.Generator) -> tuple[np.ndarray, np.ndarray]:
        return self.encrypt_bits(p, bits, rng)
