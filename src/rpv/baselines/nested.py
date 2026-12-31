"""Nested updatable encryption (Boneh--Eskandarian--Kim--Shih, ASIACRYPT 2020).

Construction 4.2 ("Nested Construction with Padding", ePrint 2020/222),
instantiated with AES-256-GCM as the authenticated encryption scheme and
bound to a user id. A record is a header plus a fixed-length padded body:

    header = AE(khat, (s, l, kae, khistory, ...))         -- under the epoch key
    body   = ctpayload || pad,  pad = PRG(s) truncated     -- constant length

where kae is a fresh per-record body key, s a fresh PRG seed, l the length
of the payload inside the body, and khistory the key that encrypts the
previous body key (the "history" layer). Rotation (ReKeyGen/ReEncrypt in
the paper) makes the KH emit a token containing a new header, the old
payload length, a new body key and seed, and one extra nested layer:
the new payload is AE(k0ae, l_hist || old_payload || ct_history) where
ct_history encrypts (kae_old, khistory_old) under a fresh history key.
The DB (apply) only re-encrypts the payload prefix and re-pads; it needs
no key. Decryption peels one layer per rotation, so verify time grows
linearly with the age of the record, exactly as in the paper.

Deviations and simplifications relative to Figure 3 of the paper:

- AE is AES-256-GCM with a random 96-bit nonce per encryption (the paper
  leaves AE abstract but notes AES-GCM satisfies ciphertext pseudorandomness).
- The PRG G:{0,1}^lambda -> {0,1}^* is instantiated as HMAC-SHA256 in
  counter mode keyed by a random 256-bit seed s stored in the header.
- uid binding (required by this project's interface, absent from the
  paper's message-only syntax): uid is placed inside the AE-encrypted
  header plaintext and checked in constant time at decryption; every body
  layer uses uid as GCM associated data. apply() needs uid as associated
  data, so the token additionally carries uid in the clear. The DB learns
  the uid from the token; it already maps rows to uids, but note this is an
  extension beyond the paper's token.
- The updated-payload plaintext carries an explicit 4-byte length prefix
  for ct_history instead of relying on the paper's fixed-size accounting.
- The padded body length is computed exactly from this encoding's
  per-layer growth (28 bytes AE overhead + 4 + history ciphertext) rather
  than the paper's asymptotic t*(2*rho+nu) expression. The effect is the
  same: record length is independent of age, up to the update bound; it
  does depend on the uid length because uid is inside the header.
- The bound t is a constructor parameter of this class (default 50), not
  a per-key KeyGen parameter as in the paper. All keys and records for one
  deployment are assumed issued under the same bound. tokens() raises
  UpdateBoundExceeded when a record's (AE-protected) update count reaches
  the bound, and apply() raises it if the new payload would not fit the
  padded body -- so the bound is enforced twice, by count and by space.
- Header/body encodings are explicit length-prefixed byte strings, and
  verify() returns False (rather than the paper's bottom symbol) on any
  malformed or tampered record, pad mismatch included. Pad, uid and
  plaintext comparisons use hmac.compare_digest.

SchemeInfo flags: ciphertext-dependent (per-record header/token);
post-quantum (symmetric only: AES-256-GCM and an HMAC-SHA256 PRG keep
about 128-bit security under Grover; tokens expose each new per-record
body key by design while the history key stays secret); integrity claimed and provided by AE tags plus the PRG pad
check; unidirectional (a token wraps the old body key inside a history
layer encrypted under a fresh key the DB does not hold, so it cannot be
used to move a record back to an older epoch).
"""

from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..interface import X_LEN, SchemeInfo

_KEY_LEN = 32       # AES-256 keys and the 256-bit PRG seed
_NONCE_LEN = 12
_TAG_LEN = 16
_OVERHEAD = _NONCE_LEN + _TAG_LEN  # 28 bytes added by each AES-GCM layer
_DOMAIN = b"rpv-nestedue/v1/header"
_SEED_LEN = 32
_HIST_PT_LEN = _KEY_LEN + 1 + _KEY_LEN  # kae + flag + fixed-size history slot


class UpdateBoundExceeded(ValueError):
    """Raised when a record would exceed the NestedUE update bound."""


def _check_key(key: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != _KEY_LEN:
        raise ValueError(f"key must be {_KEY_LEN} bytes")
    return bytes(key)


def _prg(seed: bytes, n: int) -> bytes:
    """G(seed) in the paper: HMAC-SHA256 counter mode, truncated to n bytes."""
    out = bytearray()
    counter = 0
    while len(out) < n:
        out += hmac.new(seed, counter.to_bytes(8, "big"), hashlib.sha256).digest()
        counter += 1
    return bytes(out[:n])


def _body_len_for_bound(max_updates: int) -> int:
    """Padded body length that fits exactly max_updates rotations."""
    payload = _OVERHEAD + X_LEN  # initial AE(kae, x)
    for _ in range(max_updates):
        # History plaintext is (kae, khistory) in a fixed-size slot: 65 bytes.
        hist_ct = _HIST_PT_LEN + _OVERHEAD
        payload = _OVERHEAD + 4 + payload + hist_ct
    return payload


def _pack_header(seed: bytes, payload_len: int, body_len: int, kae: bytes,
                 khistory: bytes | None, count: int, uid: bytes) -> bytes:
    out = bytearray()
    out += seed
    out += payload_len.to_bytes(4, "big")
    out += body_len.to_bytes(4, "big")
    out += kae
    # Fixed-size slot (zeroes when absent) so the header length, and hence
    # the whole record length, is identical at every age (strong compactness).
    if khistory is None:
        out += b"\x00" + bytes(_KEY_LEN)
    else:
        out += b"\x01" + khistory
    out += count.to_bytes(4, "big")
    out += len(uid).to_bytes(4, "big") + uid
    return bytes(out)


def _unpack_header(pt: bytes) -> tuple[bytes, int, int, bytes, bytes | None, int, bytes]:
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(pt):
            raise ValueError("malformed NestedUE header plaintext")
        chunk = pt[pos : pos + n]
        pos += n
        return chunk

    seed = take(_SEED_LEN)
    payload_len = int.from_bytes(take(4), "big")
    body_len = int.from_bytes(take(4), "big")
    kae = take(_KEY_LEN)
    flag = take(1)
    slot = take(_KEY_LEN)
    if flag == b"\x00":
        khistory = None
    elif flag == b"\x01":
        khistory = slot
    else:
        raise ValueError("malformed NestedUE header plaintext: bad history flag")
    count = int.from_bytes(take(4), "big")
    uid_len = int.from_bytes(take(4), "big")
    uid = take(uid_len)
    if pos != len(pt):
        raise ValueError("malformed NestedUE header plaintext: trailing bytes")
    return seed, payload_len, body_len, kae, khistory, count, uid


def _pack_history(kae: bytes, khistory: bytes | None) -> bytes:
    if khistory is None:
        return kae + b"\x00" + bytes(_KEY_LEN)
    return kae + b"\x01" + khistory


def _unpack_history(pt: bytes) -> tuple[bytes, bytes | None]:
    if len(pt) != _HIST_PT_LEN:
        raise ValueError("malformed NestedUE history plaintext")
    flag = pt[_KEY_LEN : _KEY_LEN + 1]
    if flag == b"\x00":
        return pt[:_KEY_LEN], None
    if flag == b"\x01":
        return pt[:_KEY_LEN], pt[_KEY_LEN + 1 :]
    raise ValueError("malformed NestedUE history plaintext: bad flag")


def _pack_record(header: bytes, body: bytes) -> bytes:
    return len(header).to_bytes(4, "big") + header + body


def _split_record(record: bytes) -> tuple[bytes, bytes]:
    if len(record) < 4:
        raise ValueError("malformed NestedUE record: too short")
    hlen = int.from_bytes(record[:4], "big")
    if 4 + hlen > len(record):
        raise ValueError("malformed NestedUE record: header overruns record")
    return record[4 : 4 + hlen], record[4 + hlen :]


def _encrypt(key: bytes, pt: bytes, ad: bytes) -> bytes:
    nonce = os.urandom(_NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, pt, ad)


def _decrypt(key: bytes, ct_with_nonce: bytes, ad: bytes) -> bytes:
    nonce, ct = ct_with_nonce[:_NONCE_LEN], ct_with_nonce[_NONCE_LEN:]
    return AESGCM(key).decrypt(nonce, ct, ad)  # raises InvalidTag


def _pack_token(header: bytes, ct_history: bytes, old_payload_len: int,
                new_body_key: bytes, new_seed: bytes, uid: bytes) -> bytes:
    out = bytearray()
    out += len(header).to_bytes(4, "big") + header
    out += len(ct_history).to_bytes(4, "big") + ct_history
    out += old_payload_len.to_bytes(4, "big")
    out += new_body_key + new_seed
    out += len(uid).to_bytes(4, "big") + uid
    return bytes(out)


def _unpack_token(token: bytes) -> tuple[bytes, bytes, int, bytes, bytes, bytes]:
    pos = 0

    def take(n: int) -> bytes:
        nonlocal pos
        if pos + n > len(token):
            raise ValueError("malformed NestedUE token")
        chunk = token[pos : pos + n]
        pos += n
        return chunk

    def take_len_prefixed() -> bytes:
        return take(int.from_bytes(take(4), "big"))

    header = take_len_prefixed()
    ct_history = take_len_prefixed()
    old_payload_len = int.from_bytes(take(4), "big")
    new_body_key = take(_KEY_LEN)
    new_seed = take(_SEED_LEN)
    uid = take(int.from_bytes(take(4), "big"))
    if pos != len(token):
        raise ValueError("malformed NestedUE token: trailing bytes")
    return header, ct_history, old_payload_len, new_body_key, new_seed, uid


class NestedUE:
    """Bounded-update Nested UE over AES-256-GCM, uid-bound as associated data."""

    info = SchemeInfo(
        name="Nested UE (BEKS20, AES-GCM)",
        ciphertext_independent=False,
        post_quantum=True,
        integrity=True,
        unidirectional=True,
        notes=(
            "ciphertext_independent is False: header() returns the "
            "per-record header and tokens() returns one token per record. "
            "post_quantum is True: the construction is symmetric only "
            "(AES-256-GCM and an HMAC-SHA256 PRG), which Grover's algorithm "
            "weakens to about 128-bit security; tokens disclose each new "
            "per-record body key to the DB by design (the history key stays "
            "secret). integrity is True: every layer is AE-authenticated "
            "and the PRG pad is verified, so tampering is rejected. "
            "unidirectional is True: the token wraps the old body key in "
            "a history layer under a fresh key the DB never receives. "
            "Bounded: supports at most max_updates rotations (default 50); "
            "record length is constant up to that bound, then tokens() "
            "raises UpdateBoundExceeded. Tokens reveal the old payload "
            "length, hence approximately the age of a record, to the DB "
            "(the paper's update-independence/confidentiality trade-off)."
        ),
    )

    def __init__(self, max_updates: int = 50):
        if not isinstance(max_updates, int) or isinstance(max_updates, bool) or max_updates < 1:
            raise ValueError("max_updates must be a positive integer")
        self.max_updates = max_updates

    def keygen(self) -> bytes:
        return os.urandom(_KEY_LEN)  # header key khat; bound is per-instance

    def protect(self, key: bytes, uid: bytes, x: bytes) -> bytes:
        key = _check_key(key)
        if len(x) != X_LEN:
            raise ValueError(f"x must be {X_LEN} bytes")
        kae = os.urandom(_KEY_LEN)
        seed = os.urandom(_SEED_LEN)
        payload = _encrypt(kae, x, uid)
        body_len = _body_len_for_bound(self.max_updates)
        if len(payload) > body_len:  # unreachable for max_updates >= 1
            raise UpdateBoundExceeded("NestedUE bound too small for initial payload")
        body = payload + _prg(seed, body_len - len(payload))
        header_pt = _pack_header(seed, len(payload), body_len, kae, None, 0, uid)
        header = _encrypt(key, header_pt, _DOMAIN)
        return _pack_record(header, body)

    def verify(self, key: bytes, uid: bytes, x: bytes, record: bytes) -> bool:
        try:
            if isinstance(key, (bytes, bytearray, memoryview)):
                key = bytes(key)
            if isinstance(uid, (bytes, bytearray, memoryview)):
                uid = bytes(uid)
            if isinstance(x, (bytes, bytearray, memoryview)):
                x = bytes(x)
            if isinstance(record, (bytes, bytearray, memoryview)):
                record = bytes(record)
            pt = self._decrypt_all(key, uid, record)
            if len(x) != X_LEN:
                return False
            return hmac.compare_digest(pt, x)
        except (TypeError, ValueError, AttributeError, InvalidTag, IndexError):
            return False

    def _decrypt_all(self, key: bytes, uid: bytes, record: bytes) -> bytes:
        key = _check_key(key)
        header, body = _split_record(record)
        seed, payload_len, body_len, kae, khistory, count, hdr_uid = _unpack_header(
            _decrypt(key, header, _DOMAIN)
        )
        if not hmac.compare_digest(hdr_uid, uid):
            raise ValueError("NestedUE: uid mismatch")
        if count > self.max_updates:
            raise UpdateBoundExceeded(
                f"NestedUE update bound exceeded: record count {count} "
                f"past bound {self.max_updates}"
            )
        if len(body) != body_len or payload_len > body_len:
            raise ValueError("NestedUE: record length mismatch")
        payload, pad = body[:payload_len], body[payload_len:]
        if not hmac.compare_digest(pad, _prg(seed, len(pad))):
            raise ValueError("NestedUE: pad check failed")
        pt = _decrypt(kae, payload, uid)
        layers = 0
        while khistory is not None:
            layers += 1
            if layers > count + 1:
                raise ValueError("NestedUE: history chain longer than update count")
            if len(pt) < 4:
                raise ValueError("NestedUE: malformed inner payload")
            hist_len = int.from_bytes(pt[:4], "big")
            inner_len = len(pt) - 4 - hist_len
            if inner_len < 0:
                raise ValueError("NestedUE: malformed inner payload")
            inner_payload = pt[4 : 4 + inner_len]
            ct_history = pt[4 + inner_len :]
            kae_next, khistory_next = _unpack_history(_decrypt(khistory, ct_history, uid))
            pt = _decrypt(kae_next, inner_payload, uid)
            kae, khistory = kae_next, khistory_next
        return pt

    def header(self, record: bytes) -> bytes:
        rec_header, _body = _split_record(record)
        return rec_header

    def tokens(self, old_key: bytes, new_key: bytes, headers: list[bytes]) -> list[bytes]:
        old_key = _check_key(old_key)
        new_key = _check_key(new_key)
        out: list[bytes] = []
        for hdr in headers:
            seed, payload_len, body_len, kae, khistory, count, uid = _unpack_header(
                _decrypt(old_key, hdr, _DOMAIN)
            )
            _ = seed  # old pad seed is not needed; old payload is split by length
            if count >= self.max_updates:
                raise UpdateBoundExceeded(
                    f"NestedUE update bound exceeded: record already updated "
                    f"{count} times (bound {self.max_updates})"
                )
            khistory_new = os.urandom(_KEY_LEN)
            ct_history = _encrypt(khistory_new, _pack_history(kae, khistory), uid)
            new_payload_len = _OVERHEAD + 4 + payload_len + len(ct_history)
            if new_payload_len > body_len:
                raise UpdateBoundExceeded(
                    "NestedUE update bound exceeded: new payload does not fit "
                    f"the padded body (bound {self.max_updates})"
                )
            k0ae = os.urandom(_KEY_LEN)
            s0 = os.urandom(_SEED_LEN)
            header_pt = _pack_header(
                s0, new_payload_len, body_len, k0ae, khistory_new, count + 1, uid
            )
            new_header = _encrypt(new_key, header_pt, _DOMAIN)
            out.append(_pack_token(new_header, ct_history, payload_len, k0ae, s0, uid))
        return out

    def apply(self, token: bytes, record: bytes) -> bytes:
        """DB side of rotation. Needs no key: only the token and the record."""
        new_header, ct_history, old_payload_len, k0ae, s0, uid = _unpack_token(token)
        _old_header, body = _split_record(record)
        if old_payload_len > len(body):
            raise UpdateBoundExceeded(
                "NestedUE update bound exceeded: token payload length exceeds body"
            )
        old_payload = body[:old_payload_len]
        inner_pt = len(ct_history).to_bytes(4, "big") + old_payload + ct_history
        new_payload = _encrypt(k0ae, inner_pt, uid)
        if len(new_payload) > len(body):
            raise UpdateBoundExceeded(
                "NestedUE update bound exceeded: re-encrypted payload exceeds "
                "the padded body length"
            )
        new_body = new_payload + _prg(s0, len(body) - len(new_payload))
        return _pack_record(new_header, new_body)
