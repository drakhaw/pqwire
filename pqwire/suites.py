"""Cipher suites: standard hybrid KEMs (classical ECDH + ML-KEM) and AEAD choices.

A suite is one byte: high nibble = KEM, low nibble = AEAD.

Every hybrid KEM follows a published construction, so other implementations
(e.g. @noble/post-quantum, hpke-js) produce byte-identical results:

* KEM 0x1  X-Wing (draft-connolly-cfrg-xwing-kem): X25519 + ML-KEM-768
      ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || "\\.//^\\")
* KEM 0x2  QSF-KEM(ML-KEM-1024, P-384)-XOF(SHAKE256)-KDF(SHA3-256)
* KEM 0x3  QSF-KEM(ML-KEM-768, P-256)-XOF(SHAKE256)-KDF(SHA3-256)
      (draft-irtf-cfrg-hybrid-kems, "QSF" generic combiner)
      ss = SHA3-256(ss_M || ss_T || ct_T || pk_T || label)

Private keys are a single 32-byte root seed, expanded with SHAKE256 into
the ML-KEM seed (d || z) and the classical scalar, exactly as the drafts
specify. The shared secret stays secret as long as EITHER component holds.
ML-KEM ciphertexts are not hashed because ML-KEM is ciphertext-binding.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from ._util import HandshakeError, sha3_256


class KEMId(IntEnum):
    X25519_MLKEM768 = 0x1   # X-Wing. Default: 1216 B pk / 1120 B ct
    P384_MLKEM1024 = 0x2    # QSF, NIST category 5 / CNSA 2.0-leaning: 1617 B pk / 1617 B ct
    P256_MLKEM768 = 0x3     # QSF, FIPS-friendly NIST-curve pairing: 1217 B pk / 1121 B ct


class AEADId(IntEnum):
    AES256_GCM = 0x0         # fastest with AES-NI / ARMv8 crypto
    CHACHA20_POLY1305 = 0x1  # constant-time without AES hardware


ROOT_SEED_LEN = 32


# ------------------------------------------------------------------ classical halves

class _X25519:
    pk_len = 32
    ct_len = 32
    seed_len = 32  # X25519 secret bytes are used as-is (clamped by the primitive)

    @staticmethod
    def load(seed: bytes) -> Any:
        return x25519.X25519PrivateKey.from_private_bytes(seed)

    @staticmethod
    def pk_from_sk(sk: Any) -> bytes:
        return sk.public_key().public_bytes_raw()

    @staticmethod
    def encap(pk: bytes) -> tuple[bytes, bytes]:
        eph = x25519.X25519PrivateKey.generate()
        try:
            ss = eph.exchange(x25519.X25519PublicKey.from_public_bytes(pk))
        except ValueError as e:  # low-order point -> all-zero secret
            raise HandshakeError("invalid X25519 public key") from e
        return ss, eph.public_key().public_bytes_raw()

    @staticmethod
    def decap(sk: Any, ct: bytes) -> bytes:
        if len(ct) != 32:
            raise HandshakeError("invalid X25519 ciphertext")
        try:
            return sk.exchange(x25519.X25519PublicKey.from_public_bytes(ct))
        except ValueError:
            # Low-order point: the X25519 output is all zeros. X-Wing decapsulation is
            # total (no check), so use the zero secret as the draft does; the ML-KEM half
            # still keeps the combined secret unpredictable.
            return bytes(32)


class _NistCurve:
    """ECDH-as-KEM on a NIST curve with SEC1 compressed points (QSF style).
    Seeded keygen: scalar = int(seed) mod n (the QSF 'allowZeroKey' reduction)."""

    def __init__(self, curve: ec.EllipticCurve, n: int, seed_len: int, pk_len: int):
        self.curve, self.n, self.seed_len = curve, n, seed_len
        self.pk_len = self.ct_len = pk_len

    def _pub(self, pub: Any) -> bytes:
        return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)

    def load(self, seed: bytes) -> Any:
        s = int.from_bytes(seed, "big") % self.n
        if s == 0:
            raise ValueError("degenerate EC seed")
        return ec.derive_private_key(s, self.curve)

    def pk_from_sk(self, sk: Any) -> bytes:
        return self._pub(sk.public_key())

    def _load_pub(self, data: bytes) -> Any:
        try:
            return ec.EllipticCurvePublicKey.from_encoded_point(self.curve, data)
        except ValueError as e:
            raise HandshakeError("invalid EC point") from e

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        eph = ec.generate_private_key(self.curve)
        return eph.exchange(ec.ECDH(), self._load_pub(pk)), self._pub(eph.public_key())

    def decap(self, sk: Any, ct: bytes) -> bytes:
        return sk.exchange(ec.ECDH(), self._load_pub(ct))


_P256 = _NistCurve(ec.SECP256R1(), 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551, 48, 33)
_P384 = _NistCurve(ec.SECP384R1(), int(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973", 16),
    72, 49)


# ------------------------------------------------------------------ ML-KEM half

@dataclass(frozen=True)
class _MLKEM:
    name: str
    priv_cls: Any
    pub_cls: Any
    pk_len: int
    ct_len: int
    seed_len: int = 64  # FIPS 203 seed d || z

    def load(self, seed: bytes) -> Any:
        return self.priv_cls.from_seed_bytes(seed)

    def pk_from_sk(self, sk: Any) -> bytes:
        return sk.public_key().public_bytes_raw()

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        try:
            pub = self.pub_cls.from_public_bytes(pk)
        except ValueError as e:
            raise HandshakeError("invalid ML-KEM public key") from e
        ss, ct = pub.encapsulate()
        return ss, ct

    def decap(self, sk: Any, ct: bytes) -> bytes:
        try:
            return sk.decapsulate(ct)
        except ValueError as e:
            raise HandshakeError("invalid ML-KEM ciphertext") from e


MLKEM768 = _MLKEM("ML-KEM-768", mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 1184, 1088)
MLKEM1024 = _MLKEM("ML-KEM-1024", mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 1568, 1568)


# ------------------------------------------------------------------ hybrid KEM

class HybridKEM:
    """ML-KEM + ECDH. Wire layout pq-first:  pk = pk_M || pk_T,  ct = ct_M || ct_T.
    Private key = 32-byte root seed (also accepts the expanded seed form)."""

    def __init__(self, kem_id: KEMId, name: str, pq: _MLKEM, classical: Any, label: bytes):
        self.id = kem_id
        self.name = name
        self.pq = pq
        self.c = classical
        self.label = label
        self.pk_len = pq.pk_len + classical.pk_len
        self.ct_len = pq.ct_len + classical.ct_len
        self.sk_len = ROOT_SEED_LEN
        self.expanded_len = pq.seed_len + classical.seed_len

    def expand(self, root: bytes) -> bytes:
        return hashlib.shake_256(root).digest(self.expanded_len)

    def generate(self) -> tuple[bytes, bytes]:
        root = os.urandom(ROOT_SEED_LEN)
        return root, self.load_private(root).public_bytes

    def load_private(self, sk: bytes) -> "LoadedPrivate":
        if len(sk) == ROOT_SEED_LEN:
            expanded = self.expand(sk)
        elif len(sk) == self.expanded_len:
            expanded = sk  # pre-expanded form (key files from 0.2 and earlier, then named pqc_hybrid)
        else:
            raise ValueError(f"{self.name}: private key must be {ROOT_SEED_LEN} bytes")
        pq = self.pq.load(expanded[: self.pq.seed_len])
        c = self.c.load(expanded[self.pq.seed_len:])
        return LoadedPrivate(self, pq, c, self.pq.pk_from_sk(pq) + self.c.pk_from_sk(c))

    def combine(self, ss_pq: bytes, ss_c: bytes, ct_c: bytes, pk_c: bytes) -> bytes:
        return sha3_256(ss_pq, ss_c, ct_c, pk_c, self.label)

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        if len(pk) != self.pk_len:
            raise HandshakeError(f"{self.name}: bad public key length")
        pk_pq, pk_c = pk[: self.pq.pk_len], pk[self.pq.pk_len:]
        ss_pq, ct_pq = self.pq.encap(pk_pq)
        ss_c, ct_c = self.c.encap(pk_c)
        return self.combine(ss_pq, ss_c, ct_c, pk_c), ct_pq + ct_c


@dataclass
class LoadedPrivate:
    kem: HybridKEM
    pq_key: Any
    c_key: Any
    public_bytes: bytes

    def decap(self, ct: bytes) -> bytes:
        k = self.kem
        if len(ct) != k.ct_len:
            raise HandshakeError(f"{k.name}: bad ciphertext length")
        ct_pq, ct_c = ct[: k.pq.ct_len], ct[k.pq.ct_len:]
        ss_pq = k.pq.decap(self.pq_key, ct_pq)
        ss_c = k.c.decap(self.c_key, ct_c)
        return k.combine(ss_pq, ss_c, ct_c, self.public_bytes[k.pq.pk_len:])


XWING_LABEL = b"\\.//^\\"

KEMS: dict[int, HybridKEM] = {
    KEMId.X25519_MLKEM768: HybridKEM(KEMId.X25519_MLKEM768, "X-Wing (X25519+ML-KEM-768)",
                                     MLKEM768, _X25519, XWING_LABEL),
    KEMId.P384_MLKEM1024: HybridKEM(KEMId.P384_MLKEM1024, "QSF P-384+ML-KEM-1024", MLKEM1024, _P384,
                                    b"QSF-KEM(ML-KEM-1024,P-384)-XOF(SHAKE256)-KDF(SHA3-256)"),
    KEMId.P256_MLKEM768: HybridKEM(KEMId.P256_MLKEM768, "QSF P-256+ML-KEM-768", MLKEM768, _P256,
                                   b"QSF-KEM(ML-KEM-768,P-256)-XOF(SHAKE256)-KDF(SHA3-256)"),
}

AEADS: dict[AEADId, Callable[[bytes], Any]] = {
    AEADId.AES256_GCM: AESGCM,
    AEADId.CHACHA20_POLY1305: ChaCha20Poly1305,
}

TAG_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32


def register_kem(kem: HybridKEM) -> None:
    """Plug in an extra KEM (e.g. backends.oqs triple hybrid). Ids 0x8-0xF are for extensions."""
    KEMS[kem.id] = kem


@dataclass(frozen=True)
class Suite:
    kem: HybridKEM
    aead_id: AEADId

    @property
    def id(self) -> int:
        return (int(self.kem.id) << 4) | int(self.aead_id)

    @property
    def name(self) -> str:
        return f"{self.kem.name}/{self.aead_id.name}"

    def aead(self, key: bytes) -> Any:
        return AEADS[self.aead_id](key)

    @classmethod
    def from_id(cls, suite_id: int) -> "Suite":
        try:
            return cls(KEMS[suite_id >> 4], AEADId(suite_id & 0x0F))
        except (ValueError, KeyError) as e:
            raise HandshakeError(f"unsupported suite 0x{suite_id:02x}") from e

    @classmethod
    def get(cls, kem: int = KEMId.X25519_MLKEM768, aead: AEADId = AEADId.AES256_GCM) -> "Suite":
        return cls(KEMS[kem], aead)


DEFAULT_SUITE = Suite.get()
