"""EXPERIMENTAL: X-Wing + HQC triple hybrid via liboqs.

* KEM id 0x9: X-Wing + HQC-1, the 2025-08-22 HQC spec (liboqs 0.16 and later).
* KEM id 0x8: X-Wing + HQC-128, the older HQC round-4 code (liboqs before 0.16).
  The two are not compatible: different keys, ciphertexts and combiner labels.

Why: HQC (code-based) was selected by NIST in 2025 as a backup KEM whose
security rests on different mathematics from ML-KEM (lattices). Combining
X25519 + ML-KEM-768 + HQC keeps the session secret unless all three break.

Why experimental:
* NIST's HQC standard (FIPS 207) is not final; the byte format may change again
  (it already changed between liboqs 0.15 and 0.16). Follow liboqs release notes.
* liboqs before 0.16 builds HQC only with -DOQS_ENABLE_KEM_HQC=ON; 0.16 enables it.
* Big: public key ~3.5 KB, ciphertext 5553 B. A forward-secret handshake is
  ~9 KB each way instead of ~2.3 KB. Use for high-value links only.
* The combiner below is this package's own (not a published construction):
      ss = SHA3-256(ss_xwing || ss_hqc || ct_hqc || pk_hqc || label)
  ct/pk of HQC are hashed in, so the result does not depend on HQC being
  ciphertext-binding. X-Wing's own output already binds its parts.

    from pqwire.backends.oqs import enable_xwing_hqc
    kem_id = enable_xwing_hqc()          # registers 0x9 (or 0x8 on old liboqs); needs liboqs-python
    server = PrivateKey.generate(kem_id)
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

from .._util import HandshakeError, sha3_256
from ..suites import KEMS, HybridKEM, KEMId, register_kem

KEM_ID_XWING_HQC1 = 0x9     # HQC 2025-08-22 spec ("HQC-1" in liboqs >= 0.16)
KEM_ID_XWING_HQC128 = 0x8   # older HQC ("HQC-128" in liboqs < 0.16)
# kem id -> (liboqs algorithm name, combiner label, display name)
_VARIANTS = {
    KEM_ID_XWING_HQC1: ("HQC-1", b"PQCH/1/XWing+HQC-1", "X-Wing+HQC-1 (experimental)"),
    KEM_ID_XWING_HQC128: ("HQC-128", b"PQCH/1/XWing+HQC-128", "X-Wing+HQC-128 (experimental)"),
}


def _oqs() -> Any:
    try:
        import oqs  # liboqs-python
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("pip install liboqs-python (and liboqs with HQC enabled)") from e
    return oqs


def _enabled(oqs: Any, kem_id: int) -> bool:
    return _VARIANTS[kem_id][0] in oqs.get_enabled_kem_mechanisms()


class XWingHQC(HybridKEM):
    """pk = pk_xwing || pk_hqc, ct = ct_xwing || ct_hqc,
    sk = xwing seed (32) || hqc sk || hqc pk (the public key is stored, not assumed to be
    embedded in liboqs' secret-key layout; load_private checks the pair)."""

    def __init__(self, kem_id: int = KEM_ID_XWING_HQC1) -> None:  # noqa: D401
        # HybridKEM.__init__ is deliberately not called: it builds a two-part (ML-KEM +
        # ECDH) KEM, while this one composes X-Wing with HQC; every attribute the rest of
        # the library uses is set below.
        self.oqs = _oqs()
        self.alg, self.label, self.name = _VARIANTS[kem_id]
        if not _enabled(self.oqs, kem_id):
            raise RuntimeError(f"liboqs does not provide {self.alg}")
        d = self.oqs.KeyEncapsulation(self.alg).details
        self.xw = KEMS[KEMId.X25519_MLKEM768]
        self.id = kem_id  # type: ignore[assignment]
        self.h_pk, self.h_ct, self.h_sk = d["length_public_key"], d["length_ciphertext"], d["length_secret_key"]
        self.pk_len = self.xw.pk_len + self.h_pk
        self.ct_len = self.xw.ct_len + self.h_ct
        self.sk_len = 32 + self.h_sk + self.h_pk
        self.expanded_len = self.sk_len
        self.pq = self.c = None  # type: ignore[assignment]  # not two-part: encap/decap below do the work

    def expand(self, root: bytes) -> bytes:  # no seed expansion: HQC keygen is not seedable in liboqs
        return root

    def generate(self) -> tuple[bytes, bytes]:
        k = self.oqs.KeyEncapsulation(self.alg)
        h_pk = bytes(k.generate_keypair())  # liboqs-python returns the public key
        sk = os.urandom(32) + bytes(k.export_secret_key()) + h_pk
        return sk, self.load_private(sk).public_bytes

    def load_private(self, sk: bytes) -> "_Loaded":  # type: ignore[override]
        if len(sk) != self.sk_len:
            raise ValueError(f"{self.name}: private key must be {self.sk_len} bytes")
        xw = self.xw.load_private(sk[:32])
        h_sk, h_pk = sk[32:32 + self.h_sk], sk[32 + self.h_sk:]
        # check that the stored HQC public key belongs to the secret key
        ct, ss = self.oqs.KeyEncapsulation(self.alg).encap_secret(h_pk)
        if self.oqs.KeyEncapsulation(self.alg, secret_key=h_sk).decap_secret(ct) != ss:
            raise ValueError(f"{self.name}: HQC public key does not match the secret key")
        return _Loaded(self, xw, h_sk, xw.public_bytes + h_pk)

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        if len(pk) != self.pk_len:
            raise HandshakeError(f"{self.name}: bad public key length")
        pk_x, pk_h = pk[: self.xw.pk_len], pk[self.xw.pk_len:]
        ss_x, ct_x = self.xw.encap(pk_x)
        try:
            ct_h, ss_h = self.oqs.KeyEncapsulation(self.alg).encap_secret(pk_h)
        except Exception as e:
            raise HandshakeError("HQC encapsulation failed") from e
        return sha3_256(ss_x, ss_h, ct_h, pk_h, self.label), ct_x + ct_h


@dataclass
class _Loaded:
    kem: XWingHQC
    xw: Any
    h_sk: bytes
    public_bytes: bytes

    def decap(self, ct: bytes) -> bytes:
        k = self.kem
        if len(ct) != k.ct_len:
            raise HandshakeError(f"{k.name}: bad ciphertext length")
        ct_x, ct_h = ct[: k.xw.ct_len], ct[k.xw.ct_len:]
        ss_x = self.xw.decap(ct_x)
        try:
            ss_h = k.oqs.KeyEncapsulation(k.alg, secret_key=self.h_sk).decap_secret(ct_h)
        except Exception as e:
            raise HandshakeError("HQC decapsulation failed") from e
        return sha3_256(ss_x, ss_h, ct_h, self.public_bytes[k.xw.pk_len:], k.label)


def enable_xwing_hqc(kem_id: int | None = None) -> int:
    """Register the triple-hybrid KEM and return its KEM id (use with PrivateKey.generate).

    Without kem_id: X-Wing+HQC-1 (0x9) if liboqs has it, else X-Wing+HQC-128 (0x8).
    Both ends must use the same id; keys of one variant do not work with the other."""
    oqs = _oqs()
    if kem_id is None:
        kem_id = next((k for k in (KEM_ID_XWING_HQC1, KEM_ID_XWING_HQC128) if _enabled(oqs, k)), None)
        if kem_id is None:
            raise RuntimeError("liboqs provides no HQC (liboqs < 0.16 needs cmake -DOQS_ENABLE_KEM_HQC=ON)")
    if kem_id not in _VARIANTS:
        raise ValueError(f"unknown X-Wing+HQC KEM id {kem_id:#x}")
    if kem_id not in KEMS:
        register_kem(XWingHQC(kem_id))
    return kem_id
