"""HPKE (RFC 9180) with post-quantum KEMs.

KEMs
    0x647a  X-Wing (X25519 + ML-KEM-768), draft-connolly-cfrg-xwing-kem   <- default
    0x0041  ML-KEM-768 (draft-ietf-hpke-pq)
    0x0020  DHKEM(X25519, HKDF-SHA256) (RFC 9180, classical; for interop tests)
    0xFF02 / 0xFF03  QSF P-384+ML-KEM-1024 / QSF P-256+ML-KEM-768 (private-use ids)
KDFs: HKDF-SHA256 (0x0001), HKDF-SHA384 (0x0002), HKDF-SHA512 (0x0003)
AEADs: AES-128-GCM (0x0001), AES-256-GCM (0x0002), ChaCha20-Poly1305 (0x0003), export-only (0xFFFF)
Modes: base and psk for every KEM; auth and auth_psk for DHKEM only (KEMs have no sender keys).

Cross-checked byte-for-byte against pyhpke (DHKEM) and hpke-js (X-Wing).

    enc, ct = seal(pk, b"msg", info=b"app v1", aad=b"hdr")          # single shot
    pt = open(sk, enc, ct, info=b"app v1", aad=b"hdr")
    ctx_s, enc = setup_sender(pk, info=...)                            # many messages / exporter
"""

from __future__ import annotations

import hmac
import os
import threading
from dataclasses import dataclass, field
from typing import Any, Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from ._util import DecryptError, PQCError
from .suites import KEMS, HybridKEM, KEMId

MODE_BASE, MODE_PSK, MODE_AUTH, MODE_AUTH_PSK = 0x00, 0x01, 0x02, 0x03

KEM_DHKEM_X25519 = 0x0020
KEM_MLKEM768 = 0x0041
KEM_XWING = 0x647A
KEM_QSF_P384_MLKEM1024 = 0xFF02
KEM_QSF_P256_MLKEM768 = 0xFF03

KDF_HKDF_SHA256, KDF_HKDF_SHA384, KDF_HKDF_SHA512 = 0x0001, 0x0002, 0x0003
AEAD_AES128_GCM, AEAD_AES256_GCM, AEAD_CHACHA20_POLY1305, AEAD_EXPORT_ONLY = 0x0001, 0x0002, 0x0003, 0xFFFF

_KDF_HASH: dict[int, tuple[str, int]] = {KDF_HKDF_SHA256: ("sha256", 32), KDF_HKDF_SHA384: ("sha384", 48),
                                         KDF_HKDF_SHA512: ("sha512", 64)}
_AEAD = {AEAD_AES128_GCM: (AESGCM, 16), AEAD_AES256_GCM: (AESGCM, 32),
         AEAD_CHACHA20_POLY1305: (ChaCha20Poly1305, 32)}
_NN = 12


def i2osp(n: int, w: int) -> bytes:
    return n.to_bytes(w, "big")


class HPKEError(PQCError):
    pass


# ------------------------------------------------------------------ KDF

class _KDF:
    def __init__(self, kdf_id: int):
        if kdf_id not in _KDF_HASH:
            raise HPKEError(f"unsupported KDF 0x{kdf_id:04x}")
        self.id = kdf_id
        self.hname, self.nh = _KDF_HASH[kdf_id]

    def extract(self, salt: bytes, ikm: bytes) -> bytes:
        return hmac.new(salt or bytes(self.nh), ikm, self.hname).digest()

    def expand(self, prk: bytes, info: bytes, length: int) -> bytes:
        if length > 255 * self.nh:
            raise HPKEError("expand length too large")
        out, t, i = b"", b"", 1
        while len(out) < length:
            t = hmac.new(prk, t + info + bytes([i]), self.hname).digest()
            out += t
            i += 1
        return out[:length]

    def labeled_extract(self, suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
        return self.extract(salt, b"HPKE-v1" + suite_id + label + ikm)

    def labeled_expand(self, suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
        if not isinstance(length, int) or not 0 <= length <= 255 * self.nh:
            raise HPKEError("expand length out of range")
        return self.expand(prk, i2osp(length, 2) + b"HPKE-v1" + suite_id + label + info, length)


# ------------------------------------------------------------------ KEMs

class KEM(Protocol):
    id: int
    n_enc: int
    n_pk: int

    def encap(self, pk: bytes) -> tuple[bytes, bytes]: ...
    def decap(self, enc: bytes, sk: bytes) -> bytes: ...
    def public_key(self, sk: bytes) -> bytes: ...


class _HybridHPKEKEM:
    """X-Wing / QSF: the KEM shared secret is used directly (no ExtractAndExpand)."""

    def __init__(self, hpke_id: int, kem: HybridKEM):
        self.id, self.kem = hpke_id, kem
        self.n_enc, self.n_pk = kem.ct_len, kem.pk_len

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        return self.kem.encap(pk)

    def decap(self, enc: bytes, sk: bytes) -> bytes:
        return self.kem.load_private(sk).decap(enc)

    def public_key(self, sk: bytes) -> bytes:
        return self.kem.load_private(sk).public_bytes


class _MLKEM768:
    id, n_enc, n_pk = KEM_MLKEM768, 1088, 1184

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        ss, ct = mlkem.MLKEM768PublicKey.from_public_bytes(pk).encapsulate()
        return ss, ct

    def decap(self, enc: bytes, sk: bytes) -> bytes:
        return mlkem.MLKEM768PrivateKey.from_seed_bytes(sk).decapsulate(enc)

    def public_key(self, sk: bytes) -> bytes:
        return mlkem.MLKEM768PrivateKey.from_seed_bytes(sk).public_key().public_bytes_raw()


class _DHKEMX25519:
    id, n_enc, n_pk = KEM_DHKEM_X25519, 32, 32
    _suite = b"KEM" + i2osp(KEM_DHKEM_X25519, 2)
    _kdf = _KDF(KDF_HKDF_SHA256)

    def _eae(self, dh: bytes, ctx: bytes) -> bytes:
        prk = self._kdf.labeled_extract(self._suite, b"", b"eae_prk", dh)
        return self._kdf.labeled_expand(self._suite, prk, b"shared_secret", ctx, 32)

    @staticmethod
    def _dh(sk: Any, pk: bytes) -> bytes:
        try:
            return sk.exchange(x25519.X25519PublicKey.from_public_bytes(pk))
        except ValueError:
            raise HPKEError("invalid X25519 public key") from None

    def public_key(self, sk: bytes) -> bytes:
        return x25519.X25519PrivateKey.from_private_bytes(sk).public_key().public_bytes_raw()

    def encap(self, pk: bytes, sk_s: bytes | None = None,
              _eph: bytes | None = None) -> tuple[bytes, bytes]:
        e = (x25519.X25519PrivateKey.from_private_bytes(_eph) if _eph
             else x25519.X25519PrivateKey.generate())
        enc = e.public_key().public_bytes_raw()
        dh = self._dh(e, pk)
        ctx = enc + pk
        if sk_s is not None:  # AuthEncap
            s = x25519.X25519PrivateKey.from_private_bytes(sk_s)
            dh += self._dh(s, pk)
            ctx += s.public_key().public_bytes_raw()
        return self._eae(dh, ctx), enc

    def decap(self, enc: bytes, sk: bytes, pk_s: bytes | None = None) -> bytes:
        r = x25519.X25519PrivateKey.from_private_bytes(sk)
        dh = self._dh(r, enc)
        ctx = enc + r.public_key().public_bytes_raw()
        if pk_s is not None:  # AuthDecap
            dh += self._dh(r, pk_s)
            ctx += pk_s
        return self._eae(dh, ctx)


HPKE_KEMS: dict[int, Any] = {
    KEM_XWING: _HybridHPKEKEM(KEM_XWING, KEMS[KEMId.X25519_MLKEM768]),
    KEM_QSF_P384_MLKEM1024: _HybridHPKEKEM(KEM_QSF_P384_MLKEM1024, KEMS[KEMId.P384_MLKEM1024]),
    KEM_QSF_P256_MLKEM768: _HybridHPKEKEM(KEM_QSF_P256_MLKEM768, KEMS[KEMId.P256_MLKEM768]),
    KEM_MLKEM768: _MLKEM768(),
    KEM_DHKEM_X25519: _DHKEMX25519(),
}

# pqwire KEM id -> HPKE KEM id
FROM_PQCH_KEM = {KEMId.X25519_MLKEM768: KEM_XWING, KEMId.P384_MLKEM1024: KEM_QSF_P384_MLKEM1024,
                 KEMId.P256_MLKEM768: KEM_QSF_P256_MLKEM768}


def hpke_kem_for(pqch_kem_id: int) -> int:
    """HPKE KEM id for a pqwire KEM; extension KEMs get private-use id 0xFF00 | id."""
    if pqch_kem_id in FROM_PQCH_KEM:
        return FROM_PQCH_KEM[pqch_kem_id]  # type: ignore[index]
    hid = 0xFF00 | pqch_kem_id
    if hid not in HPKE_KEMS:
        HPKE_KEMS[hid] = _HybridHPKEKEM(hid, KEMS[pqch_kem_id])
    return hid


# ------------------------------------------------------------------ contexts

@dataclass
class _Context:
    suite_id: bytes
    kdf: _KDF
    aead_id: int
    key: bytes = field(repr=False, compare=False)
    base_nonce: bytes = field(repr=False, compare=False)
    exporter_secret: bytes = field(repr=False, compare=False)
    seq: int = 0
    _aead: Any = field(default=None, repr=False)
    # contexts may be shared between threads: a nonce must never be used twice
    _lock: Any = field(default_factory=threading.Lock, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.aead_id != AEAD_EXPORT_ONLY:
            self._aead = _AEAD[self.aead_id][0](self.key)

    def _nonce(self) -> bytes:
        if self.seq >= (1 << 96) - 1:
            raise HPKEError("message limit reached")
        return bytes(a ^ b for a, b in zip(self.base_nonce, i2osp(self.seq, _NN)))

    def export(self, exporter_context: bytes, length: int) -> bytes:
        return self.kdf.labeled_expand(self.suite_id, self.exporter_secret, b"sec", exporter_context, length)


class SenderContext(_Context):
    def seal(self, pt: bytes, aad: bytes = b"") -> bytes:
        if self._aead is None:
            raise HPKEError("export-only context")
        with self._lock:  # reserve the sequence number before encrypting
            nonce = self._nonce()
            self.seq += 1
        return self._aead.encrypt(nonce, pt, aad)


class RecipientContext(_Context):
    def open(self, ct: bytes, aad: bytes = b"") -> bytes:
        if self._aead is None:
            raise HPKEError("export-only context")
        with self._lock:  # seq advances only on success, so decrypt under the lock
            try:
                pt = self._aead.decrypt(self._nonce(), ct, aad)
            except InvalidTag:
                raise DecryptError("HPKE open failed") from None
            self.seq += 1
        return pt


def _suite_id(kem_id: int, kdf_id: int, aead_id: int) -> bytes:
    return b"HPKE" + i2osp(kem_id, 2) + i2osp(kdf_id, 2) + i2osp(aead_id, 2)


def _key_schedule(cls: type, mode: int, ss: bytes, info: bytes, psk: bytes, psk_id: bytes,
                  kem_id: int, kdf_id: int, aead_id: int) -> Any:
    if bool(psk) != bool(psk_id):
        raise HPKEError("psk and psk_id must both be set or both empty")
    if (mode in (MODE_PSK, MODE_AUTH_PSK)) != bool(psk):
        raise HPKEError("psk required exactly in psk modes")
    if psk and len(psk) < 32:
        raise HPKEError("psk must be at least 32 bytes (RFC 9180 section 5.1.2)")
    if aead_id not in _AEAD and aead_id != AEAD_EXPORT_ONLY:
        raise HPKEError(f"unsupported AEAD 0x{aead_id:04x}")
    kdf = _KDF(kdf_id)
    sid = _suite_id(kem_id, kdf_id, aead_id)
    ctx = (bytes([mode]) + kdf.labeled_extract(sid, b"", b"psk_id_hash", psk_id)
           + kdf.labeled_extract(sid, b"", b"info_hash", info))
    secret = kdf.labeled_extract(sid, ss, b"secret", psk)
    nk = _AEAD[aead_id][1] if aead_id in _AEAD else 0
    key = kdf.labeled_expand(sid, secret, b"key", ctx, nk) if nk else b""
    nonce = kdf.labeled_expand(sid, secret, b"base_nonce", ctx, _NN) if nk else bytes(_NN)
    exp = kdf.labeled_expand(sid, secret, b"exp", ctx, kdf.nh)
    return cls(sid, kdf, aead_id, key, nonce, exp)


def _kem(kem_id: int) -> Any:
    try:
        return HPKE_KEMS[kem_id]
    except KeyError:
        raise HPKEError(f"unsupported KEM 0x{kem_id:04x}") from None


def setup_sender(pk_r: bytes, info: bytes = b"", *, kem_id: int = KEM_XWING,
                 kdf_id: int = KDF_HKDF_SHA256, aead_id: int = AEAD_AES256_GCM,
                 psk: bytes = b"", psk_id: bytes = b"",
                 sk_s: bytes | None = None) -> tuple[SenderContext, bytes]:
    kem = _kem(kem_id)
    if sk_s is not None:
        if kem_id != KEM_DHKEM_X25519:
            raise HPKEError("auth modes need a DH-based KEM")
        ss, enc = kem.encap(pk_r, sk_s)
        mode = MODE_AUTH_PSK if psk else MODE_AUTH
    else:
        ss, enc = kem.encap(pk_r)
        mode = MODE_PSK if psk else MODE_BASE
    return _key_schedule(SenderContext, mode, ss, info, psk, psk_id, kem_id, kdf_id, aead_id), enc


def setup_recipient(enc: bytes, sk_r: bytes, info: bytes = b"", *, kem_id: int = KEM_XWING,
                    kdf_id: int = KDF_HKDF_SHA256, aead_id: int = AEAD_AES256_GCM,
                    psk: bytes = b"", psk_id: bytes = b"",
                    pk_s: bytes | None = None) -> RecipientContext:
    kem = _kem(kem_id)
    if len(enc) != kem.n_enc:
        raise DecryptError("bad encapsulated key length")
    try:
        if pk_s is not None:
            if kem_id != KEM_DHKEM_X25519:
                raise HPKEError("auth modes need a DH-based KEM")
            ss = kem.decap(enc, sk_r, pk_s)
            mode = MODE_AUTH_PSK if psk else MODE_AUTH
        else:
            ss = kem.decap(enc, sk_r)
            mode = MODE_PSK if psk else MODE_BASE
    except (ValueError, PQCError) as e:
        if isinstance(e, HPKEError) and "auth modes" in str(e):
            raise
        raise DecryptError("HPKE decapsulation failed") from None
    return _key_schedule(RecipientContext, mode, ss, info, psk, psk_id, kem_id, kdf_id, aead_id)


def seal(pk_r: bytes, pt: bytes, *, info: bytes = b"", aad: bytes = b"", **kw: Any) -> tuple[bytes, bytes]:
    """Single-shot: returns (enc, ciphertext)."""
    ctx, enc = setup_sender(pk_r, info, **kw)
    return enc, ctx.seal(pt, aad)


def open(sk_r: bytes, enc: bytes, ct: bytes, *, info: bytes = b"", aad: bytes = b"", **kw: Any) -> bytes:  # noqa: A001
    return setup_recipient(enc, sk_r, info, **kw).open(ct, aad)


def generate_key_pair(kem_id: int = KEM_XWING) -> tuple[bytes, bytes]:
    """(private, public). Private keys: 32-byte seed (X-Wing/QSF/DHKEM) or 64-byte d||z (ML-KEM)."""
    sk = os.urandom(64 if kem_id == KEM_MLKEM768 else 32)
    return sk, _kem(kem_id).public_key(sk)
