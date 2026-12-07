"""Hybrid digital signatures: a classical and a post-quantum signature, both must verify.

    from pqwire.sign import generate_signing_key, sign, verify

    key = generate_signing_key()                   # Ed25519 + ML-DSA-65 (FIPS 204)
    sig = sign(key, b"invoice 42", context=b"invoices")
    verify(key.public_key, sig, b"invoice 42", context=b"invoices")   # raises SignatureError

Algorithms
* "ed25519-mldsa65" (default): Ed25519 + ML-DSA-65. Needs only `cryptography`.
  Public key 1984 B, signature 3373 B, fast. Same key format as the manifest trust
  anchor (`pqwire-manifest anchor`), so one anchor key can also sign other data.
* "ed25519-slhdsa-sha2-128s" (experimental): Ed25519 + SLH-DSA-SHA2-128s (FIPS 205),
  hash-based, so it does not rely on lattices at all. Needs liboqs-python. Public key
  64 B, signature 7920 B, signing is slow (hundreds of ms). For offline, long-lived
  signatures (release signing, root keys).

Domain separation
Every signature is bound to the algorithm and to `context` (up to 200 bytes, default
empty). A signature made for one context never verifies for another, and a signature
made here never verifies as a key manifest (and vice versa), even with the same key.

Not provided: strong unforgeability. A valid signature may have other valid encodings
(SLH-DSA is only EUF-CMA), so do not use signature bytes as unique identifiers.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from ._util import PROTOCOL_LABEL, PQCError, b64d, b64e, lp
from .keyfile import decrypt_text, encrypt_text
from .manifest import SigningPrivateKey, SigningPublicKey

ALG_MLDSA = "ed25519-mldsa65"
ALG_SLHDSA = "ed25519-slhdsa-sha2-128s"
ALGORITHMS = (ALG_MLDSA, ALG_SLHDSA)
MAX_CONTEXT = 200

_OQS_SLH = "SLH_DSA_PURE_SHA2_128S"
_SLH_PK, _SLH_SK, _SLH_SIG = 32, 64, 7856
_ED_PK, _ED_SIG = 32, 64
_SLH_SSK = "pqch-slh-ssk1."
_SLH_SPK = "pqch-slh-spk1."


class SignatureError(PQCError):
    """Signature missing, malformed or invalid."""


def _ctx(alg: str, context: bytes) -> bytes:
    if not isinstance(context, (bytes, bytearray)):
        raise TypeError("context must be bytes")
    if len(context) > MAX_CONTEXT:
        raise ValueError(f"context longer than {MAX_CONTEXT} bytes")
    # lp() is self-delimiting, so ctx || data is unambiguous for the Ed25519 half
    return PROTOCOL_LABEL + b"/sign/" + alg.encode() + b"/" + lp(bytes(context))


def _oqs() -> Any:
    try:
        import oqs  # liboqs-python
    except ImportError as e:
        raise RuntimeError(f"{ALG_SLHDSA} needs liboqs-python (pip install 'pqwire[oqs]')") from e
    if _OQS_SLH not in oqs.get_enabled_sig_mechanisms():
        raise RuntimeError(f"liboqs was built without {_OQS_SLH}")
    return oqs


class SLHVerifyKey:
    """Ed25519 + SLH-DSA-SHA2-128s public key (experimental, liboqs)."""

    algorithm = ALG_SLHDSA

    def __init__(self, raw: bytes):
        if len(raw) != _ED_PK + _SLH_PK:
            raise ValueError("bad SLH-DSA hybrid public key length")
        self.raw = bytes(raw)
        self._ed = ed25519.Ed25519PublicKey.from_public_bytes(self.raw[:_ED_PK])

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SLHVerifyKey) and other.raw == self.raw

    def __hash__(self) -> int:
        return hash(self.raw)

    def _verify_ctx(self, sig: bytes, data: bytes, ctx: bytes) -> bool:
        if len(sig) != _ED_SIG + _SLH_SIG:
            return False
        try:
            self._ed.verify(sig[:_ED_SIG], ctx + data)
        except InvalidSignature:
            return False
        oqs = _oqs()
        with oqs.Signature(_OQS_SLH) as v:
            return bool(v.verify_with_ctx_str(data, sig[_ED_SIG:], ctx, self.raw[_ED_PK:]))

    def to_text(self) -> str:
        return _SLH_SPK + b64e(self.raw)

    @classmethod
    def from_text(cls, text: str) -> "SLHVerifyKey":
        text = text.strip()
        if not text.startswith(_SLH_SPK):
            raise ValueError("not a pqch SLH-DSA hybrid public key")
        return cls(b64d(text[len(_SLH_SPK):]))


class SLHSigningKey:
    """Ed25519 + SLH-DSA-SHA2-128s private key: Ed25519 seed (32) || SLH-DSA secret key (64,
    which embeds its public key). Experimental, needs liboqs."""

    algorithm = ALG_SLHDSA

    def __init__(self, raw: bytes):
        if len(raw) != 32 + _SLH_SK:
            raise ValueError("bad SLH-DSA hybrid private key length")
        self._raw = bytes(raw)
        self._ed = ed25519.Ed25519PrivateKey.from_private_bytes(self._raw[:32])
        # FIPS 205 secret key = SK.seed || SK.prf || PK.seed || PK.root; the last 32 bytes
        # are the public key. A corrupted key cannot be detected without signing (slow), so
        # _sign_ctx verifies every signature it makes before returning it.
        self.public_key = SLHVerifyKey(self._ed.public_key().public_bytes_raw() + self._raw[64:])

    @classmethod
    def generate(cls) -> "SLHSigningKey":
        oqs = _oqs()
        with oqs.Signature(_OQS_SLH) as s:
            s.generate_keypair()
            sk = bytes(s.export_secret_key())
        return cls(os.urandom(32) + sk)

    def _sign_ctx(self, data: bytes, ctx: bytes) -> bytes:
        oqs = _oqs()
        with oqs.Signature(_OQS_SLH, secret_key=self._raw[32:]) as s:
            slh = bytes(s.sign_with_ctx_str(data, ctx))
        sig = self._ed.sign(ctx + data) + slh
        # catches a corrupt secret key and faults during signing (verify is fast)
        if not self.public_key._verify_ctx(sig, data, ctx):
            raise SignatureError("SLH-DSA signing produced an invalid signature (corrupt key?)")
        return sig

    def to_text(self, passphrase: str | bytes | None = None) -> str:
        text = _SLH_SSK + b64e(self._raw)
        return encrypt_text(text, passphrase) if passphrase is not None else text

    @classmethod
    def from_text(cls, text: str, passphrase: str | bytes | None = None) -> "SLHSigningKey":
        text = decrypt_text(text, passphrase).strip()
        if not text.startswith(_SLH_SSK):
            raise ValueError("not a pqch SLH-DSA hybrid private key")
        return cls(b64d(text[len(_SLH_SSK):]))

    def save(self, path: Any, passphrase: str | bytes | None = None, *, overwrite: bool = False) -> None:
        """Atomic, never through a symlink, 0600; refuses existing files unless overwrite."""
        from .keys import _save_pair
        _save_pair(Path(path), self.to_text(passphrase), self.public_key.to_text(), overwrite)


SigningKey = Union[SigningPrivateKey, SLHSigningKey]
VerifyKey = Union[SigningPublicKey, SLHVerifyKey]


def _alg_of(key: Any) -> str:
    if isinstance(key, (SigningPrivateKey, SigningPublicKey)):
        return ALG_MLDSA
    if isinstance(key, (SLHSigningKey, SLHVerifyKey)):
        return ALG_SLHDSA
    raise TypeError("not a pqwire signing key")


def generate_signing_key(algorithm: str = ALG_MLDSA) -> SigningKey:
    """New hybrid signing key. Its public half is `.public_key`; save with `.save(path)`."""
    if algorithm == ALG_MLDSA:
        return SigningPrivateKey.generate()
    if algorithm == ALG_SLHDSA:
        return SLHSigningKey.generate()
    raise ValueError(f"unknown signature algorithm {algorithm!r}; use one of {ALGORITHMS}")


def sign(key: SigningKey, data: bytes, *, context: bytes = b"") -> bytes:
    """Hybrid signature over data, bound to the algorithm and to `context`."""
    return key._sign_ctx(bytes(data), _ctx(_alg_of(key), context))


def verify(public_key: VerifyKey, signature: bytes, data: bytes, *, context: bytes = b"") -> None:
    """Raise SignatureError unless BOTH the classical and the post-quantum signature verify."""
    if not public_key._verify_ctx(bytes(signature), bytes(data), _ctx(_alg_of(public_key), context)):
        raise SignatureError("signature invalid")


def load_signing_key(path: Any, passphrase: str | bytes | None = None) -> SigningKey:
    """Load a private signing key file of either algorithm."""
    text = decrypt_text(Path(path).read_text(), passphrase).strip()  # decrypt once (Argon2id is slow)
    if text.startswith(_SLH_SSK):
        return SLHSigningKey.from_text(text)
    return SigningPrivateKey.from_text(text)


def load_verify_key(path_or_text: Any) -> VerifyKey:
    """Load a public key (file path or the `pqch-...` text) of either algorithm."""
    s = str(path_or_text).strip()
    text = s if s.startswith(("pqch-spk1.", _SLH_SPK)) else Path(path_or_text).read_text()
    if text.strip().startswith(_SLH_SPK):
        return SLHVerifyKey.from_text(text)
    return SigningPublicKey.from_text(text)
