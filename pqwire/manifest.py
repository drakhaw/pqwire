"""Signed key manifests: rotate server keys without re-pinning clients.

Clients pin ONE long-lived signing public key (the trust anchor). The server
publishes its current KEM public keys in a manifest signed offline with the
matching signing key. Clients accept any key listed in a valid, unexpired
manifest, so server keys can rotate on schedule with no client update.

Signatures are hybrid: Ed25519 AND ML-DSA-65 (FIPS 204); both must verify.
The signature (3373 B) is checked once per key fetch, never per handshake,
so the per-connection size budget is unchanged.

Keep the signing private key offline (HSM, air-gapped machine, or a sealed
secret in CI). Only the manifest bytes go to servers.

Rollback protection (format v2): every manifest carries a signed serial (default: the
issue time) and an optional service label. Clients remember the highest serial they have
accepted (`fetch_server_key(..., serial_file=...)` or `min_serial=`) and refuse older
manifests, so after a key leaks and is rotated out, an attacker cannot replay the old
manifest that still lists it. Validity is capped at MAX_VALID_DAYS.

    anchor = SigningPrivateKey.generate()          # once, offline
    anchor.save("anchor.key")                      # writes anchor.key.pub too
    blob = build_manifest(anchor, [server_key.public_key], valid_days=30)
    HTTPServerCrypto(server_key, manifest=blob)    # served at GET /pqc/keys
    fetch_server_key(url, trust_anchor=SigningPublicKey.load("anchor.key.pub"))
"""

from __future__ import annotations

import math
import os
import struct
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from ._util import PROTOCOL_LABEL, HandshakeError, PQCError, b64d, b64e, lp, varint_decode, varint_encode
from .keyfile import decrypt_text, encrypt_text
from .keys import PublicKey

_CTX = PROTOCOL_LABEL + b"/manifest"
_SPK = "pqch-spk1."
_SSK = "pqch-ssk1."
ED_PK, ED_SIG = 32, 64
ML_PK, ML_SIG = 1952, 3309
SIG_LEN = ED_SIG + ML_SIG
MANIFEST_VERSION = 2
MAX_VALID_DAYS = 400


class ManifestError(HandshakeError):
    pass


class SigningPublicKey:
    def __init__(self, raw: bytes):
        if len(raw) != ED_PK + ML_PK:
            raise ValueError("bad signing public key length")
        self.raw = bytes(raw)
        self._ed = ed25519.Ed25519PublicKey.from_public_bytes(raw[:ED_PK])
        self._ml = mldsa.MLDSA65PublicKey.from_public_bytes(raw[ED_PK:])

    def verify(self, sig: bytes, data: bytes) -> None:
        if not self._verify_ctx(sig, data, _CTX):
            raise ManifestError("manifest signature invalid")

    def _verify_ctx(self, sig: bytes, data: bytes, ctx: bytes) -> bool:
        """Both halves must verify. ctx is prefixed to the Ed25519 message and is the
        ML-DSA context string; it separates manifests from pqwire.sign signatures."""
        if len(sig) != SIG_LEN:
            return False
        try:
            self._ed.verify(sig[:ED_SIG], ctx + data)
            self._ml.verify(sig[ED_SIG:], data, ctx)
        except InvalidSignature:
            return False
        return True

    def to_text(self) -> str:
        return _SPK + b64e(self.raw)

    @classmethod
    def from_text(cls, text: str) -> "SigningPublicKey":
        text = text.strip()
        if not text.startswith(_SPK):
            raise ValueError("not a pqch signing public key")
        return cls(b64d(text[len(_SPK):]))

    @classmethod
    def load(cls, path) -> "SigningPublicKey":
        return cls.from_text(Path(path).read_text())


class SigningPrivateKey:
    """Hybrid Ed25519 + ML-DSA-65 signing key, stored as two 32-byte seeds."""

    def __init__(self, raw: bytes):
        if len(raw) != 64:
            raise ValueError("signing key must be 64 bytes")
        self._raw = bytes(raw)
        self._ed = ed25519.Ed25519PrivateKey.from_private_bytes(raw[:32])
        self._ml = mldsa.MLDSA65PrivateKey.from_seed_bytes(raw[32:])
        self.public_key = SigningPublicKey(self._ed.public_key().public_bytes_raw()
                                           + self._ml.public_key().public_bytes_raw())

    @classmethod
    def generate(cls) -> "SigningPrivateKey":
        return cls(os.urandom(32) + mldsa.MLDSA65PrivateKey.generate().private_bytes_raw())

    def sign(self, data: bytes) -> bytes:
        return self._sign_ctx(data, _CTX)

    def _sign_ctx(self, data: bytes, ctx: bytes) -> bytes:
        return self._ed.sign(ctx + data) + self._ml.sign(data, ctx)

    def to_text(self, passphrase: str | bytes | None = None) -> str:
        text = _SSK + b64e(self._raw)
        return encrypt_text(text, passphrase) if passphrase is not None else text

    @classmethod
    def from_text(cls, text: str, passphrase: str | bytes | None = None) -> "SigningPrivateKey":
        text = decrypt_text(text, passphrase).strip()
        if not text.startswith(_SSK):
            raise ValueError("not a pqch signing private key")
        return cls(b64d(text[len(_SSK):]))

    def save(self, path, passphrase: str | bytes | None = None, *, overwrite: bool = False) -> None:
        """Atomic, never through a symlink, 0600; refuses existing files unless overwrite."""
        from .keys import _save_pair
        _save_pair(Path(path), self.to_text(passphrase), self.public_key.to_text(), overwrite)

    @classmethod
    def load(cls, path, passphrase: str | bytes | None = None) -> "SigningPrivateKey":
        return cls.from_text(Path(path).read_text(), passphrase)


@dataclass
class Manifest:
    keys: list[PublicKey]
    issued: int
    expires: int
    serial: int = 0
    service: str = ""


def build_manifest(signer: SigningPrivateKey, keys: list[PublicKey], *, valid_days: float = 30,
                   issued: int | None = None, serial: int | None = None, service: str = "",
                   max_valid_days: float | None = MAX_VALID_DAYS) -> bytes:
    """serial: must grow with every manifest you publish (default: the issue time).
    service: optional label clients check, so one anchor can sign for several services."""
    if not math.isfinite(valid_days) or valid_days <= 0 or (
            max_valid_days is not None and valid_days > max_valid_days):
        raise ValueError(f"valid_days must be > 0 and <= {max_valid_days}")
    if not keys:
        raise ValueError("a manifest needs at least one key")
    if len({k.kid for k in keys}) != len(keys):
        raise ValueError("duplicate key in manifest (clients would reject it)")
    issued = int(time.time()) if issued is None else issued
    expires = issued + int(valid_days * 86400)
    serial = issued if serial is None else serial
    if not 0 <= serial < 2 ** 64:
        raise ValueError("serial out of range")
    body = (bytes([MANIFEST_VERSION]) + struct.pack(">QQQ", issued, expires, serial)
            + lp(service.encode()) + varint_encode(len(keys)) + b"".join(lp(k.to_bytes()) for k in keys))
    return body + signer.sign(body)


def verify_manifest(anchor: SigningPublicKey, blob: bytes, *, now: float | None = None,
                    max_skew: int = 300, min_serial: int = 0, service: str | None = None,
                    max_valid_days: float | None = MAX_VALID_DAYS,
                    allow_v1: bool = False) -> Manifest:
    """min_serial: refuse manifests older than one already accepted (rollback).
    service: if given, the manifest must carry exactly this label.
    Version 1 manifests (no serial, no service, possibly very long validity) are refused
    unless allow_v1=True; then they count as serial 0 and get the same validity cap."""
    blob = bytes(blob)
    if len(blob) < 1 + 16 + 1 + SIG_LEN:
        raise ManifestError("manifest too short")
    body, sig = blob[:-SIG_LEN], blob[-SIG_LEN:]
    anchor.verify(sig, body)  # verify before parsing anything else
    try:
        if body[0] == 2:
            issued, expires, serial = struct.unpack(">QQQ", body[1:25])
            sl, p = varint_decode(body, 25)
            label = body[p:p + sl]
            if len(label) != sl:
                raise ValueError
            label_s, p = label.decode(), p + sl
        elif body[0] == 1:
            if not allow_v1:
                raise ManifestError("version 1 manifest refused (no rollback protection); "
                                    "re-sign it, or pass allow_v1=True")
            issued, expires = struct.unpack(">QQ", body[1:17])
            serial, label_s, p = 0, "", 17
        else:
            raise ManifestError("unsupported manifest version")
        n, p = varint_decode(body, p)
        keys = []
        for _ in range(n):
            ln, p = varint_decode(body, p)
            if p + ln > len(body):
                raise ValueError
            keys.append(PublicKey.from_bytes(body[p:p + ln]))
            p += ln
        if p != len(body) or not keys or len({k.kid for k in keys}) != len(keys):
            raise ValueError  # trailing bytes, no keys or duplicate keys
    except (ValueError, KeyError, IndexError, struct.error, PQCError) as e:
        if isinstance(e, ManifestError):
            raise
        raise ManifestError("malformed manifest") from None
    now = time.time() if now is None else now
    if now + max_skew < issued or now > expires:
        raise ManifestError("manifest not valid at this time")
    if max_valid_days is not None and expires - issued > max_valid_days * 86400:
        raise ManifestError("manifest validity period too long")
    if serial < min_serial:
        raise ManifestError(f"manifest serial {serial} is older than {min_serial} (rollback)")
    if service is not None and label_s != service:
        raise ManifestError("manifest is for another service")
    return Manifest(keys, issued, expires, serial, label_s)
