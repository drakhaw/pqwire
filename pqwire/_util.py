"""Small shared helpers: varints, HKDF, base64url, constant-time compare."""

from __future__ import annotations

import base64
import binascii
import hmac
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

PROTOCOL_LABEL = b"PQCH/1"


class PQCError(Exception):
    """Base error for this package."""


class DecryptError(PQCError):
    """Authentication or decryption failed. Never reveals why."""


class ReplayError(PQCError):
    """Message was already seen or is outside the accepted window."""


class HandshakeError(PQCError):
    """Malformed or unauthenticated handshake message."""


# ---------------------------------------------------------------- varint (LEB128)

def varint_encode(n: int) -> bytes:
    if n < 0:
        raise ValueError("varint must be non-negative")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def varint_decode(buf: bytes | memoryview, pos: int = 0) -> tuple[int, int]:
    """Return (value, new_pos). Max 9 bytes (63-bit values)."""
    result = 0
    shift = 0
    for i in range(9):
        if pos >= len(buf):
            raise PQCError("truncated varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            if b == 0 and i > 0:
                raise PQCError("non-minimal varint")  # one value, one encoding
            return result, pos
        shift += 7
    raise PQCError("varint too long")


# ---------------------------------------------------------------- KDF

def hkdf(ikm: bytes, salt: bytes | None, info: bytes, length: int = 32) -> bytes:
    return HKDF(hashes.SHA256(), length, salt, info).derive(ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDFExpand(hashes.SHA256(), length, info).derive(prk)


def sha256(*parts: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA256())
    for p in parts:
        h.update(p)
    return h.finalize()


def sha3_256(*parts: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA3_256())
    for p in parts:
        h.update(p)
    return h.finalize()


def ct_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


# ---------------------------------------------------------------- encoding

def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str | bytes) -> bytes:
    if isinstance(text, str):
        text = text.encode("ascii")
    text = text.strip()
    raw = text.rstrip(b"=")
    # url-safe alphabet only, at most 2 '=' of padding, canonical (one encoding per value)
    if len(text) - len(raw) > 2 or b"+" in raw or b"/" in raw:
        raise ValueError("invalid base64url")
    try:
        out = base64.b64decode(raw + b"=" * (-len(raw) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid base64url") from None
    if b64e(out).encode("ascii") != raw:
        raise ValueError("non-canonical base64url")
    return out


def u32(n: int) -> bytes:
    return struct.pack(">I", n & 0xFFFFFFFF)


def u64(n: int) -> bytes:
    return struct.pack(">Q", n)


def lp(data: bytes) -> bytes:
    """Length-prefix (varint) a field for unambiguous transcript hashing."""
    return varint_encode(len(data)) + data
