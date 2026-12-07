"""One-shot and streaming hybrid encryption to a static public key, built on HPKE (RFC 9180).

Use when there is no session: message queues, webhooks, store-and-forward,
encrypted files and backups. For repeated traffic use a handshake Session
instead: it pays the ~1.1 KB KEM cost once, not per message.

Message format (seal / open_sealed)
    suite (1) | flags (1) | kid (8) | enc (1120 for X-Wing) | HPKE ciphertext
The part after the 10-byte header is standard HPKE base mode
(KEM X-Wing 0x647a, KDF HKDF-SHA256, AEAD AES-256-GCM or ChaCha20-Poly1305)
with info = "PQCH/1/sealed" || header || user info and empty aad, so any
RFC 9180 library with X-Wing (e.g. hpke-js) can decrypt it.

Stream / file format (seal_stream / seal_file)
    "PQCS" | version 1 | suite | flags | kid (8) | log2(chunk size) | enc | chunk*
Every chunk is HPKE-sealed with the context's running nonce and
aad = 0x00 (more chunks follow) or 0x01 (final chunk), the STREAM
construction: reordering, dropping, truncating or appending chunks fails.
open_file writes to a temporary file and only renames it into place after
the final chunk authenticates, so no unauthenticated plaintext is released.

No forward secrecy for the recipient key, no sender authentication (anyone
holding the public key can encrypt). Bind context with `info`.
"""

from __future__ import annotations

import io
import os
from typing import BinaryIO

from . import hpke
from ._files import atomic_output
from ._util import PROTOCOL_LABEL, DecryptError, PQCError
from .keys import KID_LEN, KeyRing, PrivateKey, PublicKey
from .record import DEFAULT_MAX_PLAINTEXT, FLAG_COMPRESSED, FLAG_PADDED, decode_body, encode_body
from .suites import KEMS, TAG_LEN, AEADId, Suite

_HPKE_AEAD = {AEADId.AES256_GCM: hpke.AEAD_AES256_GCM, AEADId.CHACHA20_POLY1305: hpke.AEAD_CHACHA20_POLY1305}
_INFO_SEALED = PROTOCOL_LABEL + b"/sealed"
_INFO_STREAM = PROTOCOL_LABEL + b"/stream"
STREAM_MAGIC = b"PQCS"
STREAM_VERSION = 1
DEFAULT_CHUNK_LOG2 = 16  # 64 KiB
_STREAM_HDR = 4 + 1 + 1 + 1 + KID_LEN + 1


def _hpke_params(suite: Suite) -> dict:
    return {"kem_id": hpke.hpke_kem_for(suite.kem.id), "kdf_id": hpke.KDF_HKDF_SHA256,
            "aead_id": _HPKE_AEAD[suite.aead_id]}


def overhead(kem_id: int | None = None) -> int:
    kem = KEMS[kem_id] if kem_id is not None else Suite.get().kem
    return 2 + KID_LEN + kem.ct_len + TAG_LEN


def _ring(recipient: PrivateKey | KeyRing) -> KeyRing:
    return recipient if isinstance(recipient, KeyRing) else KeyRing([recipient])


# ------------------------------------------------------------------ one-shot

def seal(recipient: PublicKey, plaintext: bytes, *, info: bytes = b"",
         aead: AEADId = AEADId.AES256_GCM, compress: bool = False, pad_to: int = 0) -> bytes:
    suite = Suite(KEMS[recipient.kem_id], aead)
    flags, body = encode_body(bytes(plaintext), compress, pad_to)
    header = bytes([suite.id, flags]) + recipient.kid
    enc, ct = hpke.seal(recipient.raw, body, info=_INFO_SEALED + header + info, **_hpke_params(suite))
    return header + enc + ct


def open_sealed(recipient: PrivateKey | KeyRing, message: bytes, *, info: bytes = b"",
                max_plaintext: int = DEFAULT_MAX_PLAINTEXT) -> bytes:
    message = bytes(message)
    if len(message) < 2 + KID_LEN + TAG_LEN:
        raise DecryptError("bad sealed message")
    try:
        suite = Suite.from_id(message[0])
    except Exception:
        raise DecryptError("bad sealed message") from None
    flags = message[1]
    if flags & ~(FLAG_COMPRESSED | FLAG_PADDED):
        raise DecryptError("bad sealed message")
    hl = 2 + KID_LEN
    header, kid = message[:hl], message[2:hl]
    sk = _ring(recipient).get(kid)
    kem = suite.kem
    if sk is None or sk.kem_id != kem.id or len(message) < hl + kem.ct_len + TAG_LEN:
        raise DecryptError("bad sealed message")
    enc = message[hl:hl + kem.ct_len]
    try:
        body = hpke.open(sk.secret_bytes(), enc, message[hl + kem.ct_len:],
                         info=_INFO_SEALED + header + info, **_hpke_params(suite))
    except Exception:
        raise DecryptError("bad sealed message") from None
    try:
        return decode_body(flags, body, max_plaintext)
    except PQCError:
        # anyone with the public key can send well-encrypted nonsense: same error type
        raise DecryptError("bad sealed message") from None


# ------------------------------------------------------------------ streaming

def seal_stream(recipient: PublicKey, src: BinaryIO, dst: BinaryIO, *, info: bytes = b"",
                aead: AEADId = AEADId.AES256_GCM, chunk_log2: int = DEFAULT_CHUNK_LOG2) -> int:
    """Encrypt everything readable from src into dst. Returns bytes written.
    Memory use is about two chunks (the current one and one read ahead to know which is
    last), whatever the input size; src must be blocking."""
    if not 10 <= chunk_log2 <= 24:
        raise ValueError("chunk size must be 1 KiB .. 16 MiB")
    suite = Suite(KEMS[recipient.kem_id], aead)
    header = STREAM_MAGIC + bytes([STREAM_VERSION, suite.id, 0]) + recipient.kid + bytes([chunk_log2])
    ctx, enc = hpke.setup_sender(recipient.raw, _INFO_STREAM + header + info, **_hpke_params(suite))
    size = 1 << chunk_log2
    written = dst.write(header + enc) or 0
    cur = _read_full(src, size)
    while True:
        nxt = _read_full(src, size) if len(cur) == size else b""
        final = not nxt
        written += dst.write(ctx.seal(cur, b"\x01" if final else b"\x00")) or 0
        if final:
            return written
        cur = nxt


def open_stream(recipient: PrivateKey | KeyRing, src: BinaryIO, dst: BinaryIO, *,
                info: bytes = b"") -> int:
    """Decrypt src into dst. Raises DecryptError on any tampering or truncation.
    Chunks written to dst before an error are individually authenticated, but the
    stream as a whole is only valid if this returns: use open_file for files.
    Memory use is about two ciphertext chunks plus one plaintext chunk; the chunk size
    comes from the header (at most 16 MiB), so budget ~48 MiB per call for untrusted input."""
    header = _read_full(src, _STREAM_HDR)
    if len(header) != _STREAM_HDR or header[:4] != STREAM_MAGIC or header[4] != STREAM_VERSION:
        raise DecryptError("not a pqwire stream")
    try:
        suite = Suite.from_id(header[5])
    except Exception:
        raise DecryptError("unsupported stream suite") from None
    if header[6] != 0:
        raise DecryptError("unknown stream flags")
    kid, chunk_log2 = header[7:7 + KID_LEN], header[-1]
    if not 10 <= chunk_log2 <= 24:
        raise DecryptError("bad chunk size")
    sk = _ring(recipient).get(kid)
    if sk is None or sk.kem_id != suite.kem.id:
        raise DecryptError("no matching private key")
    enc = _read_full(src, suite.kem.ct_len)
    ctx = hpke.setup_recipient(enc, sk.secret_bytes(), _INFO_STREAM + header + info, **_hpke_params(suite))
    csize = (1 << chunk_log2) + TAG_LEN
    total = 0
    cur = _read_full(src, csize)
    while True:
        if len(cur) < TAG_LEN:
            raise DecryptError("stream truncated")
        nxt = _read_full(src, csize) if len(cur) == csize else b""
        final = not nxt
        pt = ctx.open(cur, b"\x01" if final else b"\x00")
        dst.write(pt)
        total += len(pt)
        if final:
            if src.read(1):
                raise DecryptError("data after final chunk")
            return total
        cur = nxt


def _read_full(f: BinaryIO, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        b = f.read(n - len(out))
        if b is None:
            # non-blocking source with no data yet: treating it as EOF would seal a
            # correctly authenticated but truncated stream
            raise PQCError("source is non-blocking; pass a blocking file object")
        if not b:
            break  # EOF
        out += b
    return bytes(out)


def seal_file(recipient: PublicKey, src: str | os.PathLike, dst: str | os.PathLike, *,
              overwrite: bool = False, **kw) -> int:
    """Encrypt src to dst. dst is written to a temp file and renamed only when complete, so
    a failure never leaves a partial file, and src == dst is refused (it would be wiped)."""
    _refuse_same_file(src, dst)
    with open(src, "rb") as fi, atomic_output(dst, mode=0o644, overwrite=overwrite) as fo:
        return seal_stream(recipient, fi, fo, **kw)


def _refuse_same_file(src, dst) -> None:
    try:
        same = os.path.samefile(src, dst)
    except OSError:
        return  # dst does not exist yet
    if same:
        raise ValueError("input and output are the same file")


def open_file(recipient: PrivateKey | KeyRing, src: str | os.PathLike, dst: str | os.PathLike, *,
              overwrite: bool = False, **kw) -> int:
    """Decrypt to a temp file next to dst (mode 0600); fsync and rename only after full
    authentication. If the process is killed mid-way, a `.pqc-*` temp file holding
    unauthenticated partial plaintext can remain in dst's directory: delete such files."""
    _refuse_same_file(src, dst)
    with open(src, "rb") as fi, atomic_output(dst, mode=0o600, overwrite=overwrite) as fo:
        return open_stream(recipient, fi, fo, **kw)


def seal_bytes_stream(recipient: PublicKey, data: bytes, **kw) -> bytes:
    out = io.BytesIO()
    seal_stream(recipient, io.BytesIO(data), out, **kw)
    return out.getvalue()


def open_bytes_stream(recipient: PrivateKey | KeyRing, blob: bytes, **kw) -> bytes:
    out = io.BytesIO()
    open_stream(recipient, io.BytesIO(blob), out, **kw)
    return out.getvalue()
