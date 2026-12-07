"""Record layer: symmetric AEAD after the handshake.

Two framings, both with implicit nonces (nonce = IV XOR sequence number,
as in TLS 1.3) so no 12-byte nonce travels on the wire:

* Stream (TCP, TLS-less sockets, WebSocket, QUIC streams): in-order,
  sequence number is implicit.  Overhead = 1 flag byte + 16 byte tag.
* Datagram (UDP / VPN): packets may be lost or reordered, so the sequence
  number is sent as a varint (1-4 bytes in practice) and checked against
  a sliding replay window.  Overhead = 1 + varint + 16.

Keys rotate automatically ("epochs") with zero bytes on the wire. Each epoch's
secret comes from a forward-only ratchet, secret_{e+1} = HKDF-Expand(secret_e,
"next"), and older secrets are overwritten, so a memory compromise mid-session
does not reveal earlier epochs. Streams start a new epoch after 2**REKEY_SHIFT
records or STREAM_EPOCH_BYTES bytes (both ends count in lockstep), keeping each
key well inside the AES-GCM usage limits; datagrams after 2**DATAGRAM_REKEY_SHIFT
packets (their size is capped by max_plaintext). For fresh post-quantum
entropy (forward secrecy against later key theft), run a new handshake
periodically; see Session.should_rehandshake.
"""

from __future__ import annotations

import zlib
from typing import Callable

from cryptography.exceptions import InvalidTag

from ._util import DecryptError, PQCError, ReplayError, hkdf_expand, u64, varint_decode, varint_encode
from .suites import NONCE_LEN, TAG_LEN, Suite

FLAG_COMPRESSED = 0x01
FLAG_PADDED = 0x02         # length hidden: varint(len) || data || zeros, up to a multiple of pad_to
FLAG_CLOSE = 0x80          # stream only: authenticated end-of-stream (truncation defence)
_KNOWN_FLAGS = FLAG_COMPRESSED | FLAG_PADDED | FLAG_CLOSE

REKEY_SHIFT = 24           # stream: new key every 16.7M records ...
STREAM_EPOCH_BYTES = 1 << 36  # ... or every 64 GiB (2^32 AES blocks, under the ~2^34.5 limit)
DATAGRAM_REKEY_SHIFT = 20  # datagram: new key every 1M packets (<= 64 KiB each: 2^32 blocks)
MAX_FORGERIES = 1 << 30    # datagram: give up on a key pair after this many failed decryptions
MAX_SEQ = (1 << 62) - 1
DEFAULT_MAX_PLAINTEXT = 16 * 1024 * 1024
MIN_COMPRESS = 256         # below this deflate rarely wins


class _DirectionKeys:
    """Per-direction key schedule: forward-only ratchet over epochs.

    Holds the secret of the newest committed epoch only; older secrets are overwritten.
    `keep` older epoch keys stay usable (for late datagrams). Nothing changes until
    commit(), which callers do only after a record authenticated (or when sealing).
    """

    def __init__(self, suite: Suite, traffic_secret: bytes, keep: int = 0, max_jump: int = 1):
        """max_jump: how many epochs ahead a record may be (datagrams can lose a whole epoch;
        streams never skip one)."""
        self.suite = suite
        self._secret = traffic_secret
        self._epoch = 0
        self._keep = keep
        self._max_jump = max_jump
        self._keys: dict[int, tuple] = {}

    def lookup(self, epoch: int) -> tuple:
        """(aead, iv, epoch secret or None). Ratchets forward in a temporary copy only."""
        k = self._keys.get(epoch)
        if k is not None:
            return (*k, None)
        if not self._epoch <= epoch <= self._epoch + self._max_jump:
            raise DecryptError("record outside the key epoch window")
        secret = self._secret
        for _ in range(epoch - self._epoch):
            secret = hkdf_expand(secret, b"next", 32)
        e = u64(epoch)
        return (self.suite.aead(hkdf_expand(secret, b"key" + e, 32)),
                hkdf_expand(secret, b"iv" + e, NONCE_LEN), secret)

    def commit(self, epoch: int, k: tuple) -> None:
        if epoch > self._epoch:
            self._secret = k[2]  # older secrets are gone
            self._epoch = epoch
        self._keys.setdefault(epoch, k[:2])
        for old in [x for x in self._keys if x < self._epoch - self._keep]:
            del self._keys[old]

    @staticmethod
    def nonce(k: tuple, seq: int) -> bytes:
        return bytes(a ^ b for a, b in zip(k[1], seq.to_bytes(NONCE_LEN, "big")))


class _StreamEpochs:
    """Lockstep epoch counter for in-order streams: both ends see every record's length."""

    def __init__(self) -> None:
        self.epoch = self.records = self.bytes = 0

    def next_epoch(self, body_len: int) -> int:
        if self.records >= 1 << REKEY_SHIFT or self.bytes + body_len > STREAM_EPOCH_BYTES:
            return self.epoch + 1
        return self.epoch

    def advance(self, epoch: int, body_len: int) -> None:
        if epoch != self.epoch:
            self.epoch, self.records, self.bytes = epoch, 0, 0
        self.records += 1
        self.bytes += body_len


def _maybe_compress(data: bytes, compress: bool) -> tuple[int, bytes]:
    if compress and len(data) >= MIN_COMPRESS:
        c = zlib.compressobj(6, zlib.DEFLATED, -15)
        out = c.compress(data) + c.flush()
        if len(out) < len(data):
            return FLAG_COMPRESSED, out
    return 0, data


def pad(data: bytes, pad_to: int) -> tuple[int, bytes]:
    """Hide exact lengths against traffic analysis. Applied after compression."""
    if pad_to <= 1:
        return 0, data
    framed = varint_encode(len(data)) + data
    return FLAG_PADDED, framed + bytes(-len(framed) % pad_to)


def unpad(data: bytes) -> bytes:
    n, p = varint_decode(data, 0)
    if p + n > len(data) or any(data[p + n:]):
        raise DecryptError("bad padding")
    return data[p:p + n]


def encode_body(data: bytes, compress: bool, pad_to: int) -> tuple[int, bytes]:
    f1, data = _maybe_compress(data, compress)
    f2, data = pad(data, pad_to)
    return f1 | f2, data


def decode_body(flags: int, data: bytes, limit: int) -> bytes:
    if flags & FLAG_PADDED:
        data = unpad(data)
    if flags & FLAG_COMPRESSED:
        data = _decompress(data, limit)
    elif len(data) > limit:
        raise DecryptError("payload exceeds limit")
    return data


def _decompress(data: bytes, limit: int) -> bytes:
    d = zlib.decompressobj(-15)
    try:
        out = d.decompress(data, limit)
    except zlib.error:
        raise DecryptError("invalid compressed payload") from None
    if d.unconsumed_tail or not d.eof:
        raise DecryptError("decompressed payload exceeds limit")
    return out


# ------------------------------------------------------------------ stream

class StreamSealer:
    def __init__(self, suite: Suite, traffic_secret: bytes, pad_to: int = 0):
        self._keys = _DirectionKeys(suite, traffic_secret)
        self._epochs = _StreamEpochs()
        self.seq = 0
        self.closed = False
        self.pad_to = pad_to

    def seal(self, plaintext: bytes, *, compress: bool = False, close: bool = False,
             pad_to: int | None = None) -> bytes:
        """Encrypt one record. Compression is opt-in: never compress data that mixes
        secrets with attacker-controlled input (CRIME/BREACH). pad_to hides lengths."""
        if self.closed:
            raise PQCError("stream already closed")
        if self.seq > MAX_SEQ:
            raise PQCError("sequence space exhausted; re-handshake")
        flags, body = encode_body(bytes(plaintext), compress, self.pad_to if pad_to is None else pad_to)
        if close:
            flags |= FLAG_CLOSE
            self.closed = True
        epoch = self._epochs.next_epoch(len(body))
        k = self._keys.lookup(epoch)
        self._keys.commit(epoch, k)
        self._epochs.advance(epoch, len(body))
        hdr = bytes([flags])
        nonce = self._keys.nonce(k, self.seq)
        self.seq += 1
        return hdr + k[0].encrypt(nonce, body, hdr)

    def close(self) -> bytes:
        return self.seal(b"", close=True)


class StreamOpener:
    def __init__(self, suite: Suite, traffic_secret: bytes, max_plaintext: int = DEFAULT_MAX_PLAINTEXT):
        self._keys = _DirectionKeys(suite, traffic_secret)
        self._epochs = _StreamEpochs()
        self.seq = 0
        self.closed = False
        self.max_plaintext = max_plaintext
        self.on_authenticated: Callable[[], None] | None = None  # called once, on first valid record

    def open(self, record: bytes) -> bytes:
        if self.closed:
            raise PQCError("stream already closed")
        if len(record) < 1 + TAG_LEN:
            raise DecryptError("record too short")
        flags = record[0]
        if flags & ~_KNOWN_FLAGS:
            raise DecryptError("unknown record flags")
        body_len = len(record) - 1 - TAG_LEN
        epoch = self._epochs.next_epoch(body_len)
        k = self._keys.lookup(epoch)
        try:
            body = k[0].decrypt(self._keys.nonce(k, self.seq), bytes(record[1:]), bytes(record[:1]))
        except InvalidTag:
            raise DecryptError("record authentication failed") from None
        self._keys.commit(epoch, k)
        self._epochs.advance(epoch, body_len)
        self.seq += 1
        _fire(self)
        if flags & FLAG_CLOSE:
            self.closed = True
        return decode_body(flags, body, self.max_plaintext)


def _fire(opener) -> None:
    cb, opener.on_authenticated = opener.on_authenticated, None
    if cb is not None:
        cb()


# ------------------------------------------------------------------ datagram

class ReplayWindow:
    """Sliding-window anti-replay (RFC 6479 idea, bitmap as Python int)."""

    def __init__(self, size: int = 2048):
        self.size = size
        self.top = -1
        self.bitmap = 0

    def check(self, seq: int) -> bool:
        if seq > self.top:
            return True
        off = self.top - seq
        if off >= self.size:
            return False
        return not (self.bitmap >> off) & 1

    def mark(self, seq: int) -> None:
        if seq > self.top:
            shift = seq - self.top
            self.bitmap = ((self.bitmap << shift) | 1) & ((1 << self.size) - 1) if shift < self.size else 1
            self.top = seq
        else:
            self.bitmap |= 1 << (self.top - seq)


class DatagramSealer:
    def __init__(self, suite: Suite, traffic_secret: bytes, header: bytes = b"", pad_to: int = 0):
        """header: fixed bytes prepended and authenticated (e.g. a 4-byte receiver index).
        pad_to: round every packet's plaintext up to a multiple of this (watch the MTU)."""
        self._keys = _DirectionKeys(suite, traffic_secret)
        self.seq = 0
        self.header = header
        self.pad_to = pad_to

    def seal(self, plaintext: bytes, *, compress: bool = False, pad_to: int | None = None) -> bytes:
        if self.seq > MAX_SEQ:
            raise PQCError("sequence space exhausted; re-handshake")
        flags, body = encode_body(bytes(plaintext), compress, self.pad_to if pad_to is None else pad_to)
        epoch = self.seq >> DATAGRAM_REKEY_SHIFT
        k = self._keys.lookup(epoch)
        self._keys.commit(epoch, k)
        hdr = self.header + bytes([flags]) + varint_encode(self.seq)
        nonce = self._keys.nonce(k, self.seq)
        self.seq += 1
        return hdr + k[0].encrypt(nonce, body, hdr)


class DatagramOpener:
    def __init__(self, suite: Suite, traffic_secret: bytes, header_len: int = 0,
                 window: int = 2048, max_plaintext: int = 65535):
        # previous epoch kept for late packets; up to 64 epochs ahead after heavy loss
        self._keys = _DirectionKeys(suite, traffic_secret, keep=1, max_jump=64)
        self.window = ReplayWindow(window)
        self.forgeries = 0
        self.on_authenticated: Callable[[], None] | None = None  # called once, on first valid packet
        self.header_len = header_len
        self.max_plaintext = max_plaintext

    def open(self, packet: bytes) -> bytes:
        packet = bytes(packet)
        p = self.header_len
        if len(packet) < p + 2 + TAG_LEN:
            raise DecryptError("packet too short")
        flags = packet[p]
        if flags & ~(FLAG_COMPRESSED | FLAG_PADDED):
            raise DecryptError("unknown packet flags")
        seq, body_at = varint_decode(packet, p + 1)
        if seq > MAX_SEQ or not self.window.check(seq):  # cheap reject before crypto
            raise ReplayError("replayed or too old")
        if self.forgeries >= MAX_FORGERIES:
            raise PQCError("too many forged packets on this session; re-handshake")
        epoch = seq >> DATAGRAM_REKEY_SHIFT
        k = self._keys.lookup(epoch)
        try:
            body = k[0].decrypt(self._keys.nonce(k, seq), packet[body_at:], packet[:body_at])
        except InvalidTag:
            self.forgeries += 1  # AEAD integrity limits count failed attempts too
            raise DecryptError("packet authentication failed") from None
        self._keys.commit(epoch, k)
        self.window.mark(seq)  # only after authentication
        _fire(self)
        return decode_body(flags, body, self.max_plaintext)
