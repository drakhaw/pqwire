"""Framework-agnostic HTTP message protection on top of the hybrid handshake.

Flow
1. Client pins the server key (config, or a signed key manifest: see manifest.py).
2. Client POSTs handshake msg1 to /pqc/handshake (~2.4 KB with forward secrecy),
   receives msg2 (~1.2 KB) carrying a *stateless session ticket*.
3. Every request then carries two small headers:
       X-PQC-Ticket: ~94 chars   (server-encrypted session state; any worker can open it)
       X-PQC-Msg:    23 chars    (flags | timestamp | 96-bit message id)
   and an encrypted body with a 16-byte tag. No KEM bytes per request.

Per-message keys: key = HKDF(http_secret, "req" || msg_id), so random nonces
never repeat under one key. The AAD binds method, path+query and ticket, so a
captured body cannot be moved to another endpoint. The response key is derived
from the same msg_id (and status), binding each response to its request.

Inside the encryption (the "inner" message):
* the content type,
* sealed headers (default: Authorization, Cookie, X-API-Key on requests and
  Set-Cookie on responses) so credentials never travel in clear headers,
* optional padding to hide exact lengths, optional compression.

Streaming responses (SSE, large downloads) are sent as a sequence of
length-prefixed stream records under a per-response key, with an
authenticated end marker, so they are never buffered whole.

Replay: timestamp must be within +-max_skew seconds and msg_id must be new in
the ReplayCache. The default cache is per-process; with several workers or
hosts plug in a shared one (Redis SET NX EX, see RedisReplayCache).
"""

from __future__ import annotations

import heapq
import os
import re
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Iterable, Protocol

from cryptography.exceptions import InvalidTag

from ._util import (DecryptError, HandshakeError, PQCError, ReplayError, b64d, b64e, hkdf_expand, lp,
                    varint_decode, varint_encode)
from . import metrics
from .handshake import Initiator, Responder, VersionError
from .keys import KID_LEN, KeyRing, PrivateKey, PublicKey
from .record import (DEFAULT_MAX_PLAINTEXT, FLAG_COMPRESSED, FLAG_PADDED, StreamOpener, StreamSealer,
                     decode_body, encode_body)
from .suites import AEADId, Suite

HDR_TICKET = "x-pqc-ticket"
HDR_MSG = "x-pqc-msg"
HDR_ERROR = "x-pqc-error"
CONTENT_TYPE = "application/pqc"

FLAG_HEADERS = 0x04   # inner message carries sealed headers
FLAG_STREAM = 0x08    # response body is a stream of records
FLAG_AUTHORITY = 0x10  # request: the authority (host[:port]) is bound into the AAD
_REQ_FLAGS = FLAG_COMPRESSED | FLAG_PADDED | FLAG_HEADERS | FLAG_AUTHORITY
_RESP_FLAGS = _REQ_FLAGS | FLAG_STREAM

DEFAULT_SEALED_REQUEST_HEADERS = ("authorization", "cookie", "x-api-key", "proxy-authorization")
DEFAULT_SEALED_RESPONSE_HEADERS = ("set-cookie", "location")
# Clients drop clear (unauthenticated) copies of these response headers and of any
# header that also arrived sealed, so an on-path attacker cannot inject cookies or
# redirect targets.
DEFAULT_PROTECTED_RESPONSE_HEADERS = ("set-cookie", "set-cookie2", "location")
# On a PQC request, clear (unauthenticated) copies of these are always dropped by the
# server middleware, whether or not the client sealed them: they may only arrive sealed.
# Otherwise an on-path attacker could add e.g. Authorization or a method override.
DEFAULT_PROTECTED_REQUEST_HEADERS = DEFAULT_SEALED_REQUEST_HEADERS + (
    "x-http-method-override", "x-http-method", "x-method-override")
# Sealed request headers replace clear ones, so a client (anonymous by default) could
# otherwise overwrite headers set by the proxy in front (Host, X-Forwarded-For, auth-proxy
# identity headers). The server accepts only these names sealed, by default.
DEFAULT_SEALABLE_REQUEST_HEADERS = DEFAULT_SEALED_REQUEST_HEADERS
# Never accepted sealed, whatever the allowlist says: framing, hop-by-hop and proxy headers.
FORBIDDEN_SEALED_REQUEST_HEADERS = frozenset({
    "host", "content-length", "content-type", "transfer-encoding", "connection", "keep-alive",
    "proxy-connection", "te", "trailer", "upgrade", "expect", "forwarded", "x-real-ip",
    "x-pqc-ticket", "x-pqc-msg"})
_FORBIDDEN_SEALED_PREFIXES = ("x-forwarded-", ":")
# RFC 9110 token, minus "_" (WSGI/CGI maps "-" and "_" to the same environ key)
_HEADER_NAME = re.compile(r"[!#$%&'*+.^`|~0-9a-z-]+")
_BAD_VALUE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

_ZERO_NONCE = bytes(12)
_MSG_ID_LEN = 12
_TICKET_KID_LEN = 4
_MAX_SEALED_HEADERS = 64

Headers = list[tuple[str, str]]


class TicketError(PQCError):
    """Ticket missing, expired, or not issued by this server."""


class PQCServerError(PQCError):
    """The server's PQC layer answered with a plaintext error (X-PQC-Error) instead of an
    encrypted response.

    Status, code and body are NOT authenticated: an on-path attacker can forge or alter
    them. They are raised, never returned as the application's response, so a forged
    reply can at worst make a request fail.
    """

    def __init__(self, status: int, code: str, body: bytes = b""):
        super().__init__(f"PQC layer error (unauthenticated): HTTP {status} {code}")
        self.status = status
        self.code = code
        self.body = body


def is_exempt(path: str, exempt: Iterable[str]) -> bool:
    """True if `path` is one of the exempt paths or below one ("/docs" covers "/docs/x",
    not "/docs_admin")."""
    for p in exempt:
        base = p.rstrip("/")
        if path == p or path == base or path.startswith(base + "/"):
            return True
    return False


# ---------------------------------------------------------------- replay caches

class ReplayCache(Protocol):
    def add(self, key: bytes, ttl: float) -> bool:
        """Store key for ttl seconds. Return False if it was already present."""


class MemoryReplayCache:
    """In-process cache. Fine for a single worker; use a shared cache otherwise.

    Entries are grouped in time buckets, so expiry costs O(1) per entry instead of a full
    scan. Keys from HTTPServerCrypto are an 8-byte session id followed by the message id.
    Replays are detected on the message id alone, so a request re-sent under a new session
    (a client retry) is still recognised; the session id only enforces `max_per_session`
    live entries per session, so a single client cannot lock everyone else out. When the
    whole cache is full it fails closed (rejects). Expiry uses wall-clock time, like the
    request timestamps, so a clock step cannot make a cached request acceptable again.
    """

    def __init__(self, max_entries: int = 1_000_000, max_per_session: int = 20_000,
                 session_id_len: int = 8, bucket_seconds: float = 1.0):
        self._max = max_entries
        self._max_per_session = max_per_session
        self._sid_len = session_id_len
        self._width = bucket_seconds
        self._lock = threading.Lock()
        self._live: dict[bytes, int] = {}             # key -> bucket
        self._buckets: dict[int, list[bytes]] = {}    # bucket -> keys expiring with it
        self._heap: list[int] = []                    # bucket ids, oldest first
        self._per_session: dict[bytes, int] = {}

    def _sweep(self, now: float) -> None:
        while self._heap and self._heap[0] * self._width <= now:
            for key in self._buckets.pop(heapq.heappop(self._heap), ()):
                del self._live[key[self._sid_len:]]
                sid = key[:self._sid_len]
                n = self._per_session[sid] - 1
                if n:
                    self._per_session[sid] = n
                else:
                    del self._per_session[sid]

    def __len__(self) -> int:
        return len(self._live)

    def add(self, key: bytes, ttl: float) -> bool:
        now = time.time()
        with self._lock:
            self._sweep(now)
            if key[self._sid_len:] in self._live:
                return False
            if len(self._live) >= self._max:
                raise ReplayError("replay cache full")  # fail closed under flood
            sid = key[:self._sid_len]
            if self._per_session.get(sid, 0) >= self._max_per_session:
                raise ReplayError("too many requests in this session")
            bucket = -int(-(now + ttl) // self._width)  # round up: never expire early
            if bucket not in self._buckets:
                self._buckets[bucket] = []
                heapq.heappush(self._heap, bucket)
            self._buckets[bucket].append(key)
            self._live[key[self._sid_len:]] = bucket
            self._per_session[sid] = self._per_session.get(sid, 0) + 1
            return True


class RedisReplayCache:
    """Shared cache for multi-worker deployments. `client` is a redis.Redis."""

    def __init__(self, client, prefix: str = "pqc:rp:"):
        self.r = client
        self.prefix = prefix

    def add(self, key: bytes, ttl: float) -> bool:
        # keyed on the message id alone (bytes after the 8-byte session id), so a request
        # re-sent under a new session is still caught
        return bool(self.r.set(self.prefix + key[8:].hex(), b"1", nx=True, ex=max(1, int(ttl))))


# ---------------------------------------------------------------- ticket keys
#
# Every request carries the ticket, and the ticket carries the session's HTTP secret.
# Whoever holds the key that encrypted a ticket can therefore decrypt every recorded
# request and response of that session. Forward secrecy for HTTP traffic lasts only as
# long as ticket keys are erased, so they are random, rotate every `rotate_every`
# seconds, and are dropped `rotate_every + max_ticket_ttl` seconds after they start.
# They are never derived from the long-term server key.

class TicketKeyStore(Protocol):
    max_ticket_ttl: int
    shared: bool  # True if other processes can open tickets this one issues

    def current(self) -> tuple[bytes, bytes]:
        """(4-byte key id, 32-byte key) for issuing new tickets."""

    def get(self, kid: bytes) -> bytes | None:
        """Key for an existing ticket, or None if unknown or already erased."""


def _epoch_kid(epoch: int) -> bytes:
    return (epoch & 0xFFFFFFFF).to_bytes(_TICKET_KID_LEN, "big")


class _EpochKeys:
    """Shared logic: one random key per time epoch, kept while tickets it issued can live."""

    def __init__(self, rotate_every: int, max_ticket_ttl: int):
        if rotate_every < 1 or max_ticket_ttl < 1:
            raise ValueError("rotate_every and max_ticket_ttl must be >= 1 second")
        self.rotate_every = rotate_every
        self.max_ticket_ttl = max_ticket_ttl
        # later epochs a key stays usable for opening: enough for a ticket issued at the
        # very end of its epoch to reach its expiry. Total lifetime: (1 + keep) * rotate_every.
        self._keep = -(-max_ticket_ttl // rotate_every)

    def _epoch(self) -> int:
        return int(time.time()) // self.rotate_every

    def _lifetime(self) -> int:
        return (1 + self._keep) * self.rotate_every

    def _expires_at(self, epoch: int) -> float:
        return (epoch + 1 + self._keep) * self.rotate_every

    def _erase_later(self, epoch: int, erase) -> None:
        """Erase the epoch's key when it expires, even if this process is idle then."""
        t = threading.Timer(max(0.0, self._expires_at(epoch) - time.time()) + 1, erase, (epoch,))
        t.daemon = True
        t.start()

    def _candidates(self, kid: bytes) -> int | None:
        now = self._epoch()
        # now + 1: a worker whose clock runs slightly ahead may already issue next-epoch tickets
        for e in range(now + 1, now - self._keep - 1, -1):
            if _epoch_kid(e) == kid:
                return e
        return None


class MemoryTicketKeys(_EpochKeys):
    """Random ticket keys held in this process only (the default).

    With several workers or hosts behind a load balancer, a ticket issued by one worker
    cannot be opened by another; use RedisTicketKeys (or sticky sessions) there.
    """

    shared = False

    def __init__(self, rotate_every: int = 900, max_ticket_ttl: int = 900):
        super().__init__(rotate_every, max_ticket_ttl)
        self._keys: dict[int, bytes] = {}
        self._lock = threading.Lock()

    def _key(self, epoch: int, create: bool) -> bytes | None:
        with self._lock:
            oldest = self._epoch() - self._keep
            for e in [e for e in self._keys if e < oldest]:
                del self._keys[e]  # erase: tickets under it can no longer be opened
            k = self._keys.get(epoch)
            if k is None and create:
                k = self._keys[epoch] = os.urandom(32)
                self._erase_later(epoch, self._erase)
            return k

    def _erase(self, epoch: int) -> None:
        with self._lock:
            self._keys.pop(epoch, None)

    def current(self) -> tuple[bytes, bytes]:
        e = self._epoch()
        return _epoch_kid(e), self._key(e, True)  # type: ignore[return-value]

    def get(self, kid: bytes) -> bytes | None:
        e = self._candidates(kid)
        return None if e is None else self._key(e, False)


class RedisTicketKeys(_EpochKeys):
    """Random ticket keys shared by all workers through Redis (`client` is a redis.Redis).

    The first worker to need an epoch's key creates it (SET NX) with an expiry, so Redis
    drops it once no valid ticket can use it. Keys are cached in each worker until then.
    Use a Redis without persistence (no RDB/AOF) for this, or expired keys may survive on
    disk, and restrict who can read it: anyone who reads a live key can decrypt current
    sessions recorded on the wire.
    """

    shared = True

    def __init__(self, client, prefix: str = "pqc:tk:", rotate_every: int = 900,
                 max_ticket_ttl: int = 900):
        super().__init__(rotate_every, max_ticket_ttl)
        self.r = client
        self.prefix = prefix
        self._cache: dict[int, bytes] = {}
        self._lock = threading.Lock()

    def _key(self, epoch: int, create: bool) -> bytes | None:
        oldest = self._epoch() - self._keep
        with self._lock:
            for e in [e for e in self._cache if e < oldest]:
                del self._cache[e]
            k = self._cache.get(epoch)
        if k is not None:
            return k
        name = f"{self.prefix}{epoch}"
        if create:
            ttl = (epoch + 1 + self._keep) * self.rotate_every - int(time.time())
            self.r.set(name, os.urandom(32), nx=True, ex=max(1, ttl))
        k = self.r.get(name)
        if k is None:
            return None
        if len(k) != 32:
            raise TicketError("corrupt ticket key in store")
        with self._lock:
            if epoch not in self._cache:
                self._erase_later(epoch, self._erase)
            self._cache[epoch] = bytes(k)
        return bytes(k)

    def _erase(self, epoch: int) -> None:
        with self._lock:
            self._cache.pop(epoch, None)

    def current(self) -> tuple[bytes, bytes]:
        e = self._epoch()
        k = self._key(e, True)
        if k is None:
            raise TicketError("ticket key store unavailable")
        return _epoch_kid(e), k

    def get(self, kid: bytes) -> bytes | None:
        e = self._candidates(kid)
        return None if e is None else self._key(e, False)


class StaticTicketKey:
    """One fixed ticket key derived from `secret`. NO forward secrecy for HTTP traffic:
    anyone who later obtains `secret` can decrypt every recorded session. Only for test
    vectors or setups that accept that risk."""

    shared = True

    def __init__(self, secret: bytes, max_ticket_ttl: int = 2 ** 32):
        self.max_ticket_ttl = max_ticket_ttl
        self._kid = hkdf_expand(secret, b"tkid", _TICKET_KID_LEN)
        self._key = hkdf_expand(secret, b"tkey", 32)

    def current(self) -> tuple[bytes, bytes]:
        return self._kid, self._key

    def get(self, kid: bytes) -> bytes | None:
        return self._key if kid == self._kid else None


# ---------------------------------------------------------------- inner message

@dataclass
class InnerMessage:
    content_type: str | None
    body: bytes
    headers: Headers = field(default_factory=list)


def _encode_inner(content_type: str | None, body: bytes, headers: Headers) -> tuple[int, bytes]:
    parts = []
    flags = 0
    if headers:
        flags = FLAG_HEADERS
        parts.append(varint_encode(len(headers)))
        for k, v in headers:
            parts.append(lp(k.lower().encode("latin-1")) + lp(v.encode("latin-1")))
    ct = (content_type or "").encode("latin-1")
    parts.append(varint_encode(len(ct)) + ct)
    parts.append(body)
    return flags, b"".join(parts)


def _decode_inner(flags: int, data: bytes) -> InnerMessage:
    try:
        p = 0
        headers: Headers = []
        if flags & FLAG_HEADERS:
            n, p = varint_decode(data, p)
            if n > _MAX_SEALED_HEADERS:
                raise DecryptError("too many sealed headers")
            for _ in range(n):
                kl, p = varint_decode(data, p)
                k = data[p:p + kl]
                p += kl
                vl, p = varint_decode(data, p)
                v = data[p:p + vl]
                p += vl
                if len(k) != kl or len(v) != vl:
                    raise DecryptError("truncated sealed header")
                headers.append((k.decode("latin-1"), v.decode("latin-1")))
        n, p = varint_decode(data, p)
        if p + n > len(data):
            raise DecryptError("truncated content type")
        ct = data[p:p + n].decode("latin-1") or None
        return InnerMessage(ct, data[p + n:], headers)
    except PQCError:
        raise
    except Exception:
        raise DecryptError("malformed inner message") from None


def _pack(content_type, body, headers, compress, pad_to) -> tuple[int, bytes]:
    f_inner, inner = _encode_inner(content_type, body, headers)
    f_body, data = encode_body(inner, compress, pad_to)
    return f_inner | f_body, data


def _unpack(flags: int, data: bytes, limit: int) -> InnerMessage:
    return _decode_inner(flags, decode_body(flags, data, limit))


def split_sealed(headers: Iterable[tuple[str, str]], names: Iterable[str]) -> tuple[Headers, Headers]:
    """Split headers into (clear, sealed) by lower-case name."""
    names = {n.lower() for n in names}
    clear: Headers = []
    sealed: Headers = []
    for k, v in headers:
        (sealed if k.lower() in names else clear).append((k, v))
    return clear, sealed


# ---------------------------------------------------------------- AAD and header packing

def normalize_authority(authority: str) -> str:
    """host[:port] as bound into requests: lower-case, default ports (80, 443) dropped."""
    a = authority.strip().lower()
    for port in (":443", ":80"):
        if a.endswith(port):
            a = a[:-len(port)]
    return a


def _req_aad(hdr: bytes, method: str, target: str, ticket: bytes, authority: str | None = None) -> bytes:
    parts = [hdr, method.upper().encode(), target.encode("utf-8"), ticket]
    if hdr[0] & FLAG_AUTHORITY:
        # Binding the host stops a captured request being replayed to another service
        # that shares ticket keys (each service would also need its own replay cache).
        parts.append(normalize_authority(authority or "").encode("utf-8"))
    return b"\x00".join(parts)


def _resp_aad(hdr: bytes, status: int, msg_id: bytes) -> bytes:
    return hdr + struct.pack(">H", status) + msg_id


def _pack_header(hdr: bytes, blob: bytes, body_present: bool) -> str:
    return b64e(hdr) if body_present else b64e(hdr) + "." + b64e(blob)


def _split_header(value: str) -> tuple[bytes, bytes | None]:
    try:
        if "." in value:
            a, b = value.split(".", 1)
            return b64d(a), b64d(b)
        return b64d(value), None
    except Exception:
        raise DecryptError("malformed PQC header") from None


def _stream_secret(http_secret: bytes, msg_id: bytes, status: int) -> bytes:
    return hkdf_expand(http_secret, b"resp-stream" + msg_id + struct.pack(">H", status), 32)


@dataclass
class RequestContext:
    """Per-request state on the server (exposed as request.state.pqc)."""
    suite: Suite
    http_secret: bytes
    msg_id: bytes
    client_kid: bytes | None
    compress: bool = False
    padded: bool = False

    @property
    def client_id(self) -> str | None:
        return self.client_kid.hex() if self.client_kid else None


# ---------------------------------------------------------------- streaming responses

class ResponseStreamSealer:
    """Server side: frames = varint(len) || stream record. First record = metadata."""

    def __init__(self, ctx: RequestContext, status: int, pad_to: int = 0):
        self._s = StreamSealer(ctx.suite, _stream_secret(ctx.http_secret, ctx.msg_id, status), pad_to)

    def _frame(self, rec: bytes) -> bytes:
        return varint_encode(len(rec)) + rec

    def meta(self, content_type: str | None, headers: Headers) -> bytes:
        f, inner = _encode_inner(content_type, b"", headers)
        if not f & FLAG_HEADERS:
            inner = b"\x00" + inner  # header count 0: metadata always has a header block
        return self._frame(self._s.seal(inner))

    def chunk(self, data: bytes, compress: bool = False) -> bytes:
        return self._frame(self._s.seal(data, compress=compress)) if data else b""

    def end(self) -> bytes:
        return self._frame(self._s.close())


class ResponseStreamOpener:
    """Client side: feed raw bytes, get decrypted chunks. Raises if the stream ends
    without the authenticated end marker (truncation)."""

    def __init__(self, pending: "_Pending", status: int, max_record: int = DEFAULT_MAX_PLAINTEXT):
        self._o = StreamOpener(pending.suite, _stream_secret(pending.secret, pending.msg_id, status),
                               max_record)
        self._buf = bytearray()
        self.meta: InnerMessage | None = None
        self.max_record = max_record + 1024

    @property
    def finished(self) -> bool:
        return self._o.closed

    def feed(self, data: bytes) -> list[bytes]:
        self._buf += data
        out = []
        while self._buf and not self._o.closed:
            try:
                n, p = varint_decode(bytes(self._buf[:10]), 0)
            except PQCError:
                if len(self._buf) < 9:
                    break  # varint not complete yet
                raise
            if n > self.max_record:
                raise DecryptError("stream record too large")
            if len(self._buf) < p + n:
                break
            rec = bytes(self._buf[p:p + n])
            del self._buf[:p + n]
            plain = self._o.open(rec)
            if self.meta is None:
                self.meta = _decode_inner(FLAG_HEADERS, plain)
            elif plain:
                out.append(plain)
        if self._o.closed and self._buf:
            raise DecryptError("data after end of stream")
        return out

    def finish(self) -> None:
        if not self._o.closed:
            raise DecryptError("stream truncated (no authenticated end)")


# ---------------------------------------------------------------- server

@dataclass(frozen=True)
class _ClientState:
    ticket: bytes
    ticket_b64: str
    secret: bytes
    suite: Suite
    expiry: int


class HTTPServerCrypto:
    def __init__(self, server_keys: PrivateKey | KeyRing, *, client_keys: KeyRing | None = None,
                 require_client_auth: bool = False, require_forward_secrecy: bool = False,
                 ticket_keys: TicketKeyStore | None = None, ticket_secret: bytes | None = None,
                 ticket_ttl: int = 900, replay_cache: ReplayCache | None = None, max_skew: int = 30,
                 max_body: int = DEFAULT_MAX_PLAINTEXT,
                 sealed_response_headers: Iterable[str] = DEFAULT_SEALED_RESPONSE_HEADERS,
                 protected_request_headers: Iterable[str] = DEFAULT_PROTECTED_REQUEST_HEADERS,
                 sealable_request_headers: Iterable[str] | None = DEFAULT_SEALABLE_REQUEST_HEADERS,
                 pad_to: int = 0, manifest: bytes | None = None,
                 allow_local_replay_cache: bool = False):
        self.keys = server_keys if isinstance(server_keys, KeyRing) else KeyRing([server_keys])
        if not len(self.keys):
            raise ValueError("need at least one server key")
        self.client_keys = client_keys
        self.require_client_auth = require_client_auth
        self.require_fs = require_forward_secrecy
        self.ticket_ttl = ticket_ttl
        self.replay = replay_cache or MemoryReplayCache()
        self.max_skew = max_skew
        self.max_body = max_body
        self.sealed_response_headers = tuple(h.lower() for h in sealed_response_headers)
        self.protected_request_headers = frozenset(h.lower() for h in protected_request_headers)
        # None: any name that passes validation and is not forbidden
        self.sealable_request_headers = (None if sealable_request_headers is None
                                         else frozenset(h.lower() for h in sealable_request_headers))
        self.pad_to = pad_to
        self.manifest = manifest
        # Ticket keys bound HTTP forward secrecy (see TicketKeyStore). Default: random keys
        # in this process, rotated every ticket_ttl and erased after 2 * ticket_ttl.
        if ticket_keys is not None and ticket_secret is not None:
            raise ValueError("pass ticket_keys or ticket_secret, not both")
        if ticket_secret is not None:
            ticket_keys = StaticTicketKey(ticket_secret)  # no forward secrecy; see its docstring
        self.ticket_keys: TicketKeyStore = ticket_keys or MemoryTicketKeys(ticket_ttl, ticket_ttl)
        if (self.ticket_keys.shared and isinstance(self.replay, MemoryReplayCache)
                and not allow_local_replay_cache):
            # Tickets work in every process sharing the key store, but each process would
            # keep its own replay cache: a captured request could be replayed once per process.
            raise ValueError("shared ticket keys need a shared replay cache (e.g. RedisReplayCache); "
                             "pass allow_local_replay_cache=True only for a single process")
        if ticket_ttl > self.ticket_keys.max_ticket_ttl:
            raise ValueError("ticket_ttl is longer than the ticket key store keeps keys "
                             f"({self.ticket_keys.max_ticket_ttl} s)")

    # ---- discovery
    def public_keys(self) -> list[dict]:
        return [{"kid": k.kid.hex(), "kem": k.public_key.kem.name, "key": k.public_key.to_text()}
                for k in self.keys]

    # ---- handshake
    def handshake(self, msg1: bytes) -> bytes:
        r = Responder(self.keys, client_keys=self.client_keys,
                      require_client_auth=self.require_client_auth,
                      require_forward_secrecy=self.require_fs)
        try:
            r.read(msg1)
        except VersionError as e:
            metrics.emit("handshake.reject", transport="http", reason=str(e))
            raise
        except HandshakeError as e:
            metrics.emit("handshake.fail", transport="http", reason=str(e))
            raise
        session = r.session()
        expiry = int(time.time()) + self.ticket_ttl
        http_secret = session.http_secret()
        # The ticket travels inside payload2, sealed under a key that needs the client's
        # secret, so only the real client can use it: the claimed kid is safe to bind here.
        ticket = self._make_ticket(session.suite.id, expiry, http_secret, session.claimed_peer_kid)
        metrics.emit("handshake.ok", transport="http", suite=session.suite.id,
                     mutual=bool(session.claimed_peer_kid))
        return r.write(struct.pack(">I", expiry) + ticket)

    def _make_ticket(self, suite_id: int, expiry: int, secret: bytes, client_kid: bytes | None) -> bytes:
        pt = bytes([suite_id]) + struct.pack(">I", expiry) + secret + (client_kid or b"")
        kid, key = self.ticket_keys.current()
        nonce = os.urandom(12)
        return kid + nonce + Suite.get().aead(key).encrypt(nonce, pt, kid)

    def _open_ticket(self, ticket: bytes) -> tuple[Suite, bytes, bytes | None]:
        if len(ticket) < _TICKET_KID_LEN + 12 + 16 + 37:
            raise TicketError("unknown ticket")
        kid = ticket[:_TICKET_KID_LEN]
        key = self.ticket_keys.get(kid)
        if key is None:
            raise TicketError("unknown or expired ticket key")
        nonce = ticket[_TICKET_KID_LEN:_TICKET_KID_LEN + 12]
        try:
            pt = Suite.get().aead(key).decrypt(nonce, ticket[_TICKET_KID_LEN + 12:], kid)
        except InvalidTag:
            raise TicketError("invalid ticket") from None
        suite = Suite.from_id(pt[0])
        (expiry,) = struct.unpack(">I", pt[1:5])
        if time.time() > expiry:
            raise TicketError("ticket expired")
        client_kid = pt[37:37 + KID_LEN] or None
        return suite, pt[5:37], client_kid

    # ---- request
    def open_request(self, *, ticket: str | None, msg: str | None, method: str, target: str,
                     body: bytes, authority: str | None = None,
                     require_authority: bool = False) -> tuple[RequestContext, InnerMessage]:
        """target = raw path plus '?query' exactly as sent; authority = the Host the client
        addressed. Middleware passes require_authority=True: requests that do not bind the
        authority are refused."""
        try:
            out = self._open_request(ticket, msg, method, target, body, authority, require_authority)
        except TicketError as e:
            metrics.emit("http.request.fail", reason="ticket", detail=str(e))
            raise
        except ReplayError:
            metrics.emit("http.request.fail", reason="replay")
            raise
        except PQCError:
            metrics.emit("http.request.fail", reason="decrypt")
            raise
        metrics.emit("http.request.ok")
        return out

    def precheck_request(self, *, ticket: str | None, msg: str | None) -> None:
        """Cheap checks on the PQC headers alone: ticket authentic and unexpired, header
        well formed, timestamp in the window. Middleware calls it before reading the body,
        so requests without a valid session cannot make the server buffer large bodies."""
        try:
            self._envelope(ticket, msg)
        except TicketError as e:
            metrics.emit("http.request.fail", reason="ticket", detail=str(e))
            raise
        except ReplayError:
            metrics.emit("http.request.fail", reason="replay")
            raise
        except PQCError:
            metrics.emit("http.request.fail", reason="decrypt")
            raise

    def _envelope(self, ticket: str | None, msg: str | None):
        if not ticket or not msg:
            raise TicketError("handshake required")
        try:
            tbytes = b64d(ticket)
        except Exception:
            raise DecryptError("malformed ticket") from None
        hdr, blob = _split_header(msg)
        suite, secret, client_kid = self._open_ticket(tbytes)
        if len(hdr) != 1 + 4 + _MSG_ID_LEN or hdr[0] & ~_REQ_FLAGS:
            raise DecryptError("malformed PQC message header")
        (ts,) = struct.unpack(">I", hdr[1:5])
        if abs(time.time() - ts) > self.max_skew:
            raise ReplayError("timestamp outside window")
        return tbytes, hdr, blob, suite, secret, client_kid

    def _open_request(self, ticket: str | None, msg: str | None, method: str, target: str,
                      body: bytes, authority: str | None = None,
                      require_authority: bool = False) -> tuple[RequestContext, InnerMessage]:
        tbytes, hdr, blob, suite, secret, client_kid = self._envelope(ticket, msg)
        if hdr[0] & FLAG_AUTHORITY and authority is None:
            raise DecryptError("request binds an authority but the server has none to check")
        if require_authority and not hdr[0] & FLAG_AUTHORITY:
            raise DecryptError("request does not bind the authority (host)")
        msg_id = hdr[5:]
        data = blob if not body and blob is not None else body
        key = hkdf_expand(secret, b"req" + msg_id, 32)
        try:
            plain = suite.aead(key).decrypt(_ZERO_NONCE, bytes(data),
                                            _req_aad(hdr, method, target, tbytes, authority))
        except (InvalidTag, ValueError):
            raise DecryptError("request authentication failed") from None
        # Replay check only after authentication, so forged ids cannot fill the cache.
        # Session id for the cache: a hash of the secret, never secret bytes (Redis is shared).
        if not self.replay.add(hkdf_expand(secret, b"replay-id", 8) + msg_id, 2 * self.max_skew + 1):
            raise ReplayError("replayed request")
        inner = _unpack(hdr[0], plain, self.max_body)
        self._check_sealed_headers(inner.headers)
        ctx = RequestContext(suite, secret, msg_id, client_kid, bool(hdr[0] & FLAG_COMPRESSED),
                             bool(hdr[0] & FLAG_PADDED))
        return ctx, inner

    def _check_sealed_headers(self, headers: Headers) -> None:
        for name, value in headers:
            n = name.lower()
            if not _HEADER_NAME.fullmatch(n):
                raise DecryptError("invalid sealed header name")
            if n in FORBIDDEN_SEALED_REQUEST_HEADERS or n.startswith(_FORBIDDEN_SEALED_PREFIXES):
                raise DecryptError(f"header {n!r} may not be sealed")
            if self.sealable_request_headers is not None and n not in self.sealable_request_headers:
                raise DecryptError(f"header {n!r} is not in sealable_request_headers")
            if _BAD_VALUE.search(value):
                raise DecryptError("invalid sealed header value")

    # ---- response
    def seal_response(self, ctx: RequestContext, status: int, body: bytes, content_type: str | None,
                      headers: Iterable[tuple[str, str]] = (), compress: bool | None = None, header_only: bool = False,
                      pad_to: int | None = None) -> tuple[str, bytes]:
        """Returns (X-PQC-Msg header value, wire body).

        `headers` are sealed (moved inside the encryption). Empty responses, and
        header_only ones (HEAD, 204, 304), carry the blob in the header.
        """
        if pad_to is None:
            pad_to = self.pad_to or (256 if ctx.padded else 0)
        flags, inner = _pack(content_type, body, list(headers),
                             ctx.compress if compress is None else compress, pad_to)
        hdr = bytes([flags])
        key = hkdf_expand(ctx.http_secret, b"resp" + ctx.msg_id, 32)
        blob = ctx.suite.aead(key).encrypt(_ZERO_NONCE, inner, _resp_aad(hdr, status, ctx.msg_id))
        if header_only or (not body and content_type is None and not headers):
            return _pack_header(hdr, blob, False), b""
        return _pack_header(hdr, blob, True), blob

    def stream_response(self, ctx: RequestContext, status: int, content_type: str | None,
                        headers: Iterable[tuple[str, str]] = ()) -> tuple[str, ResponseStreamSealer, bytes]:
        """Start a streaming response. Returns (X-PQC-Msg value, sealer, first frame)."""
        pad_to = self.pad_to or (256 if ctx.padded else 0)
        metrics.emit("http.stream.start")
        s = ResponseStreamSealer(ctx, status, pad_to)
        hdr = bytes([FLAG_STREAM])
        return b64e(hdr), s, s.meta(content_type, list(headers))


# ---------------------------------------------------------------- client

@dataclass
class _Pending:
    msg_id: bytes
    secret: bytes
    suite: Suite


class HTTPClientCrypto:
    """Holds the session ticket; seals requests and opens responses.

    Thread-safe for concurrent requests once the handshake is done.
    """

    def __init__(self, server_key: PublicKey, *, client_key: PrivateKey | None = None,
                 forward_secrecy: bool = True, aead: AEADId = AEADId.AES256_GCM,
                 compress: bool = False, pad_to: int = 0, refresh_margin: int = 30,
                 max_body: int = DEFAULT_MAX_PLAINTEXT,
                 sealed_headers: Iterable[str] = DEFAULT_SEALED_REQUEST_HEADERS,
                 protected_response_headers: Iterable[str] = DEFAULT_PROTECTED_RESPONSE_HEADERS):
        self.server_key = server_key
        self.client_key = client_key
        self.fs = forward_secrecy
        self.aead = aead
        self.compress = compress
        self.pad_to = pad_to
        self.refresh_margin = refresh_margin
        self.max_body = max_body
        self.sealed_headers = tuple(h.lower() for h in sealed_headers)
        self.protected_response_headers = frozenset(h.lower() for h in protected_response_headers)
        # Replaced as a whole (one attribute store), so a request sealed during a
        # re-handshake never mixes the new ticket with the old secret.
        self._state: _ClientState | None = None
        self._hs: Initiator | None = None

    @property
    def needs_handshake(self) -> bool:
        st = self._state
        return st is None or time.time() > st.expiry - self.refresh_margin

    def invalidate(self) -> None:
        self._state = None

    def handshake_request(self) -> bytes:
        self._hs = Initiator(self.server_key, aead=self.aead, forward_secrecy=self.fs,
                             client_key=self.client_key)
        return self._hs.start()

    def handshake_complete(self, msg2: bytes) -> None:
        if self._hs is None:
            raise HandshakeError("no handshake in progress")
        session, payload = self._hs.finish(msg2)
        self._hs = None
        if len(payload) < 4:
            raise HandshakeError("missing ticket")
        (expiry,) = struct.unpack(">I", payload[:4])
        ticket = payload[4:]
        self._state = _ClientState(ticket, b64e(ticket), session.http_secret(), session.suite, expiry)

    def seal_request(self, method: str, target: str, body: bytes = b"",
                     content_type: str | None = None,
                     headers: Iterable[tuple[str, str]] = (), *, authority: str | None = None,
                     _msg_id: bytes | None = None,
                     _now: int | None = None) -> tuple[dict[str, str], bytes, _Pending]:
        """`headers` are sealed (sent inside the encryption). `authority` (host[:port] the
        request goes to) is bound into the request when given; servers using the
        middleware require it. Returns (outer headers to add, wire body, pending state for
        the response). _msg_id / _now exist only for deterministic test vectors."""
        st = self._state  # read once: all fields below come from the same handshake
        if st is None:
            raise TicketError("handshake required")
        msg_id = _msg_id or os.urandom(_MSG_ID_LEN)
        headers = list(headers)
        flags, inner = _pack(content_type, body, headers, self.compress, self.pad_to)
        if authority is not None:
            flags |= FLAG_AUTHORITY
        hdr = bytes([flags]) + struct.pack(">I", int(time.time()) if _now is None else _now) + msg_id
        key = hkdf_expand(st.secret, b"req" + msg_id, 32)
        blob = st.suite.aead(key).encrypt(_ZERO_NONCE, inner,
                                          _req_aad(hdr, method, target, st.ticket, authority))
        has_body = bool(body) or content_type is not None or bool(headers)
        out = {HDR_TICKET: st.ticket_b64, HDR_MSG: _pack_header(hdr, blob, has_body)}
        if has_body:
            out["content-type"] = CONTENT_TYPE
        return out, (blob if has_body else b""), _Pending(msg_id, st.secret, st.suite)

    @staticmethod
    def response_flags(msg_header: str | None) -> int:
        if not msg_header:
            raise DecryptError("response is not PQC-protected")
        hdr, _ = _split_header(msg_header)
        if len(hdr) != 1 or hdr[0] & ~_RESP_FLAGS:
            raise DecryptError("malformed response header")
        return hdr[0]

    def open_response(self, pending: _Pending, status: int, msg_header: str | None,
                      body: bytes) -> InnerMessage:
        flags = self.response_flags(msg_header)
        if flags & FLAG_STREAM:
            opener = self.open_response_stream(pending, status)
            chunks = opener.feed(body)
            opener.finish()
            meta = opener.meta
            if meta is None:
                raise DecryptError("stream without metadata")
            return InnerMessage(meta.content_type, b"".join(chunks), meta.headers)
        if msg_header is None:
            raise DecryptError("response is not PQC-protected")
        hdr, blob = _split_header(msg_header)
        data = blob if not body and blob is not None else body
        key = hkdf_expand(pending.secret, b"resp" + pending.msg_id, 32)
        try:
            plain = pending.suite.aead(key).decrypt(_ZERO_NONCE, bytes(data),
                                                    _resp_aad(hdr, status, pending.msg_id))
        except (InvalidTag, ValueError):
            raise DecryptError("response authentication failed") from None
        return _unpack(flags, plain, self.max_body)

    def open_response_stream(self, pending: _Pending, status: int) -> ResponseStreamOpener:
        return ResponseStreamOpener(pending, status, self.max_body)
