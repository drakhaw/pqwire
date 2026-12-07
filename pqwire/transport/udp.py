"""Hybrid-PQC secured UDP endpoint: building block for VPN tunnels and real-time traffic.

Problem: a post-quantum handshake does not fit one packet (msg1 is ~2.4 KB
with forward secrecy; IPv6 minimum MTU is 1280). Handshake messages are
therefore split into fragments of at most `mtu` bytes and reassembled.
Data packets never fragment: they carry one inner packet each.

Packet formats
    request fragment  : 0x01 | hs_id(4) | index(1) | total(1) | mac1(16) | mac2(16) | chunk
    response fragment : 0x02 | hs_id(4) | index(1) | total(1) | chunk
    cookie reply      : 0x03 | hs_id(4) | nonce(12) | AEAD(cookie(16))
    data              : 0x04 | receiver_index(4) | flags(1) | seq varint | ciphertext | tag(16)

Data overhead: 1 + 4 + 1 + (1-4) + 16 = 23-26 bytes (WireGuard: 32).

Denial-of-service defences (WireGuard model, adapted to fragments)
1. mac1 = HMAC(H("mac1" || server public key), fragment). Checked on every
   request fragment before it is buffered. Senders that do not know the
   server public key are dropped at the cost of one HMAC.
2. Under load (more than `handshake_rate` decapsulations per second), the
   server stops decapsulating requests without a valid mac2 and answers with
   a 49-byte cookie reply instead. The cookie is HMAC(rotating secret, source
   address), sealed to the server public key. The client resends with
   mac2 = HMAC(cookie, fragment || mac1), proving it owns its address, so
   spoofed-source floods cannot make the server do expensive work.
3. Per-source token bucket on decapsulations (`per_source_rate`).
4. Anti-amplification: every reply (msg2, cookie) is smaller than the request
   that caused it. msg2 is cached for a few seconds and resent only for a complete,
   byte-identical retransmitted msg1 (one reply per request, after the rate limits),
   so retransmissions cost no extra decapsulation.
5. Bounded state: partial handshakes expire after FRAG_TIMEOUT, are capped per
   source and in total (oldest evicted), and chunk / message sizes are limited; many
   partial handshakes count as load, so cookies switch on. Responder peers are kept
   "pending" until their first authenticated packet and dropped after
   `pending_timeout`; established ones after `idle_timeout` without traffic; when a
   client key confirms a new session, its older sessions are erased after
   `rekey_grace` (so re-handshakes really give fresh forward secrecy).
6. Rate limits key IPv4 sources by address and IPv6 sources by /64.

Roaming: a peer's address updates when an authenticated packet arrives
from a new address.
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import logging
import socket
import os
import time
from collections import OrderedDict
from typing import Any, Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .. import metrics
from .._util import PQCError, sha256
from ..handshake import SERVER_RANDOM_LEN, Initiator, Responder, VersionError
from ..keys import KID_LEN, KeyRing, PrivateKey, PublicKey
from ..session import Session
from ..suites import KEMS, AEADId

T_HS1 = 0x01
T_HS2 = 0x02
T_COOKIE = 0x03
T_DATA = 0x04
FRAG_HDR = 7
MAC_LEN = 16
HS1_HDR = FRAG_HDR + 2 * MAC_LEN
COOKIE_LEN = 16
COOKIE_PKT = 1 + 4 + 12 + COOKIE_LEN + 16
COOKIE_ROTATE = 120.0
DEFAULT_MTU = 1200          # safe UDP payload over IPv6 (1280) with headers
DATA_HDR = 5                # type + receiver index
_ZERO_MAC = bytes(MAC_LEN)
_log = logging.getLogger(__name__)
MAX_DATAGRAM = 1500         # largest fragment accepted, whatever our own MTU
MAX_HS_MSG = 16 * 1024      # largest reassembled handshake message (X-Wing + HQC msg1 ~9 KB)
FRAG_TIMEOUT = 5.0          # seconds a partial handshake is kept
MAX_FRAG_ENTRIES = 1024     # partial handshakes in total (oldest evicted)
MAX_FRAGS_PER_SOURCE = 8    # partial handshakes per source (IPv4 address / IPv6 /64)
FRAG_LOAD = 256             # this many partial handshakes counts as "under load"
RESP_CACHE_TTL = 10.0       # seconds msg2 is kept for retransmitted msg1
MAX_RESP_CACHE = 1024
MAX_PENDING_PER_SOURCE = 16  # unconfirmed responder sessions per unverified source
PASSIVE_KEEPALIVE = 10.0    # answer received traffic with a keepalive after this much silence
CONFIRM_RETRIES = 5         # initiator resends its confirming keepalive until answered


def _mac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, "sha256").digest()[:MAC_LEN]


def _mac1_key(pk: PublicKey) -> bytes:
    return sha256(b"PQCH/1/udp/mac1", pk.to_bytes())


def _cookie_key(pk: PublicKey) -> bytes:
    return sha256(b"PQCH/1/udp/cookie", pk.to_bytes())


def _addr_bytes(addr) -> bytes:
    return f"{addr[0]}|{addr[1]}".encode()


def _ip(addr) -> Any:
    try:
        ip = ipaddress.ip_address(str(addr[0]).split("%")[0])
    except ValueError:
        return str(addr[0])
    mapped = getattr(ip, "ipv4_mapped", None)
    return mapped if mapped else ip


def _same_addr(a, b) -> bool:
    """Same host and port, whatever the tuple form (IPv6 4-tuples, IPv4-mapped addresses)."""
    return a is not None and b is not None and _ip(a) == _ip(b) and a[1] == b[1]


def _src_key(addr) -> str:
    """Rate-limit key: the IPv4 address, or the IPv6 /64 (one host usually owns a whole /64)."""
    try:
        ip = ipaddress.ip_address(str(addr[0]).split("%")[0])
    except ValueError:
        return str(addr[0])
    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


class _TokenBucket:
    """Per-source token bucket. Entries are kept in last-use order, so stale ones are
    dropped from the front in O(1) amortized time; the table never exceeds max_sources."""

    def __init__(self, rate: float, burst: float, max_sources: int = 65536):
        self.rate, self.burst, self.max = rate, burst, max_sources
        self.b: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def peek(self, key: str) -> bool:
        """Would allow() succeed? (does not consume)"""
        now = time.monotonic()
        tokens, last = self.b.get(key, (self.burst, now))
        return min(self.burst, tokens + (now - last) * self.rate) >= 1

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        refill = self.burst / self.rate  # after this long an entry is full again: same as absent
        while self.b:
            oldest, (_, last) = next(iter(self.b.items()))
            if len(self.b) >= self.max or now - last >= refill:
                del self.b[oldest]
            else:
                break
        tokens, last = self.b.pop(key, (self.burst, now))
        tokens = min(self.burst, tokens + (now - last) * self.rate)
        if tokens < 1:
            self.b[key] = (tokens, now)
            return False
        self.b[key] = (tokens - 1, now)
        return True


class Peer:
    def __init__(self, endpoint: "UDPEndpoint", addr, local_idx: int, remote_idx: int, session: Session,
                 pad_to: int = 0):
        self.endpoint = endpoint
        self.addr = addr
        self.local_idx = local_idx
        self.remote_idx = remote_idx
        self.session = session
        self.sealer, self.opener = session.datagram(
            send_header=bytes([T_DATA]) + remote_idx.to_bytes(4, "big"), recv_header_len=DATA_HDR,
            pad_to=pad_to)
        self.created = self.last_rx = self.last_tx = time.monotonic()
        self.rx_packets = self.tx_packets = self.dropped = 0
        self.responder = not session.is_initiator
        self.src = _src_key(addr)
        self.verified = False           # responder: the source proved its address (cookie)
        self._passive: Any = None       # pending passive-keepalive timer
        self.announced = False
        self.established = False        # an authenticated packet arrived on this session
        self.expires_at: float | None = None  # set when superseded by a newer session
        self.closed = False
        self._kid = session.peer_kid

    @property
    def peer_kid(self) -> bytes | None:
        return self.session.peer_kid if not self.closed else self._kid

    def close(self) -> None:
        """Drop this session's keys. The peer can no longer send or receive."""
        if self.closed:
            return
        self._kid = self.session.peer_kid
        self.closed = True
        self.sealer = self.opener = self.session = None  # type: ignore[assignment]

    def send(self, data: bytes, *, compress: bool = False) -> None:
        if self.closed:
            raise PQCError("peer session closed; run a new handshake")
        pkt = self.sealer.seal(data, compress=compress)
        self.endpoint._send(pkt, self.addr)
        self.tx_packets += 1
        self.last_tx = time.monotonic()

    @staticmethod
    def overhead(seq_bytes: int = 3) -> int:
        return DATA_HDR + 1 + seq_bytes + 16

    def __repr__(self) -> str:
        return f"<Peer {self.addr} idx={self.local_idx:08x}->{self.remote_idx:08x}>"


def _fragment(kind: int, hs_id: bytes, msg: bytes, mtu: int, hdr_len: int) -> list[bytes]:
    size = mtu - hdr_len
    chunks = [msg[i:i + size] for i in range(0, len(msg), size)] or [b""]
    if len(chunks) > 16:
        raise PQCError("handshake message too large for MTU")
    return [bytes([kind]) + hs_id + bytes([i, len(chunks)]) + c for i, c in enumerate(chunks)]


class _OutgoingRequest:
    """Initiator-side request fragments with mac1 and (after a cookie) mac2."""

    def __init__(self, server_key: PublicKey, hs_id: bytes, msg1: bytes, mtu: int,
                 min_cookie_interval: float = 1.0):
        self.mac1_key = _mac1_key(server_key)
        self.cookie_aead = ChaCha20Poly1305(_cookie_key(server_key))
        self.hs_id = hs_id
        self.raw = _fragment(T_HS1, hs_id, msg1, mtu, HS1_HDR)
        self.cookie: bytes | None = None
        self.min_cookie_interval = min_cookie_interval
        self._cookie_at = -1e9
        self._sent_mac1s = [_mac(self.mac1_key, f) for f in self.raw]  # f = head + chunk

    def packets(self) -> list[bytes]:
        out = []
        for f in self.raw:
            head, chunk = f[:FRAG_HDR], f[FRAG_HDR:]
            m1 = _mac(self.mac1_key, head + chunk)
            m2 = _mac(self.cookie, head + chunk + m1) if self.cookie else _ZERO_MAC
            out.append(head + m1 + m2 + chunk)
        return out

    def take_cookie(self, pkt: bytes) -> bool:
        """Accept a cookie reply. Its AAD includes the mac1 of one of our own fragments (as in
        WireGuard), so only someone who saw our request can make one; and at most one cookie
        per retransmit interval triggers a resend, so forged replies cannot make us flood."""
        now = time.monotonic()
        if now - self._cookie_at < self.min_cookie_interval:
            return False
        for m1 in self._sent_mac1s:
            try:
                self.cookie = self.cookie_aead.decrypt(pkt[5:17], pkt[17:], pkt[:5] + m1)
            except InvalidTag:
                continue
            self._cookie_at = now
            return True
        return False


class UDPEndpoint(asyncio.DatagramProtocol):
    """One UDP socket serving any number of peers, as initiator and/or responder.

    on_data(peer, data) is called for each decrypted packet; without it,
    packets are queued for `await endpoint.recv()`.

    DoS knobs (responder): handshake_rate = decapsulations/second before
    cookies are required; per_source_rate / per_source_burst = token bucket
    per source address; always_require_cookie forces the cookie round trip.
    """

    def __init__(self, *, server_keys: PrivateKey | KeyRing | None = None,
                 client_keys: KeyRing | None = None, require_client_auth: bool = False,
                 require_forward_secrecy: bool = False, mtu: int = DEFAULT_MTU, pad_to: int = 0,
                 handshake_rate: float = 200.0, per_source_rate: float = 5.0,
                 per_source_burst: float = 10.0, always_require_cookie: bool = False,
                 on_data: Callable[[Peer, bytes], None] | None = None,
                 on_peer: Callable[[Peer], None] | None = None,
                 pending_timeout: float = 15.0, idle_timeout: float = 180.0,
                 rekey_grace: float = 10.0, max_peers: int = 65536,
                 on_peer_expired: Callable[[Peer], None] | None = None,
                 max_peers_per_source: int = 256):
        self.server_keys = (server_keys if isinstance(server_keys, KeyRing) or server_keys is None
                            else KeyRing([server_keys]))
        self.client_keys = client_keys
        self.require_client_auth = require_client_auth
        self.require_fs = require_forward_secrecy
        self.mtu = mtu
        self.pad_to = pad_to
        self.on_data = on_data
        self.on_peer = on_peer
        self.transport: asyncio.DatagramTransport | None = None
        self.peers: dict[int, Peer] = {}
        self._queue: asyncio.Queue = asyncio.Queue(maxsize=4096)
        self._frags: OrderedDict[tuple, dict] = OrderedDict()
        self._frags_per_src: dict[str, int] = {}
        self._resp_cache: OrderedDict[tuple, tuple[float, bytes, list[bytes]]] = OrderedDict()
        self.pending_timeout = pending_timeout
        self.idle_timeout = idle_timeout
        self.rekey_grace = rekey_grace
        self.max_peers = max_peers               # responder sessions (incoming peers)
        self.on_peer_expired = on_peer_expired   # a peer was dropped (expiry or supersede)
        self._next_sweep = 0.0
        # responder peers: unconfirmed by creation time, confirmed by last receive time,
        # so expiry and eviction are O(1) per peer
        self._pending_peers: OrderedDict[int, Peer] = OrderedDict()
        self._live_peers: OrderedDict[int, Peer] = OrderedDict()
        self._pending_per_src: dict[str, int] = {}
        self.max_peers_per_source = max_peers_per_source  # responder sessions per IPv4 / IPv6 /64
        self._peers_per_src: dict[str, int] = {}
        self._superseded: list[Peer] = []
        self._tasks: set[asyncio.Future] = set()
        self._pending: dict[bytes, dict] = {}
        # DoS state
        self.handshake_rate = handshake_rate
        self.always_require_cookie = always_require_cookie
        # Unverified sources (address not proven) and cookie-verified sources have separate
        # budgets, so a spoofer using a victim's address cannot use up the victim's quota.
        self._bucket = _TokenBucket(per_source_rate, per_source_burst)
        self._vbucket = _TokenBucket(per_source_rate, per_source_burst)
        # Cookie replies are never larger than the request; only their total rate is capped.
        cookie_rate = max(1000.0, 20 * handshake_rate)
        self._cookie_bucket = _TokenBucket(cookie_rate, cookie_rate)
        self._window_start = time.monotonic()
        self._window_count = 0
        self._cookie_secrets = [os.urandom(32), os.urandom(32)]
        self._cookie_rotated = time.monotonic()
        self._srv = []
        if self.server_keys is not None:
            for sk in self.server_keys:
                pk = sk.public_key
                self._srv.append((_mac1_key(pk), ChaCha20Poly1305(_cookie_key(pk))))
        self.stats = {"bad_mac1": 0, "cookie_sent": 0, "rate_limited": 0, "handshakes": 0,
                      "peers_expired": 0, "bad_response": 0, "errors": 0}

    # ------------------------------------------------------------- lifecycle
    @classmethod
    async def create(cls, local_addr=("0.0.0.0", 0), **kw) -> "UDPEndpoint":  # nosec B104
        """Default: ephemeral port on all interfaces (client use). Servers should pass
        the exact address to listen on."""
        loop = asyncio.get_running_loop()
        _, proto = await loop.create_datagram_endpoint(lambda: cls(**kw), local_addr=local_addr)
        return proto

    def connection_made(self, transport: Any) -> None:
        self.transport = transport

    def _send(self, data: bytes, addr: Any) -> None:
        if self.transport is not None:
            self.transport.sendto(data, addr)

    @property
    def local_addr(self):
        return self.transport.get_extra_info("sockname")

    def close(self) -> None:
        for t in list(self._tasks):
            t.cancel()
        if self.transport:
            self.transport.close()

    def _spawn(self, coro) -> None:
        t = asyncio.ensure_future(coro)
        self._tasks.add(t)
        t.add_done_callback(self._tasks.discard)

    def _new_idx(self) -> int:
        while True:
            idx = int.from_bytes(os.urandom(4), "big")
            if idx and idx not in self.peers:
                return idx

    # ------------------------------------------------------------- initiator
    async def connect(self, addr, server_key: PublicKey, *, client_key: PrivateKey | None = None,
                      forward_secrecy: bool = True, aead: AEADId = AEADId.AES256_GCM,
                      timeout: float = 5.0, retransmit: float = 1.0,
                      keepalive: float | None = None) -> Peer:
        """addr may be a host name or any address form; it is resolved once.
        keepalive: send an empty packet after `keepalive` seconds of silence (WireGuard's
        persistent keepalive), so the responder keeps the session, and this side notices
        (on_peer_expired) when the responder stops answering."""
        addr = await self._resolve(addr)
        hs = Initiator(server_key, aead=aead, forward_secrecy=forward_secrecy, client_key=client_key)
        local_idx = self._new_idx()
        hs_id = os.urandom(4)
        # The responder never sends more than it received. msg2 can exceed msg1 for some
        # suites (X-Wing + HQC with client auth), so pad the 0-RTT payload; the responder
        # reads only the first 4 bytes (our index).
        kem = KEMS[server_key.kem_id]
        msg2_len = (1 + (kem.ct_len if forward_secrecy else SERVER_RANDOM_LEN)
                    + (kem.ct_len if client_key else 0) + 4 + 16)
        msg1_len = (4 + KID_LEN + kem.ct_len + (kem.pk_len if forward_secrecy else 0)
                    + (KID_LEN if client_key else 0) + 4 + 16)
        payload = local_idx.to_bytes(4, "big") + bytes(max(0, msg2_len - msg1_len))
        req = _OutgoingRequest(server_key, hs_id, hs.start(payload), self.mtu)
        fut = asyncio.get_running_loop().create_future()
        resend = asyncio.Event()
        pending: dict[str, Any] = {"hs": hs, "fut": fut, "idx": local_idx, "addr": addr, "req": req,
                                   "resend": resend, "reject": None}
        self._pending[hs_id] = pending
        deadline = time.monotonic() + timeout
        try:
            while True:
                resend.clear()
                for f in req.packets():
                    self._send(f, addr)
                left = deadline - time.monotonic()
                if left <= 0:
                    # A Reject is unauthenticated, so it is only reported once no real
                    # response arrived in time.
                    if pending["reject"] is not None:
                        raise pending["reject"]
                    raise asyncio.TimeoutError("handshake timed out")
                waiter = asyncio.ensure_future(resend.wait())
                done, _ = await asyncio.wait({fut, waiter}, timeout=min(retransmit, left),
                                             return_when=asyncio.FIRST_COMPLETED)
                waiter.cancel()
                if fut.done():
                    peer = fut.result()
                    # An empty keepalive confirms the session to the responder (it keeps
                    # unconfirmed sessions only briefly) and proves the client key; it is
                    # resent until the responder answers.
                    peer.send(b"")
                    self._spawn(self._initiator_upkeep(peer, keepalive, retransmit))
                    return peer
        finally:
            self._pending.pop(hs_id, None)

    async def _resolve(self, addr):
        get_info = getattr(self.transport, "get_extra_info", None)
        sock = get_info("socket") if get_info else None
        family = getattr(sock, "family", 0)
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(addr[0], addr[1], family=family, type=socket.SOCK_DGRAM)
        except socket.gaierror:
            infos = await loop.getaddrinfo(addr[0], addr[1], type=socket.SOCK_DGRAM)
        return infos[0][4]

    async def _initiator_upkeep(self, peer: Peer, keepalive: float | None, retransmit: float) -> None:
        """Resend the confirming keepalive until the responder answers, then (with
        `keepalive`) keep the session alive and notice when the responder stops answering."""
        tick = min(retransmit / 4, keepalive) if keepalive else retransmit / 4
        resends = 0
        while not peer.closed:
            await asyncio.sleep(tick)
            if peer.closed:
                return
            now = time.monotonic()
            if not peer.rx_packets and resends < CONFIRM_RETRIES and now - peer.last_tx >= retransmit / 2:
                peer.send(b"")  # the confirming keepalive may have been lost
                resends += 1
                continue
            if not keepalive:
                if peer.rx_packets or resends >= CONFIRM_RETRIES:
                    return
                continue
            if now - peer.last_rx > max(3 * keepalive, 2 * PASSIVE_KEEPALIVE):
                self._expire(peer)  # the responder stopped answering: tell the application
                return
            if now - peer.last_tx >= keepalive:
                peer.send(b"")

    def _passive_keepalive(self, peer: Peer, immediate: bool) -> None:
        """Answer received traffic with an empty packet when we stay silent, so the other side
        knows the session is alive (WireGuard's passive keepalive)."""
        if peer.closed or peer._passive is not None:
            return

        def fire() -> None:
            peer._passive = None
            if not peer.closed and peer.last_tx < peer.last_rx:
                peer.send(b"")
        if immediate:
            fire()
            return
        try:
            peer._passive = asyncio.get_running_loop().call_later(PASSIVE_KEEPALIVE, fire)
        except RuntimeError:
            pass  # no running loop (endpoint driven by hand in tests)

    # ------------------------------------------------------------- receive path
    def datagram_received(self, data: bytes, addr) -> None:
        if not data:
            return
        kind = data[0]
        try:
            self._maybe_sweep()
            if kind == T_DATA:
                self._on_data(data, addr)
            elif kind == T_HS1 and len(data) >= HS1_HDR:
                self._on_request_fragment(data, addr)
            elif kind == T_HS2 and len(data) >= FRAG_HDR:
                self._on_response_fragment(data, addr)
            elif kind == T_COOKIE and len(data) == COOKIE_PKT:
                self._on_cookie(data, addr)
        # never let a bad packet (or a bug in an on_data / on_peer callback) kill the endpoint,
        # but do not hide it either
        except Exception as e:
            self.stats["errors"] += 1
            metrics.emit("udp.error", transport="udp", reason=type(e).__name__)
            _log.debug("UDP packet from %s raised", addr, exc_info=True)

    def _on_data(self, pkt: bytes, addr) -> None:
        if len(pkt) < DATA_HDR + 18:
            return
        peer = self.peers.get(int.from_bytes(pkt[1:5], "big"))
        if peer is None or peer.closed:
            return
        try:
            data = peer.opener.open(pkt)
        except PQCError:
            peer.dropped += 1
            metrics.emit("udp.decrypt_fail", transport="udp")
            return
        peer.rx_packets += 1
        peer.last_rx = time.monotonic()
        if not _same_addr(addr, peer.addr):
            peer.addr = addr  # authenticated roaming
        if peer.responder and peer.local_idx in self._live_peers:
            self._live_peers.move_to_end(peer.local_idx)
        if not peer.established:
            peer.established = True
            if peer.responder:
                self._confirm(peer)
                peer.send(b"")  # tell the initiator its session is confirmed
            self._supersede_older(peer)
        if not peer.announced:
            self._announce(peer)  # first authenticated packet confirms the client
        if not data:
            # keepalive: a responder answers if it has been silent for a while
            if peer.responder and time.monotonic() - peer.last_tx >= PASSIVE_KEEPALIVE:
                self._passive_keepalive(peer, immediate=True)
            return
        self._passive_keepalive(peer, immediate=False)
        if self.on_data:
            self.on_data(peer, data)
        else:
            try:
                self._queue.put_nowait((peer, data))
            except asyncio.QueueFull:
                peer.dropped += 1

    # ---- DoS helpers
    def _under_load(self) -> bool:
        if self.always_require_cookie:
            return True
        now = time.monotonic()
        if now - self._window_start >= 1.0:
            self._window_start, self._window_count = now, 0
        self._expire_frags(now)
        # many partial handshakes also count: spoofed fragment floods then need cookies
        return self._window_count >= self.handshake_rate or len(self._frags) >= FRAG_LOAD

    def _cookie_for(self, addr, secret: bytes) -> bytes:
        return _mac(secret, _addr_bytes(addr))

    def _rotate_cookies(self) -> None:
        """Time-based: a cookie is valid for at most 2 * COOKIE_ROTATE seconds, however long
        the server was idle before."""
        now = time.monotonic()
        elapsed = now - self._cookie_rotated
        if elapsed > 2 * COOKIE_ROTATE:
            self._cookie_secrets = [os.urandom(32), os.urandom(32)]
            self._cookie_rotated = now
        elif elapsed > COOKIE_ROTATE:
            self._cookie_secrets = [os.urandom(32), self._cookie_secrets[0]]
            self._cookie_rotated = now

    def _on_request_fragment(self, data: bytes, addr) -> None:
        if not self._srv:
            return
        head, m1, m2, chunk = data[:FRAG_HDR], data[FRAG_HDR:FRAG_HDR + MAC_LEN], \
            data[FRAG_HDR + MAC_LEN:HS1_HDR], data[HS1_HDR:]
        srv = next((s for s in self._srv if hmac.compare_digest(_mac(s[0], head + chunk), m1)), None)
        if srv is None:
            self.stats["bad_mac1"] += 1
            metrics.emit("udp.bad_mac1", transport="udp")
            return
        hs_id = head[1:5]
        self._rotate_cookies()
        verified = m2 != _ZERO_MAC and any(
            hmac.compare_digest(_mac(self._cookie_for(addr, s), head + chunk + m1), m2)
            for s in self._cookie_secrets)
        src = _src_key(addr)
        # Quotas of an unverified source can be used up by anyone spoofing its address. When
        # they run out (or the server is under load), ask for a cookie instead of dropping:
        # the real owner of the address proves it and then uses the verified budget.
        over = (self._frags_per_src.get(src, 0) >= MAX_FRAGS_PER_SOURCE
                or not self._bucket.peek(src)
                or self._pending_per_src.get(src, 0) >= MAX_PENDING_PER_SOURCE)
        if not verified and (over or self._under_load()):
            # never answer with more bytes than the request carried (anti-amplification)
            if len(data) >= COOKIE_PKT and self._cookie_bucket.allow("*"):
                nonce = os.urandom(12)
                hdr = bytes([T_COOKIE]) + hs_id
                sealed = srv[1].encrypt(nonce, self._cookie_for(addr, self._cookie_secrets[0]), hdr + m1)
                self._send(hdr + nonce + sealed, addr)
                self.stats["cookie_sent"] += 1
                metrics.emit("udp.cookie_sent", transport="udp")
            return
        self._add_fragment(T_HS1, head, chunk, addr, verified)

    def _on_response_fragment(self, data: bytes, addr) -> None:
        p = self._pending.get(data[1:5])
        if p is None or not _same_addr(addr, p["addr"]):
            return
        self._add_fragment(T_HS2, data[:FRAG_HDR], data[FRAG_HDR:], addr)

    def _on_cookie(self, data: bytes, addr) -> None:
        p = self._pending.get(data[1:5])
        if p is None or not _same_addr(addr, p["addr"]) or p["fut"].done():
            return
        if p["req"].take_cookie(data):
            p["resend"].set()

    def _drop_frag(self, key) -> None:
        entry = self._frags.pop(key, None)
        if entry is not None:
            n = self._frags_per_src[entry["src"]] - 1
            if n:
                self._frags_per_src[entry["src"]] = n
            else:
                del self._frags_per_src[entry["src"]]

    def _expire_frags(self, now: float) -> None:
        while self._frags:  # by age, oldest first
            oldest = next(iter(self._frags))
            if now - self._frags[oldest]["t"] < FRAG_TIMEOUT:
                break
            self._drop_frag(oldest)

    def _add_fragment(self, kind: int, head: bytes, chunk: bytes, addr, verified: bool = False) -> None:
        hs_id, idx, total = head[1:5], head[5], head[6]
        if total == 0 or idx >= total or total > 16:
            return
        if len(chunk) > MAX_DATAGRAM - (HS1_HDR if kind == T_HS1 else FRAG_HDR):
            return
        now = time.monotonic()
        self._expire_frags(now)
        key = (addr, kind, hs_id)
        entry = self._frags.get(key)
        if entry is None:
            # verified sources are counted per exact address, apart from unverified ones
            src = f"v|{addr[0]}|{addr[1]}" if verified else _src_key(addr)
            if self._frags_per_src.get(src, 0) >= MAX_FRAGS_PER_SOURCE:
                return
            if len(self._frags) >= MAX_FRAG_ENTRIES:
                self._drop_frag(next(iter(self._frags)))  # evict the oldest, never refuse
            entry = self._frags[key] = {"t": now, "total": total, "parts": {}, "size": 0, "src": src}
            self._frags_per_src[src] = self._frags_per_src.get(src, 0) + 1
        elif entry["total"] != total:
            self._drop_frag(key)  # conflicting fragments: start over on the next retransmit
            return
        if idx in entry["parts"]:
            return  # keep the first copy
        entry["size"] += len(chunk)
        if entry["size"] > MAX_HS_MSG:
            self._drop_frag(key)
            return
        entry["parts"][idx] = chunk
        if len(entry["parts"]) < total:
            return
        self._drop_frag(key)
        msg = b"".join(entry["parts"][i] for i in range(total))
        if kind == T_HS1:
            self._respond(msg, hs_id, addr, verified)
        else:
            self._complete(msg, hs_id, addr)

    def _respond(self, msg1: bytes, hs_id: bytes, addr, verified: bool = False) -> None:
        bucket, key = (self._vbucket, f"{addr[0]}|{addr[1]}") if verified else (self._bucket, _src_key(addr))
        if not bucket.allow(key):
            self.stats["rate_limited"] += 1
            metrics.emit("udp.rate_limited", transport="udp")
            return
        now = time.monotonic()
        while self._resp_cache:
            oldest = next(iter(self._resp_cache))
            if now - self._resp_cache[oldest][0] < RESP_CACHE_TTL and len(self._resp_cache) <= MAX_RESP_CACHE:
                break
            del self._resp_cache[oldest]
        digest = sha256(msg1)
        cached = self._resp_cache.get((addr, hs_id))
        if cached is not None:
            if hmac.compare_digest(cached[1], digest):
                for f in cached[2]:  # retransmitted msg1: same reply, no new decapsulation
                    self._send(f, addr)
            return
        self._window_count += 1
        if self.server_keys is None:
            return
        if self._peers_per_src.get(_src_key(addr), 0) >= self.max_peers_per_source:
            self.stats["rate_limited"] += 1
            metrics.emit("udp.peers_full", transport="udp")
            return
        if len(self._pending_peers) + len(self._live_peers) >= self.max_peers:
            if self._pending_peers:  # evict the oldest unconfirmed session, never a live one
                self._expire(next(iter(self._pending_peers.values())))
            else:
                self.stats["rate_limited"] += 1
                metrics.emit("udp.peers_full", transport="udp")
                return
        r = Responder(self.server_keys, client_keys=self.client_keys,
                      require_client_auth=self.require_client_auth,
                      require_forward_secrecy=self.require_fs)
        try:
            req = r.read(msg1)
        except VersionError as e:
            metrics.emit("handshake.reject", transport="udp", reason="version")
            for f in _fragment(T_HS2, hs_id, e.reject, self.mtu, FRAG_HDR):
                self._send(f, addr)  # 1 small packet, smaller than the request
            return
        except PQCError:
            return
        if len(req.payload) < 4:
            return
        remote_idx = int.from_bytes(req.payload[:4], "big")
        local_idx = self._new_idx()
        peer = Peer(self, addr, local_idx, remote_idx, r.session(), self.pad_to)
        msg2 = r.write(local_idx.to_bytes(4, "big"))
        if len(msg2) > len(msg1):
            # anti-amplification: the client did not pad msg1 enough for this suite
            metrics.emit("udp.reply_too_large", transport="udp")
            return
        frags = _fragment(T_HS2, hs_id, msg2, self.mtu, FRAG_HDR)
        self._resp_cache[(addr, hs_id)] = (now, digest, frags)
        self.peers[local_idx] = peer
        peer.verified = verified
        self._pending_peers[local_idx] = peer
        self._pending_per_src[peer.src] = self._pending_per_src.get(peer.src, 0) + 1
        self._peers_per_src[peer.src] = self._peers_per_src.get(peer.src, 0) + 1
        self.stats["handshakes"] += 1
        metrics.emit("handshake.ok", transport="udp", suite=peer.session.suite.id,
                     mutual=bool(peer.session.claimed_peer_kid))
        for f in frags:
            self._send(f, addr)
        # With client auth, msg1 only *claims* an identity: report the peer once its first
        # data packet authenticates (see _on_data), not now.
        if peer.session.peer_confirmed:
            self._announce(peer)

    def _announce(self, peer: Peer) -> None:
        peer.announced = True
        if self.on_peer:
            self.on_peer(peer)

    def _supersede_older(self, peer: Peer) -> None:
        """A client key confirmed a new session: its older responder sessions get erased
        after rekey_grace (late packets still arrive meanwhile)."""
        kid = peer.peer_kid
        if kid is None or peer.session.is_initiator:
            return
        until = time.monotonic() + self.rekey_grace
        for other in self.peers.values():
            if (other is not peer and not other.closed and other.expires_at is None
                    and not other.session.is_initiator and other.peer_kid == kid
                    and other.created <= peer.created):
                other.expires_at = until
                self._superseded.append(other)

    def _maybe_sweep(self) -> None:
        now = time.monotonic()
        if now >= self._next_sweep:
            self._next_sweep = now + 1.0
            self._sweep(now)

    def _sweep(self, now: float) -> None:
        """O(expired): responder peers are kept in expiry order."""
        self._rotate_cookies()
        self._expire_frags(now)
        while self._pending_peers:
            peer = next(iter(self._pending_peers.values()))
            if now - peer.created <= self.pending_timeout:
                break
            self._expire(peer)
        while self._live_peers:
            peer = next(iter(self._live_peers.values()))
            if now - peer.last_rx <= self.idle_timeout:
                break
            self._expire(peer)
        keep = []
        for peer in self._superseded:
            if peer.closed:
                continue
            if now >= (peer.expires_at or 0):
                self._expire(peer)
            else:
                keep.append(peer)
        self._superseded = keep

    def _expire(self, peer: Peer) -> None:
        self.remove_peer(peer)
        self.stats["peers_expired"] += 1
        if self.on_peer_expired:
            self.on_peer_expired(peer)

    def _confirm(self, peer: Peer) -> None:
        if self._pending_peers.pop(peer.local_idx, None) is not None:
            self._dec_pending(peer.src)
        self._live_peers[peer.local_idx] = peer

    def _dec_pending(self, src: str) -> None:
        n = self._pending_per_src.get(src, 0) - 1
        if n > 0:
            self._pending_per_src[src] = n
        else:
            self._pending_per_src.pop(src, None)

    def _complete(self, msg2: bytes, hs_id: bytes, addr) -> None:
        p = self._pending.get(hs_id)
        if p is None or p["fut"].done() or not _same_addr(addr, p["addr"]):
            return
        try:
            session, payload = p["hs"].finish(msg2)
        except VersionError as e:
            p["reject"] = e  # unauthenticated: reported only if nothing better arrives
            return
        except PQCError:
            # Anyone who sees hs_id can send a bogus response: ignore it and keep waiting
            # (finish() left the initiator unchanged).
            self.stats["bad_response"] += 1
            metrics.emit("udp.bad_response", transport="udp")
            return
        if len(payload) < 4:
            return
        peer = Peer(self, addr, p["idx"], int.from_bytes(payload[:4], "big"), session, self.pad_to)
        peer.announced = True  # initiator side: on_peer is for incoming peers only
        self.peers[p["idx"]] = peer
        p["fut"].set_result(peer)

    async def recv(self) -> tuple[Peer, bytes]:
        return await self._queue.get()

    def remove_peer(self, peer: Peer) -> None:
        """Forget the peer and drop its session keys."""
        if self.peers.get(peer.local_idx) is peer:
            del self.peers[peer.local_idx]
        if self._pending_peers.get(peer.local_idx) is peer:
            del self._pending_peers[peer.local_idx]
            self._dec_pending(peer.src)
        if self._live_peers.get(peer.local_idx) is peer:
            del self._live_peers[peer.local_idx]
        if peer.responder and not peer.closed:
            n = self._peers_per_src.get(peer.src, 0) - 1
            if n > 0:
                self._peers_per_src[peer.src] = n
            else:
                self._peers_per_src.pop(peer.src, None)
        if peer._passive is not None:
            peer._passive.cancel()
            peer._passive = None
        peer.close()
