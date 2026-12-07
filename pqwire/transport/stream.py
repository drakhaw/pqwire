"""Encrypted message stream over any asyncio byte stream (TCP, Unix socket, TLS socket).

Framing: varint length || record. One send() = one message = one record,
so the API is message-oriented like a WebSocket.

    # server
    server = await serve(handle, "0.0.0.0", 9000, server_key=sk)
    async def handle(stream: SecureStream):
        async for msg in stream:
            await stream.send(b"echo: " + msg)

    # client
    stream = await connect("server", 9000, server_key=pk)
    await stream.send(b"hi"); print(await stream.recv()); await stream.close()

For other carriers (WebSocket, gRPC streams, serial links) use the same
pattern with Initiator/Responder + Session.stream() directly; they are sans-IO.
"""

from __future__ import annotations

import asyncio
from typing import Awaitable, Callable

from .. import metrics
from .._util import HandshakeError, PQCError, varint_encode
from ..handshake import Initiator, Responder, VersionError
from ..keys import KeyRing, PrivateKey, PublicKey
from ..session import Session
from ..suites import AEADId

MAX_HANDSHAKE = 16 * 1024
# Largest record accepted per message. Every connection may buffer one frame, so keep it
# modest on servers; raise it (on both ends) for bulk transfers.
DEFAULT_MAX_FRAME = 1024 * 1024 + 64
DEFAULT_IDLE_TIMEOUT = 300.0


async def read_frame(reader: asyncio.StreamReader, limit: int) -> bytes | None:
    n, shift = 0, 0
    for i in range(5):
        try:
            b = (await reader.readexactly(1))[0]
        except asyncio.IncompleteReadError:
            if i == 0:
                return None  # clean EOF between frames
            raise PQCError("truncated frame header")
        n |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            break
    else:
        raise PQCError("frame length too long")
    if n > limit:
        raise PQCError("frame too large")
    try:
        return await reader.readexactly(n)
    except asyncio.IncompleteReadError:
        raise PQCError("truncated frame")


def frame(data: bytes) -> bytes:
    return varint_encode(len(data)) + data


class SecureStream:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, session: Session,
                 max_frame: int = DEFAULT_MAX_FRAME, handshake_payload: bytes = b"",
                 idle_timeout: float | None = None, write_timeout: float | None = None,
                 first_record_timeout: float | None = None):
        """idle_timeout: recv() fails if no complete frame arrives within this many seconds
        (also bounds slow senders); None waits forever.
        write_timeout: send()/close() abort the connection if the peer does not read
        (default: idle_timeout).
        first_record_timeout: shorter limit for the first record while the client's claimed
        identity is not yet confirmed."""
        self.reader, self.writer, self.session = reader, writer, session
        self.sealer, self.opener = session.stream(max_plaintext=max_frame)
        self.max_frame = max_frame
        self.idle_timeout = idle_timeout
        self.write_timeout = write_timeout if write_timeout is not None else idle_timeout
        self.first_record_timeout = first_record_timeout
        self._handshake_payload = handshake_payload  # 0-RTT data from client (server side)
        self._send_lock = asyncio.Lock()

    @property
    def peer_kid(self) -> bytes | None:
        """Client key id, set only after the client's first record authenticates."""
        return self.session.peer_kid

    @property
    def handshake_payload(self) -> bytes:
        """0-RTT data from msg1 (server side). Replayable and not forward secret.

        With client auth it is released only after the client's first record has
        authenticated; before that it could come from anyone naming the client's key id.
        """
        if not self.session.peer_confirmed:
            raise PQCError("0-RTT payload not yet bound to an authenticated client; recv() first")
        return self._handshake_payload

    @property
    def peer(self):
        return self.writer.get_extra_info("peername")

    async def send(self, data: bytes, *, compress: bool = False) -> None:
        async with self._send_lock:
            self.writer.write(frame(self.sealer.seal(data, compress=compress)))
            await self._drain()

    async def _drain(self) -> None:
        try:
            await asyncio.wait_for(self.writer.drain(), self.write_timeout)
        except asyncio.TimeoutError:
            # the peer stopped reading: do not let it hold the connection and its buffers
            self.writer.transport.abort()
            raise PQCError("write timeout: peer is not reading") from None

    async def recv(self) -> bytes | None:
        """Next message, or None after the peer's authenticated close.
        Raises PQCError if the connection ends without one (truncation)."""
        if self.opener.closed:
            return None
        timeout = self.idle_timeout
        if self.first_record_timeout is not None and not self.session.peer_confirmed:
            timeout = min(timeout or self.first_record_timeout, self.first_record_timeout)
        try:
            rec = await asyncio.wait_for(read_frame(self.reader, self.max_frame), timeout)
        except asyncio.TimeoutError:
            raise PQCError("idle timeout: no complete frame received") from None
        if rec is None:
            raise PQCError("connection closed without authenticated close (possible truncation)")
        data = self.opener.open(rec)
        if self.opener.closed:
            return None
        return data

    def __aiter__(self):
        return self

    async def __anext__(self) -> bytes:
        msg = await self.recv()
        if msg is None:
            raise StopAsyncIteration
        return msg

    async def close(self) -> None:
        try:
            if not self.sealer.closed:
                async with self._send_lock:
                    self.writer.write(frame(self.sealer.close()))
                    await self._drain()
        finally:
            self.writer.close()
            try:
                await asyncio.wait_for(self.writer.wait_closed(), self.write_timeout)
            # peer may already have reset the socket
            except Exception:  # nosec B110
                pass


async def client_handshake(reader, writer, server_key: PublicKey, *, client_key: PrivateKey | None = None,
                           forward_secrecy: bool = True, aead: AEADId = AEADId.AES256_GCM,
                           payload: bytes = b"", max_frame: int = DEFAULT_MAX_FRAME) -> SecureStream:
    hs = Initiator(server_key, aead=aead, forward_secrecy=forward_secrecy, client_key=client_key)
    writer.write(frame(hs.start(payload)))
    await writer.drain()
    msg2 = await read_frame(reader, MAX_HANDSHAKE)
    if msg2 is None:
        raise HandshakeError("server closed during handshake")
    session, _ = hs.finish(msg2)
    return SecureStream(reader, writer, session, max_frame)


async def server_handshake(reader, writer, server_keys: PrivateKey | KeyRing, *,
                           client_keys: KeyRing | None = None, require_client_auth: bool = False,
                           require_forward_secrecy: bool = False,
                           max_frame: int = DEFAULT_MAX_FRAME,
                           idle_timeout: float | None = None,
                           first_record_timeout: float | None = None) -> SecureStream:
    msg1 = await read_frame(reader, MAX_HANDSHAKE)
    if msg1 is None:
        raise HandshakeError("client closed during handshake")
    r = Responder(server_keys, client_keys=client_keys, require_client_auth=require_client_auth,
                  require_forward_secrecy=require_forward_secrecy)
    try:
        req = r.read(msg1)
    except VersionError as e:
        metrics.emit("handshake.reject", transport="stream", reason=str(e))
        writer.write(frame(e.reject))  # tell the client what we support, then fail
        await writer.drain()
        raise
    session = r.session()
    metrics.emit("handshake.ok", transport="stream", suite=session.suite.id,
                 mutual=bool(session.claimed_peer_kid))
    writer.write(frame(r.write()))
    await writer.drain()
    return SecureStream(reader, writer, session, max_frame, handshake_payload=req.payload,
                        idle_timeout=idle_timeout, first_record_timeout=first_record_timeout)


async def connect(host: str, port: int, server_key: PublicKey, *, client_key: PrivateKey | None = None,
                  forward_secrecy: bool = True, aead: AEADId = AEADId.AES256_GCM,
                  timeout: float = 10.0, max_frame: int = DEFAULT_MAX_FRAME,
                  idle_timeout: float | None = None, **open_kwargs) -> SecureStream:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, **open_kwargs), timeout)
    try:
        stream = await asyncio.wait_for(
            client_handshake(reader, writer, server_key, client_key=client_key,
                             forward_secrecy=forward_secrecy, aead=aead, max_frame=max_frame), timeout)
        stream.idle_timeout = idle_timeout
        return stream
    except BaseException:
        writer.close()
        raise


async def serve(handler: Callable[[SecureStream], Awaitable[None]], host: str | None, port: int, *,
                server_key: PrivateKey | KeyRing, client_keys: KeyRing | None = None,
                require_client_auth: bool = False, require_forward_secrecy: bool = False,
                handshake_timeout: float = 10.0, idle_timeout: float | None = DEFAULT_IDLE_TIMEOUT,
                max_frame: int = DEFAULT_MAX_FRAME, max_connections: int = 1024,
                per_source_rate: float = 5.0, per_source_burst: float = 10.0,
                max_connections_per_source: int = 32, first_record_timeout: float = 10.0,
                **start_kwargs) -> asyncio.base_events.Server:
    """Limits: at most `max_connections` open connections in total and
    `max_connections_per_source` per source (IPv4 address / IPv6 /64; more are closed at
    once), new handshakes per source through a token bucket, `idle_timeout` seconds for each
    frame and for each write (a peer that stops reading is cut off), and, with client auth,
    `first_record_timeout` for the client to prove its claimed identity."""
    from .udp import _src_key, _TokenBucket  # same limiter as the UDP endpoint

    active = 0
    per_src: dict[str, int] = {}
    bucket = _TokenBucket(per_source_rate, per_source_burst)

    async def on_conn(reader, writer):
        nonlocal active
        peer = writer.get_extra_info("peername")
        src = _src_key(peer) if peer else ""
        if (active >= max_connections or per_src.get(src, 0) >= max_connections_per_source
                or (peer and not bucket.allow(src))):
            metrics.emit("stream.refused", transport="stream")
            writer.close()
            return
        active += 1
        per_src[src] = per_src.get(src, 0) + 1
        try:
            try:
                stream = await asyncio.wait_for(server_handshake(
                    reader, writer, server_key, client_keys=client_keys,
                    require_client_auth=require_client_auth,
                    require_forward_secrecy=require_forward_secrecy, max_frame=max_frame,
                    idle_timeout=idle_timeout,
                    first_record_timeout=first_record_timeout if require_client_auth else None),
                    handshake_timeout)
            except (PQCError, asyncio.TimeoutError, ConnectionError):
                writer.close()
                return
            try:
                await handler(stream)
            except PQCError:
                pass  # tampering / truncation / timeout ends this connection only
            finally:
                if not stream.writer.is_closing():
                    try:
                        await stream.close()
                    except (PQCError, OSError):
                        pass  # peer already gone (reset, broken pipe) or not reading
        finally:
            active -= 1
            n = per_src.get(src, 1) - 1
            if n > 0:
                per_src[src] = n
            else:
                per_src.pop(src, None)

    return await asyncio.start_server(on_conn, host, port, **start_kwargs)
