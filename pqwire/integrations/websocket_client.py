"""Encrypted WebSocket client (pairs with PQCMiddleware's WebSocket mode).

    from pqwire.integrations.websocket_client import connect
    async with await connect("wss://api.example.com/ws", server_key) as ws:
        await ws.send("hello")            # str or bytes
        reply = await ws.recv()

Uses the `websockets` package. For other libraries, call
SecureWebSocket.handshake(send_bytes, recv_bytes, server_key) with two coroutines.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable

from .._util import HandshakeError, PQCError
from ..handshake import Initiator
from ..keys import PrivateKey, PublicKey
from ..suites import AEADId
from ._ws_common import SUBPROTOCOL, pack, unpack, ws_binding


class SecureWebSocket:
    def __init__(self, send_bytes: Callable[[bytes], Awaitable[Any]], recv_bytes: Callable[[], Awaitable[Any]],
                 session: Any, subprotocol: str | None, raw: Any = None):
        self._send, self._recv, self.session, self.subprotocol, self.raw = send_bytes, recv_bytes, session, subprotocol, raw
        self.sealer, self.opener = session.stream()

    @classmethod
    async def handshake(cls, send_bytes, recv_bytes, server_key: PublicKey, *,
                        client_key: PrivateKey | None = None, forward_secrecy: bool = True,
                        aead: AEADId = AEADId.AES256_GCM, raw: Any = None,
                        binding: bytes = b"") -> "SecureWebSocket":
        """binding: ws_binding(path?query, host) of the URL; the server requires it."""
        hs = Initiator(server_key, client_key=client_key, forward_secrecy=forward_secrecy, aead=aead)
        await send_bytes(hs.start(binding))
        msg2 = await recv_bytes()
        if isinstance(msg2, str):
            raise HandshakeError("expected binary handshake response")
        session, payload = hs.finish(msg2)
        return cls(send_bytes, recv_bytes, session, payload.decode() or None, raw)

    async def send(self, data: str | bytes) -> None:
        await self._send(self.sealer.seal(pack(data)))

    async def recv(self) -> str | bytes:
        rec = await self._recv()
        if isinstance(rec, str):
            raise PQCError("unexpected text frame in encrypted mode")
        plain = self.opener.open(rec)
        if self.opener.closed:
            raise ConnectionError("peer closed the encrypted channel")
        return unpack(plain)

    async def close(self) -> None:
        if not self.sealer.closed:
            try:
                await self._send(self.sealer.close())
            except Exception:  # nosec B110 - connection may already be gone
                pass
        if self.raw is not None:
            await self.raw.close()

    async def __aenter__(self) -> "SecureWebSocket":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()


async def connect(url: str, server_key: PublicKey, *, client_key: PrivateKey | None = None,
                  subprotocols: list[str] | None = None, forward_secrecy: bool = True,
                  aead: AEADId = AEADId.AES256_GCM, **kw: Any) -> SecureWebSocket:
    import websockets

    offered: list[Any] = [SUBPROTOCOL, *(subprotocols or [])]
    ws = await websockets.connect(url, subprotocols=offered, **kw)
    if ws.subprotocol != SUBPROTOCOL:
        await ws.close()
        raise HandshakeError("server did not accept the pqch.v1 subprotocol")
    try:
        from urllib.parse import urlsplit
        u = urlsplit(url)
        target = (u.path or "/") + ("?" + u.query if u.query else "")
        authority = u.netloc.rsplit("@", 1)[-1]
        return await SecureWebSocket.handshake(ws.send, ws.recv, server_key, client_key=client_key,
                                               forward_secrecy=forward_secrecy, aead=aead, raw=ws,
                                               binding=ws_binding(target, authority))
    except BaseException:
        await ws.close()
        raise
