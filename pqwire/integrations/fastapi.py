"""FastAPI / Starlette (any ASGI app) integration.

    from fastapi import FastAPI, Request
    from pqwire import PrivateKey
    from pqwire.http import HTTPServerCrypto
    from pqwire.integrations.fastapi import PQCMiddleware, pqc_context

    app = FastAPI()
    crypto = HTTPServerCrypto(PrivateKey.load_or_create("server.key"))
    app.add_middleware(PQCMiddleware, crypto=crypto)

    @app.post("/echo")
    async def echo(data: dict, request: Request):
        return {"you_sent": data, "client": pqc_context(request).client_id}

Endpoints are written as usual: the middleware decrypts the body before
FastAPI parses it and encrypts the body FastAPI returns.

What is protected: request/response bodies, their content types, sealed
headers (Authorization, Cookie, X-API-Key, Set-Cookie by default), and the
binding of each body to method + path + query (+ status for responses).
Optional padding hides exact sizes.
What is NOT hidden: the URL, other headers, status code. Keep TLS in front
(ideally hybrid X25519MLKEM768 TLS, see deploy/); this layer adds
post-quantum protection for the payload even when the TLS terminator is
classical-only or untrusted (CDN, LB).

Notes
* Ordinary responses are buffered and sealed as one message. Streaming
  responses (StreamingResponse, SSE, file downloads) are detected
  automatically and sent as encrypted chunks, never buffered whole.
* WebSockets: clients that offer the "pqch.v1" subprotocol get an encrypted
  channel (hybrid handshake in the first messages, then stream records);
  endpoint code is unchanged. Others are refused when require=True.
* Do not add GZipMiddleware *inside* this one; use crypto compression via
  the client's `compress=True` (applied only when it shrinks the payload).
* Behind a proxy that rewrites paths, pass target_fn to rebuild the
  client-visible path+query, or the AAD check will fail.
"""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, Iterable

from .._util import DecryptError, HandshakeError, PQCError, ReplayError
from .. import metrics
from ..handshake import Responder, VersionError
from ._ws_common import SUBPROTOCOL, pack, unpack, ws_binding
from ..session import Session
from ..http import (is_exempt, normalize_authority, CONTENT_TYPE, HDR_ERROR, HDR_MSG, HDR_TICKET, HTTPServerCrypto, RequestContext,
                    TicketError)

Scope = dict
Receive = Callable[[], Awaitable[dict]]
Send = Callable[[dict], Awaitable[None]]

_STRIP_REQ = {b"content-type", b"content-length", b"transfer-encoding",
              HDR_TICKET.encode(), HDR_MSG.encode()}
_STRIP_RESP = {b"content-type", b"content-length", b"content-encoding", b"transfer-encoding"}


def pqc_context(request) -> RequestContext | Session | None:
    """The authenticated PQC context of a request or WebSocket (None when it was not
    PQC-protected). Both kinds have `client_id`; on a WebSocket it is set once the client's
    first message has authenticated."""
    return getattr(request.state, "pqc", None)


def _fold(name: bytes) -> bytes:
    return name.lower().replace(b"_", b"-")


def _default_authority(scope: Scope) -> str:
    """The Host the client addressed (proxies must pass it through, e.g. nginx
    `proxy_set_header Host $http_host`)."""
    for k, v in scope.get("headers", ()):
        if k == b"host":
            return v.decode("latin-1")
    server = scope.get("server")
    return f"{server[0]}:{server[1]}" if server else ""


def _default_target(scope: Scope) -> str:
    raw = scope.get("raw_path") or scope["path"].encode("utf-8")
    qs = scope.get("query_string") or b""
    return (raw + (b"?" + qs if qs else b"")).decode("utf-8", "surrogateescape")


class _TooLarge(Exception):
    pass


async def _read_body(receive: Receive, limit: int) -> bytes:
    chunks, size, more = [], 0, True
    while more:
        msg = await receive()
        if msg["type"] == "http.disconnect":
            raise _TooLarge("client disconnected")
        chunk = msg.get("body", b"")
        size += len(chunk)
        if size > limit:
            raise _TooLarge("body too large")
        chunks.append(chunk)
        more = msg.get("more_body", False)
    return b"".join(chunks)


async def _respond(send: Send, status: int, body: bytes, ctype: bytes, extra=()) -> None:
    headers = [(b"content-type", ctype), (b"content-length", str(len(body)).encode()), *extra]
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


async def _error(send: Send, status: int, code: str, detail: str) -> None:
    await _respond(send, status, json.dumps({"error": code, "detail": detail}).encode(),
                   b"application/json", [(HDR_ERROR.encode(), code.encode())])


class PQCMiddleware:
    def __init__(self, app, crypto: HTTPServerCrypto, *, prefix: str = "/pqc", require: bool = True,
                 exempt_paths: tuple[str, ...] = ("/docs", "/redoc", "/openapi.json"),
                 max_request: int | None = None, max_response: int = 64 * 1024 * 1024,
                 target_fn: Callable[[Scope], str] = _default_target,
                 authority_fn: Callable[[Scope], str] = _default_authority,
                 require_authority: bool = True,
                 allowed_authorities: Iterable[str] | None = None):
        """allowed_authorities: the host[:port] names this service answers to. Requests bound
        to any other authority are refused (421), so a request captured at another service
        that shares ticket keys cannot be replayed here with its Host kept."""
        self.app = app
        self.crypto = crypto
        self.keys_path = prefix.rstrip("/") + "/keys"
        self.hs_path = prefix.rstrip("/") + "/handshake"
        self.require = require
        self.exempt = exempt_paths
        self.max_request = max_request or crypto.max_body + 64 * 1024
        self.max_response = max_response
        self.target_fn = target_fn
        self.authority_fn = authority_fn
        self.require_authority = require_authority
        self.allowed_authorities = (None if allowed_authorities is None
                                    else {normalize_authority(a) for a in allowed_authorities})
        self._protected = {h.encode("latin-1") for h in crypto.protected_request_headers}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            return await self._websocket(scope, receive, send)
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        path, method = scope["path"], scope["method"]
        if path == self.keys_path and method == "GET":
            doc: dict[str, Any] = {"keys": self.crypto.public_keys()}
            if self.crypto.manifest:
                from .._util import b64e
                doc["manifest"] = b64e(self.crypto.manifest)
            body = json.dumps(doc).encode()
            return await _respond(send, 200, body, b"application/json",
                                  [(b"cache-control", b"public, max-age=3600")])
        if path == self.hs_path:
            if method != "POST":
                return await _error(send, 405, "method", "POST the handshake message")
            try:
                msg1 = await _read_body(receive, 16 * 1024)
                msg2 = self.crypto.handshake(msg1)
            except VersionError as e:
                return await _respond(send, 400, e.reject, b"application/pqc-reject",
                                      [(HDR_ERROR.encode(), b"version")])
            except (_TooLarge, HandshakeError, PQCError) as e:
                return await _error(send, 400, "handshake", str(e))
            return await _respond(send, 200, msg2, b"application/octet-stream",
                                  [(b"cache-control", b"no-store")])

        headers = {k.lower(): v for k, v in scope["headers"]}
        ticket = headers.get(HDR_TICKET.encode())
        if ticket is None:
            if self.require and not is_exempt(path, self.exempt):
                return await _error(send, 401, "handshake-required", "PQC session required")
            return await self.app(scope, receive, send)

        pqc_msg = headers.get(HDR_MSG.encode(), b"").decode("latin-1")
        authority = self.authority_fn(scope)
        if self.allowed_authorities is not None and normalize_authority(authority) not in self.allowed_authorities:
            return await _error(send, 421, "authority", "request is not for this service")
        try:
            # Check the session before reading the body, so requests without a valid
            # ticket cannot make the server buffer up to max_request bytes.
            self.crypto.precheck_request(ticket=ticket.decode("latin-1"), msg=pqc_msg)
            try:
                declared = int(headers.get(b"content-length", b"0"))
            except ValueError:
                declared = 0
            if declared > self.max_request:
                raise _TooLarge("body too large")
            wire = await _read_body(receive, self.max_request)
            ctx, inner = self.crypto.open_request(
                ticket=ticket.decode("latin-1"), msg=pqc_msg,
                method=method, target=self.target_fn(scope), body=wire,
                authority=authority, require_authority=self.require_authority)
        except _TooLarge as e:
            return await _error(send, 413, "too-large", str(e))
        except TicketError as e:
            return await _error(send, 401, "ticket", str(e))
        except ReplayError as e:
            return await _error(send, 400, "replay", str(e))
        except (DecryptError, PQCError) as e:
            return await _error(send, 400, "decrypt", str(e))

        sealed = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in inner.headers]
        # Clear headers are not authenticated: drop clear copies of anything sealed and of
        # every protected name (credentials, method overrides) even if the client sealed none.
        drop = _STRIP_REQ | {k.lower() for k, _ in sealed} | self._protected
        # compare with "_" folded to "-": CGI-style frameworks (Django) map both to one name
        new_headers = [(k, v) for k, v in scope["headers"] if _fold(k) not in drop]
        new_headers += sealed  # sealed values win over any clear copy
        plain = inner.body
        if inner.content_type:
            new_headers.append((b"content-type", inner.content_type.encode("latin-1")))
        new_headers.append((b"content-length", str(len(plain)).encode()))
        state = dict(scope.get("state") or {})
        state["pqc"] = ctx
        # Responses must go through inner_send to be sealed: hide ASGI extensions that let
        # the app send a file or raw bytes past it.
        extensions = {k: v for k, v in (scope.get("extensions") or {}).items()
                      if k not in ("http.response.pathsend", "http.response.zerocopysend",
                                   "http.response.trailers", "http.response.push")}
        inner_scope = {**scope, "headers": new_headers, "state": state, "extensions": extensions}

        delivered = False

        async def inner_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": plain, "more_body": False}
            return await receive()

        start: dict | None = None
        chunks: list[bytes] = []
        size = 0
        stream = None  # ResponseStreamSealer once streaming mode starts

        async def inner_send(message):
            nonlocal start, size, stream
            if message["type"] == "http.response.start":
                start = message
                return
            if message["type"] != "http.response.body":
                if message["type"].startswith("http.response."):
                    raise PQCError(f"unsupported ASGI message {message['type']!r} on a PQC request")
                return await send(message)
            chunk = message.get("body", b"")
            more = message.get("more_body", False)
            if stream is None and more and not chunks:
                if method != "HEAD" and start["status"] not in (204, 304) and start["status"] >= 200:
                    stream = await self._start_stream(send, ctx, start)
            if stream is not None:
                frame = stream.chunk(chunk, compress=ctx.compress)
                if not more:
                    frame += stream.end()
                if frame:
                    await send({"type": "http.response.body", "body": frame, "more_body": more})
                return
            size += len(chunk)
            if size > self.max_response:
                raise PQCError("response too large to encrypt; use a streaming response")
            chunks.append(chunk)
            if not more:
                await self._send_sealed(send, ctx, method, start, b"".join(chunks))

        await self.app(inner_scope, inner_receive, inner_send)

    async def _websocket(self, scope: Scope, receive: Receive, send: Send) -> None:
        offered = list(scope.get("subprotocols") or [])
        if SUBPROTOCOL not in offered:
            if self.require and not is_exempt(scope["path"], self.exempt):
                await receive()  # websocket.connect
                await send({"type": "websocket.close", "code": 1008, "reason": "PQC required"})
                metrics.emit("ws.fail", reason="no-pqc-subprotocol")
                return
            return await self.app(scope, receive, send)

        # clear credentials on the upgrade request are not authenticated: drop them
        ws_headers = [(k, v) for k, v in scope.get("headers", ()) if _fold(k) not in self._protected]
        inner_scope = {**scope, "subprotocols": [p for p in offered if p != SUBPROTOCOL],
                       "headers": ws_headers}
        st: dict = {"sealer": None, "opener": None, "dead": False}

        async def handshake(app_subprotocol: str | None) -> None:
            msg = await receive()
            if msg["type"] != "websocket.receive" or not msg.get("bytes"):
                raise HandshakeError("expected binary handshake message")
            r = Responder(self.crypto.keys, client_keys=self.crypto.client_keys,
                          require_client_auth=self.crypto.require_client_auth,
                          require_forward_secrecy=self.crypto.require_fs)
            try:
                req = r.read(msg["bytes"])
            except VersionError as e:
                await send({"type": "websocket.send", "bytes": e.reject})
                raise
            # The client binds the URL it connected to (0-RTT data, inside msg1's AEAD and
            # transcript): a rewritten path, query or Host is refused.
            expected = ws_binding(self.target_fn(scope), self.authority_fn(scope))
            if req.payload != expected and (self.require_authority or req.payload):
                raise HandshakeError("WebSocket handshake not bound to this URL")
            if (self.allowed_authorities is not None
                    and normalize_authority(self.authority_fn(scope)) not in self.allowed_authorities):
                raise HandshakeError("WebSocket request is not for this service")
            session = r.session()
            await send({"type": "websocket.send", "bytes": r.write((app_subprotocol or "").encode())})
            st["sealer"], st["opener"] = session.stream()
            st["ctx"] = session
            state = dict(scope.get("state") or {})
            state["pqc"] = session
            inner_scope["state"] = state
            metrics.emit("ws.open", mutual=bool(session.claimed_peer_kid))

        async def inner_receive():
            if st["dead"]:
                return {"type": "websocket.disconnect", "code": 1008}
            msg = await receive()
            if msg["type"] == "websocket.disconnect" and st["opener"] is not None and not st["opener"].closed:
                # no authenticated close record: the connection was cut or the close forged
                return {**msg, "code": 1006}
            if msg["type"] != "websocket.receive" or st["opener"] is None:
                return msg
            try:
                if msg.get("bytes") is None:
                    raise DecryptError("text frame in encrypted mode")
                plain = st["opener"].open(msg["bytes"])
                if st["opener"].closed:
                    return {"type": "websocket.disconnect", "code": 1000}
                data = unpack(plain)
            except (PQCError, ValueError) as e:
                metrics.emit("ws.fail", reason="decrypt" if isinstance(e, PQCError) else "bad-data")
                st["dead"] = True
                await send({"type": "websocket.close", "code": 1008, "reason": "PQC decrypt failed"})
                return {"type": "websocket.disconnect", "code": 1008}
            return ({"type": "websocket.receive", "text": data} if isinstance(data, str)
                    else {"type": "websocket.receive", "bytes": data})

        async def inner_send(msg):
            t = msg["type"]
            if t == "websocket.accept":
                await send({**msg, "subprotocol": SUBPROTOCOL})
                try:
                    await handshake(msg.get("subprotocol"))
                except (PQCError, ValueError):
                    metrics.emit("ws.fail", reason="handshake")
                    st["dead"] = True
                    await send({"type": "websocket.close", "code": 1008, "reason": "PQC handshake failed"})
                return
            if st["dead"]:
                return
            if t == "websocket.send" and st["sealer"] is not None:
                data = msg.get("text") if msg.get("text") is not None else msg.get("bytes", b"")
                return await send({"type": "websocket.send", "bytes": st["sealer"].seal(pack(data))})
            if t == "websocket.close" and st["sealer"] is not None and not st["sealer"].closed:
                await send({"type": "websocket.send", "bytes": st["sealer"].close()})
            return await send(msg)

        await self.app(inner_scope, inner_receive, inner_send)

    def _split_response_headers(self, hdrs):
        ctype = next((v.decode("latin-1") for k, v in hdrs if k.lower() == b"content-type"), None)
        names = {n.encode() for n in self.crypto.sealed_response_headers}
        sealed = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in hdrs if k.lower() in names]
        clear = [(k, v) for k, v in hdrs if k.lower() not in _STRIP_RESP and k.lower() not in names]
        return ctype, sealed, clear

    async def _start_stream(self, send: Send, ctx: RequestContext, start: dict):
        status = start["status"]
        ctype, sealed, clear = self._split_response_headers(start.get("headers", []))
        msg, sealer, first = self.crypto.stream_response(ctx, status, ctype, sealed)
        clear += [(HDR_MSG.encode(), msg.encode()), (b"content-type", CONTENT_TYPE.encode()),
                  (b"cache-control", b"no-transform"), (b"x-accel-buffering", b"no")]
        await send({"type": "http.response.start", "status": status, "headers": clear})
        await send({"type": "http.response.body", "body": first, "more_body": True})
        return sealer

    async def _send_sealed(self, send: Send, ctx: RequestContext, method: str, start: dict,
                           body: bytes) -> None:
        status = start["status"]
        ctype, sealed, out = self._split_response_headers(start.get("headers", []))
        header_only = method == "HEAD" or status in (204, 304) or status < 200
        msg, wire = self.crypto.seal_response(ctx, status, body, ctype, sealed, header_only=header_only)
        out.append((HDR_MSG.encode(), msg.encode()))
        if wire or not header_only:
            out.append((b"content-type", CONTENT_TYPE.encode()))
        if not header_only:
            out.append((b"content-length", str(len(wire)).encode()))
        await send({"type": "http.response.start", "status": status, "headers": out})
        await send({"type": "http.response.body", "body": b"" if header_only else wire})
