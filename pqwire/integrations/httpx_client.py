"""httpx client integration: transparent encryption for any httpx.Client/AsyncClient.

    from pqwire import PublicKey
    from pqwire.integrations.httpx_client import pqc_client

    server_key = PublicKey.from_text(open("server.key.pub").read())   # pin it
    with pqc_client("https://api.example.com", server_key) as client:
        r = client.post("/echo", json={"hello": "world"}, headers={"Authorization": "Bearer ..."})
        print(r.json())

* The handshake runs lazily on first use and again when the ticket expires.
* Authorization / Cookie / X-API-Key headers are sealed inside the encryption.
* Streaming responses decrypt incrementally: `with client.stream(...) as r: r.iter_bytes()`.
"""

from __future__ import annotations

import asyncio
import os
import threading
import warnings

import httpx

from .._util import DecryptError, HandshakeError
from ..handshake import parse_reject
from ..http import (FLAG_STREAM, HDR_ERROR, HDR_MSG, HTTPClientCrypto, InnerMessage, PQCServerError,
                    TicketError, split_sealed)
from ..keys import PrivateKey, PublicKey
from ..suites import AEADId

_RETRY_ERRORS = {"ticket", "handshake-required"}
_DROP_REQ = {"content-type", "content-length", "transfer-encoding"}
_DROP_RESP = {"content-type", "content-length", "content-encoding", "transfer-encoding", HDR_MSG}


class _Base:
    def __init__(self, crypto: HTTPClientCrypto, handshake_path: str = "/pqc/handshake"):
        self.crypto = crypto
        self.handshake_path = handshake_path

    def _hs_request(self, url: httpx.URL) -> httpx.Request:
        msg1 = self.crypto.handshake_request()
        return httpx.Request("POST", url.copy_with(path=self.handshake_path, query=None),
                             content=msg1, headers={"content-type": "application/octet-stream"})

    def _hs_finish(self, resp: httpx.Response) -> None:
        if resp.content[:1] == b"\x7f":
            raise parse_reject(resp.content)  # VersionError with the server's versions/suites
        if resp.status_code != 200:
            raise HandshakeError(f"handshake failed: HTTP {resp.status_code} {resp.content[:200]!r}")
        self.crypto.handshake_complete(resp.content)

    def _seal(self, request: httpx.Request, body: bytes, msg_id: bytes):
        target = request.url.raw_path.decode("ascii")
        clear, sealed = split_sealed(
            [(k, v) for k, v in request.headers.multi_items() if k.lower() not in _DROP_REQ],
            self.crypto.sealed_headers)
        hdrs, wire, pending = self.crypto.seal_request(
            request.method, target, body, request.headers.get("content-type"), sealed,
            authority=request.url.netloc.decode("ascii"), _msg_id=msg_id)
        return httpx.Request(request.method, request.url, headers=clear + list(hdrs.items()),
                             content=wire, extensions=request.extensions), pending

    @staticmethod
    def _should_retry(resp: httpx.Response) -> bool:
        return resp.status_code == 401 and resp.headers.get(HDR_ERROR) in _RETRY_ERRORS

    @staticmethod
    def _is_stream(resp: httpx.Response) -> bool:
        return HDR_MSG in resp.headers and bool(
            HTTPClientCrypto.response_flags(resp.headers[HDR_MSG]) & FLAG_STREAM)

    @staticmethod
    def _check_protected(resp: httpx.Response) -> None:
        if HDR_MSG not in resp.headers:
            if HDR_ERROR in resp.headers:
                # Middleware-level error. It is plaintext and unauthenticated, so it must
                # never reach the caller as if it were the application's response.
                raise PQCServerError(resp.status_code, resp.headers[HDR_ERROR], resp.content)
            raise DecryptError(f"unprotected response (HTTP {resp.status_code})")

    def _build(self, resp: httpx.Response, inner: InnerMessage, request: httpx.Request,
               **content) -> httpx.Response:
        # Clear response headers are not authenticated: drop clear copies of protected names
        # (Set-Cookie, Location) and of anything that also arrived sealed.
        drop = _DROP_RESP | self.crypto.protected_response_headers | {k.lower() for k, _ in inner.headers}
        headers = [(k, v) for k, v in resp.headers.multi_items() if k.lower() not in drop]
        headers += inner.headers
        if inner.content_type:
            headers.append(("content-type", inner.content_type))
        # Headers not listed here arrived in clear and are not authenticated.
        ext = {**resp.extensions, "pqc_authenticated_headers": [k.lower() for k, _ in inner.headers]
               + (["content-type"] if inner.content_type else [])}
        return httpx.Response(resp.status_code, headers=headers, request=request,
                              extensions=ext, **content)

    def _open(self, resp: httpx.Response, pending, request: httpx.Request) -> httpx.Response:
        self._check_protected(resp)
        inner = self.crypto.open_response(pending, resp.status_code, resp.headers[HDR_MSG], resp.content)
        return self._build(resp, inner, request, content=inner.body)


class _DecryptingStream(httpx.SyncByteStream):
    def __init__(self, raw_iter, opener, first_chunks, resp):
        self._raw, self._opener, self._first, self._resp = raw_iter, opener, first_chunks, resp

    def __iter__(self):
        yield from self._first
        for data in self._raw:
            yield from self._opener.feed(data)
        self._opener.finish()

    def close(self):
        self._resp.close()


class _AsyncDecryptingStream(httpx.AsyncByteStream):
    def __init__(self, raw_iter, opener, first_chunks, resp):
        self._raw, self._opener, self._first, self._resp = raw_iter, opener, first_chunks, resp

    async def __aiter__(self):
        for c in self._first:
            yield c
        async for data in self._raw:
            for c in self._opener.feed(data):
                yield c
        self._opener.finish()

    async def aclose(self):
        await self._resp.aclose()


class PQCTransport(_Base, httpx.BaseTransport):
    def __init__(self, crypto: HTTPClientCrypto, inner: httpx.BaseTransport | None = None, **kw):
        super().__init__(crypto, **kw)
        self.inner = inner or httpx.HTTPTransport()
        self._lock = threading.Lock()

    def _ensure(self, url: httpx.URL, force: bool = False) -> None:
        with self._lock:
            if force or self.crypto.needs_handshake:
                r = self.inner.handle_request(self._hs_request(url))
                r.read()
                self._hs_finish(r)

    def _open_stream(self, resp, pending, request):
        opener = self.crypto.open_response_stream(pending, resp.status_code)
        raw = resp.stream.__iter__()
        first: list[bytes] = []
        while opener.meta is None:
            try:
                first += opener.feed(next(raw))
            except StopIteration:
                opener.finish()
                raise DecryptError("stream ended before metadata")
        return self._build(resp, opener.meta, request,
                           stream=_DecryptingStream(raw, opener, first, resp))

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        body = request.read()
        self._ensure(request.url)
        # Same message id on a retry: the "401 ticket" that triggers it is unauthenticated,
        # so if the server did run the first copy it now refuses this one as a replay.
        msg_id = os.urandom(12)
        for attempt in range(2):
            try:
                sealed, pending = self._seal(request, body, msg_id)
            except TicketError:
                self._ensure(request.url, force=True)
                continue
            resp = self.inner.handle_request(sealed)
            if self._is_stream(resp):
                return self._open_stream(resp, pending, request)
            resp.read()
            if attempt == 0 and self._should_retry(resp):
                self._ensure(request.url, force=True)
                continue
            return self._open(resp, pending, request)
        raise HandshakeError("server keeps rejecting the session")

    def close(self) -> None:
        self.inner.close()


class AsyncPQCTransport(_Base, httpx.AsyncBaseTransport):
    def __init__(self, crypto: HTTPClientCrypto, inner: httpx.AsyncBaseTransport | None = None, **kw):
        super().__init__(crypto, **kw)
        self.inner = inner or httpx.AsyncHTTPTransport()
        self._lock = asyncio.Lock()

    async def _ensure(self, url: httpx.URL, force: bool = False) -> None:
        async with self._lock:
            if force or self.crypto.needs_handshake:
                r = await self.inner.handle_async_request(self._hs_request(url))
                await r.aread()
                self._hs_finish(r)

    async def _open_stream(self, resp, pending, request):
        opener = self.crypto.open_response_stream(pending, resp.status_code)
        raw = resp.stream.__aiter__()
        first: list[bytes] = []
        while opener.meta is None:
            try:
                first += opener.feed(await raw.__anext__())
            except StopAsyncIteration:
                opener.finish()
                raise DecryptError("stream ended before metadata")
        return self._build(resp, opener.meta, request,
                           stream=_AsyncDecryptingStream(raw, opener, first, resp))

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        body = await request.aread()
        await self._ensure(request.url)
        msg_id = os.urandom(12)  # reused on retry, see handle_request
        for attempt in range(2):
            try:
                sealed, pending = self._seal(request, body, msg_id)
            except TicketError:
                await self._ensure(request.url, force=True)
                continue
            resp = await self.inner.handle_async_request(sealed)
            if self._is_stream(resp):
                return await self._open_stream(resp, pending, request)
            await resp.aread()
            if attempt == 0 and self._should_retry(resp):
                await self._ensure(request.url, force=True)
                continue
            return self._open(resp, pending, request)
        raise HandshakeError("server keeps rejecting the session")

    async def aclose(self) -> None:
        await self.inner.aclose()


def _crypto(server_key, client_key, forward_secrecy, aead, compress, pad_to, sealed_headers):
    kw = {} if sealed_headers is None else {"sealed_headers": sealed_headers}
    return HTTPClientCrypto(server_key, client_key=client_key, forward_secrecy=forward_secrecy,
                            aead=aead, compress=compress, pad_to=pad_to, **kw)


def pqc_client(base_url: str, server_key: PublicKey, *, client_key: PrivateKey | None = None,
               forward_secrecy: bool = True, aead: AEADId = AEADId.AES256_GCM, compress: bool = False,
               pad_to: int = 0, sealed_headers=None, inner: httpx.BaseTransport | None = None,
               **client_kwargs) -> httpx.Client:
    t = PQCTransport(_crypto(server_key, client_key, forward_secrecy, aead, compress, pad_to,
                             sealed_headers), inner)
    return httpx.Client(base_url=base_url, transport=t, **client_kwargs)


def async_pqc_client(base_url: str, server_key: PublicKey, *, client_key: PrivateKey | None = None,
                     forward_secrecy: bool = True, aead: AEADId = AEADId.AES256_GCM,
                     compress: bool = False, pad_to: int = 0, sealed_headers=None,
                     inner: httpx.AsyncBaseTransport | None = None, **client_kwargs) -> httpx.AsyncClient:
    t = AsyncPQCTransport(_crypto(server_key, client_key, forward_secrecy, aead, compress, pad_to,
                                  sealed_headers), inner)
    return httpx.AsyncClient(base_url=base_url, transport=t, **client_kwargs)


class _serial_lock:
    """Exclusive lock on `<serial_file>.lock` (POSIX flock; Windows: msvcrt)."""

    def __init__(self, path: str):
        self.path = path + ".lock"

    def __enter__(self):
        self.f = open(self.path, "a+b")
        try:
            import fcntl
            fcntl.flock(self.f.fileno(), fcntl.LOCK_EX)
        except ImportError:  # pragma: no cover - Windows
            import msvcrt
            self.f.seek(0)
            msvcrt.locking(self.f.fileno(), msvcrt.LK_LOCK, 1)
        return self

    def __exit__(self, *exc):
        self.f.close()  # releases the lock


def fetch_server_key(base_url: str, expected_kid: str | None = None, *, trust_anchor=None,
                     path: str = "/pqc/keys", transport: httpx.BaseTransport | None = None,
                     serial_file: str | None = None, min_serial: int = 0,
                     service: str | None = None) -> PublicKey:
    """Download the server key and authenticate it.

    trust_anchor: a manifest.SigningPublicKey pinned in the client. The server's
        signed key manifest is verified with it; keys can then rotate freely.
    serial_file: where the client remembers the highest manifest serial it accepted, so an
        older manifest (one that may still list a leaked key) is refused later (rollback).
        min_serial does the same in memory. service: required manifest service label.
    expected_kid: alternatively pin one key's hex fingerprint.
    With neither, an active attacker can substitute their own key (trust on first use).
    """
    with httpx.Client(base_url=base_url, transport=transport) as c:
        data = c.get(path).raise_for_status().json()
    if trust_anchor is not None:
        from .._util import b64d
        from ..manifest import verify_manifest
        if "manifest" not in data:
            raise HandshakeError("server published no signed key manifest")
        from pathlib import Path
        blob = b64d(data["manifest"])
        if serial_file is None:
            m = verify_manifest(trust_anchor, blob, min_serial=min_serial, service=service)
        else:
            # read, check and raise the stored serial under a lock, so concurrent fetches
            # never lower it (which would let an older manifest through again)
            with _serial_lock(serial_file):
                p = Path(serial_file)
                seen = max(min_serial, int(p.read_text().strip() or 0)) if p.exists() else min_serial
                m = verify_manifest(trust_anchor, blob, min_serial=seen, service=service)
                if m.serial > seen:
                    from .._files import atomic_write
                    atomic_write(serial_file, f"{m.serial}\n".encode(), mode=0o644, overwrite=True)
        keys = m.keys
        if expected_kid:
            keys = [k for k in keys if k.kid.hex() == expected_kid.lower()]
        if not keys:
            raise HandshakeError("no valid key in manifest")
        return keys[0]
    keys = [PublicKey.from_text(k["key"]) for k in data["keys"]]
    if expected_kid is None:
        warnings.warn("server key not pinned (trust on first use)", stacklevel=2)
        return keys[0]
    for k in keys:
        if k.kid.hex() == expected_kid.lower():
            return k
    raise HandshakeError("server key fingerprint mismatch")
