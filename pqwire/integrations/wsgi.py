"""WSGI integration (Flask, Django, Bottle, Pyramid, any PEP 3333 app).

    # Flask
    from pqwire.integrations.wsgi import PQCWSGIMiddleware
    app.wsgi_app = PQCWSGIMiddleware(app.wsgi_app, crypto=HTTPServerCrypto(key))

    # Django (wsgi.py)
    application = PQCWSGIMiddleware(get_wsgi_application(), crypto=HTTPServerCrypto(key))

Same wire protocol and guarantees as the ASGI middleware: /pqc/keys,
/pqc/handshake, sealed bodies + headers, streaming when the app returns a
generator (Flask `stream_with_context`, Django StreamingHttpResponse).
The authenticated context is available as environ["pqc"] (client_id etc.).

Path binding: the request AAD covers the raw path+query. Servers that set
RAW_URI (gunicorn) or REQUEST_URI (uWSGI, werkzeug) are used verbatim;
otherwise the path is re-encoded from PATH_INFO. Behind a path-rewriting
proxy, pass target_fn.
"""

from __future__ import annotations

import io
import json
from typing import Any, Callable, Iterable
from urllib.parse import quote

from .._util import DecryptError, HandshakeError, PQCError, ReplayError, b64e
from ..handshake import VersionError
from ..http import CONTENT_TYPE, HDR_ERROR, HDR_MSG, HTTPServerCrypto, TicketError, is_exempt

Environ = dict[str, Any]
_STRIP_RESP = {"content-type", "content-length", "content-encoding", "transfer-encoding"}


def default_authority(environ: Environ) -> str:
    """The Host the client addressed (pass it through any proxy unchanged)."""
    host = environ.get("HTTP_HOST")
    if host:
        return host
    return f"{environ.get('SERVER_NAME', '')}:{environ.get('SERVER_PORT', '')}"


def default_target(environ: Environ) -> str:
    raw = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    if raw:
        return raw
    path = environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", "")
    try:
        path_bytes = path.encode("latin-1")  # PEP 3333 native string
    except UnicodeEncodeError:
        path_bytes = path.encode("utf-8")
    target = quote(path_bytes, safe="/:@!$&'()*+,;=~")
    qs = environ.get("QUERY_STRING", "")
    return target + ("?" + qs if qs else "")


def _env_key(header: str) -> str:
    h = header.upper().replace("-", "_")
    return h if h in ("CONTENT_TYPE", "CONTENT_LENGTH") else "HTTP_" + h


def _close(result) -> None:
    """PEP 3333: call the app iterable's close() if it has one."""
    close = getattr(result, "close", None)
    if close is not None:
        close()


class _TooLarge(Exception):
    pass


class _BadLength(Exception):
    pass


class PQCWSGIMiddleware:
    def __init__(self, app: Callable, crypto: HTTPServerCrypto, *, prefix: str = "/pqc",
                 require: bool = True, exempt_paths: tuple[str, ...] = (),
                 max_request: int | None = None,
                 target_fn: Callable[[Environ], str] = default_target,
                 authority_fn: Callable[[Environ], str] = default_authority,
                 require_authority: bool = True):
        self.app = app
        self.crypto = crypto
        self.keys_path = prefix.rstrip("/") + "/keys"
        self.hs_path = prefix.rstrip("/") + "/handshake"
        self.require = require
        self.exempt = exempt_paths
        self.max_request = max_request or crypto.max_body + 64 * 1024
        self.target_fn = target_fn
        self.authority_fn = authority_fn
        self.require_authority = require_authority

    # ---- helpers
    @staticmethod
    def _plain(start_response, status: str, body: bytes, ctype: str, extra=()) -> list[bytes]:
        start_response(status, [("Content-Type", ctype), ("Content-Length", str(len(body))), *extra])
        return [body]

    def _error(self, start_response, status: str, code: str, detail: str) -> list[bytes]:
        return self._plain(start_response, status, json.dumps({"error": code, "detail": detail}).encode(),
                           "application/json", [(HDR_ERROR, code)])

    @staticmethod
    def _read(environ: Environ, limit: int) -> bytes:
        try:
            n = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            raise _BadLength("invalid Content-Length") from None
        if n < 0:
            # read(-1) would read to EOF without limit
            raise _BadLength("invalid Content-Length")
        if n > limit:
            raise _TooLarge("body too large")
        data = environ["wsgi.input"].read(n) if n else b""
        if len(data) > n:  # never trust the server's input object to stop at n
            raise _TooLarge("body too large")
        return data

    # ---- WSGI entry
    def __call__(self, environ: Environ, start_response: Callable) -> Iterable[bytes]:
        path, method = environ.get("PATH_INFO", ""), environ.get("REQUEST_METHOD", "GET")
        if path == self.keys_path and method == "GET":
            doc: dict[str, Any] = {"keys": self.crypto.public_keys()}
            if self.crypto.manifest:
                doc["manifest"] = b64e(self.crypto.manifest)
            return self._plain(start_response, "200 OK", json.dumps(doc).encode(), "application/json",
                               [("Cache-Control", "public, max-age=3600")])
        if path == self.hs_path:
            if method != "POST":
                return self._error(start_response, "405 Method Not Allowed", "method", "POST the handshake")
            try:
                msg2 = self.crypto.handshake(self._read(environ, 16 * 1024))
            except VersionError as e:
                return self._plain(start_response, "400 Bad Request", e.reject, "application/pqc-reject",
                                   [(HDR_ERROR, "version")])
            except (HandshakeError, PQCError) as e:
                return self._error(start_response, "400 Bad Request", "handshake", str(e))
            return self._plain(start_response, "200 OK", msg2, "application/octet-stream",
                               [("Cache-Control", "no-store")])

        ticket = environ.get("HTTP_X_PQC_TICKET")
        if ticket is None:
            if self.require and not is_exempt(path, self.exempt):
                return self._error(start_response, "401 Unauthorized", "handshake-required",
                                   "PQC session required")
            return self.app(environ, start_response)

        pqc_msg = environ.get("HTTP_X_PQC_MSG", "")
        try:
            # Check the session before reading the body (no buffering for invalid tickets).
            self.crypto.precheck_request(ticket=ticket, msg=pqc_msg)
            wire = self._read(environ, self.max_request)
            ctx, inner = self.crypto.open_request(ticket=ticket, msg=pqc_msg,
                                                  method=method, target=self.target_fn(environ), body=wire,
                                                  authority=self.authority_fn(environ),
                                                  require_authority=self.require_authority)
        except _TooLarge as e:
            return self._error(start_response, "413 Content Too Large", "too-large", str(e))
        except _BadLength as e:
            return self._error(start_response, "400 Bad Request", "length", str(e))
        except TicketError as e:
            return self._error(start_response, "401 Unauthorized", "ticket", str(e))
        except ReplayError as e:
            return self._error(start_response, "400 Bad Request", "replay", str(e))
        except (DecryptError, PQCError) as e:
            return self._error(start_response, "400 Bad Request", "decrypt", str(e))

        env = dict(environ)
        for k in ("HTTP_X_PQC_TICKET", "HTTP_X_PQC_MSG", "CONTENT_TYPE", "CONTENT_LENGTH"):
            env.pop(k, None)
        # Clear headers are not authenticated: protected names (credentials, method
        # overrides) may only arrive sealed, so drop their clear copies.
        for name in self.crypto.protected_request_headers:
            env.pop(_env_key(name), None)
        for k, v in inner.headers:  # sealed headers win over clear copies
            env[_env_key(k)] = v
        if inner.content_type:
            env["CONTENT_TYPE"] = inner.content_type
        env["CONTENT_LENGTH"] = str(len(inner.body))
        env["wsgi.input"] = io.BytesIO(inner.body)
        env["pqc"] = ctx

        captured: dict[str, Any] = {}

        def inner_start(status: str, headers: list, exc_info: Any = None) -> Callable:
            captured["status"], captured["headers"] = status, headers
            return lambda data: None  # legacy write() not supported: return an iterable

        result = self.app(env, inner_start)
        if "status" not in captured:  # app calls start_response lazily, on first iteration
            it = iter(result)
            head = next(it, None)
            rest = it

            def chained() -> Iterable[bytes]:
                if head is not None:
                    yield head
                yield from rest
            result = chained()
        if "status" not in captured:
            # the app returned an empty iterable without ever calling start_response
            _close(result)
            return self._error(start_response, "500 Internal Server Error", "app",
                               "application did not call start_response")
        code = int(captured["status"].split()[0])
        if isinstance(result, (list, tuple)) or method == "HEAD" or code in (204, 304) or code < 200:
            try:
                body = b"".join(result)
            finally:
                _close(result)
            return self._sealed(start_response, ctx, method, captured, body)
        return self._streamed(start_response, ctx, captured, result)

    def _split(self, headers: list) -> tuple[str | None, list, list]:
        names = set(self.crypto.sealed_response_headers)
        ctype = next((v for k, v in headers if k.lower() == "content-type"), None)
        sealed = [(k, v) for k, v in headers if k.lower() in names]
        clear = [(k, v) for k, v in headers if k.lower() not in names and k.lower() not in _STRIP_RESP]
        return ctype, sealed, clear

    def _sealed(self, start_response, ctx, method: str, captured: dict, body: bytes) -> list[bytes]:
        status = captured["status"]
        code = int(status.split()[0])
        ctype, sealed, clear = self._split(captured["headers"])
        header_only = method == "HEAD" or code in (204, 304) or code < 200
        msg, wire = self.crypto.seal_response(ctx, code, body, ctype, sealed, header_only=header_only)
        clear.append((HDR_MSG, msg))
        if not header_only:
            clear += [("Content-Type", CONTENT_TYPE), ("Content-Length", str(len(wire)))]
        start_response(status, clear)
        return [] if header_only else [wire]

    def _streamed(self, start_response, ctx, captured: dict, result: Iterable[bytes]) -> Iterable[bytes]:
        status = captured["status"]
        code = int(status.split()[0])
        ctype, sealed, clear = self._split(captured["headers"])
        msg, sealer, first = self.crypto.stream_response(ctx, code, ctype, sealed)
        clear += [(HDR_MSG, msg), ("Content-Type", CONTENT_TYPE), ("Cache-Control", "no-transform"),
                  ("X-Accel-Buffering", "no")]
        start_response(status, clear)

        def gen() -> Iterable[bytes]:
            try:
                yield first
                for chunk in result:
                    frame = sealer.chunk(chunk, compress=ctx.compress)
                    if frame:
                        yield frame
                yield sealer.end()
            finally:
                _close(result)
        return gen()
