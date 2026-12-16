import time

import httpx
import pytest
from fastapi import FastAPI, Request, Response
from fastapi.testclient import TestClient

from pqwire import KeyRing, PrivateKey
from pqwire.http import HDR_MSG, HDR_TICKET, HTTPServerCrypto
from pqwire.integrations.fastapi import PQCMiddleware, pqc_context
from pqwire.integrations.httpx_client import fetch_server_key, pqc_client

SERVER = PrivateKey.generate()
CLIENT = PrivateKey.generate()


class Spy(httpx.BaseTransport):
    """Records what actually crosses the wire."""

    def __init__(self, inner):
        self.inner = inner
        self.sent: list[httpx.Request] = []
        self.received: list[httpx.Response] = []

    def handle_request(self, request):
        self.sent.append(request)
        resp = self.inner.handle_request(request)
        resp.read()
        # Starlette's TestClient runs on httpx2; normalise to an httpx.Response
        resp = httpx.Response(resp.status_code, headers=resp.headers.multi_items(),
                              content=resp.content, request=request)
        self.received.append(resp)
        return resp


def make_app(**crypto_kw):
    app = FastAPI()
    crypto = HTTPServerCrypto(SERVER, **crypto_kw)
    app.add_middleware(PQCMiddleware, crypto=crypto)

    @app.post("/echo")
    async def echo(data: dict, request: Request):
        ctx = pqc_context(request)
        return {"got": data, "client": ctx.client_id}

    @app.get("/items/{item}")
    async def item(item: str, q: str = ""):
        return {"item": item, "q": q}

    @app.delete("/thing", status_code=204)
    async def delete():
        return Response(status_code=204)

    @app.get("/text")
    async def text():
        return Response("plain text " * 50, media_type="text/plain")

    return app, crypto


def client_for(app, **kw):
    spy = Spy(TestClient(app)._transport)
    return pqc_client("http://testserver", SERVER.public_key, inner=spy, **kw), spy


def test_roundtrip_json_and_wire_is_encrypted():
    app, _ = make_app()
    c, spy = client_for(app)
    r = c.post("/echo", json={"secret": "launch-codes"})
    assert r.status_code == 200
    assert r.json() == {"got": {"secret": "launch-codes"}, "client": None}
    assert r.headers["content-type"] == "application/json"
    req = spy.sent[-1]
    assert b"launch-codes" not in req.content
    assert b"launch-codes" not in spy.received[-1].content
    assert req.headers["content-type"] == "application/pqc"
    # header budget
    assert len(req.headers[HDR_TICKET]) < 100
    assert len(req.headers[HDR_MSG]) == 23  # 17 bytes, unpadded base64url
    assert len(req.content) == len(b'{"secret":"launch-codes"}') + 1 + 16 + 16  # ctype prefix + tag


def test_get_query_head_204_and_text():
    app, _ = make_app()
    c, spy = client_for(app)
    r = c.get("/items/abc", params={"q": "x y"})
    assert r.json() == {"item": "abc", "q": "x y"}
    assert spy.sent[-1].content == b""  # GET: sealed blob rides in the header
    assert c.delete("/thing").status_code == 204
    r = c.get("/text")
    assert r.text.startswith("plain text") and r.headers["content-type"].startswith("text/plain")


def test_compression_shrinks_wire():
    app, _ = make_app()
    c, spy = client_for(app, compress=True)
    payload = {"rows": [{"name": "alpha", "value": 1}] * 200}
    assert c.post("/echo", json=payload).json()["got"] == payload
    assert len(spy.sent[-1].content) < 200
    assert len(spy.received[-1].content) < 300


def test_handshake_only_once():
    app, _ = make_app()
    c, spy = client_for(app)
    for _ in range(5):
        c.get("/items/a")
    assert sum(1 for r in spy.sent if r.url.path == "/pqc/handshake") == 1


def test_plain_request_rejected_when_required():
    app, _ = make_app()
    r = TestClient(app).get("/items/a")
    assert r.status_code == 401 and r.headers["x-pqc-error"] == "handshake-required"
    assert TestClient(app).get("/openapi.json").status_code == 200  # exempt


def test_body_cannot_be_moved_to_other_path():
    app, _ = make_app()
    c, spy = client_for(app)
    c.post("/echo", json={"a": 1})
    req = spy.sent[-1]
    raw = TestClient(app)
    r = raw.post("/echo?x=1", content=req.content, headers=dict(req.headers))
    assert r.status_code == 400 and r.headers["x-pqc-error"] == "decrypt"


def test_replay_rejected():
    app, _ = make_app()
    c, spy = client_for(app)
    c.post("/echo", json={"a": 1})
    req = spy.sent[-1]
    r = TestClient(app).post("/echo", content=req.content, headers=dict(req.headers))
    assert r.status_code == 400 and r.headers["x-pqc-error"] == "replay"


def test_expired_ticket_triggers_rehandshake():
    # ttl 3, not 1: expiry is int(now) + ttl, so a 1 s ticket can expire within
    # milliseconds and the retry after the 401 would race it on a slow runner
    app, _ = make_app(ticket_ttl=3)
    c, spy = client_for(app)
    c._transport.crypto.refresh_margin = 0
    c.get("/items/a")
    time.sleep(3.1)
    # force the client to use the stale ticket to exercise the server-side 401 path
    import dataclasses
    crypto = c._transport.crypto
    crypto._state = dataclasses.replace(crypto._state, expiry=int(time.time()) + 100)
    assert c.get("/items/b").json()["item"] == "b"
    assert sum(1 for r in spy.sent if r.url.path == "/pqc/handshake") == 2


def test_mutual_auth():
    app, _ = make_app(client_keys=KeyRing([CLIENT.public_key]), require_client_auth=True)
    c, _ = client_for(app, client_key=CLIENT)
    assert c.post("/echo", json={}).json()["client"] == CLIENT.kid.hex()
    anon, _ = client_for(app)
    with pytest.raises(Exception):
        anon.post("/echo", json={})


def test_tickets_work_across_workers():
    """Two server instances sharing the key file accept each other's tickets."""
    app1, _ = make_app()
    app2, _ = make_app()
    c, spy = client_for(app1)
    c.get("/items/a")
    # a fresh request sealed with the same ticket, delivered to the other worker
    c._transport.inner = Spy(TestClient(app2)._transport)
    assert c.get("/items/z").json()["item"] == "z"


def test_fetch_and_pin_key():
    app, _ = make_app()
    t = Spy(TestClient(app)._transport)
    k = fetch_server_key("http://testserver", SERVER.kid.hex(), transport=t)
    assert k == SERVER.public_key
    with pytest.raises(Exception):
        fetch_server_key("http://testserver", "00" * 8, transport=t)
