"""WSGI (Flask), encrypted WebSockets, metrics."""
import asyncio
import socket
import threading
import time

import httpx
import pytest

from pqwire import KeyRing, PrivateKey, metrics
from pqwire.http import HTTPServerCrypto
from pqwire.integrations.httpx_client import pqc_client

SERVER = PrivateKey.generate()
CLIENT = PrivateKey.generate()


# ------------------------------------------------------------------ Flask / WSGI

@pytest.fixture
def flask_app():
    flask = pytest.importorskip("flask")
    from pqwire.integrations.wsgi import PQCWSGIMiddleware

    app = flask.Flask(__name__)

    @app.post("/echo")
    def echo():
        return {"got": flask.request.get_json(), "auth": flask.request.headers.get("Authorization"),
                "q": flask.request.args.get("q"), "client": flask.request.environ["pqc"].client_id}

    @app.get("/stream")
    def stream():
        def gen():
            for i in range(3):
                yield f"data: {i}\n\n"
        return flask.Response(gen(), mimetype="text/event-stream")

    @app.delete("/thing")
    def thing():
        return "", 204

    @app.post("/login")
    def login():
        r = flask.make_response({"ok": True})
        r.set_cookie("sid", "flask-secret")
        return r

    app.wsgi_app = PQCWSGIMiddleware(app.wsgi_app, crypto=HTTPServerCrypto(
        SERVER, client_keys=KeyRing([CLIENT.public_key])))
    return app


class Spy(httpx.BaseTransport):
    def __init__(self, inner):
        self.inner, self.sent, self.got = inner, [], []

    def handle_request(self, request):
        self.sent.append(request)
        r = self.inner.handle_request(request)
        r.read()
        r = httpx.Response(r.status_code, headers=r.headers.multi_items(), content=r.content, request=request)
        self.got.append(r)
        return r


def test_flask_roundtrip(flask_app):
    spy = Spy(httpx.WSGITransport(app=flask_app))
    c = pqc_client("http://testserver", SERVER.public_key, client_key=CLIENT, inner=spy)
    r = c.post("/echo?q=a%20b", json={"x": [1, 2]}, headers={"Authorization": "Bearer flask"})
    assert r.json() == {"got": {"x": [1, 2]}, "auth": "Bearer flask", "q": "a b", "client": CLIENT.kid.hex()}
    assert b"flask" not in spy.sent[-1].content and "authorization" not in spy.sent[-1].headers
    assert c.delete("/thing").status_code == 204
    with c.stream("GET", "/stream") as s:
        assert b"".join(s.iter_bytes()) == b"data: 0\n\ndata: 1\n\ndata: 2\n\n"
    assert b"data:" not in spy.got[-1].content
    r = c.post("/login")
    assert "flask-secret" in r.headers["set-cookie"] and "set-cookie" not in spy.got[-1].headers


def test_flask_rejects_plain_and_replay(flask_app):
    plain = httpx.Client(transport=httpx.WSGITransport(app=flask_app), base_url="http://t")
    assert plain.get("/stream").status_code == 401
    spy = Spy(httpx.WSGITransport(app=flask_app))
    c = pqc_client("http://testserver", SERVER.public_key, inner=spy)
    c.post("/echo", json={})
    req = spy.sent[-1]
    r = plain.post("/echo", content=req.content, headers=dict(req.headers))
    assert r.status_code == 400 and r.headers["x-pqc-error"] == "replay"


# ------------------------------------------------------------------ WebSockets

def _uvicorn(app):
    import uvicorn
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", ws="websockets-sansio"))
    th = threading.Thread(target=server.run, kwargs={"sockets": [s]}, daemon=True)
    th.start()
    while not server.started:
        time.sleep(0.05)
    return server, th, s.getsockname()[1]


def test_encrypted_websocket_live():
    pytest.importorskip("websockets")
    from fastapi import FastAPI, WebSocket
    from pqwire.integrations.fastapi import PQCMiddleware
    from pqwire.integrations.websocket_client import connect

    app = FastAPI()
    app.add_middleware(PQCMiddleware, crypto=HTTPServerCrypto(SERVER, client_keys=KeyRing([CLIENT.public_key])))

    @app.websocket("/ws")
    async def ws_endpoint(ws: WebSocket):
        await ws.accept(subprotocol="chat.v2")
        while True:
            msg = await ws.receive()
            if msg["type"] == "websocket.disconnect":
                return
            if msg.get("text") is not None:
                await ws.send_text("echo:" + msg["text"])
            else:
                await ws.send_bytes(msg["bytes"][::-1])

    server, th, port = _uvicorn(app)
    counter = metrics.Counter()
    try:
        async def main():
            import websockets
            ws = await connect(f"ws://127.0.0.1:{port}/ws", SERVER.public_key, client_key=CLIENT,
                               subprotocols=["chat.v2"])
            assert ws.subprotocol == "chat.v2"
            await ws.send("hello pq")
            assert await ws.recv() == "echo:hello pq"
            await ws.send(b"\x01\x02\x03")
            assert await ws.recv() == b"\x03\x02\x01"
            await ws.close()
            # plain client (no pqch.v1) is refused at the HTTP upgrade (403)
            with pytest.raises(websockets.InvalidStatus) as e:
                await websockets.connect(f"ws://127.0.0.1:{port}/ws")
            assert e.value.response.status_code == 403
            # tampered record closes the channel
            ws2 = await connect(f"ws://127.0.0.1:{port}/ws", SERVER.public_key, client_key=CLIENT)
            rec = bytearray(ws2.sealer.seal(b"\x01hi"))
            rec[-1] ^= 1
            await ws2.raw.send(bytes(rec))
            with pytest.raises(websockets.ConnectionClosed):
                await ws2.raw.recv()
        asyncio.run(main())
        assert counter.counts.get("ws.open") == 2 and counter.counts.get("ws.fail", 0) >= 2
    finally:
        counter.close()
        server.should_exit = True
        th.join(5)


# ------------------------------------------------------------------ metrics

def test_metrics_events_and_prometheus():
    seen = []
    unsub = metrics.subscribe(lambda n, labels: seen.append(n))
    try:
        srv = HTTPServerCrypto(SERVER)
        from pqwire.http import HTTPClientCrypto
        cli = HTTPClientCrypto(SERVER.public_key)
        cli.handshake_complete(srv.handshake(cli.handshake_request()))
        h, b, _ = cli.seal_request("POST", "/x", b"{}", "application/json")
        kw = dict(ticket=h["x-pqc-ticket"], msg=h["x-pqc-msg"], method="POST", target="/x", body=b)
        srv.open_request(**kw)
        with pytest.raises(Exception):
            srv.open_request(**kw)
        assert seen == ["handshake.ok", "http.request.ok", "http.request.fail"]
    finally:
        unsub()
    prom = pytest.importorskip("prometheus_client")
    reg = prom.CollectorRegistry()
    stop = metrics.enable_prometheus(reg)
    try:
        metrics.emit("udp.bad_mac1", transport="udp")
        assert reg.get_sample_value("pqc_events_total", {"event": "udp.bad_mac1", "reason": "",
                                                         "transport": "udp"}) == 1.0
    finally:
        stop()
