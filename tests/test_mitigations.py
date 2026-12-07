"""Tests for the hardening features: sealed headers, padding, streaming,
signed key manifests, key loading from env, record padding."""

import asyncio
import time

import pytest
from fastapi import FastAPI, Request, Response
from fastapi.responses import StreamingResponse
from fastapi.testclient import TestClient

from pqwire import DecryptError, PrivateKey
from pqwire.http import HTTPClientCrypto, HTTPServerCrypto
from pqwire.integrations.fastapi import PQCMiddleware
from pqwire.integrations.httpx_client import async_pqc_client, fetch_server_key, pqc_client
from pqwire.manifest import (ManifestError, SigningPrivateKey, SigningPublicKey, build_manifest,
                                 verify_manifest)
from test_fastapi import Spy

SERVER = PrivateKey.generate()
ANCHOR = SigningPrivateKey.generate()


def make_app(**kw):
    app = FastAPI()
    app.add_middleware(PQCMiddleware, crypto=HTTPServerCrypto(SERVER, **kw))

    @app.get("/whoami")
    async def whoami(request: Request):
        return {"auth": request.headers.get("authorization"), "cookie": request.headers.get("cookie"),
                "key": request.headers.get("x-api-key")}

    @app.post("/login")
    async def login():
        r = Response('{"ok":true}', media_type="application/json")
        r.set_cookie("session", "s3cr3t-session-id")
        return r

    @app.get("/sse")
    async def sse():
        async def gen():
            for i in range(5):
                yield f"data: event {i}\n\n".encode()
        return StreamingResponse(gen(), media_type="text/event-stream", headers={"set-cookie": "a=b"})

    @app.post("/size")
    async def size(request: Request):
        return {"n": len(await request.body())}

    return app


def client_for(app, **kw):
    spy = Spy(TestClient(app)._transport)
    return pqc_client("http://testserver", SERVER.public_key, inner=spy, **kw), spy


# ------------------------------------------------------------------ sealed headers

def test_credentials_never_in_clear_headers():
    c, spy = client_for(make_app())
    c.cookies.set("sid", "cookie-val")
    r = c.get("/whoami", headers={"Authorization": "Bearer TOPSECRET", "X-API-Key": "k-123"})
    assert r.json() == {"auth": "Bearer TOPSECRET", "cookie": "sid=cookie-val", "key": "k-123"}
    wire = spy.sent[-1]
    flat = str(wire.headers.raw).lower()
    for secret in ("topsecret", "k-123", "cookie-val"):
        assert secret not in flat and secret.encode() not in wire.content
    assert "authorization" not in wire.headers and "cookie" not in wire.headers


def test_set_cookie_sealed_in_response():
    c, spy = client_for(make_app())
    r = c.post("/login")
    assert "set-cookie" not in spy.received[-1].headers
    assert b"s3cr3t" not in spy.received[-1].content
    assert "s3cr3t-session-id" in r.headers["set-cookie"]
    assert c.cookies.get("session") == "s3cr3t-session-id"  # httpx cookie jar still works


# ------------------------------------------------------------------ padding

def test_padding_hides_lengths():
    c, spy = client_for(make_app(), pad_to=256)
    sizes = set()
    for n in (1, 50, 120, 200):
        assert c.post("/size", content=b"x" * n).json() == {"n": n}
        sizes.add(len(spy.sent[-1].content))
        assert len(spy.received[-1].content) % 256 == 16  # padded plaintext + tag
    assert sizes == {256 + 16}


# ------------------------------------------------------------------ streaming

def test_streaming_response_sync():
    c, spy = client_for(make_app())
    with c.stream("GET", "/sse") as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        assert r.headers["set-cookie"] == "a=b"
        chunks = list(r.iter_bytes())
    assert b"".join(chunks) == b"".join(f"data: event {i}\n\n".encode() for i in range(5))
    assert b"event" not in spy.received[-1].content


def test_stream_opener_incremental_and_truncation():
    srv = HTTPServerCrypto(SERVER)
    cli = HTTPClientCrypto(SERVER.public_key)
    cli.handshake_complete(srv.handshake(cli.handshake_request()))
    hdrs, body, pending = cli.seal_request("GET", "/s")
    ctx, _ = srv.open_request(ticket=hdrs["x-pqc-ticket"], msg=hdrs["x-pqc-msg"], method="GET",
                              target="/s", body=body)
    _, sealer, first = srv.stream_response(ctx, 200, "text/plain", [("set-cookie", "x=1")])
    wire = first + sealer.chunk(b"hello ") + sealer.chunk(b"world") + sealer.end()

    opener = cli.open_response_stream(pending, 200)
    out = []
    for i in range(len(wire)):  # one byte at a time
        out += opener.feed(wire[i:i + 1])
    opener.finish()
    assert b"".join(out) == b"hello world" and opener.meta.headers == [("set-cookie", "x=1")]

    trunc = cli.open_response_stream(pending, 200)
    trunc.feed(wire[:-5])
    with pytest.raises(DecryptError):
        trunc.finish()
    wrong_status = cli.open_response_stream(pending, 500)
    with pytest.raises(DecryptError):
        wrong_status.feed(wire)


def test_streaming_with_real_server_async():
    """Real uvicorn: chunks must arrive decrypted and in order."""
    import socket
    import threading

    import uvicorn

    app = make_app()
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    th = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    th.start()
    while not server.started:
        time.sleep(0.05)
    try:
        async def main():
            async with async_pqc_client(f"http://127.0.0.1:{port}", SERVER.public_key) as c:
                got = []
                async with c.stream("GET", "/sse") as r:
                    async for chunk in r.aiter_bytes():
                        got.append(chunk)
                assert b"".join(got).count(b"data: event") == 5
                r2 = await c.get("/whoami", headers={"authorization": "Bearer z"})
                assert r2.json()["auth"] == "Bearer z"
        asyncio.run(main())
    finally:
        server.should_exit = True
        th.join(5)


# ------------------------------------------------------------------ manifest

def test_manifest_roundtrip_and_attacks():
    k1, k2 = PrivateKey.generate(), PrivateKey.generate()
    blob = build_manifest(ANCHOR, [k1.public_key, k2.public_key], valid_days=1)
    m = verify_manifest(ANCHOR.public_key, blob)
    assert [k.kid for k in m.keys] == [k1.kid, k2.kid]
    bad = bytearray(blob)
    bad[20] ^= 1
    with pytest.raises(ManifestError):
        verify_manifest(ANCHOR.public_key, bytes(bad))
    with pytest.raises(ManifestError):
        verify_manifest(SigningPrivateKey.generate().public_key, blob)  # wrong anchor
    with pytest.raises(ManifestError):
        verify_manifest(ANCHOR.public_key, blob, now=time.time() + 2 * 86400)  # expired
    # each half of the hybrid signature is enforced
    sig_ed_broken = bytearray(blob)
    sig_ed_broken[-3309 - 1] ^= 1
    with pytest.raises(ManifestError):
        verify_manifest(ANCHOR.public_key, bytes(sig_ed_broken))
    sig_ml_broken = bytearray(blob)
    sig_ml_broken[-1] ^= 1
    with pytest.raises(ManifestError):
        verify_manifest(ANCHOR.public_key, bytes(sig_ml_broken))


def test_signing_key_files(tmp_path):
    ANCHOR.save(tmp_path / "anchor.key")
    assert SigningPrivateKey.load(tmp_path / "anchor.key").public_key.raw == ANCHOR.public_key.raw
    assert SigningPublicKey.load(tmp_path / "anchor.key.pub").raw == ANCHOR.public_key.raw


def test_fetch_key_with_trust_anchor():
    blob = build_manifest(ANCHOR, [SERVER.public_key])
    app = make_app(manifest=blob)
    t = Spy(TestClient(app)._transport)
    assert fetch_server_key("http://testserver", trust_anchor=ANCHOR.public_key, transport=t) == SERVER.public_key
    with pytest.raises(ManifestError):
        fetch_server_key("http://testserver", trust_anchor=SigningPrivateKey.generate().public_key,
                         transport=t)


# ------------------------------------------------------------------ misc

def test_private_key_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("PQC_SERVER_KEY", SERVER.to_text())
    assert PrivateKey.from_env().kid == SERVER.kid
    SERVER.save(tmp_path / "k")
    monkeypatch.setenv("PQC_SERVER_KEY", f"file:{tmp_path / 'k'}")
    assert PrivateKey.from_env().kid == SERVER.kid


def test_record_padding_stream_and_datagram():
    from pqwire import Initiator, Responder
    i = Initiator(SERVER.public_key)
    r = Responder(SERVER)
    r.read(i.start())
    s = r.session()
    c, _ = i.finish(r.write())
    tx, _ = c.stream(pad_to=64)
    _, rx = s.stream()
    lens = {len(tx.seal(b"a" * n)) for n in (0, 10, 40, 60)}
    assert lens == {1 + 64 + 16}
    r = Responder(SERVER)  # one record layer per session: new handshake for datagrams
    r.read((i := Initiator(SERVER.public_key)).start())
    s = r.session()
    c, _ = i.finish(r.write())
    dtx, _ = c.datagram(pad_to=128)
    _, drx = s.datagram()
    for n in (1, 100):
        pkt = dtx.seal(b"b" * n)
        assert drx.open(pkt) == b"b" * n


def test_redis_replay_cache_shared_between_workers():
    from pqwire.http import RedisReplayCache, RedisTicketKeys

    class FakeRedis:  # mimics SET key val NX EX ttl / GET
        def __init__(self):
            self.d = {}

        def set(self, k, v, nx=False, ex=None):
            if nx and k in self.d:
                return None
            self.d[k] = v
            return True

        def get(self, k):
            return self.d.get(k)

    shared = FakeRedis()
    w1 = HTTPServerCrypto(SERVER, replay_cache=RedisReplayCache(shared), ticket_keys=RedisTicketKeys(shared))
    w2 = HTTPServerCrypto(SERVER, replay_cache=RedisReplayCache(shared), ticket_keys=RedisTicketKeys(shared))
    cli = HTTPClientCrypto(SERVER.public_key)
    cli.handshake_complete(w1.handshake(cli.handshake_request()))
    hdrs, body, _ = cli.seal_request("POST", "/pay", b"{}", "application/json")
    kw = dict(ticket=hdrs["x-pqc-ticket"], msg=hdrs["x-pqc-msg"], method="POST", target="/pay", body=body)
    w1.open_request(**kw)
    from pqwire import ReplayError
    with pytest.raises(ReplayError):
        w2.open_request(**kw)  # replay to another worker is caught
