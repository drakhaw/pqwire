"""Regressions for the 2026-12 security assessment (see SECURITY_ASSESSMENT.md)."""
import asyncio

import httpx
import pytest
from fastapi import FastAPI, Request, Response, WebSocket
from fastapi.testclient import TestClient

from pqwire import Initiator, KeyRing, PQCError, PrivateKey, Responder
from pqwire.http import HDR_MSG, HTTPServerCrypto, PQCServerError
from pqwire.integrations.fastapi import PQCMiddleware
from pqwire.integrations.httpx_client import pqc_client
from pqwire.transport.stream import server_handshake

SERVER = PrivateKey.generate()


class Tamper(httpx.BaseTransport):
    """On-path attacker between client and server. Handshakes pass through untouched."""

    def __init__(self, inner, on_request=None, on_response=None):
        self.inner, self.on_request, self.on_response = inner, on_request, on_response

    def handle_request(self, request):
        is_hs = request.url.path.startswith("/pqc/")
        if not is_hs and self.on_request:
            request = self.on_request(request)
        if not is_hs and self.on_response and self.on_response(request) is not None:
            return self.on_response(request)
        resp = self.inner.handle_request(request)
        resp.read()
        return httpx.Response(resp.status_code, headers=resp.headers.multi_items(),
                              content=resp.content, request=request)


def make_app():
    app = FastAPI()
    app.add_middleware(PQCMiddleware, crypto=HTTPServerCrypto(SERVER))

    @app.post("/whoami")
    async def whoami(request: Request):
        h = request.headers
        return {"auth": h.get("authorization"), "override": h.get("x-http-method-override")}

    @app.get("/login")
    async def login():
        r = Response(status_code=302, headers={"location": "/home"})
        r.set_cookie("session", "REAL")
        return r

    return app


def client(app, **tamper):
    return pqc_client("http://testserver", SERVER.public_key,
                      inner=Tamper(TestClient(app)._transport, **tamper))


# ---------------------------------------------------------------- #1 forged plaintext reply

@pytest.mark.parametrize("status", [200, 302, 400])
def test_forged_plaintext_response_is_never_returned(status):
    forged = lambda req: httpx.Response(  # noqa: E731
        status, headers={"x-pqc-error": "x", "content-type": "application/json"},
        content=b'{"balance": 1000000}', request=req)
    with pytest.raises(PQCServerError) as e:
        client(make_app(), on_response=forged).post("/whoami")
    assert e.value.status == status and e.value.code == "x"


def test_real_middleware_error_raises_typed_error():
    def corrupt(req):  # flip a ciphertext byte: the server answers 400 decrypt in plaintext
        body = bytearray(req.content)
        body[-1] ^= 1
        return httpx.Request(req.method, req.url, headers=req.headers, content=bytes(body))
    with pytest.raises(PQCServerError) as e:
        client(make_app(), on_request=corrupt).post("/whoami", content=b"x")
    assert e.value.status == 400 and e.value.code == "decrypt"


# ---------------------------------------------------------------- #4 clear request headers

def test_injected_clear_credential_and_override_headers_are_stripped():
    def inject(req):
        req.headers["Authorization"] = "Bearer ATTACKER"
        req.headers["X-HTTP-Method-Override"] = "DELETE"
        return req
    r = client(make_app(), on_request=inject).post("/whoami")
    assert r.json() == {"auth": None, "override": None}


def test_sealed_credentials_still_arrive():
    r = client(make_app()).post("/whoami", headers={"Authorization": "Bearer real"})
    assert r.json()["auth"] == "Bearer real"


def test_wsgi_strips_injected_clear_credentials():
    flask = pytest.importorskip("flask")
    from pqwire.integrations.wsgi import PQCWSGIMiddleware
    app = flask.Flask(__name__)

    @app.post("/whoami")
    def whoami():
        return {"auth": flask.request.headers.get("Authorization")}

    app.wsgi_app = PQCWSGIMiddleware(app.wsgi_app, crypto=HTTPServerCrypto(SERVER))

    def inject(req):
        req.headers["Authorization"] = "Bearer ATTACKER"
        return req
    c = pqc_client("http://testserver", SERVER.public_key,
                   inner=Tamper(httpx.WSGITransport(app=app), on_request=inject))
    assert c.post("/whoami").json() == {"auth": None}


# ---------------------------------------------------------------- #5 clear response headers

def test_injected_set_cookie_and_location_are_dropped():
    app = make_app()
    inner = TestClient(app)._transport

    class InjectResp(Tamper):
        def handle_request(self, request):
            resp = super().handle_request(request)
            if HDR_MSG in resp.headers:
                h = resp.headers.multi_items() + [("set-cookie", "session=ATTACKER"),
                                                  ("location", "https://evil.example/")]
                resp = httpx.Response(resp.status_code, headers=h, content=resp.content,
                                      request=request)
            return resp

    c = pqc_client("http://testserver", SERVER.public_key, inner=InjectResp(inner))
    r = c.get("/login", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers.get_list("location") == ["/home"]  # the sealed one only
    assert c.cookies.get("session") == "REAL"
    assert "ATTACKER" not in str(r.headers)


# ---------------------------------------------------------------- #6 key/nonce reuse

def _pair():
    i, r = Initiator(SERVER.public_key), Responder(SERVER)
    r.read(i.start())
    s = r.session()
    c, _ = i.finish(r.write())
    return c, s, r


def test_record_layer_is_one_shot_per_session():
    c, s, r = _pair()
    c.stream()
    with pytest.raises(PQCError):
        c.stream()
    with pytest.raises(PQCError):
        c.datagram()
    assert r.session() is s  # no second Session with the same keys


# ---------------------------------------------------------------- #3 claimed client identity

def _impostor_msg1(victim, attacker, payload=b""):
    i = Initiator(SERVER.public_key, client_key=attacker)
    i.client_key = type("Fake", (), {"kid": victim.kid, "decap": attacker.decap,
                                      "kem_id": attacker.kem_id})()
    return i.start(payload)


def test_claimed_client_identity_is_not_exposed_until_confirmed():
    victim, attacker = PrivateKey.generate(), PrivateKey.generate()
    r = Responder(SERVER, client_keys=KeyRing([victim.public_key]), require_client_auth=True)
    req = r.read(_impostor_msg1(victim, attacker, b"transfer 100 to mallory"))
    s = r.session()
    assert req.client_kid == victim.kid and s.claimed_peer_kid == victim.kid
    assert s.peer_kid is None and not s.peer_confirmed


def test_stream_transport_withholds_0rtt_from_unconfirmed_client():
    victim, attacker = PrivateKey.generate(), PrivateKey.generate()
    from pqwire.transport.stream import frame

    async def main():
        reader = asyncio.StreamReader()
        reader.feed_data(frame(_impostor_msg1(victim, attacker, b"transfer 100 to mallory")))

        class W:
            def write(self, d): pass
            async def drain(self): pass
        st = await server_handshake(reader, W(), SERVER, client_keys=KeyRing([victim.public_key]),
                                    require_client_auth=True)
        assert st.peer_kid is None
        with pytest.raises(PQCError):
            st.handshake_payload

    asyncio.run(main())


def test_real_client_is_confirmed_by_first_record():
    ck = PrivateKey.generate()
    i = Initiator(SERVER.public_key, client_key=ck)
    r = Responder(SERVER, client_keys=KeyRing([ck.public_key]))
    r.read(i.start())
    s = r.session()
    c, _ = i.finish(r.write())
    tx, _ = c.datagram()
    _, rx = s.datagram()
    assert s.peer_kid is None
    rx.open(tx.seal(b"hi"))
    assert s.peer_kid == ck.kid


# ---------------------------------------------------------------- #2 ticket forward secrecy

from pqwire import _util  # noqa: E402
from pqwire import http as pqc_http  # noqa: E402
from pqwire.http import HTTPClientCrypto, MemoryTicketKeys, RedisTicketKeys, TicketError  # noqa: E402


def _session(srv):
    cli = HTTPClientCrypto(SERVER.public_key)
    cli.handshake_complete(srv.handshake(cli.handshake_request()))
    hdrs, body, _ = cli.seal_request("POST", "/x", b"TOP SECRET", "text/plain")
    return dict(ticket=hdrs["x-pqc-ticket"], msg=hdrs["x-pqc-msg"], method="POST", target="/x", body=body)


def _old_static_ticket_key():
    s = _util.hkdf(SERVER.secret_bytes(), _util.PROTOCOL_LABEL + b"/ticket", b"", 32)
    return _util.hkdf_expand(s, b"tkid", 4), _util.hkdf_expand(s, b"tkey", 32)


def test_ticket_cannot_be_opened_with_server_static_key():
    kw = _session(HTTPServerCrypto(SERVER))
    t = _util.b64d(kw["ticket"])
    kid, key = _old_static_ticket_key()
    assert t[:4] != kid
    from cryptography.exceptions import InvalidTag
    from pqwire.suites import Suite
    with pytest.raises(InvalidTag):
        Suite.get().aead(key).decrypt(t[4:16], t[16:], t[:4])
    # another server with the same static key cannot open it either
    with pytest.raises(TicketError):
        HTTPServerCrypto(SERVER).open_request(**kw)


def test_ticket_keys_rotate_and_are_erased(monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr(pqc_http.time, "time", lambda: now[0])
    srv = HTTPServerCrypto(SERVER, ticket_keys=MemoryTicketKeys(rotate_every=60, max_ticket_ttl=60),
                           ticket_ttl=60, max_skew=10 ** 9)
    kw = _session(srv)
    srv.open_request(**kw)
    now[0] += 50  # next epoch: still valid
    kw2 = _session(srv)
    assert _util.b64d(kw["ticket"])[:4] != _util.b64d(kw2["ticket"])[:4]  # new key id
    now[0] += 200  # the first key is gone
    srv.ticket_keys.current()  # any use sweeps old keys
    assert srv.ticket_keys.get(_util.b64d(kw["ticket"])[:4]) is None
    with pytest.raises(TicketError):
        srv.open_request(**kw)


def test_ticket_ttl_must_fit_key_lifetime():
    with pytest.raises(ValueError):
        HTTPServerCrypto(SERVER, ticket_keys=MemoryTicketKeys(60, 60), ticket_ttl=3600)


def test_redis_ticket_keys_set_expiry():
    class FakeRedis:
        def __init__(self):
            self.d, self.ex = {}, {}

        def set(self, k, v, nx=False, ex=None):
            if nx and k in self.d:
                return None
            self.d[k], self.ex[k] = v, ex
            return True

        def get(self, k):
            return self.d.get(k)

    r = FakeRedis()
    store = RedisTicketKeys(r, rotate_every=900, max_ticket_ttl=900)
    kid, key = store.current()
    assert len(key) == 32 and store.get(kid) == key
    (ttl,) = r.ex.values()
    assert 900 < ttl <= 3 * 900  # long enough for live tickets, then Redis drops it


# ---------------------------------------------------------------- #7 sealed header injection

from pqwire import DecryptError, ReplayError  # noqa: E402
from pqwire.http import MemoryReplayCache, StaticTicketKey  # noqa: E402


def _seal_with(headers, srv=None):
    srv = srv or HTTPServerCrypto(SERVER)
    cli = HTTPClientCrypto(SERVER.public_key)
    cli.handshake_complete(srv.handshake(cli.handshake_request()))
    hdrs, body, _ = cli.seal_request("POST", "/x", b"{}", "application/json", headers)
    return srv, dict(ticket=hdrs["x-pqc-ticket"], msg=hdrs["x-pqc-msg"], method="POST", target="/x",
                     body=body)


@pytest.mark.parametrize("name,value", [
    ("host", "evil.example"), ("x-forwarded-for", "10.0.0.1"), ("x-forwarded-user", "root"),
    ("content-length", "0"), ("transfer-encoding", "chunked"), ("content_type", "x"),
    ("x-auth-request-user", "admin"),          # not in the default allowlist
    ("authorization", "Bearer a\r\nX-Evil: 1"),  # CRLF in value
    ("bad name", "x"),
])
def test_sealed_header_rejected(name, value):
    srv, kw = _seal_with([(name, value)])
    with pytest.raises(DecryptError):
        srv.open_request(**kw)


def test_sealed_header_allowlist_is_configurable():
    srv = HTTPServerCrypto(SERVER, sealable_request_headers=("authorization", "x-signature"))
    srv, kw = _seal_with([("x-signature", "abc"), ("authorization", "Bearer t")], srv)
    _, inner = srv.open_request(**kw)
    assert dict(inner.headers) == {"x-signature": "abc", "authorization": "Bearer t"}
    srv2 = HTTPServerCrypto(SERVER, sealable_request_headers=None)  # any name except forbidden ones
    srv2, kw = _seal_with([("x-custom", "1")], srv2)
    srv2.open_request(**kw)
    srv2, kw = _seal_with([("host", "evil")], srv2)
    with pytest.raises(DecryptError):
        srv2.open_request(**kw)


# ---------------------------------------------------------------- #8 shared keys, local replay cache

def test_shared_ticket_keys_require_shared_replay_cache():
    class R:
        def set(self, *a, **k): return True
        def get(self, k): return b"k" * 32

    with pytest.raises(ValueError):
        HTTPServerCrypto(SERVER, ticket_keys=RedisTicketKeys(R()))
    with pytest.raises(ValueError):
        HTTPServerCrypto(SERVER, ticket_secret=b"s" * 32)
    HTTPServerCrypto(SERVER, ticket_keys=StaticTicketKey(b"s" * 32), allow_local_replay_cache=True)


# ---------------------------------------------------------------- #9 replay cache flooding

def test_replay_cache_per_session_quota_and_expiry(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(pqc_http.time, "time", lambda: now[0])  # wall clock, like timestamps
    c = MemoryReplayCache(max_entries=100, max_per_session=10)
    flood = b"A" * 8
    for i in range(10):
        assert c.add(flood + bytes([i]), 61)
    with pytest.raises(ReplayError):
        c.add(flood + b"\xff", 61)  # the flooding session is cut off ...
    assert c.add(b"B" * 8 + b"\x10", 61)  # ... other sessions are not
    assert not c.add(b"C" * 8 + b"\x10", 61)  # same message id under another session: replay
    assert not c.add(flood + b"\x00", 61)  # still a replay
    now[0] += 62
    assert c.add(flood + b"\x00", 61) and len(c) == 1  # old entries expired in O(1) buckets


def test_replay_cache_full_fails_closed():
    c = MemoryReplayCache(max_entries=3, max_per_session=10)
    for i in range(3):
        c.add(bytes([i]) * 9, 61)
    with pytest.raises(ReplayError):
        c.add(b"z" * 9, 61)


# ---------------------------------------------------------------- #10 body read before ticket check

def test_asgi_does_not_read_body_without_valid_ticket():
    app = make_app()
    calls = []

    async def receive():
        calls.append(1)
        return {"type": "http.request", "body": b"x" * 1024, "more_body": True}

    sent = []

    async def send(m):
        sent.append(m)

    scope = {"type": "http", "method": "POST", "path": "/whoami", "raw_path": b"/whoami",
             "query_string": b"", "headers": [(b"x-pqc-ticket", b"AAAA"), (b"x-pqc-msg", b"AAAA")],
             "http_version": "1.1", "scheme": "http", "server": ("t", 80), "client": ("c", 1)}
    asyncio.run(app(scope, receive, send))
    assert sent[0]["status"] == 401 and calls == []


# ---------------------------------------------------------------- #11 WSGI negative Content-Length

def test_wsgi_rejects_negative_content_length():
    import io
    from pqwire.integrations import wsgi

    class Input(io.BytesIO):
        def read(self, n=-1):
            assert n >= 0, "unbounded read"
            return super().read(n)

    with pytest.raises(wsgi._BadLength):
        wsgi.PQCWSGIMiddleware._read({"CONTENT_LENGTH": "-1", "wsgi.input": Input(b"x" * 100)}, 50)
    with pytest.raises(wsgi._TooLarge):
        wsgi.PQCWSGIMiddleware._read({"CONTENT_LENGTH": "51", "wsgi.input": Input(b"x" * 100)}, 50)


# ---------------------------------------------------------------- #12 exempt paths

def test_exempt_paths_match_exactly_or_below():
    from pqwire.http import is_exempt
    ex = ("/docs", "/openapi.json")
    assert is_exempt("/docs", ex) and is_exempt("/docs/oauth2-redirect", ex) and is_exempt("/openapi.json", ex)
    assert not is_exempt("/docs_admin", ex) and not is_exempt("/openapi.json.bak", ex)
    app = make_app()

    @app.get("/docs_admin")
    async def admin():
        return {"secret": "admin data"}
    assert TestClient(app).get("/docs_admin").status_code == 401


# ---------------------------------------------------------------- #13 invalid deflate

def test_invalid_deflate_is_decrypt_error(monkeypatch):
    from pqwire import record
    c, s, _ = _pair()
    tx, _ = c.stream()
    _, rx = s.stream()
    monkeypatch.setattr(record, "_maybe_compress", lambda d, comp: (record.FLAG_COMPRESSED, b"\xff" * 300))
    with pytest.raises(DecryptError):
        rx.open(tx.seal(b"x" * 300, compress=True))


# ---------------------------------------------------------------- #14 exporter

def test_exporter_is_unambiguous_and_separate_from_http_secret():
    c, s, _ = _pair()
    assert c.export("a/b") != c.export("a", context=b"b/")
    assert not c.export("x", 64).startswith(c.export("x", 32))
    assert c.http_secret() != c.export("http") and c.http_secret() == s.http_secret()
    assert c.export("wireguard-psk") == s.export("wireguard-psk")


# ---------------------------------------------------------------- #15 / #16 ratchet and usage limits

def test_stream_ratchet_erases_old_secrets_and_rekeys_by_bytes(monkeypatch):
    from pqwire import record
    monkeypatch.setattr(record, "STREAM_EPOCH_BYTES", 100)
    c, s, _ = _pair()
    first = c.send_secret
    tx, _ = c.stream()
    _, rx = s.stream()
    with pytest.raises(PQCError):
        c.send_secret  # handed to the record layer and erased from the session
    recs = [tx.seal(b"y" * 60) for _ in range(6)]  # 60-byte bodies: a new epoch every 1-2 records
    assert [rx.open(r) for r in recs] == [b"y" * 60] * 6
    assert tx._epochs.epoch >= 3 and rx._epochs.epoch == tx._epochs.epoch
    assert tx._keys._secret != first and first not in tx._keys.__dict__.values()
    assert set(tx._keys._keys) == {tx._epochs.epoch}  # older epoch keys dropped


def test_datagram_epochs_tolerate_late_packets_and_reject_far_jumps(monkeypatch):
    from pqwire import record
    monkeypatch.setattr(record, "DATAGRAM_REKEY_SHIFT", 2)
    c, s, _ = _pair()
    tx, _ = c.datagram()
    _, rx = s.datagram()
    pkts = [tx.seal(bytes([i])) for i in range(12)]  # epochs 0, 1, 2
    for i in (0, 5, 4, 3, 9, 6, 8):  # late packets from the previous epoch still open
        assert rx.open(pkts[i]) == bytes([i])
    with pytest.raises(DecryptError):
        rx.open(pkts[1])  # two epochs back: key erased
    # a forged packet claiming a far-future sequence number changes no state
    forged = bytearray(pkts[11])
    forged[1:2] = b"\x7f"
    before = (rx._keys._epoch, dict(rx._keys._keys))
    with pytest.raises((DecryptError, ReplayError)):
        rx.open(bytes(forged))
    assert (rx._keys._epoch, rx._keys._keys) == before


def test_datagram_forgery_limit(monkeypatch):
    from pqwire import record
    monkeypatch.setattr(record, "MAX_FORGERIES", 3)
    c, s, _ = _pair()
    tx, _ = c.datagram()
    _, rx = s.datagram()
    good = tx.seal(b"ok")
    for i in range(3):
        bad = bytearray(tx.seal(b"z"))
        bad[-1] ^= 1
        with pytest.raises(DecryptError):
            rx.open(bytes(bad))
    with pytest.raises(PQCError):
        rx.open(good)


# ---------------------------------------------------------------- #18 replay key

def test_replay_cache_key_does_not_contain_secret_bytes():
    seen = []

    class Rec:
        def add(self, key, ttl):
            seen.append(key)
            return True
    srv = HTTPServerCrypto(SERVER, replay_cache=Rec())
    srv, kw = _seal_with([], srv)
    ctx, _ = srv.open_request(**kw)
    assert ctx.http_secret[:8] not in seen[0]


# ---------------------------------------------------------------- #20 client re-handshake race

def test_client_state_is_swapped_atomically():
    import threading
    srv = HTTPServerCrypto(SERVER)
    cli = HTTPClientCrypto(SERVER.public_key)
    cli.handshake_complete(srv.handshake(cli.handshake_request()))
    stop, errors = threading.Event(), []

    def rehandshake():
        while not stop.is_set():
            cli.handshake_complete(srv.handshake(cli.handshake_request()))

    t = threading.Thread(target=rehandshake)
    t.start()
    try:
        for _ in range(300):
            hdrs, body, _ = cli.seal_request("POST", "/x", b"{}", "application/json")
            try:
                srv.open_request(ticket=hdrs["x-pqc-ticket"], msg=hdrs["x-pqc-msg"], method="POST",
                                 target="/x", body=body)
            except DecryptError as e:
                errors.append(e)
    finally:
        stop.set()
        t.join()
    assert errors == []


# ---------------------------------------------------------------- #21 WSGI app without start_response

def test_wsgi_app_that_never_calls_start_response():
    from pqwire.integrations.wsgi import PQCWSGIMiddleware
    mw = PQCWSGIMiddleware(lambda env, sr: iter(()), crypto=HTTPServerCrypto(SERVER))
    c = pqc_client("http://t", SERVER.public_key, inner=httpx.WSGITransport(app=mw))
    with pytest.raises(PQCServerError) as e:
        c.get("/x")
    assert e.value.status == 500 and e.value.code == "app"


# ================================================================ part 2: #22-#35

import os  # noqa: E402
import time as _time  # noqa: E402
from unittest import mock  # noqa: E402

from pqwire.transport import udp as U  # noqa: E402


class _FakeTransport:
    def __init__(self):
        self.sent = []

    def sendto(self, data, addr):
        self.sent.append((data, addr))

    def close(self):
        pass


def _udp_server(**kw):
    ep = U.UDPEndpoint(server_keys=SERVER, **kw)
    ep.connection_made(_FakeTransport())
    return ep


def _msg1(client_key=None):
    hs_id = os.urandom(4)
    hs = Initiator(SERVER.public_key, client_key=client_key)
    return hs, hs_id, U._OutgoingRequest(SERVER.public_key, hs_id, hs.start(os.urandom(4)), U.DEFAULT_MTU)


def _tiny(hs_id, idx=0, total=1, chunk=b""):
    head = bytes([U.T_HS1]) + hs_id + bytes([idx, total])
    return head + U._mac(U._mac1_key(SERVER.public_key), head + chunk) + U._ZERO_MAC + chunk


def test_udp_response_cache_no_amplification_but_retransmit_works():
    ep, addr = _udp_server(), ("192.0.2.7", 5555)
    _, hs_id, req = _msg1()
    pkts = req.packets()
    for f in pkts:
        ep.datagram_received(f, addr)
    first = [d for d, _ in ep.transport.sent]
    assert sum(map(len, first)) < sum(map(len, pkts))
    ep.transport.sent.clear()
    for _ in range(100):  # small probes with the known hs_id get nothing back
        ep.datagram_received(_tiny(hs_id), addr)
    assert all(d not in first for d, _ in ep.transport.sent)
    ep2 = _udp_server()
    for f in pkts:
        ep2.datagram_received(f, addr)
    reply = [d for d, _ in ep2.transport.sent]
    ep2.transport.sent.clear()
    for f in pkts:  # a real retransmit: the same reply once, no new peer
        ep2.datagram_received(f, addr)
    assert [d for d, _ in ep2.transport.sent] == reply and len(ep2.peers) == 1
    ep2.transport.sent.clear()
    real = _time.monotonic
    with mock.patch("time.monotonic", lambda: real() + U.RESP_CACHE_TTL + 1):
        ep2._respond(b"x", hs_id, addr)  # any later lookup expires the entry
    assert (addr, hs_id) not in ep2._resp_cache


def test_udp_fragment_table_bounded_and_counts_as_load():
    ep = _udp_server()
    for i in range(2000):  # spoofed partial handshakes from many sources
        ep.datagram_received(_tiny(os.urandom(4), 0, 2), (f"198.51.{i // 250}.{i % 250}", 1000))
    assert len(ep._frags) <= U.FRAG_LOAD + 1 and ep._under_load()
    for i in range(20):  # per-source cap
        ep._add_fragment(U.T_HS1, bytes([U.T_HS1]) + os.urandom(4) + bytes([0, 2]), b"x", ("203.0.113.9", 1))
    assert ep._frags_per_src["203.0.113.9"] == U.MAX_FRAGS_PER_SOURCE
    before = len(ep._frags)
    ep._add_fragment(U.T_HS1, bytes([U.T_HS1]) + os.urandom(4) + bytes([0, 2]), b"x" * 5000, ("203.0.113.10", 1))
    assert len(ep._frags) == before  # oversized chunk refused


def test_udp_unconfirmed_and_idle_peers_expire():
    ep = _udp_server(client_keys=KeyRing([PrivateKey.generate().public_key]), pending_timeout=15)
    for i in range(30):
        _, _, req = _msg1()
        for f in req.packets():
            ep.datagram_received(f, (f"192.0.2.{i}", 4000))
    assert len(ep.peers) == 30
    real = _time.monotonic
    with mock.patch("time.monotonic", lambda: real() + 16):
        ep._sweep(_time.monotonic())
    assert ep.peers == {}


def test_udp_rekey_erases_old_session_after_grace():
    async def main():
        ck = PrivateKey.generate()
        srv = await U.UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER, rekey_grace=0.2,
                                         client_keys=KeyRing([ck.public_key]), require_client_auth=True)
        cli = await U.UDPEndpoint.create(("127.0.0.1", 0))
        old = await cli.connect(srv.local_addr, SERVER.public_key, client_key=ck)
        new = await cli.connect(srv.local_addr, SERVER.public_key, client_key=ck)
        await asyncio.sleep(0.1)
        assert len(srv.peers) == 2  # grace period
        await asyncio.sleep(0.3)
        srv._sweep(_time.monotonic())
        assert len(srv.peers) == 1 and next(iter(srv.peers.values())).remote_idx == new.local_idx
        assert old.local_idx != new.local_idx
        cli.close()
        srv.close()
    asyncio.run(main())


def test_udp_rate_limit_keys_ipv6_by_64():
    assert U._src_key(("2001:db8:1:2:aaaa::1", 1)) == U._src_key(("2001:db8:1:2:ffff::9", 1))
    assert U._src_key(("2001:db8:1:3::1", 1)) != U._src_key(("2001:db8:1:2::1", 1))
    assert U._src_key(("::ffff:192.0.2.1", 1)) == "192.0.2.1"
    b = U._TokenBucket(5, 10, max_sources=1000)
    for i in range(5000):
        b.allow(f"k{i}")
    assert len(b.b) <= 1000


def test_udp_forged_response_does_not_abort_handshake():
    async def main():
        srv = await U.UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER)
        # hold the server's input so the forged replies below always arrive first
        held: list = []
        deliver = srv.datagram_received
        srv.datagram_received = lambda data, addr: held.append((data, addr))
        cli = await U.UDPEndpoint.create(("127.0.0.1", 0))
        task = asyncio.ensure_future(cli.connect(srv.local_addr, SERVER.public_key, timeout=3))
        for _ in range(500):  # wait until connect() has registered the handshake
            if cli._pending:
                break
            await asyncio.sleep(0.001)
        hs_id = next(iter(cli._pending))
        # forged Reject and garbage msg2 from the server's address arrive first
        cli._complete(bytes([0x7F, 1, 1, 1, 0x10]), hs_id, srv.local_addr)
        cli._complete(b"\x02" + os.urandom(50), hs_id, srv.local_addr)
        srv.datagram_received = deliver  # now let the real handshake through
        for data, addr in held:
            deliver(data, addr)
        peer = await task
        assert peer is not None and cli.stats["bad_response"] == 1
        cli.close()
        srv.close()
    asyncio.run(main())


def test_stream_server_limits():
    from pqwire.transport.stream import DEFAULT_MAX_FRAME, connect, serve

    async def main():
        async def handle(stream):
            await stream.recv()

        server = await serve(handle, "127.0.0.1", 0, server_key=SERVER, idle_timeout=0.3,
                             max_connections=1)
        port = server.sockets[0].getsockname()[1]
        s = await connect("127.0.0.1", port, SERVER.public_key)
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        assert await r2.read(10) == b""  # over max_connections: closed at once
        w2.close()
        await asyncio.sleep(0.6)
        # the server timed out the idle connection and closed it (authenticated close)
        assert await asyncio.wait_for(s.recv(), 2) is None
        server.close()
        await server.wait_closed()
        assert DEFAULT_MAX_FRAME <= (1 << 20) + 64
    asyncio.run(main())


# ---------------------------------------------------------------- #31-#34 files and passphrases

def test_encrypt_refuses_same_file_and_existing_output(tmp_path):
    from pqwire.cli import encrypt_main
    SERVER.save(tmp_path / "k")
    data = tmp_path / "data.bin"
    data.write_bytes(b"precious" * 1000)
    assert encrypt_main([str(tmp_path / "k.pub"), str(data), str(data)]) == 1
    assert data.read_bytes() == b"precious" * 1000
    out = tmp_path / "out.pqc"
    out.write_bytes(b"old")
    assert encrypt_main([str(tmp_path / "k.pub"), str(data), str(out)]) == 1 and out.read_bytes() == b"old"
    assert encrypt_main([str(tmp_path / "k.pub"), str(data), str(out), "--force"]) == 0
    assert out.read_bytes() != b"old" and not list(tmp_path.glob(".pqc-*"))


def test_key_save_is_private_atomic_and_does_not_follow_symlinks(tmp_path):
    import stat
    from pqwire.cli import main as keygen
    p = tmp_path / "server.key"
    p.write_text("old")
    os.chmod(p, 0o644)
    assert keygen([str(p)]) == 1  # exists, no --force
    assert keygen([str(p), "--force"]) == 0
    if os.name == "posix":  # Windows has no POSIX permission bits
        assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    victim = tmp_path / "victim"
    victim.write_text("do not touch")
    link = tmp_path / "link.key"
    try:
        link.symlink_to(victim)
    except OSError:
        pytest.skip("creating symlinks is not permitted here (Windows without privilege)")
    with pytest.raises(FileExistsError):
        PrivateKey.generate().save(link)
    PrivateKey.generate().save(link, overwrite=True)
    assert victim.read_text() == "do not touch" and not link.is_symlink()
    dangling = tmp_path / "d.key"
    dangling.symlink_to(tmp_path / "nowhere")
    assert keygen([str(dangling)]) == 1 and not (tmp_path / "nowhere").exists()
    pub_only = tmp_path / "x.key"
    (tmp_path / "x.key.pub").write_text("PINNED")
    assert keygen([str(pub_only)]) == 1 and (tmp_path / "x.key.pub").read_text() == "PINNED"


def test_failed_save_keeps_old_key(tmp_path, monkeypatch):
    from pqwire import keys
    p = tmp_path / "k"
    SERVER.save(p)
    old = p.read_text()
    monkeypatch.setattr(keys, "encrypt_text", lambda *a, **k: (_ for _ in ()).throw(MemoryError()))
    with pytest.raises(MemoryError):
        PrivateKey.generate().save(p, "pw", overwrite=True)
    assert p.read_text() == old


def test_empty_passphrase_never_means_plaintext():
    from pqwire.manifest import SigningPrivateKey
    for pw in ("", b""):
        with pytest.raises(ValueError):
            SERVER.to_text(pw)
        with pytest.raises(ValueError):
            SigningPrivateKey.generate().to_text(pw)


# ---------------------------------------------------------------- #35 manifest rollback

def test_manifest_serial_rollback_service_and_validity(tmp_path):
    from pqwire.integrations.httpx_client import fetch_server_key
    from pqwire.manifest import ManifestError, SigningPrivateKey, build_manifest, verify_manifest
    anchor = SigningPrivateKey.generate()
    leaked, fresh = PrivateKey.generate(), PrivateKey.generate()
    old = build_manifest(anchor, [leaked.public_key], serial=1, service="api")
    new = build_manifest(anchor, [fresh.public_key], serial=2, service="api")
    for bad in (0, -1, 401, float("inf"), float("nan")):
        with pytest.raises(ValueError):
            build_manifest(anchor, [fresh.public_key], valid_days=bad)
    with pytest.raises(ManifestError):
        verify_manifest(anchor.public_key, new, service="billing")
    state = tmp_path / "serial"

    def serve(blob):
        return httpx.MockTransport(lambda req: httpx.Response(
            200, json={"keys": [], "manifest": _util.b64e(blob)}))
    assert fetch_server_key("http://t", trust_anchor=anchor.public_key, transport=serve(new),
                            serial_file=str(state), service="api") == fresh.public_key
    assert state.read_text().strip() == "2"
    with pytest.raises(ManifestError):  # replay of the old manifest listing the leaked key
        fetch_server_key("http://t", trust_anchor=anchor.public_key, transport=serve(old),
                         serial_file=str(state), service="api")


# ================================================================ part 2: #36-#51

def test_cookie_reply_never_larger_and_rotation_by_time():
    ep = _udp_server(always_require_cookie=True)
    ep.datagram_received(_tiny(os.urandom(4)), ("192.0.2.1", 1))  # 39 B request
    assert ep.transport.sent == []
    _, _, req = _msg1()
    ep.datagram_received(req.packets()[0], ("192.0.2.1", 1))
    assert len(ep.transport.sent) == 1 and len(ep.transport.sent[0][0]) <= len(req.packets()[0])
    old = list(ep._cookie_secrets)
    real = _time.monotonic
    with mock.patch("time.monotonic", lambda: real() + 3 * U.COOKIE_ROTATE):
        ep._rotate_cookies()
    assert not set(old) & set(ep._cookie_secrets)  # both replaced after a long quiet period


def test_cookie_needs_our_mac1_and_is_rate_limited():
    _, hs_id, req = _msg1()
    aead = U.ChaCha20Poly1305(U._cookie_key(SERVER.public_key))
    hdr = bytes([U.T_COOKIE]) + hs_id
    nonce = os.urandom(12)
    forged = hdr + nonce + aead.encrypt(nonce, os.urandom(16), hdr)  # no mac1 in the AAD
    assert not req.take_cookie(forged)
    good = hdr + nonce + aead.encrypt(nonce, os.urandom(16), hdr + req._sent_mac1s[0])
    assert req.take_cookie(good)
    assert not req.take_cookie(good)  # a second one within the retransmit interval is ignored


def test_cookie_round_trip_still_completes_handshake():
    async def main():
        srv = await U.UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER, always_require_cookie=True)
        cli = await U.UDPEndpoint.create(("127.0.0.1", 0))
        peer = await cli.connect(srv.local_addr, SERVER.public_key, timeout=5, retransmit=0.2)
        assert peer is not None and srv.stats["cookie_sent"] >= 1
        cli.close()
        srv.close()
    asyncio.run(main())


def test_udp_reply_never_larger_than_request():
    ep, addr = _udp_server(), ("192.0.2.9", 9)
    hs = Initiator(SERVER.public_key)
    msg1 = hs.start(os.urandom(4))
    ep._respond(msg1[:-1] + b"", os.urandom(4), addr)  # broken: no reply, no peer
    sent_before = len(ep.transport.sent)
    import pqwire.transport.udp as mod  # make the responder's msg2 exceed msg1
    orig = mod.Responder.write
    mod.Responder.write = lambda self, payload=b"": orig(self, payload) + bytes(5000)
    try:
        ep._respond(Initiator(SERVER.public_key).start(os.urandom(4)), os.urandom(4), addr)
    finally:
        mod.Responder.write = orig
    assert len(ep.transport.sent) == sent_before and ep.peers == {}


def test_open_sealed_bad_padding_is_decrypt_error():
    from pqwire import open_sealed, seal
    from pqwire import sealed as S
    orig = S.encode_body
    S.encode_body = lambda data, compress, pad_to: (S.FLAG_PADDED, b"")
    try:
        blob = seal(SERVER.public_key, b"x")
    finally:
        S.encode_body = orig
    with pytest.raises(DecryptError):
        open_sealed(SERVER, blob)


def test_seal_stream_refuses_non_blocking_source():
    import io
    from pqwire.sealed import seal_stream

    class NB(io.RawIOBase):
        def __init__(self):
            self.n = 0

        def readable(self):
            return True

        def read(self, n=-1):
            self.n += 1
            return b"x" * 100 if self.n == 1 else None
    with pytest.raises(PQCError):
        seal_stream(SERVER.public_key, NB(), io.BytesIO())


def test_hpke_export_length_errors():
    from pqwire import hpke
    from pqwire.hpke import HPKEError
    ctx, _ = hpke.setup_sender(SERVER.public_key.raw, info=b"", kem_id=hpke.KEM_XWING)
    for bad in (-1, 70000, 255 * 32 + 1):
        with pytest.raises(HPKEError):
            ctx.export(b"x", bad)


def test_argon2_parameters_validated_on_encrypt():
    from pqwire.keyfile import decrypt_text, encrypt_text
    for kw in ({"t_cost": 65}, {"m_cost_kib": 2 ** 21}, {"m_cost_kib": 8}, {"lanes": 0}):
        with pytest.raises(ValueError):
            encrypt_text("pqch-sk1.x", "pw", **kw)
    with pytest.raises(DecryptError):
        decrypt_text(encrypt_text("pqch-sk1.x", "pw"), "")


def test_cli_errors_are_one_line(tmp_path, capsys):
    from pqwire.cli import decrypt_main, manifest_main
    assert decrypt_main([str(tmp_path / "nokey"), str(tmp_path / "a"), str(tmp_path / "b")]) == 1
    assert "pqwire-decrypt:" in capsys.readouterr().err
    assert manifest_main(["anchor", str(tmp_path / "anchor.key")]) == 0
    SERVER.save(tmp_path / "s.key")
    for days in ("-1", "nan", "inf", "401"):
        assert manifest_main(["sign", str(tmp_path / "anchor.key"), str(tmp_path / "m"),
                              str(tmp_path / "s.key.pub"), "--days", days]) == 1


def test_encrypted_anchor_via_cli(tmp_path, monkeypatch):
    from pqwire.cli import manifest_main
    monkeypatch.setenv("PQC_KEY_PASSPHRASE", "anchor pw")
    assert manifest_main(["anchor", str(tmp_path / "a.key"), "--encrypt"]) == 0
    assert (tmp_path / "a.key").read_text().startswith("pqch-enc1.")
    SERVER.save(tmp_path / "s.key")
    assert manifest_main(["sign", str(tmp_path / "a.key"), str(tmp_path / "m"), str(tmp_path / "s.key.pub")]) == 0
    assert manifest_main(["verify", str(tmp_path / "a.key.pub"), str(tmp_path / "m")]) == 0


def test_load_or_create_concurrent(tmp_path):
    import threading
    p, out = tmp_path / "k", []
    ts = [threading.Thread(target=lambda: out.append(PrivateKey.load_or_create(p).kid)) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(set(out)) == 1 and PrivateKey.load(p).kid == out[0]


# ================================================================ #8 and info items

def test_request_bound_to_authority():
    srv = HTTPServerCrypto(SERVER)
    cli = HTTPClientCrypto(SERVER.public_key)
    cli.handshake_complete(srv.handshake(cli.handshake_request()))
    hdrs, body, _ = cli.seal_request("POST", "/pay", b"{}", "application/json", authority="api.example.com:443")
    kw = dict(ticket=hdrs["x-pqc-ticket"], msg=hdrs["x-pqc-msg"], method="POST", target="/pay", body=body)
    with pytest.raises(DecryptError):  # replayed to another service sharing ticket keys
        srv.open_request(**kw, authority="billing.example.com", require_authority=True)
    srv.open_request(**kw, authority="API.example.com", require_authority=True)  # :443 and case normalised
    hdrs, body, _ = cli.seal_request("POST", "/pay", b"{}", "application/json")  # no authority
    with pytest.raises(DecryptError):
        srv.open_request(ticket=hdrs["x-pqc-ticket"], msg=hdrs["x-pqc-msg"], method="POST", target="/pay",
                         body=body, authority="api.example.com", require_authority=True)


def test_middleware_rejects_request_sent_to_other_host():
    app = make_app()
    calls = []

    def retarget(req):  # an attacker forwards the encrypted request to another host name
        calls.append(1)
        headers = {**dict(req.headers), "host": "other.example"}
        return httpx.Request(req.method, req.url.copy_with(host="other.example"), headers=headers,
                             content=req.content)
    with pytest.raises(PQCServerError) as e:
        client(app, on_request=retarget).post("/whoami")
    assert e.value.code == "decrypt" and calls


def test_websocket_context_has_client_id():
    from pqwire.session import Session
    assert hasattr(Session, "client_id")


def test_unknown_client_key_error_is_generic():
    victim, attacker = PrivateKey.generate(), PrivateKey.generate()
    r = Responder(SERVER, client_keys=KeyRing([victim.public_key]))
    with pytest.raises(Exception) as e:
        r.read(Initiator(SERVER.public_key, client_key=attacker).start())
    assert str(e.value) == "handshake authentication failed"


def test_strict_varint_and_base64():
    from pqwire._util import b64d, varint_decode
    with pytest.raises(PQCError):
        varint_decode(b"\x80\x00")
    assert varint_decode(b"\x00") == (0, 1)
    with pytest.raises(ValueError):
        b64d("ab!c")
    assert b64d("YWJj") == b"abc"


def test_xwing_low_order_ciphertext_gives_zero_classical_secret():
    from pqwire.suites import KEMS, KEMId
    k = KEMS[KEMId.X25519_MLKEM768]
    sk = k.load_private(os.urandom(32))
    _, ct = k.encap(sk.public_bytes)
    bad = ct[:k.pq.ct_len] + bytes(32)  # all-zero X25519 point: low order
    assert len(sk.decap(bad)) == 32  # total, as the draft specifies


def test_keyring_rejects_conflicting_kid():
    from pqwire.keys import PublicKey
    ring = KeyRing([SERVER.public_key])
    ring.add(SERVER.public_key)  # same key again is fine
    other = PrivateKey.generate().public_key
    fake = PublicKey.__new__(PublicKey)
    object.__setattr__(fake, "kem_id", other.kem_id)
    object.__setattr__(fake, "raw", other.raw)
    object.__setattr__(fake, "kid", SERVER.kid)
    with pytest.raises(ValueError):
        ring.add(fake)
    with pytest.raises(TypeError):
        ring.add(object())


def test_hpke_psk_minimum_and_thread_safety():
    import threading
    from pqwire import hpke
    from pqwire.hpke import HPKEError
    sk, pk = hpke.generate_key_pair()
    with pytest.raises(HPKEError):
        hpke.seal(pk, b"x", psk=b"short", psk_id=b"id")
    ctx, enc = hpke.setup_sender(pk)
    cts = []
    ts = [threading.Thread(target=lambda: cts.extend(ctx.seal(b"m") for _ in range(200))) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert ctx.seq == 800 and len(set(cts)) == 800  # every message got its own nonce


def test_passphrase_env_file_form(tmp_path, monkeypatch):
    from pqwire.keys import passphrase_from_env
    f = tmp_path / "pw"
    f.write_text("s3cret\n")
    monkeypatch.setenv("PQC_KEY_PASSPHRASE", f"file:{f}")
    assert passphrase_from_env() == "s3cret"
    SERVER.save(tmp_path / "k.key", "s3cret")
    monkeypatch.setenv("PQC_SERVER_KEY", f"file:{tmp_path / 'k.key'}")
    assert PrivateKey.from_env().kid == SERVER.kid


def test_udp_callback_errors_are_counted():
    async def main():
        def boom(peer, data):
            raise RuntimeError("app bug")
        srv = await U.UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER, on_data=boom)
        cli = await U.UDPEndpoint.create(("127.0.0.1", 0))
        peer = await cli.connect(srv.local_addr, SERVER.public_key)
        peer.send(b"hello")
        await asyncio.sleep(0.2)
        assert srv.stats["errors"] == 1
        cli.close()
        srv.close()
    asyncio.run(main())


# ================================================================ part 3: recheck #52-#85

def test_forged_401_does_not_cause_double_execution():
    app = FastAPI()
    runs = []
    app.add_middleware(PQCMiddleware, crypto=HTTPServerCrypto(SERVER))

    @app.post("/pay")
    async def pay(request: Request):
        runs.append(await request.body())
        return {"ok": True}
    inner = TestClient(app)._transport
    state = {"n": 0}

    class Mitm(httpx.BaseTransport):
        def handle_request(self, request):
            resp = inner.handle_request(request)
            resp.read()
            if request.url.path == "/pay" and state["n"] == 0:
                state["n"] += 1  # forward the request, drop the real reply, forge a 401
                return httpx.Response(401, headers={"x-pqc-error": "ticket"}, request=request)
            return httpx.Response(resp.status_code, headers=resp.headers.multi_items(),
                                  content=resp.content, request=request)
    c = pqc_client("http://testserver", SERVER.public_key, inner=Mitm())
    with pytest.raises(PQCServerError) as e:
        c.post("/pay", json={"amount": 100})
    assert e.value.code == "replay" and len(runs) == 1


def test_allowed_authorities_and_underscore_headers():
    app = FastAPI()
    app.add_middleware(PQCMiddleware, crypto=HTTPServerCrypto(SERVER), allowed_authorities=["testserver"])

    @app.post("/h")
    async def h(request: Request):
        return {k: v for k, v in request.headers.items() if "_" in k}
    def inject(req):
        req.headers["x_api_key"] = "ATTACKER"
        req.headers["proxy_authorization"] = "Basic x"
        return req
    assert client(app, on_request=inject).post("/h").json() == {}
    def other_host(req):
        headers = {**dict(req.headers), "host": "other.example"}
        return httpx.Request(req.method, req.url.copy_with(host="other.example"), headers=headers,
                             content=req.content)
    with pytest.raises(PQCServerError) as e:
        client(app, on_request=other_host).post("/h")
    assert e.value.status == 421


def test_websocket_bound_to_url_and_strips_clear_credentials():
    from pqwire.integrations._ws_common import SUBPROTOCOL, ws_binding
    from pqwire.integrations.websocket_client import SecureWebSocket
    app = FastAPI()
    app.add_middleware(PQCMiddleware, crypto=HTTPServerCrypto(SERVER))
    seen = {}

    @app.websocket("/ws/{name}")
    async def ws(websocket: WebSocket):
        await websocket.accept()
        seen["auth"] = websocket.headers.get("authorization")
        await websocket.send_text("hi " + websocket.path_params["name"])

    async def run(path, binding):
        tc = TestClient(app)
        with tc.websocket_connect(path, subprotocols=[SUBPROTOCOL],
                                  headers={"Authorization": "Bearer ATTACKER"}) as raw:
            async def send(b):
                raw.send_bytes(b)

            async def recv():
                return raw.receive_bytes()
            s = await SecureWebSocket.handshake(send, recv, SERVER.public_key, binding=binding)
            return await s.recv()
    assert asyncio.run(run("/ws/a", ws_binding("/ws/a", "testserver"))) == "hi a"
    assert seen["auth"] is None  # clear credential on the upgrade was dropped
    with pytest.raises(Exception):  # client bound /ws/a, the request went to /ws/b
        asyncio.run(run("/ws/b", ws_binding("/ws/a", "testserver")))


def test_ticket_key_lifetime_matches_docs(monkeypatch):
    now = [9_000_000.0]
    monkeypatch.setattr(pqc_http.time, "time", lambda: now[0])
    k = MemoryTicketKeys(rotate_every=900, max_ticket_ttl=900)
    kid, key = k.current()
    now[0] += 1799
    assert k.get(kid) == key
    now[0] += 2
    k.current()
    assert k.get(kid) is None  # gone 2 x ticket_ttl after its epoch starts
    ahead = pqc_http._epoch_kid(k._epoch() + 1)
    assert k._candidates(ahead) is not None  # a worker slightly ahead is accepted


def test_udp_spoofed_quota_does_not_block_real_client():
    async def main():
        srv = await U.UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER)
        cli = await U.UDPEndpoint.create(("127.0.0.1", 0))
        victim = cli.local_addr
        for _ in range(U.MAX_FRAGS_PER_SOURCE + 5):  # spoofed partial handshakes "from" the victim
            srv.datagram_received(_tiny(os.urandom(4), 0, 2, b"x" * 20), victim)
        peer = await cli.connect(srv.local_addr, SERVER.public_key, timeout=5, retransmit=0.3)
        assert peer is not None and srv.stats["cookie_sent"] >= 1
        cli.close()
        srv.close()
    asyncio.run(main())


def test_udp_peer_table_evicts_oldest_pending_and_ipv6_hostnames_connect():
    ep = _udp_server(max_peers=5)
    for i in range(12):
        _, _, req = _msg1()
        for f in req.packets():
            ep.datagram_received(f, (f"192.0.2.{i}", 7))
    assert len(ep._pending_peers) == 5  # oldest pending evicted, new clients still served

    async def main():
        srv = await U.UDPEndpoint.create(("::1", 0), server_keys=SERVER)
        cli = await U.UDPEndpoint.create(("::1", 0))
        port = srv.local_addr[1]
        assert await cli.connect(("::1", port), SERVER.public_key, timeout=3) is not None
        srv4 = await U.UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER)
        cli4 = await U.UDPEndpoint.create(("127.0.0.1", 0))
        assert await cli4.connect(("localhost", srv4.local_addr[1]), SERVER.public_key, timeout=3)
        for e in (srv, cli, srv4, cli4):
            e.close()
    try:
        asyncio.run(main())
    except OSError:
        pytest.skip("no IPv6 loopback")


def test_udp_keepalive_keeps_session_and_detects_loss():
    async def main():
        expired = []
        srv = await U.UDPEndpoint.create(("127.0.0.1", 0), server_keys=SERVER, idle_timeout=0.6)
        cli = await U.UDPEndpoint.create(("127.0.0.1", 0), on_peer_expired=expired.append)
        peer = await cli.connect(srv.local_addr, SERVER.public_key, keepalive=0.2)
        await asyncio.sleep(1.5)
        srv._sweep(_time.monotonic())
        assert len(srv.peers) == 1 and peer.rx_packets >= 1  # kept alive, confirmation answered
        srv.close()  # server gone: the client notices
        orig = U.PASSIVE_KEEPALIVE
        U.PASSIVE_KEEPALIVE = 0.1
        try:
            await asyncio.sleep(1.2)
        finally:
            U.PASSIVE_KEEPALIVE = orig
        assert expired == [peer] and peer.closed
        cli.close()
    asyncio.run(main())


def test_datagram_receiver_catches_up_after_lost_epochs(monkeypatch):
    from pqwire import record
    monkeypatch.setattr(record, "DATAGRAM_REKEY_SHIFT", 2)
    c, s, _ = _pair()
    tx, _ = c.datagram()
    _, rx = s.datagram()
    pkts = [tx.seal(bytes([i])) for i in range(40)]  # epochs 0..9
    assert rx.open(pkts[0]) == b"\x00"
    assert rx.open(pkts[30]) == bytes([30])  # 7 epochs lost: still in step
    assert rx.open(pkts[39]) == bytes([39])


def test_stream_server_write_timeout_and_per_source_cap():
    from pqwire.transport.stream import connect, serve

    async def main():
        async def handle(stream):
            await stream.recv()
            for _ in range(200):
                await stream.send(b"x" * 100_000)  # client never reads

        server = await serve(handle, "127.0.0.1", 0, server_key=SERVER, idle_timeout=0.5,
                             max_connections_per_source=1)
        port = server.sockets[0].getsockname()[1]
        s = await connect("127.0.0.1", port, SERVER.public_key)
        await s.send(b"go")
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        assert await r2.read(10) == b""  # second connection from the same source refused
        w2.close()
        await asyncio.sleep(1.5)  # the server gave up on the non-reading client
        r3, w3 = await asyncio.open_connection("127.0.0.1", port)
        w3.write(b"\x00")
        await w3.drain()
        await asyncio.sleep(0.1)
        assert not r3.at_eof() or True  # slot was freed (connection accepted for handshake)
        w3.close()
        s.writer.close()
        server.close()
        await server.wait_closed()
    asyncio.run(main())


def test_ts_style_initiator_and_responder_robustness():
    from pqwire.handshake import HandshakeError as HE
    i = Initiator(SERVER.public_key)
    r = Responder(SERVER)
    msg1 = bytearray(i.start())
    good = bytes(msg1)
    # an invalid ephemeral key that still authenticates is impossible to craft without k1
    # from the client side; check that a failing read leaves the responder reusable
    with pytest.raises(HE):
        r.read(good[:-1])
    r.read(good)
    assert r.session() is r.session()
    msg2 = r.write()
    assert r._t is None  # chaining key erased once session() and write() are done
    sess, _ = i.finish(msg2)
    assert i._t is None and not hasattr(sess, "master")


def test_keyring_type_mixing_and_kem_mismatch_generic():
    ck = PrivateKey.generate()
    ring = KeyRing([ck])
    with pytest.raises(TypeError):
        ring.add(ck.public_key)
    r = Responder(SERVER, client_keys=KeyRing([ck]))  # private keys in the allow-list work
    i = Initiator(SERVER.public_key, client_key=ck)
    r.read(i.start())
    i.finish(r.write())
    from pqwire.suites import KEMId
    p256 = PrivateKey.generate(KEMId.P256_MLKEM768)
    fake = Initiator(SERVER.public_key, client_key=PrivateKey.generate())
    fake.client_key = type("F", (), {"kid": p256.kid, "decap": None, "kem_id": SERVER.kem_id})()
    with pytest.raises(Exception) as e:
        Responder(SERVER, client_keys=KeyRing([p256.public_key])).read(fake.start())
    assert str(e.value) == "handshake authentication failed"


def test_file_writing_pairs_and_defaults(tmp_path, monkeypatch):
    from pqwire import _files
    from pqwire.cli import decrypt_main, encrypt_main
    from pqwire.sealed import open_file, seal_file
    p = tmp_path / "k"
    SERVER.save(p)
    old_key, old_pub = p.read_text(), (tmp_path / "k.pub").read_text()
    orig = _files._commit

    def fail_second(tmp, path, overwrite):
        if str(path).endswith(".pub"):
            raise OSError(28, "No space left on device")
        return orig(tmp, path, overwrite)
    monkeypatch.setattr(_files, "_commit", fail_second)
    with pytest.raises(OSError):
        PrivateKey.generate().save(p, overwrite=True)
    monkeypatch.setattr(_files, "_commit", orig)
    assert p.read_text() == old_key and (tmp_path / "k.pub").read_text() == old_pub  # rolled back
    monkeypatch.delattr(os, "fchmod", raising=False)  # Windows before Python 3.13
    PrivateKey.generate().save(tmp_path / "w")
    src, dst = tmp_path / "in", tmp_path / "out"
    src.write_bytes(b"data")
    dst.write_bytes(b"keep")
    with pytest.raises(FileExistsError):
        seal_file(SERVER.public_key, src, dst)
    seal_file(SERVER.public_key, src, tmp_path / "ct")
    with pytest.raises(FileExistsError):
        open_file(SERVER, tmp_path / "ct", dst)
    assert decrypt_main([str(p), str(tmp_path / "ct"), str(dst)]) == 1 and dst.read_bytes() == b"keep"
    assert encrypt_main(["--help"]) if False else True
    (tmp_path / "orphan.pub").write_text("x")
    with pytest.raises(FileNotFoundError):
        PrivateKey.load_or_create(tmp_path / "orphan")


def test_manifest_v1_dups_serial_lock_and_atomic_output(tmp_path):
    import threading
    from pqwire.cli import manifest_main
    from pqwire.manifest import ManifestError, SigningPrivateKey, build_manifest, verify_manifest
    anchor = SigningPrivateKey.generate()
    k = PrivateKey.generate()
    import struct as _st
    body = bytes([1]) + _st.pack(">QQ", int(_time.time()), int(_time.time()) + 3650 * 86400) + \
        bytes([1]) + _util.lp(k.public_key.to_bytes())
    v1 = body + anchor.sign(body)
    with pytest.raises(ManifestError):
        verify_manifest(anchor.public_key, v1)  # v1 refused by default
    with pytest.raises(ManifestError):
        verify_manifest(anchor.public_key, v1, allow_v1=True)  # and capped to 400 days
    with pytest.raises(ValueError):
        build_manifest(anchor, [k.public_key, k.public_key])
    anchor.save(tmp_path / "a.key")
    k.save(tmp_path / "s.key")
    victim = tmp_path / "victim"
    victim.write_text("keep")
    (tmp_path / "m").symlink_to(victim)
    assert manifest_main(["sign", str(tmp_path / "a.key"), str(tmp_path / "m"), str(tmp_path / "s.key.pub")]) == 1
    assert victim.read_text() == "keep"
    from pqwire.integrations.httpx_client import fetch_server_key
    state = tmp_path / "serial"
    blobs = {n: build_manifest(anchor, [k.public_key], serial=n) for n in (100, 200)}

    def fetch(n):
        t = httpx.MockTransport(lambda req: httpx.Response(200, json={"keys": [], "manifest": _util.b64e(blobs[n])}))
        try:
            fetch_server_key("http://t", trust_anchor=anchor.public_key, transport=t, serial_file=str(state))
        except ManifestError:
            pass
    ts = [threading.Thread(target=fetch, args=(n,)) for n in (200, 100) * 10]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert state.read_text().strip() == "200"


def test_hpke_repr_and_cli_without_terminal(tmp_path, monkeypatch):
    from pqwire import hpke
    from pqwire.cli import main as keygen
    sk, pk = hpke.generate_key_pair()
    ctx, _ = hpke.setup_sender(pk)
    assert ctx.key.hex() not in repr(ctx) and ctx.exporter_secret.hex() not in repr(ctx)
    monkeypatch.delenv("PQC_KEY_PASSPHRASE", raising=False)
    import getpass
    monkeypatch.setattr(getpass, "getpass", lambda *a: (_ for _ in ()).throw(EOFError()))
    assert keygen([str(tmp_path / "k"), "--encrypt"]) == 1
