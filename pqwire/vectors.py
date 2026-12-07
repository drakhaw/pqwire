"""Test vectors: generate and verify a JSON file that pins the whole wire format.

    python -m pqwire.vectors generate vectors/pqch-v1.json
    python -m pqwire.vectors verify   vectors/pqch-v1.json

KEM encapsulation is randomized, so vectors carry every secret key involved
(server, client static, client ephemeral). A verifier recomputes each shared
secret by DECAPSULATION and must reproduce the recorded keys and every
deterministic output (records, HTTP envelopes) byte for byte. Another
implementation (TypeScript, Go, Rust...) is compatible when it passes the
same checks. See vectors/README.md for the per-field procedure.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from . import __version__, hpke
from ._util import PROTOCOL_LABEL, sha256
from .handshake import (F_CLIENT_AUTH, F_FS, MSG1, MSG2, SERVER_RANDOM_LEN, Initiator, Responder,
                        _open, _Transcript, hkdf_expand)
from .http import HTTPClientCrypto, HTTPServerCrypto, _ClientState
from .keys import KID_LEN, KeyRing, PrivateKey
from .manifest import SigningPrivateKey, build_manifest, verify_manifest
from .sealed import open_bytes_stream, open_sealed, seal, seal_bytes_stream
from .record import DatagramSealer, StreamOpener, StreamSealer
from .session import Session
from .suites import KEMS, AEADId, KEMId, Suite

H = bytes.hex


def _check(cond: object, what: str = "vector mismatch") -> None:
    """Like assert, but never stripped by `python -O`: verification must not silently pass."""
    if not cond:
        raise AssertionError(what)


def _u(x: str) -> bytes:
    return bytes.fromhex(x)


def _seed(tag: str) -> bytes:
    """Deterministic, documented key seeds so vectors are reviewable."""
    return sha256(b"pqch test vector seed:" + tag.encode())


# ------------------------------------------------------------------ transcript replay

def replay_handshake(msg1: bytes, msg2: bytes, server: PrivateKey, eph: PrivateKey | None,
                     client: PrivateKey | None) -> tuple[bytes, bytes, bytes, bytes]:
    """Recompute (master, handshake_hash, payload1, payload2) from both messages using
    decapsulation only. This is the reference algorithm other implementations follow."""
    suite = Suite.from_id(msg1[2])
    kem = suite.kem
    flags = msg1[3]
    t = _Transcript(suite.id)
    hdr = 4 + KID_LEN
    _check(msg1[0] == MSG1)
    t.mix_hash(msg1[:hdr])
    p = hdr
    ct_s = msg1[p:p + kem.ct_len]
    p += kem.ct_len
    t.mix_hash(ct_s)
    t.mix_key(server.decap(ct_s))
    if flags & F_FS:
        t.mix_hash(msg1[p:p + kem.pk_len])
        p += kem.pk_len
    payload1 = _open(suite, t.key(b"hs1"), msg1[p:], t.h)
    t.mix_hash(msg1[p:])
    if flags & F_CLIENT_AUTH:
        payload1 = payload1[KID_LEN:]
    _check(msg2[0] == MSG2)
    t.mix_hash(msg2[:1])
    q = 1
    if flags & F_FS:
        ct_e = msg2[q:q + kem.ct_len]
        q += kem.ct_len
        t.mix_hash(ct_e)
        t.mix_key(eph.decap(ct_e))  # type: ignore[union-attr]
    if flags & F_CLIENT_AUTH:
        ct_c = msg2[q:q + kem.ct_len]
        q += kem.ct_len
        t.mix_hash(ct_c)
        t.mix_key(client.decap(ct_c))  # type: ignore[union-attr]
    if not flags & F_FS:
        t.mix_hash(msg2[q:q + SERVER_RANDOM_LEN])
        q += SERVER_RANDOM_LEN
    payload2 = _open(suite, t.key(b"hs2"), msg2[q:], t.h)
    hh = sha256(t.h, b"final")
    return hkdf_expand(t.ck, b"master" + hh, 32), hh, payload1, payload2


# ------------------------------------------------------------------ generate

# Test vectors deliberately build several sealers from one traffic secret (each starting at
# sequence 0) to pin every framing. Real code must use Session.stream()/datagram(), which
# allow only one record layer per session.
def _records(session: Session) -> dict:
    tx = StreamSealer(session.suite, session.send_secret)
    stream: list[dict[str, Any]] = [{"pt": H(pt), "record": H(tx.seal(pt))}
                                     for pt in (b"hello", b"", os.urandom(40))]
    stream.append({"pt": "", "record": H(tx.close()), "close": True})
    dtx = DatagramSealer(session.suite, session.send_secret, b"\x04\x01\x02\x03\x04")
    dgram = [{"pt": H(pt), "packet": H(dtx.seal(pt))} for pt in (b"pkt-0", b"pkt-1" * 30)]
    padded = {"pad_to": 64, "pt": H(b"padded"),
              "record": H(StreamSealer(session.suite, session.send_secret, 64).seal(b"padded"))}
    return {"stream_sender": stream, "datagram_sender": dgram, "datagram_header": "0401020304",
            "padded_stream_record": padded}


def generate() -> dict[str, Any]:
    out: dict[str, Any] = {
        "description": "pqwire wire-format test vectors. All hex. Verify with "
                       "`python -m pqwire.vectors verify <file>`; see vectors/README.md.",
        "protocol_version": 1, "label": PROTOCOL_LABEL.decode(), "generated_with": __version__,
        "kem": [], "handshake": [], "hpke": [], "sealed": [], "stream": [],
    }
    for kem_id in KEMId:
        kem = KEMS[kem_id]
        for n in range(2):
            seed = _seed(f"kem-{int(kem_id)}-{n}")
            loaded = kem.load_private(seed)
            ss, ct = kem.encap(loaded.public_bytes)
            out["kem"].append({"kem_id": int(kem_id), "name": kem.name, "seed": H(seed),
                               "expanded_seed": H(kem.expand(seed)), "pk": H(loaded.public_bytes),
                               "ct": H(ct), "ss": H(ss)})

    cases: list[tuple[int, AEADId, bool, bool]] = [(KEMId.X25519_MLKEM768, AEADId.AES256_GCM, True, False),
             (KEMId.X25519_MLKEM768, AEADId.AES256_GCM, True, True),
             (KEMId.X25519_MLKEM768, AEADId.CHACHA20_POLY1305, False, False),
             (KEMId.P256_MLKEM768, AEADId.AES256_GCM, True, True),
             (KEMId.P384_MLKEM1024, AEADId.AES256_GCM, True, False)]
    for i, (hs_kem, aead, fs, mutual) in enumerate(cases):
        server = PrivateKey(hs_kem, _seed(f"hs{i}-server"))
        client = PrivateKey(hs_kem, _seed(f"hs{i}-client")) if mutual else None
        eph = PrivateKey(hs_kem, _seed(f"hs{i}-ephemeral")) if fs else None
        ini = Initiator(server.public_key, aead=aead, forward_secrecy=fs, client_key=client,
                        ephemeral_key=eph)
        msg1 = ini.start(b"0-rtt data")
        r = Responder(server, client_keys=KeyRing([client.public_key]) if client else None)
        r.read(msg1)
        msg2 = r.write(b"server payload")
        cs, _ = ini.finish(msg2)
        out["handshake"].append({
            "suite": cs.suite.id, "forward_secrecy": fs, "client_auth": mutual,
            "server_seed": H(server.secret_bytes()), "server_kid": H(server.kid),
            "client_seed": H(client.secret_bytes()) if client else None,
            "ephemeral_seed": H(eph.secret_bytes()) if eph else None,
            "payload1": H(b"0-rtt data"), "payload2": H(b"server payload"),
            "msg1": H(msg1), "msg2": H(msg2), "handshake_hash": H(cs.handshake_hash),
            "master": H(replay_handshake(msg1, msg2, server, eph, client)[0]),
            "traffic_i2r": H(cs.send_secret), "traffic_r2i": H(cs.recv_secret),
            "exporter": {"label": "wireguard-psk", "context": "", "length": 32,
                         "value": H(cs.export("wireguard-psk"))},
            "records_from_initiator": _records(cs),
        })

    hcase: int
    for hcase, haead, psk in ((hpke.KEM_XWING, hpke.AEAD_AES256_GCM, False),
                              (hpke.KEM_XWING, hpke.AEAD_CHACHA20_POLY1305, True),
                              (hpke.KEM_DHKEM_X25519, hpke.AEAD_AES128_GCM, False)):
        sk_r = _seed(f"hpke-{hcase}-{haead}")
        pk_r = hpke.HPKE_KEMS[hcase].public_key(sk_r)
        psk_b, psk_id = (b"\x55" * 32, b"psk-id") if psk else (b"", b"")
        ctx, enc = hpke.setup_sender(pk_r, b"info", kem_id=hcase, aead_id=haead,
                                     kdf_id=hpke.KDF_HKDF_SHA256, psk=psk_b, psk_id=psk_id)
        msgs = [{"aad": H(b"aad-%d" % j), "pt": H(b"message %d" % j)} for j in range(3)]
        for m in msgs:
            m["ct"] = H(ctx.seal(_u(m["pt"]), _u(m["aad"])))
        out["hpke"].append({"kem_id": hcase, "kdf_id": 1, "aead_id": haead, "mode": 1 if psk else 0,
                            "sk_r": H(sk_r), "pk_r": H(pk_r), "psk": H(psk_b), "psk_id": H(psk_id),
                            "info": H(b"info"), "enc": H(enc), "messages": msgs,
                            "exports": [{"context": H(b"ctx"), "length": 32,
                                         "value": H(ctx.export(b"ctx", 32))}]})

    sk: PrivateKey = PrivateKey(KEMId.X25519_MLKEM768, _seed("sealed"))
    out["sealed"].append({"server_seed": H(sk.secret_bytes()), "info": H(b"webhook"),
                          "plaintext": H(b'{"event":"paid"}'),
                          "blob": H(seal(sk.public_key, b'{"event":"paid"}', info=b"webhook"))})
    data = bytes(range(256)) * 9
    out["stream"].append({"server_seed": H(sk.secret_bytes()), "info": "", "chunk_log2": 10,
                          "plaintext": H(data), "blob": H(seal_bytes_stream(sk.public_key, data, chunk_log2=10))})

    srv = HTTPServerCrypto(sk, ticket_secret=_seed("ticket"), ticket_ttl=10 ** 9,
                           allow_local_replay_cache=True)
    cli = HTTPClientCrypto(sk.public_key)
    cli.handshake_complete(srv.handshake(cli.handshake_request()))
    msg_id, ts = _seed("msgid")[:12], 1_800_000_000
    hdrs, wire, pending = cli.seal_request("POST", "/api/orders?x=1", b'{"qty":2}', "application/json",
                                           [("authorization", "Bearer t0k3n")], _msg_id=msg_id, _now=ts)
    srv.max_skew = 10 ** 10  # fixed vector timestamp
    ctx_s, inner = srv.open_request(ticket=hdrs["x-pqc-ticket"], msg=hdrs["x-pqc-msg"], method="POST",
                                    target="/api/orders?x=1", body=wire)
    _check(inner.headers == [("authorization", "Bearer t0k3n")])
    mh, rwire = srv.seal_response(ctx_s, 201, b'{"id":7}', "application/json", [("set-cookie", "a=b")])
    st = cli._state
    if st is None:
        raise RuntimeError("vector handshake failed")
    out["http"] = {
        "http_secret": H(st.secret), "suite": st.suite.id, "ticket": H(st.ticket),
        "request": {"method": "POST", "target": "/api/orders?x=1", "content_type": "application/json",
                    "sealed_headers": [["authorization", "Bearer t0k3n"]], "body": H(b'{"qty":2}'),
                    "msg_id": H(msg_id), "timestamp": ts, "x_pqc_msg": hdrs["x-pqc-msg"],
                    "x_pqc_ticket": hdrs["x-pqc-ticket"], "wire_body": H(wire)},
        "response": {"status": 201, "content_type": "application/json",
                     "sealed_headers": [["set-cookie", "a=b"]], "body": H(b'{"id":7}'),
                     "x_pqc_msg": mh, "wire_body": H(rwire)},
    }
    anchor = SigningPrivateKey(_seed("anchor-ed") + _seed("anchor-mldsa"))
    out["manifest"] = {"anchor_public": anchor.public_key.to_text(),
                       "keys": [sk.public_key.to_text()], "issued": ts,
                       "blob": H(build_manifest(anchor, [sk.public_key], valid_days=36500, issued=ts,
                                                      max_valid_days=None))}
    return out


# ------------------------------------------------------------------ verify

def verify(v: dict[str, Any]) -> list[str]:
    """Return a list of check names that passed. Raises AssertionError on the first failure."""
    ok: list[str] = []
    for k in v["kem"]:
        kem = KEMS[k["kem_id"]]
        sk = kem.load_private(_u(k["seed"]))
        _check(kem.expand(_u(k["seed"])) == _u(k["expanded_seed"]), "seed expansion")
        _check(sk.public_bytes == _u(k["pk"]), f"{kem.name} keygen")
        _check(sk.decap(_u(k["ct"])) == _u(k["ss"]), f"{kem.name} decap/combiner")
    ok.append(f"kem: {len(v['kem'])} keygen + decap vectors")

    for i, h in enumerate(v["handshake"]):
        suite = Suite.from_id(h["suite"])
        server = PrivateKey(suite.kem.id, _u(h["server_seed"]))
        _check(server.kid == _u(h["server_kid"]), "kid")
        client = PrivateKey(suite.kem.id, _u(h["client_seed"])) if h["client_seed"] else None
        eph = PrivateKey(suite.kem.id, _u(h["ephemeral_seed"])) if h["ephemeral_seed"] else None
        msg1, msg2 = _u(h["msg1"]), _u(h["msg2"])
        master, hh, p1, p2 = replay_handshake(msg1, msg2, server, eph, client)
        _check((master, hh) == (_u(h["master"]), _u(h["handshake_hash"])), f"handshake {i} keys")
        _check((p1, p2) == (_u(h["payload1"]), _u(h["payload2"])), f"handshake {i} payloads")
        r = Responder(server, client_keys=KeyRing([client.public_key]) if client else None)
        _check(r.read(msg1).payload == p1, f"handshake {i} responder parse")
        s = Session(suite, master, True, hh, forward_secret=h["forward_secrecy"])
        _check(s.send_secret == _u(h["traffic_i2r"]) and s.recv_secret == _u(h["traffic_r2i"]))
        ex = h["exporter"]
        _check(s.export(ex["label"], ex["length"], _u(ex["context"])) == _u(ex["value"]), "exporter")
        rec = h["records_from_initiator"]
        tx = StreamSealer(s.suite, s.send_secret)
        for e in rec["stream_sender"]:
            got = tx.close() if e.get("close") else tx.seal(_u(e["pt"]))
            _check(got == _u(e["record"]), f"handshake {i} stream record")
        dtx = DatagramSealer(s.suite, s.send_secret, _u(rec["datagram_header"]))
        for e in rec["datagram_sender"]:
            _check(dtx.seal(_u(e["pt"])) == _u(e["packet"]), f"handshake {i} datagram")
        pr = rec["padded_stream_record"]
        _check(StreamSealer(s.suite, s.send_secret, pr["pad_to"]).seal(_u(pr["pt"])) == _u(pr["record"]),
               "padding")
        srv_s = Session(suite, master, False, hh)
        rx = StreamOpener(srv_s.suite, srv_s.recv_secret)
        _check([rx.open(_u(e["record"])) for e in rec["stream_sender"][:-1]] == [_u(e["pt"]) for e in rec["stream_sender"][:-1]])
    ok.append(f"handshake: {len(v['handshake'])} transcripts, keys, exporters and records")

    for c in v["hpke"]:
        _check(hpke.HPKE_KEMS[c["kem_id"]].public_key(_u(c["sk_r"])) == _u(c["pk_r"]))
        rc = hpke.setup_recipient(_u(c["enc"]), _u(c["sk_r"]), _u(c["info"]), kem_id=c["kem_id"],
                                  kdf_id=c["kdf_id"], aead_id=c["aead_id"], psk=_u(c["psk"]),
                                  psk_id=_u(c["psk_id"]))
        for m in c["messages"]:
            _check(rc.open(_u(m["ct"]), _u(m["aad"])) == _u(m["pt"]), "hpke open")
        for e in c["exports"]:
            _check(rc.export(_u(e["context"]), e["length"]) == _u(e["value"]), "hpke export")
    ok.append(f"hpke: {len(v['hpke'])} contexts")

    for s in v["sealed"]:
        rk = PrivateKey(KEMId.X25519_MLKEM768, _u(s["server_seed"]))
        _check(open_sealed(rk, _u(s["blob"]), info=_u(s["info"])) == _u(s["plaintext"]))
    for s in v["stream"]:
        rk = PrivateKey(KEMId.X25519_MLKEM768, _u(s["server_seed"]))
        _check(open_bytes_stream(rk, _u(s["blob"])) == _u(s["plaintext"]))
    ok.append("sealed + stream messages")

    h = v["http"]
    cli = HTTPClientCrypto.__new__(HTTPClientCrypto)
    HTTPClientCrypto.__init__(cli, PrivateKey.generate().public_key)
    cli._state = _ClientState(_u(h["ticket"]), h["request"]["x_pqc_ticket"], _u(h["http_secret"]),
                              Suite.from_id(h["suite"]), 2 ** 32 - 1)
    q = h["request"]
    hdrs, wire, pending = cli.seal_request(q["method"], q["target"], _u(q["body"]), q["content_type"],
                                           [tuple(x) for x in q["sealed_headers"]],
                                           _msg_id=_u(q["msg_id"]), _now=q["timestamp"])
    _check(hdrs["x-pqc-msg"] == q["x_pqc_msg"] and wire == _u(q["wire_body"]), "http request")
    a = h["response"]
    inner = cli.open_response(pending, a["status"], a["x_pqc_msg"], _u(a["wire_body"]))
    _check(inner.body == _u(a["body"]) and inner.content_type == a["content_type"])
    _check([list(x) for x in inner.headers] == a["sealed_headers"], "http response")
    ok.append("http request/response envelopes")

    from .manifest import SigningPublicKey
    m = verify_manifest(SigningPublicKey.from_text(v["manifest"]["anchor_public"]),
                        _u(v["manifest"]["blob"]), now=v["manifest"]["issued"], max_valid_days=None,
                        allow_v1=True)
    _check([k.to_text() for k in m.keys] == v["manifest"]["keys"])
    ok.append("signed key manifest")
    return ok


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if len(argv) != 2 or argv[0] not in ("generate", "verify"):
        print(__doc__)
        return 2
    if argv[0] == "generate":
        with open(argv[1], "w") as f:
            json.dump(generate(), f, indent=1)
        print(f"wrote {argv[1]}")
        return 0
    with open(argv[1]) as f:
        for line in verify(json.load(f)):
            print("OK", line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
