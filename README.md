# pqwire

[![PyPI](https://img.shields.io/pypi/v/pqwire)](https://pypi.org/project/pqwire/)
[![CI](https://github.com/drakhaw/pqwire/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/drakhaw/pqwire/actions/workflows/ci.yml)
[![Python](https://img.shields.io/pypi/pyversions/pqwire)](https://pypi.org/project/pqwire/)
[![License](https://img.shields.io/pypi/l/pqwire)](LICENSE)

Hybrid post-quantum encryption for Python APIs, VPN-style UDP tunnels, WebSockets, files
and any byte stream, with a TypeScript client. Classical ECDH and ML-KEM are combined with
**standard constructions** (X-Wing, QSF), so the keys stay safe if either half breaks.

The large post-quantum keys and ciphertexts are paid **once per session**. After that an
HTTP request costs ~175 B of headers + 33 B of body, a stream record 17 B and a UDP packet
23-26 B. See [DESIGN.md](DESIGN.md) for the design and measurements.

> **No external security audit has been done yet.** The code has had internal reviews,
> static analysis, fuzzing and a formal model of the handshake (see
> [Security status](#security-status)), but no independent auditor has reviewed it. Do not
> rely on it for high-value production traffic until it has been audited.

## Quick start
```python
from pqwire import PrivateKey, seal, open_sealed
from pqwire.sign import generate_signing_key, sign, verify

key = PrivateKey.generate()                          # X25519 + ML-KEM-768 (X-Wing)
blob = seal(key.public_key, b"hello")                # encrypt to the public key
assert open_sealed(key, blob) == b"hello"            # decrypt with the private key

signer = generate_signing_key()                      # Ed25519 + ML-DSA-65
verify(signer.public_key, sign(signer, b"hello"), b"hello")   # raises SignatureError if forged
```

## What is checked against independent implementations

| Part | Checked against |
|---|---|
| X-Wing, QSF P-256/P-384 hybrid KEMs | `@noble/post-quantum`: keygen, encap, decap byte-identical both ways |
| HPKE (RFC 9180) | `pyhpke` (DHKEM, 36 suite/mode combos) and `hpke-js` (X-Wing and ML-KEM-768, base + psk) |
| Whole wire format | `vectors/pqch-v1.json`, verified by Python, by `@noble` + `hpke-js`, and by the TypeScript client |
| TypeScript client | live against the FastAPI middleware (anonymous + mutual auth, SSE) |

## Install
```bash
pip install pqwire                      # core: cryptography>=50
pip install "pqwire[fastapi]"           # FastAPI middleware + httpx client
pip install "pqwire[oqs]"               # experimental HQC / SLH-DSA (needs liboqs)
pip install -e ".[dev]" && pytest       # from a checkout: everything + tests
```

## Keys
```bash
pqwire-keygen server.key                   # X-Wing; writes server.key (0600) + server.key.pub
pqwire-keygen server.key --encrypt         # passphrase-protected (Argon2id)
pqwire-keygen fips.key --kem p256-mlkem768 # or p384-mlkem1024 (CNSA-leaning)
pqwire-keygen --show server.key.pub        # key id to pin in clients
```
Private keys are a 32-byte seed. Load from a secrets manager with
`PrivateKey.from_env("PQC_SERVER_KEY")` (value or `file:/run/secrets/...`; passphrase from
`PQC_KEY_PASSPHRASE`). For rotation without re-pinning clients use a signed key manifest
(`pqwire-manifest`, Ed25519 + ML-DSA-65). Clients should keep the highest manifest serial they
have seen (`fetch_server_key(..., serial_file="pqwire-manifest.serial")`) so an old manifest that
still lists a rotated-out key is refused.

## Web APIs

**FastAPI / Starlette (ASGI)**
```python
from pqwire import PrivateKey
from pqwire.http import HTTPServerCrypto
from pqwire.integrations.fastapi import PQCMiddleware, pqc_context

app.add_middleware(PQCMiddleware, crypto=HTTPServerCrypto(PrivateKey.load("server.key")))
```

**Flask / Django (WSGI)**
```python
from pqwire.integrations.wsgi import PQCWSGIMiddleware
app.wsgi_app = PQCWSGIMiddleware(app.wsgi_app, crypto=HTTPServerCrypto(key))       # Flask
application = PQCWSGIMiddleware(get_wsgi_application(), crypto=HTTPServerCrypto(key))  # Django
```
Endpoints stay unchanged. Bodies, content types and credentials (`Authorization`, `Cookie`,
`X-API-Key`, `Set-Cookie`) travel encrypted. Streaming responses (SSE, downloads) are
encrypted chunk by chunk. With several workers, share `RedisReplayCache` (replay protection)
and `RedisTicketKeys` (session tickets) through Redis; see `deploy/multi_worker_server.py`.
Ticket keys are random, rotate every `ticket_ttl` and are erased after `2 * ticket_ttl`, which
bounds how long recorded HTTP traffic could be decrypted if a server is compromised.

**Python client (httpx)**
```python
from pqwire.integrations.httpx_client import pqc_client
with pqc_client("https://api.example.com", PublicKey.from_text(open("server.key.pub").read())) as c:
    c.post("/transfer", json={"to": "alice"}, headers={"Authorization": "Bearer ..."})
```

**Browser / Node client (TypeScript)**: see [clients/typescript](clients/typescript/README.md)
```ts
const pqcFetch = createPQCFetch(PublicKey.fromText(KEY), { baseUrl: 'https://api.example.com' });
const r = await pqcFetch('/transfer', { method: 'POST', body: JSON.stringify(x), headers: {...} });
```

**WebSockets**: clients offering subprotocol `pqch.v1` get an encrypted channel through
the same ASGI middleware.
```python
from pqwire.integrations.websocket_client import connect
ws = await connect("wss://api.example.com/ws", server_key)
await ws.send("hello"); print(await ws.recv())
```

## Files, queues, webhooks (no session)
```python
from pqwire import seal, open_sealed
blob = seal(server_pub, b'{"event": "paid"}', info=b"webhook")   # 1146 B overhead, standard HPKE X-Wing
from pqwire.sealed import seal_file, open_file                # any size, constant memory
seal_file(server_pub, "backup.tar", "backup.tar.pqc")
open_file(server_key, "backup.tar.pqc", "backup.tar")            # output only appears if fully authentic
```
CLI: `pqwire-encrypt server.key.pub in out` / `pqwire-decrypt server.key in out`.
After its 10-byte header a sealed message is plain RFC 9180 HPKE (X-Wing, HKDF-SHA256,
AES-256-GCM), so any HPKE library with X-Wing can open it. Raw HPKE: `pqwire.hpke`.

## Signatures
```python
from pqwire.sign import generate_signing_key, load_signing_key, load_verify_key, sign, verify
key = generate_signing_key()                         # Ed25519 + ML-DSA-65, both must verify
key.save("release.key", passphrase="...")            # writes release.key (0600) + release.key.pub
sig = sign(key, data, context=b"releases")           # 3373 B; bound to the context string
verify(load_verify_key("release.key.pub"), sig, data, context=b"releases")
```
`generate_signing_key("ed25519-slhdsa-sha2-128s")` uses SLH-DSA (FIPS 205, hash-based, no
lattice assumption) instead of ML-DSA: 64 B public key, 7920 B signature, ~0.6 s to sign.
It needs liboqs (`pip install "pqwire[oqs]"`) and is experimental. Signatures made with a
manifest trust anchor key never verify as manifests, and the reverse.

## TCP, UDP, VPN
```python
from pqwire.transport.stream import connect, serve      # message stream over TCP
from pqwire.transport.udp import UDPEndpoint            # VPN-style datagrams
```
UDP handshakes are fragmented to fit the MTU and protected against floods (mac1, cookies
under load, per-source rate limits). `examples/udp_vpn_tun.py` is a working TUN tunnel;
`examples/wireguard_psk.py` adds PQ protection to WireGuard via its PresharedKey.

## Sans-IO core (MQTT, gRPC, serial, anything)
```python
hs = Initiator(server_pub); msg1 = hs.start()
r = Responder(server_key); r.read(msg1); srv = r.session(); msg2 = r.write()
cli, _ = hs.finish(msg2)
tx, rx = cli.stream()      # or .datagram(); cli.export("label") for other protocols
```
Version negotiation: an unsupported version or suite gets a Reject listing what the server
accepts (`VersionError.versions / .suites`).

## Performance
One core of an Intel i7-8750H (2018 laptop), Python 3.14, cryptography 51. Full tables:
[bench/RESULTS.md](bench/RESULTS.md); run `python bench/benchmark.py` on your hardware.

| Operation | Result |
|---|---|
| Handshake, X-Wing, forward secrecy | server 0.31 ms (≈3,300/s per core), client 0.71 ms |
| Handshake, X-Wing, FS + client auth | server 0.45 ms (≈2,200/s per core) |
| Handshake, QSF P-384 + ML-KEM-1024, FS | server 1.22 ms (≈820/s per core) |
| Stream records, AES-256-GCM, 16 KiB | ≈1,800 MB/s seal and open |
| UDP packets, 1400 B | ≈215,000/s seal, ≈183,000/s open |
| HTTP request + response, both sides | 86 µs (≈11,600/s) |
| File encryption (`seal_stream`) | ≈1,900 MB/s |
| Sign / verify, Ed25519 + ML-DSA-65 | 0.38 ms / 0.23 ms |

## Suites
| KEM | Construction | pk / ct | Use |
|---|---|---|---|
| X-Wing (default) | X25519 + ML-KEM-768 | 1216 / 1120 B | best size and speed |
| QSF P-256 + ML-KEM-768 | NIST curve | 1217 / 1121 B | FIPS-leaning |
| QSF P-384 + ML-KEM-1024 | NIST category 5 | 1617 / 1617 B | CNSA 2.0-leaning |
| X-Wing + HQC-1 (experimental) | liboqs ≥ 0.16, `backends.oqs` | 3457 / 5553 B | algorithm diversity for high-value links |

AEAD: AES-256-GCM (default) or ChaCha20-Poly1305.

## Options
| Option | Where | Default | Notes |
|---|---|---|---|
| forward secrecy | `forward_secrecy=` | on | off: handshake 1148/33 B instead of 2364/1137 B |
| mutual auth | `client_key=` / `client_keys=KeyRing(...)` | off | server learns `client_id` |
| compression | `compress=True` | off | never for secrets mixed with attacker input (BREACH) |
| padding | `pad_to=256` | off | hides exact sizes |
| sealed headers | `sealed_headers=` / `sealed_response_headers=` | auth + cookies | |
| ticket lifetime / skew | `ticket_ttl`, `max_skew` | 900 s / 30 s | |
| UDP DoS | `handshake_rate`, `per_source_rate`, `always_require_cookie` | 200/s, 5/s | |

## Operations
| File | Purpose |
|---|---|
| `deploy/nginx-hybrid-tls.conf`, `build_nginx_openssl35.sh`, `verify_hybrid_tls.sh` | hybrid TLS at the edge (tested with nginx 1.28.3 + OpenSSL 3.5.10) |
| `deploy/multi_worker_server.py` | workers + Redis replay cache + key from env + padding |
| `deploy/nftables-pqc-udp.nft` | rate limit UDP handshake packets |
| `pqwire.metrics` | event hooks; `metrics.enable_prometheus()` |
| `formal/handshake.pv`, `formal/run_proverif.sh` | ProVerif model (secrecy, FS, both-way auth, downgrade; FS and no-FS modes) |
| `vectors/` | wire-format test vectors for new implementations |
| `interop/` | cross-checks against `@noble`, `hpke-js`, `pyhpke` |

## Security status
**No external audit has been done yet.** Primitives come from `cryptography`/OpenSSL; KEM
and HPKE layers follow published constructions and match independent implementations byte
for byte; the handshake, record and HTTP layers are this package's own design.

Done so far: internal security reviews (findings and fixes in
[SECURITY_ASSESSMENT.md](SECURITY_ASSESSMENT.md)), a ProVerif model of the handshake,
unit + live interop tests, Hypothesis fuzzing of every parser, Semgrep, CodeQL, bandit,
mypy, pip-audit and npm audit. Releases carry Sigstore build-provenance attestations (see
the release on GitHub and PyPI).

Get an independent audit before protecting high-value production traffic. To report a
vulnerability, see [SECURITY.md](SECURITY.md).
