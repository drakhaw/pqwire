# pqwire: design

## 1. Assessment

### Goal
One Python module that adds post-quantum protection to API traffic (FastAPI), VPN-style
datagram tunnels and arbitrary byte streams, using a hybrid of classical ECDH and ML-KEM,
while keeping header and payload growth tolerable.

### Threats addressed
* **Harvest now, decrypt later.** Traffic recorded today and decrypted once a
  cryptographically relevant quantum computer exists. Countered by ML-KEM (FIPS 203).
* **Immature PQC implementations or a future break of ML-KEM.** Countered by the hybrid
  construction: the session key stays secret as long as either X25519/P-256 or ML-KEM holds.
* **Active network attackers** (tampering, replay, reordering, truncation, endpoint confusion).
  Countered by AEAD, transcript binding, replay windows, authenticated close and AAD binding
  of HTTP method + path.

Partly addressed (v0.2): traffic analysis (optional padding hides sizes, not timing) and
handshake CPU exhaustion on UDP (mac1, cookies, per-source rate limit).
Not addressed: endpoint compromise.

### Library choice
| Option | Verdict |
|---|---|
| `cryptography` >= 50 (OpenSSL 3.5 backend) | **Chosen.** Native ML-KEM-768/1024 and ML-DSA, ships as wheels, constant-time, widely audited, already used by FastAPI stacks. |
| liboqs-python | Needs the liboqs C build; heavier ops burden. |
| pure-Python Kyber | Slow and not constant-time. |

### The size problem, measured
| Item | Bytes |
|---|---|
| X25519 public key / ciphertext | 32 |
| ML-KEM-768 public key / ciphertext | 1184 / 1088 |
| ML-KEM-1024 public key / ciphertext | 1568 / 1568 |
| ML-DSA-65 public key / signature | 1952 / 3309 |
| Typical HTTP header limit (nginx default per line) | 8192 |
| Safe UDP payload (IPv6 minimum MTU 1280) | ~1200 |

Naive designs fail on three fronts: per-message KEM adds ~1.1 KB to every request,
signature-based authentication adds ~5 KB per handshake, and a PQ handshake does not
fit one UDP packet.

## 2. Design decisions

| # | Decision | Effect on size |
|---|---|---|
| D1 | KEM once per session, then symmetric AEAD (AES-256-GCM default, ChaCha20-Poly1305 optional) | 1.1 KB paid once, not per message |
| D2 | Authenticate with KEMs, not signatures (KEMTLS idea): only the real server can decapsulate, only the real client can decapsulate the client-auth ciphertext | saves ~5.3 KB per handshake vs ML-DSA-65 |
| D3 | Refer to static public keys by an 8-byte key id; distribute keys out of band | saves 1216 B per handshake |
| D4 | Implicit nonces (IV XOR sequence number) | saves 12 B per record |
| D5 | Stateless HTTP session tickets (server-encrypted, ~70 B) under random, rotating ticket keys (in-process, or shared through Redis by workers) | 94-char header; HTTP forward secrecy holds once a ticket key is erased (default 2 x ticket TTL) |
| D6 | Per-request key derived from a 96-bit message id | no nonce-reuse limit, response bound to request |
| D7 | Opt-in compression, applied only when it shrinks the data | large JSON payloads often shrink 5-20x |
| D8 | Handshake fragmentation for UDP; msg2 always smaller than msg1 | fits any MTU, no amplification |
| D9 | 32-byte root-seed private keys, SHAKE256-expanded (X-Wing / QSF) | 32 B private key instead of ~2.4 KB |
| D10 | Forward secrecy optional (default on) | turn off to cut the handshake to 1148 / 33 B |

### Hybrid KEMs (standard constructions)
| Id | KEM | Combiner |
|---|---|---|
| 0x1 | X-Wing: X25519 + ML-KEM-768 (draft-connolly-cfrg-xwing-kem) | `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\.//^\")` |
| 0x2 | QSF P-384 + ML-KEM-1024 (draft-irtf-cfrg-hybrid-kems) | `SHA3-256(ss_M ‖ ss_T ‖ ct_T ‖ pk_T ‖ label)` |
| 0x3 | QSF P-256 + ML-KEM-768 | same, P-256 label |
| 0x9 | X-Wing + HQC-1, HQC 2025-08-22 spec (experimental, liboqs ≥ 0.16) | `SHA3-256(ss_XWing ‖ ss_HQC ‖ ct_HQC ‖ pk_HQC ‖ label)` |
| 0x8 | X-Wing + HQC-128, older HQC (experimental, liboqs < 0.16) | same, HQC-128 label |

Private key = 32-byte seed; SHAKE256 expands it into the ML-KEM seed (d ‖ z) and the
classical scalar exactly as the drafts specify. ML-KEM ciphertexts are not hashed because
ML-KEM is ciphertext-binding. KEMs 0x1-0x3 are byte-identical with `@noble/post-quantum`
(keygen, encap, decap checked both ways, `interop/crosscheck.py`).

### Suite byte
High nibble KEM, low nibble AEAD (0 = AES-256-GCM, 1 = ChaCha20-Poly1305).

### Handshake (1 RTT, Noise-like key schedule)
```
msg1   I -> R   0x01 | version | suite | flags | kid_R | ct_static | [eph_pk] | AEAD_k1([kid_I] || 0-RTT data)
msg2   R -> I   0x02 | [ct_eph] | [ct_client] | [server_random] | AEAD_k2(payload, e.g. ticket)
reject R -> I   0x7F | n | versions | m | suite ids        (unsupported version / suite)
```
* The version byte (currently 1) is hashed into the transcript, so changing it in flight
  breaks the handshake. A Reject is unauthenticated and only tells the client what to retry
  with; the retry is fully authenticated.
* `ck` (chaining key) absorbs every shared secret through HKDF; `h` (transcript hash)
  absorbs every byte. Session master = HKDF(ck, "master" || H(h, "final")).
* Server is authenticated by msg2's AEAD tag (needs ss_static).
* Client (optional) is authenticated implicitly: session keys include ss_client, so an
  impostor's first record fails. Its key id travels encrypted.
* Without forward secrecy, a 16-byte server random keeps a replayed msg1 from recreating
  a session.
* 0-RTT data in msg1 is confidential but replayable and not forward secret.

### Record layer
| Framing | Layout | Overhead |
|---|---|---|
| Stream (TCP etc.) | flags(1) ‖ ct ‖ tag(16), sequence implicit | 17 B |
| Datagram (UDP) | [hdr] ‖ flags(1) ‖ seq varint ‖ ct ‖ tag(16) | 18-21 B + hdr |
| UDP endpoint data packet | 0x04 ‖ receiver index(4) ‖ flags ‖ seq ‖ ct ‖ tag | 23-26 B (WireGuard: 32) |

Keys change every epoch with zero bytes on the wire, through a forward-only ratchet
(secret_{e+1} = HKDF-Expand(secret_e, "next"), old secrets overwritten). Streams start a new
epoch after 2^24 records or 64 GiB (both ends count in lockstep); datagrams after 2^20 packets,
with the previous epoch kept for late packets and a cap on failed decryptions. Sliding 2048-packet
replay window for datagrams. Authenticated close flag stops truncation on streams.

### HTTP mapping
```
POST /pqc/handshake          body msg1 -> msg2 (carries expiry + ticket)
GET  /pqc/keys               published public keys + key ids (pin the kid!)
any other request:
  X-PQC-Ticket: <94 chars>   stateless ticket (suite, expiry, http secret, client kid)
  X-PQC-Msg:    <23 chars>   flags | unix time | message id  [ "." sealed blob if no body ]
  Content-Type: application/pqc
  body: AEAD([sealed headers] || varint(len ctype) || ctype || body), optionally compressed
        and padded, AAD = header || method || path?query || ticket [|| authority]
        (authority = host[:port], lower-case, default port dropped; header flag 0x10)
```
Response key = HKDF(secret, "resp" || message id); AAD includes status code.
Replay: ±30 s timestamp window plus a message-id cache (in-memory or Redis).

## 3. Measured results (this implementation)

| Scenario | Bytes |
|---|---|
| Handshake, no FS | 1148 / 33 |
| Handshake, FS (default) | 2364 / 1137 |
| Handshake, FS + mutual auth | 2372 / 2257 |
| Handshake, FS, QSF P-384 + ML-KEM-1024 | 3262 / 1634 |
| Handshake, FS, X-Wing + HQC-1 (experimental) | ~9.0 KB / ~5.6 KB |
| Chunked file encryption overhead | 1136 B + 16 B per 64 KiB chunk |
| One-shot sealed message overhead | 1146 |
| HTTP per-request headers (all PQC headers) | ~175 |
| Signed key manifest (1 key, fetched once) | ~4.6 KB |
| HTTP per-request body overhead | 33 |
| Stream record overhead | 17 |
| UDP data packet overhead | 23-26 |

Handshake CPU: 0.2-1.2 ms round trip (X-Wing / P-256), up to 3.2 ms (P-384 + ML-KEM-1024). AES-256-GCM record throughput ~5 GB/s on AES-NI.

## 4. Standards alignment and interoperability (v0.3)

| Layer | Status |
|---|---|
| Hybrid KEMs | X-Wing and QSF, byte-identical with `@noble/post-quantum` |
| One-shot encryption | RFC 9180 HPKE (`pqwire.hpke`): X-Wing 0x647a, ML-KEM-768 0x0041, DHKEM-X25519 0x0020; base/psk (+auth for DHKEM); exporter. Matches `pyhpke` and `hpke-js`. `seal()` = 10-byte header + HPKE X-Wing base mode |
| Streams / files | HPKE context + STREAM construction (per-chunk aad 0x00 / 0x01 final); 64 KiB chunks; output released only after full authentication |
| Key files | 32-byte seeds; optional Argon2id (64 MiB, t=3, p=4) + AES-256-GCM wrapping |
| Handshake / records / HTTP | own design, pinned by `vectors/pqch-v1.json` (Python, JS libraries and TS client all verify it) |
| Clients | Python (httpx, websockets), TypeScript (`clients/typescript`, browser + Node) |
| Servers | ASGI (FastAPI/Starlette, incl. WebSockets), WSGI (Flask/Django), asyncio TCP, UDP |

## 5. Limitations: mitigations in place

| Limit | Mitigation now in the code | Still open |
|---|---|---|
| Not externally audited | Standard KEM/HPKE constructions cross-checked against independent libraries; published test vectors; Hypothesis fuzzing of every parser (found and fixed a crash in `open_sealed` on 1-byte input); bandit and mypy clean; ProVerif model `formal/handshake.pv` (both modes, header binding, injective client confirmation; 4/4 queries proved with ProVerif 2.x, and mutants that trust msg1's client id or drop the header from the transcript fail) | External audit; 0-RTT, record layer and HTTP tickets are not in the model |
| HTTP shows URL, headers, status | Credentials sealed by default: `Authorization`, `Cookie`, `X-API-Key`, `Proxy-Authorization` in requests, `Set-Cookie` in responses; optional length padding (`pad_to`); nginx config for hybrid `X25519MLKEM768` TLS at the edge | Full tunnel mode (whole request inside, OHTTP-style) if URLs must be hidden from the TLS terminator too |
| Replay protection per worker | Shared ticket keys are refused without a shared replay cache; per-session cap in `MemoryReplayCache`; `RedisReplayCache` tested across two server instances; defaults tightened (ticket 15 min, skew 30 s); `deploy/multi_worker_server.py` | Use `Idempotency-Key` on endpoints that move money or state |
| UDP handshake DoS | mac1 on every request fragment (drops senders without the server key); cookie round trip under load or on demand (binds the source address, 49-byte reply); per-source token bucket; nftables rule limiting handshake packets only | Kernel-bypass rate limiting for very high packet rates |
| Responses buffered | Streaming responses auto-detected and sent as encrypted chunks (per-response key bound to status, authenticated end marker, truncation detected); clients decrypt incrementally (Python sync/async, TypeScript); encrypted WebSockets | gRPC interceptor |
| Key storage | `PrivateKey.from_env` (secret value or mounted `file:` path); passphrase-protected key files (Argon2id) | HSM-held ML-KEM keys (PKCS#11 3.2) |
| Trust on first key fetch | Signed key manifests: offline hybrid trust anchor (Ed25519 + ML-DSA-65, both must verify), `pqwire-manifest` CLI, served at `/pqc/keys`, verified by `fetch_server_key(trust_anchor=...)`; enables key rotation without client updates | |
| Traffic analysis | Optional padding on HTTP, stream records, datagrams and sealed messages (`FLAG_PADDED`) | Timing obfuscation / cover traffic |
| Single algorithm family | Optional X-Wing + HQC triple hybrid (code-based + lattice + ECDH) | HQC standard (FIPS 207) not final; the HQC format already changed once (liboqs 0.16) |
| Observability | `pqwire.metrics` events + Prometheus exporter | |

### Wire changes in v0.3
* Handshake header gains the version byte; Reject message `0x7F`.
* KEM 0x1 is exact X-Wing; KEM 0x2 is now QSF P-384 + ML-KEM-1024; KEM 0x3 is QSF P-256.
* Private keys are 32-byte seeds (older 96-byte X-Wing key files still load; regenerate P-256 keys).
* `seal()` payload is HPKE (X-Wing) instead of the v0.2 ad-hoc HKDF + AEAD.

### Wire changes in v0.2
* Record and sealed flags: `0x02` = padded (`varint(len) || data || zeros`).
* HTTP inner flags: `0x04` = sealed header block present, `0x08` = streaming response
  (body = sequence of `varint(len) || stream record`, first record = metadata).
* UDP request fragments carry `mac1 (16) || mac2 (16)` after the fragment header;
  new packet type `0x03` = cookie reply.
Upgrade both ends together: v0.1 peers reject the new flags and fragment layout.

Not wire-compatible with TLS 1.3 hybrid groups. Where both ends speak TLS 1.3 with
OpenSSL 3.5+, use native hybrid TLS as well; this module adds protection where TLS is
unavailable, terminated by untrusted middleboxes, or for UDP and custom transports.
