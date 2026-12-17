# Changelog

## 1.0.1 (2026-12-17)

No library code changes; the `pqwire` package is the same as 1.0.0.

* `deploy/nginx-hybrid-tls.conf`: `ssl_protocols TLSv1.3` and
  `ssl_ecdh_curve X25519MLKEM768` moved to the `http` level. nginx picks the TLS version
  from the default server before it reads the SNI name, so in 1.0.0 the catch-all server
  still accepted TLS 1.2. If you copied the 1.0.0 example, move those two lines the same
  way and reload nginx. CI now builds nginx with OpenSSL 3.5 and checks that the hybrid
  group is negotiated, TLS 1.2 is refused and unknown host names are refused.
* `coverage` added to the `dev` extra, with a coverage floor checked in CI.
* Release tags are now signed.

## 1.0.0 (2026-12-07)

First release as `pqwire`.

* Renamed: the PyPI package and Python import are now `pqwire` (was `pqc-hybrid` /
  `pqc_hybrid`); the npm client is `pqwire-client`. Replace `import pqc_hybrid` with
  `import pqwire`. The wire format labels (`pqch`) are unchanged.
* CLI tools renamed: `pqc-keygen`, `pqc-manifest`, `pqc-encrypt`, `pqc-decrypt` are now
  `pqwire-keygen`, `pqwire-manifest`, `pqwire-encrypt`, `pqwire-decrypt` (same options).
* Licensed under GPL-3.0-only.
* New `pqwire.sign`: hybrid signatures with `generate_signing_key`, `sign`, `verify`,
  `load_signing_key`, `load_verify_key`. Default Ed25519 + ML-DSA-65; experimental
  Ed25519 + SLH-DSA-SHA2-128s through liboqs. Signatures are bound to the algorithm and a
  context string, and never verify as key manifests (or the reverse).
* `bench/benchmark.py` replaces `bench/sizes_and_speed.py`: handshakes per second, record
  and file throughput, HTTP cost and signature timings as Markdown tables;
  results in `bench/RESULTS.md`.
* Experimental HQC backend: liboqs 0.16 replaced `HQC-128` with `HQC-1` (HQC spec
  2025-08-22, different keys), which broke `enable_xwing_hqc()`. It now registers
  X-Wing + HQC-1 as KEM id 0x9 when liboqs has it, else X-Wing + HQC-128 as 0x8.
  The two are not compatible; `enable_xwing_hqc(kem_id)` picks one explicitly.

Security fixes (see SECURITY_ASSESSMENT.md). Some change behaviour:

* HTTP clients (Python, TypeScript) raise `PQCServerError` for plaintext `X-PQC-Error`
  replies instead of returning them; such replies are unauthenticated and could be forged.
* Server middleware drops clear copies of protected request headers (`Authorization`,
  `Cookie`, `X-API-Key`, `Proxy-Authorization`, method-override headers); configure with
  `HTTPServerCrypto(protected_request_headers=...)`.
* Clients drop clear copies of `Set-Cookie`, `Set-Cookie2`, `Location` and of any header that
  also arrived sealed. Servers seal `Location` by default, so upgrade both ends together.
* `Session.peer_kid` is set only after the client's first record authenticates; the value
  claimed in msg1 is `Session.claimed_peer_kid`. `SecureStream.handshake_payload` raises
  until then, and UDP `on_peer` fires on the first authenticated packet.
* HTTP session tickets no longer use a key derived from the server's static key, which let
  anyone who later stole that key decrypt all recorded HTTP traffic. Ticket keys are now
  random, rotate every `ticket_ttl` and are erased after `2 * ticket_ttl` (`MemoryTicketKeys`,
  the default). **Multi-worker deployments must pass `ticket_keys=RedisTicketKeys(redis)`**
  (or use sticky sessions); otherwise a ticket from one worker is rejected by the others.
  `ticket_secret=` still works but gives no forward secrecy (`StaticTicketKey`).
* Sealed request headers are validated: only names in `sealable_request_headers` (default:
  the credential headers) are accepted; `Host`, `Content-Length`, `Transfer-Encoding`,
  hop-by-hop, `Forwarded`/`X-Forwarded-*` and `X-Real-IP` never are; names must be RFC 9110
  tokens without `_`, and values may not contain control characters. Clients that seal other
  headers need them listed on the server (or `sealable_request_headers=None`).
* `HTTPServerCrypto` refuses shared ticket keys (`RedisTicketKeys`, `ticket_secret=`) with the
  per-process `MemoryReplayCache`, which allowed one replay per worker. Pass a shared
  `replay_cache`, or `allow_local_replay_cache=True` for a single process.
* `MemoryReplayCache` expires entries in time buckets (no full scan under the lock) and caps
  live entries per session (`max_per_session`, default 20,000 per window), so one client
  cannot fill it and lock out everyone else. Rejections raise `ReplayError`.
* Middleware checks the ticket and `X-PQC-Msg` (`HTTPServerCrypto.precheck_request`) before
  reading the body, and the ASGI middleware rejects an oversized `Content-Length` up front.
* WSGI middleware rejects a negative or invalid `Content-Length` (it used to read to EOF) and
  answers 413 for oversized bodies.
* Record layer: real forward-only key ratchet (older epoch secrets are overwritten); streams
  rekey after 2^24 records or 64 GiB, datagrams after 2^20 packets (was 2^24), keeping AES-GCM
  within its usage limits; datagram openers stop after `MAX_FORGERIES` failed decryptions.
  Epoch 0 is unchanged, so short sessions are byte-identical to before. Python and TypeScript.
* `Session.export()` encodes label, context and length unambiguously (new values: the
  committed vectors' exporter entries changed). The HTTP secret moved to
  `Session.http_secret()` / TS `httpSecret()` with unchanged bytes.
* Exempt paths match exactly or as a path prefix (`/docs` no longer exempts `/docs_admin`).
* Invalid compressed data raises `DecryptError` (was an uncaught `zlib.error` / HTTP 500).
* Replay-cache keys use a hash of the session secret, never its raw bytes.
* `HTTPClientCrypto` swaps its ticket state atomically (no ticket/secret mix-up during a
  concurrent re-handshake).
* WSGI: an app that returns without calling `start_response` gets a 500 instead of a crash.
* TypeScript client: bounded decompression, record-size limit on streaming responses,
  bounds checks in the inner-message parser, one record layer per `Session`.
* ProVerif model covers both modes, header binding and injective client confirmation, and
  was run (4/4 queries proved).
* UDP endpoint hardening: msg2 cache answers only identical retransmitted msg1s (no
  reflection), bounded fragment reassembly (age, per-source and total caps, chunk and message
  size limits; fragment pressure turns cookies on), pending/idle peer expiry and `max_peers`,
  old sessions erased `rekey_grace` after a client confirms a new one, IPv6 rate limits per
  /64, O(1) token-bucket eviction, forged responses ignored. New `UDPEndpoint` options:
  `pending_timeout`, `idle_timeout`, `rekey_grace`, `max_peers`. Clients send an empty
  keepalive after connecting; empty packets are not delivered to `on_data`.
  `Initiator.finish` leaves the initiator unchanged when msg2 fails.
* Stream transport: `serve()` gets `idle_timeout` (300 s), `max_connections` (1024) and a
  per-source handshake rate; default `max_frame` is now 1 MiB (pass a larger one on both
  ends for bigger messages).
* Files: key files, `.pub` files, `pqwire-encrypt` output and `seal_file` / `open_file` are
  written to a temp file, fsynced and renamed (no partial files, never through a symlink,
  keys always 0600). `PrivateKey.save` / `SigningPrivateKey.save` refuse existing files
  unless `overwrite=True`; `pqwire-keygen` also checks the `.pub`; `pqwire-encrypt` refuses
  input == output and needs `--force` to overwrite. An empty passphrase is an error.
* Manifests v2: signed serial and service label for rollback protection
  (`fetch_server_key(serial_file=..., service=...)`), validity capped at 400 days,
  `pqwire-manifest sign --serial/--service`, strict parsing. v1 manifests still verify.
* UDP cookies: replies only for requests at least as large, AAD binds the request's mac1,
  one cookie per retransmit interval on the client, time-based secret rotation. UDP clients
  pad msg1 so msg2 is never larger (X-Wing + HQC with client auth); responders never send a
  larger reply. Cookie replies are not compatible with older versions.
* `open_sealed` always raises `DecryptError` for bad messages; `seal_stream` refuses
  non-blocking sources; HPKE `export()` raises `HPKEError` for invalid lengths.
* CLI: one-line errors and exit code 1 instead of tracebacks; `pqwire-manifest anchor --encrypt`
  and passphrase prompt in `sign`. `encrypt_text` validates Argon2 parameters (19 MiB floor).
  `load_or_create` is race-free and takes a passphrase.
* HTTP requests bind the authority (host[:port]) into the AAD (request flag 0x10); the
  middleware requires it by default (`require_authority`, `authority_fn` for proxies). A
  captured request can no longer be replayed to another service that shares ticket keys.
  nginx example passes `$http_host`, rate-limits `/pqc/handshake`, drops the classical-only
  TLS group and sends HSTS.
* Hardening: strict varint (minimal encoding) and base64url parsing; X-Wing decapsulation of
  a low-order X25519 point yields the zero secret as the draft specifies; generic error for
  unknown client keys; `Session.client_id` for WebSockets; `KeyRing.add` refuses a different
  key under an existing kid; HPKE PSKs must be >= 32 bytes and contexts are thread-safe;
  `PQC_KEY_PASSPHRASE=file:/path`; UDP callback errors are counted and logged. The
  experimental X-Wing + HQC key format now stores the HQC public key (regenerate such keys).
* Recheck fixes (#52–#85): retries keep the message id (no double execution after a forged
  401); WebSocket channels bound to their URL (new WebSocket clients required);
  `allowed_authorities`; header names folded; v1 manifests refused by default
  (`allow_v1=True`); ticket keys 2 x TTL and erased by timer; UDP cookie-verified budgets,
  per-source peer caps, O(1) expiry, address normalisation (IPv6 / host names), keepalives
  (`keepalive=`, `on_peer_expired`), multi-epoch catch-up; stream `write_timeout`,
  `max_connections_per_source`, `first_record_timeout`; key + `.pub` written as a pair;
  `seal_file` / `open_file` no longer overwrite by default; `Session` no longer keeps the
  master secret, so `export()` values changed again (upgrade both ends).
* Dependency floors raised after pip-audit: `cryptography>=50` (47.x has a vulnerable
  bundled OpenSSL and X.509 / PKCS#7 advisories), dev `pytest>=9.0.3`, `flask>=3.1.3`.
* `Session.stream()` / `datagram()` can be called once per session (a second call reused
  keys and nonces); `Responder.session()` returns the same `Session` each time.

## 0.3.0

Breaking wire changes: upgrade clients and servers together.

* Standard hybrid KEMs: X-Wing (X25519 + ML-KEM-768) exact, QSF P-256 + ML-KEM-768 and
  QSF P-384 + ML-KEM-1024 (replaces X25519 + ML-KEM-1024). Byte-identical with `@noble/post-quantum`.
* 32-byte seed private keys (old 96-byte X-Wing key files still load; regenerate P-256 and X25519+ML-KEM-1024 keys).
* Protocol version byte in the handshake, signed into the transcript; Reject message lists
  supported versions/suites (`VersionError`).
* RFC 9180 HPKE module (X-Wing, ML-KEM-768, DHKEM-X25519; base/psk/auth/auth_psk; exporter),
  interoperable with `pyhpke` and `hpke-js`. `seal()` is now HPKE X-Wing after a 10-byte header.
* Chunked streaming / file encryption (`seal_stream`, `seal_file`, `pqc-encrypt`, `pqc-decrypt`).
* Passphrase-protected key files (Argon2id + AES-256-GCM).
* Test vectors (`vectors/pqch-v1.json`) verified by Python, by independent JS libraries and by
  the TypeScript client.
* TypeScript client (`clients/typescript`): handshake, `createPQCFetch`, streaming responses.
* WSGI middleware (Flask, Django), encrypted WebSockets (ASGI + `websockets` client).
* Metrics hooks with Prometheus exporter.
* Experimental X-Wing + HQC-128 triple hybrid via liboqs.
* Typed (`py.typed`, mypy clean), CI matrix, Trusted Publishing release workflow, SECURITY.md.

## 0.2.0

Sealed headers, padding, encrypted streaming responses, signed key manifests, UDP DoS
defences (mac1, cookies, rate limits), fuzzing, ProVerif model, deployment configs.

## 0.1.0

Initial hybrid handshake, record layer, FastAPI middleware, httpx client, TCP and UDP transports.
