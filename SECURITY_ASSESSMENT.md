# Security assessment: pqwire 0.3.0

Date: 2026-12-04. Internal code review, not an external audit.

## Scope

| Area | Status |
|---|---|
| Core: `handshake.py`, `session.py`, `record.py`, `suites.py`, `keys.py`, `_util.py`, `backends/oqs.py`, `formal/handshake.pv` | Reviewed |
| HTTP: `http.py`, `integrations/*`, `metrics.py`, `deploy/multi_worker_server.py`, `deploy/nginx-hybrid-tls.conf`, `clients/typescript/src/http.ts` | Reviewed |
| Part 2: `transport/udp.py`, `transport/stream.py`, `hpke.py`, `sealed.py`, `keyfile.py`, `manifest.py`, `cli.py`, key loading in `keys.py`, `deploy/nftables-pqc-udp.nft`, `examples/udp_vpn_tun.py` | Reviewed (findings #22–#51, below) |
| TS `handshake/keys/record/util.ts`, other `examples/` | Not reviewed separately (TS record/handshake changed and tested during fixes) |

Proof-of-concept scripts were run against the unmodified code with `cryptography` 51.0.1.
Every finding marked "PoC" was reproduced. The top findings were also checked by hand
against the source.

## Remediation status (2026-12-04)

| # | Status | Change |
|---|---|---|
| 1 | Fixed | Python and TS clients raise `PQCServerError(status, code, body)` for plaintext `X-PQC-Error` replies; they never return them as the app's response |
| 2 | Fixed (see #64) | Ticket keys are random per epoch (`MemoryTicketKeys` default, `RedisTicketKeys` for workers), rotated every `ticket_ttl`, erased after `2 * ticket_ttl`; never derived from the static key. `ticket_secret=` remains as an explicit no-FS option |
| 3 | Fixed | `Session.peer_kid` is `None` until the client's first record authenticates (`claimed_peer_kid` holds the unconfirmed value). `SecureStream.handshake_payload` raises until then; UDP `on_peer` fires on the first authenticated packet |
| 4 | Fixed | Server middleware (ASGI and WSGI) always drops clear copies of `HTTPServerCrypto.protected_request_headers` (credentials plus `X-HTTP-Method-Override` and similar) |
| 5 | Fixed | Clients drop clear copies of `set-cookie`, `set-cookie2`, `location` and of any header that also arrived sealed. The server now seals `Location` by default. In browsers, a clear `Set-Cookie` still reaches the browser's cookie jar before JS runs |
| 6 | Fixed | `Session.stream()` / `datagram()` work once per session; `Responder.session()` returns the same object |
| 7 | Fixed | `HTTPServerCrypto` validates sealed request headers: allowlist `sealable_request_headers` (default: credential headers), fixed denylist (`host`, framing, hop-by-hop, `forwarded`, `x-forwarded-*`, `x-real-ip`), RFC 9110 token names without `_`, no control characters in values |
| 8 | Partly fixed (see #61) | Shared ticket keys with a per-process replay cache are refused at startup, and requests now bind the authority (host[:port], flag 0x10 in the AAD). Python and TS clients always bind it; the ASGI/WSGI middleware requires it (`require_authority=True`, `authority_fn` for proxies that rewrite Host; nginx config uses `$http_host`). Tested Python ↔ TypeScript live |
| 9 | Fixed | `MemoryReplayCache` uses time buckets (O(1) expiry) and a per-session cap; full cache still fails closed but needs many sessions to fill |
| 10 | Fixed | `precheck_request` (ticket, header, timestamp) runs before the body is read; ASGI rejects an oversized `Content-Length` before reading |
| 11 | Fixed | WSGI rejects negative or invalid `Content-Length` and never reads more than the declared length |
| 12 | Fixed | `is_exempt()`: exact match or path prefix with `/` |
| 13 | Fixed | `zlib.error` becomes `DecryptError` |
| 14 | Fixed | `export()` uses `"exporter2/" ‖ lp(label) ‖ lp(context) ‖ u16(length) ‖ hh`; HTTP secret is a separate internal derivation (bytes unchanged). Python and TS |
| 15 | Partly fixed (see #70) | Forward-only ratchet; older epoch secrets overwritten; datagram keeps one previous epoch key; state changes only after authentication. Python and TS |
| 16 | Fixed | Streams rekey after 2^24 records or 2^36 bytes (lockstep); datagrams every 2^20 packets; datagram forgery cap. Cross-implementation behaviour past epoch 0 is tested within each implementation, not between them |
| 17 | Fixed | Model: header and MSG2 type in transcript, FS and no-FS modes, r2i label, injective client confirmation. Ran with ProVerif: 4/4 proved; mutants for the #3 bug and a missing header fail as expected |
| 18 | Fixed | Replay key prefix is `HKDF(secret, "replay-id")[:8]` |
| 19 | Fixed | TS: bounded inflate, max record size on streaming responses, bounds-checked inner parser, linear buffering |
| 20 | Fixed | Client state in one immutable `_ClientState`, swapped in one store |
| 21 | Fixed | WSGI returns 500 `app` when `start_response` is never called |

Regression tests: `tests/test_security_fixes.py`, `clients/typescript/test/bounds.test.mjs`. The TypeScript client builds cleanly and passes
its vector tests and the live tests against the FastAPI middleware (anonymous and mutual auth).

## Summary

| # | Severity | Finding | Evidence |
|---|---|---|---|
| 1 | High | Clients accept a forged plaintext response if it carries `X-PQC-Error` | PoC |
| 2 | High (design) | HTTP tickets are encrypted under a key derived from the static key, so forward secrecy is lost for all HTTP traffic | PoC |
| 3 | High / Medium | Responder exposes an unconfirmed client identity together with attacker-chosen 0-RTT data | PoC |
| 4 | Medium-High | Clear request headers (`Authorization`, `Cookie`, `X-Forwarded-User`, method override) added in transit reach the app | PoC |
| 5 | Medium-High | Clear response headers (`Set-Cookie`, `Location`, ...) are unauthenticated and merged into the response | PoC |
| 6 | Medium | Calling `Session.stream()` / `datagram()` / `Responder.session()` twice reuses key and nonce | PoC |
| 7 | Medium | Sealed request headers can override any header (`Host`, `X-Forwarded-For`, auth-proxy headers); no name/value validation | PoC |
| 8 | Medium | Default `MemoryReplayCache` is per process: one replay per worker | PoC |
| 9 | Medium | Replay cache saturation blocks all users; O(n) sweep under lock on each request | PoC |
| 10 | Medium | Request body (up to ~16 MiB) is buffered before the ticket is checked | PoC |
| 11 | Low-Medium | WSGI: negative `Content-Length` reads input without limit before auth | PoC |
| 12 | Low | Exempt paths use a bare prefix match (`/docs_admin` is exempt) | PoC |
| 13 | Low | Invalid deflate from an authenticated peer raises `zlib.error`, giving HTTP 500 | PoC |
| 14 | Low | Exporter input is ambiguous (`"a/b",""` equals `"a","b/"`); length is not bound | PoC |
| 15 | Low | Epoch "ratchet" gives no forward secrecy within a session (docs overstate it) | Code |
| 16 | Low | Rekey is counted in records, not bytes: AES-GCM usage limits can be exceeded | Code |
| 17 | Low | ProVerif model does not match the code, hides #3, and has never been run | Code |
| 18 | Low | Redis replay keys contain 64 bits of the session secret | Code |
| 19 | Low | TS client: no record size or decompression bounds | Code |
| 20 | Low | Python HTTP client: re-handshake races with concurrent requests (ticket/secret mismatch) | Code |
| 21 | Low | WSGI `KeyError` when an app yields nothing without calling `start_response` | PoC |
| — | Info (fixed) | No rate limit on `/pqc/handshake` (nginx `limit_req` added); allow-list membership oracle (generic error); lax varint/base64 parsing (strict now); X-Wing zero-X25519 deviation (decap is total, as the draft); `oqs` backend layout assumptions (HQC public key stored and checked); browsers cannot seal `Cookie`/`Set-Cookie` (documented in the TS README); `pqc_context(ws).client_id` raises (`Session.client_id` added); nginx classical fallback removed and HSTS added; metrics labels are bounded (wrong: see #66); ticket key ring order (solved by #2) | Code |

## Details

### 1. High: clients accept forged plaintext responses
`pqwire/integrations/httpx_client.py:73-78, 89-91`, `clients/typescript/src/http.ts:231-234`.
A response with no `X-PQC-Msg` and any `X-PQC-Error` header goes to the app as-is. An untrusted
TLS terminator or CDN (part of the stated threat model) can answer any request with a forged
200 and a plaintext body.
PoC: `status 200 json {'balance': 1000000, 'to_account': 'attacker'}`.
**Fix:** raise a typed `PQCServerError(status, code)` instead of returning the response. Never
accept 2xx/3xx this way. Seal middleware error responses whenever a ticket was opened.

### 2. High (design): tickets cancel forward secrecy
`pqwire/http.py:326-332`. By default the ticket key is `HKDF(static_seed, "/ticket")`.
Every request carries the ticket, which holds `http_secret`. Anyone who records traffic and
later steals the server key can decrypt all past HTTP bodies. `forward_secrecy=True` and
`require_forward_secrecy=True` give no protection in HTTP mode. There is no rotation API.
PoC: a recorded request was decrypted from `SERVER.secret_bytes()` alone.
**Fix:** use random ticket keys that rotate often (for example hourly), are shared through
Redis or KMS, and are erased after one overlap period. Document that ticket-key lifetime
bounds forward secrecy.

### 3. High / Medium: unconfirmed client identity and 0-RTT data
`pqwire/handshake.py:295-304, 358-359`, `session.py:22`, used by
`transport/stream.py:73-74,151-153`, `transport/udp.py:423-439`, `integrations/fastapi.py:250-257`.
The hs1 key depends only on the server public key, and `kid_I` is public. Anyone can send
msg1 that names any allow-listed client and carries any 0-RTT payload. `Responder.read()`
returns `client_kid`, and `Session.peer_kid` / `on_peer` are set before the client proves
it holds `sk_C`. Proof only comes when the first record decrypts.
PoC: `server sees client_kid == victim: True payload: b'0RTT: transfer 100 to mallory'`.
HTTP is not affected (the ticket needs `ss_c`).
**Fix:** add a client Finished message (a MAC under a key derived from `ss_c`), or expose
`peer_kid` and the 0-RTT payload only after the first initiator record authenticates. Rename
the pre-confirmation value `claimed_client_kid`.

### 4. Medium-High: unauthenticated clear request headers
`integrations/fastapi.py:170-174`, `integrations/wsgi.py:129-133`. The request AAD
(`http.py:193`) does not cover clear headers, and only names the client actually sealed are
stripped. An injected `Authorization`, `Cookie`, `X-Forwarded-User` or
`X-HTTP-Method-Override` reaches the app.
PoC: `{'auth': 'Bearer ATTACKER', ..., 'xuser': 'admin'}`.
**Fix:** on PQC requests, always strip every name in the sealed-header list plus a denylist.
Optionally bind a digest of the clear headers into the AAD.

### 5. Medium-High: unauthenticated clear response headers
`integrations/httpx_client.py:81-87`, `clients/typescript/src/http.ts:236-237`. Injected
`Set-Cookie` (session fixation) and `Location` (redirect hijack) are merged into the response.
PoC: `client cookie jar: {'session': 'ATTACKER'} location: https://evil.example/`.
**Fix:** drop clear copies of sealed response names. Seal `Location` by default, or bind a
digest of the response headers into the AAD.

### 6. Medium: key and nonce reuse
`session.py:39-47`, `handshake.py:351-359`. Each `stream()` / `datagram()` call builds a new
sealer from the same secret starting at `seq=0`. `Responder.session()` can also be called again.
`vectors.py:99-106,244-254` already does this.
PoC: `ct1^ct2 == pt1^pt2: True`. With AES-GCM this also leaks the GHASH key, allowing forgeries.
**Fix:** make the factories one-shot, or derive a per-channel secret with a counter and label.

### 7. Medium: sealed headers can override any header
`integrations/fastapi.py:170-174`, `integrations/wsgi.py:132-133`. There is no allowlist and
no CR/LF/NUL check. Any client that completes a handshake (anonymous by default) can set
`Host`, `X-Forwarded-For`, or headers from upstream auth proxies. In WSGI, a sealed header
named `content_type` maps onto `CONTENT_TYPE`.
**Fix:** allow only configured names (default: the credential headers). Reject hop-by-hop
headers, `host`, `content-length`, `transfer-encoding` and `x-forwarded-*`. Validate names as
RFC 7230 tokens and values for CR, LF and NUL.

### 8–11. Medium: replay and DoS
* `http.py:320`: `MemoryReplayCache` is used silently. With `--workers N`, a request can be
  replayed N times. Host is not in the AAD, so the same applies across hosts that share a key.
  **Fix:** warn or refuse when running multiple workers without a shared cache; bind the
  authority into the AAD.
* `http.py:96-100`: after about 1M entries, every `add` re-sweeps the cache under the lock and
  then fails closed for everyone. PoC: `legit adds accepted: 0 /20; per-add ms: 28.45`.
  **Fix:** time-bucketed sets, per-ticket quotas.
* `fastapi.py:155` runs before `:159`, and `wsgi.py:119` before `:120`: about 16 MiB is
  buffered before the ticket is checked. **Fix:** check the ticket and `X-PQC-Msg` first, and
  lower the default limit.
* `wsgi.py:82-87`: `Content-Length: -1` gives `read(-1)`. **Fix:** reject `n < 0` and always
  bound the read.

### 12–21. Low
* **12:** `fastapi.py:150,228`, `wsgi.py:113`: use `path == p or path.startswith(p + "/")`.
* **13:** `record.py:101-106`: wrap `zlib.error` in `DecryptError`.
* **14:** `session.py:57-58`: use `lp(label) || lp(context) || u16(length) || hh`, and
  reserve internal labels such as `"http"`.
* **15:** `record.py:39-58`: use `secret = HKDF-Expand(secret, "next")` per epoch and erase
  the old secret, or correct the docs.
* **16:** `record.py:33-35`: rekey on bytes (about 2^34.5 AES blocks), or cap stream records
  at 16 KiB.
* **17:** `formal/handshake.pv`: the header is not in `h1`; there is no
  `ServerAccept ⇒ ClientAccept` query (it would fail today, matching #3); no-FS, 0-RTT and
  injectivity are not modelled. DESIGN.md says CI runs it, but it never has.
* **18:** `http.py:116,421`: use `HKDF(secret, "replay-id")[:16]` as the Redis prefix.
* **19:** TS `http.ts:150-158`, `record.ts`: copy Python's `max_record` / `max_length` checks.
* **20:** `http.py:513-534`: swap one immutable `(ticket, secret, suite)` tuple atomically.
* **21:** `wsgi.py:147-164`: handle an app that never calls `start_response`.

## Verified as sound
* Every msg1 and msg2 byte is in the transcript. Flipping the FS, client-auth, version or
  AEAD bits is rejected.
* X-Wing combiner, label, seed expansion and layout match the draft. ML-KEM modulus check,
  P-256/384 point validation and low-order X25519 rejection are all enforced.
* Nonce = IV XOR seq is safe up to 2^62. Replay window boundaries are correct.
  Stream truncation, reordering and deletion are detected.
* Tickets cannot be forged or modified; expiry is checked after authentication.
* Request AAD binds method, path+query and ticket. The response is bound to the request and
  its status. Streaming responses detect truncation.
* Replay check runs after authentication. Redis `SET NX EX` is atomic and fails closed.
* No decryption oracle: inner parsing happens only after the AEAD succeeds.
* `require=True` refuses plaintext on protected routes. Mutual-auth `client_id` cannot be
  spoofed through headers.

## Recommended order
1. #1, #4, #5: these are only client/middleware checks and break the stated MITM threat model.
2. #3, #6: fix in the API (Finished message, one-shot factories).
3. #2: change the ticket key design and document it.
4. #7–#11: header allowlist, DoS limits, multi-worker replay warning.
5. Review the unreviewed modules (UDP, stream, sealed/HPKE, keyfile, manifest, CLI, TS core).
6. Fix the ProVerif model and run it.


---

# Part 2: transports, HPKE / sealed files, key files, manifests, CLI

Reviewed 2026-12-04, after fixes #1–#21. Each finding was reproduced with a script against
the current code unless marked "Code". The top UDP, key-file and CLI findings were also
checked by hand in the source. Status: **#22–#51 fixed** (see below); the info items are
open.

| # | Status | Change |
|---|---|---|
| 22 | Fixed | msg2 cache keyed on (addr, hs_id) plus a hash of the complete msg1; resent once per identical retransmit, after the per-source limit; entries expire after 10 s. Reviewer script: 0 bytes returned to 1000 probes |
| 23, 29 | Fixed | Partial handshakes expire after 5 s on every insert, oldest evicted when full, 8 per source, chunks limited to 1500 B and messages to 16 KiB; 256+ partial handshakes count as load (cookies on). Reviewer script: handshake succeeds during the flood |
| 24 | Fixed | Responder peers stay pending until the first authenticated packet and expire after `pending_timeout` (15 s); idle peers after `idle_timeout` (180 s); `max_peers` cap. Clients send an empty keepalive after connecting |
| 25 | Fixed | When a client key confirms a new session, its older sessions are erased after `rekey_grace` (10 s); `remove_peer` / `Peer.close()` drop the session keys |
| 26 | Fixed | Rate-limit keys: IPv4 address, IPv6 /64 (IPv4-mapped handled); nftables rule masks IPv6 to /64 (not syntax-checked here: `nft -c` needs root) |
| 27 | Fixed | Token bucket keeps last-use order and evicts from the front (O(1) amortized), hard cap |
| 28 | Fixed | Failed responses are ignored (`Initiator.finish` no longer changes state on failure); a Reject is reported only at the timeout |
| 30 | Fixed | `serve()`: `idle_timeout` (300 s), `max_connections` (1024), per-source handshake rate; default `max_frame` 1 MiB (configurable on both ends) |
| 31 | Partly fixed (see #76) | `pqwire-encrypt` and `seal_file` refuse input == output, refuse an existing output without `--force`, write via temp file + fsync + rename; `open_file` fsyncs too |
| 32, 33 | Fixed | Key and `.pub` written by temp file + rename (never through a symlink, always 0600 / 0644); existing files (including dangling links) refused unless `overwrite=True` / `--force`; key text computed before anything is written |
| 34 | Fixed | Only `None` means "no passphrase"; an empty passphrase raises `ValueError` |
| 36 | Fixed | Cookie replies only for requests at least as large as the reply (49 B) |
| 37 | Fixed | Cookie secrets rotate by time on every check and in the periodic sweep; both are replaced after 2 × `COOKIE_ROTATE` of quiet |
| 38 | Fixed | (with #23) first copy of each fragment index kept; a conflicting `total` drops the entry |
| 39 | Fixed | Cookie AAD includes the mac1 of the request (as in WireGuard); clients accept at most one cookie per retransmit interval |
| 40 | Fixed | UDP clients pad the 0-RTT payload so msg1 ≥ msg2 for every suite; the responder never sends a msg2 larger than the msg1 it received |
| 41 | Fixed | `open_sealed` turns any body-decoding error into `DecryptError` |
| 42 | Fixed | `None` from a non-blocking source raises `PQCError`; only `b""` is EOF |
| 43 | Fixed | HPKE `labeled_expand` checks `0 <= length <= 255*Nh` first (`HPKEError`) |
| 44 | Fixed | `open_file` fsyncs the file and directory (`_files.atomic_output`); docstring warns about `.pqc-*` temp files left after SIGKILL |
| 45, 48 | Fixed | (with #32/#33) key text computed before writing; `.pub` checked |
| 46 | Fixed | `pqwire-manifest anchor --encrypt`; `sign` prompts for an encrypted anchor (or uses `PQC_KEY_PASSPHRASE`) |
| 47 | Fixed | (with #35) `--days` must be finite, > 0 and <= 400 |
| 49 | Fixed | All four CLIs print one line and exit 1 on `PQCError`, `ValueError`, `OSError`, `KeyError`; 130 on Ctrl-C. An empty passphrase raises `PassphraseRequired` |
| 50 | Fixed | `encrypt_text` enforces the decrypt limits and a 19 MiB memory floor |
| 51 | Fixed where hard links work (see #83) | `load_or_create` creates atomically (one winner, all processes use its key) and accepts a passphrase |
| 35 | Fixed | Manifest v2: signed serial (default issue time) and service label; `verify_manifest(min_serial=, service=)`; `fetch_server_key(serial_file=, min_serial=, service=)` stores the highest serial; validity capped at 400 days; `--days` validated; strict parsing (no trailing bytes, no empty or duplicate key lists). v1 manifests still verify as serial 0 |


## Summary

| # | Severity | Finding | Evidence |
|---|---|---|---|
| 22 | High | UDP response cache is a reflection amplifier: served before cookie/rate checks, never expires; 39 B probe returns all msg2 fragments (29x) | PoC |
| 23 | High | UDP fragment table: ~205 small spoofed packets/s keep it full; all handshakes then fail, and cookies never switch on | PoC |
| 24 | High | UDP peer table grows without limit, including peers that never confirm a claimed client id | PoC |
| 25 | Medium | Old UDP sessions are never erased after a re-handshake, so the VPN example's "fresh forward secrecy" claim does not hold | PoC |
| 26 | Medium | Per-source rate limits (code and nftables) key on the full IPv6 address: one /64 bypasses them | PoC |
| 27 | Medium | Token-bucket pruning rebuilds a 65k-entry dict on every packet (~1 ms each) | PoC |
| 28 | Medium | One forged response or Reject packet aborts a UDP client handshake | PoC |
| 29 | Medium | Fragment chunk sizes unchecked: ~1 MB per partial handshake, ~1 GB in total | PoC |
| 30 | Medium | Stream server: no idle/read timeout, no connection cap, 16 MiB frames buffered per connection | PoC |
| 31 | Medium | `pqwire-encrypt in out` / `seal_file`: same path wipes the input; existing output is overwritten; failure leaves a partial file | PoC |
| 32 | Medium | Key save keeps an existing file's mode: `pqwire-keygen --force` over a 0644 file writes the private key world-readable (and prints "mode 600") | PoC |
| 33 | Medium | Key save follows symlinks for the key and `.pub`; a dangling link bypasses the `--force` check | PoC |
| 34 | Medium | Empty passphrase (`""`/`b""`) silently writes the private key in plaintext | PoC |
| 35 | Medium (design) | Signed manifests have no serial/rollback protection or service binding, and `--days` is unbounded: a manifest listing a leaked key stays valid until it expires | PoC |
| 36 | Low | Cookie reply (49 B) larger than the smallest request fragment (39 B) | PoC |
| 37 | Low | Cookie secrets rotate only under load: an hour-old cookie is still accepted | PoC |
| 38 | Low | Duplicate/conflicting fragments: last write wins, first `total` sticks (reassembly poisoning) | Code |
| 39 | Low | Forged cookie replies (key derivable from the public key, AAD lacks mac1) make the client resend ~2.5 KB msg1 each | Code |
| 40 | Low | X-Wing + HQC-128 with mutual auth: msg2 (11.1 KB) larger than msg1 (9.1 KB) | Code |
| 41 | Low | `open_sealed` raises plain `PQCError` (not `DecryptError`) on a validly encrypted message with bad padding; anyone with the public key can trigger it | PoC |
| 42 | Low | `seal_stream` treats `None` from a non-blocking reader as EOF: authenticated but truncated output | PoC |
| 43 | Low | HPKE `export()` raises `OverflowError` for negative or >65535 lengths | PoC |
| 44 | Low | `open_file`: no fsync before rename; unauthenticated plaintext temp file left after SIGKILL | Code |
| 45 | Low | Key save truncates before running Argon2: a failure leaves an empty file and the old key is lost | PoC |
| 46 | Low | Manifest anchor key cannot be passphrase-protected via the CLI; an encrypted anchor crashes `sign` | PoC |
| 47 | Low | `--days` unvalidated (negative, `nan`, `inf`) | PoC |
| 48 | Low | `pqwire-keygen` overwrites an existing `.pub` without `--force` | PoC |
| 49 | Low | CLI tracebacks instead of errors: empty passphrase (`ValueError`), I/O errors in decrypt, manifest errors | PoC |
| 50 | Low | `encrypt_text` accepts Argon2 parameters `decrypt_text` rejects (unloadable files) and very weak ones | PoC |
| 51 | Low | `load_or_create` check-then-create race between workers | Code |
| — | Info (fixed) | HPKE: 32-byte minimum PSK enforced, contexts thread-safe (lock; nonce reserved before encrypting), ML-KEM-768 HPKE now cross-checked with `@hpke/ml-kem` 0.3.1 (both ways, base + psk, both AEADs, exporter); `sealed` memory docstrings corrected; manifest parser strict (#35); `KeyRing.add` raises on a different key with the same kid; `PQC_KEY_PASSPHRASE` accepts `file:/path` (documented as preferred); VPN example checks inner source/destination IPs; UDP callback errors counted (`stats["errors"]`, `udp.error` metric, debug log) | Code / PoC |

## Fixes, by finding

* **22:** answer from the cache only for a complete, identical msg1 (key on its hash), never
  more bytes than received, after the cookie and token-bucket checks; expire entries after 5–10 s.
* **23, 29, 38:** expire fragment entries by age on every insert; evict oldest instead of
  refusing; cap entries and bytes per source and globally; reject chunks above
  `mtu - header` and totals above the largest msg1 for the configured suites; keep the first
  copy of each index; count partial-fragment pressure toward "under load".
* **24, 25:** keep responder peers "pending" until the first authenticated packet and drop
  them after ~10 s; expire idle peers by `last_rx`; cap peers; one current session per
  confirmed client kid, older ones erased after a grace period (as WireGuard).
* **26:** key IPv6 sources on the /64 in `_bucket` / `_cookie_bucket`; in nftables use
  `ip6 saddr and ffff:ffff:ffff:ffff::`.
* **27:** ordered eviction (`OrderedDict`/deque) or a fixed-size hashed bucket array.
* **28:** ignore unauthenticated responses that fail; report a Reject only at the timeout.
* **30:** `idle_timeout`/`read_timeout` around `read_frame`, a connection semaphore in
  `serve`, smaller default `max_frame` (e.g. 1 MiB).
* **31, 44:** write to `mkstemp` in the destination directory, fsync, `os.replace`; refuse
  `samefile(input, output)`; `--force` for overwrites; fsync the directory after rename.
* **32, 33, 45, 48:** compute the key text first; create with `O_CREAT|O_EXCL|O_NOFOLLOW`
  (or temp file + `os.replace` with `--force`); check both key and `.pub`.
* **34, 50:** treat only `None` as "no passphrase"; reject empty passphrases; validate
  Argon2 parameters on encrypt with the decrypt bounds and a floor (≥19 MiB).
* **35, 47:** signed monotonic serial with a client-side high-water mark; cap validity;
  optional signed service label; require finite `0 < days <= max`.
* **36, 37, 39:** cookie only when the request is at least as large as the reply; rotate
  cookie secrets by time on every check; use the last mac1 as cookie AAD; one cookie per
  retransmit interval.
* **40:** pad msg1 or refuse that suite combination on UDP.
* **41:** wrap `decode_body` in `open_sealed` (or make `unpad` raise `DecryptError`).
* **42:** raise on `None`; only `b""` is EOF.
* **43:** check `0 <= length <= 255*Nh` before encoding.
* **46, 49:** `--encrypt` for `anchor`, passphrase prompt in `sign`; CLI catches
  `PQCError`, `ValueError`, `OSError`, prints one line, exits 1.
* **51:** `O_EXCL` create, load on `FileExistsError`.

## Verified as sound (part 2)
* HPKE matches RFC 9180 (labeled KDF, key schedule, nonces, sequence limit, exporter, PSK
  input rules, auth modes only for DHKEM); interoperates with `pyhpke` in 48 suite/mode
  combinations and with `hpke-js` for X-Wing.
* Sealed messages and the chunked STREAM construction: truncation, reordering, appended
  data, changed chunk size and wrong info are all detected; `open_file` releases output only
  after full authentication and replaces (does not follow) a symlink at the destination.
* Key files: Argon2id 64 MiB / t=3 / p=4 by default, fresh salt and nonce, parameters bound
  in the AAD, generic errors on a wrong passphrase, DoS-sized parameters refused before the
  KDF; new key files are created 0600; no secrets in `repr` or `from_env` errors.
* Manifests: both Ed25519 and ML-DSA-65 must verify, signature checked before parsing,
  validity window enforced.
* UDP: mac1 checked on every request fragment with constant-time compare; mac2 and cookie
  binding to address; replay window marked only after authentication; authenticated
  roaming; `on_peer` only after confirmation; bounded receive queue.
* Stream: varint and frame limits checked before reading; truncation detected; handshake
  timeout; one handler's exception does not affect the server.


---

# Part 3: recheck after all fixes (2026-12-04)

Four fresh reviewers read the current code without relying on the earlier conclusions
(core and records, HTTP and the TypeScript client, transports, files/keys/manifests/CLI).
All automated checks pass: 209 Python tests, 7 TypeScript tests, wire vectors (Python and
JavaScript), 4 interop cross-checks, mypy, pyflakes, bandit, ProVerif 4/4. Nearly every finding
below was reproduced with a script (`scratchpad/recheck_*`); the main ones were also checked
by hand in the source. No high-severity issue was found; the anti-amplification, nonce, epoch
and transcript fixes hold, and Python and TypeScript agree across key epochs.

## Remediation status (part 3)

All of #52–#85 and the info items are fixed; the reviewers' scripts were rerun against the
fixed code. Remaining limits are stated in the last column.

| # | Change | Remaining limit |
|---|---|---|
| 52 | Clients keep the message id across the automatic retry; replay caches (memory and Redis) match on the message id alone, so a re-sent request that already ran is refused (`400 replay`) | — |
| 53 | WebSocket msg1 carries `ws_binding(path?query, host)` (inside its AEAD and transcript), checked against the upgrade request; clear credential headers are dropped from the WebSocket scope | old WebSocket clients without the binding are refused |
| 54 | Per-source quotas only bind unverified sources; an over-quota unverified source gets a cookie instead of a drop, and verified (cookie-proven) sources have separate budgets | — |
| 55 | Responder peers in expiry order (O(1) sweep), oldest pending evicted when full, per-source caps on pending (16) and total (`max_peers_per_source`, 256) peers | an attacker with many sources can still fill `max_peers` with established anonymous sessions |
| 56 | `connect()` resolves the target once and compares normalised addresses (IPv6 4-tuples, IPv4-mapped, host names) | — |
| 57 | Confirming keepalive resent until the responder answers (it acknowledges); passive keepalive; `connect(keepalive=...)` persistent keepalive; `on_peer_expired` callback | without `keepalive=`, a client idle longer than the server's `idle_timeout` is still dropped silently (WireGuard behaves the same) |
| 58 | `write_timeout` (default `idle_timeout`) on every `drain()`; the connection is aborted when the peer stops reading | — |
| 59 | `max_connections_per_source` (32) and `first_record_timeout` (10 s, with client auth) in `serve()` | — |
| 60, 82, 83 | `atomic_write_pair` (both temp files complete first, rollback of the key if the `.pub` fails), `fchmod` fallback, no-hard-link fallback writes into the exclusive file directly; orphan `.pub` reported clearly; `load_or_create` waits for a file still being written | — |
| 61 | `allowed_authorities` on the middleware (421 otherwise); nginx catch-all `default_server` rejects other names | — |
| 62 | Header names compared with `_` folded to `-` | — |
| 63 | v1 manifests refused unless `allow_v1=True`, validity cap applies to them too | — |
| 64 | Keys kept `ceil(ttl/rotate)` further epochs (1800 s at defaults, Redis TTL too) and erased by a timer even when idle | — |
| 65 | Ticket key ids for `now + 1` accepted | — |
| 66 | Fixed metric reason codes | — |
| 67 | A disconnect without an authenticated close is delivered as code 1006 | — |
| 68 | `pathsend`, `zerocopysend`, trailers and push hidden from PQC requests; unknown `http.response.*` messages refused | — |
| 69 | nginx: WebSocket location with upgrade headers and the handshake rate limit; IPv6 rate key by /64 | nginx cannot mask IPv6 natively: the /64 map only groups addresses whose first four groups are written out |
| 70 | `Session` keeps only derived secrets (traffic secrets until the record layer takes them, exporter secret, HTTP secret); `Initiator`/`Responder` drop the chaining key when done. `export()` values changed (vectors updated, TS matches) | Python cannot wipe memory; erased means no longer referenced |
| 71 | Datagram receivers ratchet up to 64 epochs ahead in a temporary copy, committed after authentication | — |
| 72 | TS `Initiator.finish` works on a copy and has a done flag | — |
| 73 | `Responder.read` builds before changing state; a failure leaves it unchanged | — |
| 74 | `KeyRing.add` refuses mixing private and public keys for one kid; the handshake uses the public half of allow-list entries | — |
| 75 | KEM checked together with membership, generic error | — |
| 76 | `seal_file` / `open_file` default `overwrite=False`; `pqwire-decrypt --force` | — |
| 77 | `serial_file` read-check-write under an exclusive lock | — |
| 78, 79 | Duplicate keys refused in `build_manifest`; `pqwire-manifest sign` writes atomically, never through a symlink, `--force` to overwrite | — |
| 80, 81 | HPKE context secrets hidden from `repr`; `EOFError` turned into a one-line error | — |
| 84 | nftables: named sets with `timeout 10s` plus a global backstop limit (checked with `nft -c` in a user namespace; entries expire as intended) | during a flood from >65k sources the per-source set fills; the global limit still applies |
| 85 | Example: retry with backoff, `keepalive=25`, checks for closed peers, `[v6]:port` | — |
| info | Strict canonical base64url (Python and TS), minimal varints in TS, ProVerif anonymous mode (5/5 proved), replay cache on wall-clock time, authenticated header names exposed (`response.extensions["pqc_authenticated_headers"]`, TS `pqcAuthenticatedHeaders`), Argon2 decrypt work cap (m·t ≤ 4 GiB, t ≤ 16) and t ≥ 2 below 46 MiB, interop script raises instead of `assert`, stale partial handshakes expire in the sweep, initiator peers do not count toward `max_peers`, broken-pipe noise suppressed | X-Wing low-order points still differ from noble (noble throws); anyone can get a ticket and send `max_request` bytes |

## Summary

| # | Severity | Finding |
|---|---|---|
| 52 | Medium | A forged plaintext `401 X-PQC-Error: ticket` makes both clients re-send a request the server already executed, under a new session the replay cache cannot match (double execution of POSTs) |
| 53 | Medium | Encrypted WebSockets are not bound to the upgrade request's path, query or Host, and clear `Authorization`/`Cookie` on the upgrade reach the app |
| 54 | Medium | UDP per-source quotas (fragment slots, token bucket) are charged to unverified source addresses: a spoofer can block one chosen client's handshakes while cookies never switch on |
| 55 | Medium | UDP peer table: no per-source cap, new clients refused (not oldest pending evicted) when full, and each refused msg1 sweeps the whole table (~15 ms at 64k peers) |
| 56 | Medium | UDP `connect()` compares the reply address with the caller's tuple: IPv6 (4-tuple) and hostnames always time out |
| 57 | Medium | UDP: a quiet client is dropped silently after `idle_timeout`, and one lost confirming keepalive kills a new session; the client is never told |
| 58 | Medium | Stream server: a client that stops reading blocks the handler in `drain()` forever (no write timeout), holding a connection slot |
| 59 | Medium | Stream server: connections that only send msg1 hold slots for the full `idle_timeout`; the per-source limit is a rate, not a cap on open connections |
| 60 | Medium (Windows, Python < 3.13) / Low | Key + `.pub` are committed one after the other: a failed `.pub` write leaves a new key beside the old `.pub`; `os.fchmod` is missing on Windows before 3.13, so it fails every time there |
| 61 | Low–Medium | #8 only partly holds: the authority is compared with whatever Host arrived; no list of this service's authorities, and the nginx example has no catch-all default server |
| 62 | Low–Medium | ASGI drops protected headers by exact name: `x_api_key`, `proxy_authorization`, `x-http-method_override` pass and map to protected names in CGI-style frameworks (Django) |
| 63 | Low–Medium | v1 manifests are accepted by default and skip the 400-day validity cap (only `min_serial>=1` or a non-empty `service` stops them) |
| 64 | Low | Ticket keys stay usable one epoch longer than documented (45 min, not 30, at defaults; Redis TTL too), and an idle worker never erases them |
| 65 | Low | A few seconds of clock skew between workers makes fresh tickets unknown to the others at every rotation (fails closed: re-handshakes) |
| 66 | Low | `ws.fail` metric reasons include exception text: unbounded Prometheus label values |
| 67 | Low | A server WebSocket app cannot tell an authenticated close from an injected plaintext close (both 1000) |
| 68 | Low | ASGI response messages other than start/body (`http.response.pathsend`, `zerocopysend`, trailers) bypass sealing |
| 69 | Low | nginx example: no WebSocket upgrade forwarding, handshake `limit_req` per IPv6 address (not /64) |
| 70 | Low | #15 only holds for record-layer objects: `Session.master` and the handshake chaining key stay in memory, so a mid-session memory dump still yields every epoch |
| 71 | Low | A datagram receiver that misses a whole epoch (2^20 packets) rejects everything until a new handshake |
| 72 | Low | TypeScript `Initiator.finish` changes its transcript on failure (the Python fix for #28 was not mirrored) and can be called twice |
| 73 | Low | `Responder.read` sets its state before `_build()`; a failure there leaves an object whose later calls raise `AttributeError` |
| 74 | Low | `KeyRing.add` silently swaps a private key for a public key with the same kid (and back); the handshake then crashes with `AttributeError` |
| 75 | Low | Allow-list membership still leaks when an allowed client key uses a different KEM ("client key KEM mismatch") |
| 76 | Low | `seal_file` overwrites by default, `open_file` always does, and `pqwire-decrypt` has no `--force` (#31 claimed otherwise) |
| 77 | Low | Concurrent `fetch_server_key(serial_file=...)` calls can lower the stored serial (no lock / max-merge) |
| 78 | Low | `build_manifest` / `pqwire-manifest sign` accept duplicate keys, producing a manifest every client rejects |
| 79 | Low | `pqwire-manifest sign` writes its output non-atomically and through symlinks, without `--force` |
| 80 | Low | HPKE contexts show the AEAD key, base nonce and exporter secret in `repr()` |
| 81 | Low | CLI prints a traceback (`EOFError`) when it needs a passphrase and there is no terminal |
| 82 | Low | An orphan `.pub` (key missing) makes `load_or_create` fail permanently |
| 83 | Low | On filesystems without hard links, the no-overwrite fallback exposes an empty placeholder (and can leave it behind) |
| 84 | Low | nftables meters never expire entries; once 65,535 sources are seen, new sources are not limited at all |
| 85 | Low | VPN example: `connect()` failures end the client, sends to a closed peer raise per packet, `[v6]:port` not parsed |
| — | Info | `b64d` still accepts `+`, `/`, extra `=` and non-canonical trailing bits; TS varint accepts non-minimal encodings; noble throws on low-order X25519 where Python returns a zero secret; ProVerif model lacks anonymous mode; replay cache fills sooner with large `max_skew`; replay TTL uses monotonic time while timestamps use wall time (clock steps); clear response headers other than `Set-Cookie`/`Location` are still presented as authentic; anyone can get a ticket and make the server buffer `max_request`; Argon2 decrypt caps (1 GiB, t=64) are wide and the 19 MiB floor allows t=1; ML-KEM interop script uses bare `assert`s and says "X-Wing"; stale partial handshakes keep "under load" after a flood; initiator peers count toward `max_peers`; `BrokenPipeError` log noise in `serve()` |

## Fixes, by finding

* **52:** retry automatically only for idempotent methods (or keep the msg_id across the
  retry and key the replay cache on msg_id alone); otherwise raise `PQCServerError`.
* **53:** bind method, path+query and authority into the WebSocket handshake (0-RTT data the
  server compares with the scope); strip protected headers from the WebSocket scope;
  rate-limit WebSocket handshakes.
* **54:** apply per-source quotas only to cookie-verified sources; an over-quota unverified
  source gets a cookie reply (when the request is large enough) instead of a drop.
* **55:** per-source caps on pending and total peers; evict the oldest pending peer when
  full; keep peers in expiry order; sweep at most once per second.
* **56:** resolve the target once in `connect()` and compare normalised `(ip, port)`.
* **57:** persistent keepalive option; resend the confirming keepalive until acknowledged;
  passive keepalive; a way for the client to learn the session expired.
* **58, 59:** `write_timeout` around `drain()` (abort on timeout); per-source cap on open
  connections; require the first authenticated record within a short timeout.
* **60, 82, 83:** write and fsync both temp files, then commit as a pair with rollback;
  `fchmod` fallback to `chmod`; write content into the `O_EXCL` placeholder directly;
  clear error for an orphan `.pub`.
* **61:** `allowed_authorities` (required with `require_authority`); nginx `default_server`
  returning 444.
* **62:** compare header names with `_` folded to `-` (or drop clear headers containing `_`).
* **63, 77, 78, 79:** reject v1 unless `allow_v1=True` and cap its validity; lock + max-merge
  the serial file; reject duplicate keys in `build_manifest`; atomic manifest output with
  `--force`.
* **64, 65:** keep keys `ceil(ttl/rotate)` epochs; erase on a timer or on every call; accept
  `now + 1` (or use Redis `TIME`).
* **66:** fixed reason codes in metrics, details in logs.
* **67:** deliver a distinct close code when no authenticated close was seen.
* **68:** remove `pathsend`/`zerocopysend` from `scope["extensions"]`; refuse unknown
  `http.response.*` messages.
* **69, 84:** WebSocket location with its own `limit_req`; /64 key via `map`; named nft sets
  with `flags dynamic,timeout` and a global backstop limit.
* **70:** derive traffic, exporter and HTTP secrets once at the end of the handshake, then
  erase `master` and the transcript state (or narrow the claim).
* **71:** ratchet forward over several epochs in a temporary copy (bounded), commit after
  authentication.
* **72, 73:** copy the transcript in TS `finish` and add a done flag; build in locals before
  setting `Responder` state.
* **74, 75:** store public keys in allow-lists; check the KEM next to membership with the
  generic error.
* **76:** `overwrite=False` defaults for `seal_file` / `open_file`, `--force` for `pqwire-decrypt`.
* **80, 81:** `repr=False` on context secrets; catch `EOFError` around passphrase prompts.
* **85:** retry `connect()` with backoff, check `peer.closed`, parse bracketed IPv6.

---

# Static analysis (2026-12-04)

| Tool | Scope | Result |
|---|---|---|
| Semgrep 1.188.0 (`p/python`, `p/security-audit`, `p/secrets`, `p/owasp-top-ten`, `p/cwe-top-25`, `p/typescript`, `p/javascript`, `p/nginx`, `p/bandit`; 1,582 rules, 204 files) | everything except `node_modules`, `dist` | 16 findings, none in `pqwire/`. Fixed: nginx forwarded the client's `Host` header (now `$host` + port suffix) and any `Upgrade` value (now only `websocket`, h2c smuggling); `assert`-based checks in interop scripts and an example. Remaining matches annotated with the reason (`nosemgrep`). 0 findings after. 3 JS rules (crypto-js, Express/Koa CORS) hit internal errors on the TS files; all other rules scanned them |
| CodeQL 2.27.5, `python-security-and-quality` (172 queries) | Python | 41 results, no security vulnerability. One security-tagged result (`py/overly-permissive-file`, 0644) is intended for public files only. Fixed: `return`-in-`finally` false positive in WSGI (`lambda` in a `finally`, now a helper), unclosed files in examples, uncommented empty `except` blocks. Remaining: test-only style notes, `Protocol` stubs, documented `oqs` constructor, ASGI mixed returns |
| CodeQL 2.27.5, `javascript-security-and-quality` (201 queries) | TypeScript client, interop scripts | 0 results |
| bandit 1.9.4 | `pqwire/`, `examples/`, `interop/`, `deploy/`, `bench/` | 0 issues in the library. 6 low-severity results in interop scripts (`node` by bare name, `subprocess`): `node` now resolved to a full path, the fixed-argument calls annotated. Tests: only fixture strings flagged as "passwords" and `assert` |
| mypy, pyflakes | `pqwire/` | clean |
| pip-audit 2.10.1 | installed dev environment (48 packages); `pyproject.toml`; lowest version allowed by every declared range | Installed versions: no known vulnerabilities. The declared floors allowed vulnerable versions: `cryptography>=47` (bundled OpenSSL GHSA-537c-gmf6-5ccf, fixed 48.0.1; X.509 name constraints CVE-2026-69248 and chain-building CVE-2026-69249, fixed 49.0.0; PKCS#7 decryption oracle CVE-2026-69247, fixed 50.0.0), dev `pytest>=8` (fixed 9.0.3), dev `flask>=3` (CVE-2026-27205, fixed 3.1.3). Floors raised to `cryptography>=50`, `pytest>=9.0.3`, `flask>=3.1.3`; no known vulnerabilities at the new floors. `liboqs-python` is not on PyPI under that name and could not be audited |
| npm audit | `clients/typescript`, `interop` (exact pinned versions) | 0 vulnerabilities |
