# Security policy

## Reporting a vulnerability

Please report privately: use GitHub's "Report a vulnerability" (Security tab)
or email dimas@wisnu.im. Do not open a public issue.
We aim to acknowledge within 3 working days and to ship a fix or mitigation
within 30 days for high-severity issues.

## Supported versions

| Version | Supported |
|---|---|
| 0.3.x | yes |
| < 0.3 | no (wire format changed: upgrade both ends) |

## Scope and status

* Not externally audited yet. The primitives come from `cryptography`/OpenSSL
  (ML-KEM, ML-DSA, X25519, P-256/384, AES-GCM, ChaCha20-Poly1305, SHA-2/3, Argon2id).
* The hybrid KEMs follow published constructions (X-Wing, QSF) and are tested
  byte-for-byte against `@noble/post-quantum`; HPKE is tested against `pyhpke`
  and `hpke-js`. The handshake, record layer and HTTP mapping are this
  project's own design: see `DESIGN.md`, `formal/handshake.pv`, `vectors/`.
* `pqwire.backends.oqs` (X-Wing + HQC-128) is experimental and out of
  scope for production support.

## Hardening checklist for deployments

* Pin the server key (or the manifest trust anchor) in clients.
* Keep private keys in a secrets manager or passphrase-protected (`pqwire-keygen --encrypt`).
* Multi-worker HTTP: use `RedisReplayCache` and `RedisTicketKeys` (Redis without persistence,
  readable only by the API workers: live ticket keys decrypt current sessions).
* Avoid `ticket_secret=`: a fixed ticket key removes forward secrecy for HTTP traffic.
* Put hybrid TLS (`deploy/nginx-hybrid-tls.conf`) in front of HTTP services.
* Subscribe to `pqwire.metrics` and alert on `*.fail`, `replay`, `udp.bad_mac1`.
