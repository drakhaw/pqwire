# pqwire test vectors (protocol version 1)

`pqch-v1.json` pins the complete wire format. Every value is hex unless noted.
Check it with:

```bash
python -m pqwire.vectors verify vectors/pqch-v1.json      # this implementation
node interop/verify_vectors.mjs vectors/pqch-v1.json          # independent JS libraries
```

KEM encapsulation is randomized, so the file carries every secret key involved.
A verifier recomputes shared secrets by **decapsulation** and must reproduce all
deterministic outputs byte for byte.

| Section | What a new implementation must reproduce |
|---|---|
| `kem` | `pk` from `seed` (SHAKE256 expansion to `expanded_seed`), `ss` = Decap(`seed`, `ct`). X-Wing and QSF, so `@noble/post-quantum` passes these unchanged. |
| `handshake` | Replay `msg1`/`msg2` with `server_seed`, `ephemeral_seed`, `client_seed` (see `replay_handshake` in `pqwire/vectors.py`): `master`, `handshake_hash`, payloads, `traffic_*`, `exporter`; then seal the listed records from the initiator side and match `record` / `packet` exactly. |
| `hpke` | RFC 9180: open every message, match exports. X-Wing entries pass in `hpke-js`. |
| `sealed`, `stream` | `open_sealed` / `open_stream` with `server_seed` returns `plaintext`. A sealed blob is `header(10) || enc || HPKE ciphertext` with info `"PQCH/1/sealed" || header || info`. |
| `http` | Seal the request with the given `msg_id` / `timestamp` and match `x_pqc_msg` and `wire_body`; open the response. |
| `manifest` | Verify `blob` with `anchor_public` at time `issued`. |

Regenerate only when the protocol version changes:
`python -m pqwire.vectors generate vectors/pqch-vN.json`.
