# pqwire-client (TypeScript)

Browser and Node (>= 20) client for a `pqwire` server. Same wire format as the
Python package, verified byte for byte against `vectors/pqch-v1.json` and live against
the FastAPI middleware (`tests/test_ts_client.py`).

Built only on audited-style, dependency-free `@noble` libraries:
`@noble/post-quantum` (X-Wing / QSF hybrid KEMs), `@noble/ciphers` (AES-GCM, ChaCha20-Poly1305),
`@noble/hashes` (SHA-256, HKDF).

```ts
import { createPQCFetch, PublicKey } from 'pqwire-client';

const serverKey = PublicKey.fromText('pqch-pk1....');          // pin it (build-time config)
const pqcFetch = createPQCFetch(serverKey, { baseUrl: 'https://api.example.com' });

const r = await pqcFetch('/transfer', {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: 'Bearer ...' },  // auth header is sealed
  body: JSON.stringify({ to: 'alice', amount: 10 }),
});
console.log(await r.json());

// encrypted Server-Sent Events / downloads arrive chunk by chunk
const sse = await pqcFetch('/events');
for await (const chunk of sse.body!) console.log(new TextDecoder().decode(chunk));
```

Options: `clientKey` (mutual auth, `PrivateKey.fromText('pqch-sk1...')`), `forwardSecrecy`
(default true), `aead` (`AES256_GCM` | `CHACHA20_POLY1305`), `padTo`, `sealedHeaders`, `fetch`.

Lower level: `Initiator` (handshake), `Session` (exporter, stream records), `HTTPClientCrypto`.

Limits: requests are not compressed (responses may be: uses `DecompressionStream`);
passphrase-protected key files must be decrypted in Python first.

Browsers: `Cookie` and `Set-Cookie` are forbidden headers for JavaScript, so in a browser the
cookie jar's `Cookie` is sent in clear (never sealed), a sealed `Set-Cookie` never reaches the
cookie jar, and an unencrypted `Set-Cookie` injected on the way is stored by the browser
before this client sees the response. Use bearer tokens (sealed `Authorization`) for browser
sessions, and hybrid TLS to the origin. In Node all headers can be sealed.

```bash
npm ci && npm run build && npm test     # vector tests; live tests run from pytest
```
