// Live interop against a running Python server (started by tests/test_ts_client.py).
// env: PQC_URL, PQC_PUBKEY (pqch-pk1...), optional PQC_CLIENT_KEY (pqch-sk1...)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createPQCFetch, PrivateKey, PublicKey } from '../dist/index.js';

const url = process.env.PQC_URL;
const skip = !url && 'PQC_URL not set';
const opts = () => ({
  baseUrl: url,
  clientKey: process.env.PQC_CLIENT_KEY ? PrivateKey.fromText(process.env.PQC_CLIENT_KEY) : undefined,
});

test('JSON POST with sealed Authorization header', { skip }, async () => {
  const f = createPQCFetch(PublicKey.fromText(process.env.PQC_PUBKEY), opts());
  const r = await f('/echo?q=a%20b', { method: 'POST', body: JSON.stringify({ hello: 'post-quantum' }),
                                      headers: { 'content-type': 'application/json', authorization: 'Bearer ts-token' } });
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('content-type'), 'application/json');
  const j = await r.json();
  assert.deepEqual(j.got, { hello: 'post-quantum' });
  assert.equal(j.auth, 'Bearer ts-token');
  assert.equal(j.q, 'a b');
  if (process.env.PQC_CLIENT_KEY) assert.equal(j.client, opts().clientKey.publicKey.fingerprint);
});

test('GET, 204, set-cookie sealed, single handshake', { skip }, async () => {
  let handshakes = 0;
  const f = createPQCFetch(PublicKey.fromText(process.env.PQC_PUBKEY), {
    ...opts(), fetch: (u, i) => { if (String(u).endsWith('/pqc/handshake')) handshakes++; return fetch(u, i); },
  });
  for (let i = 0; i < 3; i++) assert.equal((await (await f('/items/x' + i)).json()).item, 'x' + i);
  assert.equal((await f('/thing', { method: 'DELETE' })).status, 204);
  const login = await f('/login', { method: 'POST' });
  assert.match(login.headers.get('set-cookie') ?? '', /session=s3cr3t/);
  assert.equal(handshakes, 1);
});

test('encrypted SSE stream decrypts incrementally', { skip }, async () => {
  const f = createPQCFetch(PublicKey.fromText(process.env.PQC_PUBKEY), opts());
  const r = await f('/sse');
  assert.equal(r.headers.get('content-type')?.startsWith('text/event-stream'), true);
  const reader = r.body.getReader();
  const t0 = Date.now(); const arrivals = []; let text = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    arrivals.push(Date.now() - t0); text += new TextDecoder().decode(value);
  }
  assert.equal((text.match(/data: tick/g) || []).length, 3);
  assert.ok(arrivals[0] < 300, `first chunk at ${arrivals[0]}ms: not streamed`);
});
