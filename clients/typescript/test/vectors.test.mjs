// Byte-exact checks against the shared vectors (../../vectors/pqch-v1.json).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { HTTPClientCrypto, PrivateKey, PublicKey, Session, StreamSealer, hex, unhex } from '../dist/index.js';

const v = JSON.parse(readFileSync(new URL('../../../vectors/pqch-v1.json', import.meta.url), 'utf8'));

test('KEM keygen from seed matches (X-Wing, QSF P-384, QSF P-256)', () => {
  for (const k of v.kem) {
    const sk = new PrivateKey(k.kem_id, unhex(k.seed));
    assert.equal(hex(sk.publicKey.raw), k.pk);
    assert.equal(hex(sk.decap(unhex(k.ct))), k.ss);
  }
});

test('server key ids and session records are byte-identical', () => {
  for (const h of v.handshake) {
    const server = new PrivateKey(h.suite >> 4, unhex(h.server_seed));
    assert.equal(hex(server.kid), h.server_kid);
    const s = new Session(h.suite, unhex(h.master), unhex(h.handshake_hash), true);
    assert.equal(hex(s.sendSecret), h.traffic_i2r);
    assert.equal(hex(s.export(h.exporter.label, h.exporter.length, unhex(h.exporter.context))), h.exporter.value);
    const [tx] = s.stream();
    for (const e of h.records_from_initiator.stream_sender) {
      assert.equal(hex(e.close ? tx.seal(new Uint8Array(), true) : tx.seal(unhex(e.pt))), e.record);
    }
    const p = h.records_from_initiator.padded_stream_record;
    // vectors pin several framings from one secret; real code gets one record layer per session
    assert.equal(hex(new StreamSealer(s.aeadId, s.sendSecret, p.pad_to).seal(unhex(p.pt))), p.record);
  }
});

test('HTTP request envelope is byte-identical, response opens', async () => {
  const h = v.http;
  const c = new HTTPClientCrypto(new PrivateKey(1, new Uint8Array(32).fill(7)).publicKey);
  c.ticket = unhex(h.ticket); c.secret = unhex(h.http_secret); c.aeadId = h.suite & 0x0f;
  const q = h.request;
  const s = c.sealRequest(q.method, q.target, unhex(q.body), q.content_type, q.sealed_headers, unhex(q.msg_id), q.timestamp);
  assert.equal(s.headers['x-pqc-msg'], q.x_pqc_msg);
  assert.equal(s.headers['x-pqc-ticket'], q.x_pqc_ticket);
  assert.equal(hex(s.body), q.wire_body);
  const a = h.response;
  const inner = await c.openResponse(s.pending, a.status, a.x_pqc_msg, unhex(a.wire_body));
  assert.equal(hex(inner.body), a.body);
  assert.equal(inner.contentType, a.content_type);
  assert.deepEqual(inner.headers, a.sealed_headers);
  await assert.rejects(c.openResponse(s.pending, 200, a.x_pqc_msg, unhex(a.wire_body)));  // status is bound
});

test('public key text round-trips', () => {
  const pk = new PrivateKey(3, new Uint8Array(32).fill(1)).publicKey;
  assert.equal(PublicKey.fromText(pk.toText()).fingerprint, pk.fingerprint);
});
