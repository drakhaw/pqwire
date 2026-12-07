// Independent check of vectors/pqch-v1.json with JavaScript libraries:
//   KEM keygen + decapsulation with @noble/post-quantum, HPKE X-Wing with hpke-js.
// Run: node interop/verify_vectors.mjs vectors/pqch-v1.json
import { readFileSync } from 'node:fs';
import { ml_kem768_x25519, QSF_ml_kem768_p256, QSF_ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';
import { CipherSuite, Aes256Gcm, HkdfSha256 } from '@hpke/core';
import { Chacha20Poly1305 } from '@hpke/chacha20poly1305';
import { XWing } from '@hpke/hybridkem-x-wing';

const v = JSON.parse(readFileSync(process.argv[2], 'utf8'));
const u8 = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const eq = (a, b, what) => { if (Buffer.compare(Buffer.from(a), Buffer.from(b))) throw new Error('MISMATCH ' + what); };
const K = { 1: ml_kem768_x25519, 2: QSF_ml_kem1024_p384, 3: QSF_ml_kem768_p256 };
for (const k of v.kem) {
  const kem = K[k.kem_id];
  eq(kem.keygen(u8(k.seed)).publicKey, u8(k.pk), `${k.name} keygen`);
  eq(kem.decapsulate(u8(k.ct), u8(k.seed)), u8(k.ss), `${k.name} decap`);
}
console.log(`OK noble: ${v.kem.length} KEM vectors (keygen + decap)`);
let n = 0;
for (const c of v.hpke.filter((c) => c.kem_id === 0x647a)) {
  const aead = c.aead_id === 3 ? new Chacha20Poly1305() : new Aes256Gcm();
  const suite = new CipherSuite({ kem: new XWing(), kdf: new HkdfSha256(), aead });
  const psk = c.mode === 1 ? { id: u8(c.psk_id).buffer, key: u8(c.psk).buffer } : undefined;
  const sk = await suite.kem.deserializePrivateKey(u8(c.sk_r).buffer);
  const r = await suite.createRecipientContext({ recipientKey: sk, enc: u8(c.enc).buffer, info: u8(c.info).buffer, psk });
  for (const m of c.messages) eq(new Uint8Array(await r.open(u8(m.ct).buffer, u8(m.aad).buffer)), u8(m.pt), 'hpke open');
  for (const e of c.exports) eq(new Uint8Array(await r.export(u8(e.context).buffer, e.length)), u8(e.value), 'hpke export');
  n++;
}
// a sealed message is header(10) || HPKE X-Wing base mode
for (const s of v.sealed) {
  const blob = u8(s.blob), header = blob.slice(0, 10), enc = blob.slice(10, 1130), ct = blob.slice(1130);
  const info = new Uint8Array([...Buffer.from('PQCH/1/sealed'), ...header, ...u8(s.info)]);
  const suite = new CipherSuite({ kem: new XWing(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
  const r = await suite.createRecipientContext({ recipientKey: await suite.kem.deserializePrivateKey(u8(s.server_seed).buffer), enc: enc.buffer, info: info.buffer });
  eq(new Uint8Array(await r.open(ct.buffer)), u8(s.plaintext), 'sealed via hpke-js');
  n++;
}
console.log(`OK hpke-js: ${n} X-Wing HPKE contexts / sealed messages`);
