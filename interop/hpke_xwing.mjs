// stdin JSON requests; implements HPKE X-Wing via hpke-js (@hpke/core + @hpke/hybridkem-x-wing)
import { CipherSuite, Aes256Gcm, HkdfSha256 } from '@hpke/core';
import { Chacha20Poly1305 } from '@hpke/chacha20poly1305';
import { XWing } from '@hpke/hybridkem-x-wing';
const hex = (b) => Buffer.from(new Uint8Array(b)).toString('hex');
const u8 = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const ab = (h) => u8(h).buffer;
const reqs = JSON.parse(await new Promise((r) => { let d = ''; process.stdin.on('data', (c) => (d += c)); process.stdin.on('end', () => r(d)); }));
const out = [];
for (const q of reqs) {
  const suite = new CipherSuite({ kem: new XWing(), kdf: new HkdfSha256(), aead: q.aead === 3 ? new Chacha20Poly1305() : new Aes256Gcm() });
  const psk = q.psk ? { id: ab(q.psk_id), key: ab(q.psk) } : undefined;
  if (q.op === 'seal') {
    const pk = await suite.kem.deserializePublicKey(ab(q.pk));
    const s = await suite.createSenderContext({ recipientPublicKey: pk, info: ab(q.info), psk });
    out.push({ enc: hex(s.enc), ct: hex(await s.seal(ab(q.pt), ab(q.aad))), exp: hex(await s.export(ab('657870'), 32)) });
  } else {
    const sk = await suite.kem.deserializePrivateKey(ab(q.sk));
    const r = await suite.createRecipientContext({ recipientKey: sk, enc: ab(q.enc), info: ab(q.info), psk });
    out.push({ pt: hex(await r.open(ab(q.ct), ab(q.aad))), exp: hex(await r.export(ab('657870'), 32)) });
  }
}
process.stdout.write(JSON.stringify(out));
