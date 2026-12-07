// Cross-implementation check: @noble/post-quantum vs pqwire (Python).
// stdin: JSON {op, kem, seed?, pk?, ct?, sk?}  stdout: JSON result (hex)
import { ml_kem768_x25519, QSF_ml_kem768_p256, QSF_ml_kem1024_p384 } from '@noble/post-quantum/hybrid.js';
const K = { 1: ml_kem768_x25519, 2: QSF_ml_kem1024_p384, 3: QSF_ml_kem768_p256 };
const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const reqs = JSON.parse(await new Promise((r) => { let d = ''; process.stdin.on('data', (c) => (d += c)); process.stdin.on('end', () => r(d)); }));
const out = reqs.map((q) => {
  const k = K[q.kem];
  if (q.op === 'keygen') return { pk: hex(k.keygen(unhex(q.seed)).publicKey) };
  if (q.op === 'encap') { const { cipherText, sharedSecret } = k.encapsulate(unhex(q.pk)); return { ct: hex(cipherText), ss: hex(sharedSecret) }; }
  if (q.op === 'decap') return { ss: hex(k.decapsulate(unhex(q.ct), unhex(q.sk))) };
});
process.stdout.write(JSON.stringify(out));
