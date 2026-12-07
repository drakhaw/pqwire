import { ml_kem768_x25519, QSF_ml_kem1024_p384, QSF_ml_kem768_p256 } from '@noble/post-quantum/hybrid.js';
import { b64d, b64e, concat, enc, PQCError, sha, u8 } from './util.js';

/** Hybrid KEMs, byte-identical to pqwire.suites (X-Wing and QSF constructions). */
export const KEMS: Record<number, { name: string; kem: typeof ml_kem768_x25519; pkLen: number; ctLen: number }> = {
  1: { name: 'X-Wing (X25519+ML-KEM-768)', kem: ml_kem768_x25519, pkLen: 1216, ctLen: 1120 },
  2: { name: 'QSF P-384+ML-KEM-1024', kem: QSF_ml_kem1024_p384, pkLen: 1617, ctLen: 1617 },
  3: { name: 'QSF P-256+ML-KEM-768', kem: QSF_ml_kem768_p256, pkLen: 1217, ctLen: 1121 },
};

export function computeKid(kemId: number, pk: Uint8Array): Uint8Array {
  return sha(enc.encode('PQCH/1/kid'), u8(kemId), pk).slice(0, 8);
}

export class PublicKey {
  readonly kid: Uint8Array;
  constructor(readonly kemId: number, readonly raw: Uint8Array) {
    const k = KEMS[kemId];
    if (!k) throw new PQCError(`unknown KEM ${kemId}`);
    if (raw.length !== k.pkLen) throw new PQCError('bad public key length');
    this.kid = computeKid(kemId, raw);
  }
  static fromText(text: string): PublicKey {
    text = text.trim();
    if (!text.startsWith('pqch-pk1.')) throw new PQCError('not a pqch public key');
    const b = b64d(text.slice(9));
    return new PublicKey(b[0], b.slice(1));
  }
  toText(): string { return 'pqch-pk1.' + b64e(concat(u8(this.kemId), this.raw)); }
  get fingerprint(): string { return Array.from(this.kid, (x) => x.toString(16).padStart(2, '0')).join(''); }
}

/** A client private key: 32-byte root seed (same format as pqwire PrivateKey). */
export class PrivateKey {
  readonly publicKey: PublicKey;
  constructor(readonly kemId: number, readonly seed: Uint8Array) {
    this.publicKey = new PublicKey(kemId, KEMS[kemId].kem.keygen(seed).publicKey);
  }
  static generate(kemId = 1): PrivateKey { return new PrivateKey(kemId, crypto.getRandomValues(new Uint8Array(32))); }
  static fromText(text: string): PrivateKey {
    text = text.trim();
    if (!text.startsWith('pqch-sk1.')) throw new PQCError('not a pqch private key (encrypted keys: decrypt in Python first)');
    const b = b64d(text.slice(9));
    if (b.length !== 33) throw new PQCError('only 32-byte seed keys are supported');
    return new PrivateKey(b[0], b.slice(1));
  }
  get kid(): Uint8Array { return this.publicKey.kid; }
  decap(ct: Uint8Array): Uint8Array { return KEMS[this.kemId].kem.decapsulate(ct, this.seed); }
}
