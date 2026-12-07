import { sha256 } from '@noble/hashes/sha2.js';
import { expand, extract } from '@noble/hashes/hkdf.js';
import { gcm } from '@noble/ciphers/aes.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';

export class PQCError extends Error {}
export class DecryptError extends PQCError {}
export class HandshakeError extends PQCError {}
/** Plaintext X-PQC-Error reply from the server's PQC layer. Status, code and body are NOT
 * authenticated (an on-path attacker can forge them), so they are thrown, never returned
 * as the application's response. */
export class PQCServerError extends PQCError {
  constructor(public status: number, public code: string, public body: string = '') {
    super(`PQC layer error (unauthenticated): HTTP ${status} ${code}`);
  }
}

export const enc = new TextEncoder();
export const dec = new TextDecoder();
export const LABEL = enc.encode('PQCH/1');

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
export const u8 = (...b: number[]) => new Uint8Array(b);
export function u16(n: number): Uint8Array { return u8((n >>> 8) & 255, n & 255); }
export function u32(n: number): Uint8Array { return u8((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255); }
export function u64(n: number): Uint8Array {
  const out = new Uint8Array(8);
  let x = BigInt(n);
  for (let i = 7; i >= 0; i--) { out[i] = Number(x & 255n); x >>= 8n; }
  return out;
}
export const sha = (...p: Uint8Array[]) => sha256(concat(...p));
export const hkdf = (ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, len = 32) =>
  expand(sha256, extract(sha256, ikm, salt), info, len);
export const hkdfExpand = (prk: Uint8Array, info: Uint8Array, len = 32) => expand(sha256, prk, info, len);

export function varint(n: number): Uint8Array {
  const out: number[] = [];
  do { let b = n & 0x7f; n = Math.floor(n / 128); if (n) b |= 0x80; out.push(b); } while (n);
  return new Uint8Array(out);
}
export function readVarint(buf: Uint8Array, pos: number): [number, number] {
  let v = 0, mul = 1;
  for (let i = 0; i < 9; i++) {
    if (pos >= buf.length) throw new PQCError('truncated varint');
    const b = buf[pos++];
    v += (b & 0x7f) * mul;
    if (!(b & 0x80)) {
      if (b === 0 && i > 0) throw new PQCError('non-minimal varint');  // one value, one encoding
      return [v, pos];
    }
    mul *= 128;
  }
  throw new PQCError('varint too long');
}

export function b64e(b: Uint8Array): string {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function b64d(s: string): Uint8Array {
  const t = s.trim();
  if (!/^[A-Za-z0-9_-]*={0,2}$/.test(t) || t.replace(/=+$/, '').length % 4 === 1) throw new PQCError('invalid base64url');
  const raw = t.replace(/=+$/, '');
  const out = Uint8Array.from(atob(raw.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (raw.length % 4)) % 4)),
                              (c) => c.charCodeAt(0));
  if (b64e(out) !== raw) throw new PQCError('non-canonical base64url');
  return out;
}
export const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const unhex = (h: string) => new Uint8Array((h.match(/../g) ?? []).map((x) => parseInt(x, 16)));
export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
export function randomBytes(n: number): Uint8Array { return crypto.getRandomValues(new Uint8Array(n)); }

export const AES256_GCM = 0;
export const CHACHA20_POLY1305 = 1;
export interface AEAD { seal(nonce: Uint8Array, pt: Uint8Array, aad: Uint8Array): Uint8Array; open(nonce: Uint8Array, ct: Uint8Array, aad: Uint8Array): Uint8Array; }
export function aead(id: number, key: Uint8Array): AEAD {
  const mk = id === CHACHA20_POLY1305 ? chacha20poly1305 : gcm;
  return {
    seal: (n, pt, aad) => mk(key, n, aad).encrypt(pt),
    open: (n, ct, aad) => {
      try { return mk(key, n, aad).decrypt(ct); } catch { throw new DecryptError('authentication failed'); }
    },
  };
}
