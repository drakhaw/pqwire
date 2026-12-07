import { aead, concat, DecryptError, hkdfExpand, PQCError, readVarint, u64, u8, varint } from './util.js';

export const FLAG_COMPRESSED = 0x01;
export const FLAG_PADDED = 0x02;
export const FLAG_CLOSE = 0x80;
const REKEY_SHIFT = 24;                // stream: new key every 2^24 records ...
const STREAM_EPOCH_BYTES = 2 ** 36;     // ... or every 64 GiB (mirror of pqwire.record)
export const DEFAULT_MAX_PLAINTEXT = 16 * 1024 * 1024;
const TE = new TextEncoder();

type EpochKey = { a: ReturnType<typeof aead>; iv: Uint8Array };

/** Forward-only ratchet: secret_{e+1} = HKDF-Expand(secret_e, "next"); older secrets are
 * overwritten. Nothing changes until commit() (after a record authenticated, or on seal). */
class DirectionKeys {
  private epoch = 0;
  private keys = new Map<number, EpochKey>();
  constructor(private aeadId: number, private secret: Uint8Array) {}
  lookup(e: number): EpochKey {
    const k = this.keys.get(e);
    if (k) return k;
    let secret: Uint8Array;
    if (e === this.epoch) secret = this.secret;
    else if (e === this.epoch + 1) secret = hkdfExpand(this.secret, TE.encode('next'));
    else throw new DecryptError('record outside the key epoch window');
    return {
      a: aead(this.aeadId, hkdfExpand(secret, concat(TE.encode('key'), u64(e)))),
      iv: hkdfExpand(secret, concat(TE.encode('iv'), u64(e)), 12),
    };
  }
  commit(e: number, k: EpochKey): void {
    if (e === this.epoch + 1) {
      this.secret = hkdfExpand(this.secret, TE.encode('next'));
      this.epoch = e;
    }
    if (!this.keys.has(e)) this.keys.set(e, k);
    for (const old of [...this.keys.keys()]) if (old < this.epoch) this.keys.delete(old);
  }
  static nonce(k: EpochKey, seq: number): Uint8Array {
    const s = concat(new Uint8Array(4), u64(seq));
    return k.iv.map((b, i) => b ^ s[i]);
  }
}

/** Lockstep epoch counter: both ends see every record's length. */
class StreamEpochs {
  epoch = 0; records = 0; bytes = 0;
  next(bodyLen: number): number {
    return this.records >= 2 ** REKEY_SHIFT || this.bytes + bodyLen > STREAM_EPOCH_BYTES ? this.epoch + 1 : this.epoch;
  }
  advance(e: number, bodyLen: number): void {
    if (e !== this.epoch) { this.epoch = e; this.records = 0; this.bytes = 0; }
    this.records++; this.bytes += bodyLen;
  }
}

export function pad(data: Uint8Array, padTo: number): [number, Uint8Array] {
  if (padTo <= 1) return [0, data];
  const framed = concat(varint(data.length), data);
  return [FLAG_PADDED, concat(framed, new Uint8Array((padTo - (framed.length % padTo)) % padTo))];
}

export async function decodeBody(flags: number, data: Uint8Array, limit = 16 * 1024 * 1024): Promise<Uint8Array> {
  if (flags & FLAG_PADDED) {
    const [n, p] = readVarint(data, 0);
    if (p + n > data.length || data.subarray(p + n).some((x) => x !== 0)) throw new DecryptError('bad padding');
    data = data.slice(p, p + n);
  }
  if (flags & FLAG_COMPRESSED) {
    if (typeof DecompressionStream === 'undefined') throw new PQCError('compressed payload but no DecompressionStream');
    // Inflate incrementally and stop as soon as the limit is passed (no decompression bomb).
    const reader = new Blob([data as BlobPart]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
    const parts: Uint8Array[] = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > limit) { await reader.cancel().catch(() => {}); throw new DecryptError('decompressed payload exceeds limit'); }
        parts.push(value);
      }
    } catch (e) {
      if (e instanceof PQCError) throw e;
      throw new DecryptError('invalid compressed payload');
    }
    return concat(...parts);
  }
  if (data.length > limit) throw new DecryptError('payload exceeds limit');
  return data;
}

/** Stream record sealer (same bytes as pqwire.record.StreamSealer). */
export class StreamSealer {
  seq = 0;
  closed = false;
  private keys: DirectionKeys;
  private epochs = new StreamEpochs();
  constructor(aeadId: number, secret: Uint8Array, private padTo = 0) { this.keys = new DirectionKeys(aeadId, secret); }
  seal(pt: Uint8Array, close = false): Uint8Array {
    if (this.closed) throw new PQCError('stream closed');
    let [flags, body] = pad(pt, this.padTo);
    if (close) { flags |= FLAG_CLOSE; this.closed = true; }
    const e = this.epochs.next(body.length);
    const k = this.keys.lookup(e);
    this.keys.commit(e, k);
    this.epochs.advance(e, body.length);
    const hdr = u8(flags);
    return concat(hdr, k.a.seal(DirectionKeys.nonce(k, this.seq++), body, hdr));
  }
}

export class StreamOpener {
  seq = 0;
  closed = false;
  private keys: DirectionKeys;
  private epochs = new StreamEpochs();
  constructor(aeadId: number, secret: Uint8Array, private maxPlaintext = DEFAULT_MAX_PLAINTEXT) {
    this.keys = new DirectionKeys(aeadId, secret);
  }
  async open(rec: Uint8Array): Promise<Uint8Array> {
    if (this.closed) throw new PQCError('stream closed');
    if (rec.length < 17) throw new DecryptError('record too short');
    const flags = rec[0];
    if (flags & ~(FLAG_COMPRESSED | FLAG_PADDED | FLAG_CLOSE)) throw new DecryptError('unknown flags');
    const bodyLen = rec.length - 17;
    const e = this.epochs.next(bodyLen);
    const k = this.keys.lookup(e);
    const body = k.a.open(DirectionKeys.nonce(k, this.seq), rec.subarray(1), rec.subarray(0, 1));
    this.keys.commit(e, k);
    this.epochs.advance(e, bodyLen);
    this.seq++;
    if (flags & FLAG_CLOSE) this.closed = true;
    return decodeBody(flags, body, this.maxPlaintext);
  }
}
