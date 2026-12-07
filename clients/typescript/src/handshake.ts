import { KEMS, PrivateKey, PublicKey } from './keys.js';
import { aead, AES256_GCM, concat, enc, HandshakeError, hkdf, hkdfExpand, LABEL, PQCError, sha, u16, u32, u8, varint } from './util.js';
import { StreamOpener, StreamSealer } from './record.js';

export const PROTOCOL_VERSION = 1;
const MSG1 = 0x01, MSG2 = 0x02, REJECT = 0x7f, F_FS = 1, F_CLIENT_AUTH = 2;
const ZERO12 = new Uint8Array(12);

class Transcript {
  ck: Uint8Array;
  h: Uint8Array;
  constructor(suiteId: number) { this.ck = sha(LABEL, enc.encode('/hs/'), u8(suiteId)); this.h = this.ck; }
  mixHash(d: Uint8Array) { this.h = sha(this.h, u32(d.length), d); }
  mixKey(ss: Uint8Array) { this.ck = hkdf(ss, this.ck, enc.encode('mix')); }
  key(label: string) { return hkdfExpand(this.ck, concat(enc.encode(label), this.h)); }
}

export class VersionError extends HandshakeError {
  constructor(msg: string, readonly versions: number[], readonly suites: number[]) { super(msg); }
}

export class Session {
  constructor(readonly suiteId: number, readonly master: Uint8Array, readonly handshakeHash: Uint8Array,
              readonly isInitiator = true) {}
  get aeadId() { return this.suiteId & 0x0f; }
  private secret(label: string) { return hkdfExpand(this.master, concat(enc.encode(label), this.handshakeHash)); }
  get sendSecret() { return this.secret(this.isInitiator ? 'traffic/i2r' : 'traffic/r2i'); }
  get recvSecret() { return this.secret(this.isInitiator ? 'traffic/r2i' : 'traffic/i2r'); }
  /** Keying material for other protocols (same bytes as pqwire Session.export). Label,
   * context and length are length-prefixed, so different inputs never collide. */
  export(label: string, length = 32, context = new Uint8Array()): Uint8Array {
    if (length < 1 || length > 255 * 32) throw new RangeError('length must be 1..8160');
    const lb = enc.encode(label);
    const exporter = hkdfExpand(this.master, concat(enc.encode('exporter2/secret'), this.handshakeHash));
    return hkdfExpand(exporter, concat(enc.encode('exporter2/'), varint(lb.length), lb, varint(context.length),
                                       context, u16(length)), length);
  }
  /** Internal: secret for the HTTP mapping (not reachable through export()). */
  httpSecret(): Uint8Array {
    return hkdfExpand(this.master, concat(enc.encode('exporter/http/'), this.handshakeHash));
  }
  private streamIssued = false;
  /** Callable once: a second sealer would reuse keys and nonces. */
  stream(padTo = 0): [StreamSealer, StreamOpener] {
    if (this.streamIssued) throw new PQCError('record layer already created for this session');
    this.streamIssued = true;
    return [new StreamSealer(this.aeadId, this.sendSecret, padTo), new StreamOpener(this.aeadId, this.recvSecret)];
  }
}

export interface InitiatorOptions { aead?: number; forwardSecrecy?: boolean; clientKey?: PrivateKey; ephemeralKey?: PrivateKey; }

/** Client side of the pqwire 1-RTT handshake (protocol version 1). */
export class Initiator {
  readonly suiteId: number;
  private t: Transcript | null = null;
  private eph: PrivateKey | null = null;
  private fs: boolean;
  private clientKey?: PrivateKey;
  constructor(private serverKey: PublicKey, private opts: InitiatorOptions = {}) {
    this.suiteId = (serverKey.kemId << 4) | (opts.aead ?? AES256_GCM);
    this.fs = opts.forwardSecrecy ?? true;
    this.clientKey = opts.clientKey;
    if (this.clientKey && this.clientKey.kemId !== serverKey.kemId) throw new HandshakeError('KEM mismatch');
  }

  start(payload = new Uint8Array()): Uint8Array {
    const kem = KEMS[this.serverKey.kemId].kem;
    const t = (this.t = new Transcript(this.suiteId));
    const flags = (this.fs ? F_FS : 0) | (this.clientKey ? F_CLIENT_AUTH : 0);
    const header = concat(u8(MSG1, PROTOCOL_VERSION, this.suiteId, flags), this.serverKey.kid);
    t.mixHash(header);
    const { cipherText: ctS, sharedSecret: ssS } = kem.encapsulate(this.serverKey.raw);
    t.mixHash(ctS);
    t.mixKey(ssS);
    const parts = [header, ctS];
    if (this.fs) {
      this.eph = this.opts.ephemeralKey ?? PrivateKey.generate(this.serverKey.kemId);
      t.mixHash(this.eph.publicKey.raw);
      parts.push(this.eph.publicKey.raw);
    }
    const inner = concat(this.clientKey ? this.clientKey.kid : new Uint8Array(), payload);
    const encd = aead(this.suiteId & 0x0f, t.key('hs1')).seal(ZERO12, inner, t.h);
    t.mixHash(encd);
    parts.push(encd);
    return concat(...parts);
  }

  private done = false;

  /** A msg2 that fails leaves the initiator unchanged (works on a copy of the transcript),
   * so a forged response can be ignored and the real one still accepted. */
  finish(msg2: Uint8Array): { session: Session; payload: Uint8Array } {
    if (!this.t || this.done) throw new HandshakeError('invalid initiator state');
    const t = Object.assign(Object.create(Object.getPrototypeOf(this.t)), this.t) as Transcript;
    if (msg2[0] === REJECT) {
      const n = msg2[1], versions = Array.from(msg2.subarray(2, 2 + n));
      const m = msg2[2 + n], suites = Array.from(msg2.subarray(3 + n, 3 + n + m));
      throw new VersionError(`server rejected: versions=${versions} suites=${suites}`, versions, suites);
    }
    if (msg2[0] !== MSG2) throw new HandshakeError('not a handshake response');
    const ctLen = KEMS[this.serverKey.kemId].ctLen;
    t.mixHash(msg2.subarray(0, 1));
    let p = 1;
    const take = (n: number) => {
      if (p + n > msg2.length) throw new HandshakeError('truncated response');
      const out = msg2.slice(p, p + n); p += n; return out;
    };
    if (this.fs) { const c = take(ctLen); t.mixHash(c); t.mixKey(this.eph!.decap(c)); }
    if (this.clientKey) { const c = take(ctLen); t.mixHash(c); t.mixKey(this.clientKey.decap(c)); }
    if (!this.fs) t.mixHash(take(16));
    let payload: Uint8Array;
    try { payload = aead(this.suiteId & 0x0f, t.key('hs2')).open(ZERO12, msg2.subarray(p), t.h); }
    catch { throw new HandshakeError('handshake authentication failed'); }
    const hh = sha(t.h, enc.encode('final'));
    this.done = true;
    this.eph = null;
    return { session: new Session(this.suiteId, hkdfExpand(t.ck, concat(enc.encode('master'), hh)), hh), payload };
  }
}
