import { Initiator, VersionError } from './handshake.js';
import { PrivateKey, PublicKey } from './keys.js';
import { decodeBody, DEFAULT_MAX_PLAINTEXT, pad, StreamOpener } from './record.js';
import {
  aead, AES256_GCM, b64d, b64e, concat, dec, DecryptError, enc, HandshakeError, hkdfExpand, PQCError, PQCServerError,
  randomBytes, readVarint, u16, u32, u8, varint,
} from './util.js';

export const HDR_TICKET = 'x-pqc-ticket';
export const HDR_MSG = 'x-pqc-msg';
export const HDR_ERROR = 'x-pqc-error';
export const CONTENT_TYPE = 'application/pqc';
const FLAG_HEADERS = 0x04;
const FLAG_STREAM = 0x08;
const FLAG_AUTHORITY = 0x10;

/** host[:port] as bound into requests (same as pqwire.http.normalize_authority). */
export function normalizeAuthority(a: string): string {
  let s = a.trim().toLowerCase();
  for (const port of [':443', ':80']) if (s.endsWith(port)) s = s.slice(0, -port.length);
  return s;
}
const ZERO12 = new Uint8Array(12);
export const DEFAULT_SEALED_HEADERS = ['authorization', 'cookie', 'x-api-key', 'proxy-authorization'];
/** Clear (unauthenticated) copies of these response headers are dropped, as are clear copies of
 * any header that also arrived sealed, so an on-path attacker cannot inject cookies or redirects.
 * Note: in browsers a clear Set-Cookie is still processed by the browser's cookie jar before
 * this code runs; use hybrid TLS to the origin to stop that. */
export const DEFAULT_PROTECTED_RESPONSE_HEADERS = ['set-cookie', 'set-cookie2', 'location'];

export type HeaderList = [string, string][];
export interface Inner { contentType: string | null; headers: HeaderList; body: Uint8Array; }

function encodeInner(contentType: string | null, body: Uint8Array, headers: HeaderList): [number, Uint8Array] {
  const parts: Uint8Array[] = [];
  let flags = 0;
  if (headers.length) {
    flags = FLAG_HEADERS;
    parts.push(varint(headers.length));
    for (const [k, v] of headers) {
      const kb = enc.encode(k.toLowerCase()), vb = enc.encode(v);
      parts.push(varint(kb.length), kb, varint(vb.length), vb);
    }
  }
  const ct = enc.encode(contentType ?? '');
  parts.push(varint(ct.length), ct, body);
  return [flags, concat(...parts)];
}

function decodeInner(flags: number, data: Uint8Array): Inner {
  let p = 0;
  const headers: HeaderList = [];
  if (flags & FLAG_HEADERS) {
    let n: number;
    [n, p] = readVarint(data, p);
    if (n > 64) throw new DecryptError('too many sealed headers');
    for (let i = 0; i < n; i++) {
      let kl: number, vl: number;
      [kl, p] = readVarint(data, p);
      if (p + kl > data.length) throw new DecryptError('truncated sealed header');
      const k = dec.decode(data.subarray(p, p + kl)); p += kl;
      [vl, p] = readVarint(data, p);
      if (p + vl > data.length) throw new DecryptError('truncated sealed header');
      const v = dec.decode(data.subarray(p, p + vl)); p += vl;
      headers.push([k, v]);
    }
  }
  let n: number;
  [n, p] = readVarint(data, p);
  if (p + n > data.length) throw new DecryptError('truncated content type');
  const contentType = dec.decode(data.subarray(p, p + n)) || null;
  return { contentType, headers, body: data.slice(p + n) };
}

function packHeader(hdr: Uint8Array, blob: Uint8Array, bodyPresent: boolean): string {
  return bodyPresent ? b64e(hdr) : b64e(hdr) + '.' + b64e(blob);
}
function splitHeader(v: string): [Uint8Array, Uint8Array | null] {
  const i = v.indexOf('.');
  return i < 0 ? [b64d(v), null] : [b64d(v.slice(0, i)), b64d(v.slice(i + 1))];
}

export interface Pending { msgId: Uint8Array; secret: Uint8Array; aeadId: number; }

export interface ClientOptions {
  clientKey?: PrivateKey; forwardSecrecy?: boolean; aead?: number; padTo?: number;
  sealedHeaders?: string[]; refreshMargin?: number; protectedResponseHeaders?: string[];
}

/** Ticket holder: seals requests, opens responses (mirror of pqwire.http.HTTPClientCrypto). */
export class HTTPClientCrypto {
  ticket: Uint8Array | null = null;
  secret: Uint8Array = new Uint8Array();
  aeadId = AES256_GCM;
  expiry = 0;
  readonly sealedHeaders: string[];
  readonly protectedResponseHeaders: Set<string>;
  private hs: Initiator | null = null;
  constructor(readonly serverKey: PublicKey, readonly opts: ClientOptions = {}) {
    this.sealedHeaders = (opts.sealedHeaders ?? DEFAULT_SEALED_HEADERS).map((h) => h.toLowerCase());
    this.protectedResponseHeaders = new Set(
      (opts.protectedResponseHeaders ?? DEFAULT_PROTECTED_RESPONSE_HEADERS).map((h) => h.toLowerCase()));
  }
  get needsHandshake(): boolean {
    return !this.ticket || Date.now() / 1000 > this.expiry - (this.opts.refreshMargin ?? 30);
  }
  handshakeRequest(): Uint8Array {
    this.hs = new Initiator(this.serverKey, {
      aead: this.opts.aead, forwardSecrecy: this.opts.forwardSecrecy, clientKey: this.opts.clientKey,
    });
    return this.hs.start();
  }
  handshakeComplete(msg2: Uint8Array): void {
    if (!this.hs) throw new HandshakeError('no handshake in progress');
    const { session, payload } = this.hs.finish(msg2);
    this.hs = null;
    if (payload.length < 4) throw new HandshakeError('missing ticket');
    this.expiry = new DataView(payload.buffer, payload.byteOffset).getUint32(0);
    this.ticket = payload.slice(4);
    this.secret = session.httpSecret();
    this.aeadId = session.aeadId;
  }

  sealRequest(method: string, target: string, body: Uint8Array, contentType: string | null,
              headers: HeaderList = [], msgId?: Uint8Array, now?: number,
              authority?: string): { headers: Record<string, string>; body: Uint8Array; pending: Pending } {
    if (!this.ticket) throw new PQCError('handshake required');
    msgId = msgId ?? randomBytes(12);
    const [fInner, inner] = encodeInner(contentType, body, headers);
    const [fPad, data] = pad(inner, this.opts.padTo ?? 0);
    const fAuth = authority !== undefined ? FLAG_AUTHORITY : 0;
    const hdr = concat(u8(fInner | fPad | fAuth), u32(now ?? Math.floor(Date.now() / 1000)), msgId);
    const key = hkdfExpand(this.secret, concat(enc.encode('req'), msgId));
    let aad = concat(hdr, u8(0), enc.encode(method.toUpperCase()), u8(0), enc.encode(target), u8(0), this.ticket);
    // binding the host stops replay of this request to another service sharing ticket keys
    if (authority !== undefined) aad = concat(aad, u8(0), enc.encode(normalizeAuthority(authority)));
    const blob = aead(this.aeadId, key).seal(ZERO12, data, aad);
    const hasBody = body.length > 0 || contentType !== null || headers.length > 0;
    const out: Record<string, string> = { [HDR_TICKET]: b64e(this.ticket), [HDR_MSG]: packHeader(hdr, blob, hasBody) };
    if (hasBody) out['content-type'] = CONTENT_TYPE;
    return { headers: out, body: hasBody ? blob : new Uint8Array(), pending: { msgId, secret: this.secret, aeadId: this.aeadId } };
  }

  static responseFlags(msgHeader: string): number {
    const [hdr] = splitHeader(msgHeader);
    if (hdr.length !== 1 || hdr[0] & ~0x0f) throw new DecryptError('malformed response header');
    return hdr[0];
  }

  async openResponse(p: Pending, status: number, msgHeader: string, body: Uint8Array): Promise<Inner> {
    const [hdr, blob] = splitHeader(msgHeader);
    const flags = HTTPClientCrypto.responseFlags(msgHeader);
    const data = body.length === 0 && blob ? blob : body;
    const key = hkdfExpand(p.secret, concat(enc.encode('resp'), p.msgId));
    const pt = aead(p.aeadId, key).open(ZERO12, data, concat(hdr, u16(status), p.msgId));
    return decodeInner(flags, await decodeBody(flags, pt));
  }

  responseStream(p: Pending, status: number): ResponseStreamOpener {
    return new ResponseStreamOpener(p, status);
  }
}

/** Decrypts a streaming response (SSE, downloads) frame by frame. */
export class ResponseStreamOpener {
  private o: StreamOpener;
  private parts: Uint8Array[] = [];
  private size = 0;
  private readonly maxRecord: number;
  meta: Inner | null = null;
  constructor(p: Pending, status: number, maxRecord = DEFAULT_MAX_PLAINTEXT) {
    const secret = hkdfExpand(p.secret, concat(enc.encode('resp-stream'), p.msgId, u16(status)));
    this.o = new StreamOpener(p.aeadId, secret, maxRecord);
    this.maxRecord = maxRecord + 1024;  // record overhead (flags, tag, padding framing)
  }
  get finished() { return this.o.closed; }
  async feed(data: Uint8Array): Promise<Uint8Array[]> {
    // Collect chunks and join only when a whole record is there (no O(n^2) re-copying).
    if (data.length) { this.parts.push(data); this.size += data.length; }
    const out: Uint8Array[] = [];
    while (this.size && !this.o.closed) {
      const head = this.parts.length === 1 ? this.parts[0] : concat(...this.parts);
      this.parts = [head];
      let n: number, p: number;
      try { [n, p] = readVarint(head, 0); } catch { if (head.length < 9) break; throw new DecryptError('bad frame'); }
      if (n > this.maxRecord) throw new DecryptError('stream record too large');
      if (head.length < p + n) break;
      const rec = head.slice(p, p + n);
      const rest = head.slice(p + n);
      this.parts = rest.length ? [rest] : [];
      this.size = rest.length;
      const plain = await this.o.open(rec);
      if (!this.meta) this.meta = decodeInner(FLAG_HEADERS, plain);
      else if (plain.length) out.push(plain);
    }
    if (this.o.closed && this.size) throw new DecryptError('data after end of stream');
    return out;
  }
  finish(): void { if (!this.o.closed) throw new DecryptError('stream truncated (no authenticated end)'); }
}

export interface FetchOptions extends ClientOptions {
  baseUrl?: string;
  handshakePath?: string;
  fetch?: typeof fetch;
}

const DROP_REQ = new Set(['content-type', 'content-length', 'transfer-encoding']);
const DROP_RESP = new Set(['content-type', 'content-length', 'content-encoding', 'transfer-encoding', HDR_MSG]);

/** Adds `pqcAuthenticatedHeaders` to a response: the names that arrived sealed. Every other
 * header (and statusText) arrived in clear and is not authenticated. */
function markAuthenticated(r: Response, sealed: HeaderList, contentType: string | null): Response {
  const names = sealed.map(([k]) => k.toLowerCase());
  if (contentType) names.push('content-type');
  Object.defineProperty(r, 'pqcAuthenticatedHeaders', { value: names, enumerable: false });
  return r;
}

/** Response headers for the caller: authenticated sealed headers, plus clear headers that are
 * neither protected nor also present sealed (clear headers are not authenticated). */
function responseHeaders(clear: Headers, sealed: HeaderList, contentType: string | null,
                         protectedNames: Set<string>): Headers {
  const sealedNames = new Set(sealed.map(([k]) => k.toLowerCase()));
  const out = new Headers();
  clear.forEach((v, k) => {
    if (!DROP_RESP.has(k) && !protectedNames.has(k) && !sealedNames.has(k)) out.append(k, v);
  });
  for (const [k, v] of sealed) out.append(k, v);
  if (contentType) out.set('content-type', contentType);
  return out;
}

/**
 * fetch() replacement that encrypts requests and decrypts responses for a pqwire server.
 *
 *   const pqcFetch = createPQCFetch({ baseUrl: 'https://api.example.com', serverKey });
 *   const r = await pqcFetch('/transfer', { method: 'POST', body: JSON.stringify(x),
 *                                           headers: { 'content-type': 'application/json' } });
 */
export function createPQCFetch(serverKey: PublicKey, opts: FetchOptions = {}) {
  const crypto = new HTTPClientCrypto(serverKey, opts);
  const doFetch = opts.fetch ?? globalThis.fetch.bind(globalThis);
  let pending: Promise<void> | null = null;

  async function handshake(base: URL): Promise<void> {
    const url = new URL(opts.handshakePath ?? '/pqc/handshake', base);
    const r = await doFetch(url, { method: 'POST', body: crypto.handshakeRequest() as BodyInit,
                                   headers: { 'content-type': 'application/octet-stream' } });
    const msg2 = new Uint8Array(await r.arrayBuffer());
    if (msg2[0] === 0x7f) { crypto.handshakeRequest(); crypto.handshakeComplete(msg2); }
    if (r.status !== 200) throw new HandshakeError(`handshake failed: HTTP ${r.status}`);
    crypto.handshakeComplete(msg2);
  }
  async function ensure(base: URL, force = false): Promise<void> {
    if (pending) return pending;
    if (!force && !crypto.needsHandshake) return;
    pending = handshake(base).finally(() => { pending = null; });
    return pending;
  }

  async function pqcFetch(input: string | URL, init: RequestInit = {}): Promise<Response> {
    const url = new URL(input, opts.baseUrl);
    const req = new Request(url, init);
    const body = req.body ? new Uint8Array(await req.arrayBuffer()) : new Uint8Array();
    const sealed: HeaderList = [];
    const clear: HeaderList = [];
    req.headers.forEach((v, k) => {
      if (DROP_REQ.has(k)) return;
      (crypto.sealedHeaders.includes(k) ? sealed : clear).push([k, v]);
    });
    await ensure(url);
    // Same message id on a retry: the "401 ticket" that triggers it is unauthenticated, so if
    // the server did run the first copy it refuses this one as a replay.
    const msgId = randomBytes(12);
    for (let attempt = 0; attempt < 2; attempt++) {
      const s = crypto.sealRequest(req.method, url.pathname + url.search, body, req.headers.get('content-type'), sealed,
                                   msgId, undefined, url.host);
      const headers = new Headers(clear);
      for (const [k, v] of Object.entries(s.headers)) headers.set(k, v);
      const resp = await doFetch(url, {
        method: req.method, headers, body: s.body.length ? (s.body as BodyInit) : undefined,
        signal: init.signal, credentials: init.credentials, cache: init.cache, redirect: init.redirect,
      });
      const err = resp.headers.get(HDR_ERROR);
      if (attempt === 0 && resp.status === 401 && (err === 'ticket' || err === 'handshake-required')) {
        await resp.arrayBuffer();
        await ensure(url, true);
        continue;
      }
      const msg = resp.headers.get(HDR_MSG);
      if (!msg) {
        if (err) throw new PQCServerError(resp.status, err, await resp.text().catch(() => ''));
        throw new DecryptError(`unprotected response (HTTP ${resp.status})`);
      }
      const nullBody = [101, 204, 205, 304].includes(resp.status);
      if (HTTPClientCrypto.responseFlags(msg) & FLAG_STREAM) {
        const opener = crypto.responseStream(s.pending, resp.status);
        const reader = resp.body!.getReader();
        const first: Uint8Array[] = [];
        while (!opener.meta) {
          const { done, value } = await reader.read();
          if (done) { opener.finish(); throw new DecryptError('stream ended before metadata'); }
          first.push(...(await opener.feed(value)));
        }
        const outHeaders = responseHeaders(resp.headers, opener.meta.headers, opener.meta.contentType,
                                           crypto.protectedResponseHeaders);
        const stream = new ReadableStream<Uint8Array>({
          start(c) { for (const x of first) c.enqueue(x); },
          async pull(c) {
            // keep reading until we can hand out data or the stream ends
            for (;;) {
              if (opener.finished) { c.close(); await reader.cancel().catch(() => {}); return; }
              const { done, value } = await reader.read();
              if (done) {
                try { opener.finish(); c.close(); } catch (e) { c.error(e); }
                return;
              }
              let out: Uint8Array[];
              try { out = await opener.feed(value); } catch (e) { c.error(e); return; }
              for (const x of out) c.enqueue(x);
              if (out.length) return;
            }
          },
          cancel(r) { return reader.cancel(r); },
        });
        return markAuthenticated(new Response(stream, { status: resp.status, statusText: resp.statusText, headers: outHeaders }),
                                 opener.meta.headers, opener.meta.contentType);
      }
      const inner = await crypto.openResponse(s.pending, resp.status, msg, new Uint8Array(await resp.arrayBuffer()));
      const outHeaders = responseHeaders(resp.headers, inner.headers, inner.contentType,
                                         crypto.protectedResponseHeaders);
      return markAuthenticated(new Response(nullBody ? null : (inner.body as BodyInit),
                          { status: resp.status, statusText: resp.statusText, headers: outHeaders }),
                               inner.headers, inner.contentType);
    }
    throw new HandshakeError('server keeps rejecting the session');
  }
  return Object.assign(pqcFetch, { crypto });
}

export { VersionError };
