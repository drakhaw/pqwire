import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deflateRawSync } from 'node:zlib';
import { DecryptError, ResponseStreamOpener, Session, StreamSealer, StreamOpener } from '../dist/index.js';
import { decodeBody, FLAG_COMPRESSED } from '../dist/record.js';

test('decompression stops at the limit (no bomb)', async () => {
  const bomb = new Uint8Array(deflateRawSync(Buffer.alloc(10_000_000)));
  await assert.rejects(decodeBody(FLAG_COMPRESSED, bomb, 1024), DecryptError);
  await assert.rejects(decodeBody(FLAG_COMPRESSED, new Uint8Array(300).fill(0xff), 1024), DecryptError);
});

test('stream response rejects an oversized record length before buffering it', async () => {
  const o = new ResponseStreamOpener({ msgId: new Uint8Array(12), secret: new Uint8Array(32), aeadId: 0 }, 200, 1024);
  const huge = Uint8Array.from([0xff, 0xff, 0xff, 0x7f]);  // varint ~268M
  await assert.rejects(o.feed(huge), DecryptError);
});

test('session hands out one record layer; ratchet keeps both ends in step', async () => {
  const s = new Session(0x10, new Uint8Array(32).fill(1), new Uint8Array(32).fill(2), true);
  s.stream();
  assert.throws(() => s.stream());
  const tx = new StreamSealer(0, new Uint8Array(32).fill(3));
  const rx = new StreamOpener(0, new Uint8Array(32).fill(3));
  for (let i = 0; i < 5; i++) assert.deepEqual(await rx.open(tx.seal(Uint8Array.of(i))), Uint8Array.of(i));
});
