// The lifecycle's state file (2026-12-04): a full disk left a 27 MB state.json
// of zero bytes behind a rename, and the service crash-looped on the parse.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Store } from '../src/app.js';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'store-'));

test('save replaces the state durably and leaves no temporary file', () => {
  const dir = tmp();
  const file = path.join(dir, 'state.json');
  const s = new Store(file);
  s.d.assets.a = { id: 'a' };
  s.save();
  assert.deepEqual(new Store(file).d.assets, { a: { id: 'a' } });
  assert.equal(fs.existsSync(`${file}.tmp`), false);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a zero-filled state refuses to start, naming the file and the cause', () => {
  const dir = tmp();
  const file = path.join(dir, 'state.json');
  fs.writeFileSync(file, Buffer.alloc(64));
  assert.throws(() => new Store(file), (e) => e.message.includes(file) && e.message.includes('all zero bytes') &&
    e.message.includes('move it aside'));
  fs.rmSync(dir, { recursive: true, force: true });
});

test('an unreadable state is never replaced by an empty one', () => {
  const dir = tmp();
  const file = path.join(dir, 'state.json');
  fs.writeFileSync(file, '{"assets":');
  assert.throws(() => new Store(file), /unreadable/);
  assert.equal(fs.readFileSync(file, 'utf8'), '{"assets":');
  fs.rmSync(dir, { recursive: true, force: true });
});
