// Every frame a suite built, read back through GET /frames and GET /frames/:id
// as the engine, validated against schemas/frame.schema.json. Placed last in
// frames.test.js and klines.test.js, so it covers every path those suites take.
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { loadSchema } from './schema.js';

export const frameSchema = loadSchema(fileURLToPath(new URL('../../schemas/frame.schema.json', import.meta.url)));

export async function assertFramesMatchSchema(call, who = 'engine') {
  const list = await call('GET', '/frames', who);
  assert.equal(list.status, 200);
  assert.ok(list.body.frames.length > 0, 'the suite built no frames to check');
  const failures = [];
  for (const { frameId } of list.body.frames) {
    const got = await call('GET', `/frames/${frameId}`, who);
    assert.equal(got.status, 200);
    const errs = frameSchema.validate(got.body);
    if (errs.length) failures.push(`${frameId}:\n  ${errs.slice(0, 8).join('\n  ')}`);
  }
  assert.deepEqual(failures, [], `frames that do not match schemas/frame.schema.json:\n${failures.join('\n')}`);
  return list.body.frames.length;
}
