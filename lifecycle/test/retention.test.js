// Retention of the lifecycle's history (#73): a history of the last N runs.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Store } from '../src/app.js';
import { eventLog, verifyLog, pruneLogBefore } from '../src/integrity.js';
import { applyRetention, cutoffOf, historyRuns, logCutoff, markRun, pruneState } from '../src/retention.js';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'retention-'));
const clock = (times) => { let i = 0; return () => times[Math.min(i++, times.length - 1)]; };

test('the history is 2 runs by default, configurable, and 0 keeps everything', () => {
  assert.equal(historyRuns(undefined), 2);
  assert.equal(historyRuns(''), 2);
  assert.equal(historyRuns('5'), 5);
  assert.equal(historyRuns('0'), 0);
  for (const bad of ['-1', '1.5', 'two']) assert.throws(() => historyRuns(bad), /LIFECYCLE_HISTORY_RUNS/);
});

test('a start under a new run id is a run; a restart under the same id is not', () => {
  const d = {};
  assert.equal(markRun(d, { runId: 'a', at: 't1' }), true);
  assert.equal(markRun(d, { runId: 'a', at: 't2' }), false);
  assert.equal(markRun(d, { runId: 'b', at: 't3' }), true);
  assert.equal(markRun(d, { at: 't4' }), true);
  assert.equal(markRun(d, { at: 't5' }), true);
  assert.deepEqual(d.runs.map((r) => r.startedAt), ['t1', 't3', 't4', 't5']);
  assert.equal(cutoffOf(d, 2), 't4');
  assert.equal(cutoffOf(d, 0), null);
  assert.equal(cutoffOf(d, 9), null);
});

const state = () => ({
  frames: {
    old: { frameId: 'old', status: 'closed', createdAt: '2026-01-01T00:00:00Z', closedAt: '2026-01-01T01:00:00Z', documents: [{ assetId: 'a-old' }, { assetId: 'a-shared' }], headKey: 'h-old' },
    gone: { frameId: 'gone', status: 'abandoned', createdAt: '2026-01-02T00:00:00Z', documents: [{ assetId: 'a-gone' }] },
    openOld: { frameId: 'openOld', status: 'open', createdAt: '2026-01-01T12:00:00Z', documents: [{ assetId: 'a-open' }] },
    recent: { frameId: 'recent', status: 'closed', createdAt: '2026-03-01T00:00:00Z', closedAt: '2026-03-01T01:00:00Z', documents: [{ assetId: 'a-shared' }] }
  },
  assets: { 'a-old': {}, 'a-shared': {}, 'a-gone': {}, 'a-open': {}, 'a-unframed': { createdAt: '2025-01-01T00:00:00Z' } },
  heads: { 'h-old': { frameId: 'old' }, 'h-recent': { frameId: 'recent' } },
  lanes: { l1: { frameId: 'old', status: 'released' }, l2: { frameId: 'gone', status: 'live' }, l3: { frameId: 'recent', status: 'released' } },
  klineFrames: { 'x|k1': 'gone', 'x|k2': 'recent' },
  klineIds: { k1: 'gone', k2: 'recent' },
  receipts: { r1: { frameId: 'old' }, r2: { assetId: 'a-gone' }, r3: { frameId: 'recent' }, r4: { assetId: 'a-unframed' } },
  findings: { f1: { assetId: 'a-old' }, f2: { assetId: 'a-unframed' } },
  dispositions: { x1: { assetId: 'a-gone' }, x2: { assetId: 'a-shared' } },
  inboxSeen: { 'u1': { findingId: 'f1' }, 'u2': { findingId: 'f2' } }
});

test('closed and abandoned history before the cutoff goes, with what only it held', () => {
  const d = state();
  const counts = pruneState(d, '2026-02-01T00:00:00Z');
  assert.deepEqual(Object.keys(d.frames).sort(), ['openOld', 'recent']);
  // a-shared is still named by a kept frame; a-unframed was never framed.
  assert.deepEqual(Object.keys(d.assets).sort(), ['a-open', 'a-shared', 'a-unframed']);
  assert.deepEqual(Object.keys(d.heads), ['h-recent']);
  assert.deepEqual(Object.keys(d.lanes).sort(), ['l2', 'l3'], 'a live allocation is never pruned');
  assert.deepEqual(d.klineFrames, { 'x|k2': 'recent' });
  assert.deepEqual(d.klineIds, { k2: 'recent' });
  assert.deepEqual(Object.keys(d.receipts).sort(), ['r3', 'r4']);
  assert.deepEqual(Object.keys(d.findings), ['f2']);
  assert.deepEqual(Object.keys(d.dispositions), ['x2']);
  assert.deepEqual(Object.keys(d.inboxSeen), ['u2']);
  assert.deepEqual(counts, { frames: 2, assets: 2, receipts: 2, heads: 1, lanes: 1, klines: 2, findings: 1, dispositions: 1, inboxSeen: 1, asks: 0 });
  assert.deepEqual(pruneState(state(), null).frames, 0, 'no cutoff prunes nothing');
});

test('the log keeps everything from an open frame older than the cutoff', () => {
  assert.equal(logCutoff(state(), '2026-02-01T00:00:00Z'), '2026-01-01T12:00:00Z');
  assert.equal(logCutoff({ frames: {} }, '2026-02-01T00:00:00Z'), '2026-02-01T00:00:00Z');
  assert.equal(logCutoff(state(), null), null);
});

const writeLog = (file, times) => {
  const log = eventLog({ file, now: clock(times) });
  times.forEach((_, i) => log.append({ type: 'e', i }));
  log.close();
};

test('a pruned log starts at a checkpoint, verifies, and goes on chaining', () => {
  const dir = tmp();
  const file = path.join(dir, 'events.jsonl');
  writeLog(file, ['2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', '2026-02-02T00:00:00Z', '2026-02-03T00:00:00Z']);
  const r = pruneLogBefore(file, '2026-02-01T00:00:00Z');
  assert.equal(r.removed, 2);
  assert.equal(r.kept, 2);
  const text = fs.readFileSync(file, 'utf8');
  assert.equal(JSON.parse(text.split('\n')[0]).checkpoint.seq, 2);
  const check = verifyLog(text);
  assert.equal(check.ok, true);
  assert.equal(check.seq, 4);
  assert.equal(fs.existsSync(`${file}.tmp`), false);
  // Reopened, it reads without the checkpoint and appends seq 5 onto the chain.
  const log = eventLog({ file });
  assert.deepEqual(log.read().map((e) => e.seq), [3, 4]);
  log.append({ type: 'e', i: 4 });
  log.close();
  assert.equal(verifyLog(fs.readFileSync(file, 'utf8')).seq, 5);
  // Pruned again, the checkpoint moves on.
  assert.equal(pruneLogBefore(file, '2026-02-02T12:00:00Z').removed, 1);
  assert.equal(verifyLog(fs.readFileSync(file, 'utf8')).ok, true);
  assert.equal(pruneLogBefore(file, '2026-01-01T00:00:00Z').removed, 0);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('a tampered line after a checkpoint still fails, and a broken log is never pruned', () => {
  const dir = tmp();
  const file = path.join(dir, 'events.jsonl');
  writeLog(file, ['2026-01-01T00:00:00Z', '2026-02-02T00:00:00Z', '2026-02-03T00:00:00Z']);
  pruneLogBefore(file, '2026-02-01T00:00:00Z');
  const lines = fs.readFileSync(file, 'utf8').split('\n');
  const tampered = [...lines];
  tampered[1] = tampered[1].replace('"i":1', '"i":9');
  assert.equal(verifyLog(tampered.join('\n')).ok, false);
  const forged = [...lines];
  forged[0] = JSON.stringify({ checkpoint: { seq: 1, hash: 'f'.repeat(64) } });
  assert.equal(verifyLog(forged.join('\n')).error, 'chain broken');
  const late = [lines[1], lines[0], ...lines.slice(2)];
  assert.equal(verifyLog(late.join('\n')).ok, false);
  fs.writeFileSync(file, tampered.join('\n'));
  assert.throws(() => pruneLogBefore(file, '2026-03-01T00:00:00Z'), /not pruned/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('at start: the third run prunes the first, and the state is saved', () => {
  const dir = tmp();
  const stateFile = path.join(dir, 'state.json');
  const logFile = path.join(dir, 'events.jsonl');
  writeLog(logFile, ['2026-01-01T00:30:00Z', '2026-02-15T00:00:00Z']);
  const start = (runId, at) => {
    const store = new Store(stateFile);
    return applyRetention({ store, logFile, keep: 2, runId, now: clock([at, at]) });
  };
  const s0 = new Store(stateFile);
  Object.assign(s0.d, state());
  s0.save();
  assert.equal(start('r1', '2026-01-01T00:00:00Z').cutoff, null);
  assert.equal(start('r1', '2026-01-01T06:00:00Z').started, false, 'a restart in the same run');
  assert.equal(start('r2', '2026-02-01T00:00:00Z').cutoff, '2026-01-01T00:00:00Z');
  const third = start('r3', '2026-03-15T00:00:00Z');
  assert.equal(third.cutoff, '2026-02-01T00:00:00Z');
  assert.equal(third.runs, 2);
  const after = new Store(stateFile).d;
  assert.deepEqual(after.runs.map((r) => r.runId), ['r2', 'r3']);
  assert.deepEqual(Object.keys(after.frames).sort(), ['openOld', 'recent']);
  // The log keeps from the open frame's start (2026-01-01T12:00), so the
  // 00:30 line goes and the February one stays.
  assert.equal(third.log.removed, 1);
  assert.equal(verifyLog(fs.readFileSync(logFile, 'utf8')).ok, true);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('keep 0 prunes nothing and keeps every run', () => {
  const dir = tmp();
  const stateFile = path.join(dir, 'state.json');
  const store = new Store(stateFile);
  Object.assign(store.d, state());
  for (const at of ['2026-01-01T00:00:00Z', '2026-02-01T00:00:00Z', '2026-09-01T00:00:00Z']) {
    applyRetention({ store, keep: 0, now: () => at });
  }
  assert.equal(store.d.runs.length, 3);
  assert.equal(Object.keys(store.d.frames).length, 4);
  fs.rmSync(dir, { recursive: true, force: true });
});
