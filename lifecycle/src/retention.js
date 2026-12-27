// Retention of the lifecycle's history (owner, 2026-12-22; localAssetStorageStack#73).
//
// state.json and events.jsonl grew without bound on the data volume, and every
// operation rewrites the whole state (Store.save), so the service slowed with
// its age until the engines' frame starters timed out (RealityEngine_CI
// regressions full1134b/c). They are pruned at start, keeping a history of the
// last LIFECYCLE_HISTORY_RUNS runs (default 2; 0 keeps everything).
//
// A run is one start of the service under one LIFECYCLE_RUN_ID. scripts/up.js
// passes a new id on every invocation, so each universe start is a run; a
// restart under the same id (a crash, `docker restart`) stays in its run.
// Without an id, every start is a run.
//
// What goes is the history before the oldest kept run started:
//  - frames that are closed or abandoned and ended (closedAt, else createdAt)
//    before it; an open frame is never pruned, however old;
//  - what only those frames held: their workflow heads, released lane
//    allocations, K-line mappings and receipts; the assets their documents name
//    when no kept frame names them, with those assets' findings, dispositions,
//    receipts and inbox entries;
//  - the event log's lines before it, or before the oldest open frame's start
//    when that is earlier, so an open frame keeps its whole history. The log
//    stays a verifiable chain: its first line becomes a checkpoint naming the
//    seq and hash of the last line removed (integrity.js, verifyLog).
// Asks (asks.js, #77): a decided ask decided before the cutoff goes, with its
// receipt; a pending ask is never pruned, and the log keeps the line that
// registered the oldest pending one.
// An asset no frame ever named (a document registered and not yet framed) is
// kept. A held receipt stays verifiable offline: /keys is never pruned.

import fs from 'node:fs';
import { pruneLogBefore } from './integrity.js';

export const DEFAULT_HISTORY_RUNS = 2;

export function historyRuns(value) {
  if (value === undefined || value === '') return DEFAULT_HISTORY_RUNS;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0) throw new Error(`LIFECYCLE_HISTORY_RUNS must be a whole number of runs, 0 to keep everything: ${value}`);
  return n;
}

// Records this start as a run unless it continues the last one (same id).
// Returns whether a new run began.
export function markRun(d, { runId = '', at }) {
  if (!Array.isArray(d.runs)) d.runs = [];
  const last = d.runs[d.runs.length - 1];
  if (runId && last && last.runId === runId) return false;
  d.runs.push({ runId: runId || null, startedAt: at });
  return true;
}

// The start of the oldest kept run, or null when nothing is to be pruned.
export function cutoffOf(d, keep) {
  const runs = Array.isArray(d.runs) ? d.runs : [];
  if (!keep || runs.length < keep) return null;
  return runs[runs.length - keep].startedAt;
}

const entries = (o) => Object.entries(o || {});

export function pruneState(d, cutoff) {
  const counts = { frames: 0, assets: 0, receipts: 0, heads: 0, lanes: 0, klines: 0, findings: 0, dispositions: 0, inboxSeen: 0, asks: 0 };
  if (!cutoff) return counts;
  const before = (t) => typeof t === 'string' && t < cutoff;
  const goneFrames = new Set();
  for (const [fid, f] of entries(d.frames)) {
    if (f.status !== 'open' && before(f.closedAt ?? f.createdAt)) goneFrames.add(fid);
  }
  const assetsOf = (f) => (Array.isArray(f.documents) ? f.documents.map((x) => x.assetId).filter(Boolean) : []);
  const keptAssets = new Set();
  const candidates = new Set();
  for (const [fid, f] of entries(d.frames)) {
    for (const a of assetsOf(f)) (goneFrames.has(fid) ? candidates : keptAssets).add(a);
  }
  const goneAssets = new Set([...candidates].filter((a) => !keptAssets.has(a)));

  const drop = (map, key, kind) => { delete map[key]; counts[kind] += 1; };
  for (const fid of goneFrames) drop(d.frames, fid, 'frames');
  for (const aid of goneAssets) if (d.assets?.[aid]) drop(d.assets, aid, 'assets');
  for (const [k, h] of entries(d.heads)) if (goneFrames.has(h.frameId)) drop(d.heads, k, 'heads');
  for (const [k, a] of entries(d.lanes)) if (goneFrames.has(a.frameId) && a.status !== 'live') drop(d.lanes, k, 'lanes');
  for (const map of [d.klineFrames, d.klineIds]) {
    for (const [k, fid] of entries(map)) if (goneFrames.has(fid)) drop(map, k, 'klines');
  }
  for (const [k, r] of entries(d.receipts)) {
    if (goneFrames.has(r.frameId) || goneAssets.has(r.assetId)) drop(d.receipts, k, 'receipts');
  }
  const goneFindings = new Set();
  for (const [k, f] of entries(d.findings)) if (goneAssets.has(f.assetId)) { goneFindings.add(k); drop(d.findings, k, 'findings'); }
  for (const [k, x] of entries(d.dispositions)) if (goneAssets.has(x.assetId)) drop(d.dispositions, k, 'dispositions');
  for (const [k, s] of entries(d.inboxSeen)) if (goneFindings.has(s.findingId)) drop(d.inboxSeen, k, 'inboxSeen');
  const goneAsks = new Set();
  for (const [k, a] of entries(d.asks)) {
    if (a.status !== 'pending' && before(a.decidedAt ?? a.registeredAt)) { goneAsks.add(k); drop(d.asks, k, 'asks'); }
  }
  for (const [k, r] of entries(d.receipts)) if (r.type === 'ask-decided' && goneAsks.has(r.askId)) drop(d.receipts, k, 'receipts');
  return counts;
}

// The event log keeps a contiguous tail: from the cutoff, or from the oldest
// open frame's start when that is earlier.
export function logCutoff(d, cutoff) {
  if (!cutoff) return null;
  let at = cutoff;
  for (const f of Object.values(d.frames || {})) {
    if (f.status === 'open' && typeof f.createdAt === 'string' && f.createdAt < at) at = f.createdAt;
  }
  for (const a of Object.values(d.asks || {})) {
    if (a.status === 'pending' && typeof a.registeredAt === 'string' && a.registeredAt < at) at = a.registeredAt;
  }
  return at;
}

// At start, before the event log is opened: marks the run, prunes the state
// and the log, and saves the state when anything changed.
export function applyRetention({ store, logFile = '', keep, runId = '', now = () => new Date().toISOString() }) {
  const d = store.d;
  const started = markRun(d, { runId, at: now() });
  const cutoff = cutoffOf(d, keep);
  const state = pruneState(d, cutoff);
  if (keep && d.runs.length > keep) d.runs = d.runs.slice(-keep);
  const at = logCutoff(d, cutoff);
  const log = at && logFile && fs.existsSync(logFile) ? pruneLogBefore(logFile, at) : { removed: 0 };
  store.save();
  return { keep, runs: d.runs.length, started, cutoff, logCutoff: at, state, log };
}
