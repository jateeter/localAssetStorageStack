// K-line frames (RealityEngine_CI#972, roadmap phase C1): a starter opens a
// frame per K-line with its observation document in the instance's pod, a
// governed firing revises it and the starter resumes k0, the close settles the
// frame by the K-line's outcome, and an oracle records delegates' concurrences.
// Sole-use keys are bound to their instance; sandbox replicas start nothing;
// template ids are signed here and cannot be forged.
import test from 'node:test';
import { TEST_VOTER_KEYS, signedEntryVote } from './support/entry-vote.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { createApp } from '../src/app.js';
import { capabilityIssuer } from '../src/identity.js';
import { eventLog, receiptSigner, verifyReceipt } from '../src/integrity.js';
import { fakePod } from './support/pod.js';
import { assertFramesMatchSchema } from './support/frame-schema.js';

const CSS = 'https://assets-css.localhost:13443/';
const A = '019a0000-0000-7000-8000-00000000000a';
const B = '019a0000-0000-7000-8000-00000000000b';
const SANDBOX = '019a0000-0000-7000-8000-0000000000cc';
const tokens = {
  admin: 'adm-token-0123456789-0123456789-01', registrar: 'reg-token-0123456789-0123456789-01',
  engine: 'eng-token-0123456789-0123456789-01', starter: 'shared-starter-0123456789-0123456789'
};
const sole = { [A]: 'sole-a-0123456789-0123456789-0123456', [B]: 'sole-b-0123456789-0123456789-0123456',
  [SANDBOX]: 'sole-x-0123456789-0123456789-0123456' };
const pod = fakePod();
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'klines-'));
const keyFile = path.join(dir, 'key.pem');
const certFile = path.join(dir, 'cert.pem');
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes', '-sha384',
  '-days', '1', '-subj', '/CN=lifecycle', '-addext', 'subjectAltName=DNS:lifecycle', '-keyout', keyFile, '-out', certFile], { stdio: 'ignore' });
let server, base, receipts;

test.before(async () => {
  receipts = receiptSigner();
  server = createApp({
    voterKeys: TEST_VOTER_KEYS,
    tokens, podOrigin: CSS.slice(0, -1), capabilities: capabilityIssuer(), pod: pod.client, receipts,
    log: eventLog({ file: path.join(dir, 'events.jsonl') }),
    engineCheck: async () => 'carries',
    tls: { key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile) },
    klines: {
      starterTokens: sole,
      instancePods: { [A]: { pod: `${CSS}cpp-1/`, webId: `${CSS}cpp-1/profile/card#me` }, [B]: { pod: `${CSS}lsp-1/` } },
      fallbackWebId: `${CSS}john-teeter/profile/card#me`,
      sandboxInstances: [SANDBOX],
      // C3: the sweep is driven by the test, and DEFER is capped at a minute.
      deadlineSweepMs: 0, deferMaxMs: 60_000
    }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `https://127.0.0.1:${server.address().port}`;
});
test.after(async () => { await new Promise((r) => server.close(r)); fs.rmSync(dir, { recursive: true, force: true }); });

const request = (method, url, headers, body) => new Promise((resolve, reject) => {
  const req = https.request(url, { method, headers, servername: 'lifecycle', ca: fs.readFileSync(certFile) }, (res) => {
    const chunks = [];
    res.on('data', (c) => chunks.push(c));
    res.on('end', () => {
      const bytes = Buffer.concat(chunks);
      resolve({ status: res.statusCode, body: (res.headers['content-type'] || '').includes('json') ? JSON.parse(bytes.toString()) : bytes });
    });
  });
  req.on('error', reject);
  if (body !== undefined && body !== null) req.write(body);
  req.end();
});
const call = (method, p, token, body) => {
  const effectiveBody = method === 'POST' && p === '/frames' && body && body.entryVote === undefined
    ? { ...body, entryVote: signedEntryVote() }
    : body;
  return request(method, base + p,
    { 'content-type': 'application/json', authorization: `Bearer ${token}` }, effectiveBody && JSON.stringify(effectiveBody));
};
let lamport = 100;
const key = (s) => crypto.createHash('sha256').update(s).digest('hex');
const kline = (instance, extra = {}) => {
  lamport += 1;
  return { id: `${instance}:${lamport}`, instance, focal: { machine: 'Redeploy Probe', machineId: 'machine-redeployprobe', sequence: 'watch' },
    open: { step: lamport, reason: 'departure' }, chain: `${instance}:${lamport}`, continues: null, fedBy: [], ...extra };
};
const open = (token, body) => call('POST', '/klines/frames', token, body);
const op = (step) => ({ machineName: 'Redeploy Probe', sequenceIds: ['watch'], values: [1], provenance: ['w0', 'w1'],
  governance: { ragStatusCode: 'RED', processStatus: 'error', actionCode: 'dispatch-agent' }, step });

test('a self starter opens a frame per K-line, in its instance pod, once', async () => {
  const k = kline(A);
  const r = await open(sole[A], { key: key('a'), kline: k, corpus: { fingerprint: key('f') } });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  const f = r.body;
  assert.equal(f.case.delimiter, 'kline');
  assert.equal(f.preparer, `${CSS}cpp-1/profile/card#me`, 'the preparer is the pod WebID');
  assert.equal(f.starter, A);
  assert.equal(f.documents[0].uri, `${CSS}cpp-1/klines/${encodeURIComponent(k.id)}.json`, 'the observation document is in the instance pod');
  const k0 = f.continuations[0];
  assert.deepEqual(k0.resumableBy, { role: 'starter', starter: A });
  assert.equal(k0.next.engineId, A, "the frame's steps run in the instance the K-line runs in");
  assert.match(k0.next.templateId, /^machine-redeployprobe\.watch\.[0-9a-f]{16}$/, 'a machine.ces.template id');
  const again = await open(sole[A], { key: key('a'), kline: k, corpus: { fingerprint: key('f') } });
  assert.equal(again.status, 200, 'a second start answers the existing frame');
  assert.equal(again.body.frameId, f.frameId);
});

test('the preparer falls back when the pod names no WebID', async () => {
  const r = await open(sole[B], { key: key('b'), kline: kline(B) });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.equal(r.body.preparer, `${CSS}john-teeter/profile/card#me`);
});

test('a sole-use key starts its own instance only; a sandbox replica starts nothing; an instance needs its pod', async () => {
  assert.equal((await open(sole[A], { key: key('c'), kline: kline(B) })).status, 403);
  assert.equal((await open(sole[SANDBOX], { key: key('c'), kline: kline(SANDBOX) })).status, 403);
  assert.equal((await open(tokens.starter, { key: key('c'), kline: kline(SANDBOX) })).status, 403, 'not even through the shared key');
  const nopod = '019a0000-0000-7000-8000-0000000000dd';
  assert.equal((await open(tokens.starter, { key: key('c'), kline: kline(nopod) })).status, 409);
  assert.equal((await open(tokens.engine, { key: key('c'), kline: kline(A) })).status, 403, 'an engine token is not a starter');
});

test('a forged template id is refused as a clone id', async () => {
  pod.put(`${CSS}alice/assets/x.html`, 'x');
  const a = (await call('POST', '/assets', tokens.registrar, { podUrl: `${CSS}alice/assets/x.html`, caseId: 'x', revision: 'r1' })).body;
  const r = await call('POST', '/frames', tokens.engine, { documents: [{ assetId: a.id }], preparer: `${CSS}alice/profile/card#me`,
    case: { delimiter: 'x' }, first: { next: { engineId: 'cpp-1', templateId: 'machine-redeployprobe.watch.0000000000000000' } } });
  assert.equal(r.status, 400);
});

test('a governed firing revises the observation document and the starter resumes k0', async () => {
  const f = (await open(sole[A], { key: key('d'), kline: kline(A) })).body;
  const fired = await call('POST', `/klines/frames/${f.frameId}/firings`, sole[A], { step: 7, op: op(7) });
  assert.equal(fired.status, 201, JSON.stringify(fired.body));
  assert.equal(fired.body.revision, 'r2');
  const doc = JSON.parse((await pod.client.read(f.documents[0].uri)).bytes.toString());
  assert.equal(doc.firings.length, 1);
  assert.equal(doc.firings[0].governance.ragStatusCode, 'RED');
  assert.equal((await call('POST', `/frames/${f.frameId}/continuations/k0/resume`, sole[B], { generation: 1 })).status, 403,
    'another instance never resumes it');
  const resumed = await call('POST', `/frames/${f.frameId}/continuations/k0/resume`, sole[A], { generation: 1 });
  assert.equal(resumed.status, 200, JSON.stringify(resumed.body));
  assert.equal(resumed.body.outcome, 'resume', 'the firing did not stale its own frame');
});

test('the close settles the frame by the outcome, never silently', async () => {
  const abandoned = (await open(sole[A], { key: key('e'), kline: kline(A) })).body;
  const r = await call('POST', `/klines/frames/${abandoned.frameId}/close`, sole[A],
    { outcome: 'abandoned', step: 9, difference: { expected: ['w1'], elementIndex: 1, cell: 1, value: 0 } });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.frame.status, 'closed');
  const receipt = (await call('GET', `/receipts/${r.body.receipt}`, tokens.engine)).body;
  assert.equal(receipt.outcome, 'abandoned');
  assert.equal(receipt.difference.elementIndex, 1, 'the difference is in the receipt');
  assert.ok(verifyReceipt(receipt, (await call('GET', '/keys', tokens.engine)).body), 'the receipt verifies');
  const doc = JSON.parse((await pod.client.read(abandoned.documents[0].uri)).bytes.toString());
  assert.equal(doc.close.outcome, 'abandoned');

  const interrupted = (await open(sole[A], { key: key('g'), kline: kline(A) })).body;
  const esc = await call('POST', `/klines/frames/${interrupted.frameId}/close`, sole[A], { outcome: 'interrupted', reason: 'machine-redeployed' });
  assert.equal(esc.body.outcome, 'escape');
  assert.deepEqual(esc.body.continuation.resumableBy, { role: 'author', excludeIdentity: null }, 'parked for the case author');
  assert.match(esc.body.continuation.reason, /machine-redeployed/);

  const running = (await open(sole[A], { key: key('h'), kline: kline(A) })).body;
  await call('POST', `/klines/frames/${running.frameId}/firings`, sole[A], { step: 3, op: op(3) });
  await call('POST', `/frames/${running.frameId}/continuations/k0/resume`, sole[A], { generation: 1 });
  const done = await call('POST', `/klines/frames/${running.frameId}/close`, sole[A], { outcome: 'completed', step: 4 });
  assert.equal(done.body.outcome, 'awaiting-step', 'a running step closes the frame when it ends');
});

test('an oracle records delegates as concurrences or divergences', async () => {
  const opened = await open(tokens.starter, { key: key('o'), kline: kline(A) });
  assert.equal(opened.status, 201, JSON.stringify(opened.body));
  const f = opened.body;
  assert.equal(f.starter, 'shared');
  const agree = await call('POST', `/frames/${f.frameId}/concurrences`, tokens.starter, { instance: B, kline: `${B}:5`, key: key('o') });
  assert.equal(agree.body.verdict, 'concurrence');
  const differ = await call('POST', `/frames/${f.frameId}/concurrences`, tokens.starter, { instance: B, kline: `${B}:6`, key: key('z') });
  assert.equal(differ.body.verdict, 'divergence');
  assert.equal((await call('POST', `/frames/${f.frameId}/concurrences`, sole[B], { instance: B, kline: `${B}:7`, key: key('o') })).status, 403,
    'a delegate holds no key that records');
  assert.equal((await call('POST', `/frames/${f.frameId}/concurrences`, tokens.starter, { instance: SANDBOX, kline: `${SANDBOX}:1`, key: key('o') })).status, 403);
});

test('a governed deadline expires to deny, releases the clone and asks a distinct reviewer (C3)', async () => {
  const f = (await open(sole[A], { key: key('sla'), kline: kline(A) })).body;
  const governed = { ...op(9), governance: { ...op(9).governance, slaSeconds: 900, escalationPolicy: 'pagerduty:ag-ops',
    contact: { primary: 'ops-primary@example.org' } } };
  assert.equal((await call('POST', `/klines/frames/${f.frameId}/firings`, sole[A], { step: 9, op: governed })).status, 201);
  let frame = (await call('GET', `/frames/${f.frameId}`, tokens.engine)).body;
  const k0 = frame.continuations[0];
  const ms = Date.parse(k0.deadline) - Date.now();
  assert.ok(ms > 50_000 && ms <= 60_000, `slaSeconds 900 is capped by deferMaxMs: ${ms} ms`);
  assert.equal((await call('POST', `/frames/${f.frameId}/continuations/k0/resume`, sole[A], { generation: 1 })).status, 200);
  assert.deepEqual(await server.klines.sweepDeadlines(Date.now()), [], 'nothing expires before its deadline');
  const expired = await server.klines.sweepDeadlines(Date.now() + 61_000);
  assert.equal(expired.length, 1);
  assert.equal(expired[0].frameId, f.frameId);
  frame = (await call('GET', `/frames/${f.frameId}`, tokens.engine)).body;
  assert.equal(frame.continuations[0].status, 'superseded');
  assert.equal(frame.continuations[0].supersededReason, 'deadline-expired');
  const ask = frame.continuations.at(-1);
  assert.equal(ask.status, 'parked');
  assert.equal(ask.resumableBy.role, 'reviewer');
  assert.equal(ask.resumableBy.excludeIdentity, frame.preparer, 'the approver is never the preparer');
  assert.deepEqual(ask.escalation, { policy: 'pagerduty:ag-ops', contact: { primary: 'ops-primary@example.org' } });
  const events = fs.readFileSync(path.join(dir, 'events.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l))
    .filter((e) => (e.event ?? e).frameId === f.frameId).map((e) => (e.event ?? e).type);
  for (const t of ['deadline.set', 'deadline.expired', 'escalation.asked']) assert.ok(events.includes(t), `${t} in ${events}`);
  assert.deepEqual(await server.klines.sweepDeadlines(Date.now() + 120_000), [], 'an ASK is never denied again');
});

test('a governed firing without slaSeconds carries no deadline', async () => {
  const f = (await open(sole[A], { key: key('nosla'), kline: kline(A) })).body;
  assert.equal((await call('POST', `/klines/frames/${f.frameId}/firings`, sole[A], { step: 3, op: op(3) })).status, 201);
  const frame = (await call('GET', `/frames/${f.frameId}`, tokens.engine)).body;
  assert.equal(frame.continuations[0].deadline, undefined);
});

// Last, so it sees every K-line frame the tests above built, under every close
// outcome; a frame records the K-line's close once, as klineClosed.
test('every K-line frame this suite built matches schemas/frame.schema.json', async () => {
  assert.ok(await assertFramesMatchSchema(call, tokens.engine) > 0);
  const { frames } = (await call('GET', '/frames', tokens.engine)).body;
  for (const { frameId } of frames) {
    const f = (await call('GET', `/frames/${frameId}`, tokens.engine)).body;
    assert.equal(f.klineOutcome, undefined, `${frameId} carries the retired klineOutcome`);
    if (f.status === 'closed') assert.ok(f.klineClosed, `${frameId} closed without klineClosed`);
  }
});
