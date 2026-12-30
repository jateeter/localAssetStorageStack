// Bounded retry on the engine link and visible terminal state when lane
// allocation still fails (localAssetStorageStack#84).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import { createApp } from '../src/app.js';
import { EngineLinkError, engineLink, isRetryableEngineError } from '../src/engines.js';
import { capabilityIssuer, solidOidcVerifier } from '../src/identity.js';
import { eventLog, verifyReceipt } from '../src/integrity.js';
import { TEST_VOTER_KEYS, signedEntryVote } from './support/entry-vote.js';
import { fakeIssuer } from './support/issuer.js';
import { fakePod } from './support/pod.js';

const REGISTRY_URL = 'https://registry.local:61341/re-registry.json';
const RUST_RE = 'https://rust-1.local:6801';
const RUST_PE = 'https://rust-1.local:6800';
const CPP_RE = 'https://cpp-1.local:6301';
const CPP_PE = 'https://cpp-1.local:6300';

const REGISTRY_BODY = {
  instances: [
    { id: 'cpp-1', status: 'running', re_url: CPP_RE, pe_url: CPP_PE },
    { id: 'rust-1', status: 'running', re_url: RUST_RE, pe_url: RUST_PE },
    { id: 'go-1', status: 'stopped', re_url: 'https://go-1.local:6901', pe_url: 'https://go-1.local:6900' }
  ]
};

const RESERVED_MACHINE = {
  machine: {
    id: 'machine-ifrs-sec01',
    metadata: {
      inputSemantics: [
        'payload-0', 'payload-1',
        'reserved-entered', 'reserved-pinned', 'reserved-approved',
        'reserved-rework', 'reserved-resumed', 'reserved-stale'
      ]
    }
  }
};

test('isRetryableEngineError distinguishes transient faults from deterministic 4xx', () => {
  assert.equal(isRetryableEngineError(new Error('GET https://reg/re-registry.json: timed out')), true);
  assert.equal(isRetryableEngineError(Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })), true);
  assert.equal(isRetryableEngineError(Object.assign(new Error('GET https://reg: 503 unavailable'), { status: 503 })), true);
  assert.equal(isRetryableEngineError(new Error('GET https://reg: 502 Bad Gateway')), true);
  assert.equal(isRetryableEngineError(Object.assign(new Error('POST https://pe: 429 rate limited'), { status: 429 })), true);
  assert.equal(isRetryableEngineError(Object.assign(new Error('POST https://pe: 409 already exists'), { status: 409 })), false);
  assert.equal(isRetryableEngineError(new Error('GET https://re: 404 Not Found')), false);
  assert.equal(isRetryableEngineError(Object.assign(new Error('bad request'), { status: 400 })), false);
});

test('engineLink retries transient registry and engine timeouts on the same engine (rule 7)', async () => {
  const slept = [];
  const seen = [];
  let regCalls = 0;
  let machineCalls = 0;
  let pushCalls = 0;
  let removeCalls = 0;

  const link = engineLink({
    registryUrl: REGISTRY_URL,
    retryAttempts: 3,
    retryBackoffMs: 500,
    sleep: async (ms) => { slept.push(ms); },
    request: async (method, url) => {
      seen.push(`${method} ${url}`);
      if (url === REGISTRY_URL) {
        regCalls += 1;
        if (regCalls === 1) throw Object.assign(new Error(`GET ${url}: timed out`), { code: 'ETIMEDOUT' });
        return REGISTRY_BODY;
      }
      if (url === `${RUST_RE}/api/machines/machine-ifrs-sec01`) {
        machineCalls += 1;
        if (machineCalls === 1) throw Object.assign(new Error(`GET ${url}: 503 busy`), { status: 503 });
        return RESERVED_MACHINE;
      }
      if (url === `${RUST_RE}/api/machines/cloneable`) {
        return { machines: [{ id: 'machine-ifrs-sec01', cloneable: true }] };
      }
      if (url === `${RUST_PE}/api/sources`) return { ok: true };
      if (url.startsWith(`${RUST_PE}/api/sensors/`)) {
        pushCalls += 1;
        if (pushCalls <= 2) throw new Error(`POST ${url}: timed out`);
        return { ok: true };
      }
      if (url.startsWith(`${RUST_PE}/api/sources/`)) {
        removeCalls += 1;
        if (removeCalls === 1) throw new Error(`DELETE ${url}: timed out`);
        return { ok: true };
      }
      throw new Error(`unexpected ${method} ${url}`);
    }
  });

  // reservedCells: 1 registry timeout + 1 machine 503 -> succeeds on rust-1 without touching cpp-1.
  const cells = await link.reservedCells('rust-1', 'machine-ifrs-sec01');
  assert.deepEqual(cells, [2, 3, 4, 5, 6, 7]);
  assert.deepEqual(slept, [500, 500]);
  assert.ok(seen.every((s) => !s.includes(CPP_RE) && !s.includes(CPP_PE)), 'rule 7: never picks another engine');

  // push: fails twice then succeeds on attempt 3 with doubling backoff [500, 1000].
  slept.length = 0;
  await link.push('rust-1', 'lifecycle.rust-1.block-0', [1, 0, 0, 0, 1, 0]);
  assert.deepEqual(slept, [500, 1000]);

  // remove: times out once then succeeds.
  slept.length = 0;
  await link.remove('rust-1', 'lifecycle-rust-1-block-0');
  assert.deepEqual(slept, [500]);

  // carries: succeeds after transient retry.
  assert.equal(await link.carries('rust-1', 'machine-ifrs-sec01'), 'carries');
});

test('engineLink does not retry deterministic 4xx errors or non-running instances', async () => {
  const slept = [];
  let calls = 0;
  const link = engineLink({
    registryUrl: REGISTRY_URL,
    retryAttempts: 3,
    retryBackoffMs: 500,
    sleep: async (ms) => { slept.push(ms); },
    request: async (method, url) => {
      calls += 1;
      if (url === REGISTRY_URL) return REGISTRY_BODY;
      const err = new Error(`${method} ${url}: 409 already exists`);
      err.status = 409;
      throw err;
    }
  });

  await assert.rejects(
    () => link.declare('rust-1', { id: 'src-1' }),
    (err) => err instanceof EngineLinkError && err.attempts === 1 && err.status === 409
  );
  assert.deepEqual(slept, []);
  assert.equal(calls, 2, '1 registry GET + 1 non-retried declare');

  calls = 0;
  await assert.rejects(
    () => link.reservedCells('go-1', 'machine-ifrs-sec01'),
    (err) => err instanceof EngineLinkError && err.attempts === 1 && /not running/.test(err.message)
  );
  assert.deepEqual(slept, []);
  assert.equal(calls, 1, 'valid 200 registry answer without running engine is not retried');
});

test('POST /frames/:id/clones: one registry timeout retries and allocates lanes; persistent timeout parks frame visibly', async () => {
  const CSS = 'https://assets-css.localhost:13443/';
  const tokens = { registrar: 'reg-token-0123456789-0123456789-01', engine: 'eng-token-0123456789-0123456789-01' };
  const issuer = fakeIssuer(CSS);
  const alice = issuer.person(`${CSS}alice/profile/card#me`);
  const pod = fakePod();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lanes-retry-'));
  const keyFile = path.join(dir, 'key.pem');
  const certFile = path.join(dir, 'cert.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes', '-sha384',
    '-days', '1', '-subj', '/CN=lifecycle', '-addext', 'subjectAltName=DNS:lifecycle', '-keyout', keyFile, '-out', certFile], { stdio: 'ignore' });

  let mode = 'timeout-once'; // 'timeout-once' | 'always-timeout' | 'push-always-timeout'
  let regTimeouts = 0;
  let regAttempts = 0;
  let pushAttempts = 0;
  const slept = [];

  const link = engineLink({
    registryUrl: REGISTRY_URL,
    retryAttempts: 3,
    retryBackoffMs: 500,
    sleep: async (ms) => { slept.push(ms); },
    request: async (method, url) => {
      if (url === REGISTRY_URL) {
        regAttempts += 1;
        if (mode === 'always-timeout') {
          throw Object.assign(new Error(`GET ${url}: timed out`), { code: 'ETIMEDOUT' });
        }
        if (mode === 'timeout-once' && regTimeouts === 0) {
          regTimeouts += 1;
          throw Object.assign(new Error(`GET ${url}: timed out`), { code: 'ETIMEDOUT' });
        }
        return REGISTRY_BODY;
      }
      if (url === `${RUST_RE}/api/machines/cloneable`) {
        return { machines: [{ id: 'machine-ifrs-sec01', cloneable: true }] };
      }
      if (url === `${RUST_RE}/api/machines/machine-ifrs-sec01`) {
        return RESERVED_MACHINE;
      }
      if (url === `${RUST_PE}/api/sources`) {
        if (mode === 'push-always-timeout') {
          throw Object.assign(new Error(`POST ${url}: timed out`), { code: 'ETIMEDOUT' });
        }
        return { ok: true };
      }
      if (url.startsWith(`${RUST_PE}/api/sensors/`)) {
        pushAttempts += 1;
        if (mode === 'push-always-timeout') {
          throw Object.assign(new Error(`POST ${url}: timed out`), { code: 'ETIMEDOUT' });
        }
        return { ok: true };
      }
      throw new Error(`unexpected ${method} ${url}`);
    }
  });

  const rolesFile = path.join(dir, 'roles.json');
  fs.writeFileSync(rolesFile, JSON.stringify({ roles: { [alice.webId]: ['author'] } }));
  const server = createApp({
    voterKeys: TEST_VOTER_KEYS,
    tokens, podOrigin: CSS.slice(0, -1), rolesFile, capabilities: capabilityIssuer(), pod: pod.client, link,
    log: eventLog({ file: path.join(dir, 'events.jsonl') }),
    verifyPerson: solidOidcVerifier({ issuers: [CSS], fetchJson: issuer.fetchJson }),
    tls: { key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile) }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `https://127.0.0.1:${server.address().port}`;
  const request = (method, url, headers, body) => new Promise((resolve, reject) => {
    const req = https.request(url, { method, headers, servername: 'lifecycle', ca: fs.readFileSync(certFile) }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString();
        const isJson = (res.headers['content-type'] || '').includes('application/json');
        resolve({ status: res.statusCode, body: isJson ? JSON.parse(text || '{}') : text });
      });
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
  const call = (method, p, who, body) => {
    const headers = { 'content-type': 'application/json' };
    if (who) headers.authorization = `Bearer ${tokens[who]}`;
    const effectiveBody = method === 'POST' && p === '/frames' && body && body.entryVote === undefined
      ? { ...body, entryVote: signedEntryVote() }
      : body;
    return request(method, base + p, headers, effectiveBody && JSON.stringify(effectiveBody));
  };
  let seq = 0;
  async function resumedFrame() {
    seq += 1;
    const url = `${CSS}alice/assets/retry-${seq}.html`;
    pod.put(url, `doc ${seq}`);
    const a = (await call('POST', '/assets', 'registrar', { podUrl: url, caseId: `c-${seq}`, revision: 'r1' })).body;
    const f = (await call('POST', '/frames', 'engine', {
      documents: [{ assetId: a.id }],
      preparer: alice.webId,
      case: { delimiter: 'ifrs-approval-case' },
      first: { next: { engineId: 'rust-1', templateId: 'machine-ifrs-sec01' } }
    })).body;
    const r = await call('POST', `/frames/${f.frameId}/continuations/k0/resume`, 'engine', { generation: 1 });
    assert.equal(r.status, 200);
    assert.equal(r.body.outcome, 'resume');
    return f;
  }
  const cloneBody = (f, block) => ({
    cloneId: `machine-ifrs-sec01.rust-1.env-${seq}`,
    engineInstance: 'rust-1',
    envelopeId: `env-${seq}`,
    assetId: f.frameId,
    generation: 0,
    input: { offset: 20480 + 64 * block, length: 8 }
  });

  try {
    // 1. Registry times out once during lane allocation, then answers -> 201 allocated.
    mode = 'healthy';
    const f1 = await resumedFrame();
    mode = 'timeout-once';
    regTimeouts = 0;
    slept.length = 0;
    const allocated = await call('POST', `/frames/${f1.frameId}/clones`, 'engine', cloneBody(f1, 0));
    assert.equal(allocated.status, 201, JSON.stringify(allocated.body));
    assert.equal(allocated.body.engineId, 'rust-1');
    assert.equal(allocated.body.reserved, 'reserved');
    assert.deepEqual(slept, [500], 'retried once after transient registry timeout');

    // 2. Registry never answers during lane allocation -> 503 + visible terminal state, never hangs.
    mode = 'healthy';
    const f2 = await resumedFrame();
    mode = 'always-timeout';
    regAttempts = 0;
    slept.length = 0;
    const failed = await call('POST', `/frames/${f2.frameId}/clones`, 'engine', cloneBody(f2, 1));
    assert.equal(failed.status, 503, JSON.stringify(failed.body));
    assert.equal(regAttempts, 3, 'bounded to 3 registry attempts');
    assert.deepEqual(slept, [500, 1000], 'doubling backoff across retries');
    assert.equal(failed.body.outcome, 'failed');
    assert.equal(failed.body.failed, 'k0');
    assert.match(failed.body.error, /engine link:.*timed out/);
    assert.equal(failed.body.continuation.status, 'parked');
    assert.equal(failed.body.continuation.failedFrom, 'k0');
    assert.deepEqual(failed.body.continuation.resumableBy, { role: 'author', excludeIdentity: null });

    // Frame is no longer stuck in resumed/engine state; chain sees parked-for-author with failedFrom.
    const state2 = (await call('GET', `/frames/${f2.frameId}`, 'engine')).body;
    assert.equal(state2.continuations[0].status, 'failed');
    assert.match(state2.continuations[0].failedReason, /engine link:.*timed out/);
    assert.equal(state2.current, failed.body.continuation.continuationId);
    const live2 = (await call('GET', '/lanes', 'engine')).body.live.filter((x) => x.frameId === f2.frameId);
    assert.equal(live2.length, 0, 'no zombie live lanes left behind');

    // History records both lanes.allocation-failed and step.failed, and the receipt verifies.
    const hist2 = (await call('GET', `/frames/${f2.frameId}/history`, 'engine')).body;
    const allocFail = hist2.find((e) => e.type === 'lanes.allocation-failed');
    const stepFail = hist2.find((e) => e.type === 'step.failed');
    assert.ok(allocFail, 'lanes.allocation-failed committed');
    assert.equal(allocFail.attempts, 3);
    assert.ok(stepFail, 'step.failed committed');
    assert.equal(stepFail.attempts, 3);
    assert.equal(stepFail.failed, 'k0');
    const keys = (await call('GET', '/keys')).body;
    const rcpt = (await call('GET', `/receipts/${stepFail.receiptId}`, 'engine')).body;
    assert.equal(verifyReceipt(rcpt, keys), true, 'step-failed receipt verifies');

    // Metrics expose the failure events.
    const metrics = (await call('GET', '/metrics')).body;
    assert.match(metrics, /lifecycle_events_total\{type="lanes\.allocation-failed"\} 1/);
    assert.match(metrics, /lifecycle_events_total\{type="step\.failed"\} 1/);

    // 3. Initial PE push fails on all attempts -> 503 + visible terminal state, no live lane left behind.
    mode = 'healthy';
    const f3 = await resumedFrame();
    mode = 'push-always-timeout';
    pushAttempts = 0;
    const pushFailed = await call('POST', `/frames/${f3.frameId}/clones`, 'engine', cloneBody(f3, 2));
    assert.equal(pushFailed.status, 503, JSON.stringify(pushFailed.body));
    assert.equal(pushAttempts, 3, 'bounded to 3 PE push attempts');
    assert.equal(pushFailed.body.outcome, 'failed');
    assert.equal(pushFailed.body.continuation.status, 'parked');
    assert.equal(pushFailed.body.continuation.failedFrom, 'k0');
    const live3 = (await call('GET', '/lanes', 'engine')).body.live.filter((x) => x.frameId === f3.frameId);
    assert.equal(live3.length, 0, 'failed PE push leaves no live lane');
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('engineLink with real requestJson recovers from a live HTTPS registry timeout and bounds persistent stalls', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'engines-real-timeout-'));
  const key = path.join(dir, 'key.pem');
  const cert = path.join(dir, 'cert.pem');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes', '-sha384',
    '-days', '1', '-subj', '/CN=registry', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], { stdio: 'ignore' });

  let mode = 'stall-once';
  let hits = 0;
  let reBase = '';
  const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert), minVersion: 'TLSv1.3' }, (req, res) => {
    if (req.url === '/re-registry.json') {
      hits += 1;
      if (mode === 'always-stall' || (mode === 'stall-once' && hits === 1)) {
        // Leave open without replying so requestJson's socket timeout fires.
        return;
      }
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ instances: [{ id: 'rust-1', status: 'running', re_url: reBase, pe_url: reBase }] }));
      return;
    }
    if (req.url === '/api/machines/machine-ifrs-sec01') {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify(RESERVED_MACHINE));
      return;
    }
    res.statusCode = 404;
    res.end('{}');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  reBase = `https://127.0.0.1:${server.address().port}`;
  try {
    const link = engineLink({
      registryUrl: `${reBase}/re-registry.json`,
      caFile: cert,
      timeoutMs: 120,
      retryAttempts: 3,
      retryBackoffMs: 20
    });
    const cells = await link.reservedCells('rust-1', 'machine-ifrs-sec01');
    assert.deepEqual(cells, [2, 3, 4, 5, 6, 7]);
    assert.equal(hits, 2, 'timed out once over TLS 1.3 and succeeded on retry');

    mode = 'always-stall';
    hits = 0;
    await assert.rejects(
      () => link.reservedCells('rust-1', 'machine-ifrs-sec01'),
      (err) => err instanceof EngineLinkError && err.attempts === 3 && /timed out/.test(err.message)
    );
    assert.equal(hits, 3, 'bounded to 3 attempts on persistent stall');
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
