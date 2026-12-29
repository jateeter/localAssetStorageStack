// ACS asks as review items (src/asks.js; localAssetStorageStack#77, RealityEngine_CI#1187).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import { createApp, Store } from '../src/app.js';
import { capabilityIssuer, solidOidcVerifier } from '../src/identity.js';
import { canonical, eventLog, receiptSigner, verifyLog, verifyReceipt } from '../src/integrity.js';
import { applyRetention } from '../src/retention.js';
import { fakeIssuer } from './support/issuer.js';

const CSS = 'https://assets-css.localhost:13443/';
const tokens = {
  admin: 'adm-token-0123456789-0123456789-01', registrar: 'reg-token-0123456789-0123456789-01',
  engine: 'eng-token-0123456789-0123456789-01', egress: 'egr-token-0123456789-0123456789-01',
  guardian: 'grd-token-0123456789-0123456789-01'
};
const issuer = fakeIssuer(CSS);
const bob = issuer.person(`${CSS}bob/profile/card#me`); // reviewer
const dana = issuer.person(`${CSS}dana/profile/card#me`); // reviewer, and preparer of one ask
const alice = issuer.person(`${CSS}alice/profile/card#me`); // author, not a reviewer
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'asks-'));
const stateFile = path.join(dir, 'state.json');
const logFile = path.join(dir, 'events.jsonl');
const rolesFile = path.join(dir, 'roles.json');
// The service under test serves TLS 1.3, as it does in the stack.
const keyFile = path.join(dir, 'key.pem');
const certFile = path.join(dir, 'cert.pem');
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes', '-sha384',
  '-days', '1', '-subj', '/CN=lifecycle', '-addext', 'subjectAltName=DNS:lifecycle', '-keyout', keyFile, '-out', certFile], { stdio: 'ignore' });
let server, base, receipts, capabilities;

const start = async () => {
  server = createApp({
    tokens, store: new Store(stateFile), receipts, log: eventLog({ file: logFile }), rolesFile, capabilities,
    allowLegacyBearerCapability: true,
    verifyPerson: solidOidcVerifier({ issuers: [CSS], fetchJson: issuer.fetchJson }),
    tls: { key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile) }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `https://127.0.0.1:${server.address().port}`;
};
const stop = () => new Promise((r) => server.close(r));
test.before(async () => {
  fs.writeFileSync(rolesFile, JSON.stringify({ roles: { [alice.webId]: ['author'], [bob.webId]: ['reviewer'], [dana.webId]: ['reviewer'] } }));
  receipts = receiptSigner({ keyFile: path.join(dir, 'receipt.key') });
  capabilities = capabilityIssuer();
  await start();
});
test.after(async () => {
  await stop();
  fs.rmSync(dir, { recursive: true, force: true });
});

// `who`: a service role name, a person from the issuer, or raw headers.
const call = async (method, p, who, body) => {
  const headers = { 'content-type': 'application/json' };
  if (typeof who === 'string') headers.authorization = `Bearer ${tokens[who]}`;
  else if (who?.webId) Object.assign(headers, who.headers(method, base + p));
  else if (who?.headers) Object.assign(headers, who.headers);
  return get(method, p, headers, body);
};
// Over TLS, verified against the test certificate.
const get = (method, p, headers = {}, body) => new Promise((resolve, reject) => {
  const req = https.request(base + p, { method, headers, servername: 'lifecycle', ca: fs.readFileSync(certFile) }, (res) => {
    const chunks = [];
    res.on('data', (c) => chunks.push(c));
    res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString()) }));
  });
  req.on('error', reject);
  if (body) req.write(JSON.stringify(body));
  req.end();
});
const sha = (v) => crypto.createHash('sha256').update(canonical(v)).digest('hex');
let n = 0;
const newAsk = (over = {}) => {
  n += 1;
  return { askId: `acs-ask-${crypto.randomUUID()}`, hook: 'mcp.tools/call', preparer: 'agent:mcp-harness',
    requestS256: sha({ hook: 'mcp.tools/call', request: { name: 'write', n }, caller: 'agent:mcp-harness' }),
    reason: 'mutating MCP tool', ...over };
};

test('registering an ask needs the guardian role', async () => {
  const a = newAsk();
  assert.equal((await call('POST', '/asks', null, a)).status, 401);
  for (const role of ['admin', 'registrar', 'engine', 'egress']) assert.equal((await call('POST', '/asks', role, a)).status, 403, role);
  assert.equal((await call('POST', '/asks', bob, a)).status, 403, 'a reviewer does not register asks');
  const r = await call('POST', '/asks', 'guardian', a);
  assert.equal(r.status, 201);
  assert.equal(r.body.status, 'pending');
  assert.equal(r.body.requestS256, a.requestS256);
  assert.equal((await call('POST', '/asks', 'guardian', a)).status, 409, 'an askId registers once');
});

test('a registration is checked: digest, id, no content, no stray fields', async () => {
  assert.equal((await call('POST', '/asks', 'guardian', newAsk({ requestS256: 'nope' }))).status, 400);
  assert.equal((await call('POST', '/asks', 'guardian', newAsk({ askId: '../x' }))).status, 400);
  assert.equal((await call('POST', '/asks', 'guardian', newAsk({ preparer: '' }))).status, 400);
  assert.equal((await call('POST', '/asks', 'guardian', newAsk({ contentRef: 'ftp://pod.example/x' }))).status, 400, 'contentRef is https');
  assert.equal((await call('POST', '/asks', 'guardian', { ...newAsk(), request: { name: 'write' } })).status, 400, 'the content is never sent');
  assert.equal((await call('POST', '/asks', 'guardian', newAsk({ contentRef: `${CSS}pim/health/obs-1` }))).status, 201);
});

test('reviewers and the Guardian list asks; agents, authors and other services do not', async () => {
  const a = newAsk();
  await call('POST', '/asks', 'guardian', a);
  for (const who of ['guardian', bob]) {
    const r = await call('GET', '/asks?status=pending', who);
    assert.equal(r.status, 200);
    assert.ok(r.body.some((x) => x.askId === a.askId));
    assert.ok(r.body.every((x) => x.status === 'pending'));
  }
  assert.equal((await call('GET', '/asks', alice)).status, 403, 'an author');
  assert.equal((await call('GET', '/asks', 'engine')).status, 403);
  assert.equal((await call('GET', '/asks', null)).status, 401);
  assert.equal((await call('GET', '/asks?status=maybe', bob)).status, 400);
  assert.equal((await call('GET', `/asks/${a.askId}`, bob)).body.askId, a.askId);
  assert.equal((await call('GET', '/asks/acs-ask-none', bob)).status, 404);
});

test('a decision: unauthenticated 401, a service or agent 403, a non-reviewer 403', async () => {
  const a = newAsk();
  await call('POST', '/asks', 'guardian', a);
  const p = `/asks/${a.askId}/decision`;
  assert.equal((await call('POST', p, null, { decision: 'approve' })).status, 401);
  for (const role of ['guardian', 'engine', 'admin']) assert.equal((await call('POST', p, role, { decision: 'approve' })).status, 403, role);
  const agent = capabilities.issue({ frameId: 'frame-x', continuationId: 'k0', scopes: ['read'] });
  assert.equal((await call('POST', p, { headers: { authorization: `Bearer ${agent}` } }, { decision: 'approve' })).status, 403, 'an agent');
  assert.equal((await call('POST', p, alice, { decision: 'approve' })).status, 403, 'signed in without the reviewer role');
  assert.equal((await call('GET', `/asks/${a.askId}`, 'guardian')).body.status, 'pending', 'nothing was decided');
});

test('the approver comes from the sign-in token, is never the preparer, and decides once', async () => {
  const a = newAsk({ preparer: dana.webId });
  await call('POST', '/asks', 'guardian', a);
  const p = `/asks/${a.askId}/decision`;
  const named = await call('POST', p, bob, { decision: 'approve', approver: dana.webId });
  assert.equal(named.status, 403);
  assert.match(named.body.error, /taken from the sign-in token/);
  const own = await call('POST', p, dana, { decision: 'approve' });
  assert.equal(own.status, 403);
  assert.match(own.body.error, /preparer/);
  assert.equal((await call('POST', p, bob, { decision: 'maybe' })).status, 400);
  const ok = await call('POST', p, bob, { decision: 'approve', reason: 'expected write' });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.status, 'approved');
  assert.equal(ok.body.approver, bob.webId);
  assert.equal((await call('POST', p, bob, { decision: 'deny' })).status, 409, 'a second decision');
  assert.equal((await call('POST', p, dana, { decision: 'deny' })).status, 403, 'still the preparer');
});

test('the receipt binds {askId, requestS256, decision, approver, decidedAt} and verifies with /keys alone', async () => {
  const a = newAsk();
  await call('POST', '/asks', 'guardian', a);
  const decided = (await call('POST', `/asks/${a.askId}/decision`, bob, { decision: 'deny' })).body;
  assert.equal(decided.status, 'denied');
  const r = decided.receipt;
  assert.equal(r.type, 'ask-decided');
  assert.deepEqual([r.askId, r.requestS256, r.decision, r.approver, r.decidedAt], [a.askId, a.requestS256, 'deny', bob.webId, decided.decidedAt]);
  const keys = (await get('GET', '/keys')).body;
  assert.ok(verifyReceipt(r, keys), 'verifies offline');
  assert.ok(!verifyReceipt({ ...r, decision: 'approve' }, keys), 'a changed decision fails');
  assert.ok(!verifyReceipt({ ...r, requestS256: sha({ other: true }) }, keys), 'another request fails');
  assert.ok(!verifyReceipt(r, receiptSigner().jwks), 'another key fails');
  assert.deepEqual((await call('POST', `/receipts/${r.id}/verify`, 'guardian')).body, { valid: true });
});

test('asks survive a restart, and the event log holds every registration and decision', async () => {
  const a = newAsk();
  await call('POST', '/asks', 'guardian', a);
  await stop();
  await start();
  const r = await call('GET', `/asks/${a.askId}`, 'guardian');
  assert.equal(r.status, 200);
  assert.equal(r.body.status, 'pending');
  assert.equal((await call('POST', `/asks/${a.askId}/decision`, bob, { decision: 'approve' })).status, 200);
  const lines = fs.readFileSync(logFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(lines.some((l) => l.type === 'ask.registered' && l.askId === a.askId));
  assert.ok(lines.some((l) => l.type === 'ask.decided' && l.askId === a.askId && l.approver === bob.webId));
  assert.equal(verifyLog(fs.readFileSync(logFile, 'utf8')).ok, true);
});

test('retention prunes decided asks and their receipts, never a pending ask', () => {
  const d = {
    runs: [{ runId: 'r1', startedAt: '2026-12-01T00:00:00.000Z' }, { runId: 'r2', startedAt: '2026-12-10T00:00:00.000Z' }],
    asks: {
      old: { askId: 'old', status: 'approved', registeredAt: '2026-12-02T00:00:00.000Z', decidedAt: '2026-12-02T01:00:00.000Z', receipt: 'rcpt-old' },
      waiting: { askId: 'waiting', status: 'pending', registeredAt: '2026-12-02T00:00:00.000Z' },
      recent: { askId: 'recent', status: 'denied', registeredAt: '2026-12-11T00:00:00.000Z', decidedAt: '2026-12-11T01:00:00.000Z', receipt: 'rcpt-new' }
    },
    receipts: { 'rcpt-old': { id: 'rcpt-old', type: 'ask-decided', askId: 'old' }, 'rcpt-new': { id: 'rcpt-new', type: 'ask-decided', askId: 'recent' } }
  };
  const store = { d, save() {} };
  const out = applyRetention({ store, keep: 2, runId: 'r3', now: () => '2026-12-20T00:00:00.000Z' });
  assert.deepEqual(Object.keys(d.asks).sort(), ['recent', 'waiting']);
  assert.deepEqual(Object.keys(d.receipts), ['rcpt-new']);
  assert.equal(out.state.asks, 1);
  assert.equal(out.logCutoff, '2026-12-02T00:00:00.000Z', 'the log keeps the oldest pending ask\'s registration');
});
