// The egress provenance log (src/egress.js, GOV-SD-28).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import { createApp } from '../src/app.js';
import { canonical, eventLog, receiptSigner, verifyDocument, verifyLog } from '../src/integrity.js';

const tokens = {
  admin: 'adm-token-0123456789-0123456789-01', registrar: 'reg-token-0123456789-0123456789-01',
  engine: 'eng-token-0123456789-0123456789-01', egress: 'egr-token-0123456789-0123456789-01'
};
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'egress-'));
const logFile = path.join(dir, 'events.jsonl');
// The service under test serves TLS 1.3, as it does in the stack.
const keyFile = path.join(dir, 'key.pem');
const certFile = path.join(dir, 'cert.pem');
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes', '-sha384',
  '-days', '1', '-subj', '/CN=lifecycle', '-addext', 'subjectAltName=DNS:lifecycle', '-keyout', keyFile, '-out', certFile], { stdio: 'ignore' });
let server, base, receipts;
test.before(async () => {
  receipts = receiptSigner();
  server = createApp({
    tokens, receipts, log: eventLog({ file: logFile }),
    tls: { key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile) }
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `https://127.0.0.1:${server.address().port}`;
});
test.after(async () => {
  await new Promise((r) => server.close(r));
  fs.rmSync(dir, { recursive: true, force: true });
});

const call = async (method, p, role, body) => {
  const headers = { 'content-type': 'application/json' };
  if (role) headers.authorization = `Bearer ${tokens[role]}`;
  // Over TLS, verified against the test certificate.
  return new Promise((resolve, reject) => {
    const req = https.request(base + p, { method, headers, servername: 'lifecycle', ca: fs.readFileSync(certFile) }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString()) }));
    });
    req.on('error', reject);
    if (body) req.write(JSON.stringify(body));
    req.end();
  });
};
const clock = { instance: '0192a8f0-0000-7000-8000-00000000000a', lamport: 41, commit: 7, step: 3 };
const marked = (mid = crypto.randomUUID()) => ({
  egressMessageId: mid, outboundProtocol: 'A2A', destinationEndpoint: 'https://partner.example/a2a',
  syntheticProvenance: { manifestPresent: true, manifestSha256: 'ab'.repeat(32), machineReadableNotice: 'AI-generated (Art. 50)', originatingModelDigest: 'cd'.repeat(32) },
  transparencyGate: { decision: 'PERMITTED_MARKED', decidedAt: clock, releasedBy: null }
});
const held = (mid) => ({
  ...marked(mid),
  syntheticProvenance: { manifestPresent: false, manifestSha256: null, machineReadableNotice: null, originatingModelDigest: null },
  transparencyGate: { decision: 'HELD', decidedAt: clock, releasedBy: null }
});

test('the boundary records a marked message; the record is the contract shape, signed, and in the log', async () => {
  const r = await call('POST', '/egress', 'egress', marked());
  assert.equal(r.status, 201);
  const rec = r.body;
  assert.deepEqual(rec['@context'], { '@vocab': 'https://opencommons.org/ns/reality-engine#' });
  assert.equal(rec['@type'], 'EgressProvenanceRecord');
  assert.equal(rec.schemaVersion, '0.1.0');
  assert.match(rec.recordId, /^urn:uuid:[0-9a-f-]{36}$/);
  assert.equal(rec['@id'], rec.recordId);
  assert.equal(rec.transparencyGate.machineId, 'GOV10_synthetic-transparency-gate');
  assert.deepEqual(Object.keys(rec.proof).sort(), ['canonicalization', 'kid', 'signature', 'signatureAlgorithm']);
  assert.ok(verifyDocument(rec, receipts.jwks), 'verifies offline with GET /keys');
  assert.ok(!verifyDocument({ ...rec, destinationEndpoint: 'https://elsewhere.example/' }, receipts.jwks), 'a changed record fails');
  assert.ok(!verifyDocument(rec, receiptSigner().jwks), 'another key fails');
  assert.deepEqual((await call('POST', `/egress/${encodeURIComponent(rec.recordId)}/verify`, 'engine')).body, { valid: true });

  const lines = fs.readFileSync(logFile, 'utf8');
  assert.ok(verifyLog(lines).ok, 'the log chain holds');
  const line = lines.trim().split('\n').map((l) => JSON.parse(l)).find((l) => l.recordId === rec.recordId);
  assert.equal(line.type, 'egress.recorded');
  assert.equal(line.recordSha256, crypto.createHash('sha256').update(canonical(rec)).digest('hex'));
  assert.equal((await call('GET', `/egress/${encodeURIComponent(rec.recordId)}`, 'engine')).body.recordId, rec.recordId);
});

test('only the egress service writes; any signed-in caller reads', async () => {
  for (const role of ['engine', 'registrar', 'admin']) assert.equal((await call('POST', '/egress', role, marked())).status, 403, role);
  assert.equal((await call('POST', '/egress', null, marked())).status, 401);
  assert.equal((await call('GET', '/egress', 'registrar')).status, 200);
});

test('a held message, then its release by a person: two records, in order, once', async () => {
  const mid = crypto.randomUUID();
  assert.equal((await call('POST', '/egress', 'egress', held(mid))).status, 201);
  const release = { ...held(mid), transparencyGate: { decision: 'RELEASED_BY_HUMAN', decidedAt: { ...clock, step: 9 }, releasedBy: 'https://assets-css.localhost:13443/bob/profile/card#me' } };
  assert.equal((await call('POST', '/egress', 'egress', release)).status, 201);
  assert.equal((await call('POST', '/egress', 'egress', release)).status, 409, 'released once');
  const list = (await call('GET', `/egress?messageId=${mid}`, 'engine')).body;
  assert.deepEqual(list.map((x) => x.transparencyGate.decision), ['HELD', 'RELEASED_BY_HUMAN']);
});

test('the message history decides what may follow', async () => {
  const mid = crypto.randomUUID();
  const release = { ...held(mid), transparencyGate: { decision: 'RELEASED_BY_HUMAN', decidedAt: clock, releasedBy: 'https://id.example/p#me' } };
  assert.equal((await call('POST', '/egress', 'egress', release)).status, 409, 'nothing was held');
  assert.equal((await call('POST', '/egress', 'egress', marked(mid))).status, 201);
  assert.equal((await call('POST', '/egress', 'egress', marked(mid))).status, 409, 'one decision per message');
  assert.equal((await call('POST', '/egress', 'egress', held(mid))).status, 409, 'permitted, so never held');
});

test('a record that breaks the contract is refused', async () => {
  const bad = [
    ['unknown protocol', (b) => { b.outboundProtocol = 'SMTP'; }],
    ['relative endpoint', (b) => { b.destinationEndpoint = '/a2a'; }],
    ['prefixed digest', (b) => { b.syntheticProvenance.manifestSha256 = 'sha256:' + 'ab'.repeat(32); }],
    ['marked without its manifest', (b) => { b.syntheticProvenance.manifestPresent = false; }],
    ['cell values instead of a clock', (b) => { b.transparencyGate.decidedAt = { cell16977: 1 }; }],
    ['releasedBy on a permit', (b) => { b.transparencyGate.releasedBy = 'https://id.example/p#me'; }],
    ['caller-set proof', (b) => { b.proof = { signature: 'x' }; }],
    ['caller-set time', (b) => { b.timestamp = '2020-01-01T00:00:00Z'; }],
    ['uppercase message id', (b) => { b.egressMessageId = b.egressMessageId.toUpperCase(); }],
    ['another gate', (b) => { b.transparencyGate.machineId = 'GOV11_human-review-anti-bias-gate'; }]
  ];
  for (const [why, mutate] of bad) {
    const b = structuredClone(marked());
    mutate(b);
    assert.equal((await call('POST', '/egress', 'egress', b)).status, 400, why);
  }
});
