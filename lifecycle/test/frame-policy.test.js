// Deterministic ACS frame-establishment policy gate tests
// (localAssetStorageStack#40, RealityEngine_CI#928, RealityEngine_Manager#384).
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import { createApp } from '../src/app.js';
import { capabilityIssuer, solidOidcVerifier } from '../src/identity.js';
import { eventLog, receiptSigner } from '../src/integrity.js';
import {
  BUNDLE_VERSION,
  REGO_MODULE_PATH,
  assertDeterministicRego,
  evaluateFrameEntryPolicy,
  pinnedPolicyBundle,
} from '../src/frame-policy.js';
import { fakeIssuer } from './support/issuer.js';
import { fakePod } from './support/pod.js';

const CSS = 'https://assets-css.localhost:13443/';
const tokens = {
  admin: 'adm-token-0123456789-0123456789-01',
  registrar: 'reg-token-0123456789-0123456789-01',
  engine: 'eng-token-0123456789-0123456789-01',
};
const issuer = fakeIssuer(CSS);
const alice = issuer.person(`${CSS}alice/profile/card#me`);
const pod = fakePod();
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'frame-policy-'));
const keyFile = path.join(dir, 'key.pem');
const certFile = path.join(dir, 'cert.pem');
execFileSync('openssl', [
  'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes', '-sha384',
  '-days', '1', '-subj', '/CN=lifecycle', '-addext', 'subjectAltName=DNS:lifecycle',
  '-keyout', keyFile, '-out', certFile,
], { stdio: 'ignore' });

let server;
let base;
let log;
let docCounter = 0;

test.before(async () => {
  const rolesFile = path.join(dir, 'roles.json');
  fs.writeFileSync(rolesFile, JSON.stringify({ roles: { [alice.webId]: ['author', 'reviewer'] } }));
  log = eventLog({ file: path.join(dir, 'events.jsonl') });
  server = createApp({
    tokens,
    podOrigin: CSS.slice(0, -1),
    rolesFile,
    capabilities: capabilityIssuer(),
    pod: pod.client,
    receipts: receiptSigner(),
    access: { async grant() {}, async revoke() {} },
    serviceWebId: () => `${CSS}lifecycle/profile/card#me`,
    log,
    verifyPerson: solidOidcVerifier({ issuers: [CSS], fetchJson: issuer.fetchJson }),
    engineCheck: async () => 'carries',
    tls: { key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile) },
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `https://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  if (server) await new Promise((r) => server.close(r));
});

const request = (method, url, headers, body) => new Promise((resolve, reject) => {
  const req = https.request(url, { method, headers, servername: 'lifecycle', ca: fs.readFileSync(certFile) }, (res) => {
    const chunks = [];
    res.on('data', (c) => chunks.push(c));
    res.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      resolve({ status: res.statusCode, body: raw ? JSON.parse(raw) : null });
    });
  });
  req.on('error', reject);
  if (body !== undefined) req.end(JSON.stringify(body));
  else req.end();
});

async function registerAsset() {
  docCounter += 1;
  const docUrl = `${CSS}alice/assets/policy-${docCounter}.html`;
  pod.put(docUrl, `<p>doc ${docCounter}</p>`, 'text/html');
  const reg = await request(
    'POST',
    `${base}/assets`,
    { authorization: `Bearer ${tokens.registrar}`, 'content-type': 'application/json' },
    { podUrl: docUrl, caseId: `case-${docCounter}`, revision: 'r1' },
  );
  assert.equal(reg.status, 201);
  return reg.body.id;
}

test('acs_frame_gate.rego is purely deterministic and its SHA-256 matches pinnedPolicyBundle()', () => {
  const src = fs.readFileSync(REGO_MODULE_PATH, 'utf8');
  assert.equal(assertDeterministicRego(src).deterministic, true);
  assert.equal(assertDeterministicRego('allow if { http.send({}) }').deterministic, false);
  assert.equal(assertDeterministicRego('allow if { time.now_ns() > 0 }').deterministic, false);

  const expectedDigest = crypto.createHash('sha256').update(src, 'utf8').digest('hex');
  const bundle = pinnedPolicyBundle();
  assert.equal(bundle.bundleVersion, BUNDLE_VERSION);
  assert.equal(bundle.policyDigest, expectedDigest);
});

test('evaluateFrameEntryPolicy enforces fail-closed vote, quorum, digest, and ask rules', () => {
  const bundle = pinnedPolicyBundle();

  // Split or unverifiable vote -> DENY (RealityEngine_Manager#384).
  const split = evaluateFrameEntryPolicy({
    entryVote: { quorumAgreed: false, verified: true, voterCount: 5, requiredQuorum: 5 },
  });
  assert.equal(split.allow, false);
  assert.equal(split.disposition, 'deny');
  assert.deepEqual(split.reasonCodes, ['split_or_unverifiable_vote']);

  const unverifiable = evaluateFrameEntryPolicy({
    entryVote: { quorumAgreed: true, verified: false, voterCount: 5, requiredQuorum: 5 },
  });
  assert.equal(unverifiable.allow, false);
  assert.deepEqual(unverifiable.reasonCodes, ['split_or_unverifiable_vote']);

  // Insufficient quorum -> DENY.
  const lowQuorum = evaluateFrameEntryPolicy({
    entryVote: { quorumAgreed: true, verified: true, voterCount: 4, requiredQuorum: 5 },
  });
  assert.equal(lowQuorum.allow, false);
  assert.deepEqual(lowQuorum.reasonCodes, ['insufficient_quorum']);

  // Mismatched policy digest -> DENY.
  const badDigest = evaluateFrameEntryPolicy({
    entryVote: { quorumAgreed: true, verified: true, voterCount: 5, requiredQuorum: 5, policyDigest: '0'.repeat(64) },
  });
  assert.equal(badDigest.allow, false);
  assert.deepEqual(badDigest.reasonCodes, ['policy_digest_mismatch']);

  // ASK without human review first step -> DENY; with reviewer first step -> ASK allowed.
  const askEngine = evaluateFrameEntryPolicy({
    entryVote: { quorumAgreed: true, verified: true, voterCount: 5, requiredQuorum: 5, disposition: 'ask' },
    first: { resumableBy: { role: 'engine' } },
  });
  assert.equal(askEngine.allow, false);
  assert.deepEqual(askEngine.reasonCodes, ['ask_requires_human_step']);

  const askReviewer = evaluateFrameEntryPolicy({
    entryVote: { quorumAgreed: true, verified: true, voterCount: 5, requiredQuorum: 5, disposition: 'ask' },
    first: { resumableBy: { role: 'reviewer' } },
  });
  assert.equal(askReviewer.allow, true);
  assert.equal(askReviewer.disposition, 'ask');

  // Verified 5-of-5 allow pins bundleVersion, policyDigest, and klineRef.
  const ok = evaluateFrameEntryPolicy({
    entryVote: {
      quorumAgreed: true,
      verified: true,
      voterCount: 5,
      requiredQuorum: 5,
      disposition: 'allow',
      policyBundleVersion: bundle.bundleVersion,
      policyDigest: bundle.policyDigest,
    },
    klineRef: 'kline-ifrs-42',
  });
  assert.equal(ok.allow, true);
  assert.equal(ok.disposition, 'allow');
  assert.equal(ok.policyReferences.policyDigest, bundle.policyDigest);
  assert.equal(ok.policyReferences.klineRef, 'kline-ifrs-42');
});

test('POST /frames denies split vote with 403 + receipt and allows verified vote with pinned policyReferences', async () => {
  const bundle = pinnedPolicyBundle();
  const assetId = await registerAsset();

  // 1. Split vote is refused 403 and logged.
  const refused = await request(
    'POST',
    `${base}/frames`,
    { authorization: `Bearer ${tokens.engine}`, 'content-type': 'application/json' },
    {
      documents: [{ assetId }],
      preparer: alice.webId,
      case: { delimiter: 'ifrs-policy-gate' },
      first: { next: { engineId: 'cpp-1', templateId: 'machine-ifrs-sec01' } },
      klineRef: 'kline-deny-1',
      entryVote: { quorumAgreed: false, verified: true, voterCount: 5, requiredQuorum: 5 },
    },
  );
  assert.equal(refused.status, 403);
  assert.equal(refused.body.disposition, 'deny');
  assert.deepEqual(refused.body.reasonCodes, ['split_or_unverifiable_vote']);
  assert.equal(refused.body.policyReferences.policyDigest, bundle.policyDigest);
  assert.equal(refused.body.policyReferences.klineRef, 'kline-deny-1');
  assert.ok(refused.body.receipt);

  // 2. Verified 5-of-5 vote builds the frame with pinned policyReferences on frame & history.
  const built = await request(
    'POST',
    `${base}/frames`,
    { authorization: `Bearer ${tokens.engine}`, 'content-type': 'application/json' },
    {
      documents: [{ assetId }],
      preparer: alice.webId,
      case: { delimiter: 'ifrs-policy-gate' },
      first: { next: { engineId: 'cpp-1', templateId: 'machine-ifrs-sec01' } },
      klineRef: 'kline-allow-1',
      entryVote: {
        quorumAgreed: true,
        verified: true,
        voterCount: 5,
        requiredQuorum: 5,
        disposition: 'allow',
        policyBundleVersion: bundle.bundleVersion,
        policyDigest: bundle.policyDigest,
      },
    },
  );
  assert.equal(built.status, 201);
  assert.equal(built.body.policyDisposition, 'allow');
  assert.equal(built.body.policyReferences.bundleVersion, bundle.bundleVersion);
  assert.equal(built.body.policyReferences.policyDigest, bundle.policyDigest);
  assert.equal(built.body.policyReferences.klineRef, 'kline-allow-1');

  const history = await request(
    'GET',
    `${base}/frames/${built.body.frameId}/history`,
    { authorization: `Bearer ${tokens.engine}` },
  );
  assert.equal(history.status, 200);
  const builtEvent = history.body.find((e) => e.type === 'frame.built');
  assert.equal(builtEvent.policyReferences.policyDigest, bundle.policyDigest);
  assert.equal(builtEvent.policyReferences.klineRef, 'kline-allow-1');
});
