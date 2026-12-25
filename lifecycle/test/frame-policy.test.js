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
  DEFAULT_REQUIRED_QUORUM,
  REGO_MODULE_PATH,
  assertDeterministicRego,
  createSignedEntryVote,
  evaluateFrameEntryPolicy,
  pinnedPolicyBundle,
  signInstanceVerdict,
} from '../src/frame-policy.js';
import { TEST_VOTER_KEYS, signedEntryVote } from './support/entry-vote.js';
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
    voterKeys: TEST_VOTER_KEYS,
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

test('acs_frame_gate.rego is purely deterministic, mirrors JS fail-closed rules, and matches pinnedPolicyBundle()', () => {
  const src = fs.readFileSync(REGO_MODULE_PATH, 'utf8');
  assert.equal(assertDeterministicRego(src).deterministic, true);
  assert.equal(assertDeterministicRego('allow if { http.send({}) }').deterministic, false);
  assert.equal(assertDeterministicRego('allow if { time.now_ns() > 0 }').deterministic, false);

  // Rego oracle parity with JS mirror: every fail-closed reason is codified in Rego.
  for (const reason of [
    'missing_entry_vote',
    'missing_vote_disposition',
    'unknown_vote_disposition',
    'split_or_unverifiable_vote',
    'insufficient_quorum',
    'policy_bundle_version_mismatch',
    'policy_digest_mismatch',
    'vote_denied',
    'ask_requires_human_step',
  ]) {
    assert.ok(src.includes(`"${reason}"`), `acs_frame_gate.rego must codify ${reason}`);
  }
  assert.ok(src.includes('default_required_quorum := 5'), 'Rego must enforce 5-of-5 quorum by default');
  assert.ok(src.includes('not input.vote.signaturesVerified'), 'Rego must require cryptographic signaturesVerified');

  const expectedDigest = crypto.createHash('sha256').update(src, 'utf8').digest('hex');
  const bundle = pinnedPolicyBundle();
  assert.equal(bundle.bundleVersion, BUNDLE_VERSION);
  assert.equal(bundle.policyDigest, expectedDigest);
});

test('evaluateFrameEntryPolicy fails closed on missing vote, missing/unknown disposition, low quorum, forged booleans, and bad signatures', () => {
  const bundle = pinnedPolicyBundle();

  // 1. Missing vote -> DENY (no fail-open legacy path).
  const missing = evaluateFrameEntryPolicy({ entryVote: null, voterKeys: TEST_VOTER_KEYS });
  assert.equal(missing.allow, false);
  assert.equal(missing.disposition, 'deny');
  assert.deepEqual(missing.reasonCodes, ['missing_entry_vote']);

  // 2. Missing disposition -> DENY (never defaults to allow).
  const noDisp = signedEntryVote();
  delete noDisp.disposition;
  const noDispRes = evaluateFrameEntryPolicy({ entryVote: noDisp, voterKeys: TEST_VOTER_KEYS });
  assert.equal(noDispRes.allow, false);
  assert.ok(noDispRes.reasonCodes.includes('missing_vote_disposition'));

  // 3. Unknown disposition (e.g. defer) -> DENY.
  const deferVote = signedEntryVote({ disposition: 'defer' });
  const deferRes = evaluateFrameEntryPolicy({ entryVote: deferVote, voterKeys: TEST_VOTER_KEYS });
  assert.equal(deferRes.allow, false);
  assert.ok(deferRes.reasonCodes.includes('unknown_vote_disposition'));

  // 4. Forged caller booleans without cryptographic votes[] -> DENY.
  const forged = evaluateFrameEntryPolicy({
    entryVote: {
      quorumAgreed: true,
      verified: true,
      voterCount: 5,
      requiredQuorum: 5,
      disposition: 'allow',
    },
    voterKeys: TEST_VOTER_KEYS,
  });
  assert.equal(forged.allow, false);
  assert.ok(forged.reasonCodes.includes('split_or_unverifiable_vote'));

  // 5. Missing requiredQuorum still enforces 5-of-5 default quorum.
  const fourKeys = Object.fromEntries(Object.entries(TEST_VOTER_KEYS).slice(0, 4));
  const fourVote = createSignedEntryVote({ voterKeys: fourKeys, disposition: 'allow' });
  delete fourVote.requiredQuorum;
  const lowQuorumNoReq = evaluateFrameEntryPolicy({ entryVote: fourVote, voterKeys: TEST_VOTER_KEYS });
  assert.equal(lowQuorumNoReq.allow, false);
  assert.ok(lowQuorumNoReq.reasonCodes.includes('insufficient_quorum'));

  // 6. Caller trying to lower requiredQuorum below 5 -> DENY.
  const lowered = createSignedEntryVote({ voterKeys: fourKeys, disposition: 'allow', requiredQuorum: 4 });
  const loweredRes = evaluateFrameEntryPolicy({ entryVote: lowered, voterKeys: TEST_VOTER_KEYS });
  assert.equal(loweredRes.allow, false);
  assert.ok(loweredRes.reasonCodes.includes('insufficient_quorum'));
  assert.equal(DEFAULT_REQUIRED_QUORUM, 5);

  // 7. Bad / tampered voter signature -> DENY.
  const badSig = signedEntryVote();
  badSig.votes[2] = { ...badSig.votes[2], signature: 'f'.repeat(64) };
  const badSigRes = evaluateFrameEntryPolicy({ entryVote: badSig, voterKeys: TEST_VOTER_KEYS });
  assert.equal(badSigRes.allow, false);
  assert.deepEqual(badSigRes.reasonCodes, ['split_or_unverifiable_vote']);

  // 8. Split vote (4 allow, 1 deny, all validly signed) -> DENY.
  const split = signedEntryVote();
  const scalaPayload = { ...split.votes[2], verdict: 'deny' };
  split.votes[2] = {
    ...scalaPayload,
    signature: signInstanceVerdict(TEST_VOTER_KEYS['scala-1'], scalaPayload),
  };
  const splitRes = evaluateFrameEntryPolicy({ entryVote: split, voterKeys: TEST_VOTER_KEYS });
  assert.equal(splitRes.allow, false);
  assert.deepEqual(splitRes.reasonCodes, ['split_or_unverifiable_vote']);

  // 9. Mismatched policy digest -> DENY.
  const badDigest = evaluateFrameEntryPolicy({
    entryVote: signedEntryVote({ extra: { policyDigest: '0'.repeat(64) } }),
    voterKeys: TEST_VOTER_KEYS,
  });
  assert.equal(badDigest.allow, false);
  assert.deepEqual(badDigest.reasonCodes, ['policy_digest_mismatch']);

  // 10. ASK without human review first step -> DENY; with reviewer first step -> ASK allowed.
  const askEngine = evaluateFrameEntryPolicy({
    entryVote: signedEntryVote({ disposition: 'ask' }),
    first: { resumableBy: { role: 'engine' } },
    voterKeys: TEST_VOTER_KEYS,
  });
  assert.equal(askEngine.allow, false);
  assert.deepEqual(askEngine.reasonCodes, ['ask_requires_human_step']);

  const askReviewer = evaluateFrameEntryPolicy({
    entryVote: signedEntryVote({ disposition: 'ask' }),
    first: { resumableBy: { role: 'reviewer' } },
    voterKeys: TEST_VOTER_KEYS,
  });
  assert.equal(askReviewer.allow, true);
  assert.equal(askReviewer.disposition, 'ask');

  // 11. Cryptographically verified 5-of-5 allow pins bundleVersion, policyDigest, and klineRef.
  const ok = evaluateFrameEntryPolicy({
    entryVote: signedEntryVote({ disposition: 'allow' }),
    klineRef: 'kline-ifrs-42',
    voterKeys: TEST_VOTER_KEYS,
  });
  assert.equal(ok.allow, true);
  assert.equal(ok.disposition, 'allow');
  assert.equal(ok.policyReferences.policyDigest, bundle.policyDigest);
  assert.equal(ok.policyReferences.klineRef, 'kline-ifrs-42');
});

test('POST /frames denies missing/forged/split votes with 403 + receipt and allows signed 5-of-5 vote', async () => {
  const bundle = pinnedPolicyBundle();
  const assetId = await registerAsset();

  // 1. Omitted entryVote is refused 403 (fail-closed, no legacy bypass).
  const omitted = await request(
    'POST',
    `${base}/frames`,
    { authorization: `Bearer ${tokens.engine}`, 'content-type': 'application/json' },
    {
      documents: [{ assetId }],
      preparer: alice.webId,
      case: { delimiter: 'ifrs-policy-gate' },
      first: { next: { engineId: 'cpp-1', templateId: 'machine-ifrs-sec01' } },
    },
  );
  assert.equal(omitted.status, 403);
  assert.equal(omitted.body.disposition, 'deny');
  assert.deepEqual(omitted.body.reasonCodes, ['missing_entry_vote']);

  // 2. Forged caller booleans without signed votes[] are refused 403 and logged.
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
      entryVote: { quorumAgreed: true, verified: true, voterCount: 5, requiredQuorum: 5, disposition: 'allow' },
    },
  );
  assert.equal(refused.status, 403);
  assert.equal(refused.body.disposition, 'deny');
  assert.ok(refused.body.reasonCodes.includes('split_or_unverifiable_vote'));
  assert.equal(refused.body.policyReferences.policyDigest, bundle.policyDigest);
  assert.equal(refused.body.policyReferences.klineRef, 'kline-deny-1');
  assert.ok(refused.body.receipt);

  // 3. Cryptographically signed 5-of-5 vote builds the frame with pinned policyReferences on frame & history.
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
      entryVote: signedEntryVote({ voteId: 'vote-http-allow-1', disposition: 'allow' }),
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
