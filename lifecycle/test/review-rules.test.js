// The domains' review rules (owner, 2026-12-14; localAssetStorageStack#8): they
// live with the domain (RealityEngine_Machines domains/review-rules/) and this
// service enacts them. A frame is bound to its domain's rules when it is built,
// pinned by SHA-256; a frame no domain claims is held to the baseline. And the
// asset library: the transport profile's signature list, served and applied to
// this service's own listener.
import test from 'node:test';
import { TEST_VOTER_KEYS, signedEntryVote } from './support/entry-vote.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import { createApp, tlsServerOptions } from '../src/app.js';
import { capabilityIssuer, solidOidcVerifier } from '../src/identity.js';
import { eventLog, receiptSigner } from '../src/integrity.js';
import { BASELINE, judgedUnder, loadReviewRules, rulesProblems } from '../src/review-rules.js';
import { loadLibrary } from '../src/library.js';
import { fakeIssuer } from './support/issuer.js';
import { fakePod } from './support/pod.js';

const CSS = 'https://assets-css.localhost:13443/';
const tokens = { admin: 'adm-token-0123456789-0123456789-01', registrar: 'reg-token-0123456789-0123456789-01', engine: 'eng-token-0123456789-0123456789-01' };
const issuer = fakeIssuer(CSS);
const alice = issuer.person(`${CSS}alice/profile/card#me`); // the preparer, and a reviewer
const bob = issuer.person(`${CSS}bob/profile/card#me`); // a reviewer
const pod = fakePod();
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'review-rules-'));
const rulesDir = path.join(dir, 'review-rules');
fs.mkdirSync(rulesDir);

// As RealityEngine_Machines domains/review-rules/ifrs-accounting.json states them.
const ifrs = {
  $schema: '../../schemas/review-rules.schema.json',
  domain: 'ifrs-accounting',
  version: '1.0.0',
  caseDelimiters: ['ifrs-approval-case'],
  personSteps: {
    reviewer: { decisions: ['approve', 'rework'], excludeIdentity: 'preparer', mayWaiveExclusion: false },
    author: { decisions: ['approve', 'rework'], excludeIdentity: 'preparer', mayWaiveExclusion: true }
  },
  dispositions: { decisions: ['accept', 'reject', 'rework', 'approve'], approverExcludes: 'preparer' },
  agentScopes: ['frame:read', 'frame:return', 'pod:read']
};
fs.writeFileSync(path.join(rulesDir, 'ifrs-accounting.json'), JSON.stringify(ifrs));

const keyFile = path.join(dir, 'key.pem');
const certFile = path.join(dir, 'cert.pem');
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes', '-sha384',
  '-days', '1', '-subj', '/CN=lifecycle', '-addext', 'subjectAltName=DNS:lifecycle', '-keyout', keyFile, '-out', certFile], { stdio: 'ignore' });
let server, base;
let n = 0;

test.before(async () => {
  const rolesFile = path.join(dir, 'roles.json');
  fs.writeFileSync(rolesFile, JSON.stringify({ roles: { [alice.webId]: ['author', 'reviewer'], [bob.webId]: ['reviewer'] } }));
  server = createApp({
    voterKeys: TEST_VOTER_KEYS,
    tokens, podOrigin: CSS.slice(0, -1), rolesFile, capabilities: capabilityIssuer(), pod: pod.client, receipts: receiptSigner(),
    log: eventLog({ file: path.join(dir, 'events.jsonl') }),
    verifyPerson: solidOidcVerifier({ issuers: [CSS], fetchJson: issuer.fetchJson }),
    engineCheck: async () => 'carries',
    reviewRulesLoaded: loadReviewRules(rulesDir),
    tls: { key: fs.readFileSync(keyFile), cert: fs.readFileSync(certFile) }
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
const call = async (method, p, who, body) => {
  const headers = { 'content-type': 'application/json' };
  if (typeof who === 'string') headers.authorization = `Bearer ${tokens[who]}`;
  else if (who?.webId) Object.assign(headers, who.headers(method, base + p.split('?')[0]));
  const effectiveBody = method === 'POST' && p === '/frames' && body && body.entryVote === undefined
    ? { ...body, entryVote: signedEntryVote() }
    : body;
  return request(method, base + p, headers, effectiveBody && JSON.stringify(effectiveBody));
};
const doc = async () => {
  n += 1;
  const url = `${CSS}alice/assets/rr-${n}.html`;
  pod.put(url, 'draft');
  return (await call('POST', '/assets', 'registrar', { podUrl: url, caseId: `case-${n}`, revision: 'r1' })).body;
};
const next = { engineId: 'cpp-1', templateId: 'machine-draft' };
async function build(kase, first = { next }) {
  const a = await doc();
  return { a, r: await call('POST', '/frames', 'engine', { documents: [{ assetId: a.id }], preparer: alice.webId, case: kase, first }) };
}
const park = (f, resumableBy, extra = {}) =>
  call('POST', `/frames/${f.frameId}/continuations`, 'engine', { next, resumableBy, park: true, ...extra });

test('a rules file that cannot be enacted, or two domains on one delimiter, stops the load', () => {
  assert.deepEqual(rulesProblems(ifrs), []);
  assert.ok(rulesProblems({ ...ifrs, personSteps: { engine: ifrs.personSteps.reviewer } }).length, 'engine is not a person step');
  assert.ok(rulesProblems({ ...ifrs, agentScopes: ['approve'] }).length, 'agents never get approve');
  assert.ok(rulesProblems({ ...ifrs, dispositions: { decisions: ['publish'] } }).length);
  assert.ok(rulesProblems({ ...ifrs, dispositions: { decisions: ['approve'], approverExcludes: 'author' } }).length);
  const bad = fs.mkdtempSync(path.join(os.tmpdir(), 'rr-bad-'));
  fs.writeFileSync(path.join(bad, 'ifrs-accounting.json'), JSON.stringify(ifrs));
  fs.writeFileSync(path.join(bad, 'other.json'), JSON.stringify({ ...ifrs, domain: 'other' }));
  assert.throws(() => loadReviewRules(bad), /claimed by ifrs-accounting and other/);
  fs.writeFileSync(path.join(bad, 'other.json'), JSON.stringify({ ...ifrs, domain: 'misnamed', caseDelimiters: [] }));
  assert.throws(() => loadReviewRules(bad), /name the domain misnamed/);
  assert.throws(() => loadReviewRules(path.join(bad, 'absent')), /does not exist/);
  fs.rmSync(bad, { recursive: true, force: true });
});

test('a frame is bound to the domain that claims its delimiter, pinned by SHA-256', async () => {
  const listed = (await call('GET', '/review-rules', 'engine')).body;
  assert.equal(listed.length, 1);
  assert.equal(listed[0].domain, 'ifrs-accounting');
  const { r } = await build({ delimiter: 'ifrs-approval-case' });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.deepEqual(r.body.rules, { domain: 'ifrs-accounting', version: '1.0.0', sha256: listed[0].sha256 });
  assert.equal(r.body.case.domain, 'ifrs-accounting');
  const built = (await call('GET', `/frames/${r.body.frameId}`, 'engine')).body;
  assert.equal(built.rules.sha256, listed[0].sha256);
  // Named explicitly, a domain with no rules here is refused.
  assert.equal((await build({ delimiter: 'x', domain: 'energy' })).r.status, 400);
});

test('the IFRS rules: a reviewer step never waives excluding the preparer; an author step may', async () => {
  const { r } = await build({ delimiter: 'ifrs-approval-case' });
  const f = r.body;
  await call('POST', `/frames/${f.frameId}/continuations/k0/resume`, 'engine', { generation: 1 });
  const waived = await park(f, { role: 'reviewer', excludeIdentity: null });
  assert.equal(waived.status, 400, JSON.stringify(waived.body));
  assert.match(waived.body.error, /ifrs-accounting review rules do not let a reviewer step waive/);
  assert.equal((await park(f, { role: 'reviewer', excludeIdentity: bob.webId })).status, 400, 'excluding someone else is a waiver too');
  const author = await park(f, { role: 'author', excludeIdentity: null });
  assert.equal(author.status, 201, JSON.stringify(author.body));
});

test('the IFRS rules narrow what an agent may be given', async () => {
  const { r } = await build({ delimiter: 'ifrs-approval-case' }, { next, scopes: ['frame:read', 'pod:write'] });
  assert.equal(r.status, 400, 'pod:write is not among the IFRS agent scopes');
  const ok = await build({ delimiter: 'ifrs-approval-case' });
  assert.deepEqual(ok.r.body.continuations[0].scopes, ['frame:read', 'frame:return', 'pod:read']);
});

test('an IFRS approval: its approver is validated, never the preparer, under a signed receipt', async () => {
  const { a } = await build({ delimiter: 'ifrs-approval-case' });
  const revision = (await call('GET', `/assets/${a.id}`, 'engine')).body.current.revision;
  const byPreparer = await call('POST', `/assets/${a.id}/dispositions`, alice, { decision: 'approve', revision });
  assert.equal(byPreparer.status, 403, JSON.stringify(byPreparer.body));
  assert.match(byPreparer.body.error, /approver is the preparer/);
  const approved = await call('POST', `/assets/${a.id}/dispositions`, bob, { decision: 'approve', revision });
  assert.equal(approved.status, 201, JSON.stringify(approved.body));
  const receipt = (await call('GET', `/receipts/${approved.body.receipt}`, 'engine')).body;
  assert.equal(receipt.type, 'approval-validated');
  assert.equal(receipt.approver, bob.webId);
  assert.deepEqual(receipt.excluded, [alice.webId]);
  assert.deepEqual(receipt.rules, { domain: 'ifrs-accounting', version: '1.0.0' });
  // The preparer may still accept, reject or send back for rework; only approve is validated.
  assert.equal((await call('POST', `/assets/${a.id}/dispositions`, alice, { decision: 'accept', revision })).status, 201);
});

test('an approval with no preparer on record cannot be validated under rules that exclude one', async () => {
  // The asset's only frame is unclaimed (baseline), so approve is the baseline's: no exclusion.
  const { a } = await build({ delimiter: 'd' });
  const revision = (await call('GET', `/assets/${a.id}`, 'engine')).body.current.revision;
  assert.equal((await call('POST', `/assets/${a.id}/dispositions`, alice, { decision: 'approve', revision })).status, 201, 'the baseline excludes no one');
  // A service token never approves.
  assert.equal((await call('POST', `/assets/${a.id}/dispositions`, 'engine', { decision: 'approve', revision })).status, 403);
});

test('a refused decision names the rules the frame was built under, and says to rebuild for newer ones', async () => {
  // lass#54: a frame keeps the rules it was built under; a newer version reaches
  // only frames built after it.
  assert.equal(judgedUnder(BASELINE, 'the frame was'), 'under the baseline review rules');
  assert.match(judgedUnder(ifrs, 'the frame was'), /ifrs-accounting review rules 1\.0\.0 the frame was built under .*rebuild it to take a newer version/);
  const { a } = await build({ delimiter: 'ifrs-approval-case' });
  const revision = (await call('GET', `/assets/${a.id}`, 'engine')).body.current.revision;
  const refused = await call('POST', `/assets/${a.id}/dispositions`, bob, { decision: 'publish', revision });
  assert.equal(refused.status, 400, JSON.stringify(refused.body));
  assert.match(refused.body.error, /^invalid decision: publish is not one of accept, reject, rework, approve under the ifrs-accounting review rules 1\.0\.0 the frames holding this asset were built under/);
  assert.match(refused.body.error, /rebuild it to take a newer version/);
  // Unclaimed: the baseline, and no rebuild advice, since no domain's rules apply.
  const plain = await build({ delimiter: 'd' });
  const rev2 = (await call('GET', `/assets/${plain.a.id}`, 'engine')).body.current.revision;
  const baseline = await call('POST', `/assets/${plain.a.id}/dispositions`, bob, { decision: 'publish', revision: rev2 });
  assert.equal(baseline.status, 400);
  assert.match(baseline.body.error, /under the baseline review rules$/);
});

test('a frame no domain claims is held to the baseline, as before the rules moved', async () => {
  const { r } = await build({ delimiter: 'd' });
  assert.equal(r.status, 201);
  assert.equal(r.body.rules.domain, null);
  assert.equal(r.body.rules.version, BASELINE.version);
  await call('POST', `/frames/${r.body.frameId}/continuations/k0/resume`, 'engine', { generation: 1 });
  assert.equal((await park(r.body, { role: 'reviewer', excludeIdentity: null })).status, 201, 'the baseline lets a capture waive it');
});

test('the asset library serves the transport profile signature list, and the listener applies it', async () => {
  const lib = loadLibrary();
  const sig = lib.get('transport-profile/signature-algorithms');
  assert.ok(sig);
  assert.equal(sig.entry.openssl.split(':').length, sig.entry.iana.length);
  assert.equal(sig.entry.iana[1], 'ecdsa_secp384r1_sha384', 'the install certificates sign with ecdsa-with-SHA384');
  assert.ok(!/mldsa|slhdsa/i.test(sig.entry.openssl), 'no scheme LibreSSL refuses');
  const listed = (await call('GET', '/library', 'engine')).body;
  assert.deepEqual(listed, [{ name: 'transport-profile/signature-algorithms', version: sig.entry.version, sha256: sig.sha256 }]);
  const served = (await call('GET', '/library/transport-profile/signature-algorithms', 'engine')).body;
  assert.equal(served.sha256, sig.sha256);
  assert.equal(served.openssl, sig.entry.openssl);
  assert.equal((await call('GET', '/library/transport-profile/absent', 'engine')).status, 404);
  assert.equal(tlsServerOptions({ key: 'k', cert: 'c' }).sigalgs, sig.entry.openssl);
});
