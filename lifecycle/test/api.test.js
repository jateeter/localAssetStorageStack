import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { TEST_VOTER_KEYS, signedEntryVote } from './support/entry-vote.js';
import { createApp } from '../src/app.js';
import { capabilityIssuer, serviceTokens, solidOidcVerifier } from '../src/identity.js';
import { dpopProof } from '../src/jose.js';
import { fakeIssuer } from './support/issuer.js';
import { fakePod } from './support/pod.js';
import { eventLog, receiptSigner, verifyLog, verifyReceipt } from '../src/integrity.js';

const CSS = 'https://assets-css.localhost:13443/';
const tokens = { admin: 'adm-token-0123456789-0123456789-01', registrar: 'reg-token-0123456789-0123456789-01', engine: 'eng-token-0123456789-0123456789-01' };
const issuer = fakeIssuer(CSS);
const alice = issuer.person(`${CSS}alice/profile/card#me`); // author
const bob = issuer.person(`${CSS}bob/profile/card#me`); // reviewer
const carol = issuer.person(`${CSS}carol/profile/card#me`); // no roles
let server, base, capabilities, receipts, log;
const pod = fakePod();
let docCount = 0;
// A fresh document in alice's pod, so each test's asset has its own.
const newDoc = (text = 'hello') => { docCount += 1; const url = `${CSS}alice/assets/doc-${docCount}.html`; pod.put(url, text); return url; };
const registryDir = fs.mkdtempSync(path.join(os.tmpdir(), 'asset-registry-'));
const registryFile = path.join(registryDir, 'registry.json');
const rolesFile = path.join(registryDir, 'roles.json');
test.before(async () => {
  fs.writeFileSync(registryFile, JSON.stringify({
    schemaVersion: 1,
    updatedAt: '2026-01-01T00:00:00.000Z',
    services: { 'assets-css': { internalUrl: 'https://assets-css.localhost:13443/', externalUrl: 'https://assets-css.localhost:13443/' } }
  }));
  fs.writeFileSync(rolesFile, JSON.stringify({ roles: { [alice.webId]: ['author'], [bob.webId]: ['reviewer'] } }));
  capabilities = capabilityIssuer();
  receipts = receiptSigner();
  log = eventLog({ file: path.join(registryDir, 'events.jsonl') });
  server = createApp({ tokens, voterKeys: TEST_VOTER_KEYS, podOrigin: 'https://assets-css.localhost:13443', registryFile, rolesFile, capabilities,
    pod: pod.client, receipts, log,
    allowLegacyBearerCapability: true,
    verifyPerson: solidOidcVerifier({ issuers: [CSS], fetchJson: issuer.fetchJson }) });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
  fs.rmSync(registryDir, { recursive: true, force: true });
});

// `who` is a service role name, a person from the issuer, a capability token
// ({ capability }) or raw headers ({ headers }).
const call = async (method, p, who, body) => {
  const headers = { 'content-type': 'application/json' };
  if (typeof who === 'string') headers.authorization = 'Bearer ' + tokens[who];
  else if (who?.capability) headers.authorization = 'Bearer ' + who.capability;
  else if (who?.headers && who.webId) Object.assign(headers, who.headers(method, base + p));
  else if (who?.headers) Object.assign(headers, who.headers);
  const effectiveBody = method === 'POST' && p === '/frames' && body && body.entryVote === undefined
    ? { ...body, entryVote: signedEntryVote() }
    : body;
  const r = await fetch(base + p, { method, headers, body: effectiveBody && JSON.stringify(effectiveBody) });
  return { status: r.status, body: await r.json() };
};
async function setup() {
  const a = (await call('POST', '/assets', 'registrar', { podUrl: newDoc(), caseId: 'c1', revision: 'r1' })).body;
  return { a };
}
// A frame on a fresh asset, its first step resumed: the agent capability it hands out.
async function frameStep() {
  const { a } = await setup();
  const f = (await call('POST', '/frames', 'engine', { documents: [{ assetId: a.id }], preparer: alice.webId,
    case: { delimiter: 'd' }, first: { next: { engineId: 'cpp-1', templateId: 'machine-t' } } })).body;
  const k0 = (await call('POST', `/frames/${f.frameId}/continuations/k0/resume`, 'engine', { generation: 1 })).body;
  return { a, f, capability: k0.capability };
}

test('health and registry are open, protected resources need auth', async () => {
  assert.equal((await call('GET', '/health')).status, 200);
  assert.equal((await call('GET', '/assets')).status, 401);
});

test('registry publishes internal and dynamically assigned host URLs', async () => {
  const r = await call('GET', '/registry');
  assert.equal(r.status, 200);
  assert.equal(r.body.services['assets-css'].internalUrl, 'https://assets-css.localhost:13443/');
  assert.equal(r.body.services['assets-css'].externalUrl, 'https://assets-css.localhost:13443/');
  r.body.services['assets-css'].externalUrl = 'https://assets-css.localhost:13444/';
  fs.writeFileSync(registryFile, JSON.stringify(r.body));
  assert.equal((await call('GET', '/registry')).body.services['assets-css'].externalUrl, 'https://assets-css.localhost:13444/');
});

test('unavailable registry returns service unavailable', async () => {
  fs.writeFileSync(registryFile, '{');
  assert.equal((await call('GET', '/registry')).status, 503);
  fs.writeFileSync(registryFile, JSON.stringify({
    schemaVersion: 1,
    updatedAt: '2026-01-01T00:00:00.000Z',
    services: { 'assets-css': { internalUrl: 'https://assets-css.localhost:13443/', externalUrl: 'https://assets-css.localhost:13443/' } }
  }));
});

test('role separation and pod origin enforcement', async () => {
  assert.equal((await call('POST', '/assets', 'engine', {})).status, 403);
  const r = await call('POST', '/assets', 'registrar', { podUrl: 'https://evil.example/x', caseId: 'c', revision: '1' });
  assert.equal(r.status, 400);
});

test('register pins revision hash; hash mismatch rejected', async () => {
  const { a } = await setup();
  assert.match(a.current.hash, /^[0-9a-f]{64}$/);
  const bad = await call('POST', '/assets', 'registrar', { podUrl: newDoc('x'), caseId: 'c', revision: '1', hash: 'a'.repeat(64) });
  assert.equal(bad.status, 409);
  assert.match(bad.body.error, /does not match the pod/);
});

test('annotations and dispositions are revision-specific; one per reviewer, keyed by WebID', async () => {
  const { a } = await setup();
  assert.equal((await call('POST', `/assets/${a.id}/annotations`, bob, { revision: 'old', body: 'x' })).status, 409);
  const f = await call('POST', `/assets/${a.id}/annotations`, bob, { revision: 'r1', body: 'typo' });
  assert.equal(f.status, 201);
  assert.equal(f.body.author, bob.webId);
  const dsp = { revision: 'r1', decision: 'accept', findingIds: [f.body.id] };
  const first = await call('POST', `/assets/${a.id}/dispositions`, bob, dsp);
  assert.equal(first.status, 201);
  assert.equal(first.body.reviewer, bob.webId);
  assert.equal((await call('POST', `/assets/${a.id}/dispositions`, bob, dsp)).status, 409);
});

// --- identity (ROADMAP phase 2) ------------------------------------------------

test('a forged reviewer or author field is refused', async () => {
  const { a } = await setup();
  const forged = await call('POST', `/assets/${a.id}/dispositions`, bob, { revision: 'r1', decision: 'approve', reviewer: `${CSS}mallory/profile/card#me` });
  assert.equal(forged.status, 403);
  assert.match(forged.body.error, /taken from the sign-in token/);
  assert.equal((await call('POST', `/assets/${a.id}/annotations`, bob, { revision: 'r1', body: 'x', author: 'someone' })).status, 403);
  // Naming yourself is allowed.
  assert.equal((await call('POST', `/assets/${a.id}/dispositions`, bob, { revision: 'r1', decision: 'approve', reviewer: bob.webId })).status, 201);
});

test('roles attach to WebIDs: an author or a WebID without roles cannot review', async () => {
  const { a } = await setup();
  assert.equal((await call('POST', `/assets/${a.id}/dispositions`, alice, { revision: 'r1', decision: 'approve' })).status, 403);
  assert.equal((await call('POST', `/assets/${a.id}/dispositions`, carol, { revision: 'r1', decision: 'approve' })).status, 403);
  assert.deepEqual((await call('GET', '/whoami', alice)).body, { kind: 'person', webId: alice.webId, roles: ['author'] });
});

test('admin manages roles and implies no other role', async () => {
  assert.equal((await call('POST', '/assets', 'admin', { podUrl: newDoc(), caseId: 'c', revision: '1' })).status, 403);
  assert.equal((await call('PUT', '/roles', 'registrar', { webId: carol.webId, roles: ['reviewer'] })).status, 403);
  assert.equal((await call('PUT', '/roles', 'admin', { webId: carol.webId, roles: ['owner'] })).status, 400);
  assert.equal((await call('PUT', '/roles', 'admin', { webId: 'not-a-webid', roles: [] })).status, 400);
  const set = await call('PUT', '/roles', 'admin', { webId: carol.webId, roles: ['reviewer'] });
  assert.deepEqual(set.body, { webId: carol.webId, roles: ['reviewer'] });
  assert.deepEqual((await call('GET', '/whoami', carol)).body.roles, ['reviewer']);
  assert.deepEqual((await call('GET', '/roles', 'admin')).body[bob.webId], ['reviewer']);
  await call('PUT', '/roles', 'admin', { webId: carol.webId, roles: [] });
  assert.deepEqual((await call('GET', '/whoami', carol)).body.roles, []);
});

test('Solid-OIDC: the token must be DPoP-bound, fresh, from assets-css, for this request', async () => {
  const url = (p) => base + p;
  const proof = (person, method, p, token = person.token) => dpopProof(person.key, method, url(p), token);
  const expect401 = async (headers, why) => {
    const r = await call('GET', '/whoami', { headers });
    assert.equal(r.status, 401, why);
  };
  await expect401({ authorization: `DPoP ${bob.token}` }, 'no proof');
  await expect401({ authorization: `DPoP ${bob.token}`, dpop: proof(bob, 'POST', '/whoami') }, 'proof for another method');
  await expect401({ authorization: `DPoP ${bob.token}`, dpop: proof(bob, 'GET', '/assets') }, 'proof for another URL');
  await expect401({ authorization: `DPoP ${bob.token}`, dpop: proof(alice, 'GET', '/whoami', bob.token) }, 'another key');
  await expect401({ authorization: `DPoP ${bob.token}`, dpop: proof(bob, 'GET', '/whoami', alice.token) }, 'proof bound to another token');
  await expect401({ authorization: `Bearer ${bob.token}` }, 'a DPoP token used as a bearer token');
  const once = proof(bob, 'GET', '/whoami');
  assert.equal((await call('GET', '/whoami', { headers: { authorization: `DPoP ${bob.token}`, dpop: once } })).status, 200);
  await expect401({ authorization: `DPoP ${bob.token}`, dpop: once }, 'replayed proof');

  const expired = issuer.person(bob.webId, { exp: Math.floor(Date.now() / 1000) - 3600 });
  await expect401(expired.headers('GET', url('/whoami')), 'expired');
  const elsewhere = issuer.person('https://evil.example/me#i');
  await expect401(elsewhere.headers('GET', url('/whoami')), 'WebID not on the issuer');
  const otherIssuer = issuer.person(bob.webId, { iss: 'https://evil.example/' });
  await expect401(otherIssuer.headers('GET', url('/whoami')), 'untrusted issuer');
  const noAud = issuer.person(bob.webId, { aud: 'dokieli' });
  await expect401(noAud.headers('GET', url('/whoami')), 'audience is not solid');
  const unbound = issuer.person(bob.webId, { cnf: undefined });
  await expect401(unbound.headers('GET', url('/whoami')), 'not DPoP-bound');
  const forgedKey = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  const t = Math.floor(Date.now() / 1000);
  const forgedToken = issuer.mint({ iss: CSS, aud: ['solid'], webid: bob.webId, cnf: { jkt: bob.key.jkt }, iat: t, exp: t + 600 }, forgedKey);
  await expect401({ authorization: `DPoP ${forgedToken}`, dpop: proof(bob, 'GET', '/whoami', forgedToken) }, 'signed by another key');
});

test('capability tokens: one frame step, the agent principal, unforgeable', async () => {
  const { a, f, capability } = await frameStep();
  const agent = { capability };
  const other = capabilityIssuer();
  assert.deepEqual((await call('GET', '/whoami', agent)).body, { kind: 'agent', principal: 'lifecycle-agent', frame: f.frameId, continuation: 'k0' });
  assert.equal((await call('GET', `/frames/${f.frameId}`, agent)).status, 200);
  assert.equal((await call('GET', `/frames/${f.frameId}`, { capability: other.issue({ frameId: f.frameId, continuationId: 'k0', scopes: ['frame:read'] }) })).status, 401, 'another issuer');
  const [h, , sig] = capability.split('.');
  const widened = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(capability.split('.')[1], 'base64url')), scope: 'frame:read pod:write' })).toString('base64url');
  assert.equal((await call('GET', `/frames/${f.frameId}`, { capability: `${h}.${widened}.${sig}` })).status, 401, 'tampered');
  assert.equal((await call('POST', `/assets/${a.id}/dispositions`, agent, { revision: 'r1', decision: 'approve' })).status, 403, 'an agent cannot review');
  assert.equal((await call('POST', '/assets', agent, { podUrl: newDoc(), caseId: 'c', revision: 'r1' })).status, 403, 'an agent is not a service');
  // A capability for this frame does not reach another one.
  const { f: g } = await frameStep();
  assert.equal((await call('GET', `/frames/${g.frameId}`, agent)).status, 403);
  const expiredIssuer = capabilityIssuer({ ttl: -1 });
  assert.throws(() => expiredIssuer.check(expiredIssuer.issue({ frameId: f.frameId, continuationId: 'k0', scopes: [] })), /expired/);
});

test('service tokens are at least 32 bytes and carry service roles only', () => {
  assert.throws(() => serviceTokens({ registrar: 'short-token-0123456789' }), /32 bytes/);
  assert.throws(() => serviceTokens({ reviewer: 'x'.repeat(40) }), /not a service role/);
  assert.equal(serviceTokens(tokens)(tokens.engine), 'engine');
  assert.equal(serviceTokens(tokens)('nope'), null);
});

// --- integrity (ROADMAP phase 3) ---------------------------------------------------

test('a pin is what the pod holds: ETag and SHA-256 of the bytes it served', async () => {
  const url = newDoc('the exact bytes');
  const a = (await call('POST', '/assets', 'registrar', { podUrl: url, caseId: 'c', revision: 'r1' })).body;
  assert.equal(a.current.hash, crypto.createHash('sha256').update('the exact bytes').digest('hex'));
  assert.equal(a.current.etag, pod.etag(url));
  // Content is never taken from the request.
  assert.equal((await call('POST', '/assets', 'registrar', { podUrl: newDoc(), caseId: 'c', revision: 'r1', content: 'forged' })).status, 400);
  // The registrar's expected hash must be the pod's.
  const good = crypto.createHash('sha256').update('expected').digest('hex');
  assert.equal((await call('POST', '/assets', 'registrar', { podUrl: newDoc('expected'), caseId: 'c', revision: 'r1', hash: good })).status, 201);
  // A document the service may not read, or that does not exist, is refused.
  const hidden = newDoc();
  pod.forbid(hidden);
  const r = await call('POST', '/assets', 'registrar', { podUrl: hidden, caseId: 'c', revision: 'r1' });
  assert.equal(r.status, 409);
  assert.match(r.body.error, /cannot read/);
  assert.equal((await call('POST', '/assets', 'registrar', { podUrl: `${CSS}alice/assets/missing.html`, caseId: 'c', revision: 'r1' })).status, 409);
});

test('pod changed since pin: no frame is built on it until the edit is pinned', async () => {
  const { a } = await setup();
  pod.put(a.podUrl, 'edited in dokieli');
  const build = () => call('POST', '/frames', 'engine', { documents: [{ assetId: a.id }], preparer: alice.webId, case: { delimiter: 'd' },
    first: { next: { engineId: 'cpp-1', templateId: 'machine-t' } } });
  const r = await build();
  assert.equal(r.status, 409);
  assert.equal(r.body.error, 'pod changed since pin');
  // Pinning the edit as a new revision lets the work go on, on it.
  await call('POST', `/assets/${a.id}/revisions`, 'registrar', { revision: 'r2' });
  const ok = await build();
  assert.equal(ok.status, 201);
  assert.equal(ok.body.documents[0].revision, 'r2');
});

test('pod writes carry If-Match and refuse when the pod moved on', async () => {
  const url = newDoc('v1');
  const read = await pod.client.read(url);
  const w = await pod.client.write(url, Buffer.from('v2'), { ifMatch: read.etag, contentType: 'text/html' });
  assert.notEqual(w.etag, read.etag);
  await assert.rejects(pod.client.write(url, Buffer.from('v3'), { ifMatch: read.etag, contentType: 'text/html' }), /pod changed since pin/);
  await assert.rejects(pod.client.write(url, Buffer.from('v3'), { contentType: 'text/html' }), /pinned ETag/);
});

test('receipts are Ed25519 over RFC 8785 and verify offline with /keys', async () => {
  const { a, f } = await frameStep();
  const built = (await call('GET', `/frames/${f.frameId}/history`, 'engine')).body.find((e) => e.type === 'frame.built');
  const r = (await call('GET', `/receipts/${built.receiptId}`, 'engine')).body;
  const keys = await (await fetch(`${base}/keys`)).json();
  assert.equal(keys.keys[0].crv, 'Ed25519');
  assert.equal(r.kid, keys.keys[0].kid);
  assert.equal(r.documents[0].etag, a.current.etag);
  assert.ok(verifyReceipt(r, keys), 'verifies with nothing but the receipt and the keys');
  assert.ok(!verifyReceipt({ ...r, preparer: 'someone-else' }, keys), 'a changed field fails');
  assert.ok(!verifyReceipt(r, receiptSigner().jwks), 'another key fails');
  // Member order does not matter: the signature is over the canonical form.
  const reordered = Object.fromEntries(Object.entries(r).reverse());
  assert.ok(verifyReceipt(reordered, keys));
  assert.equal((await call('POST', `/receipts/${built.receiptId}/verify`, 'engine', {})).body.valid, true);
});

test('the history is append-only, hash-chained and per asset', async () => {
  const { a } = await setup();
  pod.put(a.podUrl, 'second revision');
  await call('POST', `/assets/${a.id}/revisions`, 'registrar', { revision: 'r2' });
  const h = (await call('GET', `/assets/${a.id}/history`, 'engine')).body;
  assert.deepEqual(h.map((e) => e.type), ['asset.registered', 'revision.pinned']);
  assert.equal(h[0].by, 'registrar');
  assert.equal(h[0].pinned.etag, a.current.etag);
  const file = path.join(registryDir, 'events.jsonl');
  const text = fs.readFileSync(file, 'utf8');
  assert.equal(verifyLog(text).ok, true);
  // A rewritten past is detected, and a broken log refuses to open.
  const lines = text.split('\n');
  const tampered = JSON.parse(lines[0]); tampered.by = 'someone-else';
  lines[0] = JSON.stringify(tampered);
  const broken = path.join(registryDir, 'broken.jsonl');
  fs.writeFileSync(broken, lines.join('\n'));
  assert.equal(verifyLog(lines.join('\n')).ok, false);
  assert.throws(() => eventLog({ file: broken }), /broken at line 1/);
  // Reopening a sound log continues its chain.
  const copy = path.join(registryDir, 'copy.jsonl');
  fs.copyFileSync(file, copy);
  const reopened = eventLog({ file: copy });
  const next = reopened.append({ type: 'x' });
  assert.equal(next.seq, verifyLog(text).count + 1);
  assert.equal(verifyLog(fs.readFileSync(copy, 'utf8')).ok, true);
  reopened.close();
});
