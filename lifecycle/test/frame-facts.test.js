// Frame-scoped non-lane facts and step-agent completion writer (GOV-R19, TD-R07).
// Agents stay off vectors: they only write PUT /frames/:id/return with their
// frame:return capability, while engine/registrar principals write PUT /frames/:id/facts.
// The lifecycle projects both onto the clone's non-lane cells (0-1, 8-15) and
// zeroes every block sensor source on clone release, frame close or abandon.
import test from 'node:test';
import { TEST_VOTER_KEYS, signedEntryVote } from './support/entry-vote.js';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import { createApp } from '../src/app.js';
import { capabilityIssuer, solidOidcVerifier } from '../src/identity.js';
import { eventLog } from '../src/integrity.js';
import { fakeIssuer } from './support/issuer.js';
import { fakePod } from './support/pod.js';

const CSS = 'https://assets-css.localhost:13443/';
const tokens = { registrar: 'reg-token-0123456789-0123456789-01', engine: 'eng-token-0123456789-0123456789-01' };
const issuer = fakeIssuer(CSS);
const alice = issuer.person(`${CSS}alice/profile/card#me`);
const pod = fakePod();
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'frame-facts-'));
const keyFile = path.join(dir, 'key.pem');
const certFile = path.join(dir, 'cert.pem');
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes', '-sha384',
  '-days', '1', '-subj', '/CN=lifecycle', '-addext', 'subjectAltName=DNS:lifecycle', '-keyout', keyFile, '-out', certFile], { stdio: 'ignore' });

const calls = [];
const link = {
  configured: true,
  carries: async () => 'carries',
  reservedCells: async () => [2, 3, 4, 5, 6, 7],
  declare: async (engineId, source) => { calls.push(['declare', engineId, source]); return { source }; },
  push: async (engineId, sensorId, values) => { calls.push(['push', engineId, sensorId, values]); },
  remove: async (engineId, sourceId) => { calls.push(['remove', engineId, sourceId]); }
};

let server, base, n = 0;
const lastPush = (sensorId) => calls.filter((c) => c[0] === 'push' && c[2] === sensorId).at(-1)?.[3];

test.before(async () => {
  const rolesFile = path.join(dir, 'roles.json');
  fs.writeFileSync(rolesFile, JSON.stringify({ roles: { [alice.webId]: ['author'] } }));
  server = createApp({
    voterKeys: TEST_VOTER_KEYS,
    tokens, podOrigin: CSS.slice(0, -1), rolesFile, capabilities: capabilityIssuer(), pod: pod.client, link,
    allowLegacyBearerCapability: true,
    log: eventLog({ file: path.join(dir, 'events.jsonl') }),
    verifyPerson: solidOidcVerifier({ issuers: [CSS], fetchJson: issuer.fetchJson }),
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
    res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(Buffer.concat(chunks).toString() || '{}') }));
  });
  req.on('error', reject);
  if (body) req.write(body);
  req.end();
});
const call = (method, p, who, body) => {
  const headers = { 'content-type': 'application/json' };
  if (typeof who === 'string' && tokens[who]) headers.authorization = `Bearer ${tokens[who]}`;
  else if (typeof who === 'string') headers.authorization = `Bearer ${who}`;
  else if (who?.webId) Object.assign(headers, who.headers(method, base + p.split('?')[0]));
  const effectiveBody = method === 'POST' && p === '/frames' && body && body.entryVote === undefined
    ? { ...body, entryVote: signedEntryVote() }
    : body;
  return request(method, base + p, headers, effectiveBody && JSON.stringify(effectiveBody));
};

async function openGovFrame(facts) {
  n += 1;
  const url = `${CSS}alice/assets/gov01-${n}.html`;
  pod.put(url, `dossier ${n}`);
  const a = (await call('POST', '/assets', 'registrar', { podUrl: url, caseId: `gov-${n}`, revision: 'r1' })).body;
  const f = (await call('POST', '/frames', 'engine', {
    documents: [{ assetId: a.id }],
    preparer: alice.webId,
    case: { delimiter: 'aigov-w1-admission' },
    first: { next: { engineId: 'cpp-1', templateId: 'GOV01_impact-dossier-lifecycle' } },
    ...(facts ? { facts } : {})
  })).body;
  const resumed = (await call('POST', `/frames/${f.frameId}/continuations/k0/resume`, 'engine', { generation: 1 })).body;
  return { a, f, capability: resumed.capability };
}

const cloneBody = (f, block, extra = {}) => ({
  cloneId: `GOV01_impact-dossier-lifecycle.cpp-1.env-${n}-${block}`,
  engineId: 'cpp-1',
  envelopeId: `env-${n}-${block}`,
  assetId: f.frameId,
  generation: 0,
  input: { offset: 20480 + 64 * block, length: 16 },
  ...extra
});

test('GOV-R19 / TD-R07: frame facts and agent return map to non-lane clone cells and zero on recycle', async () => {
  const { f, capability } = await openGovFrame({ req_domain_admit: 1, comp_iso42005_signed: false });

  const alloc = await call('POST', `/frames/${f.frameId}/clones`, 'engine', cloneBody(f, 3, {
    factsMapping: { req_domain_admit: 0, comp_iso42005_signed: 8, gate_redteam_pass: 14 },
    responseMapping: { dossierReady: 15 }
  }));
  assert.equal(alloc.status, 201, JSON.stringify(alloc.body));
  assert.deepEqual(alloc.body.values, [1, 0, 0, 0, 1, 0], 'reserved lanes 2-7 unchanged');
  assert.deepEqual(alloc.body.lowValues, [1, 0], 'cell 0 carries req_domain_admit=1');
  assert.deepEqual(alloc.body.highValues, [0, 0, 0, 0, 0, 0, 0, 0], 'cells 8-15 initialized from facts/return');
  assert.deepEqual(lastPush(alloc.body.factsSources.low.sensorId), [1, 0]);
  assert.deepEqual(lastPush(alloc.body.factsSources.high.sensorId), [0, 0, 0, 0, 0, 0, 0, 0]);

  // T15: an agent capability can read facts (frame:read) and write /return, NEVER /facts.
  assert.equal((await call('GET', `/frames/${f.frameId}/facts`, capability)).status, 200);
  const denied = await call('PUT', `/frames/${f.frameId}/facts`, capability, { facts: { gate_redteam_pass: 1 } });
  assert.equal(denied.status, 403);
  assert.match(denied.body.error, /agent never writes frame facts/);

  // Engine/registrar writes published lane gate_redteam_pass (THR08 -> GOV01 cell 14) and comp_iso42005_signed (cell 8).
  const factRes = await call('PUT', `/frames/${f.frameId}/facts`, 'registrar', {
    facts: { gate_redteam_pass: 1, comp_iso42005_signed: true }
  });
  assert.equal(factRes.status, 200, JSON.stringify(factRes.body));
  assert.ok(factRes.body.receipt);
  assert.equal(factRes.body.facts.gate_redteam_pass, 1);
  assert.equal(factRes.body.facts.comp_iso42005_signed, 1);
  // High slice covers cells 8..15 -> cell 8 is index 0, cell 14 is index 6.
  assert.deepEqual(lastPush(alloc.body.factsSources.high.sensorId), [1, 0, 0, 0, 0, 0, 1, 0]);

  // Step agent writes its return payload; lifecycle maps responseMapping.dossierReady -> cell 15 (high index 7).
  const retRes = await call('PUT', `/frames/${f.frameId}/return`, capability, {
    return: { dossierReady: true, summary: 'assembled' }
  });
  assert.equal(retRes.status, 200, JSON.stringify(retRes.body));
  assert.deepEqual(lastPush(alloc.body.factsSources.high.sensorId), [1, 0, 0, 0, 0, 0, 1, 1]);
  // Reserved lanes 2-7 were never overwritten by facts/return.
  assert.deepEqual(lastPush(alloc.body.sensorId), [1, 0, 0, 0, 1, 0]);

  // Recycle zeroes reserved lanes AND both non-lane block sources without removing any source.
  const del = await call('DELETE', `/frames/${f.frameId}/clones/${encodeURIComponent(alloc.body.cloneId)}?generation=0`, 'engine');
  assert.equal(del.status, 200);
  assert.deepEqual(lastPush(alloc.body.sensorId), [0, 0, 0, 0, 0, 0]);
  assert.deepEqual(lastPush(alloc.body.factsSources.low.sensorId), [0, 0]);
  assert.deepEqual(lastPush(alloc.body.factsSources.high.sensorId), [0, 0, 0, 0, 0, 0, 0, 0]);
  assert.ok(!calls.some((c) => c[0] === 'remove'));

  // Event log records frame.facts and frame.return.
  const types = (await call('GET', `/frames/${f.frameId}/history`, 'engine')).body.map((e) => e.type);
  assert.ok(types.includes('frame.facts'));
  assert.ok(types.includes('frame.return'));
});

test('cell mapping validation rejects reserved lanes 2-7, out-of-bounds cells and collisions', async () => {
  const { f } = await openGovFrame();
  const bad = async (extra, re) => {
    const r = await call('POST', `/frames/${f.frameId}/clones`, 'engine', cloneBody(f, 4, extra));
    assert.equal(r.status, 400, JSON.stringify(r.body));
    assert.match(r.body.error, re);
  };
  await bad({ factsMapping: { illegal: 4 } }, /reserved lane cell 4/);
  await bad({ responseMapping: { illegal: 7 } }, /reserved lane cell 7/);
  await bad({ factsMapping: { oob: 16 } }, /out of clone input bounds/);
  await bad({ factsMapping: { a: 14 }, responseMapping: { b: 14 } }, /already claimed/);

  // Invalid fact scalar values are rejected.
  assert.equal((await call('PUT', `/frames/${f.frameId}/facts`, 'engine', { facts: {} })).status, 400);
  assert.equal((await call('PUT', `/frames/${f.frameId}/facts`, 'engine', { facts: { bad: 1.5 } })).status, 400);
  assert.equal((await call('PUT', `/frames/${f.frameId}/facts`, 'engine', { facts: { bad: '1' } })).status, 400);
});

test('frame close zeroes active non-lane sources and blocks subsequent fact writes', async () => {
  const { f } = await openGovFrame({ req_domain_admit: 1 });
  const alloc = (await call('POST', `/frames/${f.frameId}/clones`, 'engine', cloneBody(f, 5, {
    factsMapping: { req_domain_admit: 0, gate_redteam_pass: 14 }
  }))).body;
  await call('PUT', `/frames/${f.frameId}/facts`, 'engine', { facts: { gate_redteam_pass: 0.75 } });
  assert.deepEqual(lastPush(alloc.factsSources.high.sensorId), [0, 0, 0, 0, 0, 0, 0.75, 0]);

  assert.equal((await call('POST', `/frames/${f.frameId}/close`, 'engine', {})).status, 200);
  assert.deepEqual(lastPush(alloc.factsSources.low.sensorId), [0, 0]);
  assert.deepEqual(lastPush(alloc.factsSources.high.sensorId), [0, 0, 0, 0, 0, 0, 0, 0]);
  assert.equal((await call('PUT', `/frames/${f.frameId}/facts`, 'engine', { facts: { gate_redteam_pass: 1 } })).status, 409);
});
