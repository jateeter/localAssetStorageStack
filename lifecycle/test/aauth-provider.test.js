// AAUTH-06 (localAssetStorageStack#65): Agent Provider discovery, JWKS, and key rotation tests.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { agentProvider, DEFAULT_PROVIDER_DOMAIN } from '../src/aauth-provider.js';
import { createApp, Store } from '../src/app.js';
import { eventLog } from '../src/integrity.js';
import { decode, thumbprint, validatePublicJwk, verify } from '../src/jose.js';

const TOKENS = {
  admin: 'a'.repeat(40),
  registrar: 'r'.repeat(40),
  engine: 'e'.repeat(40)
};

async function listen(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return { base: `http://127.0.0.1:${port}`, close: () => new Promise((r) => server.close(r)) };
}

test('agentProvider metadata, JWKS hygiene, rotation overlap, pruning, and disk persistence', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aauth-ap-'));
  const keyFile = path.join(dir, 'aauth-provider-keys.json');
  let clock = 1_800_000_000;
  const now = () => clock;

  try {
    // Non-HTTPS issuer is refused fail-closed
    assert.throws(() => agentProvider({ issuer: 'http://agents.example' }), /must use https/);
    assert.throws(() => agentProvider({ issuer: 'not-a-url' }), /invalid AAuth provider issuer/);

    const ap = agentProvider({ keyFile, overlapSeconds: 3600, now });
    assert.equal(ap.issuer, `https://${DEFAULT_PROVIDER_DOMAIN}`);

    const meta = ap.metadata();
    assert.deepEqual(meta, {
      issuer: `https://${DEFAULT_PROVIDER_DOMAIN}`,
      jwks_uri: `https://${DEFAULT_PROVIDER_DOMAIN}/.well-known/aauth-jwks.json`,
      token_endpoint: `https://${DEFAULT_PROVIDER_DOMAIN}/aauth/token`,
      signing_algorithms_supported: ['Ed25519']
    });
    // D2 static public interop metadata omits token_endpoint
    const staticMeta = ap.metadata({ includeTokenEndpoint: false });
    assert.equal(staticMeta.token_endpoint, undefined);
    assert.equal(staticMeta.jwks_uri, meta.jwks_uri);

    const initialJwks = ap.jwks();
    assert.equal(initialJwks.keys.length, 1);
    const k1 = initialJwks.keys[0];
    validatePublicJwk(k1, { expectedAlg: 'Ed25519', requireAlg: true });
    assert.equal(k1.kid, thumbprint(k1));
    assert.equal(k1.use, 'sig');
    assert.equal(k1.d, undefined);

    // Keyring persisted atomically with mode 0600
    assert.equal(fs.statSync(keyFile).mode & 0o777, 0o600);

    // Sign a token with k1 before rotation
    const tok1 = ap.signJwt({ typ: 'aa-agent+jwt' }, { iss: ap.issuer, sub: 'aauth:a1@agents.realityengine.local', iat: clock, exp: clock + 1800 });
    assert.equal(decode(tok1).header.kid, k1.kid);
    assert.equal(verify(tok1, k1, { allowedAlgs: ['Ed25519'], requireJwkAlg: true }).payload.sub, 'aauth:a1@agents.realityengine.local');

    // Rotate key: k2 becomes active, k1 stays in JWKS during overlap window
    clock += 100;
    const rot = ap.rotate();
    assert.equal(rot.previousKid, k1.kid);
    assert.notEqual(rot.activeKid, k1.kid);
    assert.equal(rot.jwks.keys.length, 2);
    assert.equal(rot.jwks.keys[0].kid, rot.activeKid);
    assert.equal(rot.jwks.keys[1].kid, k1.kid);

    // Persisted keyring drops retired private key material while keeping retired public JWK
    const persisted = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
    assert.equal(persisted.activeKid, rot.activeKid);
    const persistedOld = persisted.keys.find((k) => k.kid === k1.kid);
    const persistedNew = persisted.keys.find((k) => k.kid === rot.activeKid);
    assert.equal(persistedOld.privateKeyPem, null);
    assert.equal(typeof persistedNew.privateKeyPem, 'string');

    // New tokens sign with k2, while tok1 still verifies against JWKS
    const tok2 = ap.signJwt({ typ: 'aa-agent+jwt' }, { iss: ap.issuer, sub: 'aauth:a2@agents.realityengine.local', iat: clock, exp: clock + 1800 });
    const k2 = ap.jwks().keys.find((k) => k.kid === rot.activeKid);
    assert.equal(verify(tok1, ap.jwks().keys.find((k) => k.kid === k1.kid), { allowedAlgs: ['Ed25519'] }).payload.sub, 'aauth:a1@agents.realityengine.local');
    assert.equal(verify(tok2, k2, { allowedAlgs: ['Ed25519'] }).payload.sub, 'aauth:a2@agents.realityengine.local');

    // Reload from disk preserves active key and overlap retired key
    const reloaded = agentProvider({ keyFile, overlapSeconds: 3600, now });
    assert.equal(reloaded.activeKid, rot.activeKid);
    assert.equal(reloaded.jwks().keys.length, 2);
    const tok3 = reloaded.signJwt({ typ: 'aa-agent+jwt' }, { iss: reloaded.issuer, sub: 'aauth:a3@agents.realityengine.local', iat: clock, exp: clock + 1800 });
    assert.equal(verify(tok3, k2, { allowedAlgs: ['Ed25519'] }).payload.sub, 'aauth:a3@agents.realityengine.local');

    // Once overlapSeconds elapses, retired key k1 is pruned from JWKS while active k2 remains
    clock += 3601;
    const prunedJwks = reloaded.jwks();
    assert.equal(prunedJwks.keys.length, 1);
    assert.equal(prunedJwks.keys[0].kid, rot.activeKid);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('lifecycle HTTP serves /.well-known/aauth-agent.json, JWKS, and admin-only rotation', async () => {
  let clock = 1_800_000_000;
  const log = eventLog();
  const aauth = agentProvider({ domain: 'ap.lane.test', overlapSeconds: 600, now: () => clock });
  const app = createApp({ tokens: TOKENS, store: new Store(), log, aauth });
  const srv = await listen(app);

  try {
    // Discovery and JWKS are publicly fetchable over the lane without auth
    const metaRes = await fetch(`${srv.base}/.well-known/aauth-agent.json`);
    assert.equal(metaRes.status, 200);
    const meta = await metaRes.json();
    assert.equal(meta.issuer, 'https://ap.lane.test');
    assert.equal(meta.jwks_uri, 'https://ap.lane.test/.well-known/aauth-jwks.json');
    assert.equal(meta.token_endpoint, 'https://ap.lane.test/aauth/token');
    assert.deepEqual(meta.signing_algorithms_supported, ['Ed25519']);

    const jwksRes = await fetch(`${srv.base}/.well-known/aauth-jwks.json`);
    assert.equal(jwksRes.status, 200);
    const jwks1 = await jwksRes.json();
    assert.equal(jwks1.keys.length, 1);
    validatePublicJwk(jwks1.keys[0], { expectedAlg: 'Ed25519', requireAlg: true });
    const firstKid = jwks1.keys[0].kid;

    // Rotation requires admin token
    const unauth = await fetch(`${srv.base}/aauth/keys/rotate`, { method: 'POST' });
    assert.equal(unauth.status, 401);
    const nonAdmin = await fetch(`${srv.base}/aauth/keys/rotate`, {
      method: 'POST',
      headers: { authorization: `Bearer ${TOKENS.registrar}` }
    });
    assert.equal(nonAdmin.status, 403);

    // Admin rotation succeeds, keeps overlap key in JWKS, and logs event without private key material
    clock += 10;
    const rotRes = await fetch(`${srv.base}/aauth/keys/rotate`, {
      method: 'POST',
      headers: { authorization: `Bearer ${TOKENS.admin}` }
    });
    assert.equal(rotRes.status, 200);
    const rotBody = await rotRes.json();
    assert.equal(rotBody.previousKid, firstKid);
    assert.notEqual(rotBody.activeKid, firstKid);
    assert.equal(rotBody.jwks.keys.length, 2);

    const jwks2 = await (await fetch(`${srv.base}/.well-known/aauth-jwks.json`)).json();
    assert.deepEqual(jwks2.keys.map((k) => k.kid), [rotBody.activeKid, firstKid]);

    const events = log.read((e) => e.type === 'aauth.key.rotated');
    assert.equal(events.length, 1);
    assert.equal(events[0].previousKid, firstKid);
    assert.equal(events[0].activeKid, rotBody.activeKid);
    assert.equal(events[0].by, 'admin');
    assert.equal(JSON.stringify(events[0]).includes('PRIVATE KEY'), false);
  } finally {
    await srv.close();
  }
});
