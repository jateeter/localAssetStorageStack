// AAUTH-06/07/08 (localAssetStorageStack#65/#66/#67): Agent Provider discovery,
// JWKS, key rotation, mTLS aa-agent+jwt issuance, and depth-1 clone sub-agents.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { getGlobalDispatcher, setGlobalDispatcher } from 'undici';
import {
  AGENT_TOKEN_TYP,
  DEFAULT_AGENT_DOMAIN,
  MAX_TOKEN_TTL_SECONDS,
  agentProvider,
  createPopJwt,
  isValidAgentIdentifier,
  parseAgentIdentifier
} from '../src/aauth-provider.js';
import { createAauthEnrollServer, createApp, Store } from '../src/app.js';
import { installProfileDispatcher } from '../src/client-tls.js';
import { eventLog } from '../src/integrity.js';
import { decode, thumbprint, validatePublicJwk, verify } from '../src/jose.js';

const TOKENS = {
  admin: 'a'.repeat(40),
  registrar: 'r'.repeat(40),
  engine: 'e'.repeat(40)
};

// Temporary lane CA + lifecycle server cert + lane client cert + untrusted rogue client cert.
// Uses HTTPS TLS 1.3 exclusively (zero plaintext HTTP literals).
const pkiDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aauth-ap-pki-'));
function runSsl(args) {
  execFileSync('openssl', args, { stdio: 'ignore' });
}
function makeCaAndLeaf(prefix, caCn, leafCn, san) {
  const caKey = path.join(pkiDir, `${prefix}-ca-key.pem`);
  const caCert = path.join(pkiDir, `${prefix}-ca-cert.pem`);
  const key = path.join(pkiDir, `${prefix}-key.pem`);
  const csr = path.join(pkiDir, `${prefix}.csr`);
  const ext = path.join(pkiDir, `${prefix}.ext`);
  const cert = path.join(pkiDir, `${prefix}-cert.pem`);
  runSsl(['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes', '-sha384',
    '-days', '1', '-subj', `/CN=${caCn}`, '-keyout', caKey, '-out', caCert]);
  runSsl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes',
    '-subj', `/CN=${leafCn}`, '-keyout', key, '-out', csr]);
  fs.writeFileSync(ext, `subjectAltName=${san}\nbasicConstraints=CA:FALSE\n`);
  runSsl(['x509', '-req', '-in', csr, '-CA', caCert, '-CAkey', caKey, '-CAcreateserial',
    '-out', cert, '-days', '1', '-sha384', '-extfile', ext]);
  return {
    caKey,
    caCert,
    ca: fs.readFileSync(caCert),
    key: fs.readFileSync(key),
    cert: fs.readFileSync(cert)
  };
}
function signLeaf(caKey, caCert, prefix, cn, san) {
  const key = path.join(pkiDir, `${prefix}-key.pem`);
  const csr = path.join(pkiDir, `${prefix}.csr`);
  const ext = path.join(pkiDir, `${prefix}.ext`);
  const cert = path.join(pkiDir, `${prefix}-cert.pem`);
  runSsl(['req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes',
    '-subj', `/CN=${cn}`, '-keyout', key, '-out', csr]);
  fs.writeFileSync(ext, `subjectAltName=${san}\nbasicConstraints=CA:FALSE\n`);
  runSsl(['x509', '-req', '-in', csr, '-CA', caCert, '-CAkey', caKey, '-CAcreateserial',
    '-out', cert, '-days', '1', '-sha384', '-extfile', ext]);
  return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
}

const lane = makeCaAndLeaf('lane', 're-lane-ca', 'lifecycle', 'IP:127.0.0.1,DNS:localhost');
const docReviewerClient = signLeaf(
  lane.caKey,
  lane.caCert,
  'doc-reviewer',
  'doc-reviewer',
  `DNS:doc-reviewer,URI:aauth:doc-reviewer@${DEFAULT_AGENT_DOMAIN}`
);
const parentAgentClient = signLeaf(
  lane.caKey,
  lane.caCert,
  'parent-agent',
  'parent-agent',
  `DNS:parent-agent,URI:aauth:parent-agent@${DEFAULT_AGENT_DOMAIN}`
);
const sharedDnsOnlyClient = signLeaf(
  lane.caKey,
  lane.caCert,
  'shared-dns-only',
  'doc-reviewer',
  'DNS:doc-reviewer,DNS:host.docker.internal'
);
const otherLaneClient = signLeaf(lane.caKey, lane.caCert, 'other-service', 'other-service', 'DNS:other-service,DNS:host.docker.internal');
const uriBoundClient = signLeaf(
  lane.caKey,
  lane.caCert,
  'uri-agent',
  'langchain-pod',
  `URI:aauth:uri-agent@${DEFAULT_AGENT_DOMAIN}`
);
const rogue = makeCaAndLeaf('rogue', 'untrusted-ca', 'rogue-client', 'DNS:rogue');

const TLS = { key: lane.key, cert: lane.cert };
const MTLS = { key: lane.key, cert: lane.cert, ca: lane.ca };
const prevDispatcher = getGlobalDispatcher();
const tlsAgent = installProfileDispatcher({ ca: lane.ca });

test.after(async () => {
  setGlobalDispatcher(prevDispatcher);
  await tlsAgent.close();
  fs.rmSync(pkiDir, { recursive: true, force: true });
});

async function listenHttps(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    port,
    base: `https://127.0.0.1:${port}`,
    close: async () => {
      server.closeAllConnections();
      await new Promise((r) => server.close(r));
    }
  };
}

function makeAgentKeypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'jwk' });
  const kid = thumbprint(raw);
  return {
    privateKey,
    publicJwk: { kty: raw.kty, crv: raw.crv, x: raw.x, kid, alg: 'Ed25519', use: 'sig' }
  };
}

function httpsPostJson(port, reqPath, body, { clientCert = null, headers = {} } = {}) {
  const payload = JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: '127.0.0.1',
      port,
      path: reqPath,
      method: 'POST',
      servername: 'localhost',
      ca: lane.ca,
      minVersion: 'TLSv1.3',
      ...(clientCert ? { key: clientCert.key, cert: clientCert.cert } : {}),
      headers: {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(payload),
        ...headers
      }
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve({ status: res.statusCode, body: text ? JSON.parse(text) : null });
      });
    });
    req.on('error', reject);
    req.end(payload);
  });
}

test('agentProvider metadata, JWKS hygiene, rotation overlap, pruning, and disk persistence', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aauth-ap-'));
  const keyFile = path.join(dir, 'aauth-provider-keys.json');
  let clock = 1_800_000_000;
  const now = () => clock;

  try {
    assert.throws(() => agentProvider({ issuer: 'ftp://agents.example' }), /must use https/);
    assert.throws(() => agentProvider({ issuer: 'not-a-url' }), /invalid AAuth provider issuer/);

    // Unconfigured issuer refuses to publish unresolvable discovery metadata
    const unconfigured = agentProvider({ now });
    assert.equal(unconfigured.issuer, null);
    assert.equal(unconfigured.metadata(), null);

    const issuer = 'https://localhost:19443';
    const tokenEndpoint = 'https://localhost:19444/aauth/token';
    const ap = agentProvider({ issuer, tokenEndpoint, keyFile, overlapSeconds: 3600, now });
    assert.equal(ap.issuer, issuer);
    assert.equal(ap.agentDomain, DEFAULT_AGENT_DOMAIN);

    // Discovery metadata advertises configured strict-mTLS token_endpoint (AAUTH-07)
    const meta = ap.metadata();
    assert.deepEqual(meta, {
      issuer,
      jwks_uri: `${issuer}/.well-known/aauth-jwks.json`,
      token_endpoint: tokenEndpoint,
      signing_algorithms_supported: ['Ed25519']
    });

    // D2 static public interop domain explicitly omits token_endpoint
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

    assert.equal(fs.statSync(keyFile).mode & 0o777, 0o600);

    // Rotate key: k2 becomes active, k1 stays in JWKS during overlap window
    const tok1 = ap.signJwt({ typ: AGENT_TOKEN_TYP }, { iss: ap.issuer, sub: `aauth:a1@${DEFAULT_AGENT_DOMAIN}`, iat: clock, exp: clock + 1800 });
    assert.equal(decode(tok1).header.kid, k1.kid);

    clock += 100;
    const rot = ap.rotate();
    assert.equal(rot.previousKid, k1.kid);
    assert.notEqual(rot.activeKid, k1.kid);
    assert.equal(rot.jwks.keys.length, 2);
    assert.equal(rot.jwks.keys[0].kid, rot.activeKid);
    assert.equal(rot.jwks.keys[1].kid, k1.kid);

    const persisted = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
    assert.equal(persisted.activeKid, rot.activeKid);
    assert.equal(persisted.keys.find((k) => k.kid === k1.kid).privateKeyPem, null);
    assert.equal(typeof persisted.keys.find((k) => k.kid === rot.activeKid).privateKeyPem, 'string');

    // Reload from disk preserves active key and overlap retired key
    const reloaded = agentProvider({ issuer, keyFile, overlapSeconds: 3600, now });
    assert.equal(reloaded.activeKid, rot.activeKid);
    assert.equal(reloaded.jwks().keys.length, 2);

    // Once overlapSeconds elapses, jwks() hides k1 read-only without rewriting disk
    const mtimeBefore = fs.statSync(keyFile).mtimeMs;
    clock += 3601;
    const prunedJwks = reloaded.jwks();
    assert.equal(prunedJwks.keys.length, 1);
    assert.equal(prunedJwks.keys[0].kid, rot.activeKid);
    assert.equal(fs.statSync(keyFile).mtimeMs, mtimeBefore);

    // Startup reload prunes expired retired key on disk
    const reloadedAfterExpiry = agentProvider({ issuer, keyFile, overlapSeconds: 3600, now });
    assert.equal(reloadedAfterExpiry.jwks().keys.length, 1);
    assert.equal(JSON.parse(fs.readFileSync(keyFile, 'utf8')).keys.length, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('rotate() leaves in-memory state unchanged if disk persistence fails', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aauth-ap-fail-'));
  const keyFile = path.join(dir, 'aauth-provider-keys.json');
  const ap = agentProvider({ issuer: 'https://localhost:19444', keyFile });
  const beforeKid = ap.activeKid;
  const beforeJwk = ap.jwks().keys[0];

  try {
    fs.mkdirSync(`${keyFile}.tmp`);
    assert.throws(() => ap.rotate());
    assert.equal(ap.activeKid, beforeKid);
    assert.deepEqual(ap.jwks().keys.map((k) => k.kid), [beforeKid]);
    const tok = ap.signJwt({ typ: AGENT_TOKEN_TYP }, { iss: ap.issuer, sub: `aauth:keep@${DEFAULT_AGENT_DOMAIN}` });
    assert.equal(verify(tok, beforeJwk, { allowedAlgs: ['Ed25519'] }).payload.sub, `aauth:keep@${DEFAULT_AGENT_DOMAIN}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('lifecycle HTTPS serves /.well-known/aauth-agent.json, JWKS, and admin-only rotation', async () => {
  let clock = 1_800_000_000;
  const log = eventLog();
  const aauth = agentProvider({
    issuer: 'https://localhost:19445',
    tokenEndpoint: 'https://localhost:19449/aauth/token',
    overlapSeconds: 600,
    now: () => clock
  });
  const app = createApp({ tokens: TOKENS, store: new Store(), log, aauth, tls: TLS });
  const srv = await listenHttps(app);

  try {
    const metaRes = await fetch(`${srv.base}/.well-known/aauth-agent.json`);
    assert.equal(metaRes.status, 200);
    const meta = await metaRes.json();
    assert.equal(meta.issuer, 'https://localhost:19445');
    assert.equal(meta.jwks_uri, 'https://localhost:19445/.well-known/aauth-jwks.json');
    assert.equal(meta.token_endpoint, 'https://localhost:19449/aauth/token');
    assert.deepEqual(meta.signing_algorithms_supported, ['Ed25519']);

    const jwksRes = await fetch(`${srv.base}/.well-known/aauth-jwks.json`);
    assert.equal(jwksRes.status, 200);
    const jwks1 = await jwksRes.json();
    assert.equal(jwks1.keys.length, 1);
    const firstKid = jwks1.keys[0].kid;

    const unauth = await fetch(`${srv.base}/aauth/keys/rotate`, { method: 'POST' });
    assert.equal(unauth.status, 401);
    const nonAdmin = await fetch(`${srv.base}/aauth/keys/rotate`, {
      method: 'POST',
      headers: { authorization: `Bearer ${TOKENS.registrar}` }
    });
    assert.equal(nonAdmin.status, 403);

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

    const events = log.read((e) => e.type === 'aauth.key.rotated');
    assert.equal(events.length, 1);
    assert.equal(JSON.stringify(events[0]).includes('PRIVATE KEY'), false);
  } finally {
    await srv.close();
  }
});

test('AAUTH-07: strict-mTLS POST /aauth/token requires lane mTLS + PoP and mints aa-agent+jwt (<= 24 h)', async () => {
  let clock = 1_800_000_000;
  const issuer = 'https://localhost:19446';
  const log = eventLog();
  const aauth = agentProvider({ issuer, overlapSeconds: 3600, now: () => clock });
  const app = createApp({ tokens: TOKENS, store: new Store(), log, aauth, tls: TLS });
  const enrollApp = createAauthEnrollServer({ aauth, tls: MTLS, log });
  const srv = await listenHttps(app);
  const enroll = await listenHttps(enrollApp);

  const agentKey = makeAgentKeypair();
  const otherKey = makeAgentKeypair();
  const expectedSub = `aauth:doc-reviewer@${DEFAULT_AGENT_DOMAIN}`;
  const makePop = (overrides = {}) => createPopJwt({
    sub: expectedSub,
    aud: issuer,
    privateKey: agentKey.privateKey,
    publicJwk: agentKey.publicJwk,
    iat: clock,
    ...overrides
  });

  try {
    // 1. Strict mTLS listener rejects missing client cert at the TLS 1.3 handshake
    await assert.rejects(httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: agentKey.publicJwk,
      pop: makePop()
    }));

    // 2. Strict mTLS listener rejects client cert signed by untrusted rogue CA at TLS handshake
    await assert.rejects(httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: agentKey.publicJwk,
      pop: makePop()
    }, { clientCert: rogue }));

    // 2b. Main listener does not serve /aauth/token (removed dead duplicate route; returns 401/404)
    const mainNoMtls = await httpsPostJson(srv.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: agentKey.publicJwk,
      pop: makePop()
    }, { headers: { authorization: `Bearer ${TOKENS.admin}` } });
    assert.equal(mainNoMtls.status, 404);

    // 2c. BLOCKER 1 (mTLS peer-to-sub binding): valid lane cert for other-service
    //     cannot mint a token for doc-reviewer -> refused 403
    const wrongPeerRes = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: agentKey.publicJwk,
      pop: makePop({ jti: 'pop-wrong-peer' })
    }, { clientCert: otherLaneClient });
    assert.equal(wrongPeerRes.status, 403);
    assert.match(wrongPeerRes.body.error, /not authorized/);

    // 2d. No-map DNS/CN fallback is forbidden: a lane cert carrying matching CN/DNS
    //     (e.g. shared DNS:host.docker.internal) WITHOUT a URI:aauth SAN or enrollMap
    //     entry MUST be refused 403.
    const dnsOnlyRes = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: agentKey.publicJwk,
      pop: makePop({ jti: 'pop-dns-only' })
    }, { clientCert: sharedDnsOnlyClient });
    assert.equal(dnsOnlyRes.status, 403);
    assert.match(dnsOnlyRes.body.error, /URI:aauth SAN or enrollMap/);

    // 3. Valid lane mTLS cert matching doc-reviewer + valid PoP (within default ±60s window) -> 200 aa-agent+jwt
    const pop1 = makePop({ jti: 'pop-jti-1', iat: clock - 59 });
    const okRes = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: agentKey.publicJwk,
      pop: pop1,
      ttlSeconds: 3600
    }, { clientCert: docReviewerClient });
    assert.equal(okRes.status, 200);
    assert.equal(okRes.body.token_type, AGENT_TOKEN_TYP);
    assert.equal(okRes.body.sub, expectedSub);
    assert.equal(okRes.body.expires_in, 3600);
    assert.equal(okRes.body.parent_agent, undefined);

    // 3b. URI SAN binding (`URI:aauth:uri-agent@<domain>`) authorizes exact subject and refuses others
    const uriKey = makeAgentKeypair();
    const uriSub = `aauth:uri-agent@${DEFAULT_AGENT_DOMAIN}`;
    const uriOk = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: uriSub,
      jwk: uriKey.publicJwk,
      pop: createPopJwt({ sub: uriSub, aud: issuer, privateKey: uriKey.privateKey, publicJwk: uriKey.publicJwk, iat: clock })
    }, { clientCert: uriBoundClient });
    assert.equal(uriOk.status, 200);
    assert.equal(uriOk.body.sub, uriSub);

    const uriForbidden = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: uriKey.publicJwk,
      pop: createPopJwt({ sub: expectedSub, aud: issuer, privateKey: uriKey.privateKey, publicJwk: uriKey.publicJwk, iat: clock })
    }, { clientCert: uriBoundClient });
    assert.equal(uriForbidden.status, 403);

    // Verify token offline against /.well-known/aauth-jwks.json and via verifyAgentToken()
    const jwksDoc = await (await fetch(`${srv.base}/.well-known/aauth-jwks.json`)).json();
    const decoded = decode(okRes.body.token);
    assert.equal(decoded.header.alg, 'Ed25519');
    assert.equal(decoded.header.typ, AGENT_TOKEN_TYP);
    const apKey = jwksDoc.keys.find((k) => k.kid === decoded.header.kid);
    assert.ok(apKey);
    const verified = verify(okRes.body.token, apKey, { allowedAlgs: ['Ed25519'], requireJwkAlg: true });
    assert.equal(verified.payload.iss, issuer);
    assert.equal(verified.payload.sub, expectedSub);
    assert.deepEqual(verified.payload.cnf.jwk, agentKey.publicJwk);
    assert.equal(verified.payload.jti, okRes.body.jti);
    assert.equal(verified.payload.exp - verified.payload.iat, 3600);
    assert.equal(aauth.verifyAgentToken(okRes.body.token).payload.sub, expectedSub);

    // 4. Replaying the exact same PoP jti is refused (401)
    const replayRes = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: agentKey.publicJwk,
      pop: pop1
    }, { clientCert: docReviewerClient });
    assert.equal(replayRes.status, 401);
    assert.match(replayRes.body.error, /replay/);

    // 5. Wrong-key PoP, wrong-aud PoP, stale PoP (> 60s), bad JWK, TTL > 24 h, wrong domain all fail closed
    const wrongKeyPop = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: agentKey.publicJwk,
      pop: makePop({ privateKey: otherKey.privateKey })
    }, { clientCert: docReviewerClient });
    assert.equal(wrongKeyPop.status, 401);

    const wrongAudPop = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: agentKey.publicJwk,
      pop: makePop({ aud: 'https://other.example' })
    }, { clientCert: docReviewerClient });
    assert.equal(wrongAudPop.status, 401);

    const stalePop = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: agentKey.publicJwk,
      pop: makePop({ iat: clock - 61 })
    }, { clientCert: docReviewerClient });
    assert.equal(stalePop.status, 401);

    const badJwk = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: { ...agentKey.publicJwk, alg: 'EdDSA' },
      pop: makePop()
    }, { clientCert: docReviewerClient });
    assert.equal(badJwk.status, 400);

    const overTtl = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: agentKey.publicJwk,
      pop: makePop(),
      ttlSeconds: MAX_TOKEN_TTL_SECONDS + 1
    }, { clientCert: docReviewerClient });
    assert.equal(overTtl.status, 400);

    const wrongDomain = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'aauth:doc-reviewer@evil.example',
      jwk: agentKey.publicJwk,
      pop: makePop({ sub: 'aauth:doc-reviewer@evil.example' })
    }, { clientCert: docReviewerClient });
    assert.equal(wrongDomain.status, 403);

    // 6. Audit event logged with peer CN and no raw token or private key
    const issuedEvents = log.read((e) => e.type === 'aauth.token.issued');
    assert.equal(issuedEvents.length, 2);
    assert.equal(issuedEvents[0].sub, expectedSub);
    assert.equal(issuedEvents[0].peerCn, 'doc-reviewer');
    assert.equal(issuedEvents[0].cnfKid, agentKey.publicJwk.kid);
    assert.equal(JSON.stringify(issuedEvents[0]).includes(okRes.body.token), false);
  } finally {
    await enroll.close();
    await srv.close();
  }
});

test('AAUTH-08: depth-1 sub-agent tokens require distinct key, bound TTL, and refuse depth-2', async () => {
  let clock = 1_800_000_000;
  const issuer = 'https://localhost:19447';
  const log = eventLog();
  const aauth = agentProvider({ issuer, overlapSeconds: 3600, now: () => clock });
  const enrollApp = createAauthEnrollServer({ aauth, tls: MTLS, log });
  const srv = await listenHttps(enrollApp);

  const parentKey = makeAgentKeypair();
  const cloneKey = makeAgentKeypair();
  const grandChildKey = makeAgentKeypair();
  const parentSub = `aauth:parent-agent@${DEFAULT_AGENT_DOMAIN}`;
  const cloneSub = `aauth:parent-agent+clone1@${DEFAULT_AGENT_DOMAIN}`;
  const grandChildSub = `aauth:parent-agent+clone2@${DEFAULT_AGENT_DOMAIN}`;

  // Draft-00 §5.2 / §11.1.1 identifier grammar (sub-agent +discriminator, LDH labels, 255-char cap)
  assert.deepEqual(parseAgentIdentifier(cloneSub), {
    local: 'parent-agent+clone1',
    name: 'parent-agent',
    discriminator: 'clone1',
    domain: DEFAULT_AGENT_DOMAIN
  });
  assert.equal(isValidAgentIdentifier(`aauth:${'a'.repeat(255)}@agent.example`), true);
  assert.equal(isValidAgentIdentifier(`aauth:${'a'.repeat(256)}@agent.example`), false);
  assert.equal(isValidAgentIdentifier('aauth:+worker@agent.example'), false);
  assert.equal(isValidAgentIdentifier('aauth:assistant+@agent.example'), false);
  assert.equal(isValidAgentIdentifier('aauth:agent@Agent.Example'), false);
  assert.equal(isValidAgentIdentifier('aauth:agent@-agent.example'), false);
  assert.equal(isValidAgentIdentifier('aauth:agent@agent..example'), false);

  try {
    // Mint parent token with 1200 s TTL using parent-agent's lane cert
    const parentRes = await httpsPostJson(srv.port, '/aauth/token', {
      agent: parentSub,
      jwk: parentKey.publicJwk,
      pop: createPopJwt({ sub: parentSub, aud: issuer, privateKey: parentKey.privateKey, publicJwk: parentKey.publicJwk, iat: clock }),
      ttlSeconds: 1200
    }, { clientCert: parentAgentClient });
    assert.equal(parentRes.status, 200);
    const parentToken = parentRes.body.token;
    const parentExp = parentRes.body.exp;

    // Rotate AP signing key: parent token signed by retired overlap key must still authorize depth-1 clone
    clock += 200;
    aauth.rotate();

    // 0. BLOCKER 1 on sub-agent: a different lane peer cert cannot mint a clone using parentToken -> 403
    const stolenParentRes = await httpsPostJson(srv.port, '/aauth/token', {
      agent: cloneSub,
      jwk: cloneKey.publicJwk,
      pop: createPopJwt({ sub: cloneSub, aud: issuer, privateKey: cloneKey.privateKey, publicJwk: cloneKey.publicJwk, iat: clock }),
      parentToken
    }, { clientCert: otherLaneClient });
    assert.equal(stolenParentRes.status, 403);

    // 0b. BLOCKER 2 (draft 00 §5.2): sub-agent sub MUST be <parent-local>+<discriminator>@<parent-domain>
    for (const forgedSub of [
      `aauth:admin@${DEFAULT_AGENT_DOMAIN}`,
      `aauth:other-agent+clone1@${DEFAULT_AGENT_DOMAIN}`,
      parentSub
    ]) {
      const forgedRes = await httpsPostJson(srv.port, '/aauth/token', {
        agent: forgedSub,
        jwk: cloneKey.publicJwk,
        pop: createPopJwt({ sub: forgedSub, aud: issuer, privateKey: cloneKey.privateKey, publicJwk: cloneKey.publicJwk, iat: clock }),
        parentToken
      }, { clientCert: parentAgentClient });
      assert.equal(forgedRes.status, 403);
      assert.match(forgedRes.body.error, /derived from parent/);
    }

    // 1. Same-key clone request -> refused 403
    const sameKeyRes = await httpsPostJson(srv.port, '/aauth/token', {
      agent: cloneSub,
      jwk: parentKey.publicJwk,
      pop: createPopJwt({ sub: cloneSub, aud: issuer, privateKey: parentKey.privateKey, publicJwk: parentKey.publicJwk, iat: clock }),
      parentToken
    }, { clientCert: parentAgentClient });
    assert.equal(sameKeyRes.status, 403);
    assert.match(sameKeyRes.body.error, /distinct key/);

    // 3. Valid depth-1 clone request with distinct key -> 200, parent_agent set, exp clamped to parentExp
    const cloneRes = await httpsPostJson(srv.port, '/aauth/token', {
      agent: cloneSub,
      jwk: cloneKey.publicJwk,
      pop: createPopJwt({ sub: cloneSub, aud: issuer, privateKey: cloneKey.privateKey, publicJwk: cloneKey.publicJwk, iat: clock }),
      ttlSeconds: 7200, // exceeds remaining 1000 s of parent
      parentToken
    }, { clientCert: parentAgentClient });
    assert.equal(cloneRes.status, 200);
    assert.equal(cloneRes.body.sub, cloneSub);
    assert.equal(cloneRes.body.parent_agent, parentSub);
    assert.equal(cloneRes.body.exp, parentExp);
    assert.equal(cloneRes.body.expires_in, 1000);

    const verifiedClone = aauth.verifyAgentToken(cloneRes.body.token);
    assert.equal(verifiedClone.payload.parent_agent, parentSub);
    assert.deepEqual(verifiedClone.payload.cnf.jwk, cloneKey.publicJwk);
    assert.equal(verifiedClone.header.kid, aauth.activeKid);

    // 4. Depth-2 request using the sub-agent token as parentToken -> refused 403
    const depth2Res = await httpsPostJson(srv.port, '/aauth/token', {
      agent: grandChildSub,
      jwk: grandChildKey.publicJwk,
      pop: createPopJwt({ sub: grandChildSub, aud: issuer, privateKey: grandChildKey.privateKey, publicJwk: grandChildKey.publicJwk, iat: clock }),
      parentToken: cloneRes.body.token
    }, { clientCert: parentAgentClient });
    assert.equal(depth2Res.status, 403);
    assert.match(depth2Res.body.error, /depth exceeds maximum of 1/);

    // 5. Expired parent token -> refused 401
    clock = parentExp + 1;
    const expiredParentRes = await httpsPostJson(srv.port, '/aauth/token', {
      agent: `aauth:parent-agent+late@${DEFAULT_AGENT_DOMAIN}`,
      jwk: grandChildKey.publicJwk,
      pop: createPopJwt({ sub: `aauth:parent-agent+late@${DEFAULT_AGENT_DOMAIN}`, aud: issuer, privateKey: grandChildKey.privateKey, publicJwk: grandChildKey.publicJwk, iat: clock }),
      parentToken
    }, { clientCert: parentAgentClient });
    assert.equal(expiredParentRes.status, 401);
    assert.match(expiredParentRes.body.error, /expired/);
  } finally {
    await srv.close();
  }
});

test('AAUTH-07: enrollment allowlist map authorizes mapped locals and refuses unmapped ones', async () => {
  const clock = 1_800_000_000;
  const issuer = 'https://localhost:19448';
  const mappedSub = `aauth:mapped-worker@${DEFAULT_AGENT_DOMAIN}`;
  const unmappedSub = `aauth:unmapped-worker@${DEFAULT_AGENT_DOMAIN}`;
  const aauth = agentProvider({
    issuer,
    enrollMap: { 'CN:other-service': [mappedSub] },
    now: () => clock
  });
  const enrollApp = createAauthEnrollServer({ aauth, tls: MTLS });
  const srv = await listenHttps(enrollApp);
  const k = makeAgentKeypair();

  // Bare keys or bare local names in enrollMap are refused at startup (lass#81 follow-up).
  assert.throws(() => agentProvider({ issuer, enrollMap: { 'other-service': [mappedSub] } }), /prefix/);
  assert.throws(() => agentProvider({ issuer, enrollMap: { 'CN:other-service': ['mapped-worker'] } }), /full aauth/);

  try {
    const ok = await httpsPostJson(srv.port, '/aauth/token', {
      agent: mappedSub,
      jwk: k.publicJwk,
      pop: createPopJwt({ sub: mappedSub, aud: issuer, privateKey: k.privateKey, publicJwk: k.publicJwk, iat: clock })
    }, { clientCert: otherLaneClient });
    assert.equal(ok.status, 200);
    assert.equal(ok.body.sub, mappedSub);

    const denied = await httpsPostJson(srv.port, '/aauth/token', {
      agent: unmappedSub,
      jwk: k.publicJwk,
      pop: createPopJwt({ sub: unmappedSub, aud: issuer, privateKey: k.privateKey, publicJwk: k.publicJwk, iat: clock })
    }, { clientCert: otherLaneClient });
    assert.equal(denied.status, 403);
  } finally {
    await srv.close();
  }
});

test('lifecycle HTTPS returns 503 for discovery and enrollment when issuer is unconfigured', async () => {
  const aauth = agentProvider();
  const app = createApp({ tokens: TOKENS, store: new Store(), aauth, tls: TLS });
  const enrollApp = createAauthEnrollServer({ aauth, tls: MTLS });
  const srv = await listenHttps(app);
  const enroll = await listenHttps(enrollApp);
  const k = makeAgentKeypair();

  try {
    const metaRes = await fetch(`${srv.base}/.well-known/aauth-agent.json`);
    assert.equal(metaRes.status, 503);
    assert.match((await metaRes.json()).error, /AAUTH_PROVIDER_ISSUER/);

    const tokRes = await httpsPostJson(enroll.port, '/aauth/token', {
      agent: 'doc-reviewer',
      jwk: k.publicJwk,
      pop: 'unused'
    }, { clientCert: docReviewerClient });
    assert.equal(tokRes.status, 503);
    assert.match(tokRes.body.error, /AAUTH_PROVIDER_ISSUER/);
  } finally {
    await enroll.close();
    await srv.close();
  }
});
