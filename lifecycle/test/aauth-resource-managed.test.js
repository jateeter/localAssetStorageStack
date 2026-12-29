// AAUTH-12 (localAssetStorageStack#69; AAUTH_PROFILE §5.3 & owner decision D5):
// Resource-managed mode (`AAuth-Access` key-bound session token bound to the
// agent's verified `cnf.jwk`, frame, continuation, and scopes) and retirement
// of legacy Bearer step capability behind an explicit opt-in flag off by default.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  DEFAULT_AGENT_DOMAIN,
  agentProvider,
  createPopJwt
} from '../src/aauth-provider.js';
import {
  ACCESS_TOKEN_TYP,
  aauthResource,
  signHttpRequest
} from '../src/aauth-resource.js';
import { createAauthEnrollServer, createApp, Store } from '../src/app.js';
import { capabilityIssuer } from '../src/identity.js';
import { decode, thumbprint } from '../src/jose.js';
import { TEST_VOTER_KEYS, signedEntryVote } from './support/entry-vote.js';

const TOKENS = {
  admin: 'a'.repeat(40),
  registrar: 'r'.repeat(40),
  engine: 'e'.repeat(40),
  'aauth-policy': 'p'.repeat(40)
};

const pkiDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aauth-rm-pki-'));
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
  return { caKey, caCert, ca: fs.readFileSync(caCert), key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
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
const agentSub = `aauth:ifrs-steward@${DEFAULT_AGENT_DOMAIN}`;
const otherSub = `aauth:other-agent@${DEFAULT_AGENT_DOMAIN}`;
const agentClientCert = signLeaf(lane.caKey, lane.caCert, 'ifrs-steward', 'ifrs-steward', `URI:${agentSub}`);
const otherClientCert = signLeaf(lane.caKey, lane.caCert, 'other-agent', 'other-agent', `URI:${otherSub}`);
const TLS = { key: lane.key, cert: lane.cert };
const MTLS = { key: lane.key, cert: lane.cert, ca: lane.ca };

test.after(() => {
  fs.rmSync(pkiDir, { recursive: true, force: true });
});

function makeAgentKeypair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const raw = publicKey.export({ format: 'jwk' });
  const kid = thumbprint(raw);
  return {
    privateKey,
    publicJwk: { kty: raw.kty, crv: raw.crv, x: raw.x, kid, alg: 'Ed25519', use: 'sig' }
  };
}

async function listenHttps(server) {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    port,
    close: async () => {
      server.closeAllConnections();
      await new Promise((r) => server.close(r));
    }
  };
}

function httpsRequest(port, { method = 'GET', reqPath = '/', headers = {}, body = null, clientCert = null } = {}) {
  const buf = body === null || body === undefined ? null : (Buffer.isBuffer(body) ? body : Buffer.from(body, 'utf8'));
  return new Promise((resolve, reject) => {
    const req = https.request({
      host: '127.0.0.1',
      port,
      path: reqPath,
      method,
      servername: 'localhost',
      ca: lane.ca,
      minVersion: 'TLSv1.3',
      ...(clientCert ? { key: clientCert.key, cert: clientCert.cert } : {}),
      headers: {
        ...(buf ? { 'content-length': buf.length } : {}),
        ...headers
      }
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const rawBuf = Buffer.concat(chunks);
        const text = rawBuf.toString('utf8');
        let parsed = text;
        if ((res.headers['content-type'] || '').includes('application/json')) {
          try { parsed = text ? JSON.parse(text) : null; } catch { parsed = text; }
        }
        resolve({ status: res.statusCode, headers: res.headers, body: parsed, raw: rawBuf });
      });
    });
    req.on('error', reject);
    if (buf) req.end(buf);
    else req.end();
  });
}

function makeFakePod(initialDocs = {}) {
  const docs = new Map(Object.entries(initialDocs));
  const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
  return {
    read: async (uri) => {
      const entry = docs.get(uri);
      if (!entry) throw new Error(`missing pod doc ${uri}`);
      return { bytes: entry.bytes, contentType: entry.contentType, etag: entry.etag, hash: sha(entry.bytes) };
    },
    create: async (uri, bytes, { contentType = 'application/json' } = {}) => {
      const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
      const etag = `"${sha(buf).slice(0, 12)}"`;
      docs.set(uri, { bytes: buf, contentType, etag });
      return { etag };
    },
    write: async (uri, bytes, { contentType = 'application/octet-stream' } = {}) => {
      const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
      const etag = `"${sha(buf).slice(0, 12)}"`;
      docs.set(uri, { bytes: buf, contentType, etag });
      return { etag };
    }
  };
}

test('AAUTH-12 (D5): legacy Bearer step capability is retired by default and only accepted behind explicit opt-in flag', async () => {
  const capabilities = capabilityIssuer();
  const capToken = capabilities.issue({ frameId: 'frm-d5', continuationId: 'k0', scopes: ['frame:read'] });

  // 1. Default createApp (allowLegacyBearerCapability off by default): Bearer step capability -> 401
  const defaultApp = createApp({ tokens: TOKENS, store: new Store(), capabilities, tls: TLS });
  const srvDefault = await listenHttps(defaultApp);
  try {
    const refused = await httpsRequest(srvDefault.port, {
      reqPath: '/whoami',
      headers: { authorization: `Bearer ${capToken}` }
    });
    assert.equal(refused.status, 401);
    assert.equal(refused.headers['aauth-requirement'], 'requirement=agent-token');
    assert.match(refused.headers['signature-error'], /^error=invalid_input/);
  } finally {
    await srvDefault.close();
  }

  // 2. Explicit opt-in flag (Phase C migration compatibility only): Bearer step capability -> 200
  const compatApp = createApp({
    tokens: TOKENS,
    store: new Store(),
    capabilities,
    tls: TLS,
    allowLegacyBearerCapability: true
  });
  const srvCompat = await listenHttps(compatApp);
  try {
    const allowed = await httpsRequest(srvCompat.port, {
      reqPath: '/whoami',
      headers: { authorization: `Bearer ${capToken}` }
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.body.kind, 'agent');
    assert.equal(allowed.body.frame, 'frm-d5');
  } finally {
    await srvCompat.close();
  }
});

test('AAUTH-12: resource-managed AAuth-Access session token is key-bound, scoped to frame/step, and refuses token-only or wrong-key replay', async () => {
  let clock = 1_800_000_000;
  const issuer = 'https://localhost:19470';
  const issuerHost = 'localhost:19470';
  const docUrl = 'https://assets-css.localhost:13443/alice/doc.md';
  const docBytes = Buffer.from('# IFRS Draft v1\n', 'utf8');
  const pod = makeFakePod({
    [docUrl]: { bytes: docBytes, contentType: 'text/markdown', etag: '"etag-v1"' }
  });
  const aauth = agentProvider({ issuer, overlapSeconds: 3600, now: () => clock });
  const aauthRes = aauthResource({ aauthProvider: aauth, accessTtlSeconds: 600, now: () => clock });
  const app = createApp({
    tokens: TOKENS,
    store: new Store(),
    podOrigin: 'https://assets-css.localhost:13443',
    pod,
    voterKeys: TEST_VOTER_KEYS,
    aauth,
    aauthRes,
    tls: TLS
  });
  const enrollApp = createAauthEnrollServer({ aauth, tls: MTLS });
  const srv = await listenHttps(app);
  const enroll = await listenHttps(enrollApp);

  const agentKey = makeAgentKeypair();
  const otherKey = makeAgentKeypair();

  try {
    // 1. Register asset, build frame, and resume k0 with AAuth agent grant
    const reg = await httpsRequest(srv.port, {
      method: 'POST',
      reqPath: '/assets',
      headers: { authorization: `Bearer ${TOKENS.registrar}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        podUrl: docUrl,
        caseId: 'case-aauth-12',
        revision: 'r1'
      })
    });
    assert.equal(reg.status, 201, JSON.stringify(reg.body));
    const assetId = reg.body.id;

    const frameReq = {
      documents: [{ assetId, tag: 'primary' }],
      action: 'prepare-draft',
      arguments: { standard: 'IFRS18' },
      case: { delimiter: 'ifrs-approval-case', entity: 'acme', period: '2026Q4', assetType: 'ifrs-draft' },
      preparer: 'https://assets-css.localhost:13443/alice/profile/card#me',
      first: {
        next: { engineId: 'cpp-1', templateId: 'ifrs_template' },
        scopes: ['frame:read', 'frame:return', 'pod:read']
      },
      entryVote: signedEntryVote()
    };
    const createdFrame = await httpsRequest(srv.port, {
      method: 'POST',
      reqPath: '/frames',
      headers: { authorization: `Bearer ${TOKENS.engine}`, 'content-type': 'application/json' },
      body: JSON.stringify(frameReq)
    });
    assert.equal(createdFrame.status, 201, JSON.stringify(createdFrame.body));
    const frameId = createdFrame.body.frameId;

    const resumed = await httpsRequest(srv.port, {
      method: 'POST',
      reqPath: `/frames/${frameId}/continuations/k0/resume`,
      headers: { authorization: `Bearer ${TOKENS.engine}`, 'content-type': 'application/json' },
      body: JSON.stringify({ generation: 1, agentSub })
    });
    assert.equal(resumed.status, 200);
    assert.equal(resumed.body.aauthAgentSub, agentSub);

    // 2. Enroll both the authorized agent and an unauthorized second agent over mTLS
    const enrollAgent = async (sub, kp, cert) => {
      const r = await httpsRequest(enroll.port, {
        method: 'POST',
        reqPath: '/aauth/token',
        clientCert: cert,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          agent: sub,
          jwk: kp.publicJwk,
          pop: createPopJwt({ sub, aud: issuer, privateKey: kp.privateKey, publicJwk: kp.publicJwk, iat: clock }),
          ttlSeconds: 1800
        })
      });
      assert.equal(r.status, 200);
      return r.body.token;
    };
    const agentToken = await enrollAgent(agentSub, agentKey, agentClientCert);
    const otherToken = await enrollAgent(otherSub, otherKey, otherClientCert);

    // 3. Unauthorized agent calling GET /frames/:id or POST .../aauth-access -> 403 (never 500)
    const unauthFrame = await httpsRequest(srv.port, {
      reqPath: `/frames/${frameId}`,
      headers: {
        host: issuerHost,
        ...signHttpRequest({ method: 'GET', url: `${issuer}/frames/${frameId}`, privateKey: otherKey.privateKey, agentToken: otherToken, created: clock, nonce: 'n-other-1' })
      }
    });
    assert.equal(unauthFrame.status, 403);

    const unauthExchange = await httpsRequest(srv.port, {
      method: 'POST',
      reqPath: `/frames/${frameId}/continuations/k0/aauth-access`,
      headers: {
        host: issuerHost,
        ...signHttpRequest({ method: 'POST', url: `${issuer}/frames/${frameId}/continuations/k0/aauth-access`, privateKey: otherKey.privateKey, agentToken: otherToken, created: clock, nonce: 'n-other-2' })
      }
    });
    assert.equal(unauthExchange.status, 403);

    // 4. Authorized agent calls GET /frames/:id signed with aa-agent+jwt -> 200 + AAuth-Access session token!
    const firstFrame = await httpsRequest(srv.port, {
      reqPath: `/frames/${frameId}`,
      headers: {
        host: issuerHost,
        ...signHttpRequest({ method: 'GET', url: `${issuer}/frames/${frameId}`, privateKey: agentKey.privateKey, agentToken, created: clock, nonce: 'n-first-1' })
      }
    });
    assert.equal(firstFrame.status, 200);
    assert.equal(firstFrame.body.frameId, frameId);
    const accessToken = firstFrame.headers['aauth-access'];
    assert.ok(accessToken, 'resource emits AAuth-Access session token header');
    const decodedAccess = decode(accessToken);
    assert.equal(decodedAccess.header.alg, 'Ed25519');
    assert.equal(decodedAccess.header.typ, ACCESS_TOKEN_TYP);
    assert.equal(decodedAccess.payload.sub, agentSub);
    assert.equal(decodedAccess.payload.frm, frameId);
    assert.equal(decodedAccess.payload.knt, 'k0');
    assert.equal(decodedAccess.payload.cnf.jwk.x, agentKey.publicJwk.x);

    // 5. Subsequent calls using AAuth-Access + RFC 9421 signed with matching cnf.jwk succeed on frame, /pod, /return, /whoami
    const whoamiAccess = await httpsRequest(srv.port, {
      reqPath: '/whoami',
      headers: {
        host: issuerHost,
        ...signHttpRequest({ method: 'GET', url: `${issuer}/whoami`, privateKey: agentKey.privateKey, accessToken, created: clock, nonce: 'n-acc-whoami' })
      }
    });
    assert.equal(whoamiAccess.status, 200);
    assert.equal(whoamiAccess.body.auth, 'aauth-access');
    assert.equal(whoamiAccess.body.frame, frameId);
    assert.equal(whoamiAccess.body.continuation, 'k0');

    const podPath = `/pod?url=${encodeURIComponent(docUrl)}`;
    const podRead = await httpsRequest(srv.port, {
      reqPath: podPath,
      headers: {
        host: issuerHost,
        ...signHttpRequest({ method: 'GET', url: `${issuer}${podPath}`, privateKey: agentKey.privateKey, accessToken, created: clock, nonce: 'n-acc-pod' })
      }
    });
    assert.equal(podRead.status, 200);
    assert.deepEqual(podRead.raw, docBytes);

    const returnBody = JSON.stringify({ return: { summary: 'draft prepared' } });
    const putReturn = await httpsRequest(srv.port, {
      method: 'PUT',
      reqPath: `/frames/${frameId}/return`,
      headers: {
        host: issuerHost,
        'content-type': 'application/json',
        ...signHttpRequest({ method: 'PUT', url: `${issuer}/frames/${frameId}/return`, headers: { 'content-type': 'application/json' }, body: returnBody, privateKey: agentKey.privateKey, accessToken, created: clock, nonce: 'n-acc-ret' })
      },
      body: returnBody
    });
    assert.equal(putReturn.status, 200);
    assert.deepEqual(putReturn.body.return, { summary: 'draft prepared' });

    // 5b. Explicit POST .../aauth-grant + POST .../aauth-access exchange and Signature-Key(aa-access+jwt)
    const explicitExchange = await httpsRequest(srv.port, {
      method: 'POST',
      reqPath: `/frames/${frameId}/continuations/k0/aauth-access`,
      headers: {
        host: issuerHost,
        ...signHttpRequest({ method: 'POST', url: `${issuer}/frames/${frameId}/continuations/k0/aauth-access`, privateKey: agentKey.privateKey, agentToken, created: clock, nonce: 'n-exchange-1' })
      }
    });
    assert.equal(explicitExchange.status, 200);
    const exchangedToken = explicitExchange.headers['aauth-access'];
    assert.ok(exchangedToken);
    const sigKeyAccess = await httpsRequest(srv.port, {
      reqPath: `/frames/${frameId}/facts`,
      headers: {
        host: issuerHost,
        ...signHttpRequest({ method: 'GET', url: `${issuer}/frames/${frameId}/facts`, privateKey: agentKey.privateKey, agentToken: exchangedToken, created: clock, nonce: 'n-sigkey-acc' })
      }
    });
    assert.equal(sigKeyAccess.status, 200);

    // 6. Security negatives: possession alone NEVER suffices; wrong key, uncovered header, wrong scope, wrong host, expiry all fail closed
    const bareTokenOnly = await httpsRequest(srv.port, {
      reqPath: `/frames/${frameId}`,
      headers: { host: issuerHost, 'aauth-access': accessToken }
    });
    assert.equal(bareTokenOnly.status, 401);
    assert.match(bareTokenOnly.headers['signature-error'], /^error=invalid_input/);

    const stolenKeySigned = await httpsRequest(srv.port, {
      reqPath: `/frames/${frameId}`,
      headers: {
        host: issuerHost,
        ...signHttpRequest({ method: 'GET', url: `${issuer}/frames/${frameId}`, privateKey: otherKey.privateKey, accessToken, created: clock, nonce: 'n-stolen' })
      }
    });
    assert.equal(stolenKeySigned.status, 401);
    assert.equal(stolenKeySigned.headers['signature-error'], 'error=invalid_signature');

    // Missing scope (`pod:write` was NOT granted) -> 403
    const writePod = await httpsRequest(srv.port, {
      method: 'PUT',
      reqPath: podPath,
      headers: {
        host: issuerHost,
        'content-type': 'text/markdown',
        ...signHttpRequest({ method: 'PUT', url: `${issuer}${podPath}`, headers: { 'content-type': 'text/markdown' }, body: '# tampered', privateKey: agentKey.privateKey, accessToken, created: clock, nonce: 'n-acc-pod-w' })
      },
      body: '# tampered'
    });
    assert.equal(writePod.status, 403);

    // Replay of identical captured AAuth-Access + Signature pair fails closed even when nonce is omitted
    const noNonceAccessHeaders = signHttpRequest({
      method: 'GET',
      url: `${issuer}/frames/${frameId}`,
      privateKey: agentKey.privateKey,
      accessToken,
      created: clock,
      includeNonce: false
    });
    const firstNoNonce = await httpsRequest(srv.port, {
      reqPath: `/frames/${frameId}`,
      headers: { host: issuerHost, ...noNonceAccessHeaders }
    });
    assert.equal(firstNoNonce.status, 200);
    const replayedNoNonce = await httpsRequest(srv.port, {
      reqPath: `/frames/${frameId}`,
      headers: { host: issuerHost, ...noNonceAccessHeaders }
    });
    assert.equal(replayedNoNonce.status, 401);
    assert.equal(replayedNoNonce.headers['signature-error'], 'error=invalid_signature');

    // Cross-resource @authority replay -> 401 invalid_signature
    const badHost = await httpsRequest(srv.port, {
      reqPath: `/frames/${frameId}`,
      headers: {
        host: 'other.example',
        ...signHttpRequest({ method: 'GET', url: `https://other.example/frames/${frameId}`, privateKey: agentKey.privateKey, accessToken, created: clock, nonce: 'n-acc-host' })
      }
    });
    assert.equal(badHost.status, 401);
    assert.equal(badHost.headers['signature-error'], 'error=invalid_signature');

    // Expired AAuth-Access -> 401 expired_jwt
    clock += 700;
    const expiredAcc = await httpsRequest(srv.port, {
      reqPath: `/frames/${frameId}`,
      headers: {
        host: issuerHost,
        ...signHttpRequest({ method: 'GET', url: `${issuer}/frames/${frameId}`, privateKey: agentKey.privateKey, accessToken, created: clock, nonce: 'n-acc-exp' })
      }
    });
    assert.equal(expiredAcc.status, 401);
    assert.equal(expiredAcc.headers['signature-error'], 'error=expired_jwt');
  } finally {
    await enroll.close();
    await srv.close();
  }
});
