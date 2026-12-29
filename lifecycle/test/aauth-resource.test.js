// AAUTH-11 (localAssetStorageStack#68): Resource role on the lifecycle API —
// RFC 9421 + Signature-Key (jwt) verification, 401 Signature-Error &
// AAuth-Requirement challenges, and /.well-known/aauth-resource.json metadata.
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
  DEFAULT_AGENT_DOMAIN,
  agentProvider,
  createPopJwt
} from '../src/aauth-provider.js';
import {
  AAuthResourceError,
  DEFAULT_SIGNATURE_WINDOW_SECONDS,
  aauthResource,
  computeContentDigest,
  formatAAuthRequirement,
  formatSignatureError,
  parseSignatureKey,
  signHttpRequest,
  verifyHttpSignature
} from '../src/aauth-resource.js';
import { createAauthEnrollServer, createApp, Store } from '../src/app.js';
import { installProfileDispatcher } from '../src/client-tls.js';
import { sign, thumbprint } from '../src/jose.js';

const TOKENS = {
  admin: 'a'.repeat(40),
  registrar: 'r'.repeat(40),
  engine: 'e'.repeat(40),
  'aauth-policy': 'p'.repeat(40)
};

// RFC 8037 test vector key used by the vendored aauth-go-v0.3.0 community suite
const RFC8037_PRIV = crypto.createPrivateKey({
  key: {
    kty: 'OKP',
    crv: 'Ed25519',
    x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
    d: 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A'
  },
  format: 'jwk'
});
const RFC8037_PUB_JWK = {
  kty: 'OKP',
  crv: 'Ed25519',
  x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
  kid: 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k',
  alg: 'Ed25519',
  use: 'sig'
};

// Temporary lane CA + lifecycle server cert + URI-bound agent client cert (HTTPS TLS 1.3 only)
const pkiDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aauth-res-pki-'));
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
const agentClientCert = signLeaf(lane.caKey, lane.caCert, 'ifrs-steward', 'ifrs-steward', `URI:${agentSub}`);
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
    host: `127.0.0.1:${port}`,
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
        const text = Buffer.concat(chunks).toString('utf8');
        let parsed = null;
        try { parsed = text ? JSON.parse(text) : null; } catch { parsed = text; }
        resolve({ status: res.statusCode, headers: res.headers, body: parsed });
      });
    });
    req.on('error', reject);
    if (buf) req.end(buf);
    else req.end();
  });
}

test('AAUTH-11: RFC 9421, Content-Digest, Signature-Key, Signature-Error, and AAuth-Requirement match community vectors', () => {
  const jwt = 'eyJhbGciOiJFZDI1NTE5In0.e30.c2ln';

  // Exact byte-for-byte parity with aauth-go-v0.3.0 GET & POST vectors
  const getSigned = signHttpRequest({
    method: 'GET',
    url: 'https://resource.example/api/documents',
    privateKey: RFC8037_PRIV,
    agentToken: jwt,
    created: 1791275958,
    includeNonce: false,
    includeAlg: false
  });
  assert.equal(
    getSigned['Signature-Input'],
    'sig=("@method" "@authority" "@path" "signature-key");created=1791275958'
  );
  assert.equal(
    getSigned.Signature,
    'sig=:CM3sVqR9XUQWmhOyG14A3/mhmxb3Dc3MmemFxSqDhP29hcT+Him1BYsyVQzd+di7mvQckrJpOVw8XTQsGIbOBg==:'
  );
  verifyHttpSignature({
    method: 'GET',
    url: 'https://resource.example/api/documents',
    headers: getSigned,
    publicJwk: RFC8037_PUB_JWK,
    now: 1791275958 + 59,
    windowSeconds: DEFAULT_SIGNATURE_WINDOW_SECONDS
  });

  const body = '{"resource_token":"x"}';
  const postSigned = signHttpRequest({
    method: 'POST',
    url: 'https://ps.example/token',
    headers: { 'Content-Type': 'application/json' },
    body,
    privateKey: RFC8037_PRIV,
    agentToken: jwt,
    created: 1791275958,
    includeNonce: false,
    includeAlg: false
  });
  assert.equal(postSigned['Content-Digest'], 'sha-256=:ybC6GsvdO/cjY2Rd5x9Ud8/pb3tqRjxfwwUqf9W21uA=:');
  assert.equal(
    postSigned['Signature-Input'],
    'sig=("@method" "@authority" "@path" "signature-key" "content-digest" "content-type");created=1791275958'
  );
  assert.equal(
    postSigned.Signature,
    'sig=:oPHeGWaHZ27TbxAFMUwoSUlbOVav6NoZP3RLAvOMpXmhNmamenWRYrSNV1wXfgAIMsyS6Pw2fN+loiRH1RXpBA==:'
  );

  // Signature-Error & AAuth-Requirement canonical formatting
  assert.equal(formatSignatureError('invalid_signature'), 'error=invalid_signature');
  assert.equal(
    formatSignatureError('invalid_input', ['@method', '@authority', '@path', 'signature-key', 'content-digest']),
    'error=invalid_input, required_input=("@method" "@authority" "@path" "signature-key" "content-digest")'
  );
  assert.equal(formatAAuthRequirement('agent-token'), 'requirement=agent-token');
  assert.equal(
    formatAAuthRequirement('interaction', { url: 'https://ps.example/interaction', code: 'A1B2-C3D4' }),
    'requirement=interaction; url="https://ps.example/interaction"; code="A1B2-C3D4"'
  );

  // Signature-Key scheme checks
  assert.equal(parseSignatureKey(`sig=jwt;jwt="${jwt}"`).params.jwt, jwt);
  assert.throws(
    () => parseSignatureKey('sig=hwk;kty="OKP";crv="Ed25519";x="11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"'),
    (err) => err instanceof AAuthResourceError && err.code === 'unsupported_scheme'
  );
  assert.throws(
    () => parseSignatureKey('sig=jwt'),
    (err) => err instanceof AAuthResourceError && err.code === 'invalid_signature'
  );
  assert.equal(computeContentDigest(body), postSigned['Content-Digest']);
});

test('AAUTH-11: lifecycle HTTPS serves /.well-known/aauth-resource.json, verifies signed agent calls, and challenges 401 fail-closed', async () => {
  let clock = 1_800_000_000;
  const issuer = 'https://localhost:19460';
  const issuerHost = 'localhost:19460';
  const aliasHost = 'lifecycle:8443';
  const aauth = agentProvider({ issuer, overlapSeconds: 3600, now: () => clock });
  const aauthRes = aauthResource({ aauthProvider: aauth, acceptedAuthorities: [aliasHost], now: () => clock });
  const store = new Store();
  store.d.frames['frm-1'] = {
    frameId: 'frm-1',
    status: 'open',
    current: 'k0',
    documents: [{ assetId: 'asset-1', uri: 'https://css.local/doc', revision: 'r1', sha256: 'abc', etag: '"e1"' }],
    upstreamRefs: [],
    continuations: [{ continuationId: 'k0', generation: 1, status: 'resumed', scopes: ['frame:read', 'pod:read'] }],
    observed: {}
  };
  const app = createApp({ tokens: TOKENS, store, aauth, aauthRes, tls: TLS });
  const enrollApp = createAauthEnrollServer({ aauth, tls: MTLS });
  const srv = await listenHttps(app);
  const enroll = await listenHttps(enrollApp);

  const agentKey = makeAgentKeypair();
  const cloneKey = makeAgentKeypair();
  const rogueApKey = makeAgentKeypair();

  try {
    // 1. /.well-known/aauth-resource.json carries draft-00 names + suite extras and dynamic window
    const metaRes = await httpsRequest(srv.port, { reqPath: '/.well-known/aauth-resource.json' });
    assert.equal(metaRes.status, 200);
    assert.deepEqual(metaRes.body, {
      issuer,
      jwks_uri: `${issuer}/.well-known/aauth-jwks.json`,
      access_mode: 'agent-token',
      signature_window: 60,
      additional_signature_components: ['content-type', 'content-digest'],
      resource: issuer,
      signing_algorithms_supported: ['Ed25519'],
      signature_schemes_supported: ['jwt']
    });

    // 2. Unsigned call to protected route is refused 401 with Signature-Error + AAuth-Requirement
    const unsigned = await httpsRequest(srv.port, { reqPath: '/whoami' });
    assert.equal(unsigned.status, 401);
    assert.equal(unsigned.headers['aauth-requirement'], 'requirement=agent-token');
    assert.match(unsigned.headers['signature-error'], /^error=invalid_input, required_input=/);
    assert.equal(unsigned.headers['accept-signature-scheme'], 'jwt');
    assert.equal(unsigned.headers['accept-signature-alg'], 'Ed25519');

    // 3. Enroll agent over strict mTLS and call GET /whoami with RFC 9421 + Signature-Key (jwt)
    const enrolled = await httpsRequest(enroll.port, {
      method: 'POST',
      reqPath: '/aauth/token',
      clientCert: agentClientCert,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        agent: agentSub,
        jwk: agentKey.publicJwk,
        pop: createPopJwt({ sub: agentSub, aud: issuer, privateKey: agentKey.privateKey, publicJwk: agentKey.publicJwk, iat: clock }),
        ttlSeconds: 1800
      })
    });
    assert.equal(enrolled.status, 200);
    const agentToken = enrolled.body.token;

    const whoamiUrl = `${issuer}/whoami`;
    const signedGet = signHttpRequest({
      method: 'GET',
      url: whoamiUrl,
      privateKey: agentKey.privateKey,
      agentToken,
      created: clock,
      nonce: 'nonce-1'
    });
    const okWhoami = await httpsRequest(srv.port, { reqPath: '/whoami', headers: { host: issuerHost, ...signedGet } });
    assert.equal(okWhoami.status, 200);
    assert.equal(okWhoami.body.kind, 'agent');
    assert.equal(okWhoami.body.auth, 'aauth');
    assert.equal(okWhoami.body.sub, agentSub);
    assert.equal(okWhoami.body.iss, issuer);
    assert.equal(okWhoami.body.cnf_kid, agentKey.publicJwk.kid);

    // 3b. Configured lane alias authority (lifecycle:8443) verifies 200
    const aliasSignedGet = signHttpRequest({
      method: 'GET',
      url: `https://${aliasHost}/whoami`,
      privateKey: agentKey.privateKey,
      agentToken,
      created: clock,
      nonce: 'nonce-alias-1'
    });
    const aliasWhoami = await httpsRequest(srv.port, { reqPath: '/whoami', headers: { host: aliasHost, ...aliasSignedGet } });
    assert.equal(aliasWhoami.status, 200);
    assert.equal(aliasWhoami.body.sub, agentSub);

    // 3c. Cross-resource replay (signed for another Host/authority) is refused 401 invalid_signature
    const otherHostSigned = signHttpRequest({
      method: 'GET',
      url: 'https://other.example/whoami',
      privateKey: agentKey.privateKey,
      agentToken,
      created: clock,
      nonce: 'nonce-other-host'
    });
    const otherHostRes = await httpsRequest(srv.port, { reqPath: '/whoami', headers: { host: 'other.example', ...otherHostSigned } });
    assert.equal(otherHostRes.status, 401);
    assert.equal(otherHostRes.headers['signature-error'], 'error=invalid_signature');
    assert.equal(otherHostRes.headers['aauth-requirement'], 'requirement=agent-token');

    // 3d. Verified AAuth agent without a frame capability gets 403 (never 500) on frame & pod routes
    const frameSigned = signHttpRequest({
      method: 'GET',
      url: `${issuer}/frames/frm-1`,
      privateKey: agentKey.privateKey,
      agentToken,
      created: clock,
      nonce: 'nonce-frame-403'
    });
    const frameRes = await httpsRequest(srv.port, { reqPath: '/frames/frm-1', headers: { host: issuerHost, ...frameSigned } });
    assert.equal(frameRes.status, 403);

    const podSigned = signHttpRequest({
      method: 'GET',
      url: `${issuer}/pod?url=https%3A%2F%2Fcss.local%2Fdoc`,
      privateKey: agentKey.privateKey,
      agentToken,
      created: clock,
      nonce: 'nonce-pod-403'
    });
    const podRes = await httpsRequest(srv.port, { reqPath: '/pod?url=https%3A%2F%2Fcss.local%2Fdoc', headers: { host: issuerHost, ...podSigned } });
    assert.equal(podRes.status, 403);

    // 4. Replaying the exact same nonce fails closed with 401 Signature-Error
    const replayed = await httpsRequest(srv.port, { reqPath: '/whoami', headers: { host: issuerHost, ...signedGet } });
    assert.equal(replayed.status, 401);
    assert.equal(replayed.headers['signature-error'], 'error=invalid_signature');
    assert.equal(replayed.headers['aauth-requirement'], 'requirement=agent-token');

    // 5. Depth-1 clone sub-agent token verifies and reports parent_agent
    const cloneSub = `aauth:ifrs-steward+clone-01@${DEFAULT_AGENT_DOMAIN}`;
    const cloneEnrolled = await httpsRequest(enroll.port, {
      method: 'POST',
      reqPath: '/aauth/token',
      clientCert: agentClientCert,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        agent: cloneSub,
        jwk: cloneKey.publicJwk,
        pop: createPopJwt({ sub: cloneSub, aud: issuer, privateKey: cloneKey.privateKey, publicJwk: cloneKey.publicJwk, iat: clock }),
        parentToken: agentToken
      })
    });
    assert.equal(cloneEnrolled.status, 200);
    const signedCloneGet = signHttpRequest({
      method: 'GET',
      url: whoamiUrl,
      privateKey: cloneKey.privateKey,
      agentToken: cloneEnrolled.body.token,
      created: clock,
      nonce: 'nonce-clone-1'
    });
    const cloneWhoami = await httpsRequest(srv.port, { reqPath: '/whoami', headers: { host: issuerHost, ...signedCloneGet } });
    assert.equal(cloneWhoami.status, 200);
    assert.equal(cloneWhoami.body.sub, cloneSub);
    assert.equal(cloneWhoami.body.parent_agent, agentSub);

    // 6. AP key rotation overlap: token minted under retired key still verifies 200
    aauth.rotate();
    const afterRotateHeaders = signHttpRequest({
      method: 'GET',
      url: whoamiUrl,
      privateKey: agentKey.privateKey,
      agentToken,
      created: clock,
      nonce: 'nonce-after-rotate'
    });
    const afterRotate = await httpsRequest(srv.port, { reqPath: '/whoami', headers: { host: issuerHost, ...afterRotateHeaders } });
    assert.equal(afterRotate.status, 200);

    // 7. Tampered body fails Content-Digest check with 401 invalid_signature
    const postBody = JSON.stringify({ hello: 'world' });
    const signedPost = signHttpRequest({
      method: 'POST',
      url: `${issuer}/assets`,
      headers: { 'content-type': 'application/json' },
      body: postBody,
      privateKey: agentKey.privateKey,
      agentToken,
      created: clock,
      nonce: 'nonce-post-1'
    });
    const tamperedPost = await httpsRequest(srv.port, {
      method: 'POST',
      reqPath: '/assets',
      headers: { host: issuerHost, 'content-type': 'application/json', ...signedPost },
      body: JSON.stringify({ hello: 'tampered' })
    });
    assert.equal(tamperedPost.status, 401);
    assert.equal(tamperedPost.headers['signature-error'], 'error=invalid_signature');

    // 8. Future created (> 60 s) -> 401 clock_skew
    const futureHeaders = signHttpRequest({
      method: 'GET',
      url: whoamiUrl,
      privateKey: agentKey.privateKey,
      agentToken,
      created: clock + 65,
      nonce: 'nonce-future'
    });
    const futureRes = await httpsRequest(srv.port, { reqPath: '/whoami', headers: { host: issuerHost, ...futureHeaders } });
    assert.equal(futureRes.status, 401);
    assert.equal(futureRes.headers['signature-error'], 'error=clock_skew');

    // 9. Dynamic config via PUT /aauth/verification-policy (AAUTH_PROFILE §5.5):
    //    narrow `aauth-policy` role and `admin` allowed; `aauth-policy` cannot reach /roles or /assets;
    //    enforces [1, 3600] bounds (400 keeps current policy); updates resource metadata immediately.
    const nonAdminPolicy = await httpsRequest(srv.port, {
      method: 'PUT',
      reqPath: '/aauth/verification-policy',
      headers: { authorization: `Bearer ${TOKENS.registrar}`, 'content-type': 'application/json' },
      body: JSON.stringify({ signatureWindowSeconds: 120 })
    });
    assert.equal(nonAdminPolicy.status, 403);

    const policyRoleNoRoles = await httpsRequest(srv.port, {
      reqPath: '/roles',
      headers: { authorization: `Bearer ${TOKENS['aauth-policy']}` }
    });
    assert.equal(policyRoleNoRoles.status, 403);

    const policyRoleNoAssets = await httpsRequest(srv.port, {
      method: 'POST',
      reqPath: '/assets',
      headers: { authorization: `Bearer ${TOKENS['aauth-policy']}`, 'content-type': 'application/json' },
      body: JSON.stringify({ id: 'a1' })
    });
    assert.equal(policyRoleNoAssets.status, 403);

    const outOfBoundsPolicy = await httpsRequest(srv.port, {
      method: 'PUT',
      reqPath: '/aauth/verification-policy',
      headers: { authorization: `Bearer ${TOKENS['aauth-policy']}`, 'content-type': 'application/json' },
      body: JSON.stringify({ signatureWindowSeconds: 3601 })
    });
    assert.equal(outOfBoundsPolicy.status, 400);
    assert.equal(aauthRes.getConfig().signatureWindowSeconds, 60);

    const putPolicy = await httpsRequest(srv.port, {
      method: 'PUT',
      reqPath: '/aauth/verification-policy',
      headers: { authorization: `Bearer ${TOKENS['aauth-policy']}`, 'content-type': 'application/json' },
      body: JSON.stringify({ signatureWindowSeconds: 120, requireNonce: true, requireAlg: true })
    });
    assert.equal(putPolicy.status, 200);
    assert.deepEqual(putPolicy.body, { signatureWindowSeconds: 120, requireNonce: true, requireAlg: true });
    const getPolicy = await httpsRequest(srv.port, {
      method: 'GET',
      reqPath: '/aauth/verification-policy',
      headers: { authorization: `Bearer ${TOKENS['aauth-policy']}` }
    });
    assert.equal(getPolicy.status, 200);
    assert.deepEqual(getPolicy.body, { signatureWindowSeconds: 120, requireNonce: true, requireAlg: true });
    const adminGetPolicy = await httpsRequest(srv.port, {
      method: 'GET',
      reqPath: '/aauth/verification-policy',
      headers: { authorization: `Bearer ${TOKENS.admin}` }
    });
    assert.equal(adminGetPolicy.status, 200);
    const metaAfter = await httpsRequest(srv.port, { reqPath: '/.well-known/aauth-resource.json' });
    assert.equal(metaAfter.body.signature_window, 120);

    const noNonceHeaders = signHttpRequest({
      method: 'GET',
      url: whoamiUrl,
      privateKey: agentKey.privateKey,
      agentToken,
      created: clock,
      includeNonce: false,
      includeAlg: true
    });
    const noNonceRes = await httpsRequest(srv.port, { reqPath: '/whoami', headers: { host: issuerHost, ...noNonceHeaders } });
    assert.equal(noNonceRes.status, 401);
    assert.equal(noNonceRes.headers['signature-error'], 'error=invalid_input');

    const noAlgHeaders = signHttpRequest({
      method: 'GET',
      url: whoamiUrl,
      privateKey: agentKey.privateKey,
      agentToken,
      created: clock,
      includeNonce: true,
      nonce: 'nonce-no-alg',
      includeAlg: false
    });
    const noAlgRes = await httpsRequest(srv.port, { reqPath: '/whoami', headers: { host: issuerHost, ...noAlgHeaders } });
    assert.equal(noAlgRes.status, 401);
    assert.equal(noAlgRes.headers['signature-error'], 'error=unsupported_algorithm');

    // 10. Untrusted issuer -> 401 issuer_mismatch; expired aa-agent+jwt -> 401 expired_jwt
    const untrustedTok = sign(
      { alg: 'Ed25519', typ: 'aa-agent+jwt', kid: rogueApKey.publicJwk.kid },
      { iss: 'https://rogue.example', sub: agentSub, cnf: { jwk: agentKey.publicJwk }, jti: 'j1', iat: clock, exp: clock + 600 },
      rogueApKey.privateKey
    );
    const untrustedRes = await httpsRequest(srv.port, {
      reqPath: '/whoami',
      headers: { host: issuerHost, ...signHttpRequest({ method: 'GET', url: whoamiUrl, privateKey: agentKey.privateKey, agentToken: untrustedTok, created: clock, nonce: 'n-untrusted' }) }
    });
    assert.equal(untrustedRes.status, 401);
    assert.equal(untrustedRes.headers['signature-error'], 'error=issuer_mismatch');

    clock += 2000; // past agentToken exp (1800s)
    const expiredRes = await httpsRequest(srv.port, {
      reqPath: '/whoami',
      headers: { host: issuerHost, ...signHttpRequest({ method: 'GET', url: whoamiUrl, privateKey: agentKey.privateKey, agentToken, created: clock, nonce: 'n-expired' }) }
    });
    assert.equal(expiredRes.status, 401);
    assert.equal(expiredRes.headers['signature-error'], 'error=expired_jwt');
  } finally {
    await enroll.close();
    await srv.close();
  }
});

test('AAUTH-11: /.well-known/aauth-resource.json returns 503 when issuer is unconfigured', async () => {
  const app = createApp({ tokens: TOKENS, store: new Store(), aauth: agentProvider(), tls: TLS });
  const srv = await listenHttps(app);
  try {
    const res = await httpsRequest(srv.port, { reqPath: '/.well-known/aauth-resource.json' });
    assert.equal(res.status, 503);
  } finally {
    await srv.close();
  }
});
