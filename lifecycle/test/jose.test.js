// AAUTH-04 (localAssetStorageStack#64): JOSE hygiene unit tests.
// Covers fully-specified `Ed25519` alg (rejecting polymorphic `EdDSA`),
// mandatory `alg` on every suite JWK, and fail-closed rejection of `none`,
// `HS*`, private JWK material, and `kty`–`crv`–`alg` mismatches.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { capabilityIssuer, isCapability } from '../src/identity.js';
import { receiptSigner, verifyDocument, verifyReceipt } from '../src/integrity.js';
import { JoseError, b64u, decode, dpopKey, sign, thumbprint, validatePublicJwk, verify } from '../src/jose.js';

const rawJwt = (header, payload, sigBytes = Buffer.alloc(64, 1)) =>
  `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}.${b64u(sigBytes)}`;

test('capabilityIssuer emits fully-specified Ed25519 alg and JWK metadata', () => {
  const issuer = capabilityIssuer();
  assert.equal(issuer.jwk.kty, 'OKP');
  assert.equal(issuer.jwk.crv, 'Ed25519');
  assert.equal(issuer.jwk.alg, 'Ed25519');
  assert.equal(issuer.jwk.use, 'sig');
  assert.equal(issuer.jwk.kid, thumbprint(issuer.jwk));
  assert.equal(issuer.jwk.d, undefined);

  const tok = issuer.issue({ frameId: 'f-1', continuationId: 'k-1', scopes: ['frame.read'] });
  const { header, payload } = decode(tok);
  assert.equal(header.alg, 'Ed25519');
  assert.equal(header.typ, 'JWT');
  assert.equal(header.kid, issuer.jwk.kid);
  assert.equal(isCapability(tok), true);

  const checked = issuer.check(tok);
  assert.equal(checked.frm, 'f-1');
  assert.equal(checked.knt, 'k-1');
  assert.equal(payload.sub, 'lifecycle-agent');
});

test('receiptSigner and dpopKey emit explicit alg on every public JWK', () => {
  const rs = receiptSigner();
  assert.equal(rs.jwks.keys.length, 1);
  assert.equal(rs.jwks.keys[0].alg, 'Ed25519');
  assert.equal(rs.jwks.keys[0].use, 'sig');

  const receipt = rs.sign({ action: 'test', at: '2026-12-28T00:00:00Z' });
  assert.equal(verifyReceipt(receipt, rs.jwks), true);
  // Missing alg or polymorphic EdDSA on JWK fails closed in verifyReceipt/verifyDocument
  const noAlgJwks = { keys: [{ ...rs.jwks.keys[0], alg: undefined }] };
  const eddsaJwks = { keys: [{ ...rs.jwks.keys[0], alg: 'EdDSA' }] };
  assert.equal(verifyReceipt(receipt, noAlgJwks), false);
  assert.equal(verifyReceipt(receipt, eddsaJwks), false);

  const doc = rs.signDocument({ id: 'doc-1' });
  assert.equal(verifyDocument(doc, rs.jwks), true);
  assert.equal(verifyDocument(doc, noAlgJwks), false);
  assert.equal(verifyDocument(doc, eddsaJwks), false);

  const dk = dpopKey();
  assert.equal(dk.jwk.alg, 'ES256');
  assert.equal(dk.jwk.use, 'sig');
});

test('sign and verify reject alg=none, HS*, and polymorphic EdDSA', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const pubJwk = { ...publicKey.export({ format: 'jwk' }), alg: 'Ed25519', use: 'sig' };
  const payload = { sub: 'agent', iat: 1, exp: 9999999999 };

  // Signing refuses unsupported/polymorphic algorithms
  for (const badAlg of ['none', 'None', 'HS256', 'HS384', 'HS512', 'EdDSA', 'Ed448', '', undefined]) {
    assert.throws(() => sign({ alg: badAlg, typ: 'JWT' }, payload, privateKey), JoseError, `sign ${String(badAlg)}`);
  }

  // Real Ed25519 signature wrapped in polymorphic EdDSA header MUST be rejected
  const eddsaInput = `${b64u(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' }))}.${b64u(JSON.stringify(payload))}`;
  const eddsaSig = b64u(crypto.sign(null, Buffer.from(eddsaInput), privateKey));
  const eddsaTok = `${eddsaInput}.${eddsaSig}`;
  assert.equal(isCapability(eddsaTok), false);
  assert.throws(() => verify(eddsaTok, pubJwk), /EdDSA.*not accepted/);

  // alg=none (unsigned and signed) MUST be rejected
  const noneUnsigned = `${b64u(JSON.stringify({ alg: 'none', typ: 'JWT' }))}.${b64u(JSON.stringify(payload))}.`;
  const noneSigned = rawJwt({ alg: 'none', typ: 'JWT' }, payload);
  assert.throws(() => verify(noneUnsigned, pubJwk), JoseError);
  assert.throws(() => verify(noneSigned, pubJwk), /none.*not accepted/);

  // Symmetric HS* algorithm confusion (HMAC using public key bytes as secret) MUST be rejected
  const rawPub = Buffer.from(pubJwk.x, 'base64url');
  for (const [hsAlg, hash] of [['HS256', 'sha256'], ['HS384', 'sha384'], ['HS512', 'sha512']]) {
    const hsInput = `${b64u(JSON.stringify({ alg: hsAlg, typ: 'JWT' }))}.${b64u(JSON.stringify(payload))}`;
    const mac = crypto.createHmac(hash, rawPub).update(hsInput).digest();
    const hsTok = `${hsInput}.${b64u(mac)}`;
    assert.throws(() => verify(hsTok, pubJwk), new RegExp(`${hsAlg}.*not accepted`));
  }

  // Missing alg in header MUST be rejected
  assert.throws(() => verify(rawJwt({ typ: 'JWT' }, payload), pubJwk), /undefined.*not accepted/);
});

test('validatePublicJwk and verify reject missing alg, private fields, and kty-crv mismatches', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const pubRaw = publicKey.export({ format: 'jwk' });
  const privRaw = privateKey.export({ format: 'jwk' });
  const goodJwk = { ...pubRaw, alg: 'Ed25519', use: 'sig' };
  const goodTok = sign({ alg: 'Ed25519', typ: 'JWT' }, { sub: 'a' }, privateKey);

  // Positive case
  assert.equal(verify(goodTok, goodJwk).payload.sub, 'a');

  // Missing alg on JWK rejected by default
  assert.throws(() => validatePublicJwk(pubRaw), /missing required alg/);
  assert.throws(() => verify(goodTok, pubRaw), /missing required alg/);

  // Private key field `d` rejected
  assert.throws(() => validatePublicJwk({ ...privRaw, alg: 'Ed25519' }), /private key material/);
  assert.throws(() => verify(goodTok, { ...privRaw, alg: 'Ed25519' }), /private key material/);

  // Symmetric / polymorphic / mismatched JWK alg rejected
  for (const badJwkAlg of ['none', 'HS256', 'EdDSA', 'ES256', 'RS256']) {
    assert.throws(() => verify(goodTok, { ...pubRaw, alg: badJwkAlg }), JoseError, `jwk.alg=${badJwkAlg}`);
  }

  // kty–crv mismatches rejected
  const ecPub = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' });
  const x25519Pub = crypto.generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' });
  const ed448Pub = crypto.generateKeyPairSync('ed448').publicKey.export({ format: 'jwk' });

  assert.throws(() => validatePublicJwk({ ...ecPub, alg: 'Ed25519' }), /kty/);
  assert.throws(() => validatePublicJwk({ kty: 'EC', crv: 'Ed25519', x: pubRaw.x, alg: 'Ed25519' }), /kty/);
  assert.throws(() => validatePublicJwk({ ...x25519Pub, alg: 'Ed25519' }), /crv/);
  assert.throws(() => validatePublicJwk({ ...ed448Pub, alg: 'Ed25519' }), /crv/);
  assert.throws(() => validatePublicJwk({ kty: 'OKP', crv: 'P-256', x: pubRaw.x, alg: 'ES256' }), /kty/);
  assert.throws(() => validatePublicJwk({ ...ecPub, alg: 'ES384' }), /crv/);
  assert.throws(() => validatePublicJwk({ kty: 'OKP', crv: 'Ed25519', x: b64u(Buffer.alloc(16, 7)), alg: 'Ed25519' }), /32 bytes/);

  // Non-canonical base64url and truncated signature rejected
  const [h, p, s] = goodTok.split('.');
  assert.throws(() => verify(`${h}.${p}.${s}=`, goodJwk), JoseError);
  assert.throws(() => verify(`${h}.${p}.${b64u(Buffer.alloc(32, 0))}`, goodJwk), /bad signature length/);
});
