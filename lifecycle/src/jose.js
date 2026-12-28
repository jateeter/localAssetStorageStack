// Minimal JOSE on node:crypto: compact JWS sign/verify, RFC 7638 thumbprints and
// DPoP proofs (RFC 9449). Enough for Solid-OIDC and AAuth JOSE hygiene (AAUTH-04)
// without a dependency; the lifecycle service has none.
import crypto from 'node:crypto';

export const b64u = (buf) => Buffer.from(buf).toString('base64url');
export const fromB64u = (s) => Buffer.from(s, 'base64url');

const B64U_RE = /^[A-Za-z0-9_-]+$/;
const PRIVATE_JWK_FIELDS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'k'];

const decodeB64uStrict = (s, label = 'base64url') => {
  if (typeof s !== 'string' || !s || !B64U_RE.test(s)) throw new JoseError(`malformed ${label}`);
  const buf = fromB64u(s);
  if (b64u(buf) !== s) throw new JoseError(`non-canonical ${label}`);
  return buf;
};

const json = (s) => {
  const parsed = JSON.parse(decodeB64uStrict(s, 'JWT segment').toString('utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new JoseError('malformed JWT object');
  }
  return parsed;
};

// Fully-specified algorithms only (RFC 9864 / AAuth draft 00): Ed25519, never polymorphic EdDSA,
// never `none`, never symmetric `HS*`.
const ALGS = Object.freeze({
  ES256:   { hash: 'sha256', opts: { dsaEncoding: 'ieee-p1363' }, kty: 'EC',  crv: 'P-256' },
  ES384:   { hash: 'sha384', opts: { dsaEncoding: 'ieee-p1363' }, kty: 'EC',  crv: 'P-384' },
  RS256:   { hash: 'sha256', opts: {},                            kty: 'RSA', crv: null },
  PS256:   { hash: 'sha256', opts: { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }, kty: 'RSA', crv: null },
  Ed25519: { hash: null,     opts: {},                            kty: 'OKP', crv: 'Ed25519', sigLen: 64 }
});

export class JoseError extends Error {}

export function decode(token) {
  const parts = typeof token === 'string' ? token.split('.') : [];
  if (parts.length !== 3 || parts.some((p) => !p)) throw new JoseError('malformed JWT');
  try {
    return {
      header: json(parts[0]),
      payload: json(parts[1]),
      signature: decodeB64uStrict(parts[2], 'JWT signature'),
      input: `${parts[0]}.${parts[1]}`
    };
  } catch (e) {
    throw e instanceof JoseError ? e : new JoseError('malformed JWT');
  }
}

// Validates a public JWK fail-closed: rejects private key fields, missing/unsupported `alg`
// (when `requireAlg` is true), `alg` mismatch against `expectedAlg`, and any `kty`–`crv` mismatch.
export function validatePublicJwk(jwk, { expectedAlg = null, requireAlg = true } = {}) {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) throw new JoseError('not a public JWK');
  for (const field of PRIVATE_JWK_FIELDS) {
    if (jwk[field] !== undefined) throw new JoseError('private key material not permitted in public JWK');
  }
  const jwkAlg = jwk.alg;
  if (requireAlg && (typeof jwkAlg !== 'string' || !jwkAlg)) {
    throw new JoseError('JWK missing required alg');
  }
  if (jwkAlg !== undefined) {
    if (typeof jwkAlg !== 'string' || !Object.hasOwn(ALGS, jwkAlg)) {
      throw new JoseError(`JWK algorithm ${String(jwkAlg)} not accepted`);
    }
    if (expectedAlg !== null && jwkAlg !== expectedAlg) {
      throw new JoseError(`JWK alg ${jwkAlg} does not match expected ${expectedAlg}`);
    }
  }
  const effectiveAlg = expectedAlg ?? jwkAlg;
  if (effectiveAlg !== null && effectiveAlg !== undefined) {
    if (!Object.hasOwn(ALGS, effectiveAlg)) throw new JoseError(`algorithm ${String(effectiveAlg)} not accepted`);
    const spec = ALGS[effectiveAlg];
    if (jwk.kty !== spec.kty) {
      throw new JoseError(`JWK kty ${String(jwk.kty)} does not match ${effectiveAlg} (expected ${spec.kty})`);
    }
    if (spec.crv !== null) {
      if (jwk.crv !== spec.crv) {
        throw new JoseError(`JWK crv ${String(jwk.crv)} does not match ${effectiveAlg} (expected ${spec.crv})`);
      }
    } else if (jwk.crv !== undefined) {
      throw new JoseError(`JWK crv not permitted for ${effectiveAlg}`);
    }
    if (effectiveAlg === 'Ed25519') {
      const rawX = decodeB64uStrict(jwk.x, 'Ed25519 JWK x');
      if (rawX.length !== 32) throw new JoseError('Ed25519 JWK x must be 32 bytes');
    }
  }
  return jwk;
}

const publicKey = (jwk, opts) => {
  validatePublicJwk(jwk, opts);
  try {
    return crypto.createPublicKey({ key: jwk, format: 'jwk' });
  } catch {
    throw new JoseError('unusable JWK');
  }
};

// Verifies the compact JWS against `jwk`; returns { header, payload }.
export function verify(token, jwk, { allowedAlgs = null, requireJwkAlg = true } = {}) {
  const t = decode(token);
  const algName = t.header.alg;
  if (typeof algName !== 'string' || !Object.hasOwn(ALGS, algName)) {
    throw new JoseError(`algorithm ${String(algName)} not accepted`);
  }
  if (allowedAlgs && !allowedAlgs.includes(algName)) {
    throw new JoseError(`algorithm ${algName} not permitted here`);
  }
  const spec = ALGS[algName];
  if (spec.sigLen && t.signature.length !== spec.sigLen) {
    throw new JoseError('bad signature length');
  }
  const key = publicKey(jwk, { expectedAlg: algName, requireAlg: requireJwkAlg });
  const ok = crypto.verify(spec.hash, Buffer.from(t.input), { key, ...spec.opts }, t.signature);
  if (!ok) throw new JoseError('bad signature');
  return { header: t.header, payload: t.payload };
}

export function sign(header, payload, privateKey) {
  const algName = header?.alg;
  if (typeof algName !== 'string' || !Object.hasOwn(ALGS, algName)) {
    throw new JoseError(`algorithm ${String(algName)} not supported`);
  }
  const spec = ALGS[algName];
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  return `${input}.${b64u(crypto.sign(spec.hash, Buffer.from(input), { key: privateKey, ...spec.opts }))}`;
}

// RFC 7638: the required members, lexicographic, no whitespace.
const REQUIRED = { EC: ['crv', 'kty', 'x', 'y'], RSA: ['e', 'kty', 'n'], OKP: ['crv', 'kty', 'x'] };
export function thumbprint(jwk) {
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) throw new JoseError('unsupported key type');
  const members = REQUIRED[jwk.kty];
  if (!members) throw new JoseError('unsupported key type');
  for (const m of members) {
    if (typeof jwk[m] !== 'string' || !jwk[m]) throw new JoseError(`JWK missing ${m}`);
  }
  const canonical = `{${members.map((m) => `${JSON.stringify(m)}:${JSON.stringify(jwk[m])}`).join(',')}}`;
  return b64u(crypto.createHash('sha256').update(canonical).digest());
}

export const accessTokenHash = (token) => b64u(crypto.createHash('sha256').update(token).digest());

// htu comparison ignores query and fragment (RFC 9449 §4.3).
export const htu = (url) => { const u = new URL(url); return `${u.origin}${u.pathname}`; };

// A DPoP-bound client key: an ES256 pair whose public half rides in each proof.
export function dpopKey() {
  const { privateKey, publicKey: pub } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = { ...pub.export({ format: 'jwk' }), alg: 'ES256', use: 'sig' };
  return { privateKey, jwk, jkt: thumbprint(jwk) };
}

export function dpopProof(key, method, url, accessToken) {
  const payload = { htm: method, htu: htu(url), iat: Math.floor(Date.now() / 1000), jti: crypto.randomUUID() };
  if (accessToken) payload.ath = accessTokenHash(accessToken);
  return sign({ alg: 'ES256', typ: 'dpop+jwt', jwk: key.jwk }, payload, key.privateKey);
}
