// AAuth Agent Provider (AAUTH-06, localAssetStorageStack#65; D1/D2).
//
// Lives inside the lifecycle service (D1) and serves:
// - GET /.well-known/aauth-agent.json — Agent Provider discovery metadata
// - GET /.well-known/aauth-jwks.json  — active + overlap-window Ed25519 JWKS
// - Key rotation with durable atomic keyring storage (0600) and overlap window
//   so tokens signed before rotation remain verifiable until expiry (<= 24 h).
//
// All published JWKs enforce AAUTH-04 hygiene (kty=OKP, crv=Ed25519,
// alg=Ed25519, use=sig, RFC 7638 kid, no private key material).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sign, thumbprint, validatePublicJwk } from './jose.js';

export const DEFAULT_PROVIDER_DOMAIN = 'agents.realityengine.local';
export const DEFAULT_OVERLAP_SECONDS = 86_400; // 24 h max agent token TTL (AAUTH_PROFILE §2.1)

function resolveIssuer({ issuer = '', domain = DEFAULT_PROVIDER_DOMAIN } = {}) {
  const raw = (issuer || `https://${domain}`).trim().replace(/\/+$/, '');
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`invalid AAuth provider issuer URL: ${raw}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`AAuth provider issuer must use https: ${raw}`);
  }
  return `${parsed.origin}${parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/+$/, '')}`;
}

function generateEntry(createdAt) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const rawPub = publicKey.export({ format: 'jwk' });
  const kid = thumbprint(rawPub);
  const publicJwk = { kty: rawPub.kty, crv: rawPub.crv, x: rawPub.x, kid, alg: 'Ed25519', use: 'sig' };
  validatePublicJwk(publicJwk, { expectedAlg: 'Ed25519', requireAlg: true });
  return {
    kid,
    privateKey,
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    publicJwk,
    createdAt,
    retiredAt: null
  };
}

function hydrateEntry(raw) {
  if (!raw || typeof raw !== 'object') throw new Error('corrupt AAuth provider key entry');
  const publicJwk = { ...raw.publicJwk };
  validatePublicJwk(publicJwk, { expectedAlg: 'Ed25519', requireAlg: true });
  const kid = thumbprint(publicJwk);
  if (raw.kid !== kid || publicJwk.kid !== kid) {
    throw new Error(`AAuth provider key kid mismatch for ${String(raw.kid)}`);
  }
  let privateKey = null;
  if (typeof raw.privateKeyPem === 'string' && raw.privateKeyPem) {
    privateKey = crypto.createPrivateKey(raw.privateKeyPem);
  }
  return {
    kid,
    privateKey,
    privateKeyPem: raw.privateKeyPem || null,
    publicJwk,
    createdAt: Number(raw.createdAt) || 0,
    retiredAt: raw.retiredAt === null || raw.retiredAt === undefined ? null : Number(raw.retiredAt)
  };
}

function saveKeyring(keyFile, state) {
  if (!keyFile) return;
  fs.mkdirSync(path.dirname(keyFile), { recursive: true });
  const serialized = JSON.stringify({
    schemaVersion: 1,
    activeKid: state.activeKid,
    keys: state.keys.map((k) => ({
      kid: k.kid,
      privateKeyPem: k.kid === state.activeKid ? k.privateKeyPem : null,
      publicJwk: k.publicJwk,
      createdAt: k.createdAt,
      retiredAt: k.retiredAt
    }))
  }, null, 2);
  const tmp = `${keyFile}.tmp`;
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    fs.writeFileSync(fd, serialized);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, keyFile);
}

export function agentProvider({
  issuer = '',
  domain = DEFAULT_PROVIDER_DOMAIN,
  keyFile = '',
  overlapSeconds = DEFAULT_OVERLAP_SECONDS,
  now = () => Math.floor(Date.now() / 1000)
} = {}) {
  const resolvedIssuer = resolveIssuer({ issuer, domain });
  const overlap = Number(overlapSeconds);
  if (!Number.isFinite(overlap) || overlap < 0) {
    throw new Error(`invalid AAuth key rotation overlapSeconds: ${overlapSeconds}`);
  }

  let state;
  if (keyFile && fs.existsSync(keyFile)) {
    const raw = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
    if (!raw || !Array.isArray(raw.keys) || !raw.activeKid) {
      throw new Error(`invalid AAuth keyring at ${keyFile}`);
    }
    const keys = raw.keys.map(hydrateEntry);
    const active = keys.find((k) => k.kid === raw.activeKid);
    if (!active || !active.privateKey) {
      throw new Error(`AAuth keyring ${keyFile} missing active private key ${raw.activeKid}`);
    }
    state = { activeKid: raw.activeKid, keys };
  } else {
    const first = generateEntry(now());
    state = { activeKid: first.kid, keys: [first] };
    saveKeyring(keyFile, state);
  }

  function pruneRetired() {
    const t = now();
    const before = state.keys.length;
    state.keys = state.keys.filter((k) => {
      if (k.kid === state.activeKid) return true;
      if (k.retiredAt === null) return true;
      return (k.retiredAt + overlap) >= t;
    });
    if (state.keys.length !== before) saveKeyring(keyFile, state);
  }

  function activeEntry() {
    const entry = state.keys.find((k) => k.kid === state.activeKid);
    if (!entry || !entry.privateKey) throw new Error('AAuth provider has no active signing key');
    return entry;
  }

  function jwks() {
    pruneRetired();
    const active = activeEntry();
    const retired = state.keys
      .filter((k) => k.kid !== active.kid)
      .map((k) => ({ ...k.publicJwk }));
    return { keys: [{ ...active.publicJwk }, ...retired] };
  }

  function metadata({ includeTokenEndpoint = true } = {}) {
    const doc = {
      issuer: resolvedIssuer,
      jwks_uri: `${resolvedIssuer}/.well-known/aauth-jwks.json`,
      signing_algorithms_supported: ['Ed25519']
    };
    if (includeTokenEndpoint) doc.token_endpoint = `${resolvedIssuer}/aauth/token`;
    return doc;
  }

  function rotate() {
    const t = now();
    const prev = activeEntry();
    prev.retiredAt = t;
    // Drop the retired private key from memory immediately so only the new active key can sign.
    prev.privateKey = null;
    prev.privateKeyPem = null;

    const next = generateEntry(t);
    state.activeKid = next.kid;
    state.keys = [next, ...state.keys];
    pruneRetired();
    saveKeyring(keyFile, state);
    return {
      previousKid: prev.kid,
      activeKid: next.kid,
      publicJwk: { ...next.publicJwk },
      jwks: jwks()
    };
  }

  function signJwt(header, payload) {
    const active = activeEntry();
    return sign({ ...header, alg: 'Ed25519', kid: active.kid }, payload, active.privateKey);
  }

  return {
    issuer: resolvedIssuer,
    get activeKid() { return state.activeKid; },
    metadata,
    jwks,
    rotate,
    signJwt
  };
}
