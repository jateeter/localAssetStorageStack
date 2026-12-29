// AAuth Agent Provider (AAUTH-06/07/08, localAssetStorageStack#65/#66/#67; D1–D4).
//
// Lives inside the lifecycle service (D1) and serves:
// - GET  /.well-known/aauth-agent.json — Agent Provider discovery metadata
// - GET  /.well-known/aauth-jwks.json  — active + overlap-window Ed25519 JWKS
// - POST /aauth/token                  — aa-agent+jwt & depth-1 sub-agent issuance
//                                        over lane mTLS + Ed25519 PoP
// - POST /aauth/keys/rotate            — admin-only key rotation with overlap window
//
// All published JWKs and issued tokens enforce AAUTH-04 hygiene (kty=OKP,
// crv=Ed25519, alg=Ed25519, use=sig, RFC 7638 kid, no private key material).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { decode, sign, thumbprint, validatePublicJwk, verify } from './jose.js';

export const DEFAULT_AGENT_DOMAIN = 'agents.realityengine.local';
export const DEFAULT_OVERLAP_SECONDS = 86_400; // 24 h max agent token TTL (AAUTH_PROFILE §2.1)
export const DEFAULT_TOKEN_TTL_SECONDS = 3_600;
export const MAX_TOKEN_TTL_SECONDS = 86_400;
export const DEFAULT_POP_SKEW_SECONDS = 60; // Owner ruling 2026-12-29: ±60 s default, dynamically configurable
export const POP_SKEW_SECONDS = DEFAULT_POP_SKEW_SECONDS;
export const AGENT_TOKEN_TYP = 'aa-agent+jwt';
export const POP_TOKEN_TYP = 'aauth-pop+jwt';

const DISCRIMINATOR_RE = /^[A-Za-z0-9._-]+$/;

function resolveConfiguredSkewSeconds(explicit) {
  if (explicit !== undefined && explicit !== null && explicit !== '') {
    const n = Number(explicit);
    if (!Number.isInteger(n) || n <= 0) {
      throw new Error(`invalid AAuth signature/PoP window seconds: ${explicit}`);
    }
    return n;
  }
  const envRaw = String(process.env.RE_AAUTH_SIGNATURE_WINDOW_SECONDS || '').trim();
  if (!envRaw) return DEFAULT_POP_SKEW_SECONDS;
  const n = Number(envRaw);
  if (!Number.isInteger(n) || n <= 0) {
    throw new Error(`invalid RE_AAUTH_SIGNATURE_WINDOW_SECONDS: ${envRaw}`);
  }
  return n;
}

// Parse peer certificate principals (URI SANs, DNS SANs, CN, SHA-256 fingerprint)
// used to bind mTLS enrollment to an authorized AAuth agent subject (AAUTH-07 / D3).
export function parsePeerPrincipals(peerCert) {
  const uris = [];
  const dns = [];
  if (peerCert && typeof peerCert.subjectaltname === 'string') {
    for (const part of peerCert.subjectaltname.split(',')) {
      const item = part.trim();
      if (item.startsWith('URI:')) uris.push(item.slice(4).trim());
      else if (item.startsWith('DNS:')) dns.push(item.slice(4).trim());
    }
  }
  const cn = typeof peerCert?.subject?.CN === 'string' ? peerCert.subject.CN.trim() : '';
  const fingerprint256 = typeof peerCert?.fingerprint256 === 'string' ? peerCert.fingerprint256.trim() : '';
  return { uris, dns, cn, fingerprint256 };
}

const ENROLL_MAP_PREFIXES = ['SHA256:', 'URI:', 'DNS:', 'CN:'];

function loadEnrollMap(enrollMap, enrollMapFile) {
  let raw = enrollMap || null;
  if (!raw && enrollMapFile && fs.existsSync(enrollMapFile)) {
    raw = JSON.parse(fs.readFileSync(enrollMapFile, 'utf8'));
  }
  if (!raw) return null;
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('AAuth enrollment map must be a JSON object mapping prefixed peer principal -> allowed full agent sub list');
  }
  const normalized = new Map();
  for (const [principal, allowed] of Object.entries(raw)) {
    if (!ENROLL_MAP_PREFIXES.some((p) => principal.startsWith(p) && principal.length > p.length)) {
      throw new Error(`AAuth enrollment map key must use a prefix (${ENROLL_MAP_PREFIXES.join(', ')}): ${principal}`);
    }
    if (!Array.isArray(allowed) || !allowed.every((x) => typeof x === 'string' && isValidAgentIdentifier(x.trim()))) {
      throw new Error(`AAuth enrollment map entry for ${principal} must list valid full aauth:<local>@<domain> identifiers`);
    }
    normalized.set(principal, new Set(allowed.map((x) => x.trim())));
  }
  return normalized;
}

function authorizeEnrollmentPeer(peerCert, targetSub, enrollMap) {
  if (!peerCert || typeof peerCert !== 'object' || !Object.keys(peerCert).length) {
    throw new AAuthError(401, 'mTLS lane client certificate required for AAuth agent enrollment');
  }
  const parsedTarget = parseAgentIdentifier(targetSub);
  if (!parsedTarget) throw new AAuthError(400, 'invalid target agent identifier');
  const { uris, dns, cn, fingerprint256 } = parsePeerPrincipals(peerCert);

  // 1. Direct certificate SAN URI match: `URI:aauth:<local>@<domain>`
  if (uris.includes(targetSub)) return;

  // 2. Explicit enrollment allowlist map (loaded like ROLES_FILE), matched only
  //    on prefixed keys (`SHA256:`, `URI:`, `DNS:`, `CN:`) and full `sub` values.
  if (enrollMap) {
    const candidateKeys = [
      ...(fingerprint256 ? [`SHA256:${fingerprint256}`] : []),
      ...uris.map((u) => `URI:${u}`),
      ...dns.map((d) => `DNS:${d}`),
      ...(cn ? [`CN:${cn}`] : [])
    ];
    for (const key of candidateKeys) {
      const allowed = enrollMap.get(key);
      if (allowed && allowed.has(targetSub)) {
        return;
      }
    }
  }

  throw new AAuthError(
    403,
    `mTLS peer certificate (CN=${cn || 'unknown'}) is not authorized to mint ${targetSub} (requires URI:aauth SAN or enrollMap entry)`
  );
}

// Agent identifier grammar per AAuth draft 00 §5.2 / §11.1.1 (matching the
// AAUTH-03 community vectors): `aauth:<local>@<domain>` where `<local>` is
// 1–255 chars `[A-Za-z0-9._-]` with optional `+<discriminator>` for sub-agents
// and `<domain>` is lowercase LDH labels (1–63 chars, no leading/trailing `-`).
const LABEL_SRC = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const DOMAIN_RE = new RegExp(`^${LABEL_SRC}(?:\\.${LABEL_SRC})*$`);
const LOCAL_PART_RE = /^[A-Za-z0-9._-]+(?:\+[A-Za-z0-9._-]+)?$/;
export const MAX_AGENT_LOCAL_LENGTH = 255;

export function parseAgentIdentifier(value) {
  if (typeof value !== 'string' || !value.startsWith('aauth:')) return null;
  const rest = value.slice('aauth:'.length);
  const at = rest.lastIndexOf('@');
  if (at <= 0 || at === rest.length - 1) return null;
  const local = rest.slice(0, at);
  const domain = rest.slice(at + 1);
  if (local.length > MAX_AGENT_LOCAL_LENGTH) return null;
  if (!LOCAL_PART_RE.test(local) || !DOMAIN_RE.test(domain)) return null;
  const plus = local.indexOf('+');
  return {
    local,
    name: plus === -1 ? local : local.slice(0, plus),
    discriminator: plus === -1 ? null : local.slice(plus + 1),
    domain
  };
}

export function isValidAgentIdentifier(value) {
  return parseAgentIdentifier(value) !== null;
}

export class AAuthError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function resolveHttpsUrl(url, label) {
  const raw = String(url || '').trim().replace(/\/+$/, '');
  if (!raw) return null;
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`invalid ${label} URL: ${raw}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`${label} must use https: ${raw}`);
  }
  return `${parsed.origin}${parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/+$/, '')}`;
}

function resolveAgentDomain(domain) {
  const raw = String(domain || DEFAULT_AGENT_DOMAIN).trim().toLowerCase();
  if (!DOMAIN_RE.test(raw)) {
    throw new Error(`invalid AAuth agent domain: ${domain}`);
  }
  return raw;
}

function normalizeAgentSubject(agent, agentDomain) {
  if (typeof agent !== 'string' || !agent.trim()) {
    throw new AAuthError(400, 'agent identifier required');
  }
  const raw = agent.trim();
  if (raw.startsWith('aauth:')) {
    const parsed = parseAgentIdentifier(raw);
    if (!parsed) throw new AAuthError(400, 'agent identifier must match aauth:<local>@<domain>');
    if (parsed.domain !== agentDomain) {
      throw new AAuthError(403, `agent domain ${parsed.domain} does not match provider domain ${agentDomain}`);
    }
    return raw;
  }
  if (raw.length > MAX_AGENT_LOCAL_LENGTH || !LOCAL_PART_RE.test(raw)) {
    throw new AAuthError(400, 'agent local name contains invalid characters or exceeds 255 characters');
  }
  return `aauth:${raw}@${agentDomain}`;
}

function normalizeSubmittedJwk(jwk) {
  try {
    validatePublicJwk(jwk, { expectedAlg: 'Ed25519', requireAlg: true });
  } catch (e) {
    throw new AAuthError(400, `invalid agent public JWK: ${e.message}`);
  }
  const expectedKid = thumbprint(jwk);
  if (jwk.kid !== undefined && jwk.kid !== expectedKid) {
    throw new AAuthError(400, 'agent JWK kid does not match RFC 7638 thumbprint');
  }
  return {
    kty: 'OKP',
    crv: 'Ed25519',
    x: jwk.x,
    kid: expectedKid,
    alg: 'Ed25519',
    use: 'sig'
  };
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

function filterLiveKeys(keys, activeKid, nowSec, overlap) {
  return keys.filter((k) => {
    if (k.kid === activeKid) return true;
    if (k.retiredAt === null) return true;
    return (k.retiredAt + overlap) >= nowSec;
  });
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

// Helper for enrolling agents (and tests) to create an Ed25519 PoP JWT proving
// possession of the private key matching `publicJwk`.
export function createPopJwt({
  sub,
  aud,
  privateKey,
  publicJwk,
  iat = Math.floor(Date.now() / 1000),
  jti = crypto.randomUUID()
}) {
  const kid = publicJwk?.kid || thumbprint(publicJwk);
  return sign(
    { alg: 'Ed25519', typ: POP_TOKEN_TYP, kid },
    { sub, aud, iat, jti },
    privateKey
  );
}

export function agentProvider({
  issuer = '',
  tokenEndpoint = '',
  agentDomain = DEFAULT_AGENT_DOMAIN,
  keyFile = '',
  overlapSeconds = DEFAULT_OVERLAP_SECONDS,
  popSkewSeconds = undefined,
  enrollMap = null,
  enrollMapFile = '',
  now = () => Math.floor(Date.now() / 1000)
} = {}) {
  const resolvedIssuer = resolveHttpsUrl(issuer, 'AAuth provider issuer');
  const resolvedTokenEndpoint = resolveHttpsUrl(tokenEndpoint, 'AAuth token endpoint');
  const resolvedDomain = resolveAgentDomain(agentDomain);
  const resolvedSkew = resolveConfiguredSkewSeconds(popSkewSeconds);
  const resolvedEnrollMap = loadEnrollMap(enrollMap, enrollMapFile);
  const overlap = Number(overlapSeconds);
  if (!Number.isFinite(overlap) || overlap < 0) {
    throw new Error(`invalid AAuth key rotation overlapSeconds: ${overlapSeconds}`);
  }

  // Deduplicate PoP jtis across at least 2 * POP_SKEW_SECONDS (AAUTH_PROFILE §2.1).
  const seenPopJtis = new Map();

  let state;
  if (keyFile && fs.existsSync(keyFile)) {
    const raw = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
    if (!raw || !Array.isArray(raw.keys) || !raw.activeKid) {
      throw new Error(`invalid AAuth keyring at ${keyFile}`);
    }
    const hydrated = raw.keys.map(hydrateEntry);
    const active = hydrated.find((k) => k.kid === raw.activeKid);
    if (!active || !active.privateKey) {
      throw new Error(`AAuth keyring ${keyFile} missing active private key ${raw.activeKid}`);
    }
    const pruned = filterLiveKeys(hydrated, raw.activeKid, now(), overlap);
    state = { activeKid: raw.activeKid, keys: pruned };
    if (pruned.length !== hydrated.length) saveKeyring(keyFile, state);
  } else {
    const first = generateEntry(now());
    state = { activeKid: first.kid, keys: [first] };
    saveKeyring(keyFile, state);
  }

  function activeEntry() {
    const entry = state.keys.find((k) => k.kid === state.activeKid);
    if (!entry || !entry.privateKey) throw new Error('AAuth provider has no active signing key');
    return entry;
  }

  // Strictly read-only: filters expired retired keys in memory without touching
  // disk on a public GET. Disk pruning happens on startup and on rotate().
  function jwks() {
    const active = activeEntry();
    const live = filterLiveKeys(state.keys, active.kid, now(), overlap);
    const retired = live
      .filter((k) => k.kid !== active.kid)
      .map((k) => ({ ...k.publicJwk }));
    return { keys: [{ ...active.publicJwk }, ...retired] };
  }

  // Returns null when no reachable HTTPS issuer is configured so discovery
  // never advertises an unresolvable URL. Advertises token_endpoint when
  // tokenEndpoint is configured or includeTokenEndpoint is explicitly true;
  // pass includeTokenEndpoint: false for D2 static public interop metadata.
  function metadata({ includeTokenEndpoint } = {}) {
    if (!resolvedIssuer) return null;
    const doc = {
      issuer: resolvedIssuer,
      jwks_uri: `${resolvedIssuer}/.well-known/aauth-jwks.json`,
      signing_algorithms_supported: ['Ed25519']
    };
    if (includeTokenEndpoint !== false) {
      const ep = resolvedTokenEndpoint || (includeTokenEndpoint === true ? `${resolvedIssuer}/aauth/token` : null);
      if (ep) doc.token_endpoint = ep;
    }
    return doc;
  }

  // Persist the new keyring to disk BEFORE mutating in-memory state so a write
  // failure (full disk, read-only volume) leaves memory and disk consistent.
  function rotate() {
    const t = now();
    const prev = activeEntry();
    const next = generateEntry(t);
    const retiredList = state.keys.map((k) => (
      k.kid === prev.kid
        ? { ...k, retiredAt: t, privateKey: null, privateKeyPem: null }
        : k
    ));
    const nextState = {
      activeKid: next.kid,
      keys: filterLiveKeys([next, ...retiredList], next.kid, t, overlap)
    };
    saveKeyring(keyFile, nextState);
    state = nextState;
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

  function verifyPop(pop, expectedSub, normalizedJwk, t) {
    if (typeof pop !== 'string' || !pop.trim()) {
      throw new AAuthError(400, 'proof-of-possession JWT (pop) required');
    }
    let verified;
    try {
      verified = verify(pop, normalizedJwk, { allowedAlgs: ['Ed25519'], requireJwkAlg: true });
    } catch (e) {
      throw new AAuthError(401, `invalid proof-of-possession signature: ${e.message}`);
    }
    const { header, payload } = verified;
    if (header.typ !== POP_TOKEN_TYP) {
      throw new AAuthError(401, `proof-of-possession typ must be ${POP_TOKEN_TYP}`);
    }
    const audValid = payload.aud === resolvedIssuer
      || (resolvedTokenEndpoint && payload.aud === resolvedTokenEndpoint);
    if (!audValid) {
      throw new AAuthError(401, 'proof-of-possession aud does not match provider issuer');
    }
    if (payload.sub !== expectedSub) {
      throw new AAuthError(401, 'proof-of-possession sub does not match requested agent');
    }
    if (!Number.isInteger(payload.iat) || Math.abs(t - payload.iat) > resolvedSkew) {
      throw new AAuthError(401, 'proof-of-possession iat outside allowed clock skew');
    }
    if (typeof payload.jti !== 'string' || !payload.jti.trim()) {
      throw new AAuthError(401, 'proof-of-possession jti required');
    }
    // Prune expired replay entries before inserting.
    for (const [key, expAt] of seenPopJtis.entries()) {
      if (expAt <= t) seenPopJtis.delete(key);
    }
    const replayKey = `${expectedSub}:${payload.jti}`;
    if (seenPopJtis.has(replayKey)) {
      throw new AAuthError(401, 'proof-of-possession jti replay detected');
    }
    seenPopJtis.set(replayKey, t + resolvedSkew * 2);
  }

  function verifyAgentToken(token) {
    if (!resolvedIssuer) {
      throw new AAuthError(503, 'AAuth provider issuer not configured (set AAUTH_PROVIDER_ISSUER)');
    }
    if (typeof token !== 'string' || !token.trim()) {
      throw new AAuthError(401, 'agent token required');
    }
    let decoded;
    try {
      decoded = decode(token);
    } catch (e) {
      throw new AAuthError(401, `malformed agent token: ${e.message}`);
    }
    if (decoded.header.typ !== AGENT_TOKEN_TYP) {
      throw new AAuthError(401, `agent token typ must be ${AGENT_TOKEN_TYP}`);
    }
    if (decoded.header.alg !== 'Ed25519') {
      throw new AAuthError(401, `agent token alg must be Ed25519`);
    }
    const key = jwks().keys.find((k) => k.kid === decoded.header.kid);
    if (!key) {
      throw new AAuthError(401, 'unknown agent provider signing key');
    }
    let verified;
    try {
      verified = verify(token, key, { allowedAlgs: ['Ed25519'], requireJwkAlg: true });
    } catch (e) {
      throw new AAuthError(401, `agent token signature invalid: ${e.message}`);
    }
    const { payload } = verified;
    const t = now();
    if (payload.iss !== resolvedIssuer) {
      throw new AAuthError(401, 'agent token iss mismatch');
    }
    if (!isValidAgentIdentifier(payload.sub)) {
      throw new AAuthError(401, 'agent token sub invalid');
    }
    if (typeof payload.jti !== 'string' || !payload.jti.trim()) {
      throw new AAuthError(401, 'agent token jti missing');
    }
    if (!Number.isInteger(payload.iat) || !Number.isInteger(payload.exp)) {
      throw new AAuthError(401, 'agent token iat/exp must be integers');
    }
    const lifetime = payload.exp - payload.iat;
    if (lifetime <= 0 || lifetime > MAX_TOKEN_TTL_SECONDS) {
      throw new AAuthError(401, `agent token lifetime exceeds maximum (${MAX_TOKEN_TTL_SECONDS}s)`);
    }
    if (payload.exp <= t) {
      throw new AAuthError(401, 'agent token expired');
    }
    if (payload.iat > t + resolvedSkew) {
      throw new AAuthError(401, 'agent token iat is in the future');
    }
    if (!payload.cnf || typeof payload.cnf !== 'object' || !payload.cnf.jwk) {
      throw new AAuthError(401, 'agent token missing cnf.jwk');
    }
    try {
      validatePublicJwk(payload.cnf.jwk, { expectedAlg: 'Ed25519', requireAlg: true });
    } catch (e) {
      throw new AAuthError(401, `agent token cnf.jwk invalid: ${e.message}`);
    }
    if (payload.cnf.jwk.kid !== thumbprint(payload.cnf.jwk)) {
      throw new AAuthError(401, 'agent token cnf.jwk kid mismatch');
    }
    if (payload.parent_agent !== undefined) {
      if (!isValidAgentIdentifier(payload.parent_agent)) {
        throw new AAuthError(401, 'agent token parent_agent invalid');
      }
      if (payload.parent_agent === payload.sub) {
        throw new AAuthError(401, 'agent token parent_agent must differ from sub');
      }
    }
    return verified;
  }

  // Issue an aa-agent+jwt (AAUTH-07) or depth-1 clone sub-agent token (AAUTH-08).
  // Caller MUST pass the mTLS-verified `peerCert`; issuance binds the requested
  // subject to the peer certificate (SAN URI / DNS / CN or enrollMap) and for
  // sub-agents enforces `<parent-local>+<discriminator>@<parent-domain>` per
  // AAuth draft 00 §5.2.
  function issueAgentToken({
    agent,
    discriminator = null,
    jwk,
    pop,
    ttlSeconds = DEFAULT_TOKEN_TTL_SECONDS,
    parentToken = null,
    peerCert = null
  } = {}) {
    if (!resolvedIssuer) {
      throw new AAuthError(503, 'AAuth provider issuer not configured (set AAUTH_PROVIDER_ISSUER)');
    }
    const t = now();
    const ttl = ttlSeconds === undefined || ttlSeconds === null ? DEFAULT_TOKEN_TTL_SECONDS : Number(ttlSeconds);
    if (!Number.isInteger(ttl) || ttl <= 0 || ttl > MAX_TOKEN_TTL_SECONDS) {
      throw new AAuthError(400, `ttlSeconds must be an integer between 1 and ${MAX_TOKEN_TTL_SECONDS}`);
    }

    let parentSub = null;
    let sub;
    let exp = t + ttl;
    const hasParent = parentToken !== null && parentToken !== undefined && parentToken !== '';

    if (hasParent) {
      const parent = verifyAgentToken(parentToken);
      // AAUTH-08: depth-1 maximum — a sub-agent cannot spawn a depth-2 sub-agent.
      if (parent.payload.parent_agent !== undefined) {
        throw new AAuthError(403, 'sub-agent depth exceeds maximum of 1 (parent token is already a sub-agent)');
      }
      const parentParsed = parseAgentIdentifier(parent.payload.sub);
      if (!parentParsed || parentParsed.discriminator !== null) {
        throw new AAuthError(403, 'sub-agent depth exceeds maximum of 1 (parent sub already has discriminator)');
      }
      parentSub = parent.payload.sub;

      // Bind mTLS peer certificate to the parent's authorized subject.
      authorizeEnrollmentPeer(peerCert, parentSub, resolvedEnrollMap);

      // AAUTH-08 / draft 00 §5.2: sub-agent sub MUST be <parent-local>+<discriminator>@<parent-domain>.
      if (discriminator !== null && discriminator !== undefined && discriminator !== '') {
        const disc = String(discriminator).trim();
        if (!DISCRIMINATOR_RE.test(disc)) {
          throw new AAuthError(400, 'sub-agent discriminator must match [A-Za-z0-9._-]+');
        }
        sub = normalizeAgentSubject(`aauth:${parentParsed.local}+${disc}@${parentParsed.domain}`, resolvedDomain);
      } else {
        sub = normalizeAgentSubject(agent, resolvedDomain);
        const childParsed = parseAgentIdentifier(sub);
        if (
          !childParsed
          || childParsed.domain !== parentParsed.domain
          || childParsed.discriminator === null
          || childParsed.name !== parentParsed.local
        ) {
          throw new AAuthError(
            403,
            `sub-agent identifier must be derived from parent as aauth:${parentParsed.local}+<discriminator>@${parentParsed.domain}`
          );
        }
      }

      const normalizedJwk = normalizeSubmittedJwk(jwk);
      // AAUTH-08: clone must carry its own distinct Ed25519 keypair.
      const parentCnfKid = thumbprint(parent.payload.cnf.jwk);
      if (parentCnfKid === normalizedJwk.kid) {
        throw new AAuthError(403, 'sub-agent must use a distinct key from its parent agent');
      }
      // Verify caller holds the private key for `jwk` before minting.
      verifyPop(pop, sub, normalizedJwk, t);
      // Bounded lifetime: child exp never exceeds parent exp (and <= 24 h).
      exp = Math.min(t + ttl, parent.payload.exp);
      if (exp <= t) {
        throw new AAuthError(401, 'parent agent token expired');
      }
      return mintToken(sub, parentSub, normalizedJwk, t, exp);
    }

    sub = normalizeAgentSubject(agent, resolvedDomain);
    // Bind mTLS peer certificate to the requested top-level agent subject (AAUTH-07 / D3).
    authorizeEnrollmentPeer(peerCert, sub, resolvedEnrollMap);
    const normalizedJwk = normalizeSubmittedJwk(jwk);
    verifyPop(pop, sub, normalizedJwk, t);
    return mintToken(sub, null, normalizedJwk, t, exp);
  }

  function mintToken(sub, parentSub, normalizedJwk, t, exp) {
    const active = activeEntry();
    const jti = crypto.randomUUID();
    const payload = {
      iss: resolvedIssuer,
      sub,
      ...(parentSub ? { parent_agent: parentSub } : {}),
      cnf: { jwk: normalizedJwk },
      jti,
      iat: t,
      exp
    };
    const token = signJwt({ typ: AGENT_TOKEN_TYP }, payload);
    return {
      token,
      token_type: AGENT_TOKEN_TYP,
      expires_in: exp - t,
      sub,
      parent_agent: parentSub,
      jti,
      kid: active.kid,
      cnf_kid: normalizedJwk.kid,
      iat: t,
      exp
    };
  }

  return {
    issuer: resolvedIssuer,
    tokenEndpoint: resolvedTokenEndpoint,
    agentDomain: resolvedDomain,
    popSkewSeconds: resolvedSkew,
    get activeKid() { return state.activeKid; },
    metadata,
    jwks,
    rotate,
    signJwt,
    issueAgentToken,
    verifyAgentToken
  };
}
