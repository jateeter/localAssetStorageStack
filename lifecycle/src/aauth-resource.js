// AAuth Resource Role (AAUTH-11, localAssetStorageStack#68; AAUTH_PROFILE §5.2).
//
// Implements fail-closed RFC 9421 HTTP Message Signature verification bound to
// OpenID Signature Keys 1.0 (`Signature-Key: sig=jwt; jwt="<aa-agent+jwt>"`)
// and RFC 9530 `Content-Digest` (`sha-256`), canonical `401` challenge headers
// (`Signature-Error`, `AAuth-Requirement`), and `/.well-known/aauth-resource.json`
// discovery metadata using AAuth draft 00 member names + suite extras.
//
// Owner rulings (2026-12-29):
// - Default signature window is ±60 s, dynamically configurable via
//   `RE_AAUTH_SIGNATURE_WINDOW_SECONDS` or `setConfig(...)`.
// - Requiring `nonce` and `alg="ed25519"` of external peers is dynamically
//   configurable (default false for draft-00 interop; suite signers always emit
//   both). When `nonce` is present, `(sub, nonce)` is deduplicated for 2 × window.
// - Agent tokens are Ed25519-only (`alg: "Ed25519"`, `typ: "aa-agent+jwt"`).
import crypto from 'node:crypto';
import fs from 'node:fs';
import { decode, sign, thumbprint, validatePublicJwk, verify } from './jose.js';
import { AGENT_TOKEN_TYP, MAX_TOKEN_TTL_SECONDS, isValidAgentIdentifier } from './aauth-provider.js';

export const DEFAULT_SIGNATURE_WINDOW_SECONDS = 60;
export const MIN_SIGNATURE_WINDOW_SECONDS = 1;
export const MAX_SIGNATURE_WINDOW_SECONDS = 3600;
export const DEFAULT_SIGNATURE_LABEL = 'sig';
export const RFC9421_ED25519_ALG = 'ed25519';
export const ACCESS_TOKEN_TYP = 'aa-access+jwt';
export const DEFAULT_ACCESS_TOKEN_TTL_SECONDS = 900;

const LABEL_RE = /^[a-z*][a-z0-9_.*-]*$/;
const COMPACT_JWS_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const SF_TOKEN_RE = /^[A-Za-z*][A-Za-z0-9:!#$%&'*+\-.^_`|~/]*$/;

export function formatSignatureError(code, requiredInput = null) {
  let out = `error=${code}`;
  if (Array.isArray(requiredInput) && requiredInput.length > 0) {
    const list = requiredInput.map((c) => `"${c}"`).join(' ');
    out += `, required_input=(${list})`;
  }
  return out;
}

export function formatAAuthRequirement(requirement = 'agent-token', params = null) {
  let out = `requirement=${requirement}`;
  if (params && typeof params === 'object') {
    for (const [k, v] of Object.entries(params)) {
      if (v === undefined || v === null) continue;
      const escaped = String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      out += `; ${k}="${escaped}"`;
    }
  }
  return out;
}

export class AAuthResourceError extends Error {
  constructor(code, message, { status = 401, requiredInput = null, requirement = 'agent-token' } = {}) {
    super(message || code);
    this.status = status;
    this.code = code;
    this.requiredInput = requiredInput;
    this.requirement = requirement;
  }

  headers() {
    return {
      'signature-error': formatSignatureError(this.code, this.requiredInput),
      'aauth-requirement': formatAAuthRequirement(this.requirement),
      'accept-signature-scheme': 'jwt',
      'accept-signature-alg': 'Ed25519'
    };
  }
}

export function computeContentDigest(body) {
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body || '', 'utf8');
  const hash = crypto.createHash('sha256').update(buf).digest('base64');
  return `sha-256=:${hash}:`;
}

export function verifyContentDigest(headerValue, body) {
  if (typeof headerValue !== 'string' || !headerValue.trim()) return false;
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(body || '', 'utf8');
  const expected = crypto.createHash('sha256').update(buf).digest('base64');
  for (const part of headerValue.split(',')) {
    const item = part.trim();
    const eq = item.indexOf('=');
    if (eq <= 0) continue;
    const alg = item.slice(0, eq).trim().toLowerCase();
    const val = item.slice(eq + 1).trim();
    if (alg === 'sha-256' && val.length >= 2 && val.startsWith(':') && val.endsWith(':')) {
      return val.slice(1, -1) === expected;
    }
  }
  return false;
}

function splitSfOutsideQuotes(text, delimiter) {
  const parts = [];
  let buf = '';
  let inQuotes = false;
  let escaped = false;
  for (const ch of text) {
    if (escaped) {
      buf += ch;
      escaped = false;
      continue;
    }
    if (inQuotes) {
      if (ch === '\\') {
        buf += ch;
        escaped = true;
      } else if (ch === '"') {
        buf += ch;
        inQuotes = false;
      } else {
        buf += ch;
      }
    } else if (ch === '"') {
      buf += ch;
      inQuotes = true;
    } else if (ch === delimiter) {
      parts.push(buf);
      buf = '';
    } else {
      buf += ch;
    }
  }
  if (inQuotes || escaped) {
    throw new AAuthResourceError('invalid_signature', 'unterminated quoted string in structured field');
  }
  parts.push(buf);
  return parts;
}

function unquoteSfString(raw) {
  if (typeof raw !== 'string' || raw.length < 2 || !raw.startsWith('"') || !raw.endsWith('"')) {
    throw new AAuthResourceError('invalid_signature', `expected RFC 8941 quoted string: ${raw}`);
  }
  let out = '';
  for (let i = 1; i < raw.length - 1; i++) {
    const ch = raw[i];
    if (ch === '\\') {
      i += 1;
      if (i >= raw.length - 1) {
        throw new AAuthResourceError('invalid_signature', 'dangling escape in quoted string');
      }
      out += raw[i];
    } else {
      out += ch;
    }
  }
  return out;
}

function quoteSfString(value) {
  return `"${String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

export function formatSignatureKey(agentJwt, { label = DEFAULT_SIGNATURE_LABEL } = {}) {
  if (!LABEL_RE.test(label)) {
    throw new AAuthResourceError('invalid_input', `invalid signature label: ${label}`);
  }
  if (typeof agentJwt !== 'string' || !COMPACT_JWS_RE.test(agentJwt)) {
    throw new AAuthResourceError('invalid_signature', 'agent token must be a compact JWS');
  }
  return `${label}=jwt; jwt="${agentJwt}"`;
}

export function parseSignatureKey(headerValue, { label = DEFAULT_SIGNATURE_LABEL } = {}) {
  if (typeof headerValue !== 'string' || !headerValue.trim()) {
    throw new AAuthResourceError('invalid_signature', 'missing Signature-Key header');
  }
  for (const rawMember of splitSfOutsideQuotes(headerValue, ',')) {
    const member = rawMember.trim();
    if (!member) continue;
    const eq = member.indexOf('=');
    if (eq <= 0) {
      throw new AAuthResourceError('invalid_signature', 'malformed Signature-Key dictionary member');
    }
    const key = member.slice(0, eq).trim();
    const rhs = member.slice(eq + 1).trim();
    if (key !== label) continue;
    const segments = splitSfOutsideQuotes(rhs, ';');
    const scheme = segments[0].trim();
    if (!scheme || scheme.startsWith('"') || !SF_TOKEN_RE.test(scheme)) {
      throw new AAuthResourceError('invalid_signature', 'Signature-Key scheme must be an RFC 8941 Token');
    }
    const params = {};
    for (const rawSeg of segments.slice(1)) {
      const seg = rawSeg.trim();
      if (!seg) continue;
      const peq = seg.indexOf('=');
      if (peq < 0) {
        params[seg] = true;
        continue;
      }
      const pk = seg.slice(0, peq).trim();
      const pv = seg.slice(peq + 1).trim();
      params[pk] = pv.startsWith('"') ? unquoteSfString(pv) : pv;
    }
    if (scheme !== 'jwt') {
      throw new AAuthResourceError('unsupported_scheme', `unsupported Signature-Key scheme: ${scheme}`);
    }
    if (typeof params.jwt !== 'string' || !COMPACT_JWS_RE.test(params.jwt)) {
      throw new AAuthResourceError('invalid_signature', 'Signature-Key jwt parameter missing or malformed');
    }
    return { scheme, params };
  }
  throw new AAuthResourceError('invalid_signature', `Signature-Key missing label ${label}`);
}

export function parseSignatureInput(headerValue, { label = DEFAULT_SIGNATURE_LABEL } = {}) {
  if (typeof headerValue !== 'string' || !headerValue.trim()) {
    throw new AAuthResourceError('invalid_input', 'missing Signature-Input header');
  }
  for (const rawMember of splitSfOutsideQuotes(headerValue, ',')) {
    const member = rawMember.trim();
    if (!member) continue;
    const eq = member.indexOf('=');
    if (eq <= 0) {
      throw new AAuthResourceError('invalid_input', 'malformed Signature-Input member');
    }
    const key = member.slice(0, eq).trim();
    const rhs = member.slice(eq + 1).trim();
    if (key !== label) continue;
    if (!rhs.startsWith('(')) {
      throw new AAuthResourceError('invalid_input', 'Signature-Input value must start with inner list');
    }
    const close = rhs.indexOf(')');
    if (close < 0) {
      throw new AAuthResourceError('invalid_input', 'unterminated Signature-Input inner list');
    }
    const inner = rhs.slice(1, close).trim();
    const components = inner ? inner.split(/\s+/).map(unquoteSfString) : [];
    const paramsRaw = rhs.slice(close + 1);
    const params = {};
    for (const rawSeg of splitSfOutsideQuotes(paramsRaw, ';')) {
      const seg = rawSeg.trim();
      if (!seg) continue;
      const peq = seg.indexOf('=');
      if (peq < 0) {
        params[seg] = true;
        continue;
      }
      const pk = seg.slice(0, peq).trim();
      const pv = seg.slice(peq + 1).trim();
      if (pv.startsWith('"')) params[pk] = unquoteSfString(pv);
      else if (/^-?\d+$/.test(pv)) params[pk] = Number.parseInt(pv, 10);
      else params[pk] = pv;
    }
    return { components, params, rawParams: rhs };
  }
  throw new AAuthResourceError('invalid_input', `Signature-Input missing label ${label}`);
}

export function parseSignatureBytes(headerValue, { label = DEFAULT_SIGNATURE_LABEL } = {}) {
  if (typeof headerValue !== 'string' || !headerValue.trim()) {
    throw new AAuthResourceError('invalid_signature', 'missing Signature header');
  }
  for (const rawMember of splitSfOutsideQuotes(headerValue, ',')) {
    const member = rawMember.trim();
    if (!member) continue;
    const eq = member.indexOf('=');
    if (eq <= 0) {
      throw new AAuthResourceError('invalid_signature', 'malformed Signature member');
    }
    const key = member.slice(0, eq).trim();
    const rhs = member.slice(eq + 1).trim();
    if (key !== label) continue;
    if (rhs.length < 2 || !rhs.startsWith(':') || !rhs.endsWith(':')) {
      throw new AAuthResourceError('invalid_signature', 'Signature must be an RFC 8941 byte sequence');
    }
    const b64 = rhs.slice(1, -1);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) {
      throw new AAuthResourceError('invalid_signature', 'Signature byte sequence invalid base64');
    }
    return Buffer.from(b64, 'base64');
  }
  throw new AAuthResourceError('invalid_signature', `Signature missing label ${label}`);
}

function normalizeHeaders(headers) {
  const out = {};
  if (!headers) return out;
  const entries = Array.isArray(headers) ? headers : Object.entries(headers);
  for (const [k, v] of entries) {
    if (v === undefined || v === null) continue;
    const lk = String(k).trim().toLowerCase();
    const vals = Array.isArray(v) ? v : [v];
    const joined = vals.map((item) => String(item).replace(/[ \t]*\r?\n[ \t]+/g, ' ').trim()).join(', ');
    out[lk] = lk in out ? `${out[lk]}, ${joined}` : joined;
  }
  return out;
}

function deriveAuthority(urlStr) {
  let u;
  try { u = new URL(urlStr); } catch {
    throw new AAuthResourceError('invalid_input', `invalid request URL: ${urlStr}`);
  }
  const host = u.hostname.toLowerCase();
  return u.port ? `${host}:${u.port}` : host;
}

function derivePath(urlStr) {
  const u = new URL(urlStr);
  return u.pathname || '/';
}

function deriveQuery(urlStr) {
  const u = new URL(urlStr);
  return u.search || '?';
}

export function buildSignatureBase({ method, url, headers, components, signatureParams }) {
  const norm = normalizeHeaders(headers);
  const lines = [];
  for (const comp of components) {
    let val;
    if (comp === '@method') val = String(method).toUpperCase();
    else if (comp === '@authority') val = deriveAuthority(url);
    else if (comp === '@path') val = derivePath(url);
    else if (comp === '@query') val = deriveQuery(url);
    else if (comp.startsWith('@')) {
      throw new AAuthResourceError('invalid_input', `unsupported derived component: ${comp}`);
    } else {
      if (!(comp in norm)) {
        throw new AAuthResourceError('invalid_input', `covered header ${comp} missing from request`);
      }
      val = norm[comp];
    }
    lines.push(`"${comp}": ${val}`);
  }
  lines.push(`"@signature-params": ${signatureParams}`);
  return Buffer.from(lines.join('\n'), 'utf8');
}

export function signHttpRequest({
  method,
  url,
  headers = {},
  body = null,
  privateKey,
  agentToken = null,
  accessToken = null,
  label = DEFAULT_SIGNATURE_LABEL,
  created = Math.floor(Date.now() / 1000),
  nonce = undefined,
  includeNonce = true,
  includeAlg = true,
  extraComponents = []
}) {
  const bodyBuf = body === null || body === undefined
    ? Buffer.alloc(0)
    : (Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8'));
  const working = { ...headers };
  for (const k of Object.keys(working)) {
    const lk = k.toLowerCase();
    if (lk === 'signature-key' || lk === 'signature-input' || lk === 'signature' || (accessToken && lk === 'aauth-access')) {
      delete working[k];
    }
  }
  const out = {};
  if (accessToken) {
    working['AAuth-Access'] = accessToken;
    out['AAuth-Access'] = accessToken;
  }
  if (agentToken) {
    const sigKeyVal = formatSignatureKey(agentToken, { label });
    working['Signature-Key'] = sigKeyVal;
    out['Signature-Key'] = sigKeyVal;
  }

  if (bodyBuf.length > 0) {
    const digestVal = computeContentDigest(bodyBuf);
    for (const k of Object.keys(working)) {
      if (k.toLowerCase() === 'content-digest') delete working[k];
    }
    working['Content-Digest'] = digestVal;
    out['Content-Digest'] = digestVal;
  }

  const norm = normalizeHeaders(working);
  const parsedUrl = new URL(url);
  const components = ['@method', '@authority', '@path'];
  if (parsedUrl.search || url.includes('?')) components.push('@query');
  if (agentToken) components.push('signature-key');
  if (accessToken) components.push('aauth-access');
  if (bodyBuf.length > 0) components.push('content-digest');
  if ('content-type' in norm) components.push('content-type');
  for (const extra of extraComponents) {
    const c = String(extra).trim().toLowerCase();
    if (c && !components.includes(c)) components.push(c);
  }

  const compList = components.map((c) => `"${c}"`).join(' ');
  const paramParts = [`(${compList})`, `created=${created}`];
  if (includeNonce) {
    const n = nonce !== undefined ? String(nonce) : crypto.randomBytes(18).toString('base64url');
    paramParts.push(`nonce=${quoteSfString(n)}`);
  }
  if (includeAlg) {
    paramParts.push(`alg="${RFC9421_ED25519_ALG}"`);
  }
  const signatureParams = paramParts.join(';');
  const sigBase = buildSignatureBase({ method, url, headers: working, components, signatureParams });
  const rawSig = crypto.sign(null, sigBase, privateKey);
  out['Signature-Input'] = `${label}=${signatureParams}`;
  out.Signature = `${label}=:${rawSig.toString('base64')}:`;
  return out;
}

export function verifyHttpSignature({
  method,
  url,
  headers,
  body = null,
  publicJwk,
  label = DEFAULT_SIGNATURE_LABEL,
  now = Math.floor(Date.now() / 1000),
  windowSeconds = DEFAULT_SIGNATURE_WINDOW_SECONDS,
  requireNonce = false,
  requireAlg = false,
  requireSignatureKey = true,
  requireBodyCoverage = true,
  requiredComponents = []
}) {
  try {
    validatePublicJwk(publicJwk, { expectedAlg: 'Ed25519', requireAlg: false });
  } catch (e) {
    throw new AAuthResourceError('invalid_signature', `invalid verification key: ${e.message}`);
  }
  const norm = normalizeHeaders(headers);
  const sigKeyParams = requireSignatureKey
    ? parseSignatureKey(norm['signature-key'], { label }).params
    : null;
  const { components, params, rawParams } = parseSignatureInput(norm['signature-input'], { label });
  const rawSig = parseSignatureBytes(norm.signature, { label });
  if (rawSig.length !== 64) {
    throw new AAuthResourceError('invalid_signature', 'Ed25519 signature must be 64 bytes');
  }

  const compSet = new Set(components);
  if (compSet.size !== components.length) {
    throw new AAuthResourceError('invalid_input', 'duplicate covered components in Signature-Input');
  }

  const parsedUrl = new URL(url);
  const bodyBuf = body === null || body === undefined
    ? Buffer.alloc(0)
    : (Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8'));

  const mustCover = new Set(['@method', '@authority', '@path']);
  if (requireSignatureKey) mustCover.add('signature-key');
  if (parsedUrl.search) mustCover.add('@query');
  if (bodyBuf.length > 0 && requireBodyCoverage) {
    mustCover.add('content-digest');
    if ('content-type' in norm) mustCover.add('content-type');
  }
  for (const extra of requiredComponents) {
    mustCover.add(String(extra).trim().toLowerCase());
  }
  const missing = [...mustCover].filter((c) => !compSet.has(c));
  if (missing.length > 0) {
    throw new AAuthResourceError('invalid_input', `missing required covered components: ${missing.join(', ')}`, {
      requiredInput: [...mustCover]
    });
  }

  if (!Number.isInteger(params.created)) {
    throw new AAuthResourceError('invalid_input', 'Signature-Input missing integer created parameter');
  }
  if (requireAlg && params.alg !== RFC9421_ED25519_ALG) {
    throw new AAuthResourceError('unsupported_algorithm', `Signature-Input alg must be ${RFC9421_ED25519_ALG}`);
  }
  if (params.alg !== undefined && params.alg !== RFC9421_ED25519_ALG) {
    throw new AAuthResourceError('unsupported_algorithm', `unsupported Signature-Input alg: ${params.alg}`);
  }
  if (requireNonce && (typeof params.nonce !== 'string' || !params.nonce)) {
    throw new AAuthResourceError('invalid_input', 'Signature-Input missing required nonce parameter');
  }

  if (params.created > now + windowSeconds) {
    throw new AAuthResourceError('clock_skew', 'Signature-Input created timestamp is ahead of verifier clock');
  }
  if ((now - params.created) > windowSeconds) {
    throw new AAuthResourceError('invalid_signature', 'Signature-Input created timestamp is outside window');
  }

  if (bodyBuf.length > 0 && (compSet.has('content-digest') || 'content-digest' in norm)) {
    if (!verifyContentDigest(norm['content-digest'], bodyBuf)) {
      throw new AAuthResourceError('invalid_signature', 'Content-Digest does not match request body');
    }
  }

  const sigBase = buildSignatureBase({ method, url, headers, components, signatureParams: rawParams });
  const keyObj = crypto.createPublicKey({ key: publicJwk, format: 'jwk' });
  if (!crypto.verify(null, sigBase, keyObj, rawSig)) {
    throw new AAuthResourceError('invalid_signature', 'HTTP message signature verification failed');
  }

  return {
    components,
    params,
    agentToken: sigKeyParams ? sigKeyParams.jwt : null
  };
}

function parsePositiveIntEnv(name, fallback) {
  const raw = String(process.env[name] || '').trim();
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < MIN_SIGNATURE_WINDOW_SECONDS || n > MAX_SIGNATURE_WINDOW_SECONDS) {
    throw new Error(`invalid ${name}: ${raw} (must be integer in [${MIN_SIGNATURE_WINDOW_SECONDS}, ${MAX_SIGNATURE_WINDOW_SECONDS}])`);
  }
  return n;
}

function parseBoolEnv(name, fallback) {
  const raw = String(process.env[name] || '').trim().toLowerCase();
  if (!raw) return fallback;
  if (['1', 'true', 'yes', 'on'].includes(raw)) return true;
  if (['0', 'false', 'no', 'off'].includes(raw)) return false;
  throw new Error(`invalid boolean ${name}: ${raw}`);
}

function resolveHttpsIssuer(url, label) {
  const raw = String(url || '').trim().replace(/\/+$/, '');
  if (!raw) return null;
  let parsed;
  try { parsed = new URL(raw); } catch {
    throw new Error(`invalid ${label} URL: ${raw}`);
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`${label} must use https: ${raw}`);
  }
  return `${parsed.origin}${parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/+$/, '')}`;
}

function normalizeAuthorityEntry(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  return deriveAuthority(s.includes('://') ? s : `https://${s}`);
}

function buildAllowedAuthorities(resolvedResource, acceptedAuthorities) {
  const set = new Set();
  if (resolvedResource) set.add(deriveAuthority(resolvedResource));
  const rawEnv = String(process.env.AAUTH_RESOURCE_AUTHORITIES || '').trim();
  if (rawEnv) {
    for (const part of rawEnv.split(',')) {
      const norm = normalizeAuthorityEntry(part);
      if (norm) set.add(norm);
    }
  }
  if (acceptedAuthorities) {
    for (const entry of acceptedAuthorities) {
      const norm = normalizeAuthorityEntry(entry);
      if (norm) set.add(norm);
    }
  }
  return set;
}

export function aauthResource({
  resourceIssuer = '',
  aauthProvider = null,
  jwksResolver = null,
  acceptedAuthorities = null,
  accessKeyFile = '',
  accessTtlSeconds = DEFAULT_ACCESS_TOKEN_TTL_SECONDS,
  signatureWindowSeconds = undefined,
  requireNonce = undefined,
  requireAlg = undefined,
  now = () => Math.floor(Date.now() / 1000)
} = {}) {
  const resolvedResource = resolveHttpsIssuer(resourceIssuer || aauthProvider?.issuer || '', 'AAuth resource issuer');
  const allowedAuthorities = buildAllowedAuthorities(resolvedResource, acceptedAuthorities);
  const accessIssuer = resolvedResource || 'urn:realityengine:lifecycle';
  const effectiveAccessTtl = Number.isInteger(accessTtlSeconds) && accessTtlSeconds > 0
    ? Math.min(accessTtlSeconds, MAX_TOKEN_TTL_SECONDS)
    : DEFAULT_ACCESS_TOKEN_TTL_SECONDS;
  let accessPrivateKey;
  if (accessKeyFile && fs.existsSync(accessKeyFile)) {
    accessPrivateKey = crypto.createPrivateKey(fs.readFileSync(accessKeyFile));
  } else {
    accessPrivateKey = crypto.generateKeyPairSync('ed25519').privateKey;
    if (accessKeyFile) {
      fs.writeFileSync(accessKeyFile, accessPrivateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
    }
  }
  const rawAccessJwk = crypto.createPublicKey(accessPrivateKey).export({ format: 'jwk' });
  const accessKid = thumbprint(rawAccessJwk);
  const accessPublicJwk = {
    kty: rawAccessJwk.kty,
    crv: rawAccessJwk.crv,
    x: rawAccessJwk.x,
    kid: accessKid,
    alg: 'Ed25519',
    use: 'sig'
  };
  const config = {
    signatureWindowSeconds: signatureWindowSeconds !== undefined
      ? Number(signatureWindowSeconds)
      : parsePositiveIntEnv('RE_AAUTH_SIGNATURE_WINDOW_SECONDS', DEFAULT_SIGNATURE_WINDOW_SECONDS),
    requireNonce: requireNonce !== undefined
      ? Boolean(requireNonce)
      : parseBoolEnv('RE_AAUTH_REQUIRE_NONCE', false),
    requireAlg: requireAlg !== undefined
      ? Boolean(requireAlg)
      : parseBoolEnv('RE_AAUTH_REQUIRE_ALG', false)
  };
  if (
    !Number.isInteger(config.signatureWindowSeconds)
    || config.signatureWindowSeconds < MIN_SIGNATURE_WINDOW_SECONDS
    || config.signatureWindowSeconds > MAX_SIGNATURE_WINDOW_SECONDS
  ) {
    throw new Error(
      `invalid signatureWindowSeconds: ${config.signatureWindowSeconds} `
      + `(must be integer in [${MIN_SIGNATURE_WINDOW_SECONDS}, ${MAX_SIGNATURE_WINDOW_SECONDS}])`
    );
  }

  // Deduplicates seen `(sub, nonce)` entries for 2 × signatureWindowSeconds.
  const seenNonces = new Map();

  function getConfig() {
    return { ...config };
  }

  function setConfig(patch = {}) {
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
      throw new AAuthResourceError('invalid_input', 'verification policy must be a JSON object', { status: 400 });
    }
    let nextWindow = config.signatureWindowSeconds;
    let nextNonce = config.requireNonce;
    let nextAlg = config.requireAlg;
    if (patch.signatureWindowSeconds !== undefined) {
      const n = Number(patch.signatureWindowSeconds);
      if (
        !Number.isInteger(n)
        || n < MIN_SIGNATURE_WINDOW_SECONDS
        || n > MAX_SIGNATURE_WINDOW_SECONDS
      ) {
        throw new AAuthResourceError(
          'invalid_input',
          `signatureWindowSeconds must be an integer in [${MIN_SIGNATURE_WINDOW_SECONDS}, ${MAX_SIGNATURE_WINDOW_SECONDS}]`,
          { status: 400 }
        );
      }
      nextWindow = n;
    }
    if (patch.requireNonce !== undefined) {
      if (typeof patch.requireNonce !== 'boolean') {
        throw new AAuthResourceError('invalid_input', 'requireNonce must be a boolean', { status: 400 });
      }
      nextNonce = patch.requireNonce;
    }
    if (patch.requireAlg !== undefined) {
      if (typeof patch.requireAlg !== 'boolean') {
        throw new AAuthResourceError('invalid_input', 'requireAlg must be a boolean', { status: 400 });
      }
      nextAlg = patch.requireAlg;
    }
    config.signatureWindowSeconds = nextWindow;
    config.requireNonce = nextNonce;
    config.requireAlg = nextAlg;
    return getConfig();
  }

  // Draft-00 `/.well-known/aauth-resource.json` member names + suite extras
  // (owner ruling 2026-12-29).
  function metadata() {
    if (!resolvedResource) return null;
    return {
      issuer: resolvedResource,
      jwks_uri: `${resolvedResource}/.well-known/aauth-jwks.json`,
      access_mode: 'agent-token',
      signature_window: config.signatureWindowSeconds,
      additional_signature_components: ['content-type', 'content-digest'],
      resource: resolvedResource,
      signing_algorithms_supported: ['Ed25519'],
      signature_schemes_supported: ['jwt']
    };
  }

  async function verifyAgentJwt(agentToken, t) {
    let decoded;
    try {
      decoded = decode(agentToken);
    } catch (e) {
      throw new AAuthResourceError('invalid_signature', `malformed agent token: ${e.message}`);
    }
    if (decoded.header.alg !== 'Ed25519') {
      throw new AAuthResourceError('unsupported_algorithm', `agent token alg must be Ed25519, got ${decoded.header.alg}`);
    }
    if (decoded.header.typ !== AGENT_TOKEN_TYP) {
      throw new AAuthResourceError('invalid_signature', `agent token typ must be ${AGENT_TOKEN_TYP}`);
    }
    const iss = decoded.payload.iss;
    if (typeof iss !== 'string' || !iss) {
      throw new AAuthResourceError('issuer_mismatch', 'agent token missing iss');
    }

    let jwk = null;
    if (aauthProvider?.issuer && iss === aauthProvider.issuer) {
      jwk = aauthProvider.jwks().keys.find((k) => k.kid === decoded.header.kid) || null;
      if (!jwk) {
        throw new AAuthResourceError('unknown_key', `unknown Agent Provider kid: ${decoded.header.kid}`);
      }
    } else if (typeof jwksResolver === 'function') {
      const keys = await jwksResolver(iss, decoded.header.kid);
      if (keys === null) {
        throw new AAuthResourceError('issuer_mismatch', `untrusted Agent Provider issuer: ${iss}`);
      }
      jwk = Array.isArray(keys) ? keys.find((k) => k.kid === decoded.header.kid) || null : null;
      if (!jwk) {
        throw new AAuthResourceError('unknown_key', `unknown Agent Provider kid: ${decoded.header.kid}`);
      }
    } else {
      throw new AAuthResourceError('issuer_mismatch', `untrusted Agent Provider issuer: ${iss}`);
    }

    let verified;
    try {
      verified = verify(agentToken, jwk, { allowedAlgs: ['Ed25519'], requireJwkAlg: false });
    } catch (e) {
      throw new AAuthResourceError('invalid_signature', `agent token signature invalid: ${e.message}`);
    }
    const { payload } = verified;
    if (!isValidAgentIdentifier(payload.sub)) {
      throw new AAuthResourceError('invalid_signature', 'agent token sub invalid');
    }
    if (typeof payload.jti !== 'string' || !payload.jti.trim()) {
      throw new AAuthResourceError('invalid_signature', 'agent token jti missing');
    }
    if (!Number.isInteger(payload.iat) || !Number.isInteger(payload.exp)) {
      throw new AAuthResourceError('invalid_signature', 'agent token iat/exp must be integers');
    }
    const lifetime = payload.exp - payload.iat;
    if (lifetime <= 0 || lifetime > MAX_TOKEN_TTL_SECONDS) {
      throw new AAuthResourceError('invalid_signature', `agent token lifetime exceeds maximum (${MAX_TOKEN_TTL_SECONDS}s)`);
    }
    if (payload.exp <= t) {
      throw new AAuthResourceError('expired_jwt', 'agent token expired');
    }
    if (payload.iat > t + config.signatureWindowSeconds) {
      throw new AAuthResourceError('clock_skew', 'agent token iat is in the future');
    }
    if (!payload.cnf || typeof payload.cnf !== 'object' || !payload.cnf.jwk) {
      throw new AAuthResourceError('invalid_signature', 'agent token missing cnf.jwk');
    }
    try {
      validatePublicJwk(payload.cnf.jwk, { expectedAlg: 'Ed25519', requireAlg: false });
    } catch (e) {
      throw new AAuthResourceError('invalid_signature', `agent token cnf.jwk invalid: ${e.message}`);
    }
    if (payload.parent_agent !== undefined) {
      if (!isValidAgentIdentifier(payload.parent_agent) || payload.parent_agent === payload.sub) {
        throw new AAuthResourceError('invalid_signature', 'agent token parent_agent invalid');
      }
      const [parentLocal, parentDomain] = payload.parent_agent.slice('aauth:'.length).split('@');
      const [subLocal, subDomain] = payload.sub.slice('aauth:'.length).split('@');
      if (
        parentLocal.includes('+')
        || subDomain !== parentDomain
        || !subLocal.startsWith(`${parentLocal}+`)
        || subLocal.length <= parentLocal.length + 1
      ) {
        throw new AAuthResourceError(
          'invalid_signature',
          'agent token sub must derive from parent_agent as aauth:<parent-local>+<discriminator>@<parent-domain>'
        );
      }
    }
    return payload;
  }

  // Resource-managed mode (AAUTH-12, AAUTH_PROFILE §5.3): issue & verify
  // key-bound `aa-access+jwt` session tokens bound to the agent's verified
  // `cnf.jwk`, frame (`frm`), continuation (`knt`), and step scopes (`scope`).
  function issueAccessToken({ sub, parentAgent = null, cnfJwk, frameId, continuationId, scopes, agentExp = null }) {
    if (!isValidAgentIdentifier(sub)) {
      throw new AAuthResourceError('invalid_signature', 'invalid agent sub for AAuth-Access');
    }
    validatePublicJwk(cnfJwk, { expectedAlg: 'Ed25519', requireAlg: false });
    if (typeof frameId !== 'string' || !frameId || typeof continuationId !== 'string' || !continuationId) {
      throw new AAuthResourceError('invalid_input', 'frameId and continuationId required for AAuth-Access');
    }
    const scopeList = Array.isArray(scopes) ? scopes.filter((s) => typeof s === 'string' && s) : [];
    const t = now();
    let exp = t + effectiveAccessTtl;
    if (Number.isInteger(agentExp)) exp = Math.min(exp, agentExp);
    if (exp <= t) {
      throw new AAuthResourceError('expired_jwt', 'agent token already expired');
    }
    const normalizedCnfJwk = {
      kty: cnfJwk.kty,
      crv: cnfJwk.crv,
      x: cnfJwk.x,
      kid: cnfJwk.kid || thumbprint(cnfJwk),
      alg: 'Ed25519',
      use: 'sig'
    };
    const token = sign(
      { alg: 'Ed25519', typ: ACCESS_TOKEN_TYP, kid: accessKid },
      {
        iss: accessIssuer,
        aud: accessIssuer,
        sub,
        ...(parentAgent ? { parent_agent: parentAgent } : {}),
        frm: frameId,
        knt: continuationId,
        scope: scopeList.join(' '),
        cnf: { jwk: normalizedCnfJwk },
        jti: crypto.randomUUID(),
        iat: t,
        exp
      },
      accessPrivateKey
    );
    return { token, expiresAt: exp, kid: accessKid };
  }

  function verifyAccessToken(accessToken, t) {
    if (typeof accessToken !== 'string' || !COMPACT_JWS_RE.test(accessToken.trim())) {
      throw new AAuthResourceError('invalid_signature', 'malformed AAuth-Access token');
    }
    const raw = accessToken.trim();
    let decoded;
    try {
      decoded = decode(raw);
    } catch (e) {
      throw new AAuthResourceError('invalid_signature', `malformed AAuth-Access token: ${e.message}`);
    }
    if (decoded.header.alg !== 'Ed25519') {
      throw new AAuthResourceError('unsupported_algorithm', `AAuth-Access alg must be Ed25519, got ${decoded.header.alg}`);
    }
    if (decoded.header.typ !== ACCESS_TOKEN_TYP) {
      throw new AAuthResourceError('invalid_signature', `AAuth-Access typ must be ${ACCESS_TOKEN_TYP}`);
    }
    if (decoded.header.kid !== accessKid) {
      throw new AAuthResourceError('unknown_key', `unknown AAuth-Access kid: ${decoded.header.kid}`);
    }
    let verified;
    try {
      verified = verify(raw, accessPublicJwk, { allowedAlgs: ['Ed25519'], requireJwkAlg: true });
    } catch (e) {
      throw new AAuthResourceError('invalid_signature', `AAuth-Access signature invalid: ${e.message}`);
    }
    const { payload } = verified;
    if (payload.iss !== accessIssuer || payload.aud !== accessIssuer) {
      throw new AAuthResourceError('issuer_mismatch', 'AAuth-Access issuer/audience mismatch');
    }
    if (!isValidAgentIdentifier(payload.sub)) {
      throw new AAuthResourceError('invalid_signature', 'AAuth-Access sub invalid');
    }
    if (typeof payload.frm !== 'string' || !payload.frm || typeof payload.knt !== 'string' || !payload.knt || typeof payload.scope !== 'string') {
      throw new AAuthResourceError('invalid_signature', 'AAuth-Access missing frame capability claims');
    }
    if (!Number.isInteger(payload.iat) || !Number.isInteger(payload.exp)) {
      throw new AAuthResourceError('invalid_signature', 'AAuth-Access iat/exp must be integers');
    }
    if (payload.exp <= t) {
      throw new AAuthResourceError('expired_jwt', 'AAuth-Access token expired');
    }
    if (payload.iat > t + config.signatureWindowSeconds) {
      throw new AAuthResourceError('clock_skew', 'AAuth-Access iat is in the future');
    }
    if (!payload.cnf || typeof payload.cnf !== 'object' || !payload.cnf.jwk) {
      throw new AAuthResourceError('invalid_signature', 'AAuth-Access missing cnf.jwk');
    }
    try {
      validatePublicJwk(payload.cnf.jwk, { expectedAlg: 'Ed25519', requireAlg: false });
    } catch (e) {
      throw new AAuthResourceError('invalid_signature', `AAuth-Access cnf.jwk invalid: ${e.message}`);
    }
    return payload;
  }

  function recordNonceOrThrow(sub, nonce, t) {
    if (typeof nonce === 'string' && nonce) {
      for (const [k, expAt] of seenNonces.entries()) {
        if (expAt <= t) seenNonces.delete(k);
      }
      const replayKey = `${sub}:${nonce}`;
      if (seenNonces.has(replayKey)) {
        throw new AAuthResourceError('invalid_signature', 'Signature-Input nonce replay detected');
      }
      seenNonces.set(replayKey, t + config.signatureWindowSeconds * 2);
    }
  }

  // Deduplicates captured `(jti, Signature)` pairs for `AAuth-Access` requests
  // over 2 × window even when `requireNonce=false`, while still allowing the
  // holder to sign distinct requests within its frame step.
  const seenAccessSigs = new Map();
  function recordAccessReplayOrThrow(jti, signatureHeader, t) {
    for (const [k, expAt] of seenAccessSigs.entries()) {
      if (expAt <= t) seenAccessSigs.delete(k);
    }
    const sigDigest = crypto.createHash('sha256').update(String(signatureHeader || ''), 'utf8').digest('hex');
    const replayKey = `${jti}:${sigDigest}`;
    if (seenAccessSigs.has(replayKey)) {
      throw new AAuthResourceError('invalid_signature', 'AAuth-Access request signature replay detected');
    }
    seenAccessSigs.set(replayKey, t + config.signatureWindowSeconds * 2);
  }

  async function verifyRequest({ method, url, headers, body = null }) {
    const norm = normalizeHeaders(headers);
    const hasBody = body !== null && body !== undefined && (Buffer.isBuffer(body) ? body.length > 0 : String(body).length > 0);
    const hasAccessHeader = Boolean(norm['aauth-access']);
    const required = ['@method', '@authority', '@path'];
    if (String(url).includes('?')) required.push('@query');
    required.push(hasAccessHeader ? 'aauth-access' : 'signature-key');
    if (hasBody) {
      required.push('content-digest');
      if ('content-type' in norm) required.push('content-type');
    }

    if (hasAccessHeader) {
      if (!norm['signature-input'] || !norm.signature) {
        throw new AAuthResourceError(
          'invalid_input',
          'AAuth-Access requires RFC 9421 Signature-Input and Signature bound to cnf.jwk',
          { requiredInput: required }
        );
      }
    } else if (!norm['signature-key'] || !norm['signature-input'] || !norm.signature) {
      throw new AAuthResourceError(
        'invalid_input',
        'AAuth signed request headers (Signature-Key, Signature-Input, Signature) required',
        { requiredInput: required }
      );
    }

    // Bind signed @authority to this resource (RFC 9421 §7.2; AAUTH-11).
    // Agent tokens carry no `aud`, so @authority is the sole resource binding
    // preventing cross-resource replay within the signature window.
    if (allowedAuthorities.size === 0) {
      throw new AAuthResourceError('invalid_signature', 'AAuth resource authority is not configured');
    }
    const reqAuthority = deriveAuthority(url);
    if (!allowedAuthorities.has(reqAuthority)) {
      throw new AAuthResourceError(
        'invalid_signature',
        `request @authority ${reqAuthority} does not match this resource`
      );
    }

    const t = now();

    // Path A: Resource-managed mode (`AAuth-Access: <aa-access+jwt>` + RFC 9421
    // signature under `cnf.jwk`, covering `"aauth-access"`).
    if (hasAccessHeader) {
      const accessClaims = verifyAccessToken(norm['aauth-access'], t);
      const httpVerified = verifyHttpSignature({
        method,
        url,
        headers,
        body,
        publicJwk: accessClaims.cnf.jwk,
        now: t,
        windowSeconds: config.signatureWindowSeconds,
        requireNonce: config.requireNonce,
        requireAlg: config.requireAlg,
        requireSignatureKey: false,
        requireBodyCoverage: true,
        requiredComponents: ['aauth-access']
      });
      const nonce = httpVerified.params.nonce;
      recordNonceOrThrow(accessClaims.sub, nonce, t);
      recordAccessReplayOrThrow(accessClaims.jti, norm.signature, t);
      return {
        mode: 'aauth-access',
        sub: accessClaims.sub,
        iss: accessClaims.iss,
        parentAgent: accessClaims.parent_agent || null,
        jti: accessClaims.jti,
        cnfKid: thumbprint(accessClaims.cnf.jwk),
        cnfJwk: accessClaims.cnf.jwk,
        exp: accessClaims.exp,
        nonce: nonce || null,
        accessToken: norm['aauth-access'].trim(),
        capability: {
          sub: accessClaims.sub,
          frm: accessClaims.frm,
          knt: accessClaims.knt,
          scope: accessClaims.scope
        }
      };
    }

    // Path B: `Signature-Key: sig=jwt; jwt="<token>"` (supports `aa-agent+jwt`
    // and key-bound `aa-access+jwt`).
    const { params: sigKeyParams } = parseSignatureKey(norm['signature-key']);
    let peekTyp = null;
    try { peekTyp = decode(sigKeyParams.jwt).header.typ; } catch { /* handled below */ }

    if (peekTyp === ACCESS_TOKEN_TYP) {
      const accessClaims = verifyAccessToken(sigKeyParams.jwt, t);
      const httpVerified = verifyHttpSignature({
        method,
        url,
        headers,
        body,
        publicJwk: accessClaims.cnf.jwk,
        now: t,
        windowSeconds: config.signatureWindowSeconds,
        requireNonce: config.requireNonce,
        requireAlg: config.requireAlg,
        requireBodyCoverage: true
      });
      const nonce = httpVerified.params.nonce;
      recordNonceOrThrow(accessClaims.sub, nonce, t);
      recordAccessReplayOrThrow(accessClaims.jti, norm.signature, t);
      return {
        mode: 'aauth-access',
        sub: accessClaims.sub,
        iss: accessClaims.iss,
        parentAgent: accessClaims.parent_agent || null,
        jti: accessClaims.jti,
        cnfKid: thumbprint(accessClaims.cnf.jwk),
        cnfJwk: accessClaims.cnf.jwk,
        exp: accessClaims.exp,
        nonce: nonce || null,
        accessToken: sigKeyParams.jwt,
        capability: {
          sub: accessClaims.sub,
          frm: accessClaims.frm,
          knt: accessClaims.knt,
          scope: accessClaims.scope
        }
      };
    }

    const agentClaims = await verifyAgentJwt(sigKeyParams.jwt, t);

    const httpVerified = verifyHttpSignature({
      method,
      url,
      headers,
      body,
      publicJwk: agentClaims.cnf.jwk,
      now: t,
      windowSeconds: config.signatureWindowSeconds,
      requireNonce: config.requireNonce,
      requireAlg: config.requireAlg,
      requireBodyCoverage: true
    });

    const nonce = httpVerified.params.nonce;
    recordNonceOrThrow(agentClaims.sub, nonce, t);

    return {
      mode: 'aauth',
      sub: agentClaims.sub,
      iss: agentClaims.iss,
      parentAgent: agentClaims.parent_agent || null,
      jti: agentClaims.jti,
      cnfKid: thumbprint(agentClaims.cnf.jwk),
      cnfJwk: agentClaims.cnf.jwk,
      exp: agentClaims.exp,
      nonce: nonce || null,
      agentToken: sigKeyParams.jwt
    };
  }

  return {
    issuer: resolvedResource,
    accessPublicJwk: () => ({ ...accessPublicJwk }),
    issueAccessToken,
    verifyAccessToken,
    getConfig,
    setConfig,
    metadata,
    verifyRequest
  };
}
