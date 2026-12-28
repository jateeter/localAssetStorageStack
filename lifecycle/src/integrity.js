// Integrity for the lifecycle service (ROADMAP phase 3, A3).
//
// - canonical(): RFC 8785 (JCS) canonical JSON, the form receipts are signed in.
// - receiptSigner(): Ed25519 receipts over that form, the public key served at
//   /keys, so a receipt verifies offline with nothing but the key.
// - eventLog(): the append-only history, one JSON line per event, fsynced
//   before the request that caused it is answered, each line chained to the
//   previous one by hash so a rewritten past is detectable.
// - podClient(): the service's own reads and writes of a pod document: the
//   exact bytes, their SHA-256 and the ETag, and writes conditional on the
//   pinned ETag (If-Match).
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { thumbprint, validatePublicJwk } from './jose.js';

export class IntegrityError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

// --- RFC 8785 ---------------------------------------------------------------------

// Object members sorted by their names' UTF-16 code units (the default string
// sort), numbers in ECMAScript form (JSON.stringify's), strings escaped as
// JSON.stringify escapes them. Non-finite numbers and non-JSON values refuse.
export function canonical(value) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('canonical JSON has no non-finite numbers');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  throw new TypeError(`canonical JSON cannot hold a ${typeof value}`);
}

export const sha256 = (bytes) => crypto.createHash('sha256').update(bytes).digest('hex');

// --- receipts ---------------------------------------------------------------------

const loadOrCreateEd25519 = (keyFile) => {
  if (keyFile && fs.existsSync(keyFile)) return crypto.createPrivateKey(fs.readFileSync(keyFile));
  const key = crypto.generateKeyPairSync('ed25519').privateKey;
  if (keyFile) {
    fs.writeFileSync(`${keyFile}.tmp`, key.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
    fs.renameSync(`${keyFile}.tmp`, keyFile);
  }
  return key;
};

export function receiptSigner({ keyFile = '' } = {}) {
  const privateKey = loadOrCreateEd25519(keyFile);
  const jwk = crypto.createPublicKey(privateKey).export({ format: 'jwk' });
  const kid = thumbprint(jwk);
  const publicJwk = { ...jwk, kid, alg: 'Ed25519', use: 'sig' };
  return {
    kid,
    jwks: { keys: [publicJwk] },
    // The receipt is the body plus `kid`; `signature` signs its canonical form.
    sign(body) {
      const unsigned = { ...body, kid };
      const signature = crypto.sign(null, Buffer.from(canonical(unsigned)), privateKey).toString('base64url');
      return { ...unsigned, signature };
    },
    // A governance document (RealityEngine_Machines governance-common `proof`):
    // the same key, Ed25519 over the RFC 8785 form of the document without
    // `proof`, carried as { canonicalization, signatureAlgorithm, kid, signature }.
    signDocument(doc) {
      const { proof: _ignored, ...unsigned } = doc;
      const signature = crypto.sign(null, Buffer.from(canonical(unsigned)), privateKey).toString('base64url');
      return { ...unsigned, proof: { canonicalization: 'RFC8785', signatureAlgorithm: 'Ed25519', kid, signature } };
    },
    verifyDocument(doc) { return verifyDocument(doc, { keys: [publicJwk] }); }
  };
}

// Offline verification: the receipt and a JWKS (GET /keys), nothing else.
export function verifyReceipt(receipt, jwks) {
  if (!receipt || typeof receipt.signature !== 'string') return false;
  const key = (jwks?.keys || []).find((k) => k.kid === receipt.kid);
  if (!key) return false;
  const { signature, ...unsigned } = receipt;
  try {
    validatePublicJwk(key, { expectedAlg: 'Ed25519', requireAlg: true });
    const pub = crypto.createPublicKey({ key: { kty: key.kty, crv: key.crv, x: key.x }, format: 'jwk' });
    return crypto.verify(null, Buffer.from(canonical(unsigned)), pub, Buffer.from(signature, 'base64url'));
  } catch { return false; }
}

// A governance document's `proof`, offline: the document and a JWKS.
export function verifyDocument(doc, jwks) {
  const p = doc?.proof;
  if (!p || p.canonicalization !== 'RFC8785' || p.signatureAlgorithm !== 'Ed25519' || typeof p.signature !== 'string') return false;
  const key = (jwks?.keys || []).find((k) => k.kid === p.kid);
  if (!key) return false;
  const { proof: _p, ...unsigned } = doc;
  try {
    validatePublicJwk(key, { expectedAlg: 'Ed25519', requireAlg: true });
    const pub = crypto.createPublicKey({ key: { kty: key.kty, crv: key.crv, x: key.x }, format: 'jwk' });
    return crypto.verify(null, Buffer.from(canonical(unsigned)), pub, Buffer.from(p.signature, 'base64url'));
  } catch { return false; }
}

// --- the event log ------------------------------------------------------------------

const GENESIS = '0'.repeat(64);

// One line per event: { seq, at, prev, ...event, hash }, where `hash` is the
// SHA-256 of the line's canonical form without `hash`, and `prev` the hash of
// the line before (GENESIS for the first). append() returns once the line is
// on disk (fsync).
//
// A pruned log (retention.js, #73) begins with a checkpoint line,
// { checkpoint: { seq, hash, prunedAt } }: the seq and hash of the last line
// removed. The chain is verified from it, and read() leaves it out.
export function eventLog({ file = '', now = () => new Date().toISOString() } = {}) {
  let seq = 0;
  let prev = GENESIS;
  const mem = [];
  if (file && fs.existsSync(file)) {
    const check = verifyLog(fs.readFileSync(file, 'utf8'));
    if (!check.ok) throw new Error(`event log ${file} is broken at line ${check.line}: ${check.error}`);
    seq = check.seq;
    prev = check.last;
  }
  const fd = file ? fs.openSync(file, 'a', 0o600) : null;
  return {
    append(event) {
      const line = { seq: seq + 1, at: now(), prev, ...event };
      line.hash = sha256(canonical(line));
      const text = `${JSON.stringify(line)}\n`;
      if (fd !== null) { fs.writeSync(fd, text); fs.fsyncSync(fd); } else mem.push(text);
      seq += 1;
      prev = line.hash;
      return line;
    },
    read(filter = () => true) {
      const text = file ? fs.readFileSync(file, 'utf8') : mem.join('');
      return text.split('\n').filter(Boolean).map((l) => JSON.parse(l)).filter((e) => !e.checkpoint).filter(filter);
    },
    get head() { return { seq, hash: prev }; },
    close() { if (fd !== null) fs.closeSync(fd); }
  };
}

// Checks every line's hash and its link to the one before, from GENESIS or
// from the checkpoint a pruned log begins with. `count` is the lines checked,
// `seq` the last line's sequence number.
export function verifyLog(text) {
  let prev = GENESIS;
  let count = 0;
  let base = 0;
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    if (!lines[i]) { if (i === lines.length - 1) break; return { ok: false, line: i + 1, error: 'empty line' }; }
    let entry;
    try { entry = JSON.parse(lines[i]); } catch { return { ok: false, line: i + 1, error: 'not JSON' }; }
    if (entry.checkpoint) {
      const c = entry.checkpoint;
      if (i !== 0) return { ok: false, line: i + 1, error: 'a checkpoint after the first line' };
      if (!Number.isInteger(c.seq) || c.seq < 1 || typeof c.hash !== 'string' || !/^[0-9a-f]{64}$/.test(c.hash)) {
        return { ok: false, line: 1, error: 'malformed checkpoint' };
      }
      prev = c.hash;
      base = c.seq;
      continue;
    }
    const { hash, ...rest } = entry;
    if (entry.seq !== base + count + 1) return { ok: false, line: i + 1, error: `sequence ${entry.seq}, expected ${base + count + 1}` };
    if (entry.prev !== prev) return { ok: false, line: i + 1, error: 'chain broken' };
    if (sha256(canonical(rest)) !== hash) return { ok: false, line: i + 1, error: 'hash mismatch' };
    prev = hash;
    count += 1;
  }
  return { ok: true, count, seq: base + count, last: prev };
}

// Removes the lines committed before `at` (an ISO time), replacing them with a
// checkpoint, in one durable replace (tmp, fsync, rename, as Store.save). Lines
// are in commit order, so what stays is a contiguous tail and stays a chain.
// Refuses a log that does not verify: nothing broken is ever rewritten.
export function pruneLogBefore(file, at, now = () => new Date().toISOString()) {
  const text = fs.readFileSync(file, 'utf8');
  const check = verifyLog(text);
  if (!check.ok) throw new Error(`event log ${file} is broken at line ${check.line}: ${check.error}; not pruned`);
  const lines = text.split('\n').filter(Boolean);
  let cut = lines.length && JSON.parse(lines[0]).checkpoint ? 1 : 0;
  const first = cut;
  while (cut < lines.length && JSON.parse(lines[cut]).at < at) cut += 1;
  if (cut === first) return { removed: 0, kept: lines.length - first };
  const last = JSON.parse(lines[cut - 1]);
  const checkpoint = JSON.stringify({ checkpoint: { seq: last.seq, hash: last.hash, prunedAt: now() } });
  const tmp = `${file}.tmp`;
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    fs.writeFileSync(fd, [checkpoint, ...lines.slice(cut)].map((l) => `${l}\n`).join(''));
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
  const dir = fs.openSync(path.dirname(file), 'r');
  try { fs.fsyncSync(dir); } finally { fs.closeSync(dir); }
  return { removed: cut - first, kept: lines.length - cut, checkpoint: { seq: last.seq, hash: last.hash } };
}

// --- pod reads and writes -------------------------------------------------------------

// `fetchImpl` is the service identity's DPoP-bound fetch. read() answers the
// exact bytes, their SHA-256 and the ETag; write() is conditional on `ifMatch`
// and refuses when the pod has moved on.
export function podClient({ fetchImpl }) {
  return {
    async read(url) {
      const r = await fetchImpl(url, { headers: { accept: '*/*' } });
      if (r.status === 401 || r.status === 403) {
        throw new IntegrityError(409, `the lifecycle service cannot read ${url} (${r.status}): the document must be in a container that grants it read access`);
      }
      if (r.status === 404) throw new IntegrityError(409, `${url} does not exist in the pod`);
      if (!r.ok) throw new IntegrityError(502, `pod read ${url}: ${r.status}`);
      const bytes = Buffer.from(await r.arrayBuffer());
      const etag = r.headers.get('etag');
      if (!etag) throw new IntegrityError(502, `pod read ${url}: no ETag`);
      return { etag, hash: sha256(bytes), bytes, contentType: r.headers.get('content-type') || 'application/octet-stream' };
    },
    // A new document only: refused if anything is already there.
    async create(url, bytes, { contentType }) {
      const r = await fetchImpl(url, { method: 'PUT', headers: { 'content-type': contentType, 'if-none-match': '*' }, body: bytes });
      if (r.status === 412) throw new IntegrityError(409, `${url} already exists`);
      if (!r.ok) throw new IntegrityError(502, `pod create ${url}: ${r.status}`);
      return { etag: r.headers.get('etag') };
    },
    async write(url, bytes, { ifMatch, contentType }) {
      if (!ifMatch) throw new IntegrityError(500, 'a pod write needs the pinned ETag');
      const r = await fetchImpl(url, { method: 'PUT', headers: { 'content-type': contentType, 'if-match': ifMatch }, body: bytes });
      if (r.status === 412) throw new IntegrityError(409, 'pod changed since pin');
      if (!r.ok) throw new IntegrityError(502, `pod write ${url}: ${r.status}`);
      return { etag: r.headers.get('etag') };
    }
  };
}
