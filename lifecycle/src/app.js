import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Raw, mountFrames } from './frames.js';
import { mountKlines } from './klines.js';
import { mountLanes } from './lanes.js';
import { workflowMetrics } from './metrics.js';
import { mountInbox } from './inbox.js';
import { mountEgress } from './egress.js';
import { reviewAccess } from './access.js';
import { judgedUnder, reviewRules as enactReviewRules } from './review-rules.js';
import { mountLibrary, sigalgsOf } from './library.js';
import { mountAsks } from './asks.js';
import { IntegrityError, eventLog, receiptSigner, verifyReceipt } from './integrity.js';
import { AuthError, capabilityIssuer, isCapability, roleList, serviceTokens, solidOidcVerifier } from './identity.js';
import { AAuthError, agentProvider } from './aauth-provider.js';
import { AAuthResourceError, aauthResource } from './aauth-resource.js';

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const id = (p) => `${p}-${crypto.randomUUID()}`;
const now = () => new Date().toISOString();

// TLS under RealityEngine_CI config/transport-profile.json (RealityEngine_CI#668):
// TLS 1.3 only, the profile's AEAD suites, the post-quantum hybrid group first.
export const TLS_PROFILE = {
  minVersion: 'TLSv1.3',
  maxVersion: 'TLSv1.3',
  ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
  ecdhCurve: 'X25519MLKEM768:X25519:secp384r1'
};
// The signature schemes come from this service's asset library
// (library/transport-profile/signature-algorithms.json; owner, 2026-12-14).
// When `requestCert` is true (strict mTLS enrollment listener, AAUTH-07), Node's
// default certificate verification stays enabled so untrusted or missing client
// certificates are rejected at the TLS 1.3 handshake layer.
export const tlsServerOptions = ({ key, cert, ca = null, crl = null, requestCert = false }) => ({
  ...TLS_PROFILE,
  sigalgs: sigalgsOf(),
  key,
  cert,
  ...(requestCert ? { ca, ...(crl ? { crl } : {}), requestCert: true } : {})
});

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const need = (cond, status, msg) => { if (!cond) throw new HttpError(status, msg); };

export class Store {
  constructor(file) {
    this.file = file;
    this.d = { assets: {}, findings: {}, dispositions: {}, receipts: {}, roles: {}, frames: {}, heads: {}, egress: {}, asks: {} };
    if (file && fs.existsSync(file)) {
      const text = fs.readFileSync(file, 'utf8');
      let saved;
      try { saved = JSON.parse(text); } catch (e) {
        // Refuse to start, naming the file, rather than crash-loop on a parse
        // error. An unreadable state is never replaced by an empty one here:
        // the operator restores it or moves it aside (the event log is kept).
        const blank = text.length > 0 && !/[^\u0000]/.test(text);
        throw new Error(`state ${file} is unreadable (${text.length} bytes${blank ? ', all zero bytes: a write lost to a full disk' : ''}): ` +
          `${e.message}. Restore it, or move it aside to start with empty state; the event log is not touched.`);
      }
      this.d = { ...this.d, ...saved };
    }
  }
  // Durable replace: the new state is on disk before it replaces the old, so a
  // write that fails (a full disk) leaves the old state, never a zero-filled
  // one. Docker's VM disk can accept a write the host cannot keep; an fsync
  // surfaces that before the rename (2026-12-04, 27 MB of zero bytes).
  save() {
    if (!this.file) return;
    const tmp = `${this.file}.tmp`;
    const fd = fs.openSync(tmp, 'w', 0o600);
    try {
      fs.writeFileSync(fd, JSON.stringify(this.d));
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, this.file);
    const dir = fs.openSync(path.dirname(this.file), 'r');
    try { fs.fsyncSync(dir); } finally { fs.closeSync(dir); }
  }
}

function validPodUrl(u, allowedOrigin) {
  let p;
  try { p = new URL(u); } catch { return false; }
  return p.protocol === 'https:' && (!allowedOrigin || p.origin === allowedOrigin);
}

// Principals (ROADMAP phase 2): `tokens` holds the service tokens (admin,
// registrar, engine, egress, guardian); people come from Solid-OIDC tokens checked by `verifyPerson`
// (solidOidcVerifier, trusting assets-css) with roles from `roles`; agents carry
// capability tokens from `capabilities`.
//
// Integrity (ROADMAP phase 3): `pod` (integrity.podClient) is how the service
// reads and writes pod documents itself; `receipts` (integrity.receiptSigner)
// signs every receipt with Ed25519 over RFC 8785; `log` (integrity.eventLog) is
// the append-only, fsynced history every change is written to before it is
// answered.
export function createApp({ tokens, store = new Store(), podOrigin = '', registryFile = '', tls = null,
  verifyPerson = null, rolesFile = '', capabilities = capabilityIssuer(), identityStatus = () => null,
  pod = null, receipts = receiptSigner(), log = eventLog(),
  // Whether an engine instance carries a template, for a continuation's rule 7:
  // 'carries', 'missing' or 'unchecked' (no instance registry configured).
  // Defaults to the engine link's answer.
  engineCheck = null,
  // The link to the engines through the instance registry (engines.js):
  // rule 7, reserved cells and the PE sources of frame lanes (phase 6).
  link = { configured: false },
  // Where each committed event line goes besides the log, for Loki (phase 10);
  // server.js writes it to stdout.
  eventOut = null,
  // The pods' side of the asset inboxes (inbox.inboxClient, ROADMAP phase 5):
  // dokieli's annotation notifications become findings. Unset, assets get no
  // inbox. inboxOpts is a test-only seam forwarded to mountInbox.
  inbox = null, inboxOpts = {},
  // Review access (access.accessClient, ROADMAP phase 5; owner 2026-11-11):
  // the resuming role reads a frame's documents while it is parked for them.
  // serviceWebId is this service's WebID, kept on those ACLs. Unset, no ACL is
  // written.
  access = null, serviceWebId = () => null,
  // K-line frames (klines.js; RealityEngine_CI#972): each instance's sole-use
  // starter key by instance UUID, each instance's pod and its WebID, the
  // preparer WebID when an instance's pod names none, and the sandbox-lane
  // instance UUIDs, which start nothing.
  klines = {},
  // The domains' review rules (review-rules.loadReviewRules; owner 2026-12-14,
  // localAssetStorageStack#8): loaded from REVIEW_RULES_DIR. Unset, every frame
  // is held to the baseline.
  reviewRulesLoaded = { byDomain: new Map(), byDelimiter: new Map() },
  // Cryptographic HMAC-SHA256 voter keys (Map<instanceUuid, Buffer> or hex object)
  // used by evaluateFrameEntryPolicy to verify 5-of-5 CI#929 signatures on POST /frames.
  voterKeys = null,
  // AAuth Agent Provider (AAUTH-06/07/08, D1/D2): discovery metadata, Ed25519
  // JWKS, key rotation with overlap window, and mTLS token issuance.
  aauth = agentProvider(),
  // AAuth Resource Role (AAUTH-11/12): RFC 9421 + Signature-Key (jwt) request
  // verifier, key-bound AAuth-Access session tokens, 401 challenge headers, and
  // /.well-known/aauth-resource.json.
  aauthRes = null,
  // D5 (AAUTH-12): legacy D8 Bearer step capability is retired by default.
  // Explicit opt-in only during Phase C migration; certification runs with false.
  allowLegacyBearerCapability = process.env.AAUTH_ALLOW_LEGACY_BEARER_CAPABILITY === 'true' }) {
  const resource = aauthRes || aauthResource({ aauthProvider: aauth });
  engineCheck ||= link.configured ? (e, t) => link.carries(e, t) : async () => 'unchecked';
  const d = () => store.d;
  const receipt = (type, body) => {
    const r = receipts.sign({ id: id('rcpt'), type, issuedAt: now(), ...body });
    d().receipts[r.id] = r;
    return r;
  };
  // Who did it, for the history.
  const actor = (p) => (p.kind === 'person' ? p.webId : p.kind === 'agent' ? (p.aauth ? p.aauth.sub : `${p.capability.sub}:${p.capability.frm}`) : p.roles[0]);
  // The history first (fsynced), then the state snapshot: a crash between the
  // two leaves an event the snapshot lacks, never a change with no history.
  // Frames a change touched, so their lanes are re-pushed before it is answered.
  let touched = null;
  const metrics = workflowMetrics({ d, log });
  const commit = (event) => {
    const line = log.append(event);
    store.save();
    metrics.observe(line);
    if (eventOut) eventOut(line);
    if (touched && event.frameId) touched.add(event.frameId);
  };
  // Changes run one at a time (see the handler).
  let queue = Promise.resolve();
  const serial = (fn) => { const next = queue.then(fn, fn); queue = next.catch(() => {}); return next; };
  const inboxes = inbox ? mountInbox({ d, commit: (e) => commit(e), serial, now, id, sha256 }, inbox, inboxOpts) : null;
  const readPod = async (url) => {
    need(pod, 503, 'the service cannot read pods (no service identity)');
    return pod.read(url);
  };
  const asset = (aid) => { const a = d().assets[aid]; need(a, 404, 'asset not found'); return a; };

  const serviceRole = serviceTokens(tokens);
  // Sole-use starter keys: a token names its instance.
  const starterDigests = Object.entries(klines.starterTokens || {}).map(([uuid, tok]) => {
    if (Buffer.byteLength(tok) < 32) throw new Error(`the starter token of ${uuid} is shorter than 32 bytes`);
    return [uuid, crypto.createHash('sha256').update(tok).digest()];
  });
  const starterInstance = (token) => {
    const d = crypto.createHash('sha256').update(token).digest();
    let found = null;
    for (const [uuid, digest] of starterDigests) if (crypto.timingSafeEqual(d, digest)) found = uuid;
    return found;
  };
  const roles = roleList({ file: rolesFile, overrides: d().roles });
  const holders = (role) => Object.entries(roles.all()).filter(([, rs]) => rs.includes(role)).map(([w]) => w);
  const reviews = access ? reviewAccess({ d, commit: (e) => commit(e), holders, serviceWebId }, access) : null;
  const rules = enactReviewRules({ d, loaded: reviewRulesLoaded });

  // Resolves the caller to one principal: { kind: 'service', roles: [role] },
  // { kind: 'person', webId, roles } or { kind: 'agent', roles, aauth?, capability? }.
  const authenticate = async (req, path, rawBody) => {
    const hasAauthSig = Boolean(
      req.headers['aauth-access'] || req.headers['signature-key'] || req.headers['signature-input'] || req.headers.signature
    );
    if (hasAauthSig) {
      // Lifecycle is TLS-only on the lane; the derived scheme is not covered by
      // an RFC 9421 signature component (verifyRequest binds @authority to this
      // resource's issuer / AAUTH_RESOURCE_AUTHORITIES).
      const fullUrl = `${tls ? 'https' : 'http'}://${req.headers.host || 'localhost'}${req.url}`;
      const verified = await resource.verifyRequest({
        method: req.method,
        url: fullUrl,
        headers: req.headers,
        body: rawBody
      });
      return {
        kind: 'agent',
        roles: ['agent'],
        aauth: verified,
        ...(verified.capability ? { capability: verified.capability } : {})
      };
    }
    const h = req.headers.authorization || '';
    if (h.startsWith('DPoP ')) {
      need(verifyPerson, 401, 'Solid-OIDC sign-in is not configured');
      const url = `${tls ? 'https' : 'http'}://${req.headers.host}${path}`;
      const { webId } = await verifyPerson({ authorization: h, dpop: req.headers.dpop, method: req.method, url });
      return { kind: 'person', webId, roles: roles.of(webId) };
    }
    const t = h.startsWith('Bearer ') ? h.slice(7) : '';
    if (!t) {
      throw new AAuthResourceError('invalid_input', 'unauthorized', {
        requiredInput: ['@method', '@authority', '@path', 'signature-key']
      });
    }
    if (isCapability(t)) {
      if (!allowLegacyBearerCapability) {
        throw new AAuthResourceError(
          'invalid_input',
          'legacy Bearer step capability is disabled (D5; use AAuth signed requests)',
          { requiredInput: ['@method', '@authority', '@path', 'signature-key'] }
        );
      }
      return { kind: 'agent', roles: ['agent'], capability: capabilities.check(t) };
    }
    const instance = starterInstance(t);
    if (instance) return { kind: 'service', roles: ['starter'], instance };
    const role = serviceRole(t);
    need(role, 401, 'unauthorized');
    return { kind: 'service', roles: [role] };
  };
  // `admin` manages roles and nothing else: it implies no other role.
  const allow = (principal, ...wanted) => need(principal.roles.some((r) => wanted.includes(r)), 403, 'forbidden');
  // A person's identity comes from the token, never the body: a body naming
  // someone else is refused.
  const self = (principal, claimed, field) => {
    need(claimed === undefined || claimed === null || claimed === principal.webId, 403, `${field} is taken from the sign-in token`);
    return principal.webId;
  };

  // Pins a revision from the pod itself (ROADMAP finding 2): the service reads
  // the document and records the ETag and the SHA-256 of the exact bytes. A
  // registrar may name the hash it expects; it must match what the pod holds.
  // Nothing the registrar sends is taken as the document.
  async function pin(a, { revision, content, hash }) {
    need(typeof revision === 'string' && revision, 400, 'revision required');
    need(content === undefined, 400, 'content is read from the pod, never sent');
    need(hash === undefined || /^[0-9a-f]{64}$/.test(hash), 400, 'hash must be a SHA-256 hex digest');
    // The inbox link first: writing it changes the ETag, which this pin then holds.
    if (inboxes) await inboxes.link(a);
    const read = await readPod(a.podUrl);
    need(hash === undefined || hash === read.hash, 409, 'hash does not match the pod');
    return { revision, hash: read.hash, etag: read.etag, pinnedAt: now() };
  }
  const applyPin = (a, pinned) => {
    a.revisions.push(pinned);
    a.current = { revision: pinned.revision, hash: pinned.hash, etag: pinned.etag };
  };

  const readRegistry = () => {
    need(registryFile, 503, 'instance registry unavailable');
    let registry;
    try {
      registry = JSON.parse(fs.readFileSync(registryFile, 'utf8'));
    } catch (e) {
      if (e.code === 'ENOENT' || e instanceof SyntaxError) throw new HttpError(503, 'instance registry unavailable');
      throw e;
    }
    need([1, 2].includes(registry?.schemaVersion) && registry.services && typeof registry.services === 'object', 503, 'instance registry unavailable');
    return [200, registry];
  };

  const routes = [];
  const route = (method, path, fn) => routes.push([method, new RegExp(`^${path.replace(/:(\w+)/g, '(?<$1>[^/]+)')}$`), fn]);

  // AAuth Agent Provider key rotation (AAUTH-06): admin-only; logs rotation to
  // the append-only event log without ever recording private key material.
  route('POST', '/aauth/keys/rotate', ({ principal }) => {
    allow(principal, 'admin');
    const rotated = aauth.rotate();
    commit({
      type: 'aauth.key.rotated',
      by: actor(principal),
      previousKid: rotated.previousKid,
      activeKid: rotated.activeKid
    });
    return [200, { previousKid: rotated.previousKid, activeKid: rotated.activeKid, jwks: rotated.jwks }];
  });

  route('POST', '/assets', async ({ body, principal }) => {
    allow(principal, 'registrar');
    need(validPodUrl(body.podUrl, podOrigin), 400, 'podUrl invalid or outside configured CSS origin');
    need(body.caseId, 400, 'caseId required');
    const a = { id: id('asset'), podUrl: body.podUrl, caseId: body.caseId, authority: body.authority || null,
      dependencies: Array.isArray(body.dependencies) ? body.dependencies : [], revisions: [], current: null, createdAt: now() };
    const pinned = await pin(a, body);
    applyPin(a, pinned);
    d().assets[a.id] = a;
    commit({ type: 'asset.registered', assetId: a.id, podUrl: a.podUrl, caseId: a.caseId, by: actor(principal), pinned });
    return [201, a];
  });
  route('GET', '/assets', () => [200, Object.values(d().assets)]);
  route('GET', '/assets/:id', ({ params }) => [200, asset(params.id)]);
  route('POST', '/assets/:id/revisions', async ({ params, body, principal }) => {
    allow(principal, 'registrar');
    const a = asset(params.id);
    const pinned = await pin(a, body);
    applyPin(a, pinned);
    commit({ type: 'revision.pinned', assetId: a.id, by: actor(principal), pinned });
    onRepin(a.id, actor(principal));
    return [201, a];
  });
  route('GET', '/assets/:id/history', ({ params }) => { asset(params.id); return [200, log.read((e) => e.assetId === params.id)]; });
  // dokieli annotations become revision-specific findings.
  route('POST', '/assets/:id/annotations', ({ params, body, principal }) => {
    allow(principal, 'reviewer');
    const a = asset(params.id);
    need(body.revision === a.current.revision, 409, 'annotation targets a stale revision');
    need(typeof body.body === 'string' && body.body, 400, 'body required');
    const f = { id: id('finding'), assetId: a.id, revision: a.current.revision, author: self(principal, body.author, 'author'), motivation: body.motivation || 'commenting', body: body.body, target: body.target || null, createdAt: now() };
    d().findings[f.id] = f;
    commit({ type: 'finding.recorded', assetId: a.id, findingId: f.id, revision: f.revision, by: actor(principal) });
    return [201, f];
  });
  route('GET', '/assets/:id/annotations', ({ params }) => [200, Object.values(d().findings).filter((f) => f.assetId === params.id)]);
  // Record what the asset's inbox holds now, without waiting for its
  // notification channel (ROADMAP phase 5).
  route('POST', '/assets/:id/inbox/sweep', async ({ params, principal }) => {
    allow(principal, 'registrar', 'engine');
    const a = asset(params.id);
    need(inboxes && a.inbox, 409, 'the asset has no inbox');
    const made = await inboxes.sweepNow(a.id);
    return [200, { inbox: a.inbox, recorded: made.map((f) => f.id) }];
  });
  route('POST', '/assets/:id/dispositions', ({ params, body, principal }) => {
    allow(principal, 'reviewer');
    const a = asset(params.id);
    const held = rules.forAsset(a.id);
    need(!held.error, 409, held.error);
    need(held.rules.dispositions.decisions.includes(body.decision), 400,
      `invalid decision: ${body.decision} is not one of ${held.rules.dispositions.decisions.join(', ')} ` +
      judgedUnder(held.rules, 'the frames holding this asset were'));
    need(body.revision === a.current.revision, 409, 'disposition targets a stale revision');
    const reviewer = self(principal, body.reviewer, 'reviewer');
    const prior = Object.values(d().dispositions).find((x) => x.assetId === a.id && x.revision === a.current.revision && x.reviewer === reviewer);
    need(!prior, 409, 'reviewer already dispositioned this revision');
    // An approval's approver is validated (owner, 2026-12-14): a person signed
    // in with Solid-OIDC who holds the reviewer role, and, where the domain's
    // rules say so, never the preparer of a frame that holds the asset. With no
    // preparer on record the approval cannot be validated, and is refused.
    let approval = null;
    if (body.decision === 'approve') {
      need(principal.kind === 'person' && principal.roles.includes('reviewer'), 403, 'an approval comes from a signed-in reviewer');
      const excludes = held.rules.dispositions.approverExcludes || 'none';
      if (excludes === 'preparer') {
        need(held.preparers.length, 409, 'no preparer is on record for this asset: the approver cannot be validated');
        need(!held.preparers.includes(reviewer), 403, 'the approver is the preparer');
      }
      approval = { approver: reviewer, role: 'reviewer', excluded: excludes === 'preparer' ? held.preparers : [],
        rules: held.rules.domain ? { domain: held.rules.domain, version: held.rules.version } : null };
    }
    const x = { id: id('disp'), assetId: a.id, revision: a.current.revision, reviewer, decision: body.decision, findingIds: body.findingIds || [], createdAt: now() };
    if (approval) x.receipt = receipt('approval-validated', { assetId: a.id, revision: x.revision, dispositionId: x.id, ...approval }).id;
    d().dispositions[x.id] = x;
    commit({ type: 'disposition.recorded', assetId: a.id, dispositionId: x.id, revision: x.revision, decision: x.decision, by: actor(principal), ...(x.receipt ? { receiptId: x.receipt } : {}) });
    return [201, x];
  });
  // The assetID frame and its continuations (ROADMAP phase 4, frames.js).
  // `onRepin` is how a new pin reaches the frames that depend on the asset.
  let onRepin = () => {};
  const lanes = mountLanes({
    route, need, allow, d, commit: (e) => commit(e), receipt, actor, now, link, readPod, log,
    failStep: (...a) => onRepin.failStep(...a)
  });
  let klineApi = null;
  onRepin = mountFrames({
    route, need, allow, d, commit: (e) => commit(e), receipt, asset, readPod, actor, engineCheck, now, id, sha256, log, capabilities, lanes, rules, voterKeys, resource,
    verifyTemplate: (t) => (klineApi ? klineApi.verifyTemplate(t) : false),
    beforePin: (a) => (inboxes ? inboxes.link(a) : undefined),
    pod: { create: (...a) => { need(pod, 503, 'the service cannot write pods (no service identity)'); return pod.create(...a); },
           write: (...a) => { need(pod, 503, 'the service cannot write pods (no service identity)'); return pod.write(...a); } },
    applyPin: (a, pinned, opts) => { applyPin(a, pinned); onRepin(a.id, 'frame-step', opts); }
  });

  klineApi = mountKlines({
    route, need, allow, d, commit: (e) => commit(e), receipt, readPod, actor, now, id, frames: onRepin, config: klines,
    pod: { create: (...a) => { need(pod, 503, 'the service cannot write pods (no service identity)'); return pod.create(...a); },
           write: (...a) => { need(pod, 503, 'the service cannot write pods (no service identity)'); return pod.write(...a); } },
    applyPinOnly: (a, pinned, opts) => { applyPin(a, pinned); onRepin(a.id, 'kline-observation', opts); }
  });

  // The domains' review rules this service enacts, and its asset library.
  route('GET', '/review-rules', ({ principal }) => { need(principal.kind !== 'agent', 403, 'forbidden'); return [200, rules.list()]; });
  mountLibrary({ route, need });
  route('GET', '/roles', ({ principal }) => { allow(principal, 'admin'); return [200, roles.all()]; });
  route('PUT', '/roles', ({ body, principal }) => {
    allow(principal, 'admin');
    roles.set(body.webId, body.roles);
    commit({ type: 'roles.set', webId: body.webId, roles: roles.of(body.webId), by: actor(principal) });
    return [200, { webId: body.webId, roles: roles.of(body.webId) }];
  });
  // The egress provenance log (egress.js, GOV-SD-28).
  mountEgress({ route, need, allow, d, commit, receipts, now, id, sha256 });
  // ACS asks as review items (asks.js, localAssetStorageStack#77).
  mountAsks({ route, need, allow, self, d, commit, receipt, now });
  // Whoever is calling, as this service sees them.
  route('GET', '/whoami', ({ principal }) => [200, principal.kind === 'agent'
    ? (principal.aauth
      ? {
          kind: 'agent',
          auth: principal.aauth.mode || 'aauth',
          sub: principal.aauth.sub,
          iss: principal.aauth.iss,
          ...(principal.aauth.parentAgent ? { parent_agent: principal.aauth.parentAgent } : {}),
          ...(principal.capability ? { frame: principal.capability.frm, continuation: principal.capability.knt, scope: principal.capability.scope } : {}),
          jti: principal.aauth.jti,
          cnf_kid: principal.aauth.cnfKid
        }
      : { kind: 'agent', principal: principal.capability.sub, frame: principal.capability.frm, continuation: principal.capability.knt })
    : { kind: principal.kind, webId: principal.webId, roles: principal.roles }]);
  // Runtime AAuth verification policy (AAUTH_PROFILE §5.5, owner ruling 2026-12-29):
  // Manager's narrow `aauth-policy` role (or `admin`) reads and pushes
  // { signatureWindowSeconds, requireNonce, requireAlg } without restart;
  // /.well-known/aauth-resource.json immediately reflects signature_window.
  route('GET', '/aauth/verification-policy', ({ principal }) => {
    allow(principal, 'admin', 'aauth-policy');
    return [200, resource.getConfig()];
  });
  route('PUT', '/aauth/verification-policy', ({ principal, body }) => {
    allow(principal, 'admin', 'aauth-policy');
    const updated = resource.setConfig(body);
    commit({
      type: 'aauth.verification_policy.updated',
      actor: actor(principal),
      policy: updated,
      at: now()
    });
    return [200, updated];
  });
  route('GET', '/receipts/:id', ({ params }) => {
    const r = d().receipts[params.id];
    need(r, 404, 'receipt not found');
    return [200, r];
  });
  // The same check anyone can make offline with GET /keys.
  route('POST', '/receipts/:id/verify', ({ params }) => {
    const r = d().receipts[params.id];
    need(r, 404, 'receipt not found');
    return [200, { valid: verifyReceipt(r, receipts.jwks) }];
  });


  const handler = (req, res) => {
    const send = (s, o, extraHeaders = {}) => {
      const b = JSON.stringify(o);
      res.writeHead(s, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(b), ...extraHeaders });
      res.end(b);
    };
    const chunks = [];
    let size = 0;
    req.on('data', (c) => { size += c.length; if (size > 1e6) { send(413, { error: 'too large' }); req.destroy(); } else chunks.push(c); });
    req.on('end', async () => {
      try {
        // Parsed against a fixed base: only the path and query are read.
        const requestUrl = new URL(req.url, 'https://lifecycle');
        const path = requestUrl.pathname;
        if (req.method === 'GET' && path === '/health') return send(200, { status: 'ok', identity: identityStatus() });
        // The receipt keys (Ed25519, JWKS): what an offline verifier needs.
        if (req.method === 'GET' && path === '/keys') return send(200, receipts.jwks);
        // AAuth Agent Provider & Resource discovery and JWKS (AAUTH-06/11):
        // public metadata over the TLS lane, carrying no private key material.
        if (req.method === 'GET' && path === '/.well-known/aauth-agent.json') {
          const meta = aauth.metadata();
          if (!meta) return send(503, { error: 'AAuth provider issuer not configured (set AAUTH_PROVIDER_ISSUER)' });
          return send(200, meta);
        }
        if (req.method === 'GET' && path === '/.well-known/aauth-resource.json') {
          const meta = resource.metadata();
          if (!meta) return send(503, { error: 'AAuth resource issuer not configured (set AAUTH_PROVIDER_ISSUER)' });
          return send(200, meta);
        }
        if (req.method === 'GET' && path === '/.well-known/aauth-jwks.json') return send(200, aauth.jwks());
        // The workflow in aggregate, for Prometheus (metrics.js): it names no
        // frame, asset or person, so it needs no sign-in, as /health does not.
        if (req.method === 'GET' && path === '/metrics') {
          const b = metrics.text();
          res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4', 'content-length': Buffer.byteLength(b) });
          return res.end(b);
        }
        if (req.method === 'GET' && path === '/registry') {
          const [status, value] = readRegistry();
          return send(status, value);
        }
        // Buffer body before authenticate so RFC 9530 Content-Digest verifies exact bytes.
        const raw = Buffer.concat(chunks);
        const principal = await authenticate(req, path, raw);
        const query = requestUrl.searchParams;
        let body = {};
        if (path !== '/pod' && chunks.length) { try { body = JSON.parse(raw.toString()); } catch { throw new HttpError(400, 'invalid JSON'); } }
        need(body && typeof body === 'object' && !Array.isArray(body), 400, 'JSON object required');
        for (const [m, re, fn] of routes) {
          const match = re.exec(path);
          if (m === req.method && match) {
            // Changes run one at a time: a pod read sits between a change's
            // checks and its commit, and two interleaved there could both pass.
            const run = () => fn({ params: match.groups || {}, body, principal, query, raw, contentType: req.headers['content-type'] });
            const [s, o, routeHeaders = {}] = req.method === 'GET' ? await run() : await serial(async () => {
              touched = new Set();
              try {
                const out = await run();
                const frames = [...touched];
                touched = null;
                for (const fid of frames) await lanes.refresh(fid);
                for (const fid of frames) await reviews?.sync(fid);
                return out;
              } finally { touched = null; }
            });
            const extraHeaders = {
              ...(principal.issuedAccessToken ? { 'aauth-access': principal.issuedAccessToken } : {}),
              ...routeHeaders
            };
            if (o instanceof Raw) {
              res.writeHead(s, { 'content-type': o.contentType, 'content-length': o.bytes.length, ...(o.etag ? { etag: o.etag } : {}), ...extraHeaders });
              return res.end(o.bytes);
            }
            return send(s, o, extraHeaders);
          }
        }
        throw new HttpError(404, 'not found');
      } catch (e) {
        if (e instanceof AAuthResourceError) {
          return send(e.status, { error: e.message, code: e.code }, e.headers());
        }
        if (e instanceof HttpError || e instanceof AuthError || e instanceof IntegrityError || e instanceof AAuthError) {
          return send(e.status, { error: e.message });
        }
        console.error(e);
        send(500, { error: 'internal error' });
      }
    });
  };
  // `tls` ({ key, cert }) serves HTTPS under the profile; without it the app is a
  // plain in-process handler, which only the unit tests use.
  const server = tls ? https.createServer(tlsServerOptions(tls), handler) : http.createServer(handler);
  // server.js starts the inbox watchers once the service identity is ready.
  server.inboxes = inboxes;
  server.reviews = reviews;
  server.on('close', () => { inboxes?.stop(); klineApi?.stop(); });
  server.klines = klineApi;
  return server;
}

// Strict-mTLS AAuth Agent Provider enrollment listener (AAUTH-07/08).
// Enforces lane client-certificate verification at the TLS 1.3 handshake layer
// (`requestCert: true` with Node's default strict certificate verification) so
// browser/Solid-OIDC traffic on the main lifecycle port stays unaffected while
// POST /aauth/token requires a lane-CA-verified peer certificate plus PoP.
export function createAauthEnrollServer({ aauth, tls, log = eventLog(), eventOut = null }) {
  if (!aauth) throw new Error('createAauthEnrollServer requires aauth provider');
  if (!tls?.key || !tls?.cert || !tls?.ca) {
    throw new Error('createAauthEnrollServer requires tls { key, cert, ca }');
  }
  const handler = (req, res) => {
    const send = (s, o) => {
      const b = JSON.stringify(o);
      res.writeHead(s, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(b) });
      res.end(b);
    };
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > 1e6) { send(413, { error: 'too large' }); req.destroy(); } else chunks.push(c);
    });
    req.on('end', () => {
      try {
        const requestUrl = new URL(req.url, 'https://lifecycle');
        if (req.method !== 'POST' || requestUrl.pathname !== '/aauth/token') {
          throw new HttpError(404, 'not found');
        }
        if (!req.socket?.authorized) {
          throw new AAuthError(401, 'mTLS lane client certificate required for AAuth agent enrollment');
        }
        const peerCert = typeof req.socket.getPeerCertificate === 'function'
          ? req.socket.getPeerCertificate()
          : null;
        if (!peerCert || !Object.keys(peerCert).length) {
          throw new AAuthError(401, 'mTLS lane client certificate required for AAuth agent enrollment');
        }
        const raw = Buffer.concat(chunks);
        let body = {};
        if (chunks.length) {
          try { body = JSON.parse(raw.toString()); } catch { throw new HttpError(400, 'invalid JSON'); }
        }
        need(body && typeof body === 'object' && !Array.isArray(body), 400, 'JSON object required');
        const parentToken = body.parentToken ?? body.parent_agent ?? req.headers['x-aauth-parent-token'] ?? null;
        const submittedJwk = body.jwk ?? body.cnf?.jwk;
        const ttlVal = body.ttlSeconds ?? body.ttl;
        const issued = aauth.issueAgentToken({
          agent: body.agent,
          discriminator: body.discriminator ?? null,
          jwk: submittedJwk,
          pop: body.pop,
          ttlSeconds: ttlVal,
          parentToken,
          peerCert
        });
        const ev = log.append({
          type: 'aauth.token.issued',
          sub: issued.sub,
          ...(issued.parent_agent ? { parentAgent: issued.parent_agent } : {}),
          jti: issued.jti,
          kid: issued.kid,
          cnfKid: issued.cnf_kid,
          peerCn: peerCert.subject?.CN || null,
          iat: issued.iat,
          exp: issued.exp
        });
        eventOut?.(ev);
        return send(200, {
          token: issued.token,
          token_type: issued.token_type,
          expires_in: issued.expires_in,
          sub: issued.sub,
          ...(issued.parent_agent ? { parent_agent: issued.parent_agent } : {}),
          jti: issued.jti,
          iat: issued.iat,
          exp: issued.exp
        });
      } catch (e) {
        if (e instanceof HttpError || e instanceof AuthError || e instanceof IntegrityError || e instanceof AAuthError) {
          return send(e.status, { error: e.message });
        }
        console.error(e);
        return send(500, { error: 'internal error' });
      }
    });
  };
  return https.createServer(
    tlsServerOptions({ key: tls.key, cert: tls.cert, ca: tls.ca, crl: tls.crl || null, requestCert: true }),
    handler
  );
}
