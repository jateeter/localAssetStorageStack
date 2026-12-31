// The assetID frame and its continuations (ROADMAP phase 4; localAssetStorageStack#13;
// RealityEngine_CI docs/CONTINUATIONS_APPROVAL_CHAIN.md, which is authoritative).
//
// A frame is the stack frame an agentic dispatch acts on. Its id is the
// assetID the engines' clone route is given. It holds:
// - `documents`: registered assets, each pinned (revision, SHA-256, ETag);
// - `action`, `arguments` and `return`;
// - the case keys (entity, period, asset type) that name its workflow head;
// - `upstreamRefs`: assets whose new revision makes the frame stale;
// - `continuations`: the append-only log, with `current` naming the live one.
//
// The rules (CONTINUATIONS_APPROVAL_CHAIN.md, "Rules that make it safe"):
// 1. a continuation names a template and an engine instance, never a clone;
// 2. one-shot: it resumes once, with its generation;
// 3. resumption needs the principal it names; never an agent, and an approver
//    is never the preparer;
// 4. pinned: a changed document takes the escape path, never the approve path;
// 5. delimited by the case; 6. every action is a receipt and a log event;
// 7. an engine instance that no longer carries the template takes the escape.
// No step chooses its successor (D10): capture records what the engine side
// recognised. Abandoning needs the case's abandon capability (D11 §3), and
// termination closes the workflow head (D11).

export const HEAD = Object.freeze({
  DRAFT: 'DRAFT', IN_REVIEW: 'IN_REVIEW', APPROVED: 'APPROVED', STALE: 'STALE', CLOSED: 'CLOSED', ABANDONED: 'ABANDONED'
});
// What an agent's frame capability may ever carry. Approve, record and publish
// are never among them: those are resumptions, and agents never resume. A
// domain's review rules (review-rules.js) can only narrow it.
export const AGENT_SCOPES = AGENT_SCOPE_CEILING;
const DEFAULT_SCOPES = ['frame:read', 'frame:return', 'pod:read'];
// Who resumes a continuation: `engine`, `starter`, or a person's step that the
// frame's review rules name (`reviewer`, `author`). `starter` is a Perception
// Engine that started a K-line frame (RealityEngine_CI
// CONTINUATIONS_APPROVAL_CHAIN "Frames started by a Perception Engine"); only
// the principal that started the frame resumes it: its instance's sole-use key,
// or the shared key for a shared frame.
const OPEN = (status) => status === 'captured' || status === 'parked';

import { AGENT_SCOPE_CEILING, BASELINE, NON_REVIEW_ROLES, judgedUnder } from './review-rules.js';
import { evaluateFrameEntryPolicy, pinnedPolicyBundle } from './frame-policy.js';
import { isValidAgentIdentifier } from './aauth-provider.js';

export class Raw {
  constructor(bytes, contentType, etag) { this.bytes = bytes; this.contentType = contentType; this.etag = etag; }
}

const isWebId = (s) => { try { const u = new URL(s); return u.protocol === 'https:' && !!u.hash; } catch { return false; } };
const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
export function normalizeFactValue(v) {
  if (typeof v === 'boolean') return v ? 1 : 0;
  if (typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1) return v;
  return null;
}
function parseFacts(obj, need, allowEmpty = false) {
  need(isPlainObject(obj), 400, 'facts must be a JSON object');
  const entries = Object.entries(obj);
  need(allowEmpty || entries.length > 0, 400, 'facts must not be empty');
  const out = {};
  for (const [k, v] of entries) {
    need(typeof k === 'string' && k.length > 0, 400, 'fact keys must be non-empty strings');
    const n = normalizeFactValue(v);
    need(n !== null, 400, `fact ${k} must be a boolean or finite number in [0, 1]`);
    out[k] = n;
  }
  return out;
}

export function mountFrames(ctx) {
  const { route, need, allow, d, commit, receipt, asset, readPod, pod, capabilities, actor, engineCheck, now, id, applyPin, voterKeys } = ctx;
  // The domain's review rules a frame was built under (review-rules.js).
  const rules = ctx.rules || { bind: () => ({ domain: null, version: BASELINE.version, sha256: null }), of: () => BASELINE };
  d().frames ||= {};
  d().heads ||= {};

  const frame = (fid) => { const f = d().frames[fid]; need(f, 404, 'frame not found'); return f; };
  const cont = (f, kid) => { const c = f.continuations.find((x) => x.continuationId === kid); need(c, 404, 'continuation not found'); return c; };
  const currentOf = (f) => f.continuations.find((x) => x.continuationId === f.current);
  const open = (f) => need(f.status === 'open', 409, `frame is ${f.status}`);
  const setHead = (f, status) => {
    f.headStatus = status;
    if (f.headKey) d().heads[f.headKey] = { frameId: f.frameId, status, at: now() };
  };
  const pins = (f) => f.documents.map(({ assetId, revision, sha256, etag }) => ({ assetId, revision, sha256, etag }));
  const primaryPin = (f) => ({ revision: f.documents[0].revision, sha256: f.documents[0].sha256 });
  // Resource-managed mode (AAUTH-12, AAUTH_PROFILE §5.3): if a verified AAuth
  // agent without an existing AAuth-Access session token holds an active step
  // grant on frame `fid`, mint a key-bound `aa-access+jwt` bound to its verified
  // `cnf.jwk` and attach it so app.js emits `AAuth-Access` on the response.
  const bindAauthStepSession = (principal, f) => {
    if (!principal.aauth || principal.capability || !ctx.resource) return;
    if (!f || f.status !== 'open') return;
    const c = currentOf(f);
    if (!c || c.status !== 'resumed' || !c.aauthAgentSub || c.aauthAgentSub !== principal.aauth.sub) return;
    const issued = ctx.resource.issueAccessToken({
      sub: principal.aauth.sub,
      parentAgent: principal.aauth.parentAgent,
      cnfJwk: principal.aauth.cnfJwk,
      frameId: f.frameId,
      continuationId: c.continuationId,
      scopes: c.scopes,
      agentExp: principal.aauth.exp
    });
    principal.capability = {
      sub: principal.aauth.sub,
      frm: f.frameId,
      knt: c.continuationId,
      scope: c.scopes.join(' ')
    };
    principal.issuedAccessToken = issued.token;
  };
  // An agent reaches only its own frame, and only for the step it was given.
  const agentFrame = (principal, fid, scope) => {
    if (principal.kind !== 'agent') return false;
    if (principal.aauth && !principal.capability) {
      bindAauthStepSession(principal, d().frames[fid]);
    }
    need(principal.capability, 403, 'AAuth agents reach frames through an AAuth-Access grant or capability (AAUTH-12)');
    need(principal.capability.frm === fid, 403, 'capability is for another frame');
    need(principal.capability.scope.split(' ').includes(scope), 403, `capability lacks ${scope}`);
    return true;
  };

  function checkNext(next) {
    need(next && typeof next.engineId === 'string' && next.engineId && typeof next.templateId === 'string' && next.templateId,
      400, 'next must name an engineId and a templateId');
    // Rule 1: a clone id is <machineId>.<instance>.<envelope>; machine ids hold no dot.
    // A K-line frame's template id is machine.ces.template-based and signed by
    // this service (owner, 2026-12-04), so it carries dots and is admitted
    // only when its signature verifies: it cannot be forged into a clone id.
    need(!next.templateId.includes('.') || (ctx.verifyTemplate && ctx.verifyTemplate(next.templateId)),
      400, 'a continuation names a template, never a clone');
    return { engineId: next.engineId, templateId: next.templateId };
  }
  function checkResumer(f, resumableBy) {
    const R = rules.of(f);
    const resumers = [...NON_REVIEW_ROLES, ...Object.keys(R.personSteps)];
    need(resumableBy && resumers.includes(resumableBy.role), 400, `resumableBy.role must be one of ${resumers.join(', ')}`);
    const out = { role: resumableBy.role };
    if (resumableBy.role === 'starter') {
      // The starter that may resume: an instance UUID (a sole-use key) or 'shared'.
      need(typeof resumableBy.starter === 'string' && resumableBy.starter, 400, 'a starter continuation names its starter');
      out.starter = resumableBy.starter;
    } else if (resumableBy.role !== 'engine') {
      // A person's step, under the domain's review rules: whom it excludes by
      // default, and whether a capture may waive excluding the preparer (by
      // naming no one, or someone else). An explicit identity must be a WebID.
      const step = R.personSteps[resumableBy.role];
      const byDefault = step.excludeIdentity === 'preparer' ? f.preparer : null;
      const ex = resumableBy.excludeIdentity === undefined ? byDefault
        : resumableBy.excludeIdentity === 'preparer' ? f.preparer : resumableBy.excludeIdentity;
      need(ex === null || isWebId(ex), 400, 'excludeIdentity must be a WebID or "preparer"');
      need(step.excludeIdentity !== 'preparer' || step.mayWaiveExclusion || ex === f.preparer, 400,
        `the ${R.domain} review rules do not let a ${resumableBy.role} step waive excluding the preparer`);
      out.excludeIdentity = ex;
    }
    return out;
  }
  function checkScopes(f, scopes) {
    const allowed = rules.of(f).agentScopes;
    if (scopes === undefined) return DEFAULT_SCOPES.filter((s) => allowed.includes(s));
    need(Array.isArray(scopes) && scopes.every((s) => allowed.includes(s)), 400, `scopes must be drawn from ${allowed.join(', ')}`);
    return [...new Set(scopes)];
  }

  function record(f, spec, generation, status, extra = {}) {
    const c = {
      continuationId: `k${f.continuations.length}`,
      assetId: f.frameId,
      delimiter: f.case.delimiter,
      next: spec.next,
      resumableBy: spec.resumableBy,
      scopes: spec.scopes,
      pinned: { ...primaryPin(f), documents: pins(f) },
      generation,
      onStale: spec.onStale,
      status,
      capturedAt: now(),
      ...extra
    };
    f.continuations.push(c);
    f.current = c.continuationId;
    return c;
  }
  const maxGeneration = (f) => Math.max(...f.continuations.map((x) => x.generation));

  // The escape path (rules 4 and 7, a stale upstream, rework): supersede the
  // pending continuation and re-enter at its onStale target, as a fresh record.
  function escape(f, c, reason, by, headStatus = HEAD.STALE) {
    c.status = 'superseded';
    c.supersededAt = now();
    c.supersededReason = reason;
    const target = cont(f, c.onStale);
    const k = record(f, { next: target.next, resumableBy: target.resumableBy, scopes: target.scopes, onStale: target.onStale },
      maxGeneration(f) + 1, 'captured', { escapedFrom: c.continuationId, reason });
    setHead(f, headStatus);
    const r = receipt('continuation-escaped', { frameId: f.frameId, superseded: c.continuationId, generation: c.generation, continuationId: k.continuationId, reason, by });
    commit({ type: 'continuation.escaped', assetId: f.frameId, frameId: f.frameId, superseded: c.continuationId, continuationId: k.continuationId, reason, by, receiptId: r.id });
    return { outcome: 'escape', reason, superseded: c.continuationId, continuation: k, receipt: r.id };
  }

  // Rule 4: every pinned document must still be what the pod holds.
  async function pinnedHolds(c) {
    for (const p of c.pinned.documents) {
      const read = await readPod(asset(p.assetId).podUrl);
      if (read.etag !== p.etag || read.hash !== p.sha256) return false;
    }
    return true;
  }

  // ── build ──────────────────────────────────────────────────────────────────
  route('POST', '/frames', async ({ body, principal }) => {
    allow(principal, 'engine', 'registrar');
    return buildFrame(body, principal);
  });
  // Builds a frame from a POST /frames body; K-line frames (klines.js) build
  // through it too, with `extra` fields kept on the frame.
  async function buildFrame(body, principal, extra = {}) {
    need(Array.isArray(body.documents) && body.documents.length, 400, 'documents required');
    need(isWebId(body.preparer), 400, 'preparer must be a WebID');
    const kase = body.case || {};
    need(typeof kase.delimiter === 'string' && kase.delimiter, 400, 'case.delimiter required');
    need(kase.domain == null || (typeof kase.domain === 'string' && kase.domain), 400, 'case.domain must be a domain name');
    const bound = rules.bind(kase);
    need(!bound.error, 400, bound.error);
    const keyed = ['entity', 'period', 'assetType'].filter((k) => kase[k] !== undefined);
    need(keyed.length === 0 || keyed.length === 3, 400, 'case keys come together: entity, period and assetType');
    const headKey = keyed.length ? `${kase.entity}|${kase.period}|${kase.assetType}` : null;
    if (headKey) {
      const head = d().heads[headKey];
      need(!head || head.status === HEAD.CLOSED || head.status === HEAD.ABANDONED, 409, `the workflow head ${headKey} has an open frame (${head?.frameId})`);
    }
    const documents = [];
    for (const doc of body.documents) {
      const a = asset(doc.assetId);
      need(a.current, 409, `asset ${a.id} has no pinned revision`);
      const read = await readPod(a.podUrl);
      need(read.etag === a.current.etag && read.hash === a.current.hash, 409, 'pod changed since pin');
      documents.push({ assetId: a.id, uri: a.podUrl, tag: doc.tag || null, revision: a.current.revision, sha256: a.current.hash,
        etag: a.current.etag, permissions: doc.permissions || [], authority: doc.authority ?? a.authority, identification: doc.identification || null });
    }
    const upstreamRefs = (Array.isArray(body.upstreamRefs) ? body.upstreamRefs : []).map((ref) => {
      const a = asset(ref);
      return { assetId: a.id, revision: a.current?.revision ?? null };
    });
    const initialFacts = body.facts === undefined ? {} : parseFacts(body.facts, need, true);
    const { _klineObservation, ...frameExtra } = extra;
    // Deterministic ACS frame-establishment policy gate (localAssetStorageStack#40,
    // RealityEngine_CI#928, RealityEngine_Manager#384): pins bundleVersion,
    // policyDigest (SHA-256 of lifecycle/policy/acs_frame_gate.rego), and klineRef.
    // External POST /frames ALWAYS enforces the cryptographically verified 5-of-5
    // entry vote; internal sole-use starter K-line observation capture passes
    // extra._klineObservation when no entryVote is attached.
    const policyDecision = (_klineObservation === true && body.entryVote == null)
      ? { allow: true, disposition: 'allow', reasonCodes: [], policyReferences: { ...pinnedPolicyBundle(), klineRef: frameExtra.klineId ?? body.klineRef ?? null } }
      : evaluateFrameEntryPolicy({
        entryVote: body.entryVote ?? null,
        first: body.first ?? null,
        klineRef: frameExtra.klineId ?? body.klineRef ?? null,
        voterKeys,
      });
    if (!policyDecision.allow) {
      const by = actor(principal);
      const denied = receipt('frame-policy-denied', {
        headKey,
        preparer: body.preparer,
        disposition: policyDecision.disposition,
        reasonCodes: policyDecision.reasonCodes,
        policyReferences: policyDecision.policyReferences,
        by,
      });
      commit({
        type: 'frame.policy_denied',
        assetId: headKey || 'frame-entry',
        headKey,
        disposition: policyDecision.disposition,
        reasonCodes: policyDecision.reasonCodes,
        policyReferences: policyDecision.policyReferences,
        by,
        receiptId: denied.id,
      });
      return [403, {
        error: 'frame entry denied by ACS policy',
        disposition: policyDecision.disposition,
        reasonCodes: policyDecision.reasonCodes,
        policyReferences: policyDecision.policyReferences,
        receipt: denied.id,
      }];
    }
    const f = {
      frameId: id('frame'), case: { delimiter: kase.delimiter, domain: bound.domain, entity: kase.entity ?? null, period: kase.period ?? null, assetType: kase.assetType ?? null },
      // The domain's review rules this frame is held to, pinned by SHA-256.
      rules: { domain: bound.domain, version: bound.version, sha256: bound.sha256 },
      policyReferences: policyDecision.policyReferences,
      policyDisposition: policyDecision.disposition,
      headKey, preparer: body.preparer, documents, upstreamRefs, action: body.action ?? null, arguments: body.arguments ?? null,
      return: null, facts: initialFacts, continuations: [], current: null, status: 'open', headStatus: null, pointer: null, createdAt: now(),
      // What the frame's lanes report (lanes.js): set as the observations happen.
      observed: { pinned: false, approved: false, rework: false },
      ...frameExtra
    };
    const first = body.first || {};
    const spec = { next: checkNext(first.next), resumableBy: checkResumer(f, first.resumableBy || { role: 'engine' }), scopes: checkScopes(f, first.scopes), onStale: 'k0' };
    record(f, spec, 1, 'captured');
    setHead(f, HEAD.DRAFT);
    // D10: the assetID's pod document holds a pointer to the frame, beside the
    // primary document. A pointer that cannot be written is recorded, not hidden.
    const primary = new URL(documents[0].uri);
    const pointerUrl = new URL(`${f.frameId}.json`, primary).href;
    try {
      await pod.create(pointerUrl, Buffer.from(JSON.stringify({ frameId: f.frameId, frame: `/frames/${f.frameId}`, documents: documents.map((x) => x.uri) })), { contentType: 'application/json' });
      f.pointer = { url: pointerUrl };
    } catch (e) { f.pointer = { url: pointerUrl, error: e.message }; }
    d().frames[f.frameId] = f;
    const by = actor(principal);
    const r = receipt('frame-built', { frameId: f.frameId, headKey, preparer: f.preparer, documents: pins(f), rules: f.rules, policyReferences: f.policyReferences, policyDisposition: f.policyDisposition, continuationId: 'k0', generation: 1, by });
    commit({ type: 'frame.built', assetId: f.frameId, frameId: f.frameId, headKey, documents: pins(f), policyReferences: f.policyReferences, policyDisposition: f.policyDisposition, by, receiptId: r.id });
    return [201, f];
  }

  // The engine side's work list (and its recovery after a restart): every
  // frame, or those with ?status=open, each with its current continuation.
  route('GET', '/frames', ({ query, principal }) => {
    need(principal.kind !== 'agent', 403, 'forbidden');
    const status = query.get('status');
    const frames = Object.values(d().frames).filter((f) => !status || f.status === status)
      .sort((x, y) => (x.createdAt < y.createdAt ? -1 : x.createdAt > y.createdAt ? 1 : 0))
      .map((f) => ({ frameId: f.frameId, status: f.status, headKey: f.headKey, headStatus: f.headStatus, case: f.case,
        current: currentOf(f), createdAt: f.createdAt }));
    return [200, { frames }];
  });
  route('GET', '/frames/:id', ({ params, principal }) => {
    agentFrame(principal, params.id, 'frame:read');
    return [200, frame(params.id)];
  });
  route('GET', '/frames/:id/history', ({ params, principal }) => {
    need(principal.kind !== 'agent', 403, 'forbidden');
    frame(params.id);
    return [200, ctx.log.read((e) => e.frameId === params.id)];
  });
  route('GET', '/heads', ({ principal }) => { need(principal.kind !== 'agent', 403, 'forbidden'); return [200, d().heads]; });

  route('GET', '/frames/:id/facts', ({ params, principal }) => {
    agentFrame(principal, params.id, 'frame:read');
    const f = frame(params.id);
    return [200, { frameId: f.frameId, facts: f.facts || {} }];
  });
  // Frame-scoped non-lane facts (ai-governance-regime GOV-R19, threat-dynamics TD-R07):
  // written by the engine or registrar (never an agent, T15) and projected onto
  // the clone's mapped non-lane input cells by lanes.js.
  route('PUT', '/frames/:id/facts', ({ params, body, principal }) => {
    need(principal.kind !== 'agent', 403, 'an agent never writes frame facts');
    allow(principal, 'engine', 'registrar');
    const f = frame(params.id);
    open(f);
    const updates = parseFacts(body.facts, need, false);
    f.facts = { ...(f.facts || {}), ...updates };
    const keys = Object.keys(updates).sort();
    const factsHash = ctx.sha256(JSON.stringify(f.facts));
    const r = receipt('frame-facts', { frameId: f.frameId, keys, factsHash, by: actor(principal) });
    commit({ type: 'frame.facts', assetId: f.frameId, frameId: f.frameId, keys, factsHash, by: actor(principal), receiptId: r.id });
    return [200, { frameId: f.frameId, facts: f.facts, receipt: r.id }];
  });

  // ── the step's return ───────────────────────────────────────────────────────
  route('PUT', '/frames/:id/return', ({ params, body, principal }) => {
    const f = frame(params.id);
    open(f);
    const c = currentOf(f);
    if (agentFrame(principal, f.frameId, 'frame:return')) {
      need(principal.capability.knt === c.continuationId && c.status === 'resumed', 403, 'capability is for another step');
    } else allow(principal, 'engine');
    need(body.return !== undefined, 400, 'return required');
    f.return = body.return;
    const r = receipt('frame-return', { frameId: f.frameId, continuationId: c.continuationId, returnHash: ctx.sha256(JSON.stringify(body.return)), by: actor(principal) });
    commit({ type: 'frame.return', assetId: f.frameId, frameId: f.frameId, continuationId: c.continuationId, by: actor(principal), receiptId: r.id });
    return [200, { frameId: f.frameId, return: f.return, receipt: r.id }];
  });

  // ── capture (the epilogue) ────────────────────────────────────────────────────
  route('POST', '/frames/:id/continuations', ({ params, body, principal }) => {
    allow(principal, 'engine');
    const f = frame(params.id);
    open(f);
    const c = currentOf(f);
    need(c.status === 'resumed', 409, `the current continuation ${c.continuationId} is ${c.status}, not resumed: no step ran`);
    const by = actor(principal);
    // An upstream or document changed while the step ran: the step's outcome is
    // superseded before it is recorded.
    if (f.staleWhileRunning) {
      const reason = f.staleWhileRunning;
      delete f.staleWhileRunning;
      return [200, escape(f, c, reason, by)];
    }
    const onStale = body.onStale ?? 'k0';
    cont(f, onStale);
    const spec = { next: checkNext(body.next), resumableBy: checkResumer(f, body.resumableBy || { role: 'engine' }), scopes: checkScopes(f, body.scopes), onStale };
    const k = record(f, spec, maxGeneration(f) + 1, body.park ? 'parked' : 'captured');
    if (body.park && spec.resumableBy.role !== 'engine') setHead(f, HEAD.IN_REVIEW);
    const r = receipt(body.park ? 'continuation-parked' : 'continuation-captured', { frameId: f.frameId, after: c.continuationId, continuationId: k.continuationId, generation: k.generation, next: k.next, resumableBy: k.resumableBy, pinned: k.pinned, by });
    commit({ type: body.park ? 'continuation.parked' : 'continuation.captured', assetId: f.frameId, frameId: f.frameId, continuationId: k.continuationId, generation: k.generation, by, receiptId: r.id });
    return [201, { continuation: k, receipt: r.id }];
  });

  // ── resume (the prologue, or a reviewer's decision) ─────────────────────────────
  route('POST', '/frames/:id/continuations/:kid/resume', async ({ params, body, principal }) => {
    const f = frame(params.id);
    open(f);
    const c = cont(f, params.kid);
    need(c.status !== 'resumed', 409, 'continuation already resumed');
    need(c.status !== 'superseded', 409, 'continuation superseded');
    need(OPEN(c.status) && f.current === c.continuationId, 409, `continuation is ${c.status}`);
    need(Number.isInteger(body.generation), 400, 'generation required');
    need(body.generation === c.generation, 409, `generation ${body.generation} is not the continuation's (${c.generation})`);
    // Rule 3: the principal it names; never an agent.
    need(principal.kind !== 'agent', 403, 'an agent never resumes a continuation');
    const { role, excludeIdentity } = c.resumableBy;
    if (role === 'engine') allow(principal, 'engine');
    else if (role === 'starter') {
      allow(principal, 'starter');
      need((principal.instance ?? 'shared') === c.resumableBy.starter, 403, 'only the starter that started this frame resumes it');
    } else {
      need(principal.kind === 'person', 403, `continuation is resumed by a ${role}`);
      allow(principal, role);
      need(!excludeIdentity || principal.webId !== excludeIdentity, 403, 'the approver must not be the preparer');
    }
    const by = actor(principal);
    // Rule 4: pinned.
    if (!(await pinnedHolds(c))) return [200, escape(f, c, 'pod changed since pin', by)];
    // A person's step is a decision.
    if (role !== 'engine' && role !== 'starter') {
      const step = rules.of(f).personSteps[role];
      need(step, 409, `the frame's review rules have no ${role} step`);
      need(step.decisions.includes(body.decision), 400,
        `decision must be ${step.decisions.join(' or ')} ${judgedUnder(rules.of(f), 'the frame was')}`);
      const primary = f.documents[0];
      const x = { id: id('disp'), assetId: primary.assetId, frameId: f.frameId, revision: c.pinned.revision, sha256: c.pinned.sha256,
        reviewer: principal.webId, decision: body.decision, findingIds: Array.isArray(body.findingIds) ? body.findingIds : [], createdAt: now() };
      d().dispositions[x.id] = x;
      commit({ type: 'disposition.recorded', assetId: primary.assetId, frameId: f.frameId, dispositionId: x.id, revision: x.revision, decision: x.decision, by });
      if (body.decision === 'rework') { f.observed.rework = true; return [200, escape(f, c, 'rework', by, HEAD.DRAFT)]; }
    }
    // Rule 7: the named engine instance must still carry the template.
    const carried = await engineCheck(c.next.engineId, c.next.templateId);
    if (carried === 'missing') return [200, escape(f, c, `engine ${c.next.engineId} does not carry ${c.next.templateId}`, by)];
    c.status = 'resumed';
    c.resumedAt = now();
    c.resumedBy = by;
    f.observed.rework = false;
    if (role !== 'engine' && role !== 'starter') { c.decision = body.decision; f.observed.approved = true; setHead(f, HEAD.APPROVED); }
    const r = receipt('continuation-resumed', { frameId: f.frameId, continuationId: c.continuationId, generation: c.generation, pinned: c.pinned, next: c.next, decision: c.decision ?? null, engineCheck: carried, by });
    commit({ type: 'continuation.resumed', assetId: f.frameId, frameId: f.frameId, continuationId: c.continuationId, generation: c.generation, engineCheck: carried, by, receiptId: r.id });
    const out = { outcome: 'resume', next: c.next, continuation: c, engineCheck: carried, receipt: r.id };
    // The step's agent capability, once, to the engine side that dispatches it.
    if (role === 'engine') {
      if (body.agentSub !== undefined) {
        need(isValidAgentIdentifier(body.agentSub), 400, 'agentSub must be a valid AAuth identifier (aauth:<local>@<domain>)');
        c.aauthAgentSub = body.agentSub;
        out.aauthAgentSub = body.agentSub;
      }
      out.capability = capabilities.issue({ frameId: f.frameId, continuationId: c.continuationId, scopes: c.scopes });
      c.capabilityIssued = true;
    }
    return [200, out];
  });

  // Resource-managed mode (AAUTH-12): the engine binds an authorized AAuth agent
  // identifier to a resumed continuation so the resource issues a key-bound
  // `AAuth-Access` session token to that agent's verified `cnf.jwk`.
  route('POST', '/frames/:id/continuations/:kid/aauth-grant', ({ params, body, principal }) => {
    allow(principal, 'engine');
    const f = frame(params.id);
    open(f);
    const c = cont(f, params.kid);
    need(f.current === c.continuationId && c.status === 'resumed', 409, `continuation is ${c.status}, not the running step`);
    const agentSub = body.agentSub ?? body.sub;
    need(isValidAgentIdentifier(agentSub), 400, 'agentSub must be a valid AAuth identifier (aauth:<local>@<domain>)');
    c.aauthAgentSub = agentSub;
    const by = actor(principal);
    commit({ type: 'aauth.step.granted', assetId: f.frameId, frameId: f.frameId, continuationId: c.continuationId, agentSub, scopes: c.scopes, by });
    return [200, { frameId: f.frameId, continuationId: c.continuationId, agentSub, scopes: c.scopes }];
  });

  // Explicit resource-managed `AAuth-Access` session token exchange (AAUTH-12):
  // an AAuth agent signed with its `aa-agent+jwt` requests the key-bound session
  // token for its granted running step; the token is returned in `AAuth-Access`.
  route('POST', '/frames/:id/continuations/:kid/aauth-access', ({ params, principal }) => {
    need(principal.kind === 'agent' && principal.aauth && ctx.resource, 403, 'AAuth signed agent identity required');
    const f = frame(params.id);
    open(f);
    const c = cont(f, params.kid);
    need(f.current === c.continuationId && c.status === 'resumed', 409, `continuation is ${c.status}, not the running step`);
    need(c.aauthAgentSub && c.aauthAgentSub === principal.aauth.sub, 403, 'agent is not granted access to this continuation');
    const issued = ctx.resource.issueAccessToken({
      sub: principal.aauth.sub,
      parentAgent: principal.aauth.parentAgent,
      cnfJwk: principal.aauth.cnfJwk,
      frameId: f.frameId,
      continuationId: c.continuationId,
      scopes: c.scopes,
      agentExp: principal.aauth.exp
    });
    commit({ type: 'aauth.access.issued', assetId: f.frameId, frameId: f.frameId, continuationId: c.continuationId, sub: principal.aauth.sub, by: actor(principal) });
    return [
      200,
      { frameId: f.frameId, continuationId: c.continuationId, sub: principal.aauth.sub, scopes: c.scopes, expiresAt: issued.expiresAt },
      { 'aauth-access': issued.token }
    ];
  });

  // The step capability of a continuation a person resumed (a reviewer's
  // approve): the engine side dispatching that step's agent takes it here,
  // once. An engine resume already handed it out with the resume.
  route('POST', '/frames/:id/continuations/:kid/capability', ({ params, principal }) => {
    allow(principal, 'engine');
    const f = frame(params.id);
    open(f);
    const c = cont(f, params.kid);
    need(f.current === c.continuationId && c.status === 'resumed', 409, `continuation is ${c.status}, not the running step`);
    need(!c.capabilityIssued, 409, 'the step capability was already issued');
    c.capabilityIssued = true;
    const by = actor(principal);
    commit({ type: 'capability.issued', assetId: f.frameId, frameId: f.frameId, continuationId: c.continuationId, by });
    return [200, { capability: capabilities.issue({ frameId: f.frameId, continuationId: c.continuationId, scopes: c.scopes }), scopes: c.scopes }];
  });

  // Transition a running continuation into a visible failed state and park a
  // fresh continuation for the frame's author: never left open and silent (the
  // principle of rules 4 and 7), and never an automatic loop (the escape
  // re-enters at k0, which the engine resumes on its own). Shared by
  // POST …/continuations/:kid/fail (RealityEngine_Manager#346) and lane
  // allocation engine-link failure (localAssetStorageStack#84).
  function failStep(f, c, reason, by, attempts = 1) {
    c.status = 'failed';
    c.failedAt = now();
    c.failedReason = reason;
    const k = record(f, { next: c.next, resumableBy: { role: 'author', excludeIdentity: null }, scopes: c.scopes, onStale: c.onStale },
      maxGeneration(f) + 1, 'parked', { failedFrom: c.continuationId, reason });
    const r = receipt('step-failed', { frameId: f.frameId, failed: c.continuationId, generation: c.generation, attempts, continuationId: k.continuationId, reason, by });
    commit({ type: 'step.failed', assetId: f.frameId, frameId: f.frameId, failed: c.continuationId, continuationId: k.continuationId, attempts, reason, by, receiptId: r.id });
    return { outcome: 'failed', failed: c.continuationId, continuation: k, receipt: r.id };
  }

  // A step that could not run to its epilogue (RealityEngine_Manager#346): its
  // agent failed, after the engine side's own retries. The engine side reports
  // it on the running step, with the reason, and the frame parks for its author.
  // The author re-runs the step (approve) or sends it back (rework); the
  // case's abandon capability can still abandon the frame.
  route('POST', '/frames/:id/continuations/:kid/fail', ({ params, body, principal }) => {
    allow(principal, 'engine');
    const f = frame(params.id);
    open(f);
    const c = cont(f, params.kid);
    need(f.current === c.continuationId && c.status === 'resumed', 409, `continuation is ${c.status}, not the running step`);
    need(typeof body.reason === 'string' && body.reason, 400, 'reason required');
    const attempts = Number.isInteger(body.attempts) && body.attempts > 0 ? body.attempts : 1;
    return [201, failStep(f, c, body.reason, actor(principal), attempts)];
  });

  route('POST', '/frames/:id/continuations/:kid/supersede', ({ params, body, principal }) => {
    allow(principal, 'engine');
    const f = frame(params.id);
    open(f);
    const c = cont(f, params.kid);
    need(f.current === c.continuationId && OPEN(c.status), 409, `continuation is ${c.status}`);
    need(typeof body.reason === 'string' && body.reason, 400, 'reason required');
    return [200, escape(f, c, body.reason, actor(principal))];
  });

  // ── abandon and close ────────────────────────────────────────────────────────────
  // The case's abandon capability: the preparer, or registrar automation. Never
  // an agent, never the engine side.
  route('POST', '/frames/:id/abandon', async ({ params, body, principal }) => {
    const f = frame(params.id);
    open(f);
    const holds = (principal.kind === 'person' && principal.webId === f.preparer) || (principal.kind === 'service' && principal.roles.includes('registrar'));
    need(holds, 403, "abandoning needs the case's abandon capability");
    need(typeof body.reason === 'string' && body.reason, 400, 'reason required');
    const c = currentOf(f);
    c.status = 'abandoned';
    f.status = 'abandoned';
    setHead(f, HEAD.ABANDONED);
    const by = actor(principal);
    await ctx.lanes.releaseFrame(f.frameId, by, 'abandoned');
    const r = receipt('frame-abandoned', { frameId: f.frameId, continuationId: c.continuationId, generation: c.generation, reason: body.reason, by });
    commit({ type: 'frame.abandoned', assetId: f.frameId, frameId: f.frameId, continuationId: c.continuationId, generation: c.generation, reason: body.reason, by, receiptId: r.id });
    return [200, { frame: f, receipt: r.id }];
  });
  // Termination (D11): the step that ran was the last; the frame and its
  // workflow head close together.
  route('POST', '/frames/:id/close', async ({ params, principal }) => {
    allow(principal, 'engine');
    const f = frame(params.id);
    open(f);
    const c = currentOf(f);
    need(c.status === 'resumed', 409, `the current continuation ${c.continuationId} is ${c.status}: only a step that ran can terminate`);
    c.status = 'closed';
    f.status = 'closed';
    f.closedAt = now();
    setHead(f, HEAD.CLOSED);
    const by = actor(principal);
    // Termination (D11): the frame's lanes go with it.
    await ctx.lanes.releaseFrame(f.frameId, by, 'closed');
    const r = receipt('frame-closed', { frameId: f.frameId, headKey: f.headKey, continuationId: c.continuationId, generation: c.generation, return: f.return === null ? null : ctx.sha256(JSON.stringify(f.return)), by });
    commit({ type: 'frame.closed', assetId: f.frameId, frameId: f.frameId, headKey: f.headKey, by, receiptId: r.id });
    return [200, { frame: f, receipt: r.id }];
  });

  // ── the /pod proxy: an agent's only way to a document (D5) ───────────────────────
  route('GET', '/pod', async ({ query, principal }) => {
    const { f, doc } = frameDocument(principal, query.get('url'), 'pod:read');
    const read = await readPod(doc.uri);
    need(read.etag === doc.etag && read.hash === doc.sha256, 409, 'pod changed since pin');
    commit({ type: 'pod.read', assetId: f.frameId, frameId: f.frameId, uri: doc.uri, by: actor(principal) });
    return [200, new Raw(read.bytes, read.contentType, read.etag)];
  });
  route('PUT', '/pod', async ({ query, raw, contentType, principal }) => {
    const { f, doc } = frameDocument(principal, query.get('url'), 'pod:write');
    const written = await pod.write(doc.uri, raw, { ifMatch: doc.etag, contentType: contentType || 'application/octet-stream' });
    // The frame's own write: re-pin it here, so the frame does not read its own
    // step as a stale document. Other frames that reference the asset do.
    const a = asset(doc.assetId);
    // The write replaced the document, and with it the inbox link (inbox.js).
    await ctx.beforePin?.(a);
    const read = await readPod(doc.uri);
    const pinned = { revision: `${doc.revision}+${f.current}`, hash: read.hash, etag: read.etag, pinnedAt: now() };
    applyPin(a, pinned, { except: f.frameId });
    Object.assign(doc, { revision: pinned.revision, sha256: pinned.hash, etag: pinned.etag });
    f.observed.pinned = true;
    const r = receipt('pod-written', { frameId: f.frameId, continuationId: f.current, uri: doc.uri, revision: pinned.revision, sha256: pinned.hash, etag: written.etag ?? read.etag, by: actor(principal) });
    commit({ type: 'pod.written', assetId: doc.assetId, frameId: f.frameId, uri: doc.uri, revision: pinned.revision, by: actor(principal), receiptId: r.id });
    return [200, { uri: doc.uri, revision: pinned.revision, sha256: pinned.hash, etag: pinned.etag, receipt: r.id }];
  });
  function frameDocument(principal, url, scope) {
    if (principal.kind === 'agent' && principal.aauth && !principal.capability && typeof url === 'string' && url) {
      const granted = Object.values(d().frames).find((cand) => {
        if (cand.status !== 'open') return false;
        const c = currentOf(cand);
        return c && c.status === 'resumed' && c.aauthAgentSub === principal.aauth.sub && cand.documents.some((x) => x.uri === url);
      });
      if (granted) bindAauthStepSession(principal, granted);
    }
    need(principal.kind === 'agent' && principal.capability?.frm, 403, 'the pod proxy serves agents acting on a frame');
    need(typeof url === 'string' && url, 400, 'url required');
    const f = frame(principal.capability.frm);
    open(f);
    agentFrame(principal, f.frameId, scope);
    need(principal.capability.knt === f.current && currentOf(f).status === 'resumed', 403, 'capability is for another step');
    const doc = f.documents.find((x) => x.uri === url);
    need(doc, 403, 'not a document of this frame');
    return { f, doc };
  }

  // ── staleness: a new revision of a frame document or an upstream ref ──────────────
  // Called by the revision route once the new pin is applied. Rule 4 by another
  // road: the open frames that depend on the asset take the escape path now,
  // rather than discovering it at resume.
  const onRepin = function onRepin(assetId, by, { except } = {}) {
    const a = asset(assetId);
    for (const f of Object.values(d().frames)) {
      if (f.status !== 'open' || f.frameId === except) continue;
      const doc = f.documents.find((x) => x.assetId === assetId);
      const up = f.upstreamRefs.find((x) => x.assetId === assetId);
      if (!doc && !up) continue;
      if (doc) { Object.assign(doc, { revision: a.current.revision, sha256: a.current.hash, etag: a.current.etag }); f.observed.pinned = true; }
      if (up) up.revision = a.current.revision;
      const reason = doc ? `document ${assetId} re-pinned at ${a.current.revision}` : `upstream ${assetId} re-pinned at ${a.current.revision}`;
      const c = currentOf(f);
      if (OPEN(c.status)) escape(f, c, reason, by);
      else {
        // A step is running: it is superseded when it is captured. Recorded
        // now, so the history (and the frame's lanes) show the stale head.
        f.staleWhileRunning = reason;
        setHead(f, HEAD.STALE);
        commit({ type: 'frame.stale', assetId: f.frameId, frameId: f.frameId, continuationId: c.continuationId, reason, by });
      }
    }
  };

  // ── K-line frames (klines.js): the frame operations a K-line's boundaries take ──
  // Closes a frame with a receipt carrying OUTCOME and its details, superseding
  // whatever continuation is still open. A frame never closes silently.
  async function closeWith(f, outcome, details, by) {
    for (const c of f.continuations) {
      if (OPEN(c.status)) { c.status = 'superseded'; c.supersededAt = now(); c.supersededReason = `kline ${outcome}`; }
    }
    f.status = 'closed';
    f.closedAt = now();
    // The outcome is the K-line's close, recorded once by klines.js as
    // klineClosed, and in the frame-closed receipt below (klineOutcome retired;
    // schemas/frame.schema.json).
    setHead(f, HEAD.CLOSED);
    await ctx.lanes.releaseFrame(f.frameId, by, 'closed');
    const r = receipt('frame-closed', { frameId: f.frameId, headKey: f.headKey, kline: f.kline?.id ?? null, outcome, ...details, by });
    commit({ type: 'frame.closed', assetId: f.frameId, frameId: f.frameId, headKey: f.headKey, outcome, by, receiptId: r.id });
    return r;
  }
  // The escape path to the case's author (an interrupted K-line): the open
  // continuation is superseded and a re-run parked for an author, with the reason.
  function parkForAuthor(f, reason, by) {
    const c = currentOf(f);
    if (OPEN(c.status)) { c.status = 'superseded'; c.supersededAt = now(); c.supersededReason = reason; }
    const k = record(f, { next: c.next, resumableBy: { role: 'author', excludeIdentity: null }, scopes: c.scopes, onStale: 'k0' },
      maxGeneration(f) + 1, 'captured', { escapedFrom: c.continuationId, reason });
    setHead(f, HEAD.STALE);
    const r = receipt('continuation-escaped', { frameId: f.frameId, superseded: c.continuationId, continuationId: k.continuationId, reason, by });
    commit({ type: 'continuation.escaped', assetId: f.frameId, frameId: f.frameId, superseded: c.continuationId, continuationId: k.continuationId, reason, by, receiptId: r.id });
    return { continuation: k, receipt: r.id };
  }
  // A governed step's deadline (CONTINUATIONS_APPROVAL_CHAIN "Deadlines and
  // escalation"; RealityEngine_CI#972 C3): ACS DEFER, held here. At the
  // deadline the decision is deny: the running step's continuation is
  // superseded under a `deadline-expired` receipt and the frame's lanes are
  // released, which recycles its clone. Then the ASK: a continuation parked for
  // a distinct approver (a reviewer, never the preparer), with the governance
  // contacts and the escalation channel in an `escalation-asked` receipt.
  // Notifying that channel is not this service's (no channel is wired), so the
  // receipt says `notified: false`.
  async function expireDeadline(f, by) {
    const c = currentOf(f);
    const deadline = c.deadline;
    c.status = 'superseded';
    c.supersededAt = now();
    c.supersededReason = 'deadline-expired';
    await ctx.lanes.releaseFrame(f.frameId, by, 'deadline-expired');
    const denied = receipt('deadline-expired', { frameId: f.frameId, continuationId: c.continuationId, generation: c.generation, deadline, decision: 'deny', by });
    commit({ type: 'deadline.expired', assetId: f.frameId, frameId: f.frameId, continuationId: c.continuationId, deadline, decision: 'deny', by, receiptId: denied.id });
    const escalation = c.escalation || {};
    const k = record(f, { next: c.next, resumableBy: { role: 'reviewer', excludeIdentity: f.preparer }, scopes: c.scopes, onStale: 'k0' },
      maxGeneration(f) + 1, 'parked', { escapedFrom: c.continuationId, reason: 'deadline-expired', escalation });
    setHead(f, HEAD.IN_REVIEW);
    const asked = receipt('escalation-asked', { frameId: f.frameId, superseded: c.continuationId, continuationId: k.continuationId,
      resumableBy: k.resumableBy, contact: escalation.contact ?? null, channel: escalation.policy ?? null, notified: false, by });
    commit({ type: 'escalation.asked', assetId: f.frameId, frameId: f.frameId, continuationId: k.continuationId, channel: escalation.policy ?? null, by, receiptId: asked.id });
    return { denied: denied.id, asked: asked.id, continuation: k };
  }
  onRepin.expireDeadline = expireDeadline;
  onRepin.failStep = failStep;
  onRepin.build = buildFrame;
  onRepin.closeWith = closeWith;
  onRepin.parkForAuthor = parkForAuthor;
  onRepin.frame = frame;
  onRepin.currentOf = currentOf;
  return onRepin;
}
