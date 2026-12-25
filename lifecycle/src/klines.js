// K-line frames (RealityEngine_CI CONTINUATIONS_APPROVAL_CHAIN 1.2.0, "Frames
// started by a Perception Engine"; RealityEngine_CI#972, roadmap phase C1).
//
// A Perception Engine starts a frame for each K-line its Reality Engine opens.
// The PE instigates and this service governs:
//   - a frame is built when the K-line opens, with the K-line's observation
//     document, written to the pod of the instance the K-line runs in (owner,
//     2026-12-04: a pod per machine instance, created at instance startup);
//   - k0 is parked for the starter that started it, and names a template id
//     derived from the machine and CES and signed here, so it cannot be forged;
//   - a governed firing revises the observation document, and the starter
//     resumes k0 through the ordinary resume route;
//   - the K-line's close revises it again and closes the frame by its outcome:
//     completed, windowed and fed-back close it; abandoned and subsumed close it
//     with the difference in the receipt; interrupted takes the escape path to
//     the case's author. A frame never closes silently;
//   - an oracle records each delegate's request for the same shared key as a
//     concurrence, or a divergence.
// Starters are principals: the shared key (role `starter`) or an instance's
// sole-use key, which only that instance may present. A sandbox-lane instance
// starts nothing.
import crypto from 'node:crypto';

const HEX64 = /^[0-9a-f]{64}$/;
const OUTCOMES = ['completed', 'windowed', 'fed-back', 'abandoned', 'subsumed', 'interrupted'];
const isWebId = (s) => { try { const u = new URL(s); return u.protocol === 'https:' && !!u.hash; } catch { return false; } };

export function mountKlines(ctx) {
  const { route, need, allow, d, commit, receipt, readPod, pod, applyPinOnly, actor, now, id, frames, config } = ctx;
  d().klineFrames ||= {}; // starter|key -> frameId
  d().klineIds ||= {}; // kline id -> frameId
  const sandbox = new Set(config.sandboxInstances || []);
  // The DEFER cap: the session exposure budget's stand-in until
  // RealityEngine_Manager#388 supplies one (default one day).
  const deferMaxMs = Number.isFinite(config.deferMaxMs) && config.deferMaxMs > 0 ? config.deferMaxMs : 86_400_000;
  const pods = config.instancePods || {};

  // The signing key of template ids, kept with the service's state so a
  // restart verifies what it signed before.
  const templateKey = () => {
    d().templateKey ||= crypto.randomBytes(32).toString('hex');
    return Buffer.from(d().templateKey, 'hex');
  };
  const sign = (machineId, cesId) => crypto.createHmac('sha256', templateKey()).update(`${machineId}\n${cesId}`).digest('hex').slice(0, 16);
  // machine.ces.template: <machineId>.<cesId>.<signature>.
  const templateId = (machineId, cesId) => `${machineId}.${cesId}.${sign(machineId, cesId)}`;
  const verifyTemplate = (tid) => {
    const first = tid.indexOf('.');
    const last = tid.lastIndexOf('.');
    if (first <= 0 || last <= first) return false;
    const machineId = tid.slice(0, first);
    const cesId = tid.slice(first + 1, last);
    const sig = tid.slice(last + 1);
    const want = sign(machineId, cesId);
    return sig.length === want.length && crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(want));
  };

  const starterOf = (principal) => principal.instance ?? 'shared';
  const refuseSandbox = (...uuids) => {
    for (const u of uuids) need(!u || !sandbox.has(u), 403, 'a sandbox replica starts no frames');
  };
  const klineFrame = (fid, principal) => {
    const f = frames.frame(fid);
    need(f.case.delimiter === 'kline', 409, 'not a K-line frame');
    need(starterOf(principal) === f.starter, 403, 'only the starter that started this frame acts on it');
    return f;
  };

  // The observation document: read it, change it, write it back, and re-pin it
  // for its own frame, as the frame's own write (PUT /pod does the same).
  async function revise(f, change, by) {
    const doc = f.documents[0];
    const read = await readPod(doc.uri);
    const body = JSON.parse(read.bytes.toString('utf8'));
    change(body);
    const written = await pod.write(doc.uri, Buffer.from(JSON.stringify(body, null, 2)), { ifMatch: read.etag, contentType: 'application/json' });
    const after = await readPod(doc.uri);
    const a = d().assets[doc.assetId];
    const pinned = { revision: `r${a.revisions.length + 1}`, hash: after.hash, etag: written?.etag ?? after.etag, pinnedAt: now() };
    applyPinOnly(a, pinned, { except: f.frameId });
    Object.assign(doc, { revision: pinned.revision, sha256: pinned.hash, etag: pinned.etag });
    for (const c of f.continuations) {
      if (c.status === 'captured' || c.status === 'parked') {
        c.pinned = { revision: doc.revision, sha256: doc.sha256, documents: f.documents.map(({ assetId, revision, sha256, etag }) => ({ assetId, revision, sha256, etag })) };
      }
    }
    commit({ type: 'kline.observed', assetId: f.frameId, frameId: f.frameId, revision: pinned.revision, by });
    return pinned;
  }

  // ── a K-line opens: its frame ───────────────────────────────────────────────
  route('POST', '/klines/frames', async ({ body, principal }) => {
    allow(principal, 'starter');
    const k = body.kline || {};
    need(typeof body.key === 'string' && HEX64.test(body.key), 400, 'key must be the re-frame-key/1 hex');
    need(typeof k.id === 'string' && k.id && typeof k.instance === 'string' && k.instance, 400, 'kline needs id and instance');
    need(k.focal && typeof k.focal.machine === 'string' && typeof k.focal.machineId === 'string' && k.focal.machineId, 400,
      'kline.focal needs machine and machineId');
    refuseSandbox(k.instance, principal.instance);
    // A sole-use key is bound to its instance.
    need(!principal.instance || principal.instance === k.instance, 403, "a sole-use starter key starts its own instance's K-lines only");
    const starter = starterOf(principal);
    const dedupe = starter === 'shared' ? `shared|${body.key}` : `${k.instance}|${body.key}`;
    const known = d().klineFrames[dedupe];
    if (known) return [200, d().frames[known]];
    // The instance's pod, created at its startup (owner, 2026-12-04).
    const home = pods[k.instance];
    need(home && typeof home.pod === 'string', 409, `no pod for instance ${k.instance}: an instance's pod is created at its startup`);
    const preparer = isWebId(home.webId) ? home.webId : config.fallbackWebId;
    need(isWebId(preparer), 409, `no preparer WebID for instance ${k.instance}`);
    const by = actor(principal);
    // The observation document, in the instance's pod.
    const uri = new URL(`klines/${encodeURIComponent(k.id)}.json`, home.pod.endsWith('/') ? home.pod : `${home.pod}/`).href;
    const observation = {
      format: 're-observation/1',
      kline: { id: k.id, instance: k.instance, key: body.key, focal: k.focal, open: k.open ?? null, chain: k.chain ?? k.id,
        continues: k.continues ?? null, fedBy: Array.isArray(k.fedBy) ? k.fedBy : [] },
      corpus: body.corpus ?? null,
      firings: [],
      close: null
    };
    await pod.create(uri, Buffer.from(JSON.stringify(observation, null, 2)), { contentType: 'application/json' });
    const read = await readPod(uri);
    const a = { id: id('asset'), podUrl: uri, caseId: `kline:${k.id}`, authority: null, dependencies: [], revisions: [], current: null, createdAt: now() };
    const pinned = { revision: 'r1', hash: read.hash, etag: read.etag, pinnedAt: now() };
    a.revisions.push(pinned);
    a.current = { revision: pinned.revision, hash: pinned.hash, etag: pinned.etag };
    d().assets[a.id] = a;
    commit({ type: 'asset.registered', assetId: a.id, podUrl: uri, caseId: a.caseId, by, pinned });
    const frameOf = (klineId) => (klineId ? d().klineIds[klineId] ?? null : null);
    const [status, f] = await frames.build({
      documents: [{ assetId: a.id, tag: 'observation' }],
      preparer,
      case: { delimiter: 'kline' },
      action: null,
      first: { next: { engineId: k.instance, templateId: templateId(k.focal.machineId, k.focal.sequence ?? '') },
        resumableBy: { role: 'starter', starter } }
    }, principal, {
      kline: observation.kline, klineKey: body.key, starter,
      continuesFrame: frameOf(k.continues), chainFrame: frameOf(k.chain) ?? null,
      fedByFrames: (Array.isArray(k.fedBy) ? k.fedBy : []).map(frameOf).filter(Boolean),
      firings: 0, concurrences: [], _klineObservation: true
    });
    d().klineFrames[dedupe] = f.frameId;
    d().klineIds[k.id] = f.frameId;
    return [status, f];
  });

  // ── a governed firing: the observation document records it ──────────────────
  // The starter then resumes k0 through POST /frames/:id/continuations/k0/resume.
  // A sustain is not a firing: the PE never sends one for it.
  route('POST', '/klines/frames/:id/firings', async ({ params, body, principal }) => {
    allow(principal, 'starter');
    refuseSandbox(principal.instance);
    const f = klineFrame(params.id, principal);
    need(f.status === 'open', 409, `frame is ${f.status}`);
    need(Number.isInteger(body.step), 400, 'step required');
    const op = body.op && typeof body.op === 'object' ? body.op : null;
    need(op && op.governance && typeof op.governance === 'object', 400, 'op must be the governed merge entry');
    const entry = { step: body.step, machineName: op.machineName ?? null, sequenceIds: op.sequenceIds ?? [], values: op.values ?? [],
      provenance: op.provenance ?? [], governance: op.governance };
    const pinned = await revise(f, (doc) => { doc.firings.push(entry); }, actor(principal));
    f.firings += 1;
    // The deadline (ACS DEFER, C3): the first governed firing with slaSeconds
    // puts one on the step's continuation, capped by deferMaxMs. A firing
    // without slaSeconds carries none.
    const sla = op.governance.slaSeconds;
    if (f.firings === 1 && Number.isFinite(sla) && sla > 0) {
      const c = frames.currentOf(f);
      const ms = Math.min(sla * 1000, deferMaxMs);
      c.deadline = new Date(Date.parse(now()) + ms).toISOString();
      c.escalation = { policy: op.governance.escalationPolicy ?? null, contact: op.governance.contact ?? null };
      commit({ type: 'deadline.set', assetId: f.frameId, frameId: f.frameId, continuationId: c.continuationId, deadline: c.deadline, by: actor(principal) });
    }
    const r = receipt('kline-fired', { frameId: f.frameId, kline: f.kline.id, step: body.step, revision: pinned.revision, by: actor(principal) });
    return [201, { frame: f, revision: pinned.revision, receipt: r.id }];
  });

  // ── the K-line closes: the frame closes by its outcome ──────────────────────
  route('POST', '/klines/frames/:id/close', async ({ params, body, principal }) => {
    allow(principal, 'starter');
    refuseSandbox(principal.instance);
    const f = klineFrame(params.id, principal);
    need(OUTCOMES.includes(body.outcome), 400, `outcome must be one of ${OUTCOMES.join(', ')}`);
    need(f.status === 'open', 409, `frame is ${f.status}`);
    const by = actor(principal);
    const details = { reason: body.reason ?? null, step: Number.isInteger(body.step) ? body.step : null,
      difference: body.difference ?? null, subsumedBy: body.subsumedBy ?? null };
    await revise(f, (doc) => { doc.close = { outcome: body.outcome, ...details }; }, by);
    f.klineClosed = { outcome: body.outcome, ...details };
    if (body.outcome === 'interrupted') {
      // The escape path to the case's author, with the reason.
      const parked = frames.parkForAuthor(f, `kline interrupted: ${details.reason ?? 'unknown'}`, by);
      return [200, { frame: f, outcome: 'escape', ...parked }];
    }
    const current = frames.currentOf(f);
    if (body.outcome === 'completed' && current.status === 'resumed') {
      // A step is running: the frame closes when it does (POST /frames/:id/close).
      commit({ type: 'kline.closed', assetId: f.frameId, frameId: f.frameId, outcome: body.outcome, by });
      return [200, { frame: f, outcome: 'awaiting-step' }];
    }
    const r = await frames.closeWith(f, body.outcome, details, by);
    return [200, { frame: f, outcome: 'closed', receipt: r.id }];
  });

  // ── a delegate's request, recorded by the oracle ───────────────────────────
  route('POST', '/frames/:id/concurrences', ({ params, body, principal }) => {
    allow(principal, 'starter');
    need(!principal.instance, 403, 'only the oracle (the shared key) records concurrences');
    const f = frames.frame(params.id);
    need(f.case.delimiter === 'kline' && f.starter === 'shared', 409, 'not an oracle K-line frame');
    need(typeof body.instance === 'string' && body.instance && typeof body.kline === 'string' && body.kline, 400,
      'a concurrence names the delegate instance and its K-line id');
    refuseSandbox(body.instance);
    const verdict = body.key === f.klineKey ? 'concurrence' : 'divergence';
    const entry = { instance: body.instance, kline: body.kline, key: body.key ?? null, verdict, at: now() };
    f.concurrences.push(entry);
    const r = receipt(`kline-${verdict}`, { frameId: f.frameId, ...entry, by: actor(principal) });
    commit({ type: `kline.${verdict}`, assetId: f.frameId, frameId: f.frameId, instance: body.instance, kline: body.kline, by: actor(principal), receiptId: r.id });
    return [201, { verdict, receipt: r.id }];
  });

  // The deadline sweep: every open K-line frame whose step's deadline has
  // passed and has not returned is denied and asked (frames.expireDeadline).
  async function sweepDeadlines(at = Date.parse(now())) {
    const expired = [];
    for (const fid of new Set(Object.values(d().klineIds))) {
      const f = frames.frame(fid);
      if (f.status !== 'open') continue;
      const c = frames.currentOf(f);
      if (!c?.deadline || c.status === 'superseded' || Date.parse(c.deadline) > at) continue;
      if (!['captured', 'parked', 'resumed'].includes(c.status)) continue;
      expired.push({ frameId: fid, ...(await frames.expireDeadline(f, 'lifecycle')) });
    }
    return expired;
  }
  let sweeping = false;
  const timer = config.deadlineSweepMs === 0 ? null : setInterval(async () => {
    if (sweeping) return;
    sweeping = true;
    try { await sweepDeadlines(); } catch (e) { console.error(`deadline sweep: ${e.message}`); } finally { sweeping = false; }
  }, config.deadlineSweepMs || 1000);
  timer?.unref();

  return { verifyTemplate, templateId, sweepDeadlines, stop: () => timer && clearInterval(timer) };
}
