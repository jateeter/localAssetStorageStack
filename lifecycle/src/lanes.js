// The lifecycle service as a PE Source (ROADMAP phase 6).
//
// A frame's lanes are the reserved input cells 2–7 of the clone running its
// step (owner, 2026-11-09). The template is the existing domain machine; its
// clone carries the machine's input region in its block's input quarter, and
// the cells the machine declares reserved there are free for the frame. The
// lifecycle service allocates them when the clone is made, declares a sensor
// source over them on that engine instance's PE, writes the frame's
// observations into them, and frees them when the clone is recycled: the
// allocation lives exactly as long as the clone.
//
// The PE source is the block's, not the clone's: one per engine instance and
// block (lifecycle-<engine>-block-<k>), declared on first use and kept. A PE
// keeps the last values a source wrote when the source is removed (all three
// voting PEs, measured 2026-11-09), so a removed source would leave the
// previous frame's lanes in the next clone's reserved cells. Freeing lanes
// therefore writes zeros and leaves the block's source holding them.
//
// Each lane is one observation of the frame (1 while it holds, else 0):
export const LANES = Object.freeze([
  { cell: 2, observation: 'entered', meaning: 'the asset is in its workflow (the frame is open)' },
  { cell: 3, observation: 'pinned', meaning: 'a frame document has been re-pinned since the frame was built' },
  { cell: 4, observation: 'approved', meaning: 'an approve decision on the exact pinned revision' },
  { cell: 5, observation: 'rework', meaning: 'a rework decision, until the next step resumes' },
  { cell: 6, observation: 'resumed', meaning: 'the current continuation is resumed: a step is running' },
  { cell: 7, observation: 'stale', meaning: 'the workflow head is STALE' }
]);
const FIRST = LANES[0].cell;
const WIDTH = LANES.length;
const ZEROS = LANES.map(() => 0);
const RESERVED_SET = new Set(LANES.map((l) => l.cell));
// Non-lane input slices of the 16-cell clone input quarter (GOV-R19, TD-R07):
// cells 0–1 (low) and cells 8–15 (high). Kept separate from reserved cells 2–7
// so a single block writer never overlaps the lifecycle lane source.
const INPUT_QUARTER = 16;
const LOW_SLICE = Object.freeze({ offset: 0, length: 2, zeros: [0, 0] });
const HIGH_SLICE = Object.freeze({ offset: 8, length: 8, zeros: [0, 0, 0, 0, 0, 0, 0, 0] });
// RealityEngine_CI SURFACE_SPEC.md, "The clone space".
const BAND = { offset: 20480, length: 65536 };

const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const toScalar = (v) => {
  if (typeof v === 'boolean') return v ? 1 : 0;
  if (typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= 1) return v;
  return 0;
};

function parseCellMapping(raw, name, inputLength, claimed, need) {
  if (raw === undefined || raw === null) return null;
  need(isPlainObject(raw), 400, `${name} must be a JSON object`);
  const limit = Math.min(inputLength, INPUT_QUARTER);
  const out = {};
  for (const [key, cell] of Object.entries(raw)) {
    need(typeof key === 'string' && key.length > 0, 400, `${name} keys must be non-empty strings`);
    need(Number.isInteger(cell) && cell >= 0 && cell < limit, 400, `${name}.${key} cell ${cell} out of clone input bounds [0..${limit - 1}]`);
    need(!RESERVED_SET.has(cell), 400, `${name}.${key} cannot target reserved lane cell ${cell} (cells 2-7 are lifecycle lanes)`);
    need(!claimed.has(cell), 400, `${name}.${key} cell ${cell} is already claimed by another mapping`);
    claimed.add(cell);
    out[key] = cell;
  }
  return Object.keys(out).length ? out : null;
}

export function nonLaneValues(f, factsMapping, responseMapping) {
  const low = [...LOW_SLICE.zeros];
  const high = [...HIGH_SLICE.zeros];
  let hasLow = false;
  let hasHigh = false;
  const assign = (cell, val) => {
    if (cell < LOW_SLICE.length) { low[cell] = val; hasLow = true; }
    else { high[cell - HIGH_SLICE.offset] = val; hasHigh = true; }
  };
  const facts = f.facts || {};
  if (factsMapping) {
    for (const [key, cell] of Object.entries(factsMapping)) assign(cell, toScalar(facts[key]));
  }
  const ret = isPlainObject(f.return) ? f.return : null;
  if (responseMapping) {
    for (const [key, cell] of Object.entries(responseMapping)) assign(cell, ret ? toScalar(ret[key]) : 0);
  }
  return { low: hasLow ? low : null, high: hasHigh ? high : null };
}

export function laneValues(f, current) {
  const o = f.observed || {};
  const values = {
    entered: f.status === 'open',
    pinned: !!o.pinned,
    approved: !!o.approved,
    rework: !!o.rework,
    resumed: f.status === 'open' && current?.status === 'resumed',
    stale: f.headStatus === 'STALE'
  };
  return LANES.map((l) => (values[l.observation] ? 1 : 0));
}

export function mountLanes(ctx) {
  const { route, need, allow, d, commit, receipt, actor, now, link, readPod, log, failStep } = ctx;
  d().lanes ||= {};
  const live = () => Object.values(d().lanes).filter((a) => a.status === 'live');
  const frameOf = (fid) => { const f = d().frames[fid]; need(f, 404, 'frame not found'); return f; };
  const currentOf = (f) => f.continuations.find((x) => x.continuationId === f.current);

  // Writes values to a block's sensor source, declaring it on its PE the first
  // time (or again, if the PE has lost it, e.g. after a restart).
  const declared = new Set();
  async function writeSource(engineId, sourceId, sensorId, name, region, values) {
    const key = `${engineId}|${sourceId}`;
    if (declared.has(key)) {
      try { return await link.push(engineId, sensorId, values); } catch { declared.delete(key); }
    }
    // The full sensor shape every voting PE accepts, declared inactive: a
    // value earns activity.
    // A PE may already hold it from before this process started: a refused
    // declaration still tries the push, which is what has to succeed.
    try {
      await link.declare(engineId, {
        id: sourceId, type: 'sensor', name, sensorId, region,
        lastValue: [], lastUpdated: null, ttlMs: 24 * 3600 * 1000, origin: 'lifecycle', active: false
      });
    } catch { /* the push below decides */ }
    const res = await link.push(engineId, sensorId, values);
    declared.add(key);
    return res;
  }
  const writeLanes = (a, values) =>
    writeSource(a.engineId, a.sourceId, a.sensorId, `lifecycle lanes ${a.engineId} block ${a.block}`, a.region, values);

  async function writeNonLanes(a, low, high) {
    if (a.factsSources?.low && low) {
      const s = a.factsSources.low;
      await writeSource(a.engineId, s.sourceId, s.sensorId, `lifecycle facts low ${a.engineId} block ${a.block}`, s.region, low);
    }
    if (a.factsSources?.high && high) {
      const s = a.factsSources.high;
      await writeSource(a.engineId, s.sourceId, s.sensorId, `lifecycle facts high ${a.engineId} block ${a.block}`, s.region, high);
    }
  }

  // Pushes a frame's lanes (and any mapped non-lane facts/completions) to
  // every live allocation it holds. A failure is recorded on the allocation
  // and in the log; it never fails the change that caused it, and never passes
  // silently.
  async function refresh(frameId) {
    const f = d().frames[frameId];
    if (!f) return;
    const values = laneValues(f, currentOf(f));
    for (const a of live().filter((x) => x.frameId === frameId)) {
      a.values = values;
      const nl = (a.factsMapping || a.responseMapping) ? nonLaneValues(f, a.factsMapping, a.responseMapping) : null;
      if (nl) {
        if (nl.low) a.lowValues = nl.low;
        if (nl.high) a.highValues = nl.high;
      }
      a.pushedAt = now();
      if (!link.configured) continue;
      try {
        await writeLanes(a, values);
        if (nl) await writeNonLanes(a, nl.low, nl.high);
        delete a.error;
      } catch (e) {
        a.error = e.message;
        commit({ type: 'lanes.push-failed', assetId: frameId, frameId, cloneId: a.cloneId, error: e.message, by: 'lifecycle' });
      }
    }
  }

  async function release(a, by, why) {
    if (link.configured) {
      try {
        await writeLanes(a, ZEROS);
        if (a.factsSources) await writeNonLanes(a, a.factsSources.low ? LOW_SLICE.zeros : null, a.factsSources.high ? HIGH_SLICE.zeros : null);
        delete a.error;
      } catch (e) { a.error = e.message; }
    }
    a.values = ZEROS;
    if (a.factsSources?.low) a.lowValues = [...LOW_SLICE.zeros];
    if (a.factsSources?.high) a.highValues = [...HIGH_SLICE.zeros];
    a.status = 'released';
    a.releasedAt = now();
    a.releasedBecause = why;
    const r = receipt('lanes-released', { frameId: a.frameId, cloneId: a.cloneId, engineId: a.engineId, region: a.region, why, by });
    commit({ type: 'lanes.released', assetId: a.frameId, frameId: a.frameId, cloneId: a.cloneId, why, by, receiptId: r.id, ...(a.error ? { error: a.error } : {}) });
    return r;
  }
  const releaseFrame = async (frameId, by, why) => {
    for (const a of live().filter((x) => x.frameId === frameId)) await release(a, by, why);
  };

  // The prologue reports the clone it made (the engine's clone 201, plus the
  // envelope): the frame's lanes are allocated in its reserved cells.
  route('POST', '/frames/:id/clones', async ({ params, body: given, principal }) => {
    allow(principal, 'engine');
    // The engine's clone 201 as it stands (SURFACE_SPEC.md, "POST
    // /api/engine/clone/machine/:machineId") names the instance
    // `engineInstance`; `engineId` is accepted as the continuation's name for it.
    const body = { ...given, engineId: given.engineId ?? given.engineInstance };
    const f = frameOf(params.id);
    need(f.status === 'open', 409, `frame is ${f.status}`);
    const c = currentOf(f);
    need(c.status === 'resumed', 409, `the current continuation ${c.continuationId} is ${c.status}: clone after resuming it`);
    need(body.engineId === c.next.engineId, 409, `the step runs on ${c.next.engineId}, not ${body.engineId}`);
    need(typeof body.envelopeId === 'string' && body.envelopeId, 400, 'envelopeId required');
    need(body.cloneId === `${c.next.templateId}.${body.engineId}.${body.envelopeId}`, 409, `the clone must be of ${c.next.templateId} on ${body.engineId} for envelope ${body.envelopeId}`);
    need(body.assetId === undefined || body.assetId === f.frameId, 409, 'the clone is bound to another assetID');
    need(Number.isInteger(body.generation), 400, 'generation required');
    const input = body.input || {};
    need(Number.isInteger(input.offset) && Number.isInteger(input.length), 400, 'input {offset, length} required');
    need(input.length >= FIRST + WIDTH, 409, `the clone's input region has no cells ${FIRST}–${FIRST + WIDTH - 1}`);
    const region = { offset: input.offset + FIRST, length: WIDTH };
    need(region.offset >= BAND.offset && region.offset + region.length <= BAND.offset + BAND.length, 400, 'the lanes must lie in the clone band');
    const block = (input.offset - BAND.offset) / 64;
    need(Number.isInteger(block), 400, 'the clone\'s input region must start its block');
    need(!live().some((x) => x.cloneId === body.cloneId), 409, 'this clone already holds lanes');
    const overlap = live().find((x) => x.engineId === body.engineId && x.region.offset < region.offset + region.length && region.offset < x.region.offset + x.region.length);
    need(!overlap, 409, `cells [${region.offset}:${region.offset + region.length - 1}] are held by ${overlap?.cloneId}`);
    // Transition the running continuation to a visible failed state when the
    // engine link cannot be reached after bounded retries (#84): never leave
    // the frame resumed-but-unallocated until someone abandons it.
    const failAllocation = (err) => {
      const attempts = Number.isInteger(err?.attempts) && err.attempts > 0 ? err.attempts : 1;
      const detail = err?.message || String(err);
      const reason = `engine link: ${detail}`;
      const by = actor(principal);
      commit({
        type: 'lanes.allocation-failed', assetId: f.frameId, frameId: f.frameId,
        continuationId: c.continuationId, cloneId: body.cloneId, engineId: body.engineId,
        attempts, error: detail, by
      });
      const failed = failStep(f, c, reason, by, attempts);
      return [503, { error: reason, ...failed }];
    };

    // The template must declare these cells reserved: they are the frame's
    // only because the machine leaves them free.
    let reserved = 'unchecked';
    if (link.configured) {
      let cells;
      try {
        cells = await link.reservedCells(body.engineId, c.next.templateId);
      } catch (e) {
        return failAllocation(e);
      }
      const missing = LANES.map((l) => l.cell).filter((k) => !cells.includes(k));
      need(!missing.length, 409, `${c.next.templateId} does not declare input cells ${missing.join(', ')} reserved`);
      reserved = 'reserved';
    }
    const claimed = new Set();
    const factsMapping = parseCellMapping(body.factsMapping, 'factsMapping', input.length, claimed, need);
    const responseMapping = parseCellMapping(body.responseMapping, 'responseMapping', input.length, claimed, need);
    const nl = (factsMapping || responseMapping) ? nonLaneValues(f, factsMapping, responseMapping) : null;
    const factsSources = nl ? {
      ...(nl.low ? { low: { sourceId: `lifecycle-facts-low-${body.engineId}-block-${block}`, sensorId: `lifecycle.facts.low.${body.engineId}.block-${block}`, region: { offset: input.offset, length: LOW_SLICE.length } } } : {}),
      ...(nl.high ? { high: { sourceId: `lifecycle-facts-high-${body.engineId}-block-${block}`, sensorId: `lifecycle.facts.high.${body.engineId}.block-${block}`, region: { offset: input.offset + HIGH_SLICE.offset, length: HIGH_SLICE.length } } } : {})
    } : null;
    const a = {
      allocationId: `lanes-${body.cloneId}`, frameId: f.frameId, continuationId: c.continuationId, engineId: body.engineId,
      cloneId: body.cloneId, generation: body.generation, templateId: c.next.templateId, region, reserved,
      block, sourceId: `lifecycle-${body.engineId}-block-${block}`, sensorId: `lifecycle.${body.engineId}.block-${block}`, status: 'live', allocatedAt: now(),
      wired: link.configured, values: laneValues(f, c),
      ...(factsMapping ? { factsMapping } : {}),
      ...(responseMapping ? { responseMapping } : {}),
      ...(factsSources ? { factsSources } : {}),
      ...(nl?.low ? { lowValues: nl.low } : {}),
      ...(nl?.high ? { highValues: nl.high } : {})
    };
    if (link.configured) {
      let wroteLanes = false;
      try {
        await writeLanes(a, a.values);
        wroteLanes = true;
        if (nl) await writeNonLanes(a, nl.low, nl.high);
      } catch (e) {
        if (wroteLanes) {
          try { await writeLanes(a, ZEROS); } catch { /* best-effort zero before failing */ }
        }
        return failAllocation(e);
      }
    }
    d().lanes[a.allocationId] = a;
    const by = actor(principal);
    const r = receipt('lanes-allocated', { frameId: f.frameId, cloneId: a.cloneId, engineId: a.engineId, generation: a.generation, region, wired: a.wired, by });
    commit({ type: 'lanes.allocated', assetId: f.frameId, frameId: f.frameId, cloneId: a.cloneId, engineId: a.engineId, region, wired: a.wired, by, receiptId: r.id });
    return [201, { ...a, receipt: r.id }];
  });

  // The epilogue recycled the clone: its lanes are freed.
  route('DELETE', '/frames/:id/clones/:cloneId', async ({ params, query, principal }) => {
    allow(principal, 'engine');
    frameOf(params.id);
    const a = live().find((x) => x.frameId === params.id && x.cloneId === params.cloneId);
    need(a, 404, 'no live lanes for that clone');
    const g = query.get('generation');
    need(g !== null && /^\d+$/.test(g), 400, 'generation required');
    need(Number(g) === a.generation, 409, `generation ${g} is not the clone's (${a.generation})`);
    const r = await release(a, actor(principal), 'recycled');
    return [200, { ...a, receipt: r.id }];
  });

  // A sandbox replica's simulacrum of the asset (RealityEngine_CI#935, #943; this
  // repo's #41): a read-only copy of what a clone made for this frame acted on,
  // taken with the engine role when the sandbox is built. It is the frame (its
  // assetID), its history, the asset records of its documents, the clone's lane
  // allocations (released ones too) and each pinned document's bytes, each read
  // checked against its pin. Nothing is committed: no event, receipt or allocation.
  route('GET', '/frames/:id/simulacrum', async ({ params, query, principal }) => {
    allow(principal, 'engine');
    const f = frameOf(params.id);
    const cloneId = query.get('cloneId');
    const g = query.get('generation');
    need(typeof cloneId === 'string' && cloneId, 400, 'cloneId required');
    need(g === null || /^\d+$/.test(g), 400, 'generation must be an integer');
    const allocations = Object.values(d().lanes)
      .filter((a) => a.frameId === f.frameId && a.cloneId === cloneId && (g === null || a.generation === Number(g)));
    need(allocations.length, 404, 'no lanes for that clone of this frame');
    const documents = [];
    for (const doc of f.documents) {
      const entry = { assetId: doc.assetId, uri: doc.uri, revision: doc.revision, sha256: doc.sha256, etag: doc.etag };
      try {
        const read = await readPod(doc.uri);
        if (read.hash === doc.sha256 && read.etag === doc.etag) {
          entry.contentType = read.contentType;
          entry.bytes = Buffer.from(read.bytes).toString('base64');
        } else {
          entry.error = 'pod changed since pin';
        }
      } catch (e) {
        entry.error = String(e?.message || e);
      }
      documents.push(entry);
    }
    const assets = [...new Set(f.documents.map((x) => x.assetId))].map((aid) => d().assets[aid]).filter(Boolean);
    return [200, {
      format: 'lass-simulacrum/1', takenAt: now(), frameId: f.frameId, cloneId,
      frame: f, history: log.read((e) => e.frameId === f.frameId), assets,
      lanes: { catalog: LANES, allocations }, documents
    }];
  });

  route('GET', '/lanes', ({ principal }) => { need(principal.kind !== 'agent', 403, 'forbidden'); return [200, { lanes: LANES, live: live() }]; });

  return { refresh, releaseFrame };
}
