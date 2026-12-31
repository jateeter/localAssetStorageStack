// dokieli → the lifecycle (ROADMAP phase 5): the notification formats dokieli
// sends, and an inbox item driven through the service to a finding on the
// frame that holds the asset.
import test from 'node:test';
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { TEST_VOTER_KEYS, signedEntryVote } from './support/entry-vote.js';
import { createApp } from '../src/app.js';
import { tlsFixture } from './support/tls.js';
import { inboxOf, parseActivity, parseAnnotation } from '../src/inbox.js';
import { fakePod } from './support/pod.js';

const CSS = 'https://assets-css.localhost:13443/';
const AUTHOR = `${CSS}author/profile/card#me`;
const REVIEWER = `${CSS}reviewer/profile/card#me`;
const tokens = { admin: 'adm-token-0123456789-0123456789-01', registrar: 'reg-token-0123456789-0123456789-01', engine: 'eng-token-0123456789-0123456789-01' };

test('the inbox sits under the pod\'s assets/ container', () => {
  assert.equal(inboxOf(`${CSS}author/assets/report.html`, 'asset-1'), `${CSS}author/assets/inbox/asset-1/`);
  assert.equal(inboxOf(`${CSS}author/assets/2026/q4/report.html`, 'asset-1'), `${CSS}author/assets/inbox/asset-1/`);
  assert.equal(inboxOf(`${CSS}author/notes/x.html`, 'asset-1'), null);
});

test('dokieli\'s announce, compact or expanded, reads the same', () => {
  const doc = `${CSS}author/assets/report.html`;
  const compact = { '@context': 'https://www.w3.org/ns/activitystreams', type: 'Announce', actor: REVIEWER,
    object: `${CSS}reviewer/annotations/n1`, inReplyTo: doc, summary: 'Note 3 is wrong' };
  const prefixed = { '@context': { as: 'https://www.w3.org/ns/activitystreams#' }, '@type': 'as:Announce',
    'as:actor': { '@id': REVIEWER }, 'as:object': { '@id': `${CSS}reviewer/annotations/n1` }, 'as:inReplyTo': { '@id': doc } };
  const expanded = [{ '@id': 'urn:x', '@type': ['https://www.w3.org/ns/activitystreams#Announce'],
    'https://www.w3.org/ns/activitystreams#actor': [{ '@id': REVIEWER }],
    'https://www.w3.org/ns/activitystreams#object': [{ '@id': `${CSS}reviewer/annotations/n1` }],
    'https://www.w3.org/ns/activitystreams#inReplyTo': [{ '@id': doc }] }];
  for (const json of [compact, prefixed, expanded]) {
    const a = parseActivity(json);
    assert.equal(a.type, 'Announce');
    assert.equal(a.actor, REVIEWER);
    assert.equal(a.object, `${CSS}reviewer/annotations/n1`);
    assert.equal(a.inReplyTo, doc);
  }
});

test('a Web Annotation\'s creator, motivation, body and target', () => {
  const note = `${CSS}reviewer/annotations/n1`;
  const doc = `${CSS}author/assets/report.html`;
  // As dokieli writes it into its annotation store: a Create wrapping the note.
  const stored = { '@context': ['https://www.w3.org/ns/activitystreams', { oa: 'http://www.w3.org/ns/oa#' }], type: 'Create', actor: REVIEWER,
    object: { id: note, type: 'oa:Annotation', 'oa:motivatedBy': { id: 'oa:replying' }, 'as:attributedTo': REVIEWER,
      'oa:hasBody': { id: `${note}#body`, 'http://www.w3.org/1999/02/22-rdf-syntax-ns#value': 'The going-concern note omits Q4.' },
      'oa:hasTarget': { id: `${note}#target`, 'oa:hasSource': { id: doc } } } };
  const a = parseAnnotation(stored, note);
  assert.equal(a.creator, REVIEWER);
  assert.equal(a.motivation, 'replying');
  assert.equal(a.body, 'The going-concern note omits Q4.');
  assert.equal(a.target, doc);
  assert.equal(parseAnnotation({ type: 'Note', content: 'x' }), null);
});

// A pod with inboxes: link() replaces the document's ETag, as CSS's .meta
// write does; the inbox holds JSON-LD items; annotations live in the
// annotator's pod.
function inboxPod(pod) {
  const boxes = new Map();
  const others = new Map();
  const links = [];
  return {
    links, boxes,
    post(inbox, json) { const url = `${inbox}${boxes.get(inbox).size + 1}`; boxes.get(inbox).set(url, json); return url; },
    put(url, json) { others.set(url, json); },
    client: {
      async link(docUrl, inbox) {
        if (!boxes.has(inbox)) boxes.set(inbox, new Map());
        if (links.some((l) => l.inbox === inbox && l.etagAfter === pod.etag(docUrl))) return false;
        pod.put(docUrl, 'same bytes, new ETag'); // the .meta write
        links.push({ docUrl, inbox, etagAfter: pod.etag(docUrl) });
        return true;
      },
      async list(inbox) { return [...(boxes.get(inbox)?.keys() || [])]; },
      async read(url) {
        const json = [...boxes.values()].map((b) => b.get(url)).find(Boolean) || others.get(url.split('#')[0]);
        return json ? { bytes: Buffer.from(JSON.stringify(json)), json } : null;
      },
      async subscribe() { return { close() {} }; }
    }
  };
}

test('an annotation announced to the asset\'s inbox becomes a finding on its frame, once, and resumes nothing', async () => {
  const pod = fakePod();
  const doc = `${CSS}author/assets/report.html`;
  pod.put(doc, 'same bytes, new ETag');
  const ib = inboxPod(pod);
  const fx = tlsFixture();
  const server = createApp({ tokens, voterKeys: TEST_VOTER_KEYS, podOrigin: CSS.slice(0, -1), pod: pod.client, inbox: ib.client, tls: fx.tls });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `https://127.0.0.1:${server.address().port}`;
  const call = async (method, p, who, body) => {
    const effectiveBody = method === 'POST' && p === '/frames' && body && body.entryVote === undefined
      ? { ...body, entryVote: signedEntryVote() }
      : body;
    const r = await fx.request(`${base}${p}`, { method, headers: { authorization: `Bearer ${tokens[who]}`, 'content-type': 'application/json' }, body: effectiveBody && JSON.stringify(effectiveBody) });
    return { status: r.status, body: await r.json() };
  };
  try {
    const reg = await call('POST', '/assets', 'registrar', { podUrl: doc, caseId: 'c1', revision: 'r1' });
    assert.equal(reg.status, 201);
    const inbox = `${CSS}author/assets/inbox/${reg.body.id}/`;
    assert.equal(reg.body.inbox, inbox);
    // The link was written before the pin, so the pin holds the ETag it left.
    assert.equal(ib.links.length, 1);
    assert.equal(reg.body.current.etag, pod.etag(doc));
    const fr = await call('POST', '/frames', 'registrar', { documents: [{ assetId: reg.body.id }], preparer: AUTHOR,
      case: { delimiter: 'ifrs-approval-case', entity: 'E', period: 'P', assetType: 'COMPLIANCE-REVIEW' },
      first: { next: { engineId: 'cpp-1', templateId: 'machine-t1' } } });
    assert.equal(fr.status, 201);
    const before = (await call('GET', `/frames/${fr.body.frameId}`, 'engine')).body;

    // The reviewer's annotation in their own pod, announced to the inbox.
    const note = `${CSS}reviewer/annotations/n1`;
    ib.put(note, { '@context': 'https://www.w3.org/ns/activitystreams', type: 'Note',
      '@graph': [{ id: note, type: 'http://www.w3.org/ns/oa#Annotation', 'http://www.w3.org/ns/oa#bodyValue': 'Q4 is missing.',
        'http://purl.org/dc/terms/creator': { id: REVIEWER }, 'http://www.w3.org/ns/oa#motivatedBy': { id: 'http://www.w3.org/ns/oa#commenting' },
        'http://www.w3.org/ns/oa#hasTarget': { id: doc } }] });
    const item = ib.post(inbox, { '@context': 'https://www.w3.org/ns/activitystreams', type: 'Announce', actor: REVIEWER, object: note, inReplyTo: doc });
    // A claim alone: the actor says it is the author, with no annotation behind it.
    ib.post(inbox, { '@context': 'https://www.w3.org/ns/activitystreams', type: 'Announce', actor: AUTHOR, object: `${CSS}nobody/x`, summary: 'approve' });

    const swept = await call('POST', `/assets/${reg.body.id}/inbox/sweep`, 'engine');
    assert.equal(swept.status, 200);
    assert.equal(swept.body.recorded.length, 2);
    const findings = (await call('GET', `/assets/${reg.body.id}/annotations`, 'engine')).body;
    const real = findings.find((f) => f.source.item === item);
    assert.equal(real.author, REVIEWER);
    assert.equal(real.attribution, 'corroborated');
    assert.equal(real.body, 'Q4 is missing.');
    assert.equal(real.revision, 'r1');
    assert.deepEqual(real.target, { source: doc, matchesAsset: true });
    const claim = findings.find((f) => f.source.item !== item);
    assert.equal(claim.attribution, 'claimed');
    assert.equal(claim.body, 'approve');

    // On the frame's log, never as a resumption.
    const history = (await call('GET', `/frames/${fr.body.frameId}/history`, 'engine')).body;
    assert.equal(history.filter((e) => e.type === 'finding.recorded').length, 2);
    assert.ok(history.every((e) => e.type !== 'continuation.resumed'));
    const after = (await call('GET', `/frames/${fr.body.frameId}`, 'engine')).body;
    assert.deepEqual(after.continuations, before.continuations);
    assert.equal(after.headStatus, before.headStatus);

    // Once: a second sweep records nothing.
    assert.deepEqual((await call('POST', `/assets/${reg.body.id}/inbox/sweep`, 'engine')).body.recorded, []);

    // A re-pin restores the link first, and the pin holds the ETag it left.
    pod.put(doc, 'the author edited it'); // a PUT drops the link on CSS
    ib.links.length = 0;
    const rp = await call('POST', `/assets/${reg.body.id}/revisions`, 'registrar', { revision: 'r2' });
    assert.equal(rp.status, 201);
    assert.equal(ib.links.length, 1);
    assert.equal(rp.body.current.etag, pod.etag(doc));
  } finally {
    server.close();
  }
});

test('a running service watches a newly registered asset\'s inbox and records what its notification announces', async () => {
  const pod = fakePod();
  const doc = `${CSS}author/assets/watched.html`;
  pod.put(doc, 'v1');
  const ib = inboxPod(pod);
  const channels = new Map();
  ib.client.subscribe = async (topic, { onMessage }) => { channels.set(topic, onMessage); return { close() {} }; };
  const fx = tlsFixture();
  const server = createApp({ tokens, voterKeys: TEST_VOTER_KEYS, podOrigin: CSS.slice(0, -1), pod: pod.client, inbox: ib.client, tls: fx.tls });
  server.inboxes.start();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `https://127.0.0.1:${server.address().port}`;
  const call = async (method, p, who, body) => {
    const effectiveBody = method === 'POST' && p === '/frames' && body && body.entryVote === undefined
      ? { ...body, entryVote: signedEntryVote() }
      : body;
    const r = await fx.request(`${base}${p}`, { method, headers: { authorization: `Bearer ${tokens[who]}`, 'content-type': 'application/json' }, body: effectiveBody && JSON.stringify(effectiveBody) });
    return { status: r.status, body: await r.json() };
  };
  try {
    const reg = await call('POST', '/assets', 'registrar', { podUrl: doc, caseId: 'c2', revision: 'r1' });
    assert.equal(reg.status, 201);
    // Subscribed while registering, before the asset was stored.
    await new Promise((r) => setTimeout(r, 20));
    assert.ok(channels.has(reg.body.inbox), 'the new inbox is watched');
    ib.post(reg.body.inbox, { '@context': 'https://www.w3.org/ns/activitystreams', type: 'Announce', actor: REVIEWER, object: `${CSS}reviewer/x`, summary: 'see note 3' });
    channels.get(reg.body.inbox)('{"type":"Add"}');
    let findings = [];
    for (let i = 0; i < 50 && !findings.length; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
      findings = (await call('GET', `/assets/${reg.body.id}/annotations`, 'engine')).body;
    }
    assert.equal(findings.length, 1);
    assert.equal(findings[0].body, 'see note 3');
  } finally {
    server.close();
  }
});

// What dokieli (the pinned commit) actually wrote on 2026-11-11, when the
// author commented on a paragraph through its UI: the flattened Announce it
// posted to the document's inbox, and the Web Annotation in the author's store.
const fixture = (name) => JSON.parse(fs.readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8'));
const DOKIELI = {
  doc: `${CSS}author/assets/gc-review-mwc7cnhh.html`,
  item: `${CSS}author/assets/inbox/asset-19a0cfa5-93f0-44d4-9a1d-f8993e052d73/fefe5cd4-ef33-40e1-a0da-e0de4d4cc2c2`,
  note: `${CSS}author/annotations/fefe5cd4-ef33-40e1-a0da-e0de4d4cc2c2`
};

test('dokieli\'s real inbox item and annotation read as the author, the note and the paragraph', () => {
  const a = parseActivity(fixture('dokieli-inbox-item.jsonld'), DOKIELI.item);
  assert.equal(a.type, 'Announce');
  assert.equal(a.actor, AUTHOR);
  assert.equal(a.object, DOKIELI.note);
  const stub = parseAnnotation(fixture('dokieli-inbox-item.jsonld'), a.object, DOKIELI.item);
  assert.equal(stub.inReplyTo, `${DOKIELI.doc}#summary`);
  const note = parseAnnotation(fixture('dokieli-annotation.jsonld'), DOKIELI.note, DOKIELI.note);
  assert.equal(note.id, DOKIELI.note);
  assert.equal(note.creator, AUTHOR);
  assert.equal(note.motivation, 'replying');
  assert.equal(note.body, 'The going-concern assessment omits Q4 2026.');
  assert.equal(note.target, DOKIELI.doc);
});

test('dokieli\'s real notification becomes a corroborated finding with its text', async () => {
  const pod = fakePod();
  pod.put(DOKIELI.doc, 'v1');
  const ib = inboxPod(pod);
  const fx = tlsFixture();
  const server = createApp({ tokens, voterKeys: TEST_VOTER_KEYS, podOrigin: CSS.slice(0, -1), pod: pod.client, inbox: ib.client, tls: fx.tls });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `https://127.0.0.1:${server.address().port}`;
  const call = async (method, p, who, body) => {
    const effectiveBody = method === 'POST' && p === '/frames' && body && body.entryVote === undefined
      ? { ...body, entryVote: signedEntryVote() }
      : body;
    const r = await fx.request(`${base}${p}`, { method, headers: { authorization: `Bearer ${tokens[who]}`, 'content-type': 'application/json' }, body: effectiveBody && JSON.stringify(effectiveBody) });
    return { status: r.status, body: await r.json() };
  };
  try {
    const reg = await call('POST', '/assets', 'registrar', { podUrl: DOKIELI.doc, caseId: 'c3', revision: 'r1' });
    ib.boxes.get(reg.body.inbox).set(DOKIELI.item, fixture('dokieli-inbox-item.jsonld'));
    ib.put(DOKIELI.note, fixture('dokieli-annotation.jsonld'));
    assert.equal((await call('POST', `/assets/${reg.body.id}/inbox/sweep`, 'engine')).body.recorded.length, 1);
    const [f] = (await call('GET', `/assets/${reg.body.id}/annotations`, 'engine')).body;
    assert.equal(f.author, AUTHOR);
    assert.equal(f.attribution, 'corroborated');
    assert.equal(f.motivation, 'replying');
    assert.equal(f.body, 'The going-concern assessment omits Q4 2026.');
    assert.deepEqual(f.target, { source: DOKIELI.doc, matchesAsset: true });
    assert.equal(f.annotation, DOKIELI.note);
  } finally {
    server.close();
  }
});

// RealityEngine_CI regression 20261118T200839Z: a restarted CSS dropped all 142
// channels at once, each retried after the same fixed 5 s, and the stampede of
// resubscriptions starved a person's sign-in. Subscriptions are bounded and a
// dropped channel backs off with jitter.
test('inbox subscriptions run a few at a time, at start and after a pod restart drops them all', async () => {
  const { mountInbox, WATCH_CONCURRENCY } = await import('../src/inbox.js');
  const assets = {};
  for (let i = 0; i < 40; i += 1) assets[`asset-${i}`] = { id: `asset-${i}`, inbox: `${CSS}author/assets/inbox/asset-${i}/` };
  const state = { assets, inboxSeen: {}, findings: {}, frames: {} };
  let active = 0;
  let peak = 0;
  let subscribed = 0;
  const closers = [];
  const client = {
    async subscribe(topic, { onClose }) {
      active += 1; peak = Math.max(peak, active);
      await new Promise((r) => setTimeout(r, 2));
      active -= 1; subscribed += 1;
      closers.push(onClose);
      return { close() {} };
    },
    async list() { return []; },
    async read() { return null; }
  };
  const timers = [];
  const inbox = mountInbox({ d: () => state, commit: () => {}, serial: (f) => f(), now: () => '', id: (p) => p, sha256: () => '' }, client,
    { setTimer: (fn, ms) => timers.push({ fn, ms }) });
  inbox.start();
  const settle = async () => { for (let i = 0; i < 200 && subscribed < 40; i += 1) await new Promise((r) => setTimeout(r, 5)); };
  await settle();
  assert.equal(subscribed, 40, 'every inbox is watched');
  assert.ok(peak <= WATCH_CONCURRENCY, `at most ${WATCH_CONCURRENCY} subscriptions at once at start (peak ${peak})`);

  // The pod restarts: every channel closes at once.
  for (const close of closers.splice(0)) close();
  assert.equal(timers.length, 40, 'each dropped channel schedules a retry');
  const delays = timers.map((t) => t.ms);
  assert.ok(delays.every((ms) => ms >= 2500 && ms <= 5000), 'the first retry waits 2.5-5 s');
  assert.ok(new Set(delays).size > 10, 'with jitter: the retries do not land together');
  peak = 0; subscribed = 0;
  for (const t of timers.splice(0)) t.fn();
  await settle();
  assert.equal(subscribed, 40, 'every inbox is watched again');
  assert.ok(peak <= WATCH_CONCURRENCY, `resubscription is bounded too (peak ${peak})`);
  inbox.stop();
});

// RealityEngine_CI regression rc4-native-20261119b: ~240 historical inboxes
// queued at start, and a newly registered asset's inbox waited behind all of
// them; its first annotation was recorded 80 s late. Live inboxes go first.
test('a new asset\'s inbox, and one in an open frame, are watched ahead of the backlog', async () => {
  const { mountInbox, gate } = await import('../src/inbox.js');
  const assets = {};
  for (let i = 0; i < 60; i += 1) assets[`asset-${i}`] = { id: `asset-${i}`, inbox: `${CSS}author/assets/inbox/asset-${i}/` };
  // asset-50 is in an open frame when the service starts; asset-40 joins one later.
  const frames = { 'frame-1': { frameId: 'frame-1', status: 'open', documents: [{ assetId: 'asset-50' }] } };
  const state = { assets, inboxSeen: {}, findings: {}, frames };
  const order = [];
  const client = {
    async link() { return false; },
    async subscribe(topic) {
      order.push(topic.split('/').at(-2));
      await new Promise((r) => setTimeout(r, 2));
      return { close() {} };
    },
    async list() { return []; },
    async read() { return null; }
  };
  const inbox = mountInbox({ d: () => state, commit: () => {}, serial: (f) => f(), now: () => '', id: (p) => p, sha256: () => '' }, client,
    { setTimer: () => {} });
  inbox.start();
  await new Promise((r) => setTimeout(r, 1));
  assert.ok(order.indexOf('asset-50') < 4, `the open frame's inbox is among the first subscribed (${order.indexOf('asset-50')})`);

  // A new asset registers while the backlog is draining, and a queued one is pinned.
  const fresh = { id: 'asset-new', podUrl: `${CSS}author/assets/new.html`, inbox: `${CSS}author/assets/inbox/asset-new/` };
  state.assets[fresh.id] = fresh;
  await inbox.link(fresh);
  await inbox.link({ ...assets['asset-40'], podUrl: `${CSS}author/assets/40.html` });
  const at = order.length;
  for (let i = 0; i < 400 && order.length < 61; i += 1) await new Promise((r) => setTimeout(r, 5));
  assert.equal(order.length, 61, 'every inbox is watched, the backlog included');
  assert.ok(order.indexOf('asset-new') <= at + 4, `the new inbox does not wait for the backlog (${order.indexOf('asset-new')} of 61, ${at} done when it registered)`);
  assert.ok(order.indexOf('asset-40') <= at + 5, `a queued inbox that is pinned again moves up (${order.indexOf('asset-40')})`);
  inbox.stop();

  // The gate itself: urgent tasks keep their order ahead of the rest.
  const ran = [];
  const g = gate(1);
  const blocker = g(() => new Promise((r) => setTimeout(r, 5)));
  const tasks = [g(() => ran.push('a'), { key: 'a' }), g(() => ran.push('b')), g(() => ran.push('u1'), { urgent: true }),
    g(() => ran.push('u2'), { urgent: true })];
  assert.equal(g.promote('a'), true);
  assert.equal(g.promote('missing'), false);
  await Promise.all([blocker, ...tasks]);
  assert.deepEqual(ran, ['u1', 'u2', 'a', 'b']);
});

test('a channel that keeps failing backs off, doubling to a minute', async () => {
  const { retryDelay, RETRY_MAX_MS } = await import('../src/inbox.js');
  const top = (n) => retryDelay(n, () => 1);
  const bottom = (n) => retryDelay(n, () => 0);
  assert.deepEqual([1, 2, 3, 4, 5, 6].map(top), [5000, 10000, 20000, 40000, 60000, 60000]);
  assert.deepEqual([1, 2, 3].map(bottom), [2500, 5000, 10000]);
  assert.equal(top(50), RETRY_MAX_MS);
});

// localAssetStorageStack#88: CSS answered 500 to WebSocketChannel2023 subscribe
// for a newly registered asset, delaying its first finding past the chain's 30 s
// wait while subscribe backed off (5-60 s). Fallback sweep/poll records the
// finding promptly over LDP GET, then stops once subscribe succeeds.
test('a subscription 500 falls back to a short sweep poll for a new asset, then recovers cleanly (#88)', async () => {
  const pod = fakePod();
  const doc = `${CSS}author/assets/retry-500.html`;
  pod.put(doc, 'v1');
  const ib = inboxPod(pod);
  let subscribeCalls = 0;
  let liveHandler = null;
  let listCalls = 0;
  const origList = ib.client.list;
  ib.client.list = async (inbox) => { listCalls += 1; return origList(inbox); };
  ib.client.subscribe = async (topic, { onMessage }) => {
    subscribeCalls += 1;
    if (subscribeCalls <= 2) throw new Error(`subscribing to ${topic}: 500`);
    liveHandler = onMessage;
    return { close() {} };
  };
  const fx = tlsFixture();
  const server = createApp({
    tokens,
    voterKeys: TEST_VOTER_KEYS,
    podOrigin: CSS.slice(0, -1),
    pod: pod.client,
    inbox: ib.client,
    inboxOpts: { fallbackPollMs: 20, retryDelay: () => 120 },
    tls: fx.tls
  });
  server.inboxes.start();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `https://127.0.0.1:${server.address().port}`;
  const call = async (method, p, who, body) => {
    const effectiveBody = method === 'POST' && p === '/frames' && body && body.entryVote === undefined
      ? { ...body, entryVote: signedEntryVote() }
      : body;
    const r = await fx.request(`${base}${p}`, { method, headers: { authorization: `Bearer ${tokens[who]}`, 'content-type': 'application/json' }, body: effectiveBody && JSON.stringify(effectiveBody) });
    return { status: r.status, body: await r.json() };
  };
  try {
    const reg = await call('POST', '/assets', 'registrar', { podUrl: doc, caseId: 'c88', revision: 'r1' });
    assert.equal(reg.status, 201);
    const fr = await call('POST', '/frames', 'registrar', {
      documents: [{ assetId: reg.body.id }],
      preparer: AUTHOR,
      case: { delimiter: 'ifrs-approval-case', entity: 'E88', period: 'P1', assetType: 'COMPLIANCE-REVIEW' },
      first: { next: { engineId: 'cpp-1', templateId: 'machine-t1' } }
    });
    assert.equal(fr.status, 201);

    // Wait for first subscribe 500, then post an annotation while subscribe is still failing.
    for (let i = 0; i < 40 && subscribeCalls < 1; i += 1) await new Promise((r) => setTimeout(r, 5));
    assert.equal(subscribeCalls, 1, 'initial subscribe hit 500');
    assert.equal(liveHandler, null, 'WebSocket channel is not open yet');

    ib.post(reg.body.inbox, {
      '@context': 'https://www.w3.org/ns/activitystreams',
      type: 'Announce',
      actor: REVIEWER,
      object: `${CSS}reviewer/n88`,
      summary: 'arrived during subscribe 500'
    });

    // Finding must land via fallback poll BEFORE subscribe recovers on attempt 3 (240+ ms away).
    let findings = [];
    for (let i = 0; i < 20 && !findings.length; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
      findings = (await call('GET', `/assets/${reg.body.id}/annotations`, 'engine')).body;
    }
    assert.equal(findings.length, 1, 'fallback poll recorded the finding while subscribe was returning 500');
    assert.equal(findings[0].body, 'arrived during subscribe 500');
    assert.equal(liveHandler, null, 'recorded before WebSocket subscription recovered');
    const history = (await call('GET', `/frames/${fr.body.frameId}/history`, 'engine')).body;
    assert.equal(history.filter((e) => e.type === 'finding.recorded').length, 1);

    // Subscribe eventually succeeds on attempt 3, stops fallback polling, and delivers new messages via WS.
    for (let i = 0; i < 80 && !liveHandler; i += 1) await new Promise((r) => setTimeout(r, 10));
    assert.ok(liveHandler, 'WebSocket subscription recovered on retry');
    assert.equal(subscribeCalls, 3);
    const listsAfterConnect = listCalls;
    await new Promise((r) => setTimeout(r, 70));
    assert.equal(listCalls, listsAfterConnect, 'fallback polling stopped once WebSocket connected');

    // Original finding was not duplicated by the post-connect sweep, and WS pushes new ones.
    assert.equal((await call('GET', `/assets/${reg.body.id}/annotations`, 'engine')).body.length, 1);
    ib.post(reg.body.inbox, {
      '@context': 'https://www.w3.org/ns/activitystreams',
      type: 'Announce',
      actor: REVIEWER,
      object: `${CSS}reviewer/n88-2`,
      summary: 'arrived after WS recovery'
    });
    liveHandler('{"type":"Add"}');
    for (let i = 0; i < 40 && findings.length < 2; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
      findings = (await call('GET', `/assets/${reg.body.id}/annotations`, 'engine')).body;
    }
    assert.equal(findings.length, 2);
    assert.equal(findings[1].body, 'arrived after WS recovery');
  } finally {
    server.close();
  }
});

test('backlog assets hitting subscribe 500 do not start fallback polls (#88)', async () => {
  const { mountInbox } = await import('../src/inbox.js');
  const state = {
    assets: { 'asset-old': { id: 'asset-old', inbox: `${CSS}author/assets/inbox/asset-old/` } },
    inboxSeen: {},
    findings: {},
    frames: {}
  };
  let listCalls = 0;
  const timers = [];
  const client = {
    async subscribe(topic) { throw new Error(`subscribing to ${topic}: 500`); },
    async list() { listCalls += 1; return []; },
    async read() { return null; }
  };
  const inbox = mountInbox(
    { d: () => state, commit: () => {}, serial: (f) => f(), now: () => '', id: (p) => p, sha256: () => '' },
    client,
    { setTimer: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimer: () => {}, fallbackPollMs: 50 }
  );
  inbox.start();
  for (let i = 0; i < 20 && !timers.length; i += 1) await new Promise((r) => setTimeout(r, 5));
  assert.equal(listCalls, 0, 'backlog asset does not run fallback sweep on subscribe 500');
  assert.equal(timers.length, 1, 'only the backoff retry timer is scheduled');
  assert.ok(timers[0].ms >= 2500 && timers[0].ms <= 5000);
  inbox.stop();
});

test('per-asset urgent fallback budget is bounded across repeated 500s; open frames keep polling (#88)', async () => {
  const { mountInbox } = await import('../src/inbox.js');
  const fresh = { id: 'asset-no-frame', podUrl: `${CSS}author/assets/nf.html`, inbox: `${CSS}author/assets/inbox/asset-no-frame/` };
  const open = { id: 'asset-in-frame', podUrl: `${CSS}author/assets/of.html`, inbox: `${CSS}author/assets/inbox/asset-in-frame/` };
  const state = {
    assets: { [fresh.id]: fresh, [open.id]: open },
    inboxSeen: {},
    findings: {},
    frames: { 'frame-open': { frameId: 'frame-open', status: 'open', documents: [{ assetId: open.id }] } }
  };
  const sweeps = { [fresh.inbox]: 0, [open.inbox]: 0 };
  let subscribeAttempts = 0;
  let nextId = 1;
  const scheduled = new Map();
  const client = {
    async link() { return true; },
    async subscribe(topic) { subscribeAttempts += 1; throw new Error(`subscribing to ${topic}: 500`); },
    async list(inbox) { sweeps[inbox] = (sweeps[inbox] || 0) + 1; return []; },
    async read() { return null; }
  };
  const inbox = mountInbox(
    { d: () => state, commit: () => {}, serial: (f) => f(), now: () => '', id: (p) => p, sha256: () => '' },
    client,
    {
      fallbackPollMs: 2000,
      fallbackUrgentPolls: 4,
      retryDelay: () => 60000,
      setTimer: (fn, ms) => { const tid = nextId++; scheduled.set(tid, { fn, ms }); return tid; },
      clearTimer: (tid) => { scheduled.delete(tid); }
    }
  );
  inbox.start();
  await inbox.link(fresh);
  const flush = () => new Promise((r) => setTimeout(r, 5));
  await flush();

  // Drive 4 subscribe failure cycles, draining all 2000 ms fallback polls between each 60000 ms retry.
  const freshPerCycle = [];
  const openPerCycle = [];
  for (let cycle = 0; cycle < 4; cycle += 1) {
    const f0 = sweeps[fresh.inbox];
    const o0 = sweeps[open.inbox];
    // Drain up to 10 poll ticks per cycle (enough to exhaust any 4-poll budget without spinning forever on open frame).
    for (let step = 0; step < 6; step += 1) {
      const polls = [...scheduled.entries()].filter(([, t]) => t.ms === 2000);
      if (!polls.length) break;
      for (const [tid, t] of polls) { scheduled.delete(tid); t.fn(); }
      await flush();
    }
    freshPerCycle.push(sweeps[fresh.inbox] - f0);
    openPerCycle.push(sweeps[open.inbox] - o0);
    // Now fire all 60000 ms subscribe retries to start the next failure cycle.
    const retries = [...scheduled.entries()].filter(([, t]) => t.ms === 60000);
    for (const [tid, t] of retries) { scheduled.delete(tid); t.fn(); }
    await flush();
  }

  // Non-open-frame asset used its per-asset budget of 4 total sweeps (1 immediate + 3 polled) once, then 0 in cycles 2-4.
  assert.equal(sweeps[fresh.inbox], 4, `non-open-frame asset sweeps bounded to 4 total across all failure cycles (got ${sweeps[fresh.inbox]}, per-cycle=${JSON.stringify(freshPerCycle)})`);
  assert.deepEqual(freshPerCycle.slice(1), [0, 0, 0], 'budget does not re-arm on subsequent 500s');
  // Open-frame asset kept polling on every cycle.
  assert.ok(openPerCycle.every((n) => n >= 6), `open-frame asset kept polling every cycle (${JSON.stringify(openPerCycle)})`);
  assert.ok(subscribeAttempts >= 8, 'multiple subscribe failure cycles ran');
  inbox.stop();
});
