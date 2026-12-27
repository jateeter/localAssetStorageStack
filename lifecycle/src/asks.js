// ACS asks as review items (localAssetStorageStack#77, RealityEngine_CI#1187;
// owner, 2026-12-26: design 2, the lifecycle hosts the review).
//
// When Manager's ACS Guardian decides `ask` on a call, it registers the ask here
// and holds the call. A person signed in with Solid-OIDC who holds the reviewer
// role, and is not the ask's preparer, decides it. The decision comes back as an
// `ask-decided` receipt over {askId, requestS256, decision, approver, decidedAt},
// signed with the receipt key, which the Guardian verifies offline with GET /keys.
// The Guardian admits a retried call only with an `approve` receipt whose askId
// and requestS256 match that call, once; that check is the Guardian's.
//
//   POST /asks                    the Guardian (service role `guardian`) registers an ask
//   GET  /asks?status=<status>    the asks, all or by status, for reviewers and the Guardian
//   GET  /asks/:id                one ask, with its receipt once decided
//   POST /asks/:id/decision       a signed-in reviewer decides it: {decision, reason?}
//
// The lifecycle never holds the content of the call. `requestS256` is the
// Guardian's SHA-256 of the RFC 8785 form of {hook, request, caller}, and
// `contentRef` an optional pointer to content an approver must see, kept in its
// own pod under that pod's access control.
//
// Asks are kept in the state with the rest. A pending ask is never pruned; a
// decided one goes with the history before the oldest kept run (retention.js).

export const ASK_STATUSES = ['pending', 'approved', 'denied'];
const DECISIONS = { approve: 'approved', deny: 'denied' };
// The role that decides an ask. Whether a hook's domain review rules name
// another is not decided yet (localAssetStorageStack#77).
export const ASK_REVIEW_ROLE = 'reviewer';

const ASK_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const shortText = (v, max) => typeof v === 'string' && v.length > 0 && v.length <= max;
const httpsUrl = (v) => {
  if (typeof v !== 'string') return false;
  try { return new URL(v).protocol === 'https:'; } catch { return false; }
};

export function mountAsks({ route, need, allow, self, d, commit, receipt, now }) {
  d().asks ||= {};
  const asks = () => d().asks;
  const ask = (aid) => { const a = asks()[aid]; need(a, 404, 'ask not found'); return a; };
  // Reviewers and the Guardian read asks; agents and the other services do not.
  const reader = (principal) => {
    if (principal.kind === 'person') need(principal.roles.includes(ASK_REVIEW_ROLE), 403, 'forbidden');
    else allow(principal, 'guardian');
  };
  const view = (a) => (a.receipt ? { ...a, receipt: d().receipts[a.receipt] || null } : a);

  route('POST', '/asks', ({ body, principal }) => {
    allow(principal, 'guardian');
    const fields = ['askId', 'hook', 'preparer', 'requestS256', 'reason', 'contentRef'];
    const extra = Object.keys(body).filter((k) => !fields.includes(k));
    need(!extra.length, 400, `unexpected fields: ${extra.join(', ')}`);
    need(typeof body.askId === 'string' && ASK_ID.test(body.askId), 400, 'askId must be 1-128 letters, digits, ".", "_", ":" or "-"');
    need(shortText(body.hook, 128), 400, 'hook required');
    need(shortText(body.preparer, 512), 400, 'preparer required (a WebID or an agent id)');
    need(typeof body.requestS256 === 'string' && HEX64.test(body.requestS256), 400, 'requestS256 must be a SHA-256 hex digest');
    need(body.reason === undefined || (typeof body.reason === 'string' && body.reason.length <= 2000), 400, 'reason must be a string');
    need(body.contentRef === undefined || httpsUrl(body.contentRef), 400, 'contentRef must be an https URL; the content stays in its pod');
    need(!asks()[body.askId], 409, 'ask already registered');
    const a = { askId: body.askId, hook: body.hook, preparer: body.preparer, requestS256: body.requestS256,
      reason: body.reason ?? null, contentRef: body.contentRef ?? null, status: 'pending', registeredAt: now() };
    asks()[a.askId] = a;
    commit({ type: 'ask.registered', askId: a.askId, hook: a.hook, preparer: a.preparer, requestS256: a.requestS256, by: principal.roles[0] });
    return [201, a];
  });

  route('GET', '/asks', ({ query, principal }) => {
    reader(principal);
    const status = query.get('status');
    need(status === null || ASK_STATUSES.includes(status), 400, `status must be one of ${ASK_STATUSES.join(', ')}`);
    const list = Object.values(asks()).filter((a) => !status || a.status === status)
      .sort((x, y) => x.registeredAt.localeCompare(y.registeredAt));
    return [200, list.map(view)];
  });

  route('GET', '/asks/:id', ({ params, principal }) => {
    reader(principal);
    return [200, view(ask(decodeURIComponent(params.id)))];
  });

  route('POST', '/asks/:id/decision', ({ params, body, principal }) => {
    // Only a person decides: a service token or an agent's capability never does.
    need(principal.kind === 'person', 403, 'an ask is decided by a signed-in reviewer');
    need(principal.roles.includes(ASK_REVIEW_ROLE), 403, `deciding an ask needs the ${ASK_REVIEW_ROLE} role`);
    const approver = self(principal, body.approver, 'approver');
    const a = ask(decodeURIComponent(params.id));
    need(Object.hasOwn(DECISIONS, body.decision), 400, 'decision must be approve or deny');
    need(body.reason === undefined || (typeof body.reason === 'string' && body.reason.length <= 2000), 400, 'reason must be a string');
    need(approver !== a.preparer, 403, 'the approver is the preparer');
    need(a.status === 'pending', 409, `the ask was already ${a.status}`);
    const decidedAt = now();
    const r = receipt('ask-decided', { askId: a.askId, requestS256: a.requestS256, decision: body.decision, approver, decidedAt });
    Object.assign(a, { status: DECISIONS[body.decision], decision: body.decision, approver, decidedAt,
      decisionReason: body.reason ?? null, receipt: r.id });
    commit({ type: 'ask.decided', askId: a.askId, decision: body.decision, approver, receiptId: r.id, by: approver });
    return [200, view(a)];
  });
}
