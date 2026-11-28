// The egress provenance log (RealityEngine_Machines ai-governance-regime,
// GOV-SD-28): one signed record per outbound message, written by this service
// after GOV10 has decided, off the release path.
//
// The A2A/MCP boundary posts a record once it has acted on GOV10's decision: a
// marked message it released, a message it held, or a held message a person
// released. The boundary never waits on this service to release a message. The
// decision's durability before release (TO-12) belongs to the engine's own
// write-ahead record, not to this log, so a crash between release and this
// write can lose a record.
//
// Each record follows the EGRESS-PROVENANCE-LOG contract (schemaVersion
// 0.1.0, $id https://opencommons.org/schemas/reality-engine/egress-log.schema.json):
// JSON-LD under one @vocab, signed with the receipt key as `proof`, Ed25519 over
// the RFC 8785 form of the record without `proof`. It is committed to the
// hash-chained, fsynced event log before it is answered, like every change here.
//
//   POST /egress                 the boundary (service role `egress`) records a decision
//   GET  /egress?messageId=<id>  the records, all or one message's
//   GET  /egress/:id             one record
//   POST /egress/:id/verify      the signature check anyone can make offline with GET /keys
//
// Per message: one PERMITTED_MARKED or one HELD, never both; RELEASED_BY_HUMAN
// only after HELD, once, naming the person.
import { canonical } from './integrity.js';

export const NS = 'https://opencommons.org/ns/reality-engine#';
export const CONTRACT_VERSION = '0.1.0';
export const PROTOCOLS = ['A2A', 'MCP', 'ACP', 'Webhook'];
export const DECISIONS = ['PERMITTED_MARKED', 'HELD', 'RELEASED_BY_HUMAN'];
const GATE = 'GOV10_synthetic-transparency-gate';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const absoluteUri = (v) => {
  if (typeof v !== 'string') return false;
  try { return Boolean(new URL(v).protocol); } catch { return false; }
};
const count = (v) => Number.isInteger(v) && v >= 0;

export function mountEgress({ route, need, allow, d, commit, receipts, now, id, sha256 }) {
  d().egress ||= {};
  const records = () => Object.values(d().egress);
  const forMessage = (mid) => records().filter((r) => r.egressMessageId === mid);

  // Only these fields come from the caller; the service sets the rest.
  const check = (body) => {
    const allowed = ['egressMessageId', 'outboundProtocol', 'destinationEndpoint', 'syntheticProvenance', 'transparencyGate'];
    const extra = Object.keys(body).filter((k) => !allowed.includes(k));
    need(!extra.length, 400, `unexpected fields: ${extra.join(', ')} (the service sets the record's id, time, type and proof)`);
    need(typeof body.egressMessageId === 'string' && UUID.test(body.egressMessageId), 400, 'egressMessageId must be a lowercase UUID');
    need(PROTOCOLS.includes(body.outboundProtocol), 400, `outboundProtocol must be one of ${PROTOCOLS.join(', ')}`);
    need(absoluteUri(body.destinationEndpoint), 400, 'destinationEndpoint must be an absolute URI');

    const p = body.syntheticProvenance;
    need(isObj(p), 400, 'syntheticProvenance required');
    const pKeys = ['manifestPresent', 'manifestSha256', 'machineReadableNotice', 'originatingModelDigest'];
    need(Object.keys(p).every((k) => pKeys.includes(k)) && pKeys.every((k) => k in p), 400, `syntheticProvenance needs exactly ${pKeys.join(', ')}`);
    need(typeof p.manifestPresent === 'boolean', 400, 'manifestPresent must be a boolean');
    for (const k of ['manifestSha256', 'originatingModelDigest']) {
      need(p[k] === null || (typeof p[k] === 'string' && HEX64.test(p[k])), 400, `${k} must be a SHA-256 hex digest or null`);
    }
    need(p.machineReadableNotice === null || (typeof p.machineReadableNotice === 'string' && p.machineReadableNotice.length > 0), 400, 'machineReadableNotice must be a string or null');

    const g = body.transparencyGate;
    need(isObj(g), 400, 'transparencyGate required');
    const gKeys = ['decision', 'decidedAt', 'releasedBy'];
    need(Object.keys(g).every((k) => gKeys.includes(k) || k === 'machineId') && gKeys.every((k) => k in g), 400, `transparencyGate needs ${gKeys.join(', ')}`);
    need(g.machineId === undefined || g.machineId === GATE, 400, `the gate is ${GATE}`);
    need(DECISIONS.includes(g.decision), 400, `decision must be one of ${DECISIONS.join(', ')}`);
    const c = g.decidedAt;
    need(isObj(c) && typeof c.instance === 'string' && UUID.test(c.instance) && count(c.lamport) && count(c.commit) && count(c.step)
      && Object.keys(c).length === 4, 400, 'decidedAt must be the instance clock {instance, lamport, commit, step}');
    if (g.decision === 'RELEASED_BY_HUMAN') need(absoluteUri(g.releasedBy), 400, 'a released message names who released it (releasedBy, a WebID)');
    else need(g.releasedBy === null, 400, 'releasedBy is set only when a person releases a held message');
    if (g.decision === 'PERMITTED_MARKED') {
      need(p.manifestPresent === true && p.machineReadableNotice !== null, 400, 'a message permitted as marked carries its provenance manifest and notice');
    }

    // The message's history decides what may follow.
    const prior = forMessage(body.egressMessageId).map((r) => r.transparencyGate.decision);
    if (g.decision === 'RELEASED_BY_HUMAN') {
      need(prior.includes('HELD'), 409, 'only a held message can be released');
      need(!prior.includes('RELEASED_BY_HUMAN'), 409, 'the message was already released');
    } else {
      need(!prior.includes('PERMITTED_MARKED') && !prior.includes('HELD'), 409, `the message already has a ${prior.find((x) => x !== 'RELEASED_BY_HUMAN')} record`);
    }
  };

  route('POST', '/egress', ({ body, principal }) => {
    allow(principal, 'egress');
    check(body);
    const recordId = `urn:uuid:${id('egress').slice('egress-'.length)}`;
    const g = body.transparencyGate;
    const record = receipts.signDocument({
      '@context': { '@vocab': NS },
      '@id': recordId,
      '@type': 'EgressProvenanceRecord',
      schemaVersion: CONTRACT_VERSION,
      recordId,
      timestamp: now(),
      egressMessageId: body.egressMessageId,
      outboundProtocol: body.outboundProtocol,
      destinationEndpoint: body.destinationEndpoint,
      syntheticProvenance: body.syntheticProvenance,
      transparencyGate: { machineId: GATE, decision: g.decision, decidedAt: g.decidedAt, releasedBy: g.releasedBy }
    });
    d().egress[recordId] = record;
    commit({ type: 'egress.recorded', recordId, egressMessageId: record.egressMessageId, decision: g.decision,
      recordSha256: sha256(canonical(record)), by: principal.roles[0] });
    return [201, record];
  });

  route('GET', '/egress', ({ query }) => {
    const mid = query.get('messageId');
    const list = (mid ? forMessage(mid) : records()).sort((a, b) => a.timestamp.localeCompare(b.timestamp));
    return [200, list];
  });
  route('GET', '/egress/:id', ({ params }) => {
    const r = d().egress[decodeURIComponent(params.id)];
    need(r, 404, 'egress record not found');
    return [200, r];
  });
  route('POST', '/egress/:id/verify', ({ params }) => {
    const r = d().egress[decodeURIComponent(params.id)];
    need(r, 404, 'egress record not found');
    return [200, { valid: receipts.verifyDocument(r) }];
  });
}
