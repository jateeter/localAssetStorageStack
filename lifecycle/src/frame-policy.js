// Deterministic ACS frame-establishment policy gate (localAssetStorageStack#40,
// RealityEngine_CI#928, OWASP_ACS_ROADMAP.md A2/A15, RealityEngine_Manager#384).
//
// Evaluates a cryptographically signed 5-of-5 quorum OSRE vote at agentic
// execution frame establishment (POST /frames) with the exact deterministic
// decision table codified in lifecycle/policy/acs_frame_gate.rego (which serves
// as the rung-4 OPA interoperability oracle). No network calls, no wall-clock
// checks in policy evaluation; the Rego module's SHA-256 and bundle version are
// pinned in every frame's policyReferences and frame-built receipt.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REGO_MODULE_REL = 'lifecycle/policy/acs_frame_gate.rego';
export const REGO_MODULE_PATH = path.resolve(__dirname, '../policy/acs_frame_gate.rego');
export const BUNDLE_VERSION = 're-acs-frame-gate/1.0.0';
export const DEFAULT_REQUIRED_QUORUM = 5;
export const ALLOWED_DISPOSITIONS = Object.freeze(new Set(['allow', 'ask', 'deny']));
export const GENESIS_CHAIN_HASH = '0'.repeat(64);
const HEX64 = /^[0-9a-f]{64}$/i;

// Nondeterministic Rego builtins strictly forbidden by localAssetStorageStack#40.
const BANNED_REGO_BUILTINS = [
  /\bhttp\.send\b/,
  /\btime\.now_ns\b/,
  /\bopa\.runtime\b/,
  /\brand\.intn\b/,
];

/** Canonical RFC 8785 JCS serializer matching RealityEngine_Manager/src/acs/crypto.ts. */
export function jcs(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('JCS does not permit non-finite numbers');
    return Object.is(value, -0) || value === 0 ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => jcs(item)).join(',')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(String(value));
}

function keyToBuffer(raw) {
  if (Buffer.isBuffer(raw)) return raw;
  if (typeof raw === 'string' && raw.length > 0) {
    if (/^[0-9a-f]{64,}$/i.test(raw) && raw.length % 2 === 0) {
      return Buffer.from(raw, 'hex');
    }
    return Buffer.from(raw, 'utf8');
  }
  return null;
}

export function normalizeVoterKeys(voterKeys) {
  const out = new Map();
  if (!voterKeys) return out;
  const entries = voterKeys instanceof Map ? voterKeys.entries() : Object.entries(voterKeys);
  for (const [id, raw] of entries) {
    const buf = keyToBuffer(raw);
    if (typeof id === 'string' && id.length > 0 && buf && buf.length > 0) {
      out.set(id, buf);
    }
  }
  return out;
}

export function loadVoterKeys(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return new Map();
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`ACS voter keys file ${filePath} must be a JSON object mapping instanceUuid -> hex key`);
  }
  return normalizeVoterKeys(parsed);
}

/** Sign a CI#929 voter verdict over JCS({ voteId, instanceUuid, corpusDigest, contextDigest, verdict, chainHash }). */
export function signInstanceVerdict(instanceKey, payload) {
  const key = keyToBuffer(instanceKey);
  if (!key) throw new Error('instanceKey is required');
  const canonical = {
    voteId: payload.voteId,
    instanceUuid: payload.instanceUuid,
    corpusDigest: payload.corpusDigest,
    contextDigest: payload.contextDigest,
    verdict: payload.verdict,
    chainHash: payload.chainHash,
  };
  return crypto.createHmac('sha256', key).update(jcs(canonical), 'utf8').digest('hex');
}

/** Verify a CI#929 voter verdict HMAC-SHA256 signature in constant time. */
export function verifyInstanceVerdict(instanceKey, payload, signature) {
  const key = keyToBuffer(instanceKey);
  if (!key || typeof signature !== 'string' || !HEX64.test(signature)) return false;
  const expected = signInstanceVerdict(key, payload);
  const a = Buffer.from(signature.toLowerCase(), 'ascii');
  const b = Buffer.from(expected.toLowerCase(), 'ascii');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

/** Helper to construct a cryptographically signed N-of-N entryVote envelope. */
export function createSignedEntryVote({
  voterKeys,
  disposition = 'allow',
  voteId = 'vote-entry',
  corpusDigest = GENESIS_CHAIN_HASH,
  contextDigest = GENESIS_CHAIN_HASH,
  chainHash = GENESIS_CHAIN_HASH,
  requiredQuorum = DEFAULT_REQUIRED_QUORUM,
  extra = {},
} = {}) {
  const keyMap = normalizeVoterKeys(voterKeys);
  const votes = [];
  for (const [instanceUuid, key] of keyMap.entries()) {
    const unsigned = {
      voteId,
      instanceUuid,
      corpusDigest,
      contextDigest,
      verdict: disposition,
      chainHash,
    };
    votes.push({ ...unsigned, signature: signInstanceVerdict(key, unsigned) });
  }
  const bundle = PINNED_BUNDLE;
  return {
    voteId,
    corpusDigest,
    contextDigest,
    disposition,
    voterCount: votes.length,
    requiredQuorum,
    quorumAgreed: true,
    verified: true,
    policyBundleVersion: bundle.bundleVersion,
    policyDigest: bundle.policyDigest,
    votes,
    ...extra,
  };
}

export function assertDeterministicRego(source) {
  const codeOnly = source
    .split('\n')
    .map((line) => line.replace(/#.*$/, ''))
    .join('\n');
  const violations = [];
  for (const re of BANNED_REGO_BUILTINS) {
    if (re.test(codeOnly)) violations.push(re.source);
  }
  return { deterministic: violations.length === 0, violations };
}

export function loadPinnedPolicyBundle() {
  const source = fs.readFileSync(REGO_MODULE_PATH, 'utf8');
  const check = assertDeterministicRego(source);
  if (!check.deterministic) {
    throw new Error(`non-deterministic Rego builtin(s) in ${REGO_MODULE_REL}: ${check.violations.join(', ')}`);
  }
  const policyDigest = crypto.createHash('sha256').update(source, 'utf8').digest('hex');
  return Object.freeze({
    bundleVersion: BUNDLE_VERSION,
    policyDigest,
    regoModule: REGO_MODULE_REL,
    evaluator: 'acs-frame-gate/1',
  });
}

const PINNED_BUNDLE = loadPinnedPolicyBundle();

export function pinnedPolicyBundle() {
  return PINNED_BUNDLE;
}

/**
 * Cryptographically verify the voter verdict signatures inside `entryVote.votes`.
 * Never trusts caller-supplied `verified` or `quorumAgreed` booleans alone.
 */
function verifyEntryVoteSignatures(entryVote, keyMap, effectiveRequired, rawDisp) {
  const votes = Array.isArray(entryVote.votes) ? entryVote.votes : null;
  if (!votes || votes.length === 0 || keyMap.size === 0) {
    return { signaturesVerified: false, verifiedCount: 0, agreedVerdict: null };
  }

  const seen = new Set();
  const verdicts = new Set();
  let expectedVoteId = typeof entryVote.voteId === 'string' && entryVote.voteId ? entryVote.voteId : null;
  let expectedCorpus = typeof entryVote.corpusDigest === 'string' && entryVote.corpusDigest ? entryVote.corpusDigest : null;
  let expectedContext = typeof entryVote.contextDigest === 'string' && entryVote.contextDigest ? entryVote.contextDigest : null;

  for (const v of votes) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) {
      return { signaturesVerified: false, verifiedCount: seen.size, agreedVerdict: null };
    }
    const { voteId, instanceUuid, corpusDigest, contextDigest, verdict, chainHash, signature } = v;
    if (
      typeof voteId !== 'string' || !voteId ||
      typeof instanceUuid !== 'string' || !instanceUuid ||
      typeof corpusDigest !== 'string' || !corpusDigest ||
      typeof contextDigest !== 'string' || !contextDigest ||
      typeof verdict !== 'string' || !verdict ||
      typeof chainHash !== 'string' || !chainHash ||
      typeof signature !== 'string' || !HEX64.test(signature)
    ) {
      return { signaturesVerified: false, verifiedCount: seen.size, agreedVerdict: null };
    }
    if (seen.has(instanceUuid)) {
      return { signaturesVerified: false, verifiedCount: seen.size, agreedVerdict: null };
    }
    if (expectedVoteId === null) expectedVoteId = voteId;
    if (expectedCorpus === null) expectedCorpus = corpusDigest;
    if (expectedContext === null) expectedContext = contextDigest;
    if (voteId !== expectedVoteId || corpusDigest !== expectedCorpus || contextDigest !== expectedContext) {
      return { signaturesVerified: false, verifiedCount: seen.size, agreedVerdict: null };
    }
    const key = keyMap.get(instanceUuid);
    if (!key) {
      return { signaturesVerified: false, verifiedCount: seen.size, agreedVerdict: null };
    }
    if (!verifyInstanceVerdict(key, v, signature)) {
      return { signaturesVerified: false, verifiedCount: seen.size, agreedVerdict: null };
    }
    seen.add(instanceUuid);
    verdicts.add(verdict.toLowerCase());
  }

  if (verdicts.size !== 1) {
    return { signaturesVerified: false, verifiedCount: seen.size, agreedVerdict: null };
  }
  const agreedVerdict = [...verdicts][0];
  if (rawDisp && agreedVerdict !== rawDisp) {
    return { signaturesVerified: false, verifiedCount: seen.size, agreedVerdict };
  }
  const signaturesVerified = seen.size >= effectiveRequired;
  return { signaturesVerified, verifiedCount: seen.size, agreedVerdict };
}

/**
 * Evaluate the ACS frame-entry policy gate for `POST /frames`.
 *
 * Strictly fail-closed (matches `lifecycle/policy/acs_frame_gate.rego` 1:1):
 * - Missing/null `entryVote` -> deny (`missing_entry_vote`);
 * - Missing/empty `disposition` -> deny (`missing_vote_disposition`);
 * - Unknown `disposition` (not in `allow|ask|deny`) -> deny (`unknown_vote_disposition`);
 * - Quorum is ALWAYS enforced (`>= 5` distinct verified voters, default 5-of-5;
 *   any `requiredQuorum < 5` or `voterCount < required`) -> deny (`insufficient_quorum`);
 * - Voter verdict signatures are verified cryptographically by the gate itself
 *   (caller-asserted `verified`/`quorumAgreed` booleans never bypass verification)
 *   -> split, missing, or bad signatures yield deny (`split_or_unverifiable_vote`);
 * - Mismatched bundle version or SHA-256 digest -> deny;
 * - `disposition: "deny"` -> deny carrying its reason codes (`vote_denied` fallback);
 * - `disposition: "ask"` requires either a human review first step (role not
 *   `engine`/`starter`/empty) or `escalationApproved: true`.
 */
export function evaluateFrameEntryPolicy({
  entryVote = null,
  first = null,
  klineRef = null,
  voterKeys = null,
} = {}) {
  const bundle = PINNED_BUNDLE;
  const policyReferences = {
    bundleVersion: bundle.bundleVersion,
    policyDigest: bundle.policyDigest,
    regoModule: bundle.regoModule,
    evaluator: bundle.evaluator,
    klineRef: klineRef ?? entryVote?.klineRef ?? null,
  };

  if (entryVote == null) {
    return {
      allow: false,
      disposition: 'deny',
      reasonCodes: ['missing_entry_vote'],
      policyReferences,
    };
  }

  if (typeof entryVote !== 'object' || Array.isArray(entryVote)) {
    return {
      allow: false,
      disposition: 'deny',
      reasonCodes: ['split_or_unverifiable_vote'],
      policyReferences,
    };
  }

  const reasons = new Set();

  // Disposition must be explicitly present and in {allow, ask, deny}.
  const hasDisp = typeof entryVote.disposition === 'string' && entryVote.disposition.trim() !== '';
  const rawDisp = hasDisp ? entryVote.disposition.trim().toLowerCase() : '';
  if (!hasDisp) {
    reasons.add('missing_vote_disposition');
  } else if (!ALLOWED_DISPOSITIONS.has(rawDisp)) {
    reasons.add('unknown_vote_disposition');
  }

  // Quorum is ALWAYS enforced (>= DEFAULT_REQUIRED_QUORUM = 5).
  const suppliedReq = entryVote.requiredQuorum === undefined || entryVote.requiredQuorum === null
    ? DEFAULT_REQUIRED_QUORUM
    : Number(entryVote.requiredQuorum);
  const effectiveRequired = Number.isInteger(suppliedReq) && suppliedReq >= DEFAULT_REQUIRED_QUORUM
    ? suppliedReq
    : DEFAULT_REQUIRED_QUORUM;
  if (!Number.isInteger(suppliedReq) || suppliedReq < DEFAULT_REQUIRED_QUORUM) {
    reasons.add('insufficient_quorum');
  }

  const keyMap = normalizeVoterKeys(voterKeys);
  const sigCheck = verifyEntryVoteSignatures(entryVote, keyMap, effectiveRequired, rawDisp);

  const declaredVoterCount = Number(entryVote.voterCount);
  const voteArrayCount = Array.isArray(entryVote.votes) ? entryVote.votes.length : 0;
  const effectiveVoterCount = Number.isFinite(declaredVoterCount)
    ? Math.min(declaredVoterCount, voteArrayCount)
    : voteArrayCount;
  if (!Number.isFinite(effectiveVoterCount) || effectiveVoterCount < effectiveRequired) {
    reasons.add('insufficient_quorum');
  }

  // Never trust caller booleans alone: require cryptographic signature verification
  // AND fail if caller explicitly reported quorumAgreed !== true or verified !== true.
  if (
    !sigCheck.signaturesVerified ||
    entryVote.quorumAgreed === false ||
    entryVote.verified === false
  ) {
    reasons.add('split_or_unverifiable_vote');
  }

  if (typeof entryVote.policyBundleVersion === 'string' && entryVote.policyBundleVersion !== ''
      && entryVote.policyBundleVersion !== bundle.bundleVersion) {
    reasons.add('policy_bundle_version_mismatch');
  }

  if (typeof entryVote.policyDigest === 'string' && entryVote.policyDigest !== ''
      && entryVote.policyDigest !== bundle.policyDigest) {
    reasons.add('policy_digest_mismatch');
  }

  const callerReasons = Array.isArray(entryVote.reasonCodes)
    ? entryVote.reasonCodes.filter((r) => typeof r === 'string' && r.length > 0)
    : [];

  if (rawDisp === 'deny') {
    if (callerReasons.length > 0) {
      for (const r of callerReasons) reasons.add(r);
    } else {
      reasons.add('vote_denied');
    }
  } else if (rawDisp === 'ask') {
    const firstRole = typeof first?.resumableBy?.role === 'string' ? first.resumableBy.role : 'engine';
    if (!entryVote.escalationApproved && (firstRole === 'engine' || firstRole === 'starter' || firstRole === '')) {
      reasons.add('ask_requires_human_step');
    }
  }

  const reasonCodes = [...reasons].sort();
  if (reasonCodes.length > 0) {
    return {
      allow: false,
      disposition: 'deny',
      reasonCodes,
      policyReferences,
    };
  }

  return {
    allow: true,
    disposition: rawDisp === 'ask' ? 'ask' : 'allow',
    reasonCodes: [],
    policyReferences,
  };
}
