// Deterministic ACS frame-establishment policy gate (localAssetStorageStack#40,
// RealityEngine_CI#928, OWASP_ACS_ROADMAP.md A2/A15, RealityEngine_Manager#384).
//
// Evaluates a signed/quorum OSRE vote at agentic execution frame establishment
// (POST /frames) with the exact deterministic decision table codified in
// lifecycle/policy/acs_frame_gate.rego (which serves as the rung-4 OPA
// interoperability oracle). No network calls, no wall-clock checks in policy
// evaluation; the Rego module's SHA-256 and bundle version are pinned in every
// frame's policyReferences and frame-built receipt.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REGO_MODULE_REL = 'lifecycle/policy/acs_frame_gate.rego';
export const REGO_MODULE_PATH = path.resolve(__dirname, '../policy/acs_frame_gate.rego');
export const BUNDLE_VERSION = 're-acs-frame-gate/1.0.0';

// Nondeterministic Rego builtins strictly forbidden by localAssetStorageStack#40.
const BANNED_REGO_BUILTINS = [
  /\bhttp\.send\b/,
  /\btime\.now_ns\b/,
  /\bopa\.runtime\b/,
  /\brand\.intn\b/,
];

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
 * Evaluate the ACS frame-entry policy gate for `POST /frames`.
 *
 * When `entryVote` is omitted/null (legacy callers that do not pass a vote
 * envelope), frame creation proceeds and pins the active policy bundle in
 * `policyReferences`.
 *
 * When `entryVote` is provided, fail-closed semantics apply:
 * - split or unverifiable votes yield `deny` (`split_or_unverifiable_vote`,
 *   RealityEngine_Manager#384);
 * - insufficient voter quorum yields `deny` (`insufficient_quorum`);
 * - mismatched bundle version or SHA-256 digest yields `deny`;
 * - `disposition: "deny"` yields `deny` carrying its reason codes;
 * - `disposition: "ask"` requires either a human review first step (role not
 *   `engine`/`starter`) or `escalationApproved: true`.
 */
export function evaluateFrameEntryPolicy({ entryVote = null, first = null, klineRef = null } = {}) {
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
      allow: true,
      disposition: 'allow',
      reasonCodes: [],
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

  if (entryVote.quorumAgreed !== true || entryVote.verified !== true) {
    reasons.add('split_or_unverifiable_vote');
  }

  const reqQuorum = Number(entryVote.requiredQuorum ?? 0);
  const voterCount = Number(entryVote.voterCount ?? 0);
  if (Number.isFinite(reqQuorum) && reqQuorum > 0 && (!Number.isFinite(voterCount) || voterCount < reqQuorum)) {
    reasons.add('insufficient_quorum');
  }

  if (typeof entryVote.policyBundleVersion === 'string' && entryVote.policyBundleVersion !== ''
      && entryVote.policyBundleVersion !== bundle.bundleVersion) {
    reasons.add('policy_bundle_version_mismatch');
  }

  if (typeof entryVote.policyDigest === 'string' && entryVote.policyDigest !== ''
      && entryVote.policyDigest !== bundle.policyDigest) {
    reasons.add('policy_digest_mismatch');
  }

  const rawDisp = typeof entryVote.disposition === 'string' ? entryVote.disposition.toLowerCase() : 'allow';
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
  } else if (rawDisp !== 'allow') {
    reasons.add('unknown_vote_disposition');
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
