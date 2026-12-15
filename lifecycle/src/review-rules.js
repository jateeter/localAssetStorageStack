// Review rules (owner, 2026-12-14; localAssetStorageStack#8): the rules a
// domain's review follows live with the domain, in RealityEngine_Machines
// `domains/review-rules/<domain>.json`, and this service enacts them. The
// engines decide workflow transitions (D4); this service decides who may take a
// person's step, with which decision, and what an agent may be given.
//
// A frame is bound to one domain's rules when it is built: `case.domain` names
// the domain, or the domain that lists the frame's `case.delimiter` in its
// `caseDelimiters` does. The rules are pinned to the frame by their SHA-256
// (RFC 8785 form), and a pinned version is kept in the state, so a frame keeps
// the rules it was built under after the files change. A frame no domain claims
// is held to BASELINE, which is what this service enacted before the rules
// moved to the domains.

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { canonical } from './integrity.js';

// Roles that are never a person's review step: the engine side and a K-line
// frame's starter. Their rules are this service's (frames.js), not a domain's.
export const NON_REVIEW_ROLES = ['engine', 'starter'];
// What an agent's capability may ever carry. A domain can only narrow it:
// approve, record and publish are resumptions, and agents never resume.
export const AGENT_SCOPE_CEILING = ['frame:read', 'frame:return', 'pod:read', 'pod:write'];

export const BASELINE = Object.freeze({
  domain: null,
  version: 'baseline',
  caseDelimiters: [],
  personSteps: {
    reviewer: { decisions: ['approve', 'rework'], excludeIdentity: 'preparer', mayWaiveExclusion: true },
    author: { decisions: ['approve', 'rework'], excludeIdentity: 'preparer', mayWaiveExclusion: true }
  },
  dispositions: { decisions: ['accept', 'reject', 'rework', 'approve'], approverExcludes: 'none' },
  agentScopes: [...AGENT_SCOPE_CEILING]
});

const sha = (rules) => crypto.createHash('sha256').update(canonical(rules)).digest('hex');
const strings = (v) => Array.isArray(v) && v.every((s) => typeof s === 'string' && s);

// The problems with one rules document; empty when it can be enacted.
export function rulesProblems(r) {
  const p = [];
  if (!r || typeof r !== 'object' || Array.isArray(r)) return ['not an object'];
  if (typeof r.domain !== 'string' || !/^[a-z0-9][a-z0-9-]*$/.test(r.domain)) p.push('domain must be a lower-case domain name');
  if (typeof r.version !== 'string' || !r.version) p.push('version required');
  if (!strings(r.caseDelimiters)) p.push('caseDelimiters must be a list of names');
  const steps = r.personSteps;
  if (!steps || typeof steps !== 'object' || !Object.keys(steps).length) p.push('personSteps must name at least one role');
  else {
    for (const [role, s] of Object.entries(steps)) {
      if (NON_REVIEW_ROLES.includes(role)) p.push(`personSteps.${role}: ${role} is not a person's step`);
      if (!strings(s?.decisions) || !s.decisions.every((x) => ['approve', 'rework'].includes(x))) p.push(`personSteps.${role}.decisions must be drawn from approve, rework`);
      if (!['preparer', 'none'].includes(s?.excludeIdentity)) p.push(`personSteps.${role}.excludeIdentity must be preparer or none`);
      if (typeof s?.mayWaiveExclusion !== 'boolean') p.push(`personSteps.${role}.mayWaiveExclusion must be true or false`);
    }
  }
  if (!strings(r.dispositions?.decisions) || !r.dispositions.decisions.every((x) => BASELINE.dispositions.decisions.includes(x))) {
    p.push(`dispositions.decisions must be drawn from ${BASELINE.dispositions.decisions.join(', ')}`);
  }
  if (r.dispositions?.approverExcludes !== undefined && !['preparer', 'none'].includes(r.dispositions.approverExcludes)) {
    p.push('dispositions.approverExcludes must be preparer or none');
  }
  if (!strings(r.agentScopes) || !r.agentScopes.every((x) => AGENT_SCOPE_CEILING.includes(x))) {
    p.push(`agentScopes must be drawn from ${AGENT_SCOPE_CEILING.join(', ')}`);
  }
  return p;
}

// Every `<domain>.json` in DIR. A file that cannot be enacted, or two domains
// claiming one delimiter, stops the service: enacting part of a domain's rules,
// or guessing between two, is worse than not starting.
export function loadReviewRules(dir) {
  const byDomain = new Map();
  const byDelimiter = new Map();
  if (!dir) return { byDomain, byDelimiter };
  if (!fs.existsSync(dir)) throw new Error(`REVIEW_RULES_DIR ${dir} does not exist`);
  for (const file of fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort()) {
    const rules = JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8'));
    delete rules.$schema;
    const problems = rulesProblems(rules);
    if (problems.length) throw new Error(`review rules ${file}: ${problems.join('; ')}`);
    if (`${rules.domain}.json` !== file) throw new Error(`review rules ${file} name the domain ${rules.domain}`);
    for (const dl of rules.caseDelimiters) {
      if (byDelimiter.has(dl)) throw new Error(`case delimiter ${dl} is claimed by ${byDelimiter.get(dl)} and ${rules.domain}`);
      byDelimiter.set(dl, rules.domain);
    }
    byDomain.set(rules.domain, { rules, sha256: sha(rules) });
  }
  return { byDomain, byDelimiter };
}

// What a refused decision was judged under. A frame keeps the rules it was
// built under, pinned by SHA-256: a newer version of its domain's rules
// reaches only frames built after it, so a frame takes one by being rebuilt
// (owner, 2026-12-14; localAssetStorageStack#54). The refusal says so rather
// than leaving the caller to find the pinned version.
export function judgedUnder(r, builtUnder) {
  if (!r || r.domain == null) return 'under the baseline review rules';
  return `under the ${r.domain} review rules ${r.version} ${builtUnder} built under ` +
    '(a frame keeps its rules: rebuild it to take a newer version)';
}

// The enactment, over the service state `d` (its `reviewRules` holds every
// pinned version by SHA-256).
export function reviewRules({ d, loaded }) {
  d().reviewRules ||= {};
  const baselineSha = sha(BASELINE);
  const pinned = (s) => (s === baselineSha ? BASELINE : d().reviewRules[s]);
  return {
    // What a frame being built is bound to: { domain, version, sha256 }, or an
    // error message when it names a domain with no rules here.
    bind(kase) {
      const domain = kase.domain ?? loaded.byDelimiter.get(kase.delimiter) ?? null;
      if (domain === null) return { domain: null, version: BASELINE.version, sha256: baselineSha };
      const found = loaded.byDomain.get(domain);
      if (!found) return { error: `no review rules for the domain ${domain}` };
      d().reviewRules[found.sha256] = found.rules;
      return { domain, version: found.rules.version, sha256: found.sha256 };
    },
    // The rules a frame was built under; a frame from before the rules moved
    // carries none and is held to the baseline.
    of(frame) {
      return (frame?.rules && pinned(frame.rules.sha256)) || BASELINE;
    },
    // The rules for a disposition on an asset: those of the open frames that
    // hold it, else those of the frames that held it (a closed IFRS frame's
    // asset stays under the IFRS rules). Two domains disagreeing on one asset
    // is refused by the caller. `preparers` are every holding frame's preparer,
    // whom an approver is validated against.
    forAsset(assetId) {
      const holding = Object.values(d().frames || {}).filter((f) => f.documents.some((x) => x.assetId === assetId));
      const open = holding.filter((f) => f.status === 'open');
      const shas = new Set((open.length ? open : holding).filter((f) => f.rules).map((f) => f.rules.sha256));
      if (shas.size > 1) return { error: 'the asset is held by frames under different review rules' };
      const preparers = [...new Set(holding.map((f) => f.preparer).filter(Boolean))];
      return { rules: shas.size ? pinned([...shas][0]) : BASELINE, preparers };
    },
    list() {
      return [...loaded.byDomain.values()].map(({ rules, sha256 }) => ({
        domain: rules.domain, version: rules.version, sha256, caseDelimiters: rules.caseDelimiters
      }));
    },
    baselineSha
  };
}
