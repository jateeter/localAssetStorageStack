// Voter discovery and parity helpers for scripts/chain-regression.js
// (RealityEngine_CI#715, QUORUM_CONTRACT.md v2.0).

export const CORE_VOTERS = ['cpp', 'lsp', 'scala'];
export const KNOWN_VOTERS = ['cpp', 'lsp', 'scala', 'rust', 'go'];

/**
 * Select running voting instances from an instance registry listing.
 *
 * Under QUORUM_CONTRACT.md v2.0 (5-of-5), every running non-follower instance
 * whose runtime is a voting engine (cpp, lsp, scala, rust, go) participates.
 * Returns `{ engines, missingCore }` in canonical runtime order so outcomes
 * compare deterministically across all live voters.
 */
export function selectVoters(registry, { required = CORE_VOTERS, known = KNOWN_VOTERS } = {}) {
  const instances = Array.isArray(registry?.instances) ? registry.instances : [];
  const running = instances.filter(
    (i) => i && (i.status ?? 'running') === 'running' && i.role !== 'follower',
  );
  const byRuntime = new Map();
  for (const inst of running) {
    if (inst.runtime && !byRuntime.has(inst.runtime)) {
      byRuntime.set(inst.runtime, inst);
    }
  }
  const missingCore = required.filter((rt) => !byRuntime.has(rt));
  const engines = known.map((rt) => byRuntime.get(rt)).filter(Boolean);
  return { engines, missingCore };
}

// The rule a number is held to across instances (RealityEngine_CI#1139, owner
// 2026-12-21/22): every instance reports the same value, or the comparison
// fails. The machine registry, which annotates a disagreement in CI's stages,
// holds no value for a chain outcome, and the line says so.
export const NUMERIC_RULE = 'CI#1139: instances must agree; the machine registry annotates, never decides';

const isNumber = (v) => typeof v === 'number' && Number.isFinite(v);

function numericLeaves(value, path, out) {
  if (isNumber(value)) out.add(path);
  else if (value && typeof value === 'object' && !Array.isArray(value)) {
    for (const [k, v] of Object.entries(value)) numericLeaves(v, path ? `${path}.${k}` : k, out);
  }
  return out;
}

const at = (value, path) => path.split('.').reduce((v, k) => (v && typeof v === 'object' ? v[k] : undefined), value);

/**
 * One failure line per numeric outcome field the voters do not all report
 * alike, every voter's value on it ("nothing" for a voter that reported none).
 */
export function numericDisagreements(outcomes) {
  const entries = Object.entries(outcomes || {}).sort(([a], [b]) => a.localeCompare(b));
  const paths = new Set();
  for (const [, o] of entries) numericLeaves(o, '', paths);
  const lines = [];
  for (const path of [...paths].sort()) {
    const values = entries.map(([k, o]) => [k, at(o, path)]);
    if (values.every(([, v]) => isNumber(v)) && new Set(values.map(([, v]) => v)).size === 1) continue;
    const shown = values.map(([k, v]) => `${k}=${isNumber(v) ? v : 'nothing'}`).join(', ');
    lines.push(`${path}: instances disagree (${shown}); the machine registry holds no value for ${path} [${NUMERIC_RULE}]`);
  }
  return lines;
}

/**
 * Compare reduced per-voter chain outcomes for exact N-of-N agreement. A
 * numeric field that differs is named first, by the #1139 rule; the whole
 * outcomes follow, since non-numeric fields must agree too.
 */
export function compareOutcomes(outcomes) {
  const entries = Object.entries(outcomes || {});
  if (entries.length === 0) {
    return { agreed: false, count: 0, detail: 'no outcomes recorded', numeric: [] };
  }
  const serialized = new Set(entries.map(([, o]) => JSON.stringify(o)));
  const agreed = serialized.size === 1;
  const numeric = agreed ? [] : numericDisagreements(outcomes);
  return {
    agreed,
    count: entries.length,
    numeric,
    detail: agreed
      ? 'identical'
      : [...numeric, ...entries.map(([k, o]) => `${k}: ${JSON.stringify(o)}`)].join(' | '),
  };
}
