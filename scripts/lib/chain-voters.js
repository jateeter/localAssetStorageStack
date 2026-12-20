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

/**
 * Compare reduced per-voter chain outcomes for exact N-of-N agreement.
 */
export function compareOutcomes(outcomes) {
  const entries = Object.entries(outcomes || {});
  if (entries.length === 0) {
    return { agreed: false, count: 0, detail: 'no outcomes recorded' };
  }
  const serialized = new Set(entries.map(([, o]) => JSON.stringify(o)));
  const agreed = serialized.size === 1;
  return {
    agreed,
    count: entries.length,
    detail: agreed
      ? 'identical'
      : entries.map(([k, o]) => `${k}: ${JSON.stringify(o)}`).join(' | '),
  };
}
