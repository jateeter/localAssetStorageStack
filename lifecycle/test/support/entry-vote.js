import { createSignedEntryVote } from '../../src/frame-policy.js';

export const TEST_VOTER_KEYS = Object.freeze({
  'cpp-1': '11'.repeat(32),
  'lsp-1': '22'.repeat(32),
  'scala-1': '33'.repeat(32),
  'rust-1': '44'.repeat(32),
  'go-1': '55'.repeat(32),
});

export function signedEntryVote(opts = {}) {
  return createSignedEntryVote({
    voterKeys: TEST_VOTER_KEYS,
    disposition: 'allow',
    ...opts,
  });
}
