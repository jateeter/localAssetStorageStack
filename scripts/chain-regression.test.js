import test from 'node:test';
import assert from 'node:assert/strict';
import { compareOutcomes, selectVoters } from './lib/chain-voters.js';

test('selectVoters picks all five voters in canonical order and excludes followers', () => {
  const registry = {
    instances: [
      { id: 'go-1', runtime: 'go', status: 'running' },
      { id: 'ts-1', runtime: 'ts', status: 'running', role: 'follower' },
      { id: 'scala-1', runtime: 'scala', status: 'running' },
      { id: 'rust-1', runtime: 'rust', status: 'running' },
      { id: 'cpp-1', runtime: 'cpp', status: 'running' },
      { id: 'lsp-1', runtime: 'lsp', status: 'running' },
      { id: 'rust-follower', runtime: 'rust', status: 'running', role: 'follower' },
    ],
  };
  const { engines, missingCore } = selectVoters(registry);
  assert.deepEqual(missingCore, []);
  assert.deepEqual(
    engines.map((e) => e.id),
    ['cpp-1', 'lsp-1', 'scala-1', 'rust-1', 'go-1'],
  );
});

test('selectVoters reports missing core voters when cpp/lsp/scala is absent', () => {
  const registry = {
    instances: [
      { id: 'cpp-1', runtime: 'cpp', status: 'running' },
      { id: 'lsp-1', runtime: 'lsp', status: 'stopped' },
      { id: 'scala-1', runtime: 'scala', status: 'running' },
    ],
  };
  const { engines, missingCore } = selectVoters(registry);
  assert.deepEqual(missingCore, ['lsp']);
  assert.deepEqual(engines.map((e) => e.id), ['cpp-1', 'scala-1']);
});

test('compareOutcomes detects N-of-N agreement and divergence', () => {
  const sample = { parked: { head: 'IN_REVIEW' }, pool: { statuses: [201, 201, 409], asBefore: true } };
  const ok = compareOutcomes({ 'cpp-1': sample, 'lsp-1': sample, 'scala-1': sample, 'rust-1': sample, 'go-1': sample });
  assert.equal(ok.agreed, true);
  assert.equal(ok.count, 5);
  assert.equal(ok.detail, 'identical');

  const bad = compareOutcomes({
    'cpp-1': sample,
    'go-1': { ...sample, pool: { statuses: [201, 201, 201], asBefore: true } },
  });
  assert.equal(bad.agreed, false);
  assert.equal(bad.count, 2);
  assert.match(bad.detail, /go-1/);
});

test('numeric outcome fields are held to agreement by the #1139 rule', () => {
  const sample = { blocksWhileParked: 0, blocksAfterClose: 0, parked: { head: 'IN_REVIEW' } };
  const ok = compareOutcomes({ 'cpp-1': sample, 'lsp-1': sample });
  assert.deepEqual(ok.numeric, []);

  const bad = compareOutcomes({
    'cpp-1': sample,
    'lsp-1': { ...sample, blocksAfterClose: 2 },
    'go-1': { parked: { head: 'IN_REVIEW' }, blocksWhileParked: 0 },
  });
  assert.equal(bad.agreed, false);
  assert.deepEqual(bad.numeric, [
    'blocksAfterClose: instances disagree (cpp-1=0, go-1=nothing, lsp-1=2); the machine registry holds no value '
      + 'for blocksAfterClose [CI#1139: instances must agree; the machine registry annotates, never decides]',
  ]);
  assert.match(bad.detail, /^blocksAfterClose: instances disagree/);
});
