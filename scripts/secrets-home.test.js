import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { migrateFromCheckout, readAccounts, secretsHome, serviceTokens, TOKEN_KEYS } from './lib/secrets-home.js';

const tmp = (p) => fs.mkdtempSync(path.join(os.tmpdir(), p));
const mode = (f) => fs.statSync(f).mode & 0o777;

test('the home resolves RE_SECRETS_DIR, then RE_INSTANCE_STATE_DIR, then ~/.reality-engine', () => {
  assert.equal(secretsHome({ RE_SECRETS_DIR: '/s', RE_INSTANCE_STATE_DIR: '/x' }), '/s/localAssetStorageStack');
  assert.equal(secretsHome({ RE_INSTANCE_STATE_DIR: '/x' }), '/x/secrets/localAssetStorageStack');
  assert.equal(secretsHome({}), path.join(os.homedir(), '.reality-engine', 'secrets', 'localAssetStorageStack'));
});

test('a checkout\'s secrets are copied once, verified, 0600, and never deleted', () => {
  const root = tmp('las-root-'); const home = path.join(tmp('las-home-'), 'localAssetStorageStack');
  fs.mkdirSync(path.join(root, '.secrets'));
  fs.writeFileSync(path.join(root, '.secrets', 'accounts.json'), '{"author":{"password":"p"}}');
  fs.writeFileSync(path.join(root, '.secrets', 'css-seed.json'), '[]');
  fs.writeFileSync(path.join(root, '.env'), 'ADMIN_TOKEN=a1\nREGISTRAR_TOKEN=r1\nENGINE_TOKEN=e1\nASSETS_PEOPLE=author:author\n');
  const migrated = migrateFromCheckout(root, home);
  assert.deepEqual(migrated.sort(), ['accounts.json', 'css-seed.json', 'service.env (from .env)']);
  assert.equal(mode(home), 0o700);
  assert.equal(mode(path.join(home, 'accounts.json')), 0o600);
  assert.equal(fs.readFileSync(path.join(home, 'service.env'), 'utf8'), 'ADMIN_TOKEN=a1\nREGISTRAR_TOKEN=r1\nENGINE_TOKEN=e1\n');
  // The originals stay where they were.
  assert.ok(fs.existsSync(path.join(root, '.secrets', 'accounts.json')));
  assert.match(fs.readFileSync(path.join(root, '.env'), 'utf8'), /ENGINE_TOKEN=e1/);
  // A second checkout's different copy never overwrites the home.
  const other = tmp('las-other-');
  fs.mkdirSync(path.join(other, '.secrets'));
  fs.writeFileSync(path.join(other, '.secrets', 'accounts.json'), '{"author":{"password":"DIFFERENT"}}');
  fs.writeFileSync(path.join(other, '.env'), 'ADMIN_TOKEN=a2\nREGISTRAR_TOKEN=r2\nENGINE_TOKEN=e2\n');
  assert.deepEqual(migrateFromCheckout(other, home), []);
  assert.equal(readAccounts(home).author.password, 'p');
  assert.equal(serviceTokens(home).ENGINE_TOKEN, 'e1');
});

test('service tokens are made once when the home has none, and then kept', () => {
  const home = path.join(tmp('las-home-'), 'localAssetStorageStack');
  const first = serviceTokens(home);
  for (const k of TOKEN_KEYS) assert.ok(first[k].length >= 40, k);
  assert.equal(mode(path.join(home, 'service.env')), 0o600);
  assert.deepEqual(serviceTokens(home), first);
});

test('a .env without all three tokens is not migrated as service tokens', () => {
  const root = tmp('las-root-'); const home = path.join(tmp('las-home-'), 'localAssetStorageStack');
  fs.writeFileSync(path.join(root, '.env'), 'ASSETS_PEOPLE=author:author\nENGINE_TOKEN=e\n');
  assert.deepEqual(migrateFromCheckout(root, home), []);
  assert.ok(!fs.existsSync(path.join(home, 'service.env')));
});

test('a service.env made before EGRESS_TOKEN gains it, and its other tokens are kept', () => {
  const home = path.join(tmp('las-home-'), 'localAssetStorageStack');
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  const file = path.join(home, 'service.env');
  fs.writeFileSync(file, 'ADMIN_TOKEN=a1\nREGISTRAR_TOKEN=r1\nENGINE_TOKEN=e1\n', { mode: 0o600 });
  const t = serviceTokens(home);
  assert.deepEqual([t.ADMIN_TOKEN, t.REGISTRAR_TOKEN, t.ENGINE_TOKEN], ['a1', 'r1', 'e1']);
  assert.ok(t.EGRESS_TOKEN.length >= 40);
  assert.match(fs.readFileSync(file, 'utf8'), /^ADMIN_TOKEN=a1\nREGISTRAR_TOKEN=r1\nENGINE_TOKEN=e1\nEGRESS_TOKEN=/);
  assert.equal(mode(file), 0o600);
  assert.deepEqual(serviceTokens(home), t, 'and then kept');
});

test('a service.env made before GUARDIAN_TOKEN gains it (localAssetStorageStack#77)', () => {
  const home = path.join(tmp('las-home-'), 'localAssetStorageStack');
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  const file = path.join(home, 'service.env');
  fs.writeFileSync(file, 'ADMIN_TOKEN=a1\nREGISTRAR_TOKEN=r1\nENGINE_TOKEN=e1\nEGRESS_TOKEN=g1\nSTARTER_TOKEN=s1\n', { mode: 0o600 });
  const t = serviceTokens(home);
  assert.deepEqual([t.ADMIN_TOKEN, t.EGRESS_TOKEN, t.STARTER_TOKEN], ['a1', 'g1', 's1']);
  assert.ok(t.GUARDIAN_TOKEN.length >= 40);
  assert.match(fs.readFileSync(file, 'utf8'), /\nSTARTER_TOKEN=s1\nGUARDIAN_TOKEN=/);
  assert.deepEqual(serviceTokens(home), t, 'and then kept');
});

test('a service.env made before AAUTH_POLICY_TOKEN gains it (localAssetStorageStack#82)', () => {
  const home = path.join(tmp('las-home-'), 'localAssetStorageStack');
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  const file = path.join(home, 'service.env');
  fs.writeFileSync(file, 'ADMIN_TOKEN=a1\nREGISTRAR_TOKEN=r1\nENGINE_TOKEN=e1\nEGRESS_TOKEN=g1\nSTARTER_TOKEN=s1\nGUARDIAN_TOKEN=u1\n', { mode: 0o600 });
  const t = serviceTokens(home);
  assert.deepEqual([t.ADMIN_TOKEN, t.GUARDIAN_TOKEN], ['a1', 'u1']);
  assert.ok(t.AAUTH_POLICY_TOKEN.length >= 40);
  assert.match(fs.readFileSync(file, 'utf8'), /\nGUARDIAN_TOKEN=u1\nAAUTH_POLICY_TOKEN=/);
  assert.deepEqual(serviceTokens(home), t, 'and then kept');
});

test('a service.env missing one of the original tokens is broken, not upgraded', () => {
  const home = path.join(tmp('las-home-'), 'localAssetStorageStack');
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(home, 'service.env'), 'ADMIN_TOKEN=a1\nENGINE_TOKEN=e1\n', { mode: 0o600 });
  assert.throws(() => serviceTokens(home), /lacks REGISTRAR_TOKEN/);
});

