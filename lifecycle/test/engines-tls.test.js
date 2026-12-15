// The lifecycle's calls to the engines offer the library's signature list
// (owner, 2026-12-14; RealityEngine_CI#1059). The server side's
// getSharedSigalgs() is what the client offered that the server accepts; the
// server here keeps Node's wide default, so it is exactly the client's list.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import { requestJson } from '../src/engines.js';
import { sigalgsOf } from '../src/library.js';

const LEGACY = {
  'ECDSA+SHA256': 'ecdsa_secp256r1_sha256', 'ECDSA+SHA384': 'ecdsa_secp384r1_sha384',
  'ECDSA+SHA512': 'ecdsa_secp521r1_sha512', 'RSA-PSS+SHA256': 'rsa_pss_rsae_sha256',
  'RSA-PSS+SHA384': 'rsa_pss_rsae_sha384', 'RSA-PSS+SHA512': 'rsa_pss_rsae_sha512',
  'RSA+SHA256': 'rsa_pkcs1_sha256', 'RSA+SHA384': 'rsa_pkcs1_sha384', 'RSA+SHA512': 'rsa_pkcs1_sha512',
  Ed25519: 'ed25519', 'Ed25519+UNDEF': 'ed25519'
};
const names = (list) => list.map((n) => LEGACY[n] ?? n).sort();

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lifecycle-engines-tls-'));
const key = path.join(dir, 'key.pem');
const cert = path.join(dir, 'cert.pem');
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes', '-sha384',
  '-days', '1', '-subj', '/CN=engine', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], { stdio: 'ignore' });
test.after(() => fs.rmSync(dir, { recursive: true, force: true }));

test('a call to an engine offers the library signature list alone', async () => {
  let shared = [];
  const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert), minVersion: 'TLSv1.3' },
    (_req, res) => { res.setHeader('content-type', 'application/json'); res.end('{"instances":[]}'); });
  server.on('secureConnection', (s) => { shared = s.getSharedSigalgs(); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const body = await requestJson('GET', `https://127.0.0.1:${server.address().port}/re-registry.json`, { ca: fs.readFileSync(cert) });
    assert.deepEqual(body, { instances: [] });
  } finally {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
  }
  assert.deepEqual(names(shared), names(sigalgsOf().split(':')));
});
