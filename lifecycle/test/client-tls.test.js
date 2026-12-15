// The service's built-in fetch and WebSocket offer the transport profile and
// the library signature list once server.js installs the profile dispatcher
// (owner, 2026-12-14; RealityEngine_CI#1059, lass#58). The server here keeps
// Node's wide defaults, so getSharedSigalgs() is exactly what the client
// offered, and a TLS 1.2-only server is refused.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { execFileSync } from 'node:child_process';
import { getGlobalDispatcher, setGlobalDispatcher } from 'undici';
import { installProfileDispatcher } from '../src/client-tls.js';
import { sigalgsOf } from '../src/library.js';

const LEGACY = {
  'ECDSA+SHA256': 'ecdsa_secp256r1_sha256', 'ECDSA+SHA384': 'ecdsa_secp384r1_sha384',
  'ECDSA+SHA512': 'ecdsa_secp521r1_sha512', 'RSA-PSS+SHA256': 'rsa_pss_rsae_sha256',
  'RSA-PSS+SHA384': 'rsa_pss_rsae_sha384', 'RSA-PSS+SHA512': 'rsa_pss_rsae_sha512',
  'RSA+SHA256': 'rsa_pkcs1_sha256', 'RSA+SHA384': 'rsa_pkcs1_sha384', 'RSA+SHA512': 'rsa_pkcs1_sha512',
  Ed25519: 'ed25519', 'Ed25519+UNDEF': 'ed25519'
};
const names = (list) => list.map((n) => LEGACY[n] ?? n).sort();

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lifecycle-client-tls-'));
const key = path.join(dir, 'key.pem');
const cert = path.join(dir, 'cert.pem');
execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1', '-nodes', '-sha384',
  '-days', '1', '-subj', '/CN=assets-css', '-addext', 'subjectAltName=IP:127.0.0.1', '-keyout', key, '-out', cert], { stdio: 'ignore' });

const before = getGlobalDispatcher();
const agent = installProfileDispatcher({ ca: fs.readFileSync(cert) });
test.after(async () => {
  setGlobalDispatcher(before);
  await agent.close();
  fs.rmSync(dir, { recursive: true, force: true });
});

async function serve(options, onUpgrade) {
  let shared = null;
  const server = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert), ...options },
    (_req, res) => { res.setHeader('content-type', 'application/json'); res.end('{"ok":true}'); });
  server.on('secureConnection', (s) => { shared = s.getSharedSigalgs(); });
  if (onUpgrade) server.on('upgrade', onUpgrade);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return {
    origin: `127.0.0.1:${server.address().port}`,
    shared: () => shared,
    close: async () => { server.closeAllConnections(); await new Promise((r) => server.close(r)); }
  };
}

test("the built-in fetch offers the library signature list alone", async () => {
  const s = await serve({});
  try {
    const r = await fetch(`https://${s.origin}/`);
    assert.deepEqual(await r.json(), { ok: true });
  } finally { await s.close(); }
  assert.deepEqual(names(s.shared()), names(sigalgsOf().split(':')));
});

test('the built-in fetch refuses a server below TLS 1.3', async () => {
  const s = await serve({ maxVersion: 'TLSv1.2' });
  try {
    await assert.rejects(fetch(`https://${s.origin}/`), (e) => e.cause?.code === 'ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION');
  } finally { await s.close(); }
});

test("the built-in WebSocket (the inbox's notification channel) offers the list too", async () => {
  let upgraded = null;
  const s = await serve({}, (req, socket) => {
    upgraded = socket;
    const accept = crypto.createHash('sha1').update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64');
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
  });
  try {
    const ws = new WebSocket(`wss://${s.origin}/`);
    await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  } finally {
    upgraded?.destroy(); // an upgraded socket is detached: closeAllConnections() misses it
    await s.close();
  }
  assert.deepEqual(names(s.shared()), names(sigalgsOf().split(':')));
});

test("the pinned undici is the major this Node bundles, so both read one global dispatcher", () => {
  const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url)));
  const major = (v) => v.split('.')[0];
  assert.equal(major(pkg.dependencies.undici), major(process.versions.undici),
    'move lifecycle/package.json undici to the major this Node bundles (process.versions.undici)');
});
