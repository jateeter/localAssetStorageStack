import fs from 'node:fs';
import { createAauthEnrollServer, createApp, Store } from './app.js';
import { MIN_SERVICE_TOKEN, capabilityIssuer, serviceIdentity, solidOidcVerifier } from './identity.js';
import { agentProvider } from './aauth-provider.js';
import { aauthResource } from './aauth-resource.js';
import { IntegrityError, eventLog, podClient, receiptSigner } from './integrity.js';
import { engineLink } from './engines.js';
import { inboxClient } from './inbox.js';
import { accessClient } from './access.js';
import { loadReviewRules } from './review-rules.js';
import { loadVoterKeys } from './frame-policy.js';
import { installProfileDispatcher } from './client-tls.js';
import { applyRetention, historyRuns } from './retention.js';

// Every fetch and WebSocket this process opens offers the transport profile and
// the library signature list (lass#58), before any of them is made.
installProfileDispatcher();

const fail = (message) => { console.error(message); process.exit(1); };

// Service tokens are for services only (ROADMAP phase 2): admin manages roles,
// registrar registers assets, engine runs frames' steps, egress (the A2A/MCP
// boundary) records GOV10's decisions, guardian (Manager's ACS Guardian)
// registers asks for review. People sign in with
// Solid-OIDC; agents carry capability tokens.
const readTokenFile = (file) => (file && fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim() : '');
const tokens = {
  admin: process.env.ADMIN_TOKEN,
  registrar: process.env.REGISTRAR_TOKEN,
  engine: process.env.ENGINE_TOKEN,
  egress: process.env.EGRESS_TOKEN,
  // Manager's ACS Guardian registers asks for review (asks.js, #77).
  guardian: process.env.GUARDIAN_TOKEN,
  // The shared starter key: an oracle PE starting K-line frames (RealityEngine_CI#972).
  starter: process.env.STARTER_TOKEN,
  // Manager's narrow Settings › AAuth verification role (AAUTH_PROFILE §5.5).
  'aauth-policy': readTokenFile(process.env.AAUTH_POLICY_TOKEN_FILE) || process.env.AAUTH_POLICY_TOKEN
};
if (!Object.values(tokens).some(Boolean) || Object.values(tokens).some((t) => t && Buffer.byteLength(t) < MIN_SERVICE_TOKEN)) {
  fail(`Configure ADMIN_TOKEN, REGISTRAR_TOKEN and ENGINE_TOKEN (at least ${MIN_SERVICE_TOKEN} bytes each)`);
}
for (const retired of ['AGENT_TOKEN', 'REVIEWER_TOKEN']) {
  if (process.env[retired]) console.warn(`${retired} is ignored: reviewers sign in with Solid-OIDC and agents carry capability tokens`);
}
if (process.env.RECEIPT_SECRET) console.warn('RECEIPT_SECRET is ignored: receipts are Ed25519, with the public key at /keys');
// Every link is TLS 1.3 (RealityEngine_CI#668). The service never serves
// plaintext: without its certificate it refuses to start.
const keyFile = process.env.TLS_KEY_FILE;
const certFile = process.env.TLS_CERT_FILE;
if (!keyFile || !certFile) fail('Set TLS_KEY_FILE and TLS_CERT_FILE (issued by RealityEngine_CI scripts/lib/re_pki.py)');

const cssOrigin = process.env.CSS_ORIGIN || '';
if (!cssOrigin) fail('Set CSS_ORIGIN (assets-css), the only issuer people sign in with');
const dataDir = process.env.DATA_DIR || '/data';

// The service's own account on assets-css: seeded by CSS at start, its password
// a compose secret (scripts/up.js).
const accountFile = process.env.SERVICE_ACCOUNT_FILE || '/run/secrets/lifecycle-account';
if (!fs.existsSync(accountFile)) fail(`The service account file ${accountFile} is missing (scripts/up.js writes it)`);
const identity = serviceIdentity({
  cssBase: cssOrigin,
  account: JSON.parse(fs.readFileSync(accountFile, 'utf8')),
  credentialsFile: `${dataDir}/css-client-credentials.json`
});
let identityState = { status: 'provisioning' };

// K-line frames (RealityEngine_CI#972): each instance's sole-use starter key,
// its pod and WebID, the preparer fallback, and the sandbox-lane instances.
const readJson = (file, fallback) => {
  if (!file) return fallback;
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
};
const instanceTable = readJson(process.env.INSTANCE_UUIDS_FILE, {});
const klines = {
  starterTokens: readJson(process.env.STARTER_TOKENS_FILE, {}),
  instancePods: readJson(process.env.INSTANCE_PODS_FILE, {}),
  fallbackWebId: process.env.FALLBACK_PREPARER_WEBID || '',
  // The ACS DEFER cap on a governed step's deadline (C3), in ms; default one day.
  deferMaxMs: Number(process.env.DEFER_MAX_MS) || undefined,
  sandboxInstances: Object.entries(instanceTable.instances || {})
    .filter(([key]) => key.startsWith('sandbox/')).map(([, uuid]) => uuid)
};

// The domains' review rules (RealityEngine_Machines domains/review-rules/,
// mounted by scripts/up.js). A file that cannot be enacted stops the service.
let reviewRulesLoaded;
try { reviewRulesLoaded = loadReviewRules(process.env.REVIEW_RULES_DIR || ''); } catch (e) { fail(e.message); }
console.log(`review rules: ${[...reviewRulesLoaded.byDomain.keys()].join(', ') || 'none (every frame is held to the baseline)'}`);
// Retention (#73): this start is a run; history before the last
// LIFECYCLE_HISTORY_RUNS runs (default 2, 0 keeps everything) is pruned from the
// state and the event log before either is in use. A bad value stops the service.
const store = new Store(process.env.DATA_FILE || `${dataDir}/state.json`);
const logFile = `${dataDir}/events.jsonl`;
let retention;
try {
  retention = applyRetention({ store, logFile, keep: historyRuns(process.env.LIFECYCLE_HISTORY_RUNS), runId: process.env.LIFECYCLE_RUN_ID || '' });
} catch (e) { fail(e.message); }
console.log(`retention: keep ${retention.keep || 'all'} run(s), ${retention.runs} recorded; ` +
  (retention.cutoff ? `pruned before ${retention.logCutoff}: ${JSON.stringify(retention.state)}, ${retention.log.removed} event line(s)` : 'nothing pruned'));
let voterKeys;
try { voterKeys = loadVoterKeys(process.env.ACS_VOTER_KEYS_FILE || ''); } catch (e) { fail(e.message); }
const caFile = process.env.NODE_EXTRA_CA_CERTS || '';
const tlsKey = fs.readFileSync(keyFile);
const tlsCert = fs.readFileSync(certFile);
const tlsCa = caFile && fs.existsSync(caFile) ? fs.readFileSync(caFile) : null;
const aauthEnrollPort = Number(process.env.AAUTH_ENROLL_PORT || 8444);
const aauthEnrollActive = Boolean(tlsCa && aauthEnrollPort > 0);
const aauth = agentProvider({
  issuer: process.env.AAUTH_PROVIDER_ISSUER || '',
  // Advertise token_endpoint only when the strict-mTLS enrollment listener actually starts.
  tokenEndpoint: aauthEnrollActive ? (process.env.AAUTH_TOKEN_ENDPOINT || '') : '',
  agentDomain: process.env.AAUTH_PROVIDER_DOMAIN || process.env.RE_AAUTH_PROVIDER_DOMAIN || 'agents.realityengine.local',
  enrollMapFile: process.env.AAUTH_ENROLL_MAP_FILE || '',
  keyFile: `${dataDir}/aauth-provider-keys.json`
});
const log = eventLog({ file: logFile });
const eventOut = process.env.LIFECYCLE_EVENT_LINES === 'off' ? null
  : (line) => process.stdout.write(`${JSON.stringify({ kind: 'lifecycle.event', ...line })}\n`);
const server = createApp({
  reviewRulesLoaded,
  voterKeys,
  tokens,
  klines,
  store,
  podOrigin: cssOrigin,
  registryFile: process.env.REGISTRY_FILE || '',
  tls: { key: tlsKey, cert: tlsCert },
  verifyPerson: solidOidcVerifier({ issuers: [`${cssOrigin}/`] }),
  rolesFile: process.env.ROLES_FILE || '',
  capabilities: capabilityIssuer({ keyFile: `${dataDir}/capability-key.pem` }),
  aauth,
  aauthRes: aauthResource({ aauthProvider: aauth, accessKeyFile: `${dataDir}/aauth-access-key.pem` }),
  identityStatus: () => identityState,
  // Pod reads and writes go through the service's own DPoP identity; until it
  // is provisioned, they answer 503 rather than fail opaquely.
  // Each asset's inbox and its notification channel, as the service (ROADMAP
  // phase 5); like pod reads, it waits for the service identity.
  inbox: inboxClient({
    fetchImpl: (url, init) => {
      if (identityState.status !== 'ready') throw new IntegrityError(503, 'the service identity is not ready');
      return identity.fetch(url, init);
    }
  }),
  // Review access: the reviewers' read on a parked frame's documents (ROADMAP
  // phase 5), written as the service.
  access: accessClient({
    fetchImpl: (url, init) => {
      if (identityState.status !== 'ready') throw new IntegrityError(503, 'the service identity is not ready');
      return identity.fetch(url, init);
    }
  }),
  serviceWebId: () => identity.webId,
  pod: podClient({
    fetchImpl: (url, init) => {
      if (identityState.status !== 'ready') throw new IntegrityError(503, 'the service identity is not ready');
      return identity.fetch(url, init);
    }
  }),
  receipts: receiptSigner({ keyFile: `${dataDir}/receipt-key.pem` }),
  log,
  // Each event line on stdout too, for Loki (ROADMAP phase 10): RealityEngine_CI's
  // Promtail reads this container's log. LIFECYCLE_EVENT_LINES=off keeps them out.
  eventOut,
  // The engines, through the RealityEngine instance registry when one is
  // configured (ROADMAP phase 11 supplies it): continuation rule 7 and frame
  // lanes (phase 6). Unconfigured, rule 7 answers 'unchecked' and lanes are
  // recorded 'unwired'.
  link: engineLink({
    registryUrl: process.env.RE_REGISTRY_URL || '',
    keyFile, certFile, caFile: process.env.NODE_EXTRA_CA_CERTS || ''
  })
});
server.listen(Number(process.env.PORT || 8443), '0.0.0.0');

// Strict-mTLS AAuth enrollment listener (AAUTH-07/08): requires a lane CA
// client certificate at the TLS 1.3 handshake layer.
if (aauthEnrollActive) {
  const enrollServer = createAauthEnrollServer({
    aauth,
    tls: { key: tlsKey, cert: tlsCert, ca: tlsCa },
    log,
    eventOut
  });
  enrollServer.listen(aauthEnrollPort, '0.0.0.0');
}

// Provision the service identity, retrying while assets-css comes up. /health
// reports it; phase 3's pod reads need it.
for (let attempt = 1; ; attempt += 1) {
  try {
    await identity.provision();
    identityState = { status: 'ready', webId: identity.webId };
    console.log(`lifecycle: service identity ${identity.webId}`);
    server.inboxes?.start();
    server.reviews?.reconcile().catch((e) => console.error(`review access: ${e.message}`));
    break;
  } catch (e) {
    identityState = { status: 'error', error: e.message };
    if (attempt === 1 || attempt % 10 === 0) console.error(`lifecycle: service identity: ${e.message}`);
    await new Promise((r) => setTimeout(r, Math.min(30_000, 1000 * attempt)));
  }
}
