// The TLS the service's own outbound calls speak (owner, 2026-12-14;
// RealityEngine_CI#1059, lass#58): the pod, inbox and access calls to the
// Solid Community Server, the issuer-metadata call and the inbox's
// notification WebSocket all go through Node's built-in fetch and WebSocket,
// whose TLS is undici's. They take TLS options only through an undici Agent
// installed as the global dispatcher, and Node does not export that class: so
// undici is this service's one dependency. It is pinned to the version Node
// 26.15 bundles (8.14.1), and test/client-tls.test.js holds it to the same
// major, so both read one global dispatcher slot.
//
// Only server.js installs it. The modules the release's provisioning scripts
// import (identity.js, jose.js, ...) stay dependency-free; there, Node's
// defaults remain (RealityEngine_CI release/init/reinit.py assets_files).
import { Agent, setGlobalDispatcher } from 'undici';
import { TLS_PROFILE } from './app.js';
import { sigalgsOf } from './library.js';

export const clientTlsOptions = () => ({ ...TLS_PROFILE, sigalgs: sigalgsOf() });

// `extra` is for tests (a throwaway CA); the service trusts the install CA
// through NODE_EXTRA_CA_CERTS, which Node adds to every context.
export function profileDispatcher(extra = {}) {
  return new Agent({ connect: { ...clientTlsOptions(), ...extra } });
}

export function installProfileDispatcher(extra = {}) {
  const agent = profileDispatcher(extra);
  setGlobalDispatcher(agent);
  return agent;
}
