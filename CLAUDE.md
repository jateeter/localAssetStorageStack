# localAssetStorageStack Guidance

Last reviewed: 2026-11-09

See `/Users/johnt/workspace/GitHub/CLAUDE.md` for the integrated application
map. Update both this file and the root map when the stack's services, its
addresses, the lifecycle API or its integration with the engines change.

## Role

Local dokieli asset storage for the RealityEngine suite, in the release from
`release-v0.0.2` (RealityEngine_CI#706). Three services on the external
`reality-engine` Docker network:

Every link is **TLS 1.3** (RealityEngine_CI#668, ROADMAP phase 1): certificates from RealityEngine_CI `scripts/lib/re_pki.py`, no plaintext listener, `https` pod URLs only. lifecycle → `assets-css` has no mTLS because CSS can't verify client certificates (an owner-accepted deficiency).

**Identity** (ROADMAP phase 2): `assets-css` registration is closed, and the only accounts are seeded by `up.js` (`scripts/accounts.js`):
- the lifecycle service's own WebID;
- the people in `ASSETS_PEOPLE`.

Secrets live in the secrets home, `$RE_SECRETS_DIR/localAssetStorageStack/` (default `~/.reality-engine/secrets/localAssetStorageStack/`; `scripts/lib/secrets-home.js`): one place per machine, outside every repository and never under `runtime/`, which the lifecycle service mounts. Every checkout shares it, as every checkout shares the pod store volume (one compose project), and RealityEngine_CI's regression harness exports `RE_SECRETS_DIR` so its worktrees agree (owner, 2026-11-14). It holds the accounts and the lifecycle's service tokens (`service.env`: admin, registrar, engine, egress, starter and guardian; a token added later is appended to an existing file, never by rewriting the others). `up.js` copies a checkout's old `.secrets/` and `.env` tokens there once, verified, and never deletes them. The lifecycle API takes:
- people from Solid-OIDC DPoP tokens issued by `assets-css`, with roles from `runtime/roles.json`;
- services by tokens of at least 32 bytes;
- agents by EdDSA capability tokens, one per frame step.

`admin` implies no other role.

- `assets-css` at `https://assets-css.localhost:13443/` (fixed, D7): a Solid Community Server holding the document pods. **It is one of
  several CSS instances in the suite, each at its own address.** It is not
  PIM's, and the two are never merged. Only the image version is shared with
  PIM's (RealityEngine_CI#707).
- `assets-dokieli` at `https://assets-dokieli.localhost:13444/` (fixed, D7): the authoring and annotation UI. It is built from a pinned dokieli
  commit with Yarn 4 and dokieli's own lockfile (`dokieli/Dockerfile`).
- `lifecycle`: the document lifecycle API (`lifecycle/`). It is the **store and
  gatekeeper** for assets (decision D6):
  - it holds pinned revisions, history and receipts;
  - it owns the asset pointer that agents use;
  - pod writes go only through it (D5).

  It does not instantiate workflow machines or decide transitions.
  RealityEngine_Manager's instantiation component does that, driven through
  the ISRE and OSRE (localAssetStorageStack#8). Workflow rules live in the
  corpus (D4).

## Codebase map

- `docker-compose.yml`: the three services and their volumes.
- `scripts/up.js`: issues the certificates (needs RealityEngine_CI beside this
  repo, or `RE_PKI`), links them under `runtime/pki/`, refuses a taken fixed
  port, starts the stack and writes `runtime/registry.json`: the stack's own
  service file, not the instance registry; gitignored runtime state.
- `lifecycle/src/app.js`: routes, store and receipts.
- `lifecycle/src/identity.js`: the Solid-OIDC/DPoP verifier, the role list, service tokens, capability tokens and the service's own CSS identity. `lifecycle/src/jose.js`: JWS, thumbprints and DPoP proofs on `node:crypto` (no dependencies).
- `lifecycle/src/integrity.js`: RFC 8785 canonical JSON, Ed25519 receipts, the hash-chained fsynced event log and the pod client (ETag, SHA-256, If-Match). Integrity (ROADMAP phase 3): the service pins what the pod holds and refuses a frame, a resume or a write when it has changed (`409 pod changed since pin`, or the escape path at resume).
- `lifecycle/src/lanes.js`: the lifecycle as a PE Source (ROADMAP phase 6; GOV-R19, TD-R07). A frame's reserved lanes are cells 2–7 of the clone running its step, allocated when the clone is made and freed (zeroed) at recycle through one sensor source per engine and block (`lifecycle-<engine>-block-<k>`). Optional `factsMapping` (`PUT /frames/:id/facts`, engine/registrar only, never agents) and `responseMapping` (`PUT /frames/:id/return`) project non-lane cells (`0–1` and `8–15`) through dedicated block sensor sources (`lifecycle-facts-low-*` and `lifecycle-facts-high-*`) that likewise zero on release.
- `lifecycle/src/frames.js`: the assetID frame, its continuation log and the `/pod` proxy (ROADMAP phase 4; RealityEngine_CI `docs/CONTINUATIONS_APPROVAL_CHAIN.md` is authoritative). `lifecycle/src/engines.js`: the engine link through the instance registry (`RE_REGISTRY_URL`, lane mTLS): continuation rule 7, a template's reserved cells, and PE sources.
- `lifecycle/schemas/frame.schema.json`: the JSON Schema (draft 2020-12) of the dispatch frame, plain and K-line, as `GET /frames/:id` returns it. `test/frames.test.js` and `test/klines.test.js` end by validating every frame they built against it (`test/support/frame-schema.js`, with a dependency-free validator in `test/support/schema.js` that refuses any keyword it does not implement), so a new frame field fails the suite until the schema describes it. A K-line's close is recorded once, as `klineClosed`; `klineOutcome` is retired and accepted only on frames stored before. V0.0.5 extends the schema for ISO/IEC 42001 alignment (owner, 2026-12-31).
- `lifecycle/src/klines.js`: K-line frames (RealityEngine_CI#972, roadmap phase C1; CONTINUATIONS_APPROVAL_CHAIN "Frames started by a Perception Engine"). A PE starts a frame per K-line (`POST /klines/frames`) with the shared starter key (`STARTER_TOKEN`, an oracle) or its instance's sole-use key (`STARTER_TOKENS_FILE`, a compose secret, by instance UUID). The frame's observation document goes to the instance's own pod (`INSTANCE_PODS_FILE`, written by `up.js` from `ASSETS_INSTANCES`: one account and pod per engine instance, owner 2026-12-04), its preparer is the pod's WebID (fallback `FALLBACK_PREPARER_WEBID`), and k0 is parked for its starter with a signed `machine.ces.template` template id (rule 1 admits a dotted id only when the signature verifies). `/klines/frames/:id/firings` revises the document before the starter resumes k0; `/klines/frames/:id/close` settles the frame by the K-line's outcome (interrupted takes the escape path to the author); `/frames/:id/concurrences` records a delegate's agreement or divergence for an oracle. Sandbox-lane UUIDs (`INSTANCE_UUIDS_FILE`) start nothing.
- `lifecycle/src/inbox.js`: dokieli → lifecycle (ROADMAP phase 5).
- `lifecycle/src/review-rules.js`: the domains' review rules (owner, 2026-12-14; #8). They **live with the domain**, in RealityEngine_Machines `domains/review-rules/<domain>.json` (schema `schemas/review-rules.schema.json`), and this service **enacts** them; it never keeps its own copy. `REVIEW_RULES_DIR` is mounted read-only by `scripts/up.js` from `RE_MACHINES_DIR` or the sibling checkout. A frame is bound by its case delimiter (or `case.domain`) and pins the rules by SHA-256 for its life: a newer version reaches only frames built after it, never by re-pin (owner, 2026-12-14; #54), and a refused decision names the version it was judged under; an unclaimed frame keeps the baseline in `review-rules.js`. A domain can only narrow the ceilings here (agent scopes, decisions); `engine` and `starter` resumers stay this service's.
- `lifecycle/src/client-tls.js`: the TLS of the service's own outbound calls (lass#58). `server.js` installs an undici `Agent` as the global dispatcher, so Node's built-in fetch and WebSocket (the CSS pod, inbox and access calls, and the issuer-metadata call) offer the transport profile and the library signature list. undici is the lifecycle's **one dependency** (owner, 2026-12-15), pinned exactly in `package-lock.json` and held to the major Node bundles by `test/client-tls.test.js`; run `npm ci` before `npm test`. The modules the release's provisioning scripts import stay dependency-free.
- `lifecycle/src/library.js` and `lifecycle/library/`: the asset library (owner, 2026-12-14), versioned entries served with their SHA-256 at `GET /library`. `transport-profile/signature-algorithms` is the TLS 1.3 signature list: change it here, then the hash in RealityEngine_CI `config/transport-profile.json` and RealityEngine_LSP `+tls-signature-algorithms+`, or RealityEngine_CI `scripts/check-transport-signatures.py` fails.
  - Each asset's inbox is `<pod>/assets/inbox/<assetId>/`, linked from the document's `.meta`. The link is written before every pin, because it moves the ETag.
  - The service watches each inbox over WebSocketChannel2023 and sweeps it on subscribe.
  - Each item becomes a finding with `attribution` `claimed` or `corroborated`. A finding is never an approval.
- `lifecycle/src/access.js`: review access (owner, 2026-11-11). The resuming role reads a frame's documents only while it is parked for a person: a per-document ACL written by the service and deleted after. The lifecycle holds `acl:Control` on `assets/`.
- `dokieli/patches/`: the suite's patches to the pinned dokieli commit, applied in the image build (0001: the annotation form also reads the inbox `Link` header).
- `lifecycle/src/egress.js`: the egress provenance log (RealityEngine_Machines ai-governance-regime GOV-SD-28).
  - The A2A/MCP boundary, service role `egress` with `EGRESS_TOKEN`, posts GOV10's decision per outbound message after acting on it, off the release path.
  - The service signs each record as the EGRESS-PROVENANCE-LOG contract's `proof` (`integrity.js` `signDocument`/`verifyDocument`) and commits it to the event log.
  - It is not TO-12's write-ahead durability point; that is the engine's. A crash between release and this write can lose a record.
- `lifecycle/src/asks.js`: ACS asks as review items (#77, RealityEngine_CI#1187; owner 2026-12-26, design 2).
  - Manager's ACS Guardian, service role `guardian` with `GUARDIAN_TOKEN`, registers an ask: ids, hook, preparer and `requestS256`, never the call's content.
  - A Solid-OIDC person with the `reviewer` role who is not the preparer decides it, once. The approver comes from the sign-in token.
  - The decision is an `ask-decided` receipt over {askId, requestS256, decision, approver, decidedAt}. The Guardian verifies it offline and admits the retried call; that check is the Guardian's.
  - Pending asks are never pruned; decided ones go with retention.
- `lifecycle/src/retention.js`: retention (owner, 2026-12-22; #73). At start the lifecycle keeps the last `LIFECYCLE_HISTORY_RUNS` runs (default 2, 0 = all). A run is a start under a new `LIFECYCLE_RUN_ID`; `up.js` sets one per invocation, which recreates the container. It prunes closed and abandoned frames older than that, with what only they held, and the event log's head behind a checkpoint line (`integrity.js` `pruneLogBefore`/`verifyLog`). Open frames and assets no frame named are kept. README "Retention" has the rules.
- `lifecycle/src/metrics.js`: `GET /metrics` for RealityEngine_CI's asset-workflow dashboard (ROADMAP phase 10). Gauges are read from the frames at scrape time, and event counters start from the log, so a restart keeps them. It holds aggregates only. `server.js` writes each committed event to stdout as a JSON line for Loki.
- `scripts/grant-assets.js`: gives the lifecycle WebID Read/Write on each person's `assets/` container (run by `up.js`). `scripts/verify-receipt.js`: offline receipt verification.
- `scripts/smoke.js`, `scripts/chain-regression.js`: checks against a running universe (ROADMAP phase 11): the local-lane smoke test, and the IFRS chain on cpp, lsp and scala compared 3-of-3. RealityEngine_CI's regression `asset-workflow` stage runs both; `scripts/lib/universe.js` is what they share (env in its header).
- `scripts/accounts.js`: the seeded accounts, the CSS seed and the role list (tests: `scripts/accounts.test.js`).
- `lifecycle/test/`: `node --test`.
- `css/config.json`: CSS configuration (file storage, HTTPS server factory).
- `css/openssl-profile.cnf`: the library's signature list for `assets-css`, read through `OPENSSL_CONF`. CSS has no TLS setting for it, so OpenSSL applies it to every context Node makes (RealityEngine_CI#1062). RealityEngine_CI `scripts/check-transport-signatures.py` holds it to the library entry.
- `ROADMAP.md`: the plan that answers the gaps review
  (`docs/localAssetStorageStack Gaps.pdf`), milestones A0–A9 and decisions
  D1–D6. Read it before changing the lifecycle model, identity, storage or
  addressing.

## Key commands

```bash
nvm use                      # Node from .nvmrc, never the terminal default
cd lifecycle && npm ci && npm test  # lifecycle tests
node --test scripts/*.test.js  # account provisioning tests
cp .env.example .env         # service tokens (>= 32 bytes), optional ASSETS_PEOPLE
node scripts/up.js           # start; replaces `docker compose up -d --build`
node --dns-result-order=ipv4first scripts/smoke.js   # against a running stack (README)
```

## Pins

- Node is the suite's one minor, in `.nvmrc`, the `node:<minor>-alpine` images
  and the strict `engines` range. It is moved only by
  `RealityEngine_CI/scripts/advance-node.sh`.
- dokieli is pinned by commit, Corepack by version, and nginx by digest, in
  `dokieli/Dockerfile`. Move a pin deliberately and say why in the commit.
- The CI runner is `ubuntu-24.04`, upgraded deliberately.

## CI

`.github/workflows/ci.yml` is minimal on purpose. Verification belongs to
RealityEngine_CI, whose regression harness pins this repo, runs the lifecycle
tests and builds its images on the local lane. The contract is
`RealityEngine_CI/docs/ENGINEERING_CONTRACT.md`. Builds are controlled through
RealityEngine_CI (`docs/BUILD_CONTROL_CONTRACT.md`).

## Standing rules

The standing rules are in
`../RealityEngine_CI/docs/ENGINEERING_CONTRACT.md`, which is
authoritative. They are not listed or summarised here, so this file never
falls behind the contract. Read it before changing anything here.
