# localAssetStorageStack
A local instantiation of the [dokieli](https://dokieli.github.io/) asset management system for use within the workflows of the Reality Engine suite.

## Components
| Service | Address (the same inside and outside the containers) | Purpose |
|---|---|---|
| `assets-css` | `https://assets-css.localhost:13443/` | Solid Community Server: authenticated storage of dokieli documents (PODs) |
| `assets-dokieli` | `https://assets-dokieli.localhost:13444/` | dokieli authoring/annotation UI (static build) |
| `lifecycle` | `https://lifecycle:8443/` on the network; a loopback host port from `runtime/registry.json` | Canonical lifecycle API (documents, assetID frames and their continuations, findings, dispositions) |

**Every link is TLS 1.3** (RealityEngine_CI#668): the profile's suites, `X25519MLKEM768` key exchange, certificates from the suite's PKI (RealityEngine_CI `scripts/lib/re_pki.py`). No service has a plaintext listener: plain HTTP to any port gets no reply. The lifecycle service refuses to start without its certificate and accepts only `https` pod URLs. Two of the ports are fixed (ROADMAP D7) because a pod's URL includes its port; `up.js` fails, naming the holder, if one is taken.

lifecycle → `assets-css` is TLS 1.3 **without mTLS**, because CSS does not verify client certificates. That is a recorded, owner-accepted deficiency (RealityEngine_CI `config/transport-inventory.json`). Solid-OIDC with DPoP-bound tokens authenticates the lifecycle service instead (ROADMAP phase 2).

## Identity

Registration on `assets-css` is **closed** (ROADMAP phase 2): nobody can create an account or a pod from the web. The only accounts are the ones `up.js` seeds:
- **`lifecycle`**: the lifecycle service's own WebID. At start the service signs in with its seeded password, creates DPoP client credentials once, keeps them on its data volume (0600) and reports them on `/health` (`identity.status: ready`).
- **People**, from `ASSETS_PEOPLE` (`name:role[+role],...`, default `author:author,reviewer:reviewer`). Each gets a pod and a WebID, `https://assets-css.localhost:13443/<name>/profile/card#me`, and the roles listed. The roles are written to `runtime/roles.json`, which the lifecycle service reads at start.

Passwords are generated once, into `accounts.json` in the secrets home, `$RE_SECRETS_DIR/localAssetStorageStack/` (default `~/.reality-engine/secrets/localAssetStorageStack/`; `scripts/lib/secrets-home.js`), 0600 and outside every repository. A rerun keeps them and seeds anyone newly added to `ASSETS_PEOPLE`. Removing someone from it takes away their roles but keeps their pod. If the pod store outlives that `accounts.json`, `up.js` refuses to start: restore it`, or start over with `docker compose down -v`.

People sign in to dokieli with **Solid-OIDC** against `assets-css`: in dokieli, Sign in → Sign in with Solid → `https://assets-css.localhost:13443/`. After that, dokieli reads and writes their pod directly. CSS answers CORS only for the dokieli origin.

## Integrity

The lifecycle service pins **what the pod holds**, never what it is sent (ROADMAP phase 3):
- **Pinning.** Registering an asset or a revision makes the service read the document itself, with its own DPoP identity. It records the `ETag` and the SHA-256 of the exact bytes. A registrar may send the `hash` it expects, which must match (`409` otherwise). It may not send `content`.
- **Before a frame is built, at every resume, and before every write,** the service reads the document again. A changed `ETag` or hash refuses the frame (`409 pod changed since pin`), takes the escape path at resume, or refuses the write; pin the edit as a new revision to carry on. Writes carry `If-Match: <pinned ETag>`.
- **Access.** `up.js` gives each person an `assets/` container (`scripts/grant-assets.js`). Its ACL gives the owner Read/Write/Control and the lifecycle WebID Read/Write, on the container and everything in it. Workflow documents are kept there. The rest of a pod stays private, and the service can't pin it (`409 … cannot read`).
- **History.** Every change is appended to `/data/events.jsonl` and fsynced before it is answered. Each line is chained to the one before by SHA-256, so a rewritten past is detected; the service refuses to start on a broken log. Read an asset's history at `GET /assets/:id/history`.
- **Receipts** are Ed25519 over the RFC 8785 canonical form. The public key is at `GET /keys` (open). Verify one offline with `node scripts/verify-receipt.js receipt.json keys.json`.

## The assetID frame and its continuations

An agentic dispatch acts on a **frame** (ROADMAP phase 4; RealityEngine_CI `docs/CONTINUATIONS_APPROVAL_CHAIN.md` is authoritative). The frame's id is the assetID the engines' clone route is given. It holds:
- its `documents`, registered assets pinned by revision, SHA-256 and ETag;
- `action`, `arguments` and `return`;
- the case keys (entity, period, asset type) that name its **workflow head**;
- `upstreamRefs`;
- its **continuation log**, append-only, with `current` naming the live record.

A pointer to the frame is written beside its primary document in the pod (D10).

- **Capture** (the engine side, after a step): records the next continuation. It names an engine instance and a template, never a clone. `park: true` waits for a person, and the head goes to IN_REVIEW.
- **Resume:** one-shot.
  - It checks the generation, and the principal the continuation names. Agents never resume, and a reviewer may not be the preparer.
  - It checks the pinned documents, and that the engine instance still carries the template (`RE_REGISTRY_URL`; without it, `engineCheck: "unchecked"` is reported).
  - Any failed check takes the **escape path**: the continuation is superseded, the frame re-enters at its `onStale` target, and the head goes STALE.
  - A person's resume is a decision (`approve` or `rework`) on the exact pinned revision.
  - An engine resume returns the step's agent capability once, scoped to the frame and that continuation.
- **Staleness:** pinning a new revision of a frame document or an upstream ref takes the escape path for every open frame that depends on it.
- **Abandon** needs the case's abandon capability: the preparer, or registrar automation, and never an agent or the engine side. **Close** is termination, and the workflow head closes with the frame. Each head holds one open frame at a time.
- **Agents never write a pod directly** (D5). Through `/pod` they read their own frame's documents (`pod:read`), and write them only with `pod:write`, under `If-Match` with the pinned ETag.

Every action is a log event and an Ed25519 receipt.

## The lifecycle as a PE Source: frame lanes

The template is the existing domain machine (owner, 2026-11-09; ROADMAP phase 6). When the engine side clones it for a frame's step, the clone carries the machine's input region in its block's input quarter. The cells the machine declares **reserved** (cells 2–7) become the frame's **lanes**. The lifecycle service manages them:

- **Allocation:** `POST /frames/:id/clones`, with the engine's clone `201`, after the step's continuation is resumed. It checks four things:
  - the clone is the step's template on the step's engine, for this assetID;
  - the cells lie in the clone band;
  - the template declares them reserved (asked of the engine);
  - no live allocation holds them.

  It then writes the frame's observations into them through a sensor source on that engine's PE.
- **Deallocation:** `DELETE /frames/:id/clones/:cloneId?generation=`, after recycle, and automatically on close or abandon. The allocation lives exactly as long as the clone.
- **The lanes,** each 1 while it holds:

  | cell | observation |
  |---|---|
  | 2 | the asset is in its workflow |
  | 3 | a frame document has been re-pinned |
  | 4 | approved |
  | 5 | rework requested, until the next step resumes |
  | 6 | a step is running |
  | 7 | the head is STALE |

  They're re-pushed after every change to the frame, before the change is answered. A PE that can't be reached is recorded on the allocation and in the log; it never fails the change.
- **One source per engine and block** (`lifecycle-<engine>-block-<k>`), declared once and kept. A PE keeps a removed source's last values, so freeing lanes writes zeros instead of removing the source; the next clone in that block starts clean.
- **The engines** come from the RealityEngine instance registry (`RE_REGISTRY_URL`), over lane mTLS. Without it, allocations are recorded `unwired` and nothing is sent.

All services join the external-by-name Docker network `reality-engine`, so localAIStack / localOpenClawStack services can reach them at these stable container addresses. Create the network once if it does not already exist:

```
docker network create reality-engine
```

## dokieli → the lifecycle: asset inboxes

ROADMAP phase 5 (`lifecycle/src/inbox.js`).
- **The inbox.** Each registered asset gets an inbox container, `<pod>/assets/inbox/<assetId>/`. The document advertises it as `Link: <inbox>; rel="http://www.w3.org/ns/ldp#inbox"`, through its description resource (`.meta`), which is where dokieli looks for the inbox to send an annotation's notification to.
  - CSS drops the link when the document is replaced, and writing it changes the document's ETag.
  - So the service writes it just before every pin: at registration, at each new revision, and after a frame's own `/pod` write. The pin then holds the ETag the link left.
- **Access** (`scripts/grant-assets.js`, on `<pod>/assets/inbox/`):
  - the owner has Read, Write and Control;
  - the lifecycle has Read and Write;
  - every other seeded person has **Append** only, so they can post notifications and can't read anyone's.
- **Watching.** The service subscribes to each inbox through CSS's Solid Notifications (WebSocketChannel2023). It sweeps each inbox when it subscribes, which covers anything posted while it was down. `POST /assets/:id/inbox/sweep` sweeps one on demand.
- **Findings.** Each new item, an ActivityStreams `Announce`/`Create` as dokieli's `notifyInbox` sends it, becomes one finding on the asset. The finding is logged on every open frame that holds the asset, and recorded once.
  - The service fetches the annotation the item names, where it can read it, for its body, motivation and target.
  - **An inbox item has no authenticated sender.** CSS checks that the poster may append, not who they are, and dokieli's `actor` is the sender's own claim. So a finding's `author` is claimed, with `attribution: "claimed"`.
  - It is `"corroborated"` when the annotation lives in that author's own pod and names the same creator.
  - **Neither is ever an approval.** A reviewer's decision is a resume through the API with their Solid-OIDC token.
- **dokieli itself** (checked through its UI, 2026-11-11):
  - It writes a flattened `Announce` naming the annotation, and keeps the annotation in the annotator's own store. The service fetches the annotation from that store. `lifecycle/test/fixtures/` holds both, exactly as dokieli wrote them.
  - It needs the person's profile to name their storage (`pim:storage`) before it will set up an annotation store and post. `grant-assets.js` adds it, because CSS's static seed leaves it out.
  - Its annotation form found a document's inbox only in the document body. Our image carries `dokieli/patches/0001-annotation-inbox-from-link-header.patch`, which also reads the `Link` header (LDN discovery), so documents stay untouched (owner decision, 2026-11-11).
- **Review access** (`lifecycle/src/access.js`; owner decision, 2026-11-11):
  - While an open frame is parked for a person, every WebID with the resuming role may read its documents. The service writes each document's own ACL: owner and service full, readers Read only.
  - When nothing is parked for a person on that document, the service deletes the ACL, so the `assets/` default applies again.
  - Each change is logged as `review.access` on the asset. An ACL write leaves the document's ETag unchanged, so no pin moves.
  - `grant-assets.js` gives the lifecycle `acl:Control` on `assets/` for this.

## Run
```
cp .env.example .env   # fill in the service tokens (>= 32 bytes); optionally ASSETS_PEOPLE
node scripts/up.js
```

`node scripts/up.js` replaces `docker compose up -d --build`. It needs RealityEngine_CI checked out beside this repository, or `RE_PKI` pointing at its `scripts/lib/re_pki.py`. It:
1. issues the three services' certificates from the suite's PKI (lane `$RE_PKI_LANE`, default `native`) and links them under `runtime/pki/` (gitignored), where the services mount them read-only;
2. checks that 13443 and 13444 are free, and fails naming the holder if not;
3. provisions the seeded accounts and the role list (see Identity);
4. starts the stack and waits for every healthcheck. Each healthcheck verifies its service's certificate against the install CA.

Other compose commands (`ps`, `logs`, `exec`, `down`) work as usual. All ports are bound to `127.0.0.1`.

The script then writes `runtime/registry.json`, this stack's own service file (not the RealityEngine instance registry), with each service's `internalUrl` and `externalUrl` and the CA path. The lifecycle API serves the same file at `GET /registry`. It is runtime state and is never committed.

**Trusting the CA.** Browsers need the install CA once; that is the owner's step, and `up.js` prints the command. Tools must speak TLS 1.3: macOS's `/usr/bin/curl` (SecureTransport) cannot, so use Homebrew's curl (`/opt/homebrew/opt/curl/bin/curl --cacert …`).

## Lifecycle API

Every caller is one of three kinds of principal (ROADMAP phase 2):
- **people**: `Authorization: DPoP <token>` plus a `DPoP` proof. The token must come from `assets-css`, be DPoP-bound (`cnf.jkt`), be fresh, and have `aud` including `solid`. The proof must be for this method and URL and is accepted once. The principal is the token's WebID, with roles (`author`, `reviewer`) from the role list. A body field naming a person (`reviewer`, `author`) is refused unless it names the caller.
- **services**: `Authorization: Bearer <service token>`, each token at least 32 bytes. `registrar` registers assets, `engine` runs frames' steps (RealityEngine_Manager's instantiation component), `egress` is the A2A/MCP boundary recording GOV10's decisions, `guardian` is RealityEngine_Manager's ACS Guardian registering asks, and `admin` manages roles and nothing else.
- **agents**: `Authorization: Bearer <capability>`, an EdDSA JWT this service issues for one frame step (D8): returned once, with the engine side's resume (or by `POST /frames/:id/continuations/:k/capability` for a step a person resumed), and valid only for that frame and step. Agents have no WebID.

Routes:
- `GET /health` (open)
- `GET /registry` (open; the stack's service addresses and the lifecycle host port)
- `POST /assets` / `GET /assets[/:id]` – register a CSS POD document; pins revision, hash, case, dependencies, authority (`podUrl` must be on `CSS_ORIGIN`)
- `POST /assets/:id/revisions` – pin new revision (existing machines become stale)
- `POST|GET /assets/:id/annotations` (reviewer) – dokieli annotations as revision-specific findings, authored by the caller's WebID
- `POST /assets/:id/dispositions` (reviewer) – decisions by the caller's WebID, one per reviewer per revision. An `approve` is validated (owner, 2026-12-14): it comes from a person signed in with Solid-OIDC who holds the reviewer role, and where the domain's review rules set `dispositions.approverExcludes: preparer` (IFRS) never from the preparer of a frame that holds the asset; with no preparer on record it is refused (409). A validated approval carries a signed `approval-validated` receipt naming the approver, the excluded preparers and the rules.
- `GET|PUT /roles` (admin) – the role list; `PUT` takes `{ webId, roles }` and persists over `runtime/roles.json`
- `GET /whoami` – the caller as this service sees them
- `POST /frames` (engine, registrar) – build a frame and its first continuation `k0`; `GET /frames/:id`, `GET /frames/:id/history`, `GET /heads`
- `GET /frames?status=open` – the engine side's work list, each frame with its current continuation (RealityEngine_Manager's instantiation component reads it, and recovers from it after a restart)
- `POST /frames/:id/continuations/:k/capability` (engine) – the step capability of a continuation a person resumed (a reviewer's approve), issued once; an engine resume returns it with the resume
- `PUT /frames/:id/return` – the step's return (its agent, with the frame capability)
- `POST /frames/:id/continuations` (engine) – capture or park the next continuation
- `POST /frames/:id/continuations/:k/resume` – `{ generation, decision? }`: `resume` with `next` (and an agent capability for an engine resume), or `escape`
- `POST /frames/:id/continuations/:k/supersede` (engine), `POST /frames/:id/abandon` (the case's abandon capability), `POST /frames/:id/close` (engine; termination)
- `POST /frames/:id/continuations/:k/fail` (engine; `{reason, attempts}`): the running step's agent failed after the engine side's retries. The continuation becomes `failed` and the frame parks a re-run of the same step for its **author** (`resumableBy: {role: author, excludeIdentity: null}`), with the reason, under a signed `step-failed` receipt and a `step.failed` event. The author approves to re-run it or sends it back with rework; the frame is never left open and silent, and never loops on its own (RealityEngine_Manager#346).
- `GET|PUT /pod?url=` – an agent's only way to its frame's documents
- `POST /frames/:id/clones` (engine) – allocate the frame's lanes in the clone's reserved cells; `DELETE /frames/:id/clones/:cloneId?generation=` – free them; `GET /lanes`
- `GET /frames/:id/simulacrum?cloneId=&generation=` (engine; read-only, commits nothing) – a sandbox replica's simulacrum of the asset a clone acted on (RealityEngine_CI#935, #41): the frame, its history, its documents' asset records, the clone's lane allocations (released ones too) and each pinned document's bytes (base64), each read checked against its pin, else an `error` on that document. Format `lass-simulacrum/1`.
- `GET /assets/:id/history` – the asset's events from the append-only log
- `POST /assets/:id/inbox/sweep` (registrar, engine) – record what the asset's inbox holds now (phase 5; the notification channel does this on its own)
- `GET /keys` (open) – the receipt keys (JWKS)
- `GET /review-rules` (any caller but an agent) – the domains' review rules this service enacts: `domain`, `version`, `sha256`, `caseDelimiters` each. The rules live with the domain, in RealityEngine_Machines `domains/review-rules/<domain>.json`, mounted read-only at `REVIEW_RULES_DIR` by `scripts/up.js` (`RE_MACHINES_DIR`, else the sibling checkout; owner, 2026-12-14, #8). `POST /frames` binds a frame to the domain whose `caseDelimiters` name its `case.delimiter`, or that its optional `case.domain` names (an unknown domain is a 400), and pins `rules: { domain, version, sha256 }` on the frame and its `frame-built` receipt; the frame keeps them after the files change. So a newer version of a domain's rules reaches only frames built after it: a frame takes it by being rebuilt, never by a re-pin (owner, 2026-12-14; #54). A decision a frame's rules do not allow is refused with the domain and version it was judged under and that advice. Under them: the person steps a continuation may be parked for and their decisions, whom a step excludes by default and whether a capture may waive it (IFRS: a reviewer step never waives excluding the preparer), the disposition decisions on an asset its open frames hold, and the agent scopes. A frame no domain claims is held to the baseline, the rules this service enacted before. A rules file that cannot be enacted, or two domains claiming one delimiter, stops the service at start.
- `GET /library`, `GET /library/:group/:name` – the asset library (owner, 2026-12-14): shared assets kept within this service (`lifecycle/library/`, part of the image), each with its version and the SHA-256 of its RFC 8785 form. `transport-profile/signature-algorithms` is the TLS 1.3 signature list a RealityEngine endpoint offers; this service applies it to its own listener, RealityEngine_CI `config/transport-profile.json` names it by its SHA-256, and RealityEngine_CI `scripts/check-transport-signatures.py` holds RealityEngine_LSP's list to it.
- `GET /metrics` (open) – the workflow in aggregate, for Prometheus (ROADMAP phase 10). It carries frames, continuations and heads by status, parked continuations and the oldest one's age by resumer role and next template, reviews pending, and events committed by type. No frame, asset or person is a label.
- `GET /receipts/:id`, `POST /receipts/:id/verify` – the same check `scripts/verify-receipt.js` makes offline
- `POST /egress` (egress): the egress provenance log (ai-governance-regime GOV-SD-28).
  - The boundary posts one record per decision after acting on GOV10's decision, off the release path: it never waits on this call to release a message.
  - The body is `egressMessageId`, `outboundProtocol` (A2A, MCP, ACP, Webhook), `destinationEndpoint`, `syntheticProvenance`, and `transparencyGate { decision, decidedAt, releasedBy }`. The decision is `PERMITTED_MARKED`, `HELD` or `RELEASED_BY_HUMAN`; `decidedAt` is the instance clock.
  - The service sets the record's id, time, type and `proof`. The proof is Ed25519 over the RFC 8785 form without `proof`, with the receipt key at `/keys`.
  - Each record is committed to the event log (`egress.recorded`) before the call is answered. It follows the EGRESS-PROVENANCE-LOG contract 0.1.0 (RealityEngine_Machines `schemas/egress-log.schema.json`).
  - Per message: one permit or one hold, and a release only after a hold, once.
- `GET /egress[?messageId=]`, `GET /egress/:id`, `POST /egress/:id/verify`: read the records and check a record's signature.
- `POST /asks` (guardian): register an ACS ask for review (#77, RealityEngine_CI#1187).
  - The body is `askId`, `hook`, `preparer` (a WebID or an agent id), `requestS256` (the SHA-256 of the RFC 8785 form of {hook, request, caller}), and optionally `reason` and `contentRef` (an https pointer to content in its pod). The call's content is never sent.
  - An `askId` registers once (409).
- `GET /asks[?status=pending|approved|denied]`, `GET /asks/:id` (guardian, or a person with the `reviewer` role): the asks, each decided one with its receipt.
- `POST /asks/:id/decision` (a Solid-OIDC person with the `reviewer` role): `{decision: approve|deny, reason?}`.
  - The approver is taken from the sign-in token; a body naming one is 403, and so is the preparer. A service token or an agent capability is 403. A second decision is 409.
  - The answer carries an `ask-decided` receipt over {askId, requestS256, decision, approver, decidedAt}, verifiable offline with `GET /keys`. The Guardian admits the retried call only with an `approve` receipt whose askId and requestS256 match it.

Every event the service commits is also written to stdout as one JSON line (`"kind": "lifecycle.event"`, the line as the log holds it), unless `LIFECYCLE_EVENT_LINES=off`.

**Retention** (#73). At start the lifecycle keeps a history of the last `LIFECYCLE_HISTORY_RUNS` runs (default `2`; `0` keeps everything) and prunes the rest from `state.json` and `events.jsonl`. A run is one start under one `LIFECYCLE_RUN_ID`. `scripts/up.js` sets a new one on every invocation, so each universe start is a run, while a restart under the same id stays in its run. The unit is runs (owner, 2026-12-22), and the default matches RealityEngine_CI's regression, which keeps 2 run histories (`--keep-runs`, `REGRESSION_KEEP_RUNS`).
- **What goes:** closed and abandoned frames that ended before the oldest kept run, and what only they held (heads, released lanes, K-line mappings, receipts, and the assets their documents name when no kept frame names them, with those assets' findings and dispositions).
- **What stays:**
  - Open frames, however old.
  - Assets that no frame has ever named.
  - `/keys`, so a receipt someone holds still verifies offline. `GET /receipts/:id` answers 404 once a receipt is pruned.
- **The event log** keeps the lines from the cutoff on, or from the oldest open frame's start when that is earlier. Its first line becomes a checkpoint (`{"checkpoint": {"seq", "hash", "prunedAt"}}`) that verification chains from. `GET /metrics` event counters then count only the kept history. RealityEngine_CI's Promtail picks up this stack's containers by their `org.realityengine.stack=localassetstoragestack` label and sends the lines to Loki, where its `asset-workflow` Grafana dashboard follows each asset through the workflow (ROADMAP phase 10).

OpenClaw agents (ROADMAP phase 8) and dokieli notifications (phase 5) are pending.

Known gaps and the plan to close them: [ROADMAP.md](ROADMAP.md), from the review in `docs/localAssetStorageStack Gaps.pdf`.

## Checks against a running universe

Both run against a stack this repo started (`node scripts/up.js`, or RealityEngine_CI's `startUniverse.sh --assets`). Run them with `node --dns-result-order=ipv4first` and `NODE_EXTRA_CA_CERTS` set to the lane CA. Each takes an optional report path.

- **`scripts/smoke.js`** checks four things:
  - every seeded pod and WebID is served, and registration is closed;
  - a pin read back from CSS (the lifecycle's ETag is CSS's);
  - a receipt verifies offline with `/keys` alone;
  - pod URL, WebID and the lifecycle's asset are the same after a restart.
- **`scripts/chain-regression.js`** runs the IFRS approval chain on every voting engine, with Manager running each step. It needs `RE_REGISTRY_URL`, `MANAGER_URL` and `RE_HARNESS_TLS_CA/CERT/KEY`.
  - IFRS_Sec01_GeneralPurposeFS_Verifier parks IFRS_Sec03_Compliance_Assertion_Arbiter for review, holding no block.
  - The preparer can't approve; the reviewer approves; a replay is refused.
  - The arbiter step terminates and closes the head.
  - A stale upstream takes the escape path.
  - `clone.maxActive + 1` shows the pool limit, and the pool is as it was after recycling.

  The three engines' outcomes must be identical (RealityEngine_CI#715). RealityEngine_CI's regression `asset-workflow` stage runs both.

## AAuth Resource-Managed Mode & Runtime Policy (`AAUTH-11`/`12`)

- **Resource-managed `AAuth-Access`:** The lifecycle verifies RFC 9421 + `Signature-Key` (`jwt`) agent calls and issues key-bound `aa-access+jwt` session tokens via `AAuth-Access` bound to the agent's verified `cnf.jwk`, frame, continuation, and scopes. `server.js` persists the Ed25519 signing key at `${DATA_DIR}/aauth-access-key.pem` (`0600`); when `aauthResource()` is invoked directly without `accessKeyFile` (e.g., in unit tests), the signing key is ephemeral in memory and issued access tokens do not survive restart.
- **Legacy Bearer step capability (D5):** `AAUTH_ALLOW_LEGACY_BEARER_CAPABILITY` defaults to `false`. During Phase C migration, CI opts in explicitly (`RealityEngine_CI#1245`) until callers finish migrating and `RealityEngine_CI#1212` removes the flag before `v0.0.4` cut.
- **Runtime verification policy (§5.5):** Manager pushes `{ signatureWindowSeconds, requireNonce, requireAlg }` to `GET`/`PUT /aauth/verification-policy` using the narrow `aauth-policy` service role (`AAUTH_POLICY_TOKEN` in `service.env`, generated by `scripts/lib/secrets-home.js`).

## Test
`cd lifecycle && npm ci && npm test` and `node --test scripts/*.test.js` (CI also validates compose and smoke-tests the container).
