# gjc-remote

Discord-controlled remote GJC sessions.

> **Current source: SDK 0.20.0 candidate — scoped Windows qualification passed.**
> `feat/sdk-0.20.0-upgrade` coordinates official unpatched 0.20.0 dependencies,
> lockfile, native SDK contract and Docker pins; official package SRI and all six
> source-byte comparisons passed. Config schema 2 and transcript 5 markers remain
> unchanged. Official per-workDir profile activation and structured SDK gate
> options resolve the initial Ask/planner failures without changing scalar wire
> choices. Windows Node 26.12.1 `npm test`: **3120 total, 3108 pass, 0 fail, 12 skip**;
> Bun 1.4.4 daemon: **1186 pass, 0 fail, 2 skip**. Canonical imports, all SDK
> contract cells and isolation in both creation orders passed; three independent
> reviews APPROVE after diagnostics fixes. See the
> [candidate ledger](docs/daemon-workspace-verification.md#sdk-0200-candidate--qualification-scope).
> One explicitly authorized same-profile A→B→A provider smoke passed (three
> `SMOKE_OK` prompts, exit 0); its grant is **CONSUMED**, not reusable. All future
> provider calls require a fresh grant. This is basic same-profile proof, not
> divergent real-profile/tenant isolation, provider-backed active controls or a
> #247/#7412 fix; #231/#247 remain open and #7412 unresolved.
> These SDK results do not change the signed rc.15 runtimes: service bot Node 26.7.0, daemon/producer Bun 1.4.2;
> 15 held native Bun failures and two held snapshots remain separate and unchanged.
> No deployed Bun 1.4.2 SDK 0.20, Linux/macOS/Docker, SCM, signing, production or
> rollback compatibility qualification or release approval follows from these local receipts.
> CI evidence must come from the corresponding PR checks.

> **Historical SDK 0.19.0 tracked-input integration (#231): LOCAL Windows subset qualified; issue OPEN.**
> On `feat/sdk-tracked-live-controls`, active `steer`/`follow_up` use public
> `submitUserMessage` tracked handles with scoped cohort/run ownership; idle
> controls remain serialized real prompts. Official unpatched SDK **0.19.0**
> and its SRI were unchanged within that cohort. Post-review Windows focused **474/474** and unrestricted
> workspace **2897 tests, 2887 pass, 0 fail, 10 existing skips** passed,
> including genuine SDK primary/joined Ask ownership and late successor consumption.
> Ambiguous promoted-overlap gates remain bounded refusals, not universal gate support.
> The issue231 basic-root provider smoke is CONSUMED-PASS on **PRE-REVIEW source only**;
> later router/fatal-retirement fixes and final test corrections were not provider rerun.
> Those focused/full checks used credentialless mock providers, not provider-backed
> active-control or profile/tenant isolation qualification. Never replay the smoke.
> Five prior independent review lanes and the final test-correction review **APPROVE**
> statically only; exact-head CI remains **PENDING**. See
> [current tracked-input evidence](docs/daemon-workspace-verification.md#current-tracked-input-evidence).
> SDK adoption at `9512dd8` / [PR #274](https://github.com/kogangdon/gjc-remote/pull/274)
> and [PR #265](https://github.com/kogangdon/gjc-remote/pull/265)'s 0.18.12 receipts
> are historical, not tracked-input qualification or fresh provider authority.
> None of these receipts qualifies the 0.20.0 candidate.
> No fresh Linux/macOS/Docker, profile/tenant isolation, security, production,
> release, support, installation or deployment qualification or issue closure is claimed.

> **⚠️ Security: this grants remote code execution.** A mapped Discord channel
> runs arbitrary GJC workflows (bash, file writes, etc.) on your host machines.
> Keep `bot/`'s WebSocket port on a private network, treat host tokens like
> passwords, and set `GJC_BOT_ALLOWED_USERS` to your own Discord user ID(s). The
> bot ships fail-closed (`GJC_REMOTE_REQUIRE_ALLOWLIST=1`) and refuses to start
> with an empty allowlist. See [SECURITY.md](SECURITY.md) before exposing it to
> anyone else.
>
> Management mapping control-plane operations are documented in
> [`docs/management-mapping-envelope.md`](docs/management-mapping-envelope.md).
> They require a verified native capability, but mapping verification alone
> never enables serving. Native serving is a separate, default-off daemon
> opt-in with additional receipt and lifecycle gates.

## Architecture

[![gjc-remote architecture](docs/architecture.en.png)](docs/architecture.en.png)

_Diagram: [English](docs/architecture.en.png) · [한국어](docs/architecture.ko.png) — editable sources: [`docs/architecture.en.html`](docs/architecture.en.html), [`docs/architecture.ko.html`](docs/architecture.ko.html)._

```
[host machine, per project]                    [always-on bot host, private network]
  GJC embedding SDK          <--in-process-->    daemon/  --WS(outbound)-->   bot/
  (one AgentSession per                                               (WS server +
   workDir, reaped after                                               Discord client)
   1h idle)
```

1. One bot can control many hosts, with at most one running `daemon/` per
   host. The daemon connects outbound to
   `bot/`'s WebSocket server and registers with a per-host pre-shared token. The
   bot sends an application `ping` every 30 seconds and requires `pong` within
   10 seconds; half-open sockets are removed and their pending requests fail.
   A reconnect is not a second daemon: the replacement connection for the same
   host owns its own heartbeat state.
2. On each Discord command, the daemon resolves its configured `workDir` to the
   host filesystem's current canonical real path, so retargeted symlinks or
   junctions cannot reuse a stale target. Different path spellings for the same
   directory reuse one in-process GJC SDK `AgentSession`. Root prompt and model
   operations are serialized and cannot overtake tracked work. Idle
   `steer`/`follow_up` requests start serialized real prompts rather than wait on
   an inactive control queue. Active controls use public
   `AgentSession.submitUserMessage()` / `QueuedInputSubmission` handles, stable
   submission identity, and sequential per-queue policy. Sequential does not
   mean global cross-mode FIFO or independent generations: multiple controls can
   JOIN one logical run and share its terminal. Event routing is scoped to the
   owned cohort/run; only genuine execution, terminal and pre-start removal
   receipts settle tracked work, never queue-text matching or an unrelated
   terminal. SDK failure outcomes reject the invocation. Idle sessions (no
   requests for 1 hour) are disposed automatically. The locally qualified
   Windows subset and remaining limits are recorded in
   [current tracked-input evidence](docs/daemon-workspace-verification.md#current-tracked-input-evidence).
   Root results distinguish execution from coalescible SDK readiness: an exact
   SDK-proven public Agent terminal plus that root's settled public prompt can
   prove the result. This never synthesizes a tracked receipt or retires gate
   authority; prompt fulfillment alone is not successful completion.
   Each cohort has one deliberate gate owner; unprovable ownership fails
   explicitly within a bound rather than guessing or broadcasting answers.
   Historical 0.19.0 SDK primary and joined-run Ask checks proved exact owner/presentation;
   late `follow_up` and `steer` checks proved real successor consumption.
   Promoted-overlap gates without a public immutable owner bridge are refused
   with bounded `SDK_TRACKED_INPUT_GATE_OWNERSHIP`, with no gate presentation,
   answer or continuation; this negative check is not universal gate support.
   Workflow gates require negotiated `gate_presentation_v1` in addition to
   `terminal_disposition_v1` and `invoke_cancellation_v1`; mixed bot/daemon
   peers refuse a gate-capable invoke before execution, so deploy them
   lockstep. A daemon gate begins `awaiting_presentation`, owned by exact
   `ownerId`, `gateId`, and `presentationId`. The bot renders a bounded Discord
   gate message and attaches the complete wire-bounded prompt and options,
   then sends `present_gate`. It becomes answerable only after the exact
   accepted `gate_presentation_result`; presentation and abandonment receipts
   are nonterminal. Buttons or select menus are used where suitable. An answer
   binds the exact request/gate/presentation to the original gate message,
   channel, and initiating user; free text must reply to that exact gate
   message, and ordinary channel messages never satisfy a gate. The original
   message is edited as Answering, Answered, Rejected—retry available,
   Expired, Replaced, or Disconnected. Only an exact accepted answer receipt
   retires that presentation; a rejected receipt restores that exact retry
   route. Presentation send failure or timeout sends `abandon_gate` while the
   socket is open and separately requests `presentation_failed` cancellation;
   neither claims active work was interrupted. Duplicate attempt and answer IDs
   replay exact receipts, conflicting reuse policy-closes, and bounded capacity
   fails closed without evicting live entries. Oversized gate protocol content
   is refused and quarantined rather than silently truncated; the bounded
   Discord preview does not replace the complete attachment. A `cancel_invoke` has one of
   `idle_timeout`, `hard_cap`, `disconnect`, `user_cancelled`, or
   `presentation_failed` as its reason and receives exactly one
   `cancel_result`: `cancelled_before_start`, `cancellation_pending`,
   `already_terminal`, or `not_owned`. Duplicate cancel IDs replay the exact
   original receipt. Only positive pre-start removal of queued work authorizes
   `cancelled_before_start`, followed by terminal `cancelled`. Losing the
   dequeue race or already-executing work receives only nonterminal
   `cancellation_pending`; no selective running abort is provided, and its
   genuine terminal remains authoritative. A receipt is neither a terminal result nor proof of
   quiescence. Request/cancel tombstones are bounded and survive the
   hard-cap/receipt horizon.
   Their authoritative final frame is an `event` carrying `invoke_terminal`
   with `done: true` and no top-level `error`; the first valid terminal frame wins.
   Its disposition is exactly one of `completed`, `failed`, `cancelled`,
   `paused`, `timed_out`, or `disconnected`. `paused` and `cancelled` remain
   distinct results, not generic failures. `timed_out` and `disconnected` do
   not prove that SDK or process work was interrupted; a bot-local response
   timeout is also only an unconfirmed local failure. An adapter timeout moves
   its session/activity hold into SessionPool retirement containment (#234)
   while cleanup settles, since continued work is possible. On a daemon socket
   close, exact socket-generation gate owners are synchronously quarantined
   before cancellation retirement and reconnect scheduling; queued sibling
   revocation is requested subject to positive removal proof, and each active shared session enters #234
   containment once. Its leases and admission fence remain until positive
   disposal proof. Tracked-input source integration does not establish active
   interruption or close #231; local qualification is limited to the ledger's
   proven subset. Independent review is static **APPROVE**; exact-head CI is **PENDING**.
3. `bot/` exposes mapped-channel plain chat as direct GJC prompts, except an
   exact reply to an answerable owned gate message, plus GJC's
   bundled skills (`deep-interview`, `ralplan`, `autoresearch`, `ultragoal`), `/gjc`,
   `/model`, `/hosts`, and `/cancel` as Discord slash commands. `/cancel` is
   authorized by the normal bot allowlist and may cancel only the caller's
   active request in that channel. One user may own only one active request per
   channel; a concurrent second request is refused rather than replacing the
   cancellation target. `/cancel` acknowledges a request, not confirmed
   interruption; Discord's “interruption is unconfirmed” wording requires
   host-state verification before retrying.
4. Each Discord channel configures one `{hostId, workDir}` input via
   `bot/channels.json`. The daemon canonicalizes `workDir`, so the effective
   session identity is `(hostId, canonical workDir)`. A host only accepts
   commands while its daemon is connected — turning the daemon off makes that
   channel's commands fail fast instead of hanging.

**Concurrency limits.** All sessions on a host share one daemon process and one
JS event loop: concurrent prompts on different workDirs interleave cooperatively
but do not run in true parallel, and a long synchronous stretch in one session
can briefly stall the others. See `CONTEXT.md` → "Concurrency model: current
in-process topology" for the source-level model, the historical 0.12.21
isolation evidence, and separately evaluated external-session options (tracked
in #33).

> **Node requirement:** the root package and `bot/` declare `"engines": {
> "node": ">=26.0.0" }`. Node 24 on Windows has been observed in CI to crash
> the bot process (`STATUS_STACK_BUFFER_OVERRUN`, exit `3221226505`) instead
> of the contracted single fatal line + exit 1 — CI is pinned to Node 26
> (`.github/workflows/ci.yml`) and `bot/src/bot.js` /
> `bot/src/management-entrypoint.js` refuse to start on an unsupported Node
> major with a structured `unsupported_node_version` fatal instead of risking
> that crash. Install Node 26+ before running the bot outside Bun.

## Deployment

| Component | Native Linux | Native Windows | macOS | Docker |
| --- | --- | --- | --- | --- |
| Bot | Foreground command documented; no service unit or installer shipped | Foreground command documented; no service wrapper or installer shipped | Unsupported native-control target | Linux release candidate; no supported image |
| Daemon | Foreground command documented; no service unit or installer shipped | Foreground command documented for x64; no service wrapper or installer shipped | Unsupported native-control target | Design only; no runnable image |

Start with the [deployment index](docs/deployment/README.md), then use the
[bot](docs/deployment/bot.md), [daemon](docs/deployment/daemon.md), and
[workspace/path](docs/deployment/workspaces-and-paths.md) guides. Platform and
Docker status is recorded there without promoting design-only or unevidenced
paths. These are foreground/operator guides, not evidence of a completed live
deployment.

### Native service lifecycle (issue #240)

The host-local lifecycle boundary is the **`@gjc-remote/native-control`**
package and its **`gjc-remote-service`** executable. It accepts exactly one
positional operation — `install`, `status`, `update`, `rollback`, `uninstall`,
or `recover` — and one strict UTF-8 JSON request on non-terminal stdin. There
are no flags, URL sources, ambient role fallbacks, or portable filesystem
fallback. `status` is read-only and reports `writes: 0`; the other operations
are proof-bound transactions. This CLI contract is implemented. ADR 0006
records three disposable-guest runs of a private Linux x64 daemon controller,
which an installed product cannot use. A production service controller,
production deployment assets and Windows host evidence are not claimed by this
repository.

The lifecycle controller owns only service resources and protected proof
records. Runtime binaries, accounts, component configuration, credentials,
provider profiles, HOME directories, logs, workspaces, mapping authority, and
`.gjc-remote-session` are preprovisioned external state. It never creates or
rewrites those inputs. Application bundles and the Windows Shawl bundle are
separately signed, immutable, content-addressed releases; a service points at
an exact release and retains its immediate predecessor. A daemon service key
uses the display slug plus the full lower-case SHA-256 of the exact UTF-8
`HOST_ID`; the raw `HOST_ID` never appears in service names or public receipts.

The six operations do not promise a drain, migration, or automatic state
repair. Pending invokes or gates may fail during a planned or forced stop.
Missing, stale, foreign, hybrid, torn, or recreated evidence becomes durable
`manual-cleanup`. `recover` gives an interrupted install, update or rollback up,
or only finishes its records, and it finishes an interrupted uninstall. It
never adopts a resource by service name. External configuration and state are
byte-preserved. Signed production keys, platform-specific human gates, and
disposable Linux/Windows host evidence remain release requirements.

## Local quick start

Install the repository prerequisites before running `bun install`:

- **Node.js 26 or newer.** Node runs the default `start` script, management CLI, smoke harness,
  and every `node --test` workspace suite.
- **Bun 1.4.0 or newer.** Bun installs the committed `bun.lock`, runs the
  daemon, and must be on `PATH` because daemon integration tests spawn a real
  Bun child even when `npm test` is launched with Node. For the **Windows x64
  foreground bot**, install **Bun 1.4.5 exactly** and check `bun --version`.
- **A native C++ build toolchain supported by `node-gyp`.** The
  `native-control` workspace has no portable fallback; installation and the
  native verification path require its N-API addon to build successfully.
- **Linux ACL development headers.** Debian and Ubuntu hosts must install
  `libacl1-dev` before dependency installation, otherwise compilation stops at
  `sys/acl.h`:

  ```bash
  sudo apt-get update
  sudo apt-get install -y libacl1-dev
  ```

  Other Linux distributions must install the package that provides
  `sys/acl.h`. The approved native-control addon targets are **Linux x64**,
  **Linux arm64**, and **Windows x64**. Windows x64 requires the Visual Studio
  C++ build tools. Every other OS/architecture tuple—including Windows arm64
  and all macOS targets—is currently unsupported for native-control.

These are the same runtime and native-header prerequisites enforced by the
repository package metadata and the Ubuntu/Windows CI matrix. A missing native
prerequisite is an installation error, not a reason to skip native-control
verification.

```bash
bun install   # installs all workspaces (bot, daemon, shared, native-control) from bun.lock

# The management authority CLI (not native serving) requires native-control.
# Issue #44 management writes require a C++ toolchain, Node headers, and the
# platform ACL dependencies. The verified addon manifest and platform-specific
# retained-handle/ACL/no-follow/durability probes must pass before any write;
# there is no portable filesystem fallback.
#
# Addon provenance: at load time, native-control checks the built .node file
# and its signed manifest against native-control/release-keys/trusted.json,
# a git-pinned public-key trust store separate from the gitignored build output.
# This checkout pins the production key `prod-2026-08-r2` (Ed25519), so signature
# enforcement is LIVE: a missing, malformed, invalid, or unknown-key signature
# refuses to load. Issue #44 evidence records the real-addon provenance gate
# against that pinned key. The private-key custody, rotation, and fail-closed
# contract are documented in docs/adr/0003-management-mapping-envelope.md
# ("Release signing and provenance") and
# native-control/release-keys/README.md.
#
# Historical (pre-provisioning) note: older revisions described a zero-key
# `trusted.json` and an `UNVERIFIED` warning. That was bootstrap history only;
# it does not describe this checkout.

# On the always-on bot host:
cp bot/.env.example bot/.env        # fill in DISCORD_TOKEN, DISCORD_CLIENT_ID, HOST_TOKENS, GJC_BOT_ALLOWED_USERS
# Isolated legacy/local quick start only:
cp bot/channels.example.json bot/channels.json   # map Discord channel IDs -> {hostId, workDir}
# Production deployments use the authenticated management authority documented
# in docs/management-mapping-envelope.md. Never hand-edit managed channels.json.
# Windows only, management-mapping writes (issue #44): native-control's
# assertConfigParentOwner refuses to write unless the directory holding
# channels.json (bot/, or the CHANNELS_CONFIG target's directory) is owned by
# the OS account the bot/management CLI runs as. If that directory was created
# by an elevated (Administrator-group) process, Windows owns it as
# BUILTIN\Administrators by default, not that account, and management writes
# fail closed (ERR_NATIVE_CONTROL_REFUSED) until you fix it once:
#   icacls <dir> /setowner <management-principal>
# See docs/adr/0003-management-mapping-envelope.md ("Config-parent ownership")
# for why this is fail-closed and cannot be relaxed.
# Fill GJC_BOT_ALLOWED_USERS with your Discord user ID(s): the bot ships
# fail-closed (GJC_REMOTE_REQUIRE_ALLOWLIST=1) and refuses to start otherwise.
# Set GJC_REMOTE_REQUIRE_ALLOWLIST=0 ONLY for isolated local testing.
bun run --filter '@gjc-remote/bot' register    # publish slash commands to Discord
# Enable the Discord Developer Portal "Message Content Intent" for plain chat prompts.
# Start the bot once, using the command for your checkout host:
npm --prefix bot run start:windows  # Windows x64: Bun 1.4.5
# npm --prefix bot start            # Linux: Node.js 26+

# On each machine you want to control (requires Bun 1.4.0 or newer):
cp daemon/.env.example daemon/.env  # fill in HOST_ID, HOST_TOKEN (must match bot's HOST_TOKENS), BOT_WS_URL
bun run --filter '@gjc-remote/daemon' start
```

The daemon runs on Bun (>=1.4.0) and embeds the
[`@gajae-code/coding-agent` SDK](https://github.com/Yeachan-Heo/gajae-code) **0.20.0** (source candidate)
(pinned in `daemon/package.json` and `bun.lock`); `bun install` provisions
exactly that version, and the interactive `gjc` used for provider login (below)
should match it. Use npm to launch the Windows foreground bot: `start:windows`
passes `--no-env-file` to Bun and leaves `.env` loading to the bot. Unset
`DOTENV_CONFIG_PATH` and `DOTENV_CONFIG_OVERRIDE` for this launcher. A parent
`bun run` could preload other dotenv files before the bot starts.
The generic `start`, `register`, management CLI (`gjc-remote-admin`) and smoke
harness remain Node paths; do not force them to Bun with `--bun`. Docker,
systemd and the signed Windows service keep their existing launch contracts.

The integration boundary remains narrow. `gjc-remote` owns host authentication,
Discord routing, workDir canonicalization, and workspace admission/lifecycle
policy. The embedded SDK runtime owns provider/model catalogs, authentication,
and agent-turn semantics; the bridge resolves remote selectors and relays
controls without replacing those runtime semantics. Public SDK `router` and
`lifecycle` namespaces are reserved for separate evaluation as a possible future
external-session path. Neither is wired into this repository, and this upgrade
implements no Broker/Router or product-policy migration.

Use canonical `@gajae-code/coding-agent/sdk` exports, including the `host`,
`router`, `lifecycle`, `bus`, and `mcp` namespaces. Old `sdk/broker`, `sdk/client`,
and `sdk/models` import subpaths are not supported integration entrypoints;
source-file presence does not make them public. The 0.20.0 real canonical import,
all SDK contract cells and isolation probes in both creation orders passed on
the scoped Windows Node/Bun runners, not on deployed or other-platform runtimes.

The bundled catalog change introduced in 0.16.4 replaced the retired
`team` command with `autoresearch`. After deploying this upgrade, run
`npm run register` from `bot/` to replace the guild slash-command catalog.
Registration is an explicit operator action; upgrading dependencies alone does
not change Discord's stored commands.

> **Historical 0.19.0 tracked-input evidence: LOCAL Windows subset qualified.** That cohort used official unpatched
> `@gajae-code/coding-agent` **0.19.0**, requiring **Bun 1.4.0 or newer**;
> its SDK version/SRI were unchanged. These receipts do not qualify 0.20.0.
> Post-review focused and unrestricted workspace checks
> passed with mock providers; the consumed basic-root smoke qualifies **PRE-REVIEW source only**,
> not later router/fatal-retirement fixes or final test corrections, active controls or isolation.
> It cannot be replayed. Ambiguous promoted-overlap gates remain bounded refusals.
> Five prior independent lanes plus final test-correction review statically **APPROVE**;
> exact-head CI remains **PENDING**;
> #231 remains OPEN. See [the current evidence ledger](docs/daemon-workspace-verification.md#current-tracked-input-evidence).
>
> **Historical 0.19.0 adoption (`9512dd8`, PR #274):** Windows focused **265/265**;
> unrestricted workspace **2749 tests, 2739 pass, 0 fail, 10 skips**; canonical
> imports and one authorized A-B-A provider smoke passed for that cohort.
> These are not tracked-input integration results. The paid smoke grant is consumed,
> cannot be replayed, and provides no fresh provider authority.
>
> **Historical 0.18.12 source evidence (PR #265):** Windows focused **333/333**, bounded workspace **2704 tests,
> 2700 pass, 0 fail, 4 skips**, and isolated Linux **248/248** (no provider calls).
> This is not unrestricted `npm test`: its nine historical authority exclusion
> patterns are recorded in the [historical evidence](docs/verification/issue62-evidence.md#historical-01812-parent-observations), separately from the four skips.
> Canonical imports are exercised by real SDK probes, not independently
> qualified on all platforms. One separately authorized native Windows smoke
> passed with three exact `SMOKE_OK` responses in A-B-A order, the existing
> `codex-eco` child-only override, heartbeat/three successful invoke terminals,
> exit 0 and ephemeral relay port free; no optional model query or wrapper retry.
> That single smoke was not repeated after the historical fixture/test-only changes;
> its recorded SDK runtime/package/lock were unchanged within that cohort. Historical receipts are
> `artifacts/sdk-first-0.18.12-admission2-focused.json`,
> `artifacts/sdk-first-0.18.12-admission2-workspace.json` and
> `artifacts/sdk-first-0.18.12-admission2-wsl-final.json`; the smoke remains
> `artifacts/sdk-first-0.18.12-provider-smoke.json`.
> Both original P2s and owner-admission are verified and independently cleared in
> `artifacts/sdk-first-0.18.12-final-review.json` (static agent review APPROVE,
> zero P0/P1/P2, not independent runtime or CI/merge/deployment approval).
> The separate Windows FIFO 100 ms wall-clock flake remains recorded as
> `artifacts/sdk-first-0.18.12-admission-focused.json` (333 tests / 332 pass / 1 fail).
> Only that deterministic gated FIFO ordering test uses Node mock `setTimeout`;
> actual timeout tests are unchanged. Subsequent admission2 focused and Linux runs passed.
> Same-profile continuity is not isolation or a fix for #247.
> Combined-worktree results are not evidence for this tree. Native lifetime,
> ACL, publication, construction, and fixture repairs are excluded/deferred.
> No local SOURCEPATCH modifications or admission recovery are included.
> At that historical snapshot, main native code was freshly built unchanged; no native repair or private
> native fixture pass is claimed. Native/service/security/fault/OOM/noDump and
> release qualification were not established. Historical review/landing belongs to
> [PR #265](https://github.com/kogangdon/gjc-remote/pull/265), not the 0.19.0 upgrade.
> Each run qualifies only its exact pins; none of these counts or verdicts qualify 0.19.0.
>
> **Historical 0.16.4 blocker evidence:** the real-SDK oracle observed
> `waitForIdle()` resolving with the exact executable late follow-up still
> queued and no successor run. Its receipt recorded `BLOCK`
> (`SDK_0_16_4_LATE_FOLLOW_UP_NOT_AUTO_CONTINUED`). That is retained as
> old-run evidence, not a current 0.19.0 oracle result.
>
> **Historical 0.12.21 verification:** that pin superseded 0.12.7, and its
> 2026-08-09 verification covered package/lock reconciliation, canonical SDK
> imports, root/workspace regression suites, local smoke (`SMOKE_OK`), and
> manual bot/daemon runtime execution. Provider/model switch coverage was
> environment-dependent. This is retained as old-run evidence, not evidence for
> 0.19.0.

SDK 0.19.0 retains the late-follow-up continuation fix for
[#5351](https://github.com/Yeachan-Heo/gajae-code/issues/5351) and the public
tracked ownership API associated with
[#5429](https://github.com/Yeachan-Heo/gajae-code/issues/5429). This branch integrates
that public tracked lifecycle for active controls; only the
[recorded LOCAL Windows subset](docs/daemon-workspace-verification.md#current-tracked-input-evidence)
is qualified, not universal workflow gates or provider-backed active controls.
Release inclusion is not local verification:
[#6600](https://github.com/Yeachan-Heo/gajae-code/issues/6600) is addressed by
#6693 and follow-up #6715, and #6604 by #6696. Upstream
[#6578](https://github.com/Yeachan-Heo/gajae-code/issues/6578) is CLOSED and
[#6700](https://github.com/Yeachan-Heo/gajae-code/pull/6700) is CLOSED UNMERGED;
the actual [#6970 repair](https://github.com/Yeachan-Heo/gajae-code/pull/6970)
appears in the official 0.19.0 release notes. Inclusion is not local workflow
qualification. Merged #6763's transcript-content approval binding is distinct.
Gate/admission containment remains fail-closed when ownership is unprovable;
tracked routing does not establish universal gate qualification or authorize bypass.

The existing uninstall generation defect is tracked separately in
[issue #273](https://github.com/kogangdon/gjc-remote/issues/273) and is **not repaired**
by this tracked-input integration. Source 0.19.0 does not authorize release,
signing, installation, deployment, host-ACL/account/credential changes or
reuse of immutable rc.14/rc.12 release identities; their recorded SDK/version
evidence remains historical.

**Optional environment variables** — beyond the required keys above:

- **bot** — `DISCORD_GUILD_ID` registers slash commands to a single guild for
  instant propagation (global registration can take up to ~1h to appear);
  `GJC_REMOTE_DEBUG=1` logs Discord interaction lifecycle and relayed GJC event
  summaries; `CHANNELS_CONFIG` overrides the `channels.json` path and must be
  an absolute path to pre-existing external state. The lifecycle controller
  never creates, rewrites, or relocates that file or its parent.
- **daemon** — `HOST_LABEL` sets a human-readable name shown in the bot's connect
  logs; `GJC_MODEL_PROFILE` overrides the activated model profile;
  `GJC_SHUTDOWN_TIMEOUT_MS` overrides the daemon shutdown deadline (default
  15000ms, validated from 1000ms through the runtime timer maximum). Keep it
  below the external supervisor's daemon stop timeout;
  `GJC_READINESS_V2=1` enables the opt-in protocol v2 workspace-readiness
  advertisement. `GJC_READINESS_TTL_MS` sets the bounded readiness TTL from
  1,000 through 60,000 milliseconds (default 60,000); it has no effect on
  whether v2 is advertised. Readiness alone does not authorize native workspace
  serving. Serving is default-off and requires the exact
  `GJC_NATIVE_WORKSPACE_SERVING=1` opt-in plus a production inventory receipt;
  each lifecycle operation keeps its own fail-closed dependency gates. See the
  [daemon deployment guide](docs/deployment/daemon.md).

## Provider authentication (e.g. GitHub Copilot)

Browser/device OAuth flows cannot be driven through the Discord bridge, so
provider auth is done once directly on each daemon host:

```bash
# On each daemon host, run interactive GJC and log in:
gjc
# then inside the session:
/login github-copilot
```

The saved token in `~/.gjc` is reused by every SDK session the daemon creates.
Once authenticated, that provider's models appear in `/model` resolution and can
be selected via exact `provider:modelId` or a unique name/ID fragment.

Each legacy/local `channels.json` route must contain exactly `hostId` and
`workDir`.
`hostId` must have a matching `HOST_TOKENS` entry, and `workDir` must be a
fully-qualified path native to that daemon host (for example,
`C:/projects/foo` on Windows or `/srv/apps/foo` on Linux). Relative paths
and extra route fields are rejected. Production managed routes are generated
only by the authenticated management authority; do not create or repair them
with ordinary file edits.

**Windows hosts:** the SDK applies fail-closed owner-only security to each
session's `<workDir>/.gjc-remote-session` storage. On Windows this can fail with
`owner_mismatch` for workDirs outside the daemon user's profile directory
(observed on `E:/` and `C:/tmp`), which aborts session creation. Configure
Windows channel workDirs under the daemon user's profile (for example
`C:/Users/<user>/projects/foo`), or verify the native ownership check before
mapping other volumes.

`/model` accepts an exact `provider:modelId` (for example,
`openai-codex:gpt-5.6-sol`) or an unqualified model ID/display-name fragment.
Unqualified input is accepted only when it has one uniquely best match;
ambiguous requests fail with a bounded candidate list instead of selecting a
provider implicitly. A successful switch reports the selected display name,
provider, and model ID. It does not change the daemon's startup default.

Each new session resolves its configured model profile through SDK-owned
scope-local settings (`~/.gjc/agent/config.yml` `modelProfile.default`, with
project overrides). A nonblank `GJC_MODEL_PROFILE` overrides that name without
persisting a new default. Failure to activate a selected named profile fails
session creation. If no usable name remains, the adapter warns and leaves the
SDK default model unchanged; that model may be unauthenticated and return empty
responses. Explicitly select a usable, authenticated profile for each workDir;
this is an operator requirement, not a new daemon preflight.

## Output & tool logs

GJC output reaches the channel as follows (`bot/src/delivery.js`):

- Responses up to ~1900 characters post as a single message.
- Longer output is split into sequential messages labelled `(Part i/N)`, up to
  7 parts (~600ms apart, with code fences kept intact across the split).
- Output that would exceed 7 parts posts as a short notice plus the full text as
  an in-memory `.md` file attachment — nothing is written to the bot's disk.
- Results that carry tool activity attach a button that expands the tool-call
  log on demand. Tool logs live in bot memory only: at most 100 entries, each
  expiring 1 hour after creation (`bot/src/tool-log-store.js`).

## Verification

```bash
bun run smoke:local
# Also verify model resolution and its structured success receipt:
SMOKE_MODEL_QUERY=openai-codex:gpt-5.6-sol bun run smoke:local   # POSIX shell
# PowerShell: $env:SMOKE_MODEL_QUERY="openai-codex:gpt-5.6-sol"; bun run smoke:local
# A longer bound can add diagnostic tolerance for a delayed local heartbeat:
# PowerShell: $env:SMOKE_HEARTBEAT_TIMEOUT_MS="60000"; bun run smoke:local
```

`smoke:local` starts a local `HostRegistry`, starts a real Bun daemon, routes one
prompt through an embedded GJC SDK session, and asserts that the assistant text
comes back through the relay. When `SMOKE_MODEL_QUERY` is set, it also performs
a real model switch and requires a `model_resolved` receipt. Its smoke-only
heartbeat bound defaults to 30 seconds (`SMOKE_HEARTBEAT_TIMEOUT_MS`, an integer
from 1000 through 120000 milliseconds). Increasing it only adds diagnostic
tolerance for a delayed application-level pong; provider/model latency does not
inherently block heartbeat handling, and a longer bound does not fix an actual
transport or event-loop stall. It does not require Discord credentials.

## Operations

### Process supervision

Neither component daemonizes itself. The approved operations boundary is
documented in [`docs/process-supervision.md`](docs/process-supervision.md), with
the decision in [`docs/adr/0001-process-supervision.md`](docs/adr/0001-process-supervision.md)
and failure scenarios in
[`docs/pre-mortem-process-supervision.md`](docs/pre-mortem-process-supervision.md).

### Workspace implementation contract

The phased implementation gates, readiness decisions, interim development boundaries, and release
evidence checklist are documented in
[`docs/daemon-workspace-implementation-phases.md`](docs/daemon-workspace-implementation-phases.md).

### Optional bot container

The hardened Linux bot-container contract and Compose candidate live in
[`deploy/docker/bot/`](deploy/docker/bot/README.md). It requires an externally
produced, production-signed, architecture-matched native-control bundle and
fails the image build before startup when that bundle is absent or invalid.
No supported image is claimed until signed amd64/arm64 bundles and live Linux
container stop/restart/network/rollback evidence are available. Daemon Docker
remains a separate phase.

Shawl is the selected primary Windows supervisor: one `GJCRemoteBot` service and one
`GJCRemoteDaemon-<instance-key>` per exact valid `HOST_ID`. Shawl v1.9.0 has
passed local Windows checks for daemon and bot child replacement, daemon
reconnect/registration after bot recovery, and graceful stop without an
unwanted restart. Shawl is not yet a full production approval because its
distributed binary is unsigned; signed provenance remains a required, still-open
release-owner item, along with hash pinning, artifact provenance,
service-account configuration, and production Windows evidence.

This supervisor material is evaluation and operator guidance only. The
repository ships no native service installer, Windows service wrapper, or
rendered systemd deployment (source templates are under
`native-control/src/systemd/`), and it does not claim a completed live
supervised deployment.

Direct `sc.exe` service registration is the documented Windows fallback when
Shawl is unsuitable, with a known cost: Bun/Node do not implement the Windows
Service Control API, so a directly registered service cannot acknowledge a stop
request, and automatic restart is limited to bare `sc failure` recovery actions
(no jitter/backoff shaping). The production-primary design remains open to a
future first-party signed Windows service wrapper registered through the
Windows SCM. **NSSM is discarded: it was never merged into this repository —
its scripts lived only in an untracked, now-deleted `ops/` tree — and the
operator selected Shawl/`sc.exe` instead.** No NSSM implementation exists in
this repository. Linux systemd units (a bot unit plus a true
`gjc-remote-daemon@.service` template) are documented as the Linux service
path, and source templates are checked in under `native-control/src/systemd/`;
no rendered host deployment or installer is claimed. The documents define
account/profile/env/ACL boundaries, current-run readiness, restart/rotation,
rollback, transaction proofs, and honest best-effort stop/manual-cleanup
semantics. Host-policy journald is consumed by default; global changes need
separate approval.

**Windows support boundary:** the documented Windows deployment assumes a dedicated
operator-controlled host. Multi-user workstation isolation is not a supported
security boundary, and this repository does not claim protection from unrelated local
users or local administrators. Cross-account read/write isolation for unrelated local
users is therefore outside the dedicated-host release gate, while service-account
separation and protected secret/profile storage remain required for supervised deployment.

**Supervised deployment platform evidence is pending.** These links describe the current contract and
evaluation results; they do not claim that a signed Windows primary wrapper,
production Windows account/ACL behavior, Linux boot/readiness, relay behavior,
or transaction fault-injection has been verified.
Existing foreground commands remain an operational fallback when a supervisor
cannot satisfy its evidence gates:

```text
# from the repository root
# Windows x64 checkout:
npm --prefix bot run start:windows
# Node fallback (including the signed rc.15 checkout):
npm --prefix bot start
cd daemon && bun src/daemon.js   # Bun >= 1.4.0
```

Foreground execution does not roll back an application artifact, runtime,
mapping authority, or durable state.

The daemon reconnects with equal-jitter exponential backoff after a
disconnect; this is application behavior and is separate from supervisor
restart policy.
Registration denial is intentionally separate from transport reconnects: the daemon
waits 5 minutes (`GJC_REGISTER_DENIED_RETRY_MS`, validated to a safe timer range)
before retrying and emits a sanitized warning. A successful registration clears that
state. Shutdown is bounded at 15 seconds; signal shutdown exits 0 even when disposal
fails, while fatal shutdown exits non-zero.

### Rotation, retention, rollback

- **Host tokens**: rotate by updating the daemon's `HOST_TOKEN` and the bot's
  matching `HOST_TOKENS` entry, then restarting both; tokens are read at
  startup only. Rotate per host if one is compromised.
- **Discord authorization** (`GJC_BOT_ALLOWED_USERS`,
  `GJC_REMOTE_REQUIRE_ALLOWLIST`): startup-only; restart the bot after changes.
- **Legacy/local `channels.json`**: hot-reloaded on save. An invalid reload
  keeps the last valid in-memory map; this is not authority rollback.
  Production managed state changes only through authenticated management
  operations.
- **Tool logs**: kept in bot memory only — at most 100 entries, each expiring
  1 hour after creation. Nothing is written to disk; no cleanup needed.
- **Session history**: each daemon workDir persists GJC session history under
  `<workDir>/.gjc-remote-session`; idle in-process sessions are disposed after
  1 hour. Delete that directory to reset a project's remote history.
- **Process logs**: both components log to stdout/stderr. Retention is
  supervisor-specific: Shawl's retention/rotation must be explicitly configured
  and verified; the `sc.exe` fallback and Linux host-policy journald provide no
  bounded rotation of their own beyond OS defaults. NSSM is discarded; its
  bounded current/`.old` log policy no longer applies to this repository. See
  [`docs/process-supervision.md`](docs/process-supervision.md).

### Native workspace inventory (off by default)

`GJC_NATIVE_INVENTORY_MODE` controls the daemon's native workspace inventory
capability and defaults to `off`. Setting it to `verify` opts into the native
inventory receipt contract (advertised only alongside opt-in protocol v2
readiness and a receipt-capable inventory provider). Any value other than
`off`/`verify` fails the daemon closed at startup (`process.exit(1)`) — there
is no silent fallback.

Native workspace serving is default-off. Production `verify` mode constructs
and self-tests the signed native reader; configuration or proof failure exits
the daemon with a sanitized diagnostic. Receipt advertisement additionally
requires opt-in protocol readiness and a receipt-capable verified provider.
Serving can enable only when `GJC_NATIVE_WORKSPACE_SERVING` is exactly `1` and
that receipt capability is advertised. Each lifecycle operation retains its
own fail-closed dependencies. This repository does not claim live
serving-enabled deployment evidence.

The inventory contract is capability evidence only. The issue #44
authenticated management mapping remains the sole route authority, never the
local inventory. `GJC_READINESS_TEST_INJECTION` and
`GJC_WORKSPACE_INVENTORY` are test fixtures and must not be set in deployment;
enabling injection deliberately selects the fixture provider.

Five-role access control (`GJC_INVENTORY_ROLE_BINDINGS`, strict JSON) binds
exactly the `management`, `bot`, `recovery`, `daemon`, and `system` roles to
platform-native principals — a `uid:<n>` on Linux or a SID on Windows — with
`system` pinned to `uid:0` / `S-1-5-18`. WSL Linux accounts and native Windows
accounts are separate identity systems; role bindings must match the
platform the daemon actually runs on.

A durable, D(aemon)-owned floor prevents silent inventory rollback: restoring
inventory below a surviving floor is rejected as `INVENTORY_STALE` and enters
manual cleanup — the floor itself is never lowered automatically. Known
limitation: a jointly restored, internally consistent old inventory-and-floor
pair (both rolled back together) is accepted, an availability-cost caveat —
while the daemon is offline, management cannot advance until the floor
catches up.

Observability: the bot's `/hosts` projection exposes a `reconnectCount`
churn counter, advanced only for binding-capable v3 reconnects. Structured
bind/receipt/socket observability events are sanitized before emission
(opaque ids redacted, fingerprints truncated to a safe prefix) and have no
production sink wired by default.

## Security notes

- `bot/`'s WS port only needs to be reachable from daemon hosts on your
  private network — never expose it to the public internet.
- `HOST_TOKENS`/`HOST_TOKEN` are pre-shared keys; treat them like passwords.
  Rotate per host if one is compromised.
- WebSocket frames are text JSON, capped at 8 MiB on both bot and daemon,
  validated against the required v0 fields, and rejected before routing when
  malformed. Invoke message text is capped at 1 MiB to leave room for JSON
  escaping and metadata, and the bot preflights the serialized outbound frame.
  Extra object fields remain allowed for additive compatibility.
  Each host is limited to 64 concurrent in-flight invokes; beyond that the bot
  fails new requests locally instead of growing its pending map.
  The daemon and bot exchange an additive protocol version and capability list
  during registration. Invokes require the shared
  `terminal_disposition_v1` capability: mixed old/new peers fail closed, so
  after one side updates an old peer cannot serve invokes. Deploy bot and
  daemon lockstep for this capability.
  Host tokens authenticate daemon identity but do not encrypt WebSocket
  traffic; use private `wss://`, a VPN, or a tunnel outside a single trusted
  network.
- `GJC_BOT_ALLOWED_USERS` should be set to your own Discord user ID(s) before
  inviting the bot to any shared server — an unrestricted bot lets anyone in
  the channel run arbitrary GJC workflows (file writes, bash, etc.) on your
  hosts.
  `GJC_REMOTE_REQUIRE_ALLOWLIST` ships as `1` (fail-closed): the bot refuses to
  start with an empty allowlist. Override to `0` only for isolated local
  testing, which lets anyone in a mapped channel run arbitrary GJC workflows.
  Both authorization settings are startup-only and require a bot restart after
  changes.
- Invalid `channels.json`, `HOST_TOKENS`, allowed-user entries, or strict
  allowlist flags fail before routing starts. Every mapped `hostId` must have a
  configured token. A failed `channels.json` reload keeps the last valid map.
