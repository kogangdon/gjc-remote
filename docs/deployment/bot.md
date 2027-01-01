# Native bot deployment

Run the bot as the always-on Discord control plane. The Windows x64 checkout
foreground launcher uses **Bun 1.4.5**; the generic Node launcher requires **Node.js 26 or later**.
The daemon hosts are separate deployments; they open outbound WebSocket
connections to this process.

## Prerequisites

From a checkout with its workspace dependencies installed, provide **Node.js
26 or newer** for the bot and lifecycle CLI, **Bun 1.4.0 or newer** for
workspace installation, and the native-control build prerequisites for your
approved platform. Native-control supports Linux x64/arm64 and Windows x64
only; macOS is unsupported. See the repository [local quick start](../../README.md#local-quick-start).

Run the bot under a dedicated OS account and arrange durable, access-controlled
configuration outside untrusted project trees. The bot process and mapped
channels are not tenant-isolated from one another.

## Configure

Create the protected environment file without committing it:

```sh
cp bot/.env.example bot/.env
```

Set `DISCORD_TOKEN`, `DISCORD_CLIENT_ID`, and `GJC_BOT_ALLOWED_USERS`. Keep
`GJC_REMOTE_REQUIRE_ALLOWLIST=1`; it is the shipped fail-closed default and the
bot refuses an empty allowlist. Supply runtime host-authentication tokens
through one protected startup source (`HOST_TOKENS` or `HOST_TOKENS_FILE`).
Set a unique, high-entropy token for every `hostId`; each daemon's
`HOST_TOKEN` must match its entry. Tokens authenticate daemon transport
identity only and never select a route.

Production deployment uses the authenticated management authority. Provision
its role bindings, verified native addon, control root, and initial state with
the `genesis` procedure in
[management mapping](../management-mapping-envelope.md), then perform mapping
changes through authenticated `mapping-reconcile`, `mapping-revoke`, and
`mapping-rollback` operations. Credentials and mapping payloads enter through
protected stdin; secrets never belong in arguments or audit notes. Managed
`channels.json` is generated authority state. Do not create, edit, repair, or
roll it back with an ordinary text editor.

`bot/channels.example.json` is retained only for the isolated legacy/local
quick start. A legacy route maps one channel to exact `{hostId, workDir}` and
does not become managed authority. Do not use that shortcut for a production
deployment or after managed authority history exists. The first of these two
rules does not hold for the bot services: their install checks accept only a
plain map so far, and only without any managed authority history. See
[Windows](platforms/windows.md#channel-map-of-the-bot-service) and
[Linux](platforms/linux.md#bot-service).

`CHANNELS_CONFIG`, when set, must be an absolute path to the externally
preprovisioned `channels.json`; it is not a release-relative path. The
directory containing that file is outside lifecycle ownership and must already
be owned by the management principal. A missing, non-absolute, or incorrectly
owned config parent is a fail-closed refusal. The lifecycle controller never
creates, repairs, rewrites, or deletes this file, its parent, credentials, or
other external state.

The WebSocket listener uses `HOST_WS_PORT` (default `7711`). Native foreground
configuration has no listener-address setting: protect that port at the host
firewall and private/VPN network boundary, allow only daemon hosts, and never
port-forward or expose it publicly. It is an RCE control plane, even though
all daemons authenticate with their per-host tokens.

Enable the Discord Developer Portal **Message Content Intent** for plain-chat
prompts. `DISCORD_GUILD_ID` is optional and limits command registration to one
guild for fast propagation.

## Native service lifecycle boundary

The service controller is exposed by package **`@gjc-remote/native-control`**
as **`gjc-remote-service`**. Its only operations are `install`, `status`,
`update`, `rollback`, `uninstall`, and `recover`; each invocation supplies one
strict JSON request on non-terminal stdin and no flags. It does not become
mapping or route authority. Application and Shawl inputs are separately signed,
immutable, content-addressed assets; the bot service points to an exact release
and retains one immediate predecessor. Production signing keys and a human
release/platform gate are still required; no signed production asset or live
service deployment is claimed here.

On Linux the default package refuses every bot operation with
`SERVICE_UNSUPPORTED`. See
[the Linux bot service limits](platforms/linux.md#bot-service) for what is
implemented so far.

The existing uninstall generation/schema defect is tracked separately in
[repository issue #273](https://github.com/kogangdon/gjc-remote/issues/273)
and is excluded from SDK adoption and tracked-input integration. The SDK source change does not authorize
rebuilding, signing, or installing under an immutable old release tag.

## Register and start

Register with real Node. From the repository root:

```sh
bun run --filter '@gjc-remote/bot' register
npm --prefix bot run start:windows  # Windows x64 checkout; Bun 1.4.5
# Other supported checkout hosts: npm --prefix bot start (Node)
```

Register after changing application command definitions. Start the daemon(s)
separately after the bot listener is reachable. The startup log `Logged in as
...` confirms Discord client login; `HostRegistry: WS server listening on ...`
confirms that the local WebSocket listener started.

## Operate

Capture standard output/error in the service manager or centralized log system.
`GJC_REMOTE_DEBUG=1` adds Discord interaction lifecycle and relayed event
summaries; use it temporarily because operational logs must not become a secret
or host-path export channel.

Listener liveness, Discord login, mapped-route validity, daemon registration,
and workspace readiness are distinct:

- A listener log only proves that the WebSocket server could listen.
- Discord login proves the bot authenticated to Discord, not that a daemon is
  connected.
- `/hosts` and structured logs show registered daemon and readiness state.
- Readiness alone does not authorize workspace serving; preserve the fail-closed
  mapping and receipt requirements described in [daemon deployment](daemon.md).

For a gate-capable invoke, registration must negotiate
`gate_presentation_v1`, `terminal_disposition_v1`, and
`invoke_cancellation_v1`; a mixed peer refuses the invoke before execution.
Deploy the bot and daemon lockstep. A daemon gate starts
`awaiting_presentation` under its exact `ownerId`, `gateId`, and
`presentationId`. The bot creates a bounded original Discord gate message with
the complete wire-bounded prompt/options attached, sends `present_gate`, and
does not route an answer until the exact accepted presentation receipt arrives.
Presentation and abandonment receipts are nonterminal. Buttons/select menus
are used where suitable. Every answer is bound to the exact
request/gate/presentation, original gate message, channel, and initiating user;
free text must be an exact reply to that message, and ordinary channel messages
never satisfy a gate. That original message is edited as Answering, Answered,
Rejected—retry available, Expired, Replaced, or Disconnected. Only an exact
accepted answer receipt retires the presentation; a rejected receipt enables
retry on that same gate. Presentation failure or timeout sends `abandon_gate`
while open and separately requests `presentation_failed` cancellation, without
claiming interruption. Duplicate attempt/answer IDs replay exact receipts,
conflicting reuse policy-closes, and bounded capacity fails closed without
evicting live entries. Oversized gate protocol content is refused/quarantined,
not silently truncated; the complete wire-bounded content is preserved in the
attachment. A
`cancel_invoke` reason is exactly one of `idle_timeout`, `hard_cap`,
`disconnect`, `user_cancelled`, or `presentation_failed`; its `cancel_result`
is exactly one of `cancelled_before_start`, `cancellation_pending`,
`already_terminal`, or `not_owned`. Repeating a cancel ID replays its exact
receipt. Request/cancel tombstones are bounded and retained through the
hard-cap/receipt horizon.

For tracked work, gate ownership is deliberately bound to the logical-run
scope/cohort, not the most recent submitter. Joined requests may share that run
and terminal without transferring gate ownership. Ambiguity is bounded and
fails explicitly rather than guessing a gate recipient; the exact presentation
and initiating-user checks above still apply.

Positive removal from the daemon queue or through SDK queue cancellation before
execution receives `cancelled_before_start`, followed by the authoritative
terminal `cancelled` frame. Queued-looking SDK work can win the dequeue race;
without positive removal the result remains nonterminal `cancellation_pending`.
Executing shared-run interruption is still unqualified, and the tracked run's
eventual terminal remains authoritative. A cancellation receipt does not prove
a terminal outcome or host quiescence.

The daemon's authoritative final response is an `event` containing
`invoke_terminal`, `done: true`, and no top-level `error`.
The first valid terminal frame wins and reports exactly one of `completed`,
`failed`, `cancelled`, `paused`, `timed_out`, or `disconnected`. Discord
delivery preserves `paused` and `cancelled` rather than calling them generic
failures. Treat `timed_out` and `disconnected` as safety checks, not evidence
that host-side SDK or process work stopped: inspect host state before retrying
or starting a replacement request. A bot-local response timeout is also an
unconfirmed local failure, not a daemon `timed_out` disposition. The Discord
wording “interruption is unconfirmed” applies to pending cancellation, missing
receipts, and missing terminal frames: verify host state before retrying.

`/cancel` is registered by the normal `register` command and uses the same
allowlist authorization as every other interaction. It can target only the
calling user's active request in the same channel. A second concurrent request
from that user/channel is refused rather than overwriting cancellation
ownership. The command then responds ephemerally
that cancellation was requested—not that interruption occurred. Operators
should use it for a known owned request, wait for its terminal outcome, and
inspect the host before retrying. Bot idle/hard-cap expiry, presentation
failure, and shutdown/disconnect ownership changes use the same revocation
path. This does not qualify executing shared-run interruption or authorize
issue #231 closure.

### Current tracked-input source contract — LOCAL qualified subset

The issue #231 source integration uses official unpatched SDK 0.19.0's public
tracked `submitUserMessage` for active `steer` and `follow_up`. Admission,
execution, and final terminal ownership are distinct; admission is not execution
or completion. Sequential delivery is per SDK queue. Joined requests may share
a logical run and terminal; there is no global cross-mode FIFO or isolated
per-request generation promise. Idle controls remain serialized real prompts,
and root/model serial operations wait for tracked work to settle.
Genuine primary and joined-run Ask qualify exact owner/presentation routing;
ambiguous promoted overlap has no immutable public owner bridge and fails bounded
`SDK_TRACKED_INPUT_GATE_OWNERSHIP`, without wrong-owner presentation or answer.
See the
[current tracked-input evidence](../daemon-workspace-verification.md#current-tracked-input-evidence).

Current **LOCAL Windows** evidence is focused **474/474 passed** (zero failures
or skips) and unrestricted workspace **2897 total: 2887 passed, 0 failed,
10 existing platform/privilege skips**, with no exclusion patterns. It covers
genuine SDK tracked handles/terminals, late follow-up/steer successor consumption,
root execution proof, bounded gate refusal and canonical/isolation/lifecycle/
protocol/docs regressions, not universal gate or isolation qualification.
These post-review regressions use mock providers, with no real-provider calls.
Independent static review is **APPROVE** across all five product-review lanes
and the final test-only correction; it is not independent runtime approval.
Exact-head CI remains **PENDING**; #231 remains open.

The feature-only smoke grant is **CONSUMED-PASS** on the pinned **PRE-REVIEW**
source (`.git/issue231-pre-review-source.json`), not the post-review
fatal-retirement/router source. It was one child-only `codex-eco`
A-B-A run, three exact `SMOKE_OK` responses, heartbeat and three successful
invoke terminals, exit 0, relay port free, no optional model query or retry.
It proves basic roots only at that pin, not the current tree, a #247 disconnect
fix, tracked active-control provider behavior, profile/tenant
isolation, other-platform, service-install, security or deployment qualification.
Neither this grant nor older consumed grants may be replayed.

### Historical SDK-only 0.19.0 adoption evidence

PR [#274](https://github.com/kogangdon/gjc-remote/pull/274) adopted official
0.19.0; its SDK-only evidence is **HISTORICAL for tracked-input integration**.
The [SDK-only 0.19.0 evidence record](../daemon-workspace-verification.md#current-sdk-only-0190-evidence)
records Windows focused 265/265, unrestricted workspace 2739 pass/zero fail/10
skips, canonical imports, and the then-authorized same-profile provider smoke.
That paid grant is consumed and cannot be replayed. Neither the old smoke nor
prior CI/review/landing qualifies the new integration; aggregate oracle success
does not establish standalone SDK abort support. Current local subset evidence is
recorded above with static review APPROVE; exact-head CI remains pending, with no
signed-release, installation, or deployment PASS claimed here.
SDK version/SRI and immutable release identities remain unchanged. This work
does not authorize install/service/sign/deploy operations, account/ACL/credential
changes, or issue closure. The separate uninstall defect remains
[issue #273](https://github.com/kogangdon/gjc-remote/issues/273), not part of this feature.
Upstream #6578 is closed and #6700 is closed unmerged. Repair #6970 is included
in the official 0.19.0 release notes, not a local workflow-gate PASS. #6763's
transcript-content approval binding is a separate change; do not bypass containment.

### Historical SDK-only 0.18.12 evidence

These receipts are **HISTORICAL for tracked-input integration**, not feature
qualification. Their paid smoke grant is consumed and cannot be replayed.

The following 0.18.12 receipts and PR #265 are historical and do not qualify
0.19.0. Post-admission parent-run SDK-only receipts record Windows focused **333/333 passed** (zero
skips), bounded workspace **2704 tests: 2700 passed, 0 failed, 4 skipped**, and
actual isolated credentialless Linux **248/248 passed** without provider calls.
The workspace retained the [nine explicit historical authority exclusions](README.md#historical-sdk-only-01812-evidence);
four reported skips do not represent those exclusions and are not passes.
One separately authorized native Windows provider smoke **passed** with the
existing `codex-eco` runtime-only child override: three exact A-B-A `SMOKE_OK`
responses, heartbeat, three successful invoke terminals, exit 0, and ephemeral
relay port free. No optional model query, wrapper retry, or wrapper persistent
profile write occurred. Same-profile basic continuity is not isolation or a
proven #247 disconnect fix.
The smoke was not repeated after the historical fixture/test-only changes;
SDK runtime/package/lock were unchanged within that 0.18.12 verification.
Historical local runtime receipts are
`artifacts/sdk-first-0.18.12-admission2-focused.json`,
`artifacts/sdk-first-0.18.12-admission2-workspace.json`, and
`artifacts/sdk-first-0.18.12-admission2-wsl-final.json`; see the
[historical SDK-only evidence record](README.md#historical-sdk-only-01812-evidence).

Main native code was freshly built unchanged. Native lifetime, ACL, publication,
construction, and fixture repairs were deferred; no private native fixture or
combined-worktree result is claimed. Local receipts are unshipped, not promotion
authority. Both original P2s and owner-admission are verified and independently
cleared in `artifacts/sdk-first-0.18.12-final-review.json`: static agent review
APPROVE, zero P0/P1/P2, not independent runtime or CI/merge/deployment approval.
The historical 0.18.12 landing reference is
[PR #265](https://github.com/kogangdon/gjc-remote/pull/265), not current 0.19.0 evidence. Local receipts alone
do not approve landing and each run qualifies only its exact pins. Native/service/security/fault/OOM/noDump,
signed deployment, production, release, support, and installation qualification
remain excluded. See [current SDK status](../../README.md#local-quick-start).

### Operational alerts

Alert separately for bot exit, listener failure, Discord disconnects, unknown
or rejected host registrations, absent expected daemons, gate presentation/
abandonment/answer receipt refusal, and gate quarantine. Keep observability
metadata-only: do not log prompt or answer text, host paths, tokens, Discord
content attachments, or receipt payloads that contain them.

## Upgrade and rollback

1. Record the deployed revision, Node version, configuration checksum (never
   secret contents), mapping revision, and connected-host baseline.
2. Upgrade bot and daemon lockstep for `gate_presentation_v1`,
   `terminal_disposition_v1`, and `invoke_cancellation_v1`. Quiesce mapping
   changes and stop new admission; require positive terminal/quiescence
   evidence where available before rollback, without claiming a supervisor
   drain. Install the new checkout/dependencies, and restart through their
   supervisors. Gate presentation does not change slash-command definitions,
   so command registration is unchanged for this rollout. A mixed old/new pair
   fails closed; an old peer cannot serve invokes after the other side updates.
   Never downgrade
   owned work: preserve #234 containment, leases, and fences until positive
   disposal proof.
3. Confirm listener startup, Discord login, expected mappings, negotiated
   invoke capability, and expected daemon registrations before accepting
   traffic.
4. Roll back bot and daemon together only after admission is quiesced and
   available terminal/quiescence evidence is recorded; this is not a drain
   claim. Retain the current
   protected configuration and do not restore an older managed-authority
   snapshot or start an older reader after durable authority state advanced;
   use the authority recovery contract to roll forward instead.

See [management mapping](../management-mapping-envelope.md) for durable
mapping authority and recovery limits.
