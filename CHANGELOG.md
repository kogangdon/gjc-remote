# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Windows service lifecycle

- A Windows release no longer takes a missing package that its code names literally from a
  folder above it. Any signed-in account could create `C:\node_modules` and so run code as
  the bot or the daemon. The release now contains a closed package for each of these names.
  This needs a new release. The Windows guide has commands that protect the folder itself.
- The Windows command supports `update` and `rollback` of a running service, and `recover`
  settles an interrupted install, update, rollback or uninstall. A stopped service can need
  a restart of the computer first. The complete commands have not run against a real service
  manager.
- The Windows command can read the processes and the Shawl log files of a service account.
  Before, a started service could not be observed, so an install could not have completed. The
  account that runs the command needs `SeDebugPrivilege` and `SeBackupPrivilege`. A foreign
  process that only looks like a child of the service is no longer terminated with it.
- The Windows daemon service starts the entry point of the daemon. Before, Bun took the
  configuration file in the service command for the script and ended at once without an error.
- The SDK profile root of a Windows daemon is private to the daemon account and writable for
  it. Before, it had to be read-only for the daemon, so the SDK could not create a session.
  Prepare the folder and its attestation again as the Windows guide describes.
- The Windows command can read the session files that the daemon has created. Before, an
  install or update over existing sessions was refused. Files in the `local` folder of a
  session are no longer taken for transcripts.
- The Windows install check accepts a bot with a plain `channels.json`. Before, no channel
  configuration passed it. Routes to hosts that `HOST_TOKENS` does not have are refused. A
  configuration of the management command still cannot be installed.
- Bot and daemon can be installed on the same Windows host from the same release.
- Native fixes for the service update: restart actions can be cleared, and a
  corrected clock no longer looks like a restart of the computer. Both need a new native build.
- Every Windows service install was refused after the release was published. Fixed
  together with the defects behind it: two unrelated configuration fingerprints were
  compared, the release was not protected before the trial, `status` and `uninstall`
  refused an installed service, and an uninstall left a store that could not be opened.
- The stop check waited for a process-tree answer that the native code never gives. It
  now checks that every process captured before the stop has ended.
- The first activation step was refused, because its state matches neither of the two
  recorded service configurations. It is now compared with the planned one.
- An uninstall refuses a stopped or changed service before it writes anything, and
  `status` reports a removed service as absent.
- A bot `.env` made from the shipped example was refused, because it contains
  `GJC_REMOTE_REQUIRE_ALLOWLIST`, `GJC_REMOTE_DEBUG` and an empty `CHANNELS_CONFIG`.
  These are now accepted. The launch still decides the channel map path, so every
  `DOTENV_` option is refused in the file and in the service environment. The start
  guard is part of the release, so this needs a new release.
- The native code now sets the preshutdown timeout that the install compares, accepts a
  local service account that Windows reports as `.\user`, and accepts a stop that Shawl
  reports late. Each of these could stop an install or uninstall and leave a service or
  published files behind.
- Tested only with a fake SCM. The native changes need a new signed build, and three
  steps of an install are still open (see `docs/deployment/platforms/windows.md`).

### Linux bot install and uninstall, not available yet

- The bot can be installed and uninstalled through `gjc-remote-service` in a test
  composition on Linux x64. The default package still refuses with
  `SERVICE_UNSUPPORTED`, and no complete install has run on a real host.
- Fixed for that path: an install that was refused after the bot was already
  running and enabled, an uninstall that was refused before it stopped the bot,
  and a removal that failed when systemd omits properties of the missing unit.
- A Linux uninstall now checks the installed service before it opens its journal,
  so a stopped or changed service is refused without a write instead of blocking
  later operations.
- The bot install may take 30 minutes to publish its release instead of 10. Every
  other install keeps the 10 minutes. One measured publication took about 17 minutes.
- Started by the published systemd unit, the bot now logs its listener, Discord and
  host connection changes as structured events. The bot install succeeds only when they
  show the listener, the Discord session and every configured host.
- The bot install checks `bot.env`, the channel map, the runtime, the account, the
  folders and the port before it writes anything. It repeats all but the port check
  before the start.
- The bot supports `status`, also after its removal.
- `recover` finishes an interrupted bot uninstall, also after a reboot, a crash or a
  failed stop. It withdraws an interrupted or failed install, so that the bot can be
  installed again on that host.
- `update` moves a running bot to a newer release, and `rollback` goes back to the previous
  one. If either fails or is interrupted, `recover` brings the old bot back, or finishes the
  operation if only its last records were missing.
- Fixed for that path: an update replaced the unit before it stopped the old bot and was
  then refused, a second update and every rollback failed after the new bot was active,
  and a release could not be installed again after a rollback.
- Each update made the next one slower, until a bot that becomes ready late could miss the
  60-second limit. A Linux command now reads a journal entry again only when its size or
  times have changed. This needs a new native build.
- A start waits while the new process waits for the disk, and a bot that ends in its
  trial is reported as a failed trial.
- The Windows and Linux service events now also report a Discord connection that is
  lost and being resumed.
- A host label can no longer start a new line in the bot log.

### Less repeated work in the Linux release inspection

- While reading a release, the native reader no longer looks up account groups
  for a parent directory without extended ACL entries that gives group members
  and everyone else the same access. Such a directory is accepted or refused as
  before, with two rare exceptions: a group lookup that itself fails no longer
  refuses it, and an account deleted during one check is noticed at the next
  check.
- The private successor controller checks its CONTROL root once per lock gate
  instead of three times. All three locks are still checked each time.
- The effect on the inspection time has not been measured on a guest yet.

### Slow SDK session cleanup

- A session without a managed profile no longer blocks its directory until the
  daemon restarts when SDK cleanup takes longer than 5 seconds but completes.
  Callers get `SESSION_RETIREMENT_PENDING` instead of
  `SESSION_RETIREMENT_FAILED`, and the directory and its session slot are
  released when the cleanup ends. If the cleanup of a session that was in use
  fails, its directory stays blocked as before.
- The daemon logs when an SDK cleanup passes its limit, with the running step if
  the SDK reports one.
- A cleanup that fails after a caller was told it is pending no longer ends the
  daemon as an unhandled rejection. Its cause is logged.
- Retiring a workspace receipt no longer waits without a limit for an
  unfinished cleanup.

### Native service update candidate preparation

- Prepare `0.4.0-rc.16` (sequence 16) with SDK 0.20.0 and native contract
  5.3 unchanged. The Linux first-install verifier still checks the original
  signed rc.15 payload against its pinned contract. This does not authorize
  signing, publishing or transitioning between native builds.

### Windows service release candidate preparation

- Prepare application `0.4.0-rc.15` (sequence 15) for SDK 0.20.0. The
  existing rc.14 tag and artifacts remain unchanged. This metadata change
  does not qualify an installation or publish a release.

### SDK 0.20.0 source candidate — scoped Windows qualification passed

- On `feat/sdk-0.20.0-upgrade`, coordinate official unpatched
  `@gajae-code/coding-agent`, `agent-core` and `ai` 0.20.0 dependencies,
  lockfile, native SDK contract and Docker pins atomically. Official package SRI
  and six source-byte comparisons were independently verified; config schema 2
  and transcript 5 source markers are unchanged.
- Resolve the divergent-planner failure through official per-workDir profile
  activation, preserving real model/planner/provider and creation-order
  isolation. Resolve Ask quarantine by translating structured SDK options (`{selected: [label]}`, `{decision: d}`)
  to unchanged scalar wire choices; request-changes uses JSON comments, not a
  one-click choice. Reject legacy scalar SDK options rather than falling back.
- Final Windows Node 26.12.1 root `npm test`: **3120 total, 3108 pass, 0 fail,
  12 skip** (scripts 165; bot 377; daemon 1332 pass/2 skip; native 1031 pass/10 skip;
  shared 203). Bun 1.4.4 full daemon: **1186 pass, 0 fail, 2 skip**. Four focused
  SDK files: Node **328 pass**, Bun **213 pass**, zero failures. Real canonical
  imports, all SDK contract cells and isolation in both creation orders passed.
  Reviews 24/profile and 25/codec APPROVE; 26/diagnostics' initial two P2s
  (promise identity/evidence truncation) were fixed, regression-tested and
  re-reviewed APPROVE. Initial failed attempts remain historical evidence.
- Consume ONE newly user-authorized canonical provider local-smoke: existing
  configured profile, A→B→A, three `SMOKE_OK` prompts, exit 0; all invoke terminals,
  heartbeat and profile activation assertions passed. Owned temporary A/B configs
  disabled SDK request/stream retries, background memory and compaction;
  `GJC_NO_TITLE=1`, no model query or automatic rerun. Identity-checked owned-root
  cleanup succeeded after child exit without deleting global SDK state. The grant
  is **CONSUMED**; future calls require a fresh grant. This BASIC same-profile
  proof does not qualify divergent real profiles/tenants or provider-backed active
  controls, fix #247/#7412, or close #231/#247; #7412 remains unresolved.
- Keep Bun conversion, 15 held native Bun failures, two held snapshots and runtime
  pins (service/bot Node 26.7.0; daemon/producer Bun 1.4.2) separate and unchanged.
  Prior 0.19/0.18 receipts below qualify only their original cohorts. No deployed
  Bun 1.4.2 SDK 0.20, Linux/macOS/Docker, SCM, signing, production or rollback
  compatibility qualification or release approval follows from these local receipts.
  CI evidence must come from the corresponding PR checks.
- Classify matching tracked `removed/refused` receipts as failed nonexecution,
  not revocation, successful cancellation or contract corruption. Contradictory receipts
  still fail closed; bounded regression checks preserve the owning root/session.

### Windows boundary admission and streamed-input contracts (issue #240)

- Validate Windows trial boundaries against one coherent, already-admitted
  provisional final manifest/resource pair or the matching current final pair.
  Keep the boundary bound to the trial OS fingerprint while final metadata
  matches the declared final OS fingerprint and exact service/manifest proofs;
  predecessor current metadata is not substituted for the provisional manifest.
- Preserve refusal when reopened pending state has no selectable final pair.
  No journal-only authority, metadata reconstruction/re-admission, phase
  expansion, or relaxation of role, CAS, epoch, cursor or deadline checks.
- Reuse the canonical CLI error-message table for entrypoint refusals so
  oversized streamed stdin emits one `SERVICE_INVALID` usage receipt instead
  of throwing during strict serialization. Preserve byte limits, early stream
  closure, no lifecycle dispatch and sanitized output.
- These are source/model corrections, not real SCM/systemd, provider, signing,
  deployment or complete Windows driver-to-store qualification.

### Windows startup-proof resource-domain repair (issue #240)

- Bind the Windows startup proof's `resourceProof` to the admitted transaction's
  service resource proof, not its trial platform-configuration fingerprint.
  Trial and final platform fingerprints remain in their existing OS-evidence
  fields; protected-store, epoch, cursor and readiness guards are unchanged.
- Separate source renderer/driver availability from signed deployment and real
  systemd/SCM qualification. That producer-only repair did not address the
  trial-boundary/provisional-metadata mismatch; the admission repair above
  covers already-admitted same-session pairs, not new recovery authority.
  Neither repair authorizes service, account, ACL, signing or deployment work.

### Recovery success receipt contract repair (issue #240)

- Return the exact `recover` result from successful trial completion,
  activation resumption and uninstall recovery: `operation: recover`,
  transaction identity/fingerprint and the actual write count, without the
  mutation-only `serviceGeneration` field. Preserve the original mutation
  operation and generation in the transaction journal.
- Keep strict CLI validation unchanged so a completed recovery is not rejected
  as `SERVICE_INVALID` with zero writes merely because its producer returned
  the original mutation's result shape. Admit a schema-valid uninstall
  transaction whose absent final proof has generation zero while its transaction
  generation remains positive; stable final proofs still match the transaction
  generation. This source repair does not add a new
  disruption-acknowledgment guard or qualify real systemd/SCM recovery.
- The `recover` that replayed the journal head is removed. No product path used it
  any more: `recover` decides by what the host shows now.
- The collectors of unused releases and staging folders and their cleanup records are
  removed. No command used them, so published releases stay on the host as before.

### Uninstall absent-final generation repair (issue #273)

- Construct an uninstall's absent final proof with service generation zero,
  while retaining the incremented generation on its transaction, tombstone and
  reference record. Stable install/update/rollback final proofs keep their
  incremented generation; absent-proof validation and ownership/CAS/journal
  admission remain unchanged.
- This is a source correction with modeled regression coverage, not evidence
  of an actual systemd/SCM uninstall or permission to modify installed services,
  accounts, credentials, ACLs, signed releases or deployment state.

### Tracked live-input integration (issue #231; historical SDK 0.19.0 receipts)

- Integrate active steering/follow-up through official SDK 0.19.0's public
  `submitUserMessage` admission/execution/terminal/cancel lifecycle. Retain idle
  prompt-equivalent behavior and serialized root/model operations.
- Correlate stable submissions with observed run cohorts and genuine terminal
  outcomes instead of message text, private queue hooks or unrelated terminals.
  Per-queue sequential delivery does not imply independent runs or global FIFO.
- Separate root execution/result proof from coalescible SDK readiness: the exact
  public Agent terminal plus that root's settled public prompt can prove its
  result, without synthesizing tracked receipts or transferring gate authority.
- Preserve deliberate gate ownership, bounded ambiguity refusal and shared-run
  safety. Only positive queued removal proves `cancelled_before_start`; losing
  the dequeue race or executing work remains `cancellation_pending`.
  Promoted-overlap gates lacking a public immutable owner bridge are refused
  with `SDK_TRACKED_INPUT_GATE_OWNERSHIP`, not claimed as supported.
- Remove the obsolete blanket `SDK_LIVE_CONTROL_UNSUPPORTED` runtime error
  contract. Current integration evidence is tracked separately from historical
  SDK-adoption receipts in `docs/daemon-workspace-verification.md`.
- Post-review Windows focused **474/474** and unrestricted workspace **2897 tests,
  2887 pass, 0 fail, 10 existing skips** passed with credentialless mock providers.
  Five prior independent review lanes plus final test-correction review statically
  **APPROVE**; this is not independent runtime evidence. Exact-head CI is pending.
- Scope the consumed-PASS basic-root provider smoke to **PRE-REVIEW source only**;
  later router/fatal-retirement fixes and final test corrections were not provider
  rerun. Never replay it or treat it as current-source, active-control provider or
  profile/tenant isolation qualification. See the
  [current evidence ledger](docs/daemon-workspace-verification.md#current-tracked-input-evidence).
  Issue #231 remains **OPEN**; universal promoted gates remain unsupported.
- No SDK fork, real-provider grant reuse, selective running abort, issue closure,
  merge, release, signing, installation or deployment is implied.

### SDK 0.19.0 adoption-only source upgrade (PR #274)

- Pin official unpatched `@gajae-code/coding-agent`, `agent-core`, and `ai`
  to 0.19.0. Align the lock graph, native SDK contract version/integrity,
  Docker lock digest and SDK labels, and credentialless contract probes.
- Keep config schema 2 and transcript version 5, verified against the
  published source. Preserve fail-closed active controls and cancellation
  containment; upgrading the SDK does not qualify new adapter behavior.
- Separate current source verification from historical 0.18.12 receipts.
  Upstream #6578 is closed; #6700 closed without merging, and the 0.19.0
  release includes the actual guard repair #6970. Inclusion is not local
  workflow-gate qualification. The existing uninstall generation defect is
  tracked separately in [#273](https://github.com/kogangdon/gjc-remote/issues/273).
- No application release identity, signed asset, installed service, account,
  credential, or host ACL is changed. The SDK source upgrade does not authorize
  rebuilding or signing under an existing immutable release tag.

### Service lifecycle manifest-fingerprint domain repair

- Fix `service-lifecycle.js` writing the application deployment-manifest
  fingerprint into the final proof's `manifestFingerprint` while the store
  guard (`accept_provisional_metadata`) requires the service manifest
  self-fingerprint, which refused every genuine install/update/rollback with
  `SERVICE_SCOPE_MISMATCH` (first observed by the attempt-20 native-lineage
  reinstall proof). Build the provisional manifest before the final proof and
  bind `final.manifestFingerprint` to its self-fingerprint.
- Add a lifecycle-level regression test that doubles the store guard's seven
  comparisons against the real mutation flow; store unit tests construct
  `final` in the correct domain and could not see this coupling defect.

### Install-phase rc.14 release preparation

- Select distinct application `0.4.0-rc.14`, local tag `v0.4.0-rc.14` and
  sequence 14 after fresh supported read-only floor evidence (application and
  Shawl floors committed 0 / reserved 0, no active reservation) and immutable
  tag observation (rc.13 `bf5c6b04` -> `87a4d969` and rc.11 `116b60ca`
  immovable; no rc.14 ref exists). Include PR #269's creation-accounting repair
  and PR #270's owned Win32 lineage scopes with fail-closed receipts.
- Align contract, builder, managed workspace, lock, producer/verifier fixture,
  image and docs metadata while retaining official SDK 0.18.12, native-control
  2.1.0 (contract 5 revision 3), N-API 8, Bun 1.4.2 and existing
  trust/dependency inputs.
- Preserve signed local rc.12 at `6af3ef0b`, local rc.13 at `87a4d969` and
  rc.11/rc.10 assets. The new local-only immutable tag must identify
  independently reviewed, CI-verified final main; an unsigned candidate does
  not admit signing, installation, protected-operation custody, recovery or
  connected bot readiness.

### Installation-contract release preparation

- Select distinct application `0.4.0-rc.13`, local tag `v0.4.0-rc.13` and
  sequence 13 after supported read-only application/Shawl floor and immutable
  local/remote tag observations. Include PR #267's independent trial/final
  resource identities, separate Shawl manifest authority, authenticated initial
  metadata-pair admission and durable recovery-phase contract repairs.
- Align managed workspace, lock, producer/verifier, fixture, image and docs
  metadata while retaining official SDK 0.18.12, native-control 2.1.0 (contract
  5 revision 2), N-API 8, Bun 1.4.2 and existing trust/dependency inputs.
- Preserve signed local rc.12 at `6af3ef0b` and rc.11/rc.10 assets. The new
  local-only immutable tag must identify independently reviewed, CI-verified
  final main; an unsigned candidate does not admit signing, installation,
  protected-operation custody, recovery or connected bot readiness.

### Distinct local reinstall release preparation

- Select application `0.4.0-rc.12`, local tag `v0.4.0-rc.12` and sequence 12
  coherently across the closed producer/verifier contract, application
  workspaces, lock metadata and managed image defaults. Keep native-control
  2.1.0 (contract 5 revision 2), official SDK 0.18.12 and trust roots unchanged.
- Preserve immutable rc.11/rc.10 identities and assets. The new local release
  tag follows independently reviewed, exact-head-CI-gated source landing and
  identifies the final main merge. This source change does not publish a release
  or admit signing, protected installation, recovery or credential use.
- Cover previous-release rejection and final-merge versus premerge-tag source
  binding without weakening clean-tree, signature, sequence or archive checks.

### SDK 0.18.12 source upgrade

- Pin official unpatched `@gajae-code/coding-agent`, `agent-core`, and `ai`
  to 0.18.12 through the daemon dependency and lock graph. Align Docker and
  native SDK contract defaults/integrity; published and signed assets remain
  unchanged. No local upstream source or `node_modules` patch is included.
- Adapt public router/lifecycle imports and add credentialless SDK regressions
  for genuine exact-once cancelled terminal/no continuation, public resource
  close, workflow ownership/fail-closed gates, and child-session scratch versus
  process-lifetime native-loader cache cleanup. Active live controls remain
  fail-closed; active cancellation remains nonterminal `cancellation_pending`.
- This is the SDK-only main-based implementation. Separate native lifetime,
  ACL, publication, construction, and fixture repairs are excluded and deferred.
  Post-admission parent Windows focused tests passed 333/333 (zero skips); bounded workspace
  verification recorded 2704 tests, 2700 pass, zero fail, and four skips under
  nine explicit historical authority exclusion patterns. Skips are not passes;
  the exclusions are not represented by just those four skips. Actual isolated
  Linux credentialless tests passed 248/248 without provider calls. The two
  original P2s and owner-admission follow-up are verified and independently cleared;
  the fixture retains actual teardown/admission owners and SDK startup-cleanup
  diagnostics. The first five sentinel failures remain preserved. Source
  event-target redaction resolved them without weakening assertions.
  The separate Windows FIFO 100 ms wall-clock flake remains recorded as
  `artifacts/sdk-first-0.18.12-admission-focused.json` (333 tests, 332 pass, 1 fail).
  Only that gated ordering test uses Node mock `setTimeout`; actual timeout tests
  are unchanged. The subsequent admission2 focused and Linux runs passed.
- One separately authorized native Windows provider smoke passed using the
  existing `codex-eco` profile via child-only override: three exact `SMOKE_OK`
  responses in A-B-A order, heartbeat and three invoke-terminal assertions,
  exit 0, and the ephemeral relay port free afterward. No optional model query
  or wrapper retry ran. This smoke was not repeated after fixture/test-only changes;
  production SDK runtime/package/lock are unchanged. Main native code was freshly built unchanged; this is
  same-profile continuity, not a fix for #247 or profile/tenant isolation.
- The four local, unshipped runtime receipts are `artifacts/sdk-first-0.18.12-admission2-focused.json`,
  `artifacts/sdk-first-0.18.12-admission2-workspace.json`,
  `artifacts/sdk-first-0.18.12-admission2-wsl-final.json`, and
  `artifacts/sdk-first-0.18.12-provider-smoke.json`; see the current SDK-only
  section of [the verification matrix](docs/daemon-workspace-verification.md)
  for exclusions and evidence limits. Each run qualifies only its exact pins;
  local receipts alone do not approve landing.
  Earlier combined-worktree results and private native fixture results do not
  qualify this tree. `artifacts/sdk-first-0.18.12-final-review.json` records
  independent static agent review **APPROVE**, with zero P0/P1/P2; it is not
  independent runtime or CI/merge/deployment approval. Exact-head CI/landing is
  tracked in [PR #265](https://github.com/kogangdon/gjc-remote/pull/265); the final
  follow-up is not yet committed/pushed, and CI/merge completion is not claimed.
  Upstream workflow guard issues #6578/#6700 remain unresolved; #6763's approval
  binding is not that repair. No standalone abort support is inferred. Existing
  phase gates remain open: no Docker/image, release, security, native/service,
  fault/OOM/noDump, installation, deployment, or isolation qualification.

## [0.4.0-rc.11] - Unreleased source candidate

Application `0.4.0-rc.11` / tag selection `v0.4.0-rc.11` / release sequence 11
is preparation only, not a published, signed, or deployed release. This candidate
includes the fixes merged in PR #263 at `c4a2ebe5`.

### Added

- Explicit Windows management-only inventory-base provisioning through
  `provisionInventoryBases({ roles })` and `gjc-remote-inventory provision-bases`.
  The operation requires the existing witnessed platform container and creates
  only its fixed `native` and `native-reader` children. Existing objects are not
  adopted or repaired; ordinary publishers and readers never provision them.
- Native-control source version 2.1.0, contract 5 revision 2, adds the
  `provision_inventory_bases(roles)` capability. N-API 8 and SDK 0.16.7 are unchanged.

### Fixed

- Hash compatibility directory listings within limits derived from the
  already-bounded inventory size, rather than the smaller generic JSON node
  limit. Preserve canonical digests, inventory limits, and exact ACL checks.
- Validate SDK provenance sidecars against the observed installation tree and
  pass the exact package-facts record required by production dependency
  validation. Preserve signature, physical-identity, and package-byte checks.

### Verification limits

- Isolated CI run [37167043415](https://github.com/kogangdon/gjc-remote/actions/runs/37167043415)
  and main CI run [37167663638](https://github.com/kogangdon/gjc-remote/actions/runs/37167663638)
  qualified the source Windows inventory-base operation: four writes, exactly
  four explicit ACEs per parent with M/D ownership, native directory flush,
  unchanged container/witness, and duplicate refusal with zero writes.
- The three standard CI role users (bot, recovery, daemon) are authorized only
  on disposable GitHub-hosted Windows VMs, not on local or production hosts.
  This is source-CI evidence, not production M/D flush or account qualification.
- Native-control is 2.1.0 (contract 5 revision 2); SDK 0.16.7, N-API 8, and
  Bun 1.4.2 are unchanged. Signed/live rc.10 remains immutable at source
  `56de3e3eb77530fe5380b02870e2ad087412ea6a`, with native-control 2.0.0
  (contract 5 revision 1) and SDK 0.16.7. Existing rc.1 through rc.10 assets
  are not replaced by this candidate.
- This preparation does not establish publication, signing, deployment, SCM
  installation or startup, production account provisioning or M/D flush,
  mapping authority, reboot, power-loss durability, or provider health.

## [0.4.0-rc.10] - 2026-10-03

### Fixed

- Correct Windows service-driver pre-journal handling so valid opaque native
  lock handles are not rejected because of their JavaScript-visible shape.
  Remove the unnecessary JS driver lock-handle input and shape check; authority
  validation and lock lifetime remain at the existing native/session boundary.
- Project the already-exported `read_win32_boot_clock` through the
  `serviceNative` role facade without adding a native ABI capability, and fix
  native observation-directory EOF handling so complete enumeration reaches
  canonical ordering for ordinary mixed-case SDK directories.
- Separate read-only Windows launch planning from materialized artifact
  validation. Planning accepts future signed publication paths; service creation
  and launch changes still require the published bytes and exact ACLs. Runtime,
  configuration, log, and SDK security checks remain mandatory during planning.

### Verification limits

- rc.10 was signed, published, and deployed from immutable tag source
  `56de3e3eb77530fe5380b02870e2ad087412ea6a`. Installed payload and preserved
  state verification passed, and the foreground bot connected to Discord.
  Canonical Windows service installation subsequently refused with zero writes:
  SDK compatibility listing hashing exceeded the generic JSON node limit.
- Native-control remains 2.0.0 (contract 5 revision 1), and SDK 0.16.7 is
  unchanged. Signed service startup, shutdown, reboot, and power-loss
  qualification remain separate evidence.

## [0.4.0-rc.9] - 2026-10-01

### Fixed

- Hash full-size signed application inventories within the existing deployment
  inventory bounds (32 MiB, depth 16, and 600,032 JSON nodes) for both
  canonical inventory hash operations.
- Wrap immutable dependency errors in a lifecycle-owned error instead of
  mutating them, preserving the safe error code, ambiguity status, and
  accumulated session/driver write accounting.

### Verification limits

- Published rc.9 application archives and fresh signed native-control outputs
  came from the exact immutable `v0.4.0-rc.9` tag commit and its successful
  main-CI promotion inputs; the known fix parent `8bfcb91` was not a release
  source.
- rc.9 was deployed; its CLI and SDK archive contents matched the signed
  release, application signatures were verified, and protected ACLs were
  verified. The canonical Windows SCM install was still refused before journal
  creation with `SERVICE_INVALID` and zero writes: the JS driver rejected valid
  opaque native lock handles. No SCM mutation, service installation, or service
  qualification occurred.
- Native-control remains 2.0.0 (contract 5 revision 1), and SDK 0.16.7 is
  unchanged. Signed service startup, shutdown, reboot, and power-loss
  qualification remain separate evidence.

## [0.4.0-rc.8] - 2026-10-01

### Fixed

- Move Windows inventory and daemon-reader state under the OS-derived
  `<OS-drive>:\gjc-remote` tree shared with service state (PR #259, source
  `91fe87f7baa5b8da9e501f1f74f77ee7385bab76`). Preserve role-specific owners,
  protected ACLs, no-reparse checks, and NTFS directory-flush requirements.
  There is no ProgramData fallback or migration; Linux paths and behavior are
  unchanged.

### Verification limits

- rc.8 was published and deployed. This does not establish Windows service
  installation or qualification; signed service startup, shutdown, reboot,
  and power-loss qualification remain separate evidence.
- Native-control remains 2.0.0 (contract 5 revision 1); rc.8 used fresh native
  signing inputs from its exact source commit. Published rc.7 and earlier
  artifacts remain immutable and must not be reused as rc.8 native inputs.

## [0.4.0-rc.7] - 2026-10-01

### Fixed

- Fix Windows retained-handle deletion (PR #257): use `ReOpenFile` to obtain
  an independent file instance bound to the retained handle, then apply POSIX
  unlink semantics. Deletion does not depend on garbage collection or use a
  fallback path.

### Verification limits

- This entry prepares a new release candidate; it does not claim publication,
  installation, or deployment qualification. Signed service startup, shutdown,
  reboot and power-loss qualification remain separate evidence.
- Native-control remains 2.0.0 (contract 5 revision 1); rc.7 requires fresh
  native signing inputs from its own source commit. Released rc.6 and earlier
  artifacts remain immutable and must not be reused as rc.7 native inputs.

## [0.4.0-rc.6] - 2026-09-30

### Fixed

- Match Windows management-auth private ACLs to effective roles (PR #255):
  require explicit full-access grants only for management and SYSTEM, omitting
  zero-rights bot and recovery ACEs. Preserve exact owner, mask, protected-DACL,
  and non-inheritance checks; extra or missing grants remain rejected.

### Verification limits

- This entry prepares a new release candidate; it does not claim publication,
  installation, or deployment qualification. Signed service startup, shutdown,
  reboot and power-loss qualification remain separate evidence.
- Native-control remains 2.0.0 (contract 5 revision 1); rc.6 requires fresh
  native signing inputs from its own source commit. Released rc.5 and earlier
  artifacts remain immutable and must not be reused as rc.6 native inputs.

## [0.4.0-rc.5] - 2026-09-27

### Fixed

- Move Windows service-only storage to `\gjc-remote` on the native OS-derived
  installation drive. Preserve inventory/native-reader ProgramData paths,
  Linux paths, exact ACL/identity checks and directory-flush requirements.
  Existing ProgramData service state is not migrated or used as a fallback.
- Initialize a genuinely absent service store on validated first install,
  requiring zero expected generation and sequence floors and null resource
  proof. Preserve partial-state refusals and fenced CAS for creation races.
- Normalize drive-root Windows installations and lowercase drive letters
  before composing fixed service paths.

### Verification limits

- Source/model regression tests, an unsigned Windows native audit build and
  read-only path planning passed. Signed service installation, startup,
  shutdown, reboot and power-loss qualification remain separate evidence.
- Native-control remains 2.0.0 (contract 5 revision 1); rc.5 requires fresh
  native promotion inputs from its own source commit. Prior signed releases
  must not be overwritten or reused as rc.5 native inputs.

## [0.4.0-rc.4] - 2026-09-27

Supersedes the unpublished `v0.4.0-rc.3` draft, whose native addon cannot
qualify Windows services (see Fixed).

### Windows production service-host composition (source level)

- Compose the Windows x64 direct lifecycle CLI from one operation-scoped host
  producer. It captures protected `.env`, runtime-config, scope-catalog, and
  runtime-binary authority through native read-only roots, and derives the
  exact Launch from signed `windowsServiceBootstrap` release metadata.
- Add the signed same-process service bootstrap guard with the Node 26.7.0 /
  Bun 1.4.2 runtime policy. Bot and daemon now report real startup events, and
  the two-family Shawl log observer lives in native contract 5 revision 1
  (native 2.0.0, application 0.4.0-rc.4).
- Add the credential-free `smoke:windows-host-fixture` foreground fixture.
  The native addon was only compiled unsigned for local audit; none of this is
  signed-addon, SCM, account/ACL, reboot, or actual service lifecycle evidence;
  those qualifications remain separate human-gated steps.

### Fixed

- Fix two native defects that made Windows install/status/start fail on every
  host. Native access
  checks now pass owner, group and DACL to `AuthzAccessCheck`/`AccessCheck`
  (a DACL-only descriptor made every bootstrap-anchor proof and service
  self-observation refuse with `SERVICE_ACCESS_DENIED`), and the daemon
  `.bunfig.toml` read uses a 1-byte bound instead of the invalid 0
  (`SERVICE_INVALID`). Found by `v0.4.0-rc.3` live SCM qualification; requires
  a new signed native addon and live requalification. The Windows guide now
  documents the working-directory ancestor ACL precondition.

## [0.4.0-rc.2] - 2026-09-25

### Signed native verification and candidate preparation

- Add manual verification of existing production-signed native inputs on Linux
  x64, Linux ARM64, and Windows x64 with Node 26.7.0 and Bun 1.4.2. Validate
  trusted source runs, production signatures, hashes, capability contracts,
  real loader behavior, and tamper rejection without private keys or deployment.
- Align application workspace versions and the canonical candidate builder
  contract with `v0.4.0-rc.2`; align the tag workflow with the Bun 1.4.2 producer.
  Candidates remain draft prereleases, not service lifecycle or GA evidence.
- Bound smoke heartbeat timeout configuration and require a pong from the
  current connection using monotonic deadlines. The intermittent real-SDK
  disconnect investigation remains deferred in issue #247; this is not a
  claimed fix for its underlying cause.

### Native addon build reproducibility

- Windows Release linking now preserves the intentional node-gyp option
  replacement while adding `/Brepro` and `/PDBALTPATH:%_PDB%`, making
  linker-controlled PE/COFF metadata deterministic and removing the embedded
  absolute PDB path without reintroducing LLVM-only options that MSVC rejects.
- CI now retains unsigned native-control signing inputs for `linux-x64`,
  `linux-arm64`, and `win32-x64` under explicit OS-and-architecture artifact
  names. Reproducibility applies only to clean builds with the same pinned
  toolchain and checkout path; it is not independent source provenance or a promise across
  toolchain versions.

## [0.4.0-rc.1] - 2026-09-17

### SDK 0.16.7 upgrade

- `@gajae-code/coding-agent` is pinned to **0.16.7** in `daemon/package.json`
  and `bun.lock` (root integrity
  `sha512-rqhs7FELytNw0zfumqroc5EaVrtEUccGGp4YNpFbycF89o+Q+dzWWof1uRVnZvS+GLzCKR9psWZiDEacJzXY7A==`).
  The published 0.16.6 → 0.16.7 tarball diff is one upstream fix
  (`gjc --smoke-test` no longer leaves its isolated-shell worker behind) plus
  the `@gajae-code/*` workspace version bumps; the daemon does not use that
  surface. No SDK API the daemon consumes changed.
- The live-control containment introduced with 0.16.6 stays in force unchanged:
  the `#scheduleNonAdmittedQueuedContinuation` wakeup from upstream
  [#5371](https://github.com/Yeachan-Heo/gajae-code/pull/5371) is present on
  upstream `dev` but absent from both the `v0.16.7` tag and the published
  `@gajae-code/coding-agent@0.16.7` tarball, and
  [#5429](https://github.com/Yeachan-Heo/gajae-code/issues/5429) remains open.
  Active-prompt `steer` / `follow_up` keep rejecting with
  `SDK_LIVE_CONTROL_UNSUPPORTED`; the real-SDK oracle re-verifies this against
  the installed 0.16.7 package.
- Managed pins updated together: daemon Docker `LOCK_SHA256`
  (`ac42d7875284b92183670dc96d30084627edb5a14f5563c3815f6aec61923e40`) and SDK
  version guard/label, `deploy/native/release-contract.json` `sdk` block and
  the service-release builder's pinned `lockIntegrity`, contract oracle and
  isolation probe expected versions, README/CONTEXT/SECURITY/deployment docs.
  Historical 0.16.4/0.16.6 evidence under `docs/verification/` is retained
  as-is and is not relabeled; the #62 isolation probe was rerun on 0.16.7 and
  its evidence page updated to the current run.
- `bun.lock` also picks up one unrelated catch-up hunk: the
  `@gjc-remote/native-control` workspace entry gains the `gjc-remote-service`
  bin already declared in its `package.json` on `main`. No dependency changes.

### Removed

- `@gjc-remote/shared/deployment-envelope` no longer exports
  `assertDeploymentSequenceAdmission`, `buildDeploymentSequenceFloor`,
  `validateDeploymentSequenceFloor`, or `deploymentSequenceFloorFingerprint`.
  They had no caller; release-sequence admission is enforced only by the
  protected service store's reservation path, which additionally binds the
  retained transaction identity.

### Native service lifecycle contract (Issue #240)

- Document the `@gjc-remote/native-control` `gjc-remote-service` boundary with
  exactly six operations: `install`, `status`, `update`, `rollback`,
  `uninstall`, and `recover`. The request is strict UTF-8 JSON on non-terminal
  stdin; `status` is read-only and reports zero writes.
- Pin Bun 1.4.0+ for the daemon and Node.js 26+ for the bot and lifecycle CLI.
  `CHANNELS_CONFIG` is an absolute path to preprovisioned external state, and
  daemon service identity derives from the exact `HOST_ID` plus its full
  lower-case UTF-8 SHA-256 suffix.
- Record immutable content-addressed release and predecessor pins, signed
  application/Shawl asset requirements, byte-preserving external state, and
  proof-bound recovery/manual-cleanup behavior. No drain, migration, or
  automatic repair is implied.
- Specify executable trial semantics: Linux disabled/unmasked with `Restart=no`
  and no activator; Windows demand-start with empty actions; controller death
  does not auto-stop a trial. Startup evidence is distinct from live health.
- Clarify that G003 fake-driver/model evidence is not disposable-host,
  production-signing, SCM, or systemd proof. Windows log/tree ABI gaps and
  Linux shared-template/opaque zero-reference ambiguity remain safe refusals.

### Gate presentation protocol

- Negotiate `gate_presentation_v1` with the terminal-disposition and invocation-
  cancellation capabilities before serving a gate-capable invoke. Bot and daemon
  deploy lockstep; a mixed peer fails closed before execution.
- A workflow gate starts daemon-side as `awaiting_presentation`, owned by its
  exact `ownerId`, `gateId`, and `presentationId`. The bot first renders a
  bounded Discord gate message with the complete wire-bounded prompt and
  options attached, then sends `present_gate`. The gate is answerable only
  after the exact accepted `gate_presentation_result`; presentation and
  abandonment receipts are nonterminal.
- Gate answers bind the exact request, gate, and presentation identifiers to
  the original Discord gate message, channel, and initiating user. Buttons or
  select menus are used where suitable; free text must be an exact reply to
  that gate message. Ordinary channel messages never answer a gate. The
  original gate message is edited through Answering, Answered,
  Rejected—retry available, Expired, Replaced, and Disconnected states.
- Presentation send failure or timeout abandons the still-open exact gate with
  `abandon_gate` and separately requests `presentation_failed` cancellation.
  Neither request claims that active SDK work was interrupted. An accepted
  answer receipt alone retires the exact presentation; a rejected receipt
  re-enables that exact gate for retry.
- Duplicate presentation, abandonment, and answer attempt IDs replay their
  exact prior receipts. Conflicting reuse policy-closes the socket. Bounded
  receipt/presentation capacity fails closed without evicting live entries.
  Oversized gate protocol content is refused and quarantined rather than
  silently truncated; Discord's inline preview is bounded while the complete
  wire-bounded prompt and options remain in its attachment.
- On daemon socket close, exact socket-generation owners are synchronously
  gate-quarantined before cancellation retirement and reconnect scheduling.
  Existing #234 disposal containment remains separate.

### Invocation cancellation and terminal disposition protocol

- Negotiate both `terminal_disposition_v1` and `invoke_cancellation_v1` before
  an invoke. Mixed bot/daemon peers fail closed before execution; deploy the
  two components together.
- Add `cancel_invoke` receipts. The exact reasons are `idle_timeout`,
  `hard_cap`, `disconnect`, `user_cancelled`, and `presentation_failed`; the
  exact `cancel_result` outcomes are `cancelled_before_start`,
  `cancellation_pending`, `already_terminal`, and `not_owned`. A duplicate
  `cancelId` replays its exact original receipt. Request and cancellation
  tombstones are bounded and retained through the hard-cap/receipt horizon.
- A queued cancellation is revoked before SDK, provider, or tool execution,
  receives `cancelled_before_start`, and then receives the authoritative
  terminal `cancelled` frame. Active cancellation receives only
  `cancellation_pending`: SDK 0.16.6 has no supported active-control
  interruption, so the eventual natural terminal remains authoritative. A
  cancellation receipt is not terminal or quiescence proof.
- Bot idle and hard-cap expiry, `/cancel`, presentation failure, and
  shutdown/disconnect ownership transitions use that revocation path. Discord
  says interruption is unconfirmed until a terminal outcome arrives; operators
  must inspect host state before retrying. This does not restore active
  `steer`/`follow_up` or unblock #231.
- On daemon socket close, queued sibling invokes are synchronously revoked.
  Each active shared session is retired once through #234 containment; leases
  and admission fences remain until positive disposal proof, preventing owned
  work from being downgraded or adopted by a successor.
- An invoke now ends with one authoritative final `event` frame whose event is
  `invoke_terminal`, with `done: true` and no top-level `error`. The exact
  dispositions are `completed`, `failed`, `cancelled`, `paused`, `timed_out`,
  and `disconnected`; the first valid terminal frame wins. `paused` and
  `cancelled` are preserved rather than flattened into generic failure.
- `timed_out` and `disconnected` report a terminal protocol outcome, not proof
  that underlying SDK or process work stopped. A bot-local response timeout is
  likewise an unconfirmed local failure, not a daemon timeout disposition.
  On an adapter timeout, the daemon transfers its session/activity hold into
  SessionPool retirement containment tracked in #234, because work may
  continue while retirement settles.

### SDK 0.16.6 containment

- Reject `steer` and `follow_up` with `SDK_LIVE_CONTROL_UNSUPPORTED` while a
  prompt is active. The rejection occurs before SDK queue admission, preventing
  a late follow-up from hanging or being correlated with an unrelated terminal.
  Idle controls remain serialized prompt-equivalent work.
- Historical 0.16.4 evidence: the real SDK oracle observed `waitForIdle()`
  resolving with the exact executable follow-up still queued and no successor
  run after admission beyond the active run's queue cutoff. Disposal rejected
  the pending remote control without false completion. The characterization
  test passed, while its receipt recorded `BLOCK`
  (`SDK_0_16_4_LATE_FOLLOW_UP_NOT_AUTO_CONTINUED`). This receipt is old-run
  evidence, not a 0.16.6 result.
  The required repair belongs in the SDK's lifecycle-owned queue wakeup; no
  lower-level continuation bypass is included here.
- Upstream [#5351](https://github.com/Yeachan-Heo/gajae-code/issues/5351) is
  fixed on the development branch by
  [#5371](https://github.com/Yeachan-Heo/gajae-code/pull/5371), but that fix is
  absent from both the `v0.16.6` tag and the actual published
  `@gajae-code/coding-agent@0.16.6` npm tarball. The merged development source
  and the installed package are distinct evidence surfaces; issue closure does
  not alter the packaged behavior.
- Remove the adapter's dependency on internal `queuedAtDispatch` and
  `onQueuedPromoted` hooks. Upstream
  [#5429](https://github.com/Yeachan-Heo/gajae-code/issues/5429) requests a
  supported queued-input ownership lifecycle; live controls remain disabled
  until that contract is available and verified.

### Changed

- Upgrade the embedded GJC SDK to 0.16.6 and require Bun 1.4.0 or newer.
  Align CI, container base pins, lock provenance, and future observability
  recipes while retaining the existing in-process session architecture.
- Replace the retired Discord `/team` registration with `/autoresearch`,
  matching the SDK's bundled workflow catalog.
- Delegate scoped settings ownership and startup profile activation to the
  SDK's public APIs instead of cloning process-global settings.

### Fixed

- Fence every canonical workDir while an SDK session is retiring. Idle reap,
  managed receipt retirement, closed-session replacement, and late-created
  cleanup now share one fail-closed disposal contract: only positive disposal
  fulfillment permits a successor, while pending and failed retirement expose
  distinct sanitized remediation codes.
- Fail closed instead of admitting live controls through unsupported SDK
  ownership hooks; cancel prompt and gate waiters explicitly during disposal.
- Encode SDK workflow answers as structured objects and confirm acceptance
  through bounded, correlated daemon receipts. Rejections remain retryable only
  for the same live gate, without erasing successors or starting a new prompt.
  The unreleased gate-answer wire shape now requires `answerId` and exact fields;
  it has no mixed-version capability negotiation, so bot and daemon peers must
  be deployed together before the workflow-gate channel is enabled.

## [0.3.1] - 2026-08-09

### Changed

- Upgraded the embedded `@gajae-code/coding-agent` SDK from 0.12.7 to
  0.12.21, including the committed Bun lockfile and current security/provenance
  documentation. Regression suites, canonical import checks, local smoke, and
  manual bot/daemon execution passed on 2026-08-09.

## [0.3.0] - 2026-08-09

### Added

- Management mapping envelope (Issue #44): a signed authority-binding envelope
  for management-role mappings, carried under native capability contract
  version 3 (`native-control/package.json` `nativeControlContract.version`).
- Signed native addon provenance gate: `native-control`'s `loadVerifiedAddon()`
  verifies a detached signature over the build manifest against a git-pinned
  trust store (`native-control/release-keys/trusted.json`) and refuses a
  missing, malformed, or unrecognized-`keyId` sidecar.
- CI now builds the native-control addon on both `ubuntu-latest` and
  `windows-latest` so the retained-handle / ACL / no-follow / replacement /
  durability probes run for real on every supported platform instead of the
  whole native integration suite self-skipping.

### Changed

- Node.js `>=26.0.0` is now enforced, not just recommended, for the bot and
  the `gjc-remote-admin` management CLI: both refuse to start on an older
  Node major with a structured `unsupported_node_version` fatal instead of
  risking an unreported native crash later in startup.
- Windows process supervision decision: the previously evaluated NSSM-based
  approach is discarded. The documented decision records Shawl as the
  intended primary Windows supervisor with an `sc.exe` fallback; neither is
  implemented in this repository yet (see
  `docs/adr/0001-process-supervision.md` and `docs/process-supervision.md`).

### Prior releases

Releases before 0.3.0 (`v0.2.0`-`v0.2.4`) predate this changelog. See the
[GitHub Releases](https://github.com/kogangdon/gjc-remote/releases) and
[tags](https://github.com/kogangdon/gjc-remote/tags) for that history.
