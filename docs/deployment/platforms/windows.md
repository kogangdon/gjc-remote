# Windows deployment

On Windows x64 the checkout foreground bot uses Bun 1.4.5; registration and management tools still use Node.js 26 or later. The checkout daemon requires Bun 1.4.0 or later. Native-control additionally requires the Visual Studio C++ build tools. Windows arm64 is not an approved native-control target.

Run components independently from the repository root:

```text
npm --prefix bot run start:windows
cd daemon && bun src/daemon.js
```

Foreground operation is the operational fallback when service, provenance, or
evidence gates are not satisfied. It is not boot-managed and does not roll
back the application artifact, runtime, mapping authority, or durable state.

This launcher is for the source checkout, not a change to signed `rc.15`.
Leave `DOTENV_CONFIG_PATH` and `DOTENV_CONFIG_OVERRIDE` unset in the parent
environment. The Windows Bun foreground bot refuses either setting before
loading `bot/.env`; existing environment values take precedence over that file.
Shawl is not required for foreground validation. Its separate signature and
service lifecycle checks still apply to the official SCM path.

The second phase is a separate Windows packaging change: embed Bun in one
bot executable and one daemon executable. Neither is shipped by this change.
Before distributing them, bind each EXE and its immutable sidecars to a
build inventory; define a protected external configuration directory, explicit
mapping path and physical signed-addon/trust-store layout. The daemon also
needs the locked SDK and its platform assets. Acceptance requires both roles
to run separately without developer caches or Node/Bun on PATH, reject
missing or modified native inputs, and open a real SDK session on the daemon.
Registration alone does not exercise the lazy SDK load.

**Windows addon qualification is on hold.** In the Bun 1.4.5 guest test,
reading and verifying `native_control.node` left its NTFS ChangeTime unchanged.
Loading it produced a kernel extended-attribute update (`$KERNEL.PURGE.ESBCACHE`)
and a ChangeTime change, with unchanged SHA-256, file ID and last-write time.
The current loader refuses that transition. It checks again after loading;
this refusal withholds the exports but does not prove that initialization never ran.

A ChangeTime-only difference could be recorded rather than rejected **only**
for this addon's Windows image-loading step. Before native initialization,
a trusted loader must bind the actual mapped image to the authenticated file,
retain write/delete protection on that file, and protect its parent path from
replacement. The file identity, digest, size, last-write time and access
controls must remain intact. The current Bun call takes a path, not the
verified handle. An EA name, matching hashes before and after, or a detached
package signature alone does not supply the missing guarantee. Other files
and all other verification steps retain strict snapshot checks.

**Signing decision (foreground validation packages):** Do not generate a new
detached package signature for either the bot or the daemon during development.
This decision does not remove the existing native-addon signature check or
authorize distributing unsigned builds. Package signing can be reconsidered
for the final artifacts after runtime qualification. The checkout launchers
and signed `rc.15` service artifacts are unchanged.

## Verify portable checkout ZIPs

`npm run verify:portable-windows` verifies **already built and extracted**
archives containing stock Bun and physical checkout files. It does not build
or sign a package, install a service, provision identities or log in to Discord.
It is separate from both `smoke:windows-host-fixture` and compiled EXE qualification.

Use a trusted verifier checkout with its locked dependencies installed. Obtain
the inventory receipt and its SHA-256 independently of the ZIP. Protect the
verifier, request, expected mapping, receipts, package tree and all replaceable
parent directories against the test account and other writers. Establish NTFS
ownership, DACL, reparse-point and alternate-stream policy outside the JS verifier.
An adjacent checksum is not signing authority.

### ACL checklist when changing the run account

Windows permissions belong to SIDs, not account names. Recreating a test user
with the same name does not transfer an earlier user's grants. Check effective
access under the intended nonadministrator token, not the installer token.
In the retained guest, `lstat` succeeded but `realpath` returned `EPERM` for
`C:\ProgramData\gjc-remote\host-state` before the daemon opened its lock.
The other locations below are places to check, not additional observed failures.

| Location | Access to verify |
|---|---|
| `host-state`, its parent and existing `gjc-lifecycle.lock` | The designated daemon can resolve the path and use the lock; unrelated users cannot replace the directory or lock. Never delete the lock to fix an access denial. |
| Managed `channels.json`, control records and bot reader state | Management publishes; the bot reads verified authority and writes only designated reader state. Keep private management credentials inaccessible to the bot. |
| Extracted ZIP, native addon, signature and trust store | The role can traverse parents, read files and load its binaries, but cannot modify the payload or replace it through a parent. |
| Verifier, console helper, request and digest receipts | The role can read the inputs and execute the helper without being able to replace either the helper or its expected digest. |
| SDK profile, cache, temporary files, workspace and sessions | Use fresh role-writable test state outside the immutable package; check for files owned by a previous SID. Do not grant write access to the package as a substitute. |

Record the role, path, operation and error code, not file contents or secrets.
Distinguish an expected denial under an unrelated account from a failed
positive test under the provisioned account. Neither running as administrator
nor granting all users access demonstrates the positive case.

Example **request shape** for the non-executing `admit` stage (replace the
descriptive strings with the independently obtained lowercase digests):

```json
{
  "schemaVersion": 1,
  "stage": "admit",
  "admission": {
    "role": "bot",
    "root": "C:\\PortableQA\\bot",
    "archive": "C:\\Media\\bot-win32-x64.zip",
    "receipt": "C:\\Evidence\\bot-receipt.json",
    "receiptSha256": "<receipt SHA-256>",
    "source": "<40-character Git commit>",
    "lockSha256": "<bun.lock SHA-256>",
    "bunSha256": "<Windows x64 Bun 1.4.5 SHA-256>"
  }
}
```

From the trusted checkout, under Node 26+:

```powershell
npm run --silent verify:portable-windows -- --request C:\Evidence\request.json --request-sha256 $approvedRequestHash
```

`admit` checks the ZIP hash, extracted file membership, sizes and digests,
and the native addon's signature against the verifier's production keys. Its
PASS is **byte verification only**, not evidence of execution. No supplied
historical result can be replayed as a live PASS.

For live stages use a disconnected disposable Windows x64 guest, set
`GJC_PORTABLE_CHECKOUT_TEST=1` in the trusted launcher, and use a separate
pinned request per stage. Every live request also supplies `actorSid`,
`nodeSha256` (actual verifier Node executable), and `state` (fresh empty
absolute scratch directory writable by that nonadministrator, outside the
verifier, payload and protected inputs). Do not put tokens or passwords in
requests. Run the following stages under the indicated **actual** identities:

| Stage | Role and additional prerequisites | Evidence on PASS |
|---|---|---|
| `management` | Management account, bot ZIP | Actual native management self-test, MST only, `writes: 0` |
| `bot` | Bot account, bot ZIP, `finalizedExclusive: true` | Native BST only and the single expected verified `managed-v1` workspace route, `workDir: null`, disposition `no-route` |
| `missing-roles` | Bot account, bot ZIP; omit `roles` | `MANAGEMENT_ROLE_BINDING_REQUIRED`, unverified, empty map |
| `daemon-success` | Daemon account, daemon ZIP, prepared host state and console helper | One local text-only request, HTTP 200 at 192 KiB, exact `ZIP_LOOPBACK_OK`, completed terminal and normal Ctrl+C shutdown |
| `daemon-oversize` | Same daemon setup, new scratch state | HTTP 413 at 128 KiB, no provider-handler call, failed terminal and normal shutdown |

Both daemon stages write the same 107 KiB of ASCII text to `SYSTEM.md` in
the fresh test profile. The SDK includes it in the HTTP body; the meter does
not pad the request. The measured body must exceed 128 KiB and fit within
192 KiB. These are fixed loopback test limits, not production prompt limits.

All three mapping requests supply `configPath` (absolute managed `channels.json`),
`expectedFile` (external JSON with exactly `channelId`, `hostId`, `workspaceId`,
`mappingId`) and `expectedSha256`. For `management` and `bot` supply the four
raw Windows SIDs in `roles`: `managementSid`, `botSid`, `recoverySid`, and
`systemSid`. Provision with the documented management CLI, including the real
reader handshake and finalization, **before** checking a positive bot read.
The bot check requires the operator to exclude concurrent writers/readers
throughout the stage; its assertion is not a lock. Do not use this verifier
to complete a pending transaction or grant dispatch authority.

For the daemon stages install the [tested runtime prerequisite](../daemon.md)
and provision the normal protected host-state directory. In an administrator-
or SYSTEM-owned verifier installation, prepare the fixed console test helper
offline: compile the exact UTF-8 `PORTABLE_DAEMON_CONSOLE_SOURCE` exported by
`scripts/portable-daemon-smoke.mjs` as an x64 .NET console application at
`scripts/portable-daemon-console.exe`. Store the lowercase SHA-256 of those
UTF-8 source bytes (no BOM) and of the resulting EXE as JSON fields
`sourceSha256` and `executableSha256` in `scripts/portable-daemon-console.sha256`.
The test account must not be able to replace these files or the verifier via
their parents. Do not ship the helper inside a product ZIP.

Record each command's exit code and JSON receipt. Missing prerequisites or a
refused preflight are not passing runtime checks. These stages do not qualify
real provider traffic, a production Discord route, SCM or embedded native loading.

## Current tracked-input source contract — LOCAL qualified subset

The issue #231 source integration uses official unpatched SDK 0.19.0's public
tracked `submitUserMessage` for active `steer` and `follow_up`. Admission,
execution, and final terminal ownership are separate; admission is not execution
or completion. Sequential delivery is per SDK queue; joined requests may share
a logical run and terminal. No global cross-mode FIFO or isolated per-request
generation is promised. Idle controls remain serialized real prompts, and
root/model serial operations wait for tracked work to settle.

SDK queue cancellation must positively remove queued work before reporting
`cancelled_before_start` and terminal `cancelled`. Queued-looking revocation
may lose the dequeue race and then remains `cancellation_pending`; executing
shared-run interruption is still unqualified. Gate ownership is deliberately
scope/cohort-bound, never inferred from the most recent submitter. Genuine
primary and joined-run Ask qualify exact owner/presentation routing; ambiguous
promoted overlap has no immutable public owner bridge and fails bounded
`SDK_TRACKED_INPUT_GATE_OWNERSHIP`, without wrong-owner presentation or answer.
See the [current tracked-input evidence](../../daemon-workspace-verification.md#current-tracked-input-evidence).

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
The [SDK-only 0.19.0 evidence record](../../daemon-workspace-verification.md#current-sdk-only-0190-evidence)
records Windows focused 265/265, unrestricted workspace 2739 pass/zero fail/10
skips, canonical imports, and the then-authorized same-profile provider smoke.
That paid grant is consumed and cannot be replayed. Neither the old smoke nor
prior CI/review/landing qualifies this integration. Historical 0.18.12 receipts,
PR #265 and signed/prepared release records below do not qualify 0.19.0 or this
feature. Current local subset evidence and static review APPROVE are recorded
above; exact-head CI remains pending, with no signed-release, installation or deployment
PASS claimed. SDK version/SRI and immutable release identities
remain unchanged. This work does not authorize install/service/sign/deploy
operations, account/ACL/credential changes, or issue closure.

Aggregate oracle success does not establish standalone SDK abort support. Upstream #6578 is
closed and #6700 is closed unmerged. Repair #6970 is included in the official
0.19.0 release notes, not a local workflow-gate PASS. #6763's approval binding
is a separate change; do not bypass containment.

The existing uninstall generation/schema defect is tracked separately in
[repository issue #273](https://github.com/kogangdon/gjc-remote/issues/273)
and is excluded from SDK adoption and tracked-input integration. The SDK source change does not authorize
rebuilding, signing, or installing under an immutable old release tag.

## Service boundary

The host-local lifecycle CLI is **`gjc-remote-service`** from package
**`@gjc-remote/native-control`**. It accepts exactly `install`, `status`,
`update`, `rollback`, `uninstall`, or `recover` and one strict JSON request on
non-terminal stdin; no flags or caller-selected paths are accepted. Node.js
26+ runs the bot and this CLI; Bun 1.4.0+ runs the daemon. `HOST_ID` remains
exact protected daemon input and the instance key is its display slug plus the
full SHA-256 of exact UTF-8 bytes.

The selected primary supervisor is Shawl v1.9.0. Its tested distributed binary is unsigned, so it is **not** production provenance evidence. Before use, the release owner must record the source release, exact executable SHA-256, signature/provenance status, and protected staging path; the known hash alone is not provenance. No Shawl installer or service-registration script is checked in.

The repository contains the source-level lifecycle CLI, orchestration,
protected store, Linux/Windows service controller contracts, and fake-native transaction
tests. These artifacts establish the source contract only; signed deployment
assets, production signing/trust, complete commands against a real SCM, and qualifying
disposable Windows host evidence remain unclaimed. Single native functions ran in one
Windows guest (see the known limits below). ADR 0006 records the disposable Linux guest
runs and their limits.

The Shawl contract uses absolute Node/Bun paths, a protected log directory, `--kill-process-tree`, restart on non-zero exit (`--restart-if-not 0`, not `--restart`), and a restart delay. Its stop bounds are 20 seconds for the daemon and 30 seconds for the bot. The daemon's `GJC_SHUTDOWN_TIMEOUT_MS` must remain below its supervisor stop timeout.

To prepare two of the three retained Shawl inputs (the manifest and the executable; the third is the signature), run `native-control/scripts/build-shawl-deployment-manifest.mjs` on the retained upstream archive together with the digest you expect for it and the `shawl.exe --version` output captured in an isolated guest. It records computed digests and operator statements, writes the unsigned manifest and `gjc-remote-shawl-win32-x64.exe`, never executes or signs anything, and records `authenticode: "unsigned"` only from an empty PE certificate table. Signing and verification use the commands in `native-control/deployment-keys/README.md`.

Do not use NSSM: it is discarded and no NSSM implementation, script, or test exists in this repository.

`sc.exe` direct registration is only the documented fallback when Shawl is unsuitable; no production `sc.exe` installer, update, or removal script is claimed. A directly registered Bun or Node process cannot acknowledge `SERVICE_CONTROL_STOP`; SCM ultimately force-ends the tree. Its restart behavior is only a fixed `sc failure` recovery-action list: no clean-exit/crash distinction, jitter, shaped backoff, or coordination with application timers. Accept that degraded contract explicitly or use a reviewed wrapper; do not describe `sc.exe` as equivalent to Shawl.

### Trial and activation contract

During a candidate or predecessor trial, SCM must report exactly
`SERVICE_DEMAND_START`, empty failure actions, and a suppressed
failure-actions flag. `SERVICE_DISABLED` is only the first-create protection
window and is not a startable trial state. Only then may the controller call
`StartServiceW`; API success or `START_PENDING` (including a zero PID) is not
startup evidence. Require a new Shawl wrapper and child PID/start/executable
epoch, then current-run application evidence. Final activation first sets and
queries `SERVICE_AUTO_START` with actions still empty, then sets and queries
the bounded three-at-10-second wrapper actions with a 600-second reset period.
The AUTO_START change is the boot-activation linearization point.

Controller death does not stop a running trial and is not a watchdog. While
automatic activation is suppressed, Shawl's child policy may still operate if
its wrapper survives. `recover` never continues a trial: it gives the operation up or
finishes its last records. Reboot or an epoch change invalidates the old startup receipt.

Windows startup evidence is deliberately conservative. A marker-only SCM
snapshot cannot substitute for the service-scoped log epoch/cursor ABI. Missing
or gapped stdout/stderr log epochs, ambiguous PID-0 or process-tree evidence,
overflow, or a surviving child are safe refusals (`manual-cleanup`/pending),
not reasons to infer readiness or an empty tree. The two-family Shawl log
observer ABI (`open_win32_service_log_observer`/`read_win32_service_log_observer`,
native contract 5 revision 1) exists in source but must be compiled and
qualified on a real host before it counts as release evidence.

### Known limits of the Windows lifecycle

All six operations complete in a model that joins the real host composition, store and
controller with a fake SCM. **The complete commands have not run against a real SCM.** In
one disposable Windows 11 guest, unsigned development builds created and protected a service with the
real Shawl and a stand-in bot, changed its start type and restart actions, started it, opened
its log observer, and stopped and terminated it. A daemon service was created, started, observed
and stopped there with a stand-in daemon and without the startup guard.

- **A new signed native build is needed.** The addon of releases up to
  `v0.4.0-rc.16` does not set the preshutdown timeout that the plan expects, cannot
  match a local account that the SCM reports as `.\user`, and can refuse a stop that
  Shawl reports late. An install with it leaves a service or published files behind.
  It also cannot clear the restart actions of a service, and it takes a corrected clock
  for a restart of the computer.
- **The account that runs the command needs `SeDebugPrivilege` and `SeBackupPrivilege`.**
  An elevated administrator normally holds both, but a policy can take them away. Processes,
  log files and daemon state of the service account do not admit an administrator. The command uses a
  privilege only after such a refusal, only for that one open, and only on its own thread.
  Without them, install, update and rollback are refused with `SERVICE_ACCESS_DENIED`
  before a transaction is opened. `status`, `uninstall` and `recover` of a running service
  are refused as well, and so is `recover` if it has to configure the old service again.
- If the clock is set back while a service starts, its application can look older than Shawl.
  Commands that read the processes of the service are then refused. Run the command again. If
  it is still refused, restart the computer first.
- Windows does not cancel a restart that it has already scheduled. After Shawl ended
  abnormally, the service can start again about 10 seconds later, even if its restart
  actions were cleared in between. If `uninstall` or `recover` fails at that moment, wait
  until the service runs or stays stopped, then run `recover`.
- A failed or interrupted operation stays open until `recover` settles it. An open
  operation of one component also blocks install and update of the other one.
  - **Install:** the service is removed, and the install can be repeated.
  - **Update or rollback:** the old service is configured again and started, without a new
    readiness check. If its last records had begun, the new service stays.
  - **Uninstall:** it is finished.
- `recover` needs `acceptServiceDisruption: true` and the transaction ID and fingerprint of
  the last journal entry. `status` does not show the transaction ID.
- **A stopped service can need a restart of the computer.** Without a process ID nothing
  shows whether its old processes have ended. `recover` then refuses with
  `SERVICE_PROCESS_AMBIGUOUS` and changes nothing. Choose restart, not shut down: with fast
  startup, a shutdown does not count as a new start. Then run `recover` again.
- After a failed update or an interrupted `recover`, a restart of the computer can leave the
  service stopped until `recover` has run.
- If `recover` still refuses with `SERVICE_PROCESS_AMBIGUOUS` after a restart, the service has
  automatic start but cannot start, for example after a changed account password. Set its
  start type to manual, then restart the computer, then run `recover`, in this order.
- Do not change `.env`, runtime or scope catalog between a failed update and `recover`. The
  old service could not be configured as it was recorded, and `recover` refuses. An editor
  that saves `.env` as a new file changes its file ID, so restoring the text does not help.
- If another program holds the service open, its removal does not end and `recover` fails
  with `SERVICE_PENDING`. Close that program, for example the Services console, and run
  `recover` again.
- The published release of a given up install or update can be used again only by the same
  component. Repeat that operation before the other component takes the same release. If no
  component is installed on the host, finish the given up install first: every release
  brings the same `shawl.exe`, so the other component cannot be installed before that.
- An install that ended before the new service got its ownership marker is refused by
  `recover`. Remove that service by hand, then run `recover`.
- **The install check accepts a bot with a plain `channels.json` only.** A configuration that
  the management command has made is refused. See
  [Channel map of the bot service](#channel-map-of-the-bot-service).
- **Create an empty, protected `node_modules` folder in the root of every drive that holds a
  release or a workspace.** Node and Bun look for a missing package in every parent folder, and
  with the default access list of `C:\` any signed-in account can create `C:\node_modules`. A
  release built after `v0.4.0-rc.16` contains a closed package for every missing package that its
  own code names, so that lookup ends inside the release. Not covered are names that are made at
  run time, a missing file of an installed package, and the code of a workspace or of an operator
  extension, which looks in its own parent folders. For these the folder stops the lookup in the
  root only, so no other account may be able to write in the other parent folders of a workspace
  or an extension. A new folder in the root lets signed-in accounts change it, so set its access
  list. Run this in an elevated Windows PowerShell 5.1, for each drive with its own letter:

  ```powershell
  & {
    $ErrorActionPreference = 'Stop'
    $folder = 'C:\node_modules'
    if (Test-Path -LiteralPath $folder) { throw "$folder exists. Find out who made it." }
    New-Item -ItemType Directory -Path $folder | Out-Null
    icacls.exe $folder /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'
    icacls.exe $folder /setowner '*S-1-5-32-544'
  }
  ```

  With this folder npm can take the root of the drive for a project. In a new folder without a
  `package.json`, run `npm init` before `npm install`.
- The daemon needs the [Visual C++ runtime](../daemon.md). Without it the service runs, but the
  SDK cannot create a session.
- **The real daemon has not created a session as a service yet.** In the guest a stand-in with
  the session code of the daemon and the real SDK created one in a private SDK profile root.
  The compatibility check then accepted the session files and the profile root, with the
  service running and stopped. It ended at the SDK installation, which was not there. No
  provider login and no model request were made.
- With `profileRoot: null` the daemon starts for management only and refuses every session
  request with `SDK_PROFILE_UNAVAILABLE`.
- Install and update read the session files of the daemon before they open a transaction. If
  the daemon changes them at that moment, the command is refused, for example with
  `SERVICE_STALE`. Run it again when the daemon is quiet. If it is still refused, look for a
  link or junction below `.gjc-remote-session` or a declared workspace root; they are never
  followed. `SERVICE_ACCESS_DENIED` does not go away by itself: a file there has another owner
  or a second name (hard link), another account has access to it, or the access list of the
  SDK profile root has changed.
- Transcripts that `move_session` has moved into the SDK profile are not checked.
- Use short directories, above all for the daemon. Its registered command line repeats the
  working, home and SDK profile directories, and Windows returns at most 8 KB of a service
  configuration. About 35 characters for their common parent still fit, about 100 do not.
  A longer registration is refused with `SERVICE_INVALID` before a transaction is opened.
- Bot and daemon can be installed on one host from the same release. A release with a lower
  number than the highest one that this host has seen is refused with
  `RELEASE_SEQUENCE_DOWNGRADE` before a transaction is opened. If the only component of a
  host was removed, the other one cannot be installed there afterwards.
- An install that is refused before its transaction can leave an empty store and lock
  files. Keep them; the install can be repeated.
- `uninstall` needs a running, unchanged service. A stopped or missing one is refused
  with `SERVICE_STALE`, one with a changed service configuration usually with
  `SERVICE_MANUAL_CLEANUP` (with `SERVICE_STALE` if only its restart actions were
  removed). Neither writes anything. A service that can no longer start cannot be
  uninstalled with this command.
- Let running work finish before an uninstall. The process tree is read again after
  the journal is open; a short-lived child that ends during that read stops the
  uninstall, which then needs `recover`.
- A stop waits up to 35 seconds, also when Shawl reports it late. If Shawl is still
  running then, its process tree is terminated. If Shawl has ended but one of its
  children has not, nothing is terminated. Restart the computer, then run `recover`.
- Do not rename the computer while a service with a local account is installed. The
  recorded account name then no longer matches and `uninstall` is refused.
- After an uninstall the component cannot be installed again on that host
  (`SERVICE_TOMBSTONED`). `status` reports it as absent from the protected records and
  does not query the SCM.
- A trial that is not ready within 60 seconds fails the operation and leaves the new
  service running with demand start until `recover`. An operation that ended while the
  protected store was being created, or inside a native file publication, can leave a store
  that does not open. `recover` cannot settle that.
- Earlier versions refused every Windows install after publishing the release and
  before creating a service. Such a host keeps the published files and a
  manual-cleanup record, and no version can continue from there. No service was
  created. Do not delete store files by hand; prepare a new test host instead.

## Production host composition (source level)

With no injected lifecycle, the Windows x64 direct CLI composes one
operation-scoped host producer (`native-control/src/service-windows-host.js`).
It binds the validated request, captures protected authority only through
native read-only external roots, and derives the exact Launch from the signed
`windowsServiceBootstrap` release metadata: guard path/hash, static closure
fingerprint, and Node 26.7.0 / Bun 1.4.2 runtime policy. The route stays
SCM → Shawl → Node/Bun → application; there is no extra resident wrapper,
health endpoint, or `sc.exe` bypass.

The native state base is `\gjc-remote` on the Windows installation drive,
normally `C:\gjc-remote`, independently of the CLI's location and the component
working directory. The OS-derived location is not configurable through
environment variables. Service state uses `service-control`, `staging`,
`releases`, and `supervisors\shawl`; inventory uses the separate
`native\<host-key>` and daemon-reader `native-reader\<host-key>` subtrees.
Before inventory operations, the canonical witnessed platform container must
already exist. Unreleased native-control 2.1.0 (contract 5 revision 3) adds
`gjc-remote-inventory provision-bases`: an explicit management-only operation,
with exact `{}` standard input and `GJC_INVENTORY_ROLE_BINDINGS`, to create its
absent `native` and `native-reader` parents. It accepts no path override,
preserves the container and witness, and establishes exact protected ACLs with
M and D ownership respectively. Existing objects are never adopted or repaired;
retain partial-failure receipts instead of retrying blindly. Publisher and
reader host leaves still require their actual M and D actors, and normal
publisher/reader construction never provisions the parents. This new command
is not in signed rc.10. There is no ProgramData fallback or
migration for inventory state. Existing ProgramData service state is likewise
not migrated or used as a fallback; preserve it for operator review rather than
copying its identity-bound records into the new store. PR #259 (source commit
`91fe87f7baa5b8da9e501f1f74f77ee7385bab76`) moved Windows inventory and
daemon-reader storage into the same OS-derived `\gjc-remote` tree as service
state. The layout is present in published and deployed rc.8; published rc.7
remains immutable and continues using ProgramData for inventory/native-reader
state. rc.9 was deployed; its CLI and SDK archive contents matched the signed
release, application signatures were verified, and protected ACLs were
verified. The canonical Windows SCM install was refused before journal
creation with `SERVICE_INVALID` and zero writes because the JS service controller rejected
valid opaque native lock handles. No SCM mutation occurred, and no service was
installed or qualified. Published rc.10 removes the
unnecessary JS service controller lock-handle input and shape check;
authority validation and lock lifetime remain at the existing native/session
boundary. It also projects the already-exported `read_win32_boot_clock`
capability through the `serviceNative` role facade without adding a native ABI
capability, and fixes native observation-directory EOF handling so complete
enumeration reaches canonical ordering for ordinary mixed-case SDK directories.
Read-only Windows launch planning accepts the future signed artifact locations
before publication. Service creation and launch changes still require the
published bytes and exact ACLs. Runtime, configuration, log, and SDK security
checks remain mandatory during planning; invalid pre-existing runtime
permissions are not repaired or relaxed automatically.
Published rc.10 came from immutable tag source
`56de3e3eb77530fe5380b02870e2ad087412ea6a`; deployment and foreground bot
readiness were verified. Canonical service installation then refused with zero
writes because SDK compatibility listing hashing exceeded the generic JSON
node bound. Signed/live rc.10 remains immutable with native-control 2.0.0
(contract 5 revision 1) and SDK 0.16.7, as do all existing rc.1 through rc.10
assets. The historical rc.14 preparation selected application `0.4.0-rc.14`, tag
`v0.4.0-rc.14`, and release sequence 14, with native-control 2.1.0 (contract 5
revision 3), unchanged N-API 8, official unpatched SDK 0.18.12, and Bun 1.4.2. It included PR #269
(merge `ec64e073`): the Windows service creation-accounting repair, and PR #270
(merge `fbe8ccd5`): owned Win32 lineage scopes with fail-closed receipts. This
preparation record is not authorization to publish, sign, install, or deploy
SDK 0.19.0 under `v0.4.0-rc.14`; historical prepared or signed bytes and their
application, sequence, Bun, and native identities remain unchanged.

Published rc.11 remains immutable at `116b60caf0ce6361eb3f17d1b9cf3a17e22e92cb`.
Signed local rc.12 remains immutable at `6af3ef0b480a38da502d8d2ca1cc5c15dbe9b3ae`.
Local rc.13 remains immutable at `87a4d969acac674d620e3b44cdd7f7b010a26817`; the
distinct rc.13 candidate included PR #267's installation-contract repairs
at `24079e3c`. Its local tag followed independent source review, required
exact-head CI and the verified main merge; never move rc.13/rc.12/rc.11 or push a release
tag as part of local reinstall preparation. Signed native compatibility,
application signing custody, preservation and fresh per-operation floor/CAS/UAC
admission remain separate gates. A read-only lock refusal is not evidence of a
pending transaction and never authorizes recovery or uninstall. Genuinely
absent services use fresh install without an artificial uninstall; an owned or
tombstoned service needs a proven supported fresh-install and failure route
before any removal. Neither an unsigned build nor local fixture smoke proves
canonical installation or provider/remote E2E.

### Historical SDK-only 0.18.12 evidence

These receipts are **HISTORICAL for tracked-input integration**, not feature
qualification. Their paid smoke grant is consumed and cannot be replayed.

The following receipts and PR #265 are historical and do not qualify 0.19.0.
Post-admission parent-run main-based 0.18.12 SDK-only verification records Windows focused **333/333
passed**, zero skips, and bounded workspace **2704 tests: 2700 passed, 0 failed,
4 skipped**, under the [nine explicit historical authority exclusions](../README.md#historical-sdk-only-01812-evidence).
Those exclusions are not represented by just four skips; skips are not passes.
Actual isolated credentialless Linux verification passed **248/248** without
provider calls. One separately authorized native Windows provider smoke
**passed**, using the existing `codex-eco` runtime-only child override: three
exact A-B-A `SMOKE_OK` responses, heartbeat, three successful invoke terminals,
exit 0, and ephemeral relay port free. No optional model query, wrapper retry,
or wrapper persistent profile write occurred. This is same-profile basic
continuity, not isolation or a proven #247 disconnect fix.
The smoke was not repeated after the historical fixture/test-only changes;
SDK runtime/package/lock were unchanged within that 0.18.12 verification.
Historical local runtime receipts are
`artifacts/sdk-first-0.18.12-admission2-focused.json`,
`artifacts/sdk-first-0.18.12-admission2-workspace.json`, and
`artifacts/sdk-first-0.18.12-admission2-wsl-final.json`; see the
[historical SDK-only evidence record](../README.md#historical-sdk-only-01812-evidence).

Main native code was freshly built unchanged. Separate native lifetime, ACL,
publication, construction, and fixture repairs were deferred; no private
native fixture or combined-worktree result qualified that tree. No service,
account, ACL, mapping, installed asset, or signed release was changed. Local
receipts alone do not approve landing. Independent review and exact-head
CI/landing are separate: `artifacts/sdk-first-0.18.12-final-review.json` records
static agent review APPROVE, zero P0/P1/P2, clearing both original P2s and
owner-admission, not independent runtime or CI/merge/deployment approval.
The historical 0.18.12 landing reference is [PR #265](https://github.com/kogangdon/gjc-remote/pull/265),
not current 0.19.0 evidence;
each run qualifies only its exact pins.
Native/service/security/fault/OOM/noDump, signed deployment, installation,
production, release, and support qualification remain excluded.

### Historical inventory-base CI evidence

Isolated CI run [37167043415](https://github.com/kogangdon/gjc-remote/actions/runs/37167043415)
and main CI run [37167663638](https://github.com/kogangdon/gjc-remote/actions/runs/37167663638)
qualified the source inventory-base operation on disposable GitHub-hosted
Windows VMs: four writes, exactly four explicit ACEs per parent with M/D
ownership, native directory flush, unchanged container/witness, and duplicate
refusal with zero writes. The three standard CI users for bot, recovery, and
daemon are authorized only on those disposable VMs, not for local E2E opt-in or
production account creation. This does not establish production M/D flush,
deployment, SCM installation/startup, mapping authority, reboot, power-loss
durability, or provider health. Publication and foreground bot readiness are
also not SCM or native-flush qualification.

The new root must pass the same ownership, ACL, no-reparse and NTFS directory
flush checks. A successful directory-flush probe is not evidence of successful
service installation or power-loss durability. Flush errors remain refusals;
there is no volume-flush fallback.

The operator must provision the following before the first install. The
producer never creates, copies, or relaxes them:

- `<workingDirectory>\.env`: the component effective configuration. Keys
  with the `GJC_REMOTE_`, `NODE_`, `BUN_`, or `DOTENV_` prefix and
  HOME/USERPROFILE/XDG_CONFIG_HOME/`GJC_CODING_AGENT_DIR`/`PI_CODING_AGENT_DIR`
  are refused, except the two bot settings `GJC_REMOTE_REQUIRE_ALLOWLIST` and
  `GJC_REMOTE_DEBUG`. A bot `CHANNELS_CONFIG` must be absent, empty or equal to the
  configured value. A daemon `.env` must define `HOST_ID` and `BOT_WS_URL`.
  Releases up to `v0.4.0-rc.16` contain an older start guard: it refuses those two
  settings and an empty `CHANNELS_CONFIG`, so remove these lines for such a release.
  **Set `GJC_BOT_ALLOWED_USERS` first:** without `GJC_REMOTE_REQUIRE_ALLOWLIST=1` the
  bot starts with an empty allowlist and accepts every user in a mapped channel.
  Later releases also refuse to start (`environment-policy`) when the service
  environment contains any `DOTENV_` variable. Install does not check this and a failed
  trial has to be given up with `recover`, so check the machine and service account
  variables before the install.
- `<workingDirectory>\service-authority.json`: the declared service-scope
  catalog (daemon: with the service SDK profile root, or `null` for management only).
- Bot only: `channels.json`, a plain channel map in a protected folder, see
  [below](#channel-map-of-the-bot-service).
- Daemon with an SDK profile root: that folder, private to the daemon account, see
  [below](#sdk-profile-root-of-the-daemon).
- Daemon only: `<workingDirectory>\runtime-config\.bunfig.toml`, one
  protected zero-byte file shared by `XDG_CONFIG_HOME` and the explicit Bun
  config path.
- The exact Node/Bun runtime binary at `runtimePath`, whose hash is bound into
  the Launch.
- Every ancestor of `workingDirectory`, including the drive root, must grant
  the service account `READ_CONTROL` and traversal but deny it write-data,
  write-EA, write-attributes, delete, delete-child, `WRITE_DAC` and
  `WRITE_OWNER`, and must not be owned by it; the working directory itself
  must also deny append/add-subdirectory. The service re-proves this chain on
  every start and refuses with `SERVICE_ACCESS_DENIED` otherwise. Default ACLs
  commonly fail it: a non-system drive root grants `Authenticated Users`
  Modify, and `C:\ProgramData` grants `Users` write-data. Install does not yet
  preflight this chain, so provision it explicitly (for example a protected
  top-level directory on the system drive).

Install reads and validates these write-free before any mutation. Other
operations reuse the configuration retained in the current service manifest
and re-capture the same host authority (including the protected `.env` and
runtime binary) to derive the exact Launch, so status and uninstall
refuse when that authority is missing or invalid. `recover` reads it only if it has to
configure the old service again. A `.env` that changed but is
still valid does not stop `status` or `uninstall`; the service itself refuses its
next start with `effective-config-drift`.
Windows `update` re-observes the declared scope and requires the signed
candidate to read every observed retained format and keep the target, runtime,
wire, entrypoint and SDK external-state contracts of the
authenticated current release (which stays the rollback predecessor); any
crossing refuses before any journal, metadata or service write. The native builds may
differ: each is verified by the signature of its own release, and only the native
contract version, revision and path have to be equal. The configuration cannot be changed
by an update, so a changed `.env`, runtime or scope catalog refuses it. Bot readiness is listener + Discord
login + the exact configured connected-host set/count. Daemon readiness is the
current exact-target accepted registration. Provider and workspace health
stay `unknown`.

### Channel map of the bot service

The install check accepts only a plain map, as in `bot/channels.example.json`. Install and update
refuse it if any of these objects is next to it, even an empty one: `.gjc-remote-control`,
`.channels.json.managed-history.json` or `.channels.json.genesis-bootstrap-blocker`. The bot
would then not use the plain map (`SERVICE_COMPATIBILITY_MANAGED_TRACES`).

Every `hostId` in the map must be in `HOST_TOKENS` in the `.env` of the bot, in the form
`host:token,host:token`. Leave `HOST_TOKENS_FILE` and `GJC_MANAGEMENT_ROLE_BINDINGS` empty, also
in the variables of the computer and of the service account. The check reads only the `.env`.

| Code | Cause |
|---|---|
| `SERVICE_INVALID` | Among others: `channels.json` is missing, or its owner or access list differs |
| `SERVICE_ACCESS_DENIED` | Among others: the owner or access list of the folder differs |
| `SERVICE_COMPATIBILITY_CHANNEL_HOST_UNKNOWN` | A route names a host that `HOST_TOKENS` does not have |
| `SERVICE_COMPATIBILITY_PLAIN_CHANNELS_ENVIRONMENT` | `HOST_TOKENS` has another form or is set together with `HOST_TOKENS_FILE`, or `GJC_MANAGEMENT_ROLE_BINDINGS` is set |
| `SERVICE_COMPATIBILITY_UNSUPPORTED_CHANNELS_FORMAT` | The map has another key, or a `workDir` is not absolute |
| `SERVICE_COMPATIBILITY_DECLARED_FILE_JSON` | No strict JSON: a duplicate key, a byte order mark, a control character |

The folder and the file belong to the management account and have exactly these access lists.
Run this in an elevated Windows PowerShell 5.1, with the account names of the host. It keeps an
existing map:

```powershell
$folder = 'C:\gjc\bot-config'
$sid = { param($name) ([Security.Principal.NTAccount]$name).Translate([Security.Principal.SecurityIdentifier]).Value }
$management = & $sid 'gjc-management'
$bot = & $sid 'gjc-bot-svc'
$recovery = & $sid 'gjc-recovery'
New-Item -ItemType Directory -Force -Path $folder | Out-Null
$file = "$folder\channels.json"
if (-not (Test-Path -LiteralPath $file)) { [IO.File]::WriteAllText($file, '{}') }
icacls.exe $folder /setowner "*$management"
icacls.exe $file /setowner "*$management"
$acl = New-Object Security.AccessControl.FileSecurity
$acl.SetSecurityDescriptorSddlForm("D:P(A;;0x12019f;;;$management)(A;;0x120089;;;$bot)(A;;0x120089;;;$recovery)(A;;0x120089;;;SY)", 'Access')
[IO.File]::SetAccessControl($file, $acl)
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm("D:P(A;;0x1201ff;;;$management)(A;;0x1200a9;;;$bot)(A;;0x1200a9;;;$recovery)(A;;0x1200a9;;;SY)", 'Access')
[IO.Directory]::SetAccessControl($folder, $acl)
```

To repair a changed owner or access list, set `$folder` and `$file`, run these commands, and then
all commands above again. Leave out the last two if the file is missing.

```powershell
takeown.exe /f $folder
icacls.exe $folder /inheritance:r /grant:r '*S-1-5-32-544:F'
takeown.exe /f $file
icacls.exe $file /inheritance:r /grant:r '*S-1-5-32-544:F'
```

Edit the file in place as the management account and save it as UTF-8 without a byte order mark.
Do not replace it: a new file gets another access list, and a running bot that looks at that
moment stops taking prompts until it is restarted.

The same rules hold for every later edit, but nothing checks it. With an unknown host, a relative
`workDir` or a byte order mark the bot takes no prompt in any channel until the file is right
again, and a bot that starts with such a file ends and is started again and again. The `.env`
cannot be changed after the install, so a new route can only use a host that is already in
`HOST_TOKENS`.

Changed routes do not stop `status`, `rollback`, `recover` or `uninstall`. Correct a wrong map
before a `rollback`: it is not checked there, and the older release reads the same file. A
changed owner or access list of the file, or a missing file, stops `update` and `rollback`, and
`recover` if it has to configure the old service again. A changed folder stops only `update`.

### SDK profile root of the daemon

The folder holds the provider credentials and databases of the SDK. Only the daemon account
may have access, with exactly the access list below. The command refuses any other list, and the
SDK replaces it, for example when it opens its input history. An administrator cannot open the
folder normally afterwards. Run this in an elevated Windows PowerShell 5.1:

```powershell
$folder = 'C:\gjc\daemon-profile'
$daemon = ([Security.Principal.NTAccount]'gjc-daemon-svc').Translate([Security.Principal.SecurityIdentifier]).Value
New-Item -ItemType Directory -Path $folder | Out-Null
icacls.exe $folder /setowner "*$daemon"
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;$daemon)", 'Access')
[IO.Directory]::SetAccessControl($folder, $acl)
```

To repair a changed access list, set `$folder` and `$daemon`, run these two commands, and then
the last four lines above. In the guest the repaired folder matched its earlier attestation.

```powershell
takeown.exe /f $folder
icacls.exe $folder /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F'
```

`stateIdentityAttestation.profileIdentityFingerprint` in the scope catalog is the value that
this read-only script prints. Save it as an `.mjs` file in the root of the release and run it
elevated as the management account, with the five role SIDs of the host. **Delete the file
afterwards:** install and update refuse an SDK installation with an additional file. A folder
that was created again has another value.

After a change, `attestationFingerprint` and `scopeFingerprint` have to be calculated again, in
this order. Each is the `canonicalJsonHash` (`@gjc-remote/shared/strict-json`) of its own record
without that field.

```js
import { createServiceNative } from './native-control/src/index.js';
import { serviceNativeIdentityFingerprint } from '@gjc-remote/shared/service-lifecycle-envelope';
const sid = (value) => ({ kind: 'sid', value });
const roles = { management: sid('S-1-5-21-...'), bot: sid('S-1-5-21-...'), recovery: sid('S-1-5-21-...'),
  daemon: sid('S-1-5-21-...'), system: sid('S-1-5-18') };
const native = createServiceNative({ roles });
const { handle, rootIdentity } = native.open_service_external_root('C:\\gjc\\daemon-profile', 'sdk-profile');
console.log(serviceNativeIdentityFingerprint(rootIdentity, 'win32', 'service-daemon-private-directory'));
native.close_service_handle(handle);
```

Log in to the provider as the daemon account with `GJC_CODING_AGENT_DIR` set to this folder.

`npm run smoke:windows-host-fixture` is a credential-free foreground fixture.
It drives the real bot/daemon startup reporters through the production
observation reducer. Its evidence class is `foreground-fixture`, not an
actual service lifecycle: it uses no SCM, Shawl, account, ACL, native addon,
bootstrap guard, Discord, SDK, or provider.

## Identity, storage, and evidence limits

Use separate least-privilege `gjc-bot-svc` and `gjc-daemon-svc` accounts with **Log on as a service**; never use `LocalSystem` for a daemon. Provider login and profile setup must occur under the actual service account so its `HOME`, `.gjc`, work-directory session data, and component-local `.env` are usable without copying credentials. Protect profiles, `.env`, `.gjc`, `.gjc-remote-session`, logs, manifests, and journals; remove inherited `Users` and `Everyone` access. The Windows native-control config parent must be owned by the management principal or management writes refuse fail-closed.

This is a dedicated-host boundary, not multi-user workstation isolation.
Existing functional supervisor checks do not prove signed Shawl provenance,
production ACL/account behavior, boot/readiness, transaction recovery, or
secret-handling evidence. Current-run readiness requires lineage-aware
PID/start-time and post-boundary evidence, not service state alone. See the
[process-supervision runbook](../../process-supervision.md#windows-supervision),
[ADR 0001](../../adr/0001-process-supervision.md), and
[native-control prerequisites](../../../README.md#local-quick-start).

G003 fake-native service controller tests and modeled Windows checks establish contract
behavior only. They do not prove signed Shawl bytes, production deployment
keys, SCM mutation, ACL/account behavior, current-run relay, or disposable
Windows-host evidence. Those human/platform gates remain mandatory before
production use. External `.env`, HOME, provider credentials, logs,
`.gjc-remote-session`, and mapping/configuration bytes are never lifecycle
cleanup targets and must survive rollback or uninstall byte-for-byte.
