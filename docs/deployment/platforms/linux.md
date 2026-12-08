# Linux deployment

Linux supports foreground execution. systemd is the approved
production-oriented design path, but its repository-managed deployment
artifacts and production evidence remain open. This page records the deployment
contract; it is not an installer.

## Foreground

From the repository root, run components independently:

```sh
cd bot && node src/bot.js       # Node.js 26 or newer
cd daemon && bun src/daemon.js  # Bun 1.4.0 or newer
```

Foreground execution is the operational fallback when supervision ownership,
stop, readiness, or evidence requirements are not met. It is not boot-managed
and does not roll back the application artifact, runtime, mapping authority, or
durable state.

## systemd contract

The repository now carries source templates under
`native-control/src/systemd/`, but it does not ship an installer or claim a
rendered host deployment. The `@gjc-remote/native-control` package's
`gjc-remote-service` CLI is the lifecycle boundary; its six operations are
`install`, `status`, `update`, `rollback`, `uninstall`, and `recover`. When an
operator supplies reviewed units, they must implement the
[process-supervision contract](../../process-supervision.md#linux-systemd):
No checked-in systemd unit template is itself a rendered deployment or a
substitute for the separately authorized `systemd-analyze verify` and host gate.

- Separate accounts: `gjc-bot` for the bot and `gjc-daemon` for each daemon instance. The bot uses an absolute Node entrypoint and component working directory; the daemon uses an absolute Bun entrypoint, per-instance `HOME`, and one exact `HOST_ID` per instance.
- Environment files are `/etc/gjc-remote/bot.env` and `/etc/gjc-remote/daemon-%i.env`; keep each mode `0600`. `EnvironmentFile` accepts systemd `KEY=value` syntax, not shell syntax: no `export`, command substitution, or shell expansion. Quote special values correctly.
- The required bounds are `Restart=on-failure`, `RestartSec=10s`, `StartLimitIntervalSec=600s`, `StartLimitBurst=5`, `KillSignal=SIGTERM`, `KillMode=control-group`, `TimeoutStopSec=35s`, and `UMask=0077`, with `After=` and `Wants=` `network-online.target`.
- Set the daemon shutdown deadline (`GJC_SHUTDOWN_TIMEOUT_MS`) below `35s`; the default is 15 seconds. Do not configure a deadline at or above the supervisor wall.

Before treating a proposed unit as usable, render concrete values with no placeholders, check it with `systemd-analyze verify`, and collect current-run evidence within a 60-second boundary: invocation ID, boot ID, cgroup, `MainPID`, start time, and exact registration/connection evidence. `active (running)` or an old log line is not readiness.

### Explicit trial and activation

For an install, update, or rollback trial, the exact unit is loaded and
**disabled but unmasked**, has `Restart=no`, no false `Condition*` or
`Assert*`, and no inbound activator (owned or foreign). The proof-owned
enablement link is absent; only `systemctl start` with fixed arguments may
start that trial. A zero exit from `systemctl start` is insufficient: require a
new InvocationID, MainPID/start time, cgroup, and executable lineage. After
fresh startup evidence, journal `Restart=on-failure` while still disabled,
then create only the proof-owned `multi-user.target.wants` link. Link creation
is the boot-activation linearization point.

Controller death does not stop a running trial and is not a watchdog. Automatic
activation remains suppressed; same-boot recovery may continue only from the
exact persisted boundary and current epoch. Otherwise stop the exact lineage,
prove quiescence, and retrial. Reboot while suppressed leaves the service
stopped and requires a fresh trial.

The daemon's shared template is immutable and release-independent; each
instance is pinned by its proof-owned drop-in and derived `HOST_ID` service
key. A shared-template drift, foreign reference, or deletion is a safe
refusal. An opaque zero-ref observation (zero-reference observation) is
protected metadata, not
deletion authority; without exact physical identity, reference-directory
identity, artifact-lock identity, and complete reference fingerprints, cleanup
enters `manual-cleanup` without writes.

Use unit-scoped journald queries and retain the host's existing journald storage, retention, and disk policy. A global journald drop-in is outside this contract and requires separate written approval, baseline/diff, rollback ownership, and evidence.

## Native-control boundary

Approved native-control targets are Linux x64 and Linux arm64. Native-control has no portable fallback. Build prerequisites include a node-gyp-capable C++ toolchain and the platform ACL headers (`libacl1-dev` on Debian/Ubuntu, or the package that provides `sys/acl.h` elsewhere); a missing prerequisite is an installation error.

The standalone `gjc-remote-service` CLI does not yet wire the Linux service host.
In current source, a valid `status` request therefore returns `SERVICE_UNSUPPORTED`
(exit 1, `writes: 0`) before querying systemd. This is **not** evidence that
the service is absent. An invalid request still returns `SERVICE_INVALID` (exit 64).
The rc.15 JavaScript entrypoint, invoked directly with Node, reports
`SERVICE_INVALID` for both cases. Always test the installed
`gjc-remote-service` command as well: earlier builds could exit 0 with no
receipt when invoked through a Linux package-bin symlink. Empty stdout is
not a successful status observation.

At the native store boundary all five role UIDs must resolve to accounts in
the target guest; they must be distinct, with UID 0 for `system`. A
schema-valid request containing an unknown UID is rejected at
`open_service_root`, even for a read-only lookup of a missing store. This is
not an absence result. Use the intended role accounts, not example UID values.

When the internal lifecycle finds a managed service manifest, it reads the
retained, signed application metadata from the protected store before
constructing the Linux driver. The fingerprint, service identity, target
architecture and component entrypoint must match. This check neither starts
a service nor enables the standalone CLI's systemd lookup.

The private status worker now uses the real lifecycle and protected store;
an inherited native bridge routes permitted commands to a separate
unprivileged command host. The coordinator checks command settlement, actor
exit, stream closure and the worker's explicit descriptor-close report. These
are internal interfaces, not a command to invoke manually. A caller must
authenticate the runtime and both actors before launch; a local build or a
successful worker handshake does not qualify the public CLI.

The command host must run unprivileged even when the CLI caller is root.
On the WSL test guest, UID 1000 could execute `/usr/bin/true` directly, but
could not even `stat` the root parent's `/proc/<pid>/fd` reference to that
same executable (`EACCES`). Inheriting a descriptor preserved its inode; it
did not grant execute permission on a root-owned `0500` sealed image. The
same-UID development launch is therefore not a root-caller launch profile.
Do not resolve this by running the command host as root or reopening a path
in place of the authenticated image.

The private Linux command-host launcher maps the already authenticated host
image to **child** fd 4 and executes `/proc/self/fd/4`, with fd 3 reserved for
control. Only the command-host snapshot uses mode `0511` before sealing;
worker module images remain `0500`. The launcher requires an explicit trusted
UID and primary GID, not IDs inferred from a status request. Before it accepts
control, the host checks real, effective and saved IDs, supplementary groups
and capability sets, and sets `no_new_privs`. These checks do not attest the
bootstrap, the interpreter or its dependencies and do not enable public status.

If an actor fails to spawn, Node reports an error and pipe closure without a
PID or `exit` event. The coordinator refuses the operation, waits for closure
and for any peer that did start, and leaves the missing actor's exit evidence
unset. A spawn failure is never a successful `status` observation.

To measure the two Linux build outputs without loading them, run
`node native-control/scripts/write-service-status-native-metadata.mjs` from
the source checkout. It writes the **unsigned** manifest to stdout and the
unsigned notice to stderr. The installed verifier separately requires the
private-purpose policy, manifest and signature, and checks the measured sizes
and hashes before handing off read-only descriptors. The application and
canonical add-on signatures are not substitutes. Matching bytes at measurement
time does not establish that those bytes remain immutable until launch.

In an already trusted bootstrap worker, host-image preparation copies from
the verified source descriptor into a sealed command-host image. It reads
that image through EOF and checks its size and SHA-256 against the verified
metadata, then closes **both** source descriptors. Only a still-admitted
operation with confirmed source closes receives the sealed owner. The owner
is local to that worker: sending its fd number in a message does not transfer
ownership to the CLI process.

The controller inventory builder validates declared files and load paths in
separate controller and system staging roots. The installed reader parses the
generated file as data, not executable JavaScript. This is **not** a trust
root: the loader and the exact inventory bytes still require independent
authentication and lifetime protection before use. Neither tool enables
`status` or changes systemd.

**Manager compatibility:** The driver requires all 45 requested properties
from `systemctl show`. On the Ubuntu 26.04.1 WSL test host (systemd 259),
`systemd-journald.service` returned 44: `EnvironmentFiles` was omitted even
with `--all`. A separate D-Bus read confirmed that this property existed as
an empty `a(sb)` array. The missing bot unit also omitted `ExecStart`. These
omissions are not universal: the loaded `cron.service` returned all 45 keys,
including `EnvironmentFiles`. None of these read-only controls observed an
installed bot. Do not treat a missing property as an empty value, drop the
completeness check, or interpret
a partial manager response as `service: missing`.

### Completion check: installed Linux `status`

On the Windows host, from the clean tracked revision being qualified:

```powershell
npm run verify:linux-status -- $GuestCheckout $GuestNode
npm run verify:linux-status -- $GuestCheckout $GuestNode $ManagedDistro running $ExpectedUnitSha256
```

`$GuestCheckout` and `$GuestNode` are absolute Linux paths in operator-designated
disposable WSL2 x64 fixtures. The first distribution is `gjc-issue240-ubuntu`.
The second must be a **different, already provisioned** distribution at the same
paths, with an owned bot unit in the declared state (`running` or `stopped`).
Supply the expected unit-file SHA-256 from its trusted provisioner, not from
the unit being checked. No fixture, service or account is created by the gate.
Each guest needs the same clean Git HEAD as the host, the normal package
installation with the `node_modules/.bin/gjc-remote-service` link, Node 26+,
systemd, and the designated test role accounts (`gjc-status-test` UID 1000,
bot UID 1, daemon UID 2, recovery UID 3, system UID 0). These role numbers
are test inputs, not production account recommendations. Synchronize candidate
commits to the fixture checkouts before rechecking.

The gate calls the installed command **by name**, as `gjc-status-test`, with
canonical stdin. It checks the process result and complete receipt against
independent unit observations before and after the call. Exit **0 / COMPLETE**
requires fresh passing observations on both fixtures for the same revision;
**1 / CONTINUE** indicates failed product acceptance; **2 / BLOCKED** means
that verification could not be established. With only the first fixture a
product failure still returns 1, but a passing absence check cannot return 0.
No historical receipt, internal test count, or text from an agent substitutes
for either invocation. This checks the bot `status` flow in trusted development
fixtures, not root invocation, daemon status, release provenance, or the whole
install/update/uninstall lifecycle.

**Opt-in GJC follow-up.** `scripts/gjc-linux-status-gate.mjs` is a HookAPI
factory for a trusted local installation. GJC 0.22.4 does not automatically
load repository `.gjc/hooks` files. Register this factory through your
explicit hook configuration, or a user hook module that re-exports its
default from the absolute `file:///.../scripts/gjc-linux-status-gate.mjs`
URL. Only register a checkout you trust to run as your account. Registration
is a separate operator action; neither npm command installs a global hook.

In a session with the factory loaded, arm it with `/linux-status-gate enable`
followed on the same line by a JSON object. Example for the absent fixture:

```text
/linux-status-gate enable {"absentDistro":"gjc-issue240-ubuntu","checkout":"/opt/gjc-remote","nodePath":"/opt/node/bin/node","managedScenario":"running","disposableFixtures":true}
```

Use the actual guest paths. For completion, also supply `managedDistro` and
`managedUnitSha256` from the authorized managed fixture. Use
`/linux-status-gate status` to inspect and `/linux-status-gate disable` to
disarm. The adapter checks at agent-end; a failed product check requests a
follow-up turn, not a completion receipt. Duplicate attempts without progress
and retry exhaustion stop automatic nudges without marking success. A GJC
follow-up is **not a veto of the current turn** and is not a branch-protection
rule. For a process that consumes completion (e.g. an external pipeline), use
the host command's exit status, not the agent's final text.

Native inventory/serving remains fail-closed: native serving is off by default and becomes eligible only when `GJC_NATIVE_WORKSPACE_SERVING` is exactly `"1"` **and** a receipt capability is advertised. That condition is not live serving-on evidence. G003's fake-native driver and modeled tests are contract evidence only; they are not disposable-host systemd, ACL, boot/readiness, journald, or relay proof. Platform evidence remains limited until a separately authorized disposable Linux host supplies those artifacts. See [native-control](../../../native-control/README.md) and [deployment verification](../../daemon-workspace-verification.md).
