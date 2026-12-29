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
stopped and requires a fresh trial. The isolated successor profile below is
narrower: it resumes an update at two planned hand-over points only and
refuses everything else.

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

The standalone `gjc-remote-service` CLI dispatches `status` to the Linux service
host when its fixed installation adapter admits the call. The default package
ships with no such admission: a valid `status` request returns `SERVICE_UNSUPPORTED`
(exit 1, `writes: 0`) before querying systemd. This is **not** evidence that
the service is absent. An invalid request still returns `SERVICE_INVALID` (exit 64).
The rc.15 JavaScript entrypoint, invoked directly with Node, reports
`SERVICE_INVALID` for both cases. Always test the installed
`gjc-remote-service` command as well: earlier builds could exit 0 with no
receipt when invoked through a Linux package-bin symlink. Empty stdout is
not a successful status observation.

### Bot service

`install`, `status`, `update`, `rollback`, `uninstall` and `recover` for the bot are implemented
for Linux x64 but not available: the default package returns `SERVICE_UNSUPPORTED`, exit 1 and
`writes: 0`. No complete install or uninstall has run on a host, only against an
in-memory model. One install in a disposable WSL2 guest published a release and was
stopped on purpose before its first unit access.

The published unit sets `GJC_REMOTE_SYSTEMD_SERVICE=bot`. With it the bot writes one
JSON line to its log for every change of its listener, its Discord session and its
connected hosts. Each line is bound to the systemd invocation and the process. Do not
set this variable yourself: a start without a valid systemd invocation is refused.
Releases up to `v0.4.0-rc.16` ignore the variable and write no such lines, so an
install of such a release ends with `SERVICE_STARTUP_TIMEOUT`.

**Ready means that every configured host is connected.** `install` succeeds only if the
bot reports its listener, its Discord session and all hosts of `HOST_TOKENS` within 50
seconds after the start. This is true for the moment of the decision, not later. One host
that is off fails the install. Start every daemon first, and restart a daemon that the
bot refused before: it waits 5 minutes by default until it tries again.

Before the first write, `install` checks the points below. A refusal has the code
`SERVICE_BOT_CONFIG_` with the name in brackets, `writes: 0` and no value of a file.
The files are compared again directly before the start (`CHANGED`); the port is not.

- `/etc/gjc-remote/bot.env` belongs to root with mode 0600 (`FILE`). It contains only
  `KEY=value` lines: no comment, quote, backslash, `#` or outer space (`FORMAT`). A
  minimal file is:

  ```ini
  DISCORD_TOKEN=<token>
  HOST_TOKENS=<hostId>:<token>,<hostId>:<token>
  GJC_BOT_ALLOWED_USERS=<Discord user ID>
  GJC_REMOTE_REQUIRE_ALLOWLIST=1
  ```

  Also allowed are `HOST_WS_PORT`, `GJC_INVOKE_IDLE_TIMEOUT_MS`, `GJC_INVOKE_HARD_CAP_MS`,
  `GJC_REMOTE_DEBUG=0` and the requested `CHANNELS_CONFIG`. Every other key is refused
  (`KEY`), so a copy of `bot/.env.example` does not work.
- The values start the bot (`DISCORD_TOKEN`, `HOST_TOKENS`, `ALLOWED_USERS`, `TIMEOUT`,
  `PORT`). There are 1 to 16 hosts, and they match the request. The port is 1024 or higher
  and free (`PORT_IN_USE`).
- `gjc-bot` has the requested UID (`ACCOUNT`). The runtime is the approved file at its real
  path (`RUNTIME`). Its folders and the working directory belong to root, only root can
  write to them, and the bot can pass them. The working directory has no `.env`
  (`WORKING_DIRECTORY`). The home directory exists (`HOME`).
- `channels.json` is a plain channel map that names only known hosts, and its folder has no
  trace of the managed authority (`CHANNELS`). The managed authority is not supported
  here. An ordinary mode 0644 file is refused. A folder and a file that belong to
  `root:root` need exactly these ACL entries, and no default ACL:

  | Entry | Folder | `channels.json` |
  |---|---|---|
  | owner | `rwx` | `rw-` |
  | management, recovery and bot account, one entry each | `r-x` | `r--` |
  | owning group | `---` | `---` |
  | mask | `r-x` | `r--` |
  | others | `---` | `---` |

The check trusts root and the bot account. A process that can control the running bot can
also write its status lines.

`status` needs root here. It reports a removed bot as absent after systemd has confirmed it.

`update` moves a running bot to a newer release, and `rollback` goes back to exactly the
previous one. Both keep the installed configuration and the set of hosts. The old bot runs
until the new release is published. Then it is stopped, and the new one has to become ready
as after an install.

- **If the new bot does not become ready, the old one is not started automatically.** The
  command fails, and the new bot may keep running without its boot link. After a reboot no
  bot runs. Run `recover`: it brings the old bot back.
- Use the same version of the command for `recover` as for the failed `update` or `rollback`.
  A version with another unit template refuses with `SERVICE_UNSUPPORTED` and changes nothing.
- A stopped, failed or edited bot is refused before anything is written. So is a release
  number that is not higher than the installed one, or that is lower than
  `highestReservedSequence` in the file described below.
- Do not delete the unit file or the folder `/etc/systemd/system/multi-user.target.wants`
  while an `update` or `rollback` is open. `recover` then refuses with `SERVICE_STALE`, and
  there is no supported repair.
- Both requests need `acceptServiceDisruption: true`, and an update needs the same kind of
  `source` as an install.
- The values for `expected` are in `/var/lib/gjc-remote/service-control/manifest/bot/`. Take
  `serviceGeneration`, `resourceProof` and, as `currentManifestFingerprint`, the
  `manifestFingerprint` of `current.json`. An update also needs `applicationSequenceFloor`,
  the `committedSequence` described below. A rollback needs `predecessorManifestFingerprint`
  instead, the `applicationManifestFingerprint` of `previous.json`.

`recover` also gives up an `update` or `rollback` that was interrupted or failed. **This stops a
new bot that already works, if its records were not written yet**, and starts the old one. It
checks that the old bot runs, not that its hosts are connected. If the old bot was never
stopped, it is left alone. Only if the new records were being written is the operation finished
and the new bot kept. The same `update` can be repeated. If the new release was published
already, it stays, and `committedSequence` is higher than before: read it again for the new
request, otherwise the answer is `SERVICE_STALE`.

`recover` finishes an `uninstall` that was interrupted, and gives up an `install` that was
interrupted or failed. In both cases it stops the bot if it runs, also after a reboot, and
removes it. **This includes a bot that already works but whose install did not finish.** Only
if nothing but the last records was missing is the install finished and the bot kept.
`bot.env`, `channels.json` and the home and log directories are not touched.

After a withdrawn install, correct the cause and run `install` again. Use the
`committedSequence` of `/var/lib/gjc-remote/service-control/floor/application-linux-x64.json`
as `applicationSequenceFloor`: it is no longer 0 if the release was already published.

- The same release can be installed again and its published directory is used again. The
  install still unpacks the release completely, so it takes as long as before, and every
  attempt can leave its archive and its unpacked files in `/opt/gjc-remote/.staging`. Do not
  delete that folder itself: every later `install` would then end with
  `SERVICE_MANUAL_CLEANUP`.
- Unless the next point applies, a release that is older than `highestReservedSequence` in that
  file is refused with `RELEASE_SEQUENCE_DOWNGRADE`, and another release with the same number
  with `RELEASE_SEQUENCE_CONFLICT`. This also counts a release whose install ended
  before it was published: then even the last committed release is refused. Both refusals come after the first record: run `recover` again before the next
  `install`.
- A release whose archive is already published, but which is not the last committed one, is
  refused with `SERVICE_PENDING`, `writes: 0` and `ambiguous: true`, whatever its number.
  Nothing was recorded, so `recover` is not needed.
- Install the release that reserved `highestReservedSequence`, or a release with a higher
  number and another archive.

For `recover`, take both `expected` values from the file with the highest
number in `/var/lib/gjc-remote/service-control/transaction/bot/`, not from `head.json`:
`transactionId`, and `transactionFingerprint` as `journalFingerprint`.

The request is one line with sorted keys, no spaces and no line break at the end.
Replace `<roles>` with the same `roles` object as for `install`:

```text
{"acceptServiceDisruption":true,"expected":{"journalFingerprint":"<transactionFingerprint>","transactionId":"<transactionId>"},"roles":<roles>,"schemaVersion":1,"target":{"component":"bot"}}
```

- Apart from the `SERVICE_PENDING` case above, nothing was changed only if the refusal has
  `writes: 0` and `ambiguous: false`.
  Otherwise, or if `recover` itself was interrupted, read the values again and repeat it.
- `SERVICE_STALE`: the values are old, or the unit, link, drop-in or process does not match
  the installation. A bot that runs without its unit file is refused too. After an `install`
  or `uninstall`, stop it with `systemctl stop gjc-remote-bot.service` and repeat. If only the boot link
  `/etc/systemd/system/multi-user.target.wants/gjc-remote-bot.service` is left without the
  unit file, remove that link as well.
- `SERVICE_TREE_AMBIGUOUS`: a process could not be read completely, for example because it
  ended at that moment. Repeat it. If it stays, the program file of the running bot was
  probably replaced, for example by a package upgrade: stop the bot as above and repeat.
- `SERVICE_NOT_PENDING`: nothing is left to finish. Check `status`. If the bot is still
  installed after an `uninstall`, or absent after an `install`, that command had recorded
  nothing yet or was settled already: repeat it.

Known limits of the implementation:

- `uninstall` needs a running bot whose unit is unchanged. A stopped, failed or
  edited bot is refused with `SERVICE_STALE` and nothing is written.
- A host with a committed managed daemon is refused. A daemon whose installation
  was interrupted before its commit is not detected.
- `install` accepts only an offline release and may take up to 30 minutes to publish
  it. The limit is checked between steps, so a long step can exceed it. An install
  that passes the limit after its journal has started has to be withdrawn with `recover`: files,
  and possibly the complete release and its committed sequence, stay on the host. The
  result is `SERVICE_ACQUISITION_DEADLINE_EXCEEDED`, or usually
  `SERVICE_MANUAL_CLEANUP` if a file was left unfinished. One measured publication of
  the signed `v0.4.0-rc.16` release took about 17 minutes in a WSL2 guest.
- After an interrupted `install` the bot may still be running until `recover` is run. Its
  staged files are not deleted.
- The journal of the bot is never shortened, and every `update` and `rollback` reads it many
  times, so each one is slower than the one before. The last steps have to end within 60
  seconds after the start of the new bot, and up to 50 of them may pass until it is ready. In
  an in-memory test these steps took 4 seconds for the third operation and 11 seconds for the
  seventh. From about then on, a bot that becomes ready late can fail its update. Repeating
  does not help, because a failure and `recover` also make the journal longer. This has not
  been measured on a host.
- An `install` that ended while it created the protected store leaves
  `SERVICE_MANUAL_CLEANUP` without a journal entry. `recover` cannot settle that, and there is
  no supported repair yet.
- `recover` can also refuse, for example with `SERVICE_MANUAL_CLEANUP` or `SERVICE_STALE`, if
  the published release was changed before its number was committed. Repeating does not help, and there is no supported repair yet.
- Do not delete single store files to get past a refusal.
- A power loss while a store file is written can leave a temporary file that keeps the
  store from opening. `recover` does not repair that.
- After an uninstall, the bot cannot be installed again on the same host
  (`SERVICE_TOMBSTONED`).

### First test installation

Start from an empty, separate systemd guest. Do not create an example unit or
seed a manifest to make the management CLI report ownership. The standard
Linux package ships without a mutation host; a valid
offline request on the default package returns `SERVICE_UNSUPPORTED`, exit 1,
and `writes: 0`. The fixed first-install adapter is distinct from the status
adapter. The read-only status command host cannot start services.

For the single PREDEPLOYMENT daemon in `gjc-issue240-first-install`, the
offline commands are:

```sh
node scripts/verify-linux-first-install.mjs prepare --output "$candidate" --inputs "$inputs"
node scripts/verify-linux-first-install.mjs inspect-stage --candidate "$candidate"
node scripts/verify-linux-first-install.mjs verify-reports \
  --candidate "$candidate" --binding "$independent_binding" --evidence "$reports"
```

Run these as a nonroot Linux x64 builder with the pinned Node 26.12.1 runtime.
They inspect or produce an **unapproved** candidate, never dispatch a root
command. A missing reviewed load route is a preparation failure, not permission
to use the writable checkout. The production application/embedded native
keys are not replaced by the disposable controller's keys. In this guest
only, `direct-reviewed-copy-v1` uses explicit operator authorization and
independent review of the exact build. There is no installation permit issuer.
The administrator selects the named guest directly and protects the installed
copy through use. The offline verifier cannot select a guest or elevate.

In fresh private build inputs only, put the exact bytes of
`native-control/test-fixtures/service-linux-first-installation.template.mjs`
at `controller/native-control/src/service-linux-first-installation.js`
(0444) **before** dependency discovery and measurement. Do not replace the
stock source or patch a prepared candidate. The status slot and separate
original-process stop policy are not activated by this step.

**Network choice for this test only.** No production service requires a
network namespace, a local registry, or a loopback-only endpoint. In a fresh
test input retain both original systemd sources (the service controller reads both, but
does not install a bot). Before discovery, set
`controller/native-control/src/service-linux-first-install-network.js` (0444)
to exactly one of these single lines with a final LF:

* `export const FIRST_INSTALL_NETWORK = 'systemd-private';` — recommended for
  isolated tests. Start `gjc-first-install-registry.service` first with
  `PrivateNetwork=yes`. The staged daemon uses `PrivateNetwork=yes` and
  `JoinsNamespaceOf=gjc-first-install-registry.service`, with `After=` and
  `Requisite=` on that registry. `Requisite=` does not start the registry.
  Both processes must share one namespace distinct from the guest's, with
  only `lo` and no external routes. No manual namespace mount is required.
* `export const FIRST_INSTALL_NETWORK = 'guest-loopback';` — use the normal
  guest network for both services (`PrivateNetwork=no`). A dedicated namespace
  is unnecessary for local registration and heartbeat. Both endpoints must
  still be `127.0.0.1`. Other guest processes can reach the listening port and
  outbound traffic is not blocked. Use only disposable credentials and a
  trusted test guest; this mode is not proof of network isolation.

These are different measured builds, not launcher options. A missing peer,
unsupported isolation or identity mismatch must not trigger fallback. Compare
both processes against the guest's PID 1 network namespace and the pinned peer.
Keep the registry running through the stopped observation. The retained
`namespace` evidence binds `networkProfile`, `identity`, and `guestIdentity`
(device/inode pairs). Report `interfaces: ["lo"]` and `externalRoutes: []`
only for verified isolation; both fields are `null` in `guest-loopback`.

Use the `linux-x64-administered-os-v1` loader profile. Normal Linux administration
and distribution packages are trusted; no frozen OS image is required. The
staged `system` inventory is an ELF compatibility reference, **not** a snapshot
of the guest's active cache, preload configuration, hardware variants or NSS.
At launch the administrator must ensure system resolution is protected,
excluding user-writable search paths, aliases and inherited overrides.
Review the exact product generation, including Node, Bun, the
controller, the flag-free peer and its license, and all product load paths.
The full specification has independent installer, peer, Node and Bun roots.
The generated status inventory is only the physical-route projection from
the status actors; it does not describe the full first-install graph. Retain
and authenticate the full specification and both measured trees separately.
The live status host still verifies its exact `systemctl` image.

Include `/usr/bin/busctl` and its loader dependencies in the managed OS
reference and pre-execution checks alongside `systemctl` and `journalctl`.
The private installer brackets a fixed typed D-Bus property read with two
full manager reads. `[unprintable]` alone never proves an empty condition
list. A never-started template or suppressed trial can have unset runtime
UID, empty control group and `no` results with zero evaluation timestamps.
After start, require actual UID, cgroup, invocation and positive evaluations.
The systemd 255 journal sequence number and ID must match the cursor.

Keep the offline candidate wrapper private (0700). Inside it the controller
is public code, not a place for credentials. Use 0755 for the controller
root, 0755 or 0555 for subdirectories, readable 0644/0444 data and 0755/0555
executables, respecting the stricter 0555 pins on the runtime and helpers.
The source files `service-status-native-policy-binding.js` and
`service-platform-dependencies.js` must be 0644 for offline substitution;
their resulting staged files are 0444. The process collector
`native-control/scripts/observe-linux-first-install-process.mjs` must
already be 0444: the installer keeps no startup evidence if it is writable.
The same holds for
`/opt/gjc-successor/management/native-control/test-fixtures/service-linux-successor-peer.mjs`.
Set input modes before measuring, never on an approved copy.
The administrator must check effective access through all installed
ancestors for the peer, daemon and status account, including ACLs.

For the Linux x64 first-install controller only, build the separate
`native_install_controller` target. In a fresh nonroot build run
`node native-control/scripts/measure-install-controller.mjs` once before
preparing inputs. It loads the **local build** via its held descriptor and
checks the exact private export set, order, signatures and report, including
`controllerSessionVersion: 3`, `controllerDurability: 'syncfs-v2'` and
deadline-bearing publication. There is no batch ABI. Retain
`native-control/build/Release/native_install_controller.measurement.json`
in that build tree. Copy `native_install_controller.node` to the fresh
controller input as `native-control/build/Release/native_control.node`
(0555) before discovery and review. Do not include either a second image
or the measurement in the input. Offline preparation compares the measured
image and contract digests before signing; it never loads candidate code.
The local receipt is build evidence, not independent authorization. Review
the exact adapter and loader source and mode against independent pins, never
against pins regenerated from the input. Static checks cannot establish
runtime descriptor identity: the loader must authenticate and load the same
held file, then check the contract before retaining private capabilities.
The signed application keeps its separate stock ABI 5.3 addon (92 exports).

The Linux native build produces `native-control/build/Release/service-host-state`
alongside the addon. Stage it as a regular executable without setuid bits. This
one-shot operation accepts only the verified CONTROL binding on stdin. It
creates only an absent daemon-owned `host-state`, checks the retained parent
and witnesses, and reports writes even on failure. The installer no longer
invokes Python; build tooling and separate test observers are outside that claim.

Retain `copySha256` from the independently inspected build outside the
generation. Unlike `commitmentSha256` (the hash of `candidate.json`), this
covers all copied entries including hidden files, link targets, modes,
release, signatures and metadata. It uses a GNU tar stream of NUL-delimited
`./` paths sorted in C byte order, no recursion, mtime zero and numeric
owner/group zero. The private wrapper itself is excluded. Prepare a fresh
root-owned copy under `/opt/gjc-first-install/g003-first-install-v1`, never
chown a builder's writable tree in place. Check all ancestors and ACLs, and
verify the **installed** `controller/native-control/scripts/install-linux.sh`
against the independently reviewed `closure.launcher.sha256` **before Bash
runs**. A script cannot authenticate its own first instruction.

The guest administrator supplies a clean environment and protected canonical
stdin. The installer has UID/GID 0 and no supplementary groups other than 0.
Use root:root for the installed generation, its ancestors and the setup
directory `/etc/gjc-first-install/g003-first-install-v1`. That directory
contains `service-authority.json` and the root-only 0600, 32-byte
`installer-ipc.key`, independent of the daemon token. Keep the daemon's
`/etc/gjc-remote/daemon-<serviceKey>.env` root-owned 0600.

**Before the one-shot launch**, check the external directories named by
the reviewed request. For this fresh fixture `/var/lib/gjc-first-install`
must be a root:root directory (0755). Its `work` and `home` children and
`/var/log/gjc-first-install` must already be empty directories, 0700,
UID 997 / GID 988, with no aliases, extended or default ACLs. Verify access
as the daemon. Stop before claiming the attempt if any check fails.
These are administrator-provided paths, not the installer-created
`/var/lib/gjc-remote/host-state`. Do not repair a partial installation by
adding them after a failed attempt.

Run the real registry with the installed `controller/runtime/bin/node` under
`/system.slice/gjc-first-install-registry.service` at `ws://127.0.0.1:13791`.
It owns `/run/gjc-first-install/peer/registry.sock` (0600, parent 0700).
Apply the same reviewed network choice to the registry and daemon.
Use the fixed peer account (UID 999, GID 989), daemon (997, 988), management
(1000, 1000) and recovery (UID 995). The installed launcher interface is
`/bin/bash --noprofile --norc -p <absolute-installed-launcher> <copySha256> <peerPid> <scopeFingerprint> <environmentSha256>`.
The scope fingerprint is the validated catalog field, not a digest of the
whole catalog; the environment digest binds the exact protected EnvironmentFile.
Never put a token or IPC key on the command line. The launcher rechecks the
copy and exclusively creates `install-attempt/launch.json` under the setup
directory, then replaces itself with `gjc-remote-service install`. The record
binds the attempt to this boot and process, not to a transferable approval.
Retain even a partial attempt on failure. Count these setup effects separately
from CLI writes and do not retry or remove the marker.

For successor qualification the private installer also retains the original
startup observation and the pre-enable observation, each with its own journal,
in `install-attempt/startup-witness.json` (root only, 0400). This requires a
newly measured controller copy. Do not patch a staged copy or substitute a
later observation. The guest gate checks the same file and parent for durable
publication after a successful install. Retain its digest independently and
verify the bytes transferred to the UID 1000 anchor assembler against it.
Missing or incomplete evidence blocks qualification even when the service
was installed successfully. Preserve the CLI receipt and do not retry.

Launch evidence and `commands.json` bind the operator authorization and
independent review digests, the reviewed and observed copy hashes, launcher,
first execution and runtime, and the administrator-controlled OS resolution.
The guest administrator retains the fixture after the installer exits.

The report command does not issue an approval or run anything in the guest.
It compares bounded files against an independently supplied binding. A result
of `CONSISTENT` is a statement about those bytes, **not** authentication of
their issuer. `OBSERVED_FAILURE` preserves a known product failure even when
other evidence is missing; `BLOCKED` means the comparison could not be
established. Do not use any of these reports as the source of their own
trusted digests.

An ordinary root-owned `/opt` on the host filesystem is sufficient. No dedicated
mount, disk type, inherited directory descriptor or read-only remount is required.
The installer and systemd must share the mount namespace and root view.
Neither `/` nor `/opt` may be a symlink or writable by nonroot accounts.
Unrelated applications may already be present in `/opt`. For this fresh install,
`gjc-remote`, `.gjc-service-opt-container.v1` and `.gjc-service-opt-gjc-remote.pending`
must all be absent there. A previous partial installation is not adopted.

The native store creates staging, release and witness objects as root with
distinct ACLs from the start. The daemon can read the release, not staging;
management and recovery cannot rewrite either tree. `linux-package-v3` is
only for the pinned offline Linux x64 daemon, generation 1 with no previous
installation. It assumes a trusted administrator, OS, writer and local
filesystem. No update, network, bot, reused tree or public speed option.

The store claims one authenticated candidate. It verifies the compressed
package twice on the same descriptor, decompressing once. The authenticated
inventory bytes go first through the same session as the payload, one file
at a time in data frames of at most 1 MiB. Strict archive and EOF checks,
checked source close, compatibility, hashes of actual staged inventory and
all critical files (including SDK resolution inputs and native aliases),
and one physical layout check precede sealing. Ordinary file contents are
not individually hashed here. A same-size corruption or disagreement between
signed package and inventory can escape detection. Keep independent full
file verification; neither layout nor activation checks replace it.

Require stable Linux 5.17 or newer; older, release candidate and unknown
kernels refuse. Keep the four scratch and candidate creation directory
barriers and all CONTROL and record barriers. Within that private session
only, defer interior creation, dirty retirement and final directory ACL
flushes, including the root's final ACL. Keep ACL readback and checked
child closes. Call `syncfs` once on the original candidate root descriptor
held since before the first write, before `publication-intent`. This waits for
the **whole filesystem**, not just the candidate. On a shared filesystem,
unrelated writes can delay installation or cause a reported error. Any
`syncfs` failure, even `EINTR`, `ENOSPC` or `EIO` from another application,
leaves durability uncertain. The installer stops without retry or publication.
Preserve the attempt for manual review.

The `600000ms` acquisition limit is not a normal installation time target.
Neither the 180 s and 60 s installation aims nor the isolated staging
measurements in [ADR 0006](../../adr/0006-native-service-lifecycle.md)
are product timings or changes to the startup budget.
Recheck authority, identities, mount, floor, reservation, head, target
absence and cutoff after sealing before intent and again just before
no-replace rename. After rename, attempt both parent syncs independently
and settle even on expiry or cancellation. Require source absence, matching
destination identity and mount and revalidated authority for observation.
`publication-intent` without a settled `publication-observed` may already
have renamed the release. Neither record alone proves sequence or service
commit. On uncertainty do not advance to sequence commit or activation.
Preserve both sides, partial trees, reservations, attempt records, cumulative
writes and any pending head. No automatic retry, recovery, adoption, rollback
or deletion; a missing receipt does not mean zero effects. Trial, restart and
boot activation may outlive installer failure; check actual manager and
process identities before any separately authorized intervention.

For a fresh, independently reviewed V3 test run, the administrator's
wrapper can capture the first `SERVICE_TRIAL_NOT_OBSERVED` check. Before
launch, redirect fd 2 exclusively to a **new**, empty, root:root 0600
regular file `/root/gjc-measure/install-errors.log` in the private 0700
wrapper directory. Do not reuse or truncate previous evidence. Keep fd 0
and fd 1 separate. The installer neither opens this path for writing nor
changes the public receipt. After cleanup it attempts one line on failure,
for example `SERVICE_TRIAL_NOT_OBSERVED start.tree-fingerprint`. `start`
identifies the initial post-start check, `startup` the polling loop, `final`
the last epoch checks, and `journal` the retained log boundary or records.
`start.policy-<property>` names the first mismatched property, not its
value. Missing or partial lines are inconclusive. A diagnostic is not proof
of daemon state, rollback, or permission to retry.

The private first-install service controller treats an initial Linux `D` (uninterruptible
wait) sample as inconclusive only for the daemon it just started. It waits
100 ms between observations, sharing the 30 start polls and the original
60-second startup deadline. It does not issue another start. Only `R` or
`S` on the original process can proceed to the full tree and cgroup checks.
The boot, manager invocation, PID, start ticks, image, owner, parent and
live journal action must still match. Persistent `D`, cancellation or
identity drift cannot produce an observed trial. `start.process-time`
identifies a clock or deadline refusal during the wait or its final checks;
`start.process-state` identifies exhausted or invalid state samples.
A temporary `D` alone is not a terminal diagnostic. This allowance does not apply to a pending action,
recovery, subsequent startup checks or the stock service controller.

**V3 protected evidence.** Require a fresh measurement and matching candidate
`evidenceProfile`. Package transactions, application bindings, external report
bindings and protected brackets require `schemaVersion: 3` and
`evidenceProfile: linux-package-v3`. Do not renumber schema 1 floor records
or schema 2 code inventories. Only separately qualified read-only status may
project a committed chain with matching references, head, ownership and
typed manager bracket. Mixed, pending or spliced proof must refuse. Require
zero writes in both cases; zero alone is not success. Stock slots stay inert.

Collect the following in **each** before and after snapshot of both
`protected-running.json` and `protected-stopped.json`. Keep the 16 MiB
per-bracket limit, external file commitments and canonical `{path,facts,value}`
records with measured owner, mode and distinct file identities. Verification
uses retained report bytes only. Missing collection blocks qualification;
a digest or a later read of the live store cannot replace a record.

* Under `/var/lib/gjc-remote/service-control/floor`, retain
  `store-registration.json`, `application-linux-x64.json`,
  `application-linux-x64.witness.json`, `history/registration-incarnation.json`
  and the measured `history` path, directory identity and bounded listing.
  Bind roles, platform, CONTROL and history roots to that registration.
* Retain exactly application revisions 0 bootstrap, 1 reserve and 2 commit
  (not release sequence 15). Capture each directory path and identity,
  `state.json` in all three and `intent.json` in 1 and 2. Names start with
  `application-linux-x64-r` and a 16-digit zero-padded revision, then
  `-bootstrap` or `-<action>-<transactionFingerprint>-<serviceKey>`.
  Check the zero floor, each predecessor, intent, state, floor and stable
  witness against actual records, fingerprints, canonical bytes and facts.
  No missing, extra, pending or abandoned transition qualifies.
* Reserve binds the `prepared` transaction; commit binds `sequence-reserved`
  for the same service, transaction ID, nonce, manifest and sequence. Both
  publication records and commit's previous floor must match the reserved
  floor. Join archive, layout, source and destination to the observed
  settlement, committed publication and release sequence. Match final floor
  and witness to the committed revision and require unchanged protected
  history across observations.

**V3 observation copies (test only, Linux x64).** Keep the private, nonroot
build candidate for `inspect-stage`; do not run the reader from that tree.
After the initial install commits, collect the final transaction entry and
independently review the following canonical JSON fields in a separate file:

- `generation` (candidate commitment), `copySha256` (installation tar digest),
  `sourceCommit`, `machine` (machine-id), `boot` (raw boot UUID);
- `head` (committed transaction fingerprint, **not** the prepared receipt),
  `manifest`, `resource`, `platformResource` (final manifest fingerprint,
  resource proof and expected-after platform resource fingerprint);
- `invocation` (original InvocationID), `pid` (original numeric MainPID),
  `conditionTime` and `assertTime` (positive numeric monotonic timestamps
  from the two typed systemd evaluations).

As UID/GID 1000 with no other groups, in a private build directory, use
the reviewed Node 26.12.1 binary to prepare each reader separately:

```sh
node scripts/prepare-linux-v3-status.mjs "$candidate" "$reviewed" "$committed_entry" running
node scripts/prepare-linux-v3-status.mjs "$candidate" "$reviewed" "$committed_entry" stopped
```

The builder rechecks the signed candidate and OS reference, disables the
install slot and measures a status-specific graph. It does not issue an
authorization, publish, stop or query. Independently verify both complete
copies, including each external binding, inventory wrapper and launcher.
Provision only fresh protected `/opt/gjc-running-v3` and `/opt/gjc-stopped-v3`
roots; keep paths and loader inputs protected throughout use. Run the
appropriate `gjc-remote-service status` by name from that copy's `bin` with
a clean environment, pipes and canonical input as the management account.
The launcher enforces Landlock; the reader checks the boot, original
invocation, transaction and typed manager observations on both sides.
Neither copy is a generic service reader. Do not modify the original
installation or activate a stock slot.

Require original-process exit evidence independently of the stopped CLI.
The following applies to the G001 stop only, where the unit stayed enabled
and was signalled through its pidfd. After a successor stop the unit is
unloaded and retains none of these values, so do not cite this as the
successor projection.
After a separately authorized single pidfd SIGTERM, every stopped sample
must retain the original InvocationID and ExecMainPID, with MainPID 0,
UID `[not set]`, empty ControlGroup, inactive/dead and successful exit.
Require empty tree and retired socket within 35 seconds, then at least
30 seconds without restart before the stopped lookup. Never select a
replacement or retry an uncertain signal.

**Successor diagnostics (not a service operation).** For the isolated
Linux x64 qualification, the administrator retains the signed rc.15 and
rc.16 application bundles under `/opt/gjc-successor/sources/1` and
`/opt/gjc-successor/sources/2`, respectively. Each protected directory
contains only the application manifest, its signature and the archive.
The private reader verifies the files through retained descriptors and
checks both archive passes, native aliases and SDK metadata. Each addon
is checked against its own signed build, not the other version's hash.

The separate publication reader compares two complete SDK tree listings
with each other and, if the caller retained an original listing, with that
one. The successor controller retains none, so its first listing is the
baseline. The reader checks the stricter
release ACL on the root and every descendant during both scans and reads
all file bodies between them, including `bundle-files.json`. Its 1,800-second
per-release ceiling cannot extend an enclosing operation's deadline. On a
WSL2 guest one inspection took 907 seconds for rc.15 and 976 seconds for
rc.16. Both releases are inspected twice in an update that stops at R2,
three times in a recovery from R1 and once in a rollback; an update that
stops at R1, a recovery from R2 and an uninstall do not inspect them. At
that speed the inspections in a recovery from R1 alone take about 5,650
seconds, and their ceilings add up to 10,800. Put no overall time limit on
the controller: a recovery session opens only once.

The observations of both readers are not an installation receipt, a lock, or proof of an
uninterrupted mount or process lifetime. Neither reader authorizes
`update`, `rollback`, `recover` or `uninstall`.

**Successor registry fixture (test only).** The first-install peer admits
one connection and fails on its first close. It stays unchanged.
`native-control/test-fixtures/service-linux-successor-peer.mjs` is a
separate fixture for the isolated `gjc-issue240-successor` guest. One
registry started before G1 admits at most three daemon connections on the
same listener. The successor transactions are fixed at start. G1 uses
the unchanged first-install request and response with its own key. Later
steps use two further keys, one for the transition channel and one for the
observer channel. All three differ from each other and from `HOST_TOKEN`.
Every successor-channel request is bound to the machine, boot, service key
and this registry invocation. The guest name is a fixed label of the
fixture, not a value it can verify.

Each epoch runs REGISTER, confirmed REGISTER_OK, a confirmed application
PING and the application PONG. The connection, the registration and the
PONG must all fall within 60 seconds of the arm. A stop is announced for
the accepted connection and the planned transaction. Only a normal close
within 35 seconds, followed by one observer acknowledgement at least 30
seconds after the close the registry saw, opens the next arm.

The stop must name the registry-side socket of the accepted connection.
Startup observation ends 60 seconds after the arm and the first-install
operation ID is not available to a later controller, so that controller
asks the transition channel to `identify` the current epoch. It returns
only that socket identity, only after the application PONG and only while
the epoch is armed and no stop has been announced. It neither changes
state nor reopens observation, and it counts against the request budget.
The answer is input to the following stop only. It is not startup or
health evidence, and it is the registry's own value handed back: a real
controller must compare it with what the daemon-side collector sees
before announcing the stop.

Two kinds of failure are kept apart:

| Event | Result |
| --- | --- |
| Unannounced close, non-normal close code, socket error | Registry fails for good |
| Duplicate connection, or one before an arm or after the window | Registry fails for good |
| Window passes without the application PONG | Registry fails for good |
| No normal close within 35 seconds of the announced stop | Registry fails for good |
| Frame above 16 KiB, or a failed send, on the accepted connection | Registry fails for good |
| Malformed, binary or repeated REGISTER frame on the accepted connection | Registry fails for good. The real registry also closes such a connection, so the tests show the outcome but not this check on its own |
| Observer reports a forced exit, or a gap above one second between samples from the last sample with the process to the end of the quiet interval, for that stop | Registry fails for good; a later favourable report is refused |
| Observer reports an exit later than 35 seconds after a dispatch that lies between the announced stop and the observed close | Registry fails for good; a later favourable report is refused |
| Wrong key, scope, transaction or order, replayed challenge, fourth arm | That request is refused; state is unchanged |
| Late callback or frame of a retired epoch | Ignored |

The fixture does not load code, open the store, call systemd or send
signals. All ticks are `CLOCK_MONOTONIC` nanoseconds of this boot as read
by `process.hrtime.bigint()`. In the sampled-evidence profile of ADR 0006
the dispatch tick is the registry's own stop announcement tick handed
back, the exit tick is the first sample without the process, the quiet
tick is the last sample of the unbroken interval and the evidence digest
is the head of the sampling chain. The registry checks only that the
dispatch lies between the announced stop and the close it saw, and that
the quiet interval has passed on its own clock. It cannot see a SIGKILL
that follows a normal close frame, and the daemon also closes normally
from its fatal-error path, so the observer's `forced` report is the only
channel for that fact. The observer derives it from the manager's journal
records and the retained failed unit. It cannot tell a daemon killed by the
default action of SIGTERM from a clean exit; only the normal close frame
does. The acknowledgement is authenticated input, not process or manager
evidence; the sampling process retains the chain it commits to.

The heartbeat (250 ms, 2 second timeout) applies for the whole run, and any
other local process that connects once to the loopback listener ends it.
Both fail closed. The guest must have no other local principal.

### Offline sampled-evidence verification

`scripts/linux-successor-evidence.mjs` exports an offline consistency verifier;
it has no command-line interface and does not read files or contact a guest.
An operator may load already-retained inputs and call it from Node. Keep the
sample chain head, the journal pins, and (for a hand-over) the recovery
delegation digest independently retained; do not derive the expected values
from the records being checked.

The API accepts the parsed chain records and their independently retained
64-character lower-case hexadecimal head digest, the exact canonical bytes of
the successor journal document and retained journal pins, and either `null`
or the independently retained SHA-256 digest of the recovery delegation:

```js
import { readFile } from 'node:fs/promises';
import { verifyLinuxSuccessorEvidence } from './scripts/linux-successor-evidence.mjs';

const records = JSON.parse(await readFile('evidence/records.json', 'utf8'));
const headSha256 = (await readFile('evidence/head.sha256', 'utf8')).trim();
const journal = {
  document: await readFile('evidence/successor-journal.json'),
  retained: await readFile('evidence/successor-journal-pins.json'),
};
// null for an ordinary full run. For R1/R2 this must be a separately retained
// canonical prefix and its retained pin file, not a prefix reconstructed from
// the final journal or a head copied from the evidence chain.
const checkpoint = null;
// Independently retained from the one-shot recovery delegation, not copied
// from the chain under review. Use null when there is no hand-over.
const recoveryDelegationSha256 = null;
const result = verifyLinuxSuccessorEvidence({ records, headSha256, journal, checkpoint, recoveryDelegationSha256 });
console.log(JSON.stringify(result));
```

The file names above are an example offline input layout, not a repository
CLI or an issued evidence bundle. A checkpoint input contains its point, the
independently retained prefix document and pins, the fence head recorded at
that boundary, and the exact predecessor identity (unit, invocation ID, PID,
start ticks and cgroup). The checkpoint and predecessor must be plain objects
with own data properties; accessors and proxies are rejected rather than
executed. The verifier replays that prefix, matches its canonical entries to
the same prefix of the final journal, and checks the pinned anchor, head and
null pending fingerprint. If the chain ends at that prefix without a
verified continuation, the result is `assurance: "checkpoint-only"`; prefix
agreement is not hand-over validation and does not authorize a controller to
resume. A resumed result is `assurance: "sampled"` only after a matching
handover, the predecessor's PID 1 stop record and observed PID/start-time and
cgroup absence, and a fence mapped in order to every journal entry after the
checkpoint. Invalid or incomplete input throws the generic
`LINUX_SUCCESSOR_EVIDENCE_INVALID` error.

G1 is bound to a canonical physical digest over the validated G1 snapshot and
the first sampler, daemon process/invocation, and unit-object facts. A G1
record immediately follows the first sample/cursor fence and commits that
fence head, so matching labels alone cannot substitute another physical
sample chain. Every private schema 4 journal entry, including `prepared`, each
intent/action/observed entry, and `committed`, carries its own
`fenceHeadSha256` in the body covered by its transaction fingerprint. Its
matching `step-fence` follows a sample and its immediately following cursor
excerpt, names the exact next entry position and previous journal fingerprint,
and commits the excerpt hash. A post-run attachment or reordered fence cannot
validate the entry.

R1 must pin `publish-release/observed` with its active floor reservation.
After the predecessor controller is observed absent and the handover is
recorded, the resumed chain must contain a separate read-only
`publication-revalidation` record immediately after its own sample/cursor
excerpt and before the first resumed `commit-floor/intent`. That record binds
the exact transaction and reservation plus the current and candidate artifact
readbacks, and its `fenceHeadSha256` commits the preceding excerpt.
`commit-floor/intent` then gets its own later sample/cursor and entry fence.
The journal continuation still follows its existing order and must include a
complete `verify-publications/observed` before provisional
protection. R2 must pin `stop-old/observed` and preserve the registry stop
commitment and announcement tick; its continuation starts at
`prove-quiescence` and includes the complete quiescence observation. Neither
prefix can be reconstructed from the final head and then presented as an
independent checkpoint.

Every sampled-profile record includes the raw decimal nanosecond readings
`monotonicNs`, `boottimeNs`, `monotonicAfterNs`, in that order of acquisition.
The two monotonic reads bracket the boot clock read by at most 10 microseconds.
Reject overlapping brackets and require a possible nonnegative, nondecreasing
boot-minus-monotonic offset across the entire chain. In particular, carry the
greatest lower bound seen so far (`boottimeNs - monotonicAfterNs`, at least
zero); it must not exceed `boottimeNs - monotonicNs` for any new record.
Check maximum intervals from the earlier bracket's start to the later end,
minimum intervals from the earlier end to the later start, and check the boot
clock intervals separately. The registry's announcement tick is unchanged.
Check the observer, registry and controller against PID 1's initial time
namespace. The G1 gate does this for the observer and registry. No script
does it for a controller: as soon as its unit has a `MainPID`, run
`[[ /proc/PID/ns/time -ef /proc/1/ns/time ]]` as root with that PID and keep
the result.

The intervals above are guest-clock bounds, not proof of uninterrupted
host execution or absence of a VM pause.

The verifier requires contiguous, loss-free unfiltered journal ranges and a
sample immediately followed by each cursor read. It bounds gaps between
ordinary samples to 10 seconds, the announced-stop-to-first-absent-sample
interval to 35 seconds, and the post-exit quiet interval to at least 30
seconds. From the last sample showing the process through the end of that
quiet interval, every sample gap must be at most one second on both clocks.
When a hand-over record is present, its separately supplied recovery
delegation digest, point, transaction and independent checkpoint must agree.
The predecessor is identified by its exact unit, invocation, PID/start time
and cgroup. Retirement also requires the matching same-boot, same-unit,
same-invocation PID 1 nonzero main-process exit record and observed
PID/start-time and cgroup absence. A `failed` or collected `not-found` state
alone is insufficient: main PID zero, process absence and cgroup absence are
all required in the same sampler chain. `Started` event timestamps, not the
later excerpt-collection position, must follow retirement. An absent daemon
process is rejected when the same sample says the unit is active, has a main
PID, or still has its cgroup. The registry stop request retains the complete
captured socket value: local/remote address and port, inode, and sorted
nonempty descriptor list. All six fields are checked and committed together;
the verifier does not re-read the socket. Missing physical attribution or
invalid socket fields are refused. An unused delegation digest or a hand-over
without that digest is refused.

The verifier does not read or authenticate either the original or recovery
delegation and does not decide whether the original stop point was `none`, R1
or R2. Check that policy separately; a `none` delegation never authorizes
resumption at either point. It also cannot establish that a host acquired new
exclusive locks, consumed a delegation, ran the next step, or authorized a
writer. Those host-side checks remain separate.

The `starting`, `failed` and `restart-scheduled` journal `MESSAGE_ID` values
are systemd catalog values not measured by this qualification. Their checks
also match the job type or message text; the IDs are not independent guest
observations.

This check cannot re-read journald, authenticate a host, independently verify
the sampler's statements, prove process lifetime between samples, or replace
G001 exact-stop evidence. A positive result is not a service operation,
production qualification, guest authorization, or proof of signal handling.
Use it only as offline consistency evidence and retain the listed
sample-profile limitations with its result.

**Historical V2 experiment only.** Do not reuse or relabel `dwait` copies,
approvals or reports for V3. The `dwait` test uses separate **running-only and stopped-only** status
copies, not the installer or a generic Linux status configuration.
`scripts/prepare-linux-dwait-status.mjs` stages the running copy as a
nonroot user; its optional final `stopped` argument selects the other
build, not a runtime switch. It verifies the original candidate, disables
the install slot, and measures each graph against the independently reviewed
systemd 255.4-1ubuntu8.18 OS reference and live files. An OS tool update
can invalidate a status copy: remeasure and review fresh copies, never
patch the installed generation or bypass a pin. The external `binding.json` avoids a
self-referential inventory hash. Neither the binding nor a stage digest
grants authority. Independent review and administrator verification of the
whole protected copy, its paths, aliases, permissions and system tools are
required before running any of its code.

Only the designated unprivileged management account runs the by-name
`gjc-remote-service status` with canonical stdin, a clean loader environment
and the reviewed non-setuid launcher. The launcher requires no new privileges
and Landlock filesystem restrictions; the host command set stays unchanged.
The bootstrap worker brackets both `systemctl show` calls with typed
systemd 255 observations under the same deadline. The raw `[unprintable]`
fields do not prove absence. Both lists must be empty for the pinned
invocation, with matching successful evaluation and timestamps, before
success can be sealed. Only the stopped copy accepts the previously
evaluated original invocation as inactive/dead with MainPID 0, unset
runtime UID and empty ControlGroup. It does not substitute a runtime UID
or accept a never-started unit. Neither profile qualifies a replacement
process, another installation or present-day connectivity.

The historical administrative action is separate from both status calls.
The daemon UID sends one SIGTERM through the verified original pidfd.
Uncertain delivery is terminal. `verifyDwaitExactStopEvidence` checks the
independent records offline: original exit 0, no restart, empty tree and
retired socket within 35 seconds, then at least 30 seconds of quiescence
before the stopped call. The enabled installation and registry remain.

**Independent unit inspection.** `node scripts/inspect-linux-first-install-unit.mjs` is a nonroot diagnostic for
systemd 255. It renders the real drop-in and loads it in `systemd --test`
for trial, restart-armed and enabled phases. It reports template/drop-in
hashes and the computed dependency graph without starting a unit or changing
PID 1. Keep this offline result separate from a live target-epoch observation
and from a real, committed first installation.

Only `install` of the fixed signed offline daemon is in this profile. The
installer exits after the transaction. The daemon itself runs as `gjc-daemon`;
the installed systemd policy is root-owned and not writable by management,
recovery or the workload. This restriction does **not** change the protected
store's own role ACLs. To qualify the result, observe `owned/running` via
nonroot `status` and independent process evidence. The later authorized
stop is a separate, once-only action on the original verified process. A
second nonroot status must report `owned/stopped` with the same installation
generation and proof and zero writes. Stopped is not uninstalled: keep the
unit, release, endpoint, namespace, credential and application data.

The first-install lifecycle plans the signed component-relative entrypoint
under `/opt/gjc-remote/releases/<archive SHA-256>/` and checks the actual
published file and its digest before trial launch. It does not resolve a
manifest path relative to the caller's directory. The initial systemd probe
uses the absent-unit projection plus native object checks before `prepared`,
then rechecks immediately before native publication. A foreign bot drop-in or
dedicated daemon instance file must not be adopted. These observations are
not an atomic transaction across all systemd files; keep the managed-unit
policy and post-publication checks. A refusal after store bootstrap can have
nonzero writes.

For a daemon trial, use a dedicated local registry and a one-use test token.
Require a fresh registration and an application PONG on the same socket,
bound to the actual trial process; neither a login string nor a successful
`systemctl start` is a startup receipt. Running the signed daemon and registry
in the foreground on loopback is a useful prerequisite test but is **not**
a committed install or a managed `running`/`stopped` status test. The latter
requires the operation-scoped privileged install host, independently observed
Linux compatibility and startup evidence, and the real CLI transaction.

In the separate Ubuntu 24.04 first-install development guest, the signed
Linux x64 rc.15 daemon was also run as the main process of a *transient*
systemd trial (not a `gjc-remote-daemon@…` installation). The daemon ran as
`gjc-daemon` with no effective capabilities; its peer was the real rc.15
HostRegistry in a loopback-only network namespace. The peer observed
registration and application PONG on the same socket; the socket inode,
executable, MainPID and cgroup matched the running trial. Stopping it left
the transient unit inactive with MainPID zero. No Discord login, model call,
owned GJC unit or protected installation record follows from this check.

At the native store boundary all five role UIDs must resolve to accounts in
the target guest; they must be distinct, with UID 0 for `system`. A
schema-valid request containing an unknown UID is rejected at
`open_service_root`, even for a read-only lookup of a missing store. This is
not an absence result. Use the intended role accounts, not example UID values.

During a single read-only check of the OS directories above the store, the
controller can reuse a successful UID lookup. For a simple directory ACL
without named entries or a mask, it skips group enumeration only if the group
and other classes give the same answer for the requested traversal or read
and traversal. Each directory still has its own ACL and identity checks.
Each parent-chain traversal verifies its root once. No access decision carries
over to a later traversal, lock check or mutation.

While extracting a Linux application, the installer keeps open only the
directories shared with the preceding path (at most 63 below the candidate).
It closes changed components from the leaf up. Each new file still requires
the native check of the held and named ancestors and the artifact lock. The
installer closes the retained path before replay or publication. An unconfirmed
close prevents publication. The signed inventory index skips unrelated paths;
it does not cache file contents or replace the complete before/after checks
when sealing directories or publishing the release.

When the internal lifecycle finds a managed service manifest, it reads the
retained, signed application metadata from the protected store before
constructing the Linux service controller. The fingerprint, service identity, target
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

**Deployment contract for the installed status frontend (not an activation
procedure).** The issuer is the OS deployment provisioner, independent of the
Node process. For one protected installation generation it must bind the
by-name bin and first interpreter selection, Node and package resolution,
the controller inventory digest, the canonical addon signature policy, the
private bridge/host policy digest, systemctl and its loader closure, and the
complete role tuple including the management account's primary GID. Neither a
status request nor an environment variable may choose any of these. The same
generation must remain protected against replacement and pre-existing writable
aliases until both actors and their descriptors have been retired. Checking a
path's owner or hashing files from inside an already running CLI is not this
guarantee. No deployer-issued status profile ships with the checkout.

For review, the proposed anchor is
`/etc/gjc-remote/status-deployment-v1.json`, provisioned **outside** the
package. It would name a single protected installation generation and commit
the SHA-256 of the exact generated inventory file (not just its parsed
contents), the private policy and the fixed role/credential bindings. Root
and the named management caller would use the same anchor; the latter must
already have the bound primary group and no other supplementary group. An
independent launch policy must enforce the bound runtime before the first
Node instruction and pin that generation through cleanup. Merely creating
this proposed file is **not** admission and does not enable status.

The command host is restricted to the **one unit derived from the request**.
With no protected service record, the worker asks for exactly `LoadState`,
`ActiveState`, `SubState` and `MainPID` twice. Both successful observations
must independently report `not-found`, `inactive`, `dead`, `0`; a foreign
unit, missing property or manager error is not evidence of absence. This
four-property query does not relax the managed-unit proof. A worker result
for a different component, service key, platform or architecture cannot be
returned as success, nor can a valid inner result survive failed actor
settlement.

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

In an already trusted bootstrap worker, image preparation copies the host,
bridge and canonical addon into three sealed objects. It checks the raw policy
commitments, the independent native signatures, and each sealed object's size,
mode, seals and SHA-256 through EOF. Only a still-admitted operation with
confirmed source closes receives the image set. The bootstrap retains
ownership; the host inherits its image as fd4, and the worker inherits the
bridge and canonical addon as fd5 and fd6. The parent consumes its image-set
close operation before granting any command. Native host exit 3 means a
checked descriptor close was not confirmed, even if the parent saw EOF.

The controller inventory builder validates declared files and load paths in
separate controller and system staging roots. The installed reader parses the
generated file as data, not executable JavaScript. Its post-admission reader
compares the deployment commitment to the raw wrapper bytes, not the decoded
JSON. This is **not** a trust
root: the loader and the exact inventory bytes still require independent
authentication and lifetime protection before use. Neither tool enables
`status` or changes systemd.

**Managed-unit compatibility:** The managed service controller requires all 45 requested properties
from `systemctl show`. On the Ubuntu 26.04.1 WSL test host (systemd 259),
`systemd-journald.service` returned 44: `EnvironmentFiles` was omitted even
with `--all`. A separate D-Bus read confirmed that this property existed as
an empty `a(sb)` array. The missing bot unit also omitted `ExecStart`. These
omissions are not universal: the loaded `cron.service` returned all 45 keys,
including `EnvironmentFiles`. None of these read-only controls observed an
installed bot. Do not treat a missing property as an empty value, drop the
completeness check, or interpret
a partial manager response as `service: missing`.

### Nonroot functional test, before release signing

From Windows, run `npm run verify:linux-status:functional -- <absolute-guest-node-path>`.
It uses Git working-tree sources, the WSL distribution `gjc-issue240-ubuntu`
and account `gjc-status-test` (UID/GID 1000). On a matching Linux development
host run `npm run verify:linux-status:functional` with Node 26+ from a distribution
including npm and Node headers. Prerequisites: running systemd and readable
manager, existing fixture role UIDs 0/1/2/3/1000, `g++`, libacl headers and
library, GNU `strip`, `setpriv` with working Landlock support, and cached npm
dependencies for the `native-control` and `shared` workspaces (`npm install`
runs offline with lifecycle scripts disabled). The two selected units must
already be absent; the test never removes a unit to obtain that result.

The harness builds a private temporary installation and invokes its actual npm
bin **by name**, not an internal status function. It stages the measured Node
executable and native products, uses two ephemeral fixture-only signing keys
in memory, and replaces only the *installation adapter* in that package copy.
No key or signature is installed into the checkout or a release. Both commands
run with the original nonroot IDs, `no_new_privs`, zero effective capabilities
and Landlock filesystem write restrictions. This is a controlled development
experiment, not protection against a hostile administrator or another process
running as the fixture owner.

The result includes bot/daemon receipts and independent `systemctl show`
snapshots before and after each call. Both must return the matching absent
target, `status: ok`, exit 0 and `writes: 0`. The default package and the
unconfined development adapter are separate negative controls. The temporary
tree is removed afterward. A pass verifies both **development** paths; it
does not qualify root, managed services, signed releases or the 12-cell gate.

### Completion check: installed Linux `status`

Full acceptance requires the installed command by name as both root and the
bound management account, for the bot and one identified daemon instance,
each absent, owned-running and owned-stopped (12 independent invocations).
Each needs a target- and proof-matching canonical receipt, exit 0, confirmed
zero writes, and independent observations before and after the request. Never
run the checkout's verifier as root. A missing issuer binding or a missing
qualified fixture is blocked evidence, not a passed cell. The command below
is a narrower bot/management development check, not this full acceptance.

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

Native inventory/serving remains fail-closed: native serving is off by default and becomes eligible only when `GJC_NATIVE_WORKSPACE_SERVING` is exactly `"1"` **and** a receipt capability is advertised. That condition is not live serving-on evidence. G003's fake-native service controller and modeled tests are contract evidence only; they are not disposable-host systemd, ACL, boot/readiness, journald, or relay proof. Platform evidence remains limited until a separately authorized disposable Linux host supplies those artifacts. See [native-control](../../../native-control/README.md) and [deployment verification](../../daemon-workspace-verification.md).
