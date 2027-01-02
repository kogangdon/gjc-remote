# ADR 0006: Native service lifecycle and deployment contract

- **Status:** Accepted design; source implementation exists, while production deployment evidence remains incomplete
- **Date:** 2026-09-14
- **Issue:** #240
- **Scope:** Native application acquisition and host-local service lifecycle contracts

## Context

The bot and daemon need a host-local lifecycle path that can install, inspect,
update, roll back, uninstall, and recover their service resources without
turning mapping state, credentials, workspaces, or session files into installer
state. The operation is privileged and crosses non-atomic filesystem and
system-service APIs. A service name, PID, executable hash, or successful start
call is not enough to prove ownership or readiness after a crash.

The supported design tuples are Linux x64, Linux arm64, and Windows x64. Linux
uses systemd. Windows uses Shawl v1.9.0 under SCM. This decision does not approve
NSSM, direct Node/Bun SCM registration, a replacement wrapper, macOS, Windows
arm64, containers, or shared-workstation Windows as lifecycle targets.

The application bundle includes both production components and their exact
native addon. A host selects one component when installing a service. Runtime
binaries, accounts, configuration, credentials, HOME directories, logs,
workspaces, mapping authority, and session history are preprovisioned external
state.

## Decision

Select one separately signed, self-contained application bundle for each
supported platform tuple. Publish verified bytes into an immutable,
content-addressed release directory. Point each owned service resource directly
to its immutable release entrypoint. Retain the current release and one exact
immediate predecessor per service.

A self-contained bundle must not take code from the folders above it. Node and
Bun look there for every package that the bundle does not contain, and on Windows
an ordinary account can create `C:\node_modules`. A win32 bundle therefore
contains a closed package, which exports nothing, for every missing package that
its code names. A hook at the start was rejected: Node has one, but none that was
tried in Bun covers static imports and links. On Linux only root can write in the
parents of `/opt/gjc-remote`, so the bundle stays as it is.

Put acquisition, service ownership, and recovery in a dedicated
`gjc-remote-service` domain with exactly these operations:

- `install`
- `status`
- `update`
- `rollback`
- `uninstall`
- `recover`

The controller owns service resources and protected proof records only. It does
not become route or mapping authority. It never creates or rewrites a runtime,
account, application configuration, credential, provider profile, workspace,
session, or global journald policy.

For Linux `status`, retain the installed package command. A separately
enforced deployment policy must bind the first executable, runtime closure,
roles and lifetime of a particular installation before Node runs. No request,
environment variable, checkout, or self-reported digest grants that authority.
Without the issuer's actual handoff the public status route stays disabled.
In the admitted design the bootstrap thread owns the sealed images and child
handles; passing descriptor numbers between isolates does not transfer them.
The main CLI owns the single monotonic deadline and final measurement. A
worker result, process exit, successful write, or parent pipe close alone
cannot prove that the observation and all private cleanup have settled.
See [Linux status qualification](../deployment/platforms/linux.md#completion-check-installed-linux-status)
for the independent installed-command evidence, distinct from worker tests.

The first-install development profile is a **different** fixed authority.
For `gjc-issue240-first-install` only, the administrator directly authorizes
one independently reviewed copy. There is no separate installation issuer.
The administrator verifies the protected installed launcher before Bash;
the launcher verifies the complete copy before starting the product and
records a persistent exclusive attempt bound to the original boot and PID.
Keep setup writes separate from lifecycle writes. Neither that record nor a
caller-supplied hash activates a stock package. Only
the admitted installer for the one pinned daemon may publish root-owned systemd
policy; the runtime, peer and status observer stay unprivileged. Service policy
permissions do not make a management-owned application release immutable.
On a normally administered Linux host, use a root-owned `/opt` without
requiring an isolated volume or remount. Before bootstrapping CONTROL,
verify the installer and manager see the same safe directories and that
the product container, witness and pending name are absent. The native
store creates Linux staging and release objects as root from the outset;
nonroot roles cannot write or replace them. CONTROL, history and locks
retain their separate management policy. V1 validates the full signed release
and its path identities around startup and after enable, before committing
metadata. A late chmod cannot substitute for protection from creation.
This excludes nonroot replacement, not interference by a trusted administrator.
Unsafe paths at admission prevent store bootstrap; a lost guarantee
after publication is an incomplete install with real effects. A stopped
enabled service still owns its installed generation and referenced dependencies.

**Decision: Linux x64 fresh daemon installation — `linux-package-v3`, option C.**
Only the pinned offline daemon, `install`, absent predecessor and generation 1
qualify. The private controller requires `controllerSessionVersion: 3` and
`controllerDurability: 'syncfs-v2'`, with no batch ABI. Package transactions
and application bindings use schema 3 throughout the chain and references.
Historical V2 experiments used sibling batches and hashed delivered files;
their proofs, approvals and installations cannot be relabeled or resumed.
No public selector, migration or fallback. This does not change V1, the
signed application, stock slots, Windows, bot installs, updates or recovery.

The priorities are to bind authentication to the only writer, avoid repeated
deep checks and directory waits inside a private tree, and distinguish the
resulting evidence from full verification. Trust the administrator, measured
writer, OS and local filesystem, not incoming bytes or existing trees.
Require the same protected mount and root view throughout; this does not
defend against malicious root. Under exclusive service and artifact locks
the store binds the reservation, transaction, roles, roots, source and
deadline. It claims the authenticated candidate once before yielding.
No caller may supply a writer, substitute a stream or publish separately.

Authenticate the signed manifest, compressed length and digest, rewind the
held file and inflate once, pausing after the authenticated inventory for
planning. Stream those exact retained inventory bytes first, then resume the
same parser. Require strict ordered paths, types, modes, sizes, expansion
bounds, framing, CRC, EOF, a second complete compressed digest and checked
source retirement. Verify compatibility and hash the actual staged inventory
and entire graph-derived critical set, including native aliases. Walk the
physical layout once against expected names, sizes, ownership, profiles and
creation identities. Ordinary file digests and the signed tree are expectations,
not measured content. Same-length corruption or a signed package inconsistent
with its inventory may escape detection. Keep full build, offline consistency
and independent retention checks; activation checks are selective too.

Native initialization rejects unknown releases, release candidates and kernels
older than stable Linux 5.17. [Linux v5.16](https://github.com/torvalds/linux/blob/v5.16/fs/sync.c)
discarded `->sync_fs` errors in `sync_filesystem()`; [v5.17](https://github.com/torvalds/linux/blob/v5.17/fs/sync.c)
propagates them. Writeback error reporting alone is insufficient.

**Alternatives.** Isolated nonprivileged experiments on the same scoped
writer measured median verify/write/critical/seal time over three rotated
runs per arm, including a real final `syncfs` in each:

| Directory barriers | Directory `fsync` calls | Median |
| --- | ---: | ---: |
| A: immediate creation, dirty retirement and final ACL | 8,033 | 53.49 s |
| B: defer interior creation and retirement, retain final ACL | 2,099 | 35.26 s |
| C: also defer final ACL, including the candidate root | 4 | 26.06 s |

A and B can expose individual failures earlier but cannot authorize earlier
publication. Choose C because staging stays private and the original root
open file description tracks writeback errors from before the first write;
reopening loses that guarantee. Keep scratch and candidate creation (self
and parent), marker, CONTROL, witness, history and lock barriers. Only proven
session descendants qualify for interior deferral. Keep bottom-up final
ACL application and readback, checked closes and full authorization before
seal. With a stable root and no children open, call `syncfs` exactly once on
that original descriptor. Shared filesystem writes can delay it or cause
unrelated errors. These timings are neither a product comparison nor evidence
of equivalent guarantees, installation speed, live service or power-loss safety.
Matched product replay, fault tests and independent implementation review
are separate from fresh-host deployment and crash qualification.

**Failure and settlement boundaries.** The store alone writes and reads back
the publication pair and heads under the same exclusive borrow. Bind the
reserved floor, transaction chain, expected absence, archive, layout, scratch,
sealed source and destination root. After the barrier and again immediately
before `RENAME_NOREPLACE`, recheck locks, roles, paths, mount, reservation,
floor, current head, target absence and the original acquisition deadline.
The intent and its head also require the held root's unchanged layout token.
This guard is not another recursive scan; the trusted writer must exclude
other edits to sealed descendants. Check retirement of location descriptors
before accepting their receipts. Immediately before sequence commit, reread
the four-entry journal, head, floor, witness and history. Bootstrap starts at
zero; revision 1 reserves against `prepared`, revision 2 commits against
`sequence-reserved`, not any other phase of the same transaction. Status and
offline reports require that exact history and a complete install-only journal
(35 entries, or 38 when the enablement directory must be created).

| Boundary | Required result |
| --- | --- |
| Delivery, proof, close, seal or post-barrier check fails | No intent. Even `EINTR`, `ENOSPC` or foreign `EIO` at `syncfs` is terminal and durability uncertain. |
| `publication-intent` or head uncertain, authority lost or cutoff missed before rename | No further rename attempt. Retain partial evidence; intent alone does not prove the target absent. |
| Rename succeeded | Attempt **both** parent `fsync`s independently even after cancellation or expiry. Check source absence and named destination identity and mount, reauthenticate, then settle `publication-observed` and head. |
| Rename effect, barriers or settlement uncertain | Preserve unresolved intent or pending head. Never infer observation, commit sequence or activate on uncertainty. |
| Settled and publication locations checked and closed | Sequence commit precedes release-published, transition, trial/startup, activation and service commit. Failure may leave a live, restart-armed or enabled service. |

Preserve cumulative effects, partial trees and records for manual review;
no automatic retry, adoption, rollback, restart, stop or deletion. Reconcile
manager and process epochs independently. Only qualified V3 read-only status
can project matching committed ownership; reject mixed or pending evidence
without writes. Stock status, cleanup and V1 consumers cannot adopt this proof.

Only the private first-install service controller and the private bot
controller described below interpret systemd 255's unevaluated state. For the
former, the exact newly published sentinel or disabled, `Restart=no` trial
must have no prior start or restart, no live process, and empty typed
condition and assertion arrays. Two matching manager reads bracket the
fixed unit's D-Bus query. Negative results are unevaluated only when both
monotonic evaluation timestamps are zero. Never use this exception for
active or status evidence. Check the journal sequence domain and number
against the retained cursor without weakening record or epoch checks.

The first-install fixture, not the production unit, chooses network isolation
at build time. `systemd-private` joins the already running registry's private
network using systemd, while `guest-loopback` uses the ordinary guest network
and makes no isolation claim. Neither requires an administrator-mounted
namespace path. Both verify the actual peer and daemon namespace identities,
the loopback socket pair and fresh application heartbeat. A failed isolation
check never selects a less restrictive profile.

### Linux x64 bot service (not qualified on a host)

The bot uses the common lifecycle, not the private daemon successor below.
Its composition slot is empty in the shipped package, so the command still
refuses with `SERVICE_UNSUPPORTED`. A filled slot exists only in the tests.

- The bot controller expects exact systemd 255 values: the implicit dependencies,
  typed condition lists and sequenced journal records. They were measured once in a
  WSL2 guest with this unit and a stand-in for the bot, not with the bot itself.
  Update these rules if a measurement differs; do not relax them to fit.
- **Ready means listener, Discord session and every configured host.** The evidence is
  the structured events of the bot, because a connected host can put any text into the
  ordinary log. The host reads them from the journal for exactly the boot, unit,
  invocation and process of the trial, after the cursor taken before the start. A
  missing, cut or out-of-order event is not ready. The limit is 50 seconds; the rest of
  the 60-second receipt is for the activation.
- The host checks the configuration before the first write, because a bot that ends in
  its trial has to be withdrawn before it can be installed again. It repeats the check, without
  the port, before the journal starts and directly before the start command. The runtime is compared by
  SHA-256 and never executed by the check.
- After a start the main process is often in state D for a moment. Such a sample is no
  evidence. The controller repeats it for the same process, within 3 seconds after the
  start and within the normal limit during the trial. The checks after readiness and
  before a stop read up to 10 times. How often a ready bot is in state D has not been measured.
- A bot that ends by itself in its trial is a failed trial
  (`SERVICE_TRIAL_NOT_OBSERVED`), not manual cleanup.
- A unit that never ran and a stopped one can look alike. The controller accepts
  the first only for the unit it published itself, before its own start, and the
  second only after its own stop. A bot that ends as `failed` keeps its unit; an
  uninstall that stopped there is finished by `recover`.
- systemd omits properties of a unit that does not exist: `ExecStart` and
  `EnvironmentFiles` on 255. After the removal the bot is
  therefore proved absent by the missing unit file and link and the
  four-property absence query, not by the complete property view.
- Every install, also on Windows, protects its release in a provisional reference
  before the trial starts. Final publication may only promote that slot.
- A Linux uninstall checks before `prepared` that the recorded service is
  installed and matches. The bot must also be running. A refusal there writes
  nothing. The lifecycle then records `transition-marker-intent/observed` before
  the stop and `tombstoned/observed` before the removal, because the Linux
  controller acts only on observed heads.
- Only an offline release is accepted, and a host with a committed managed daemon
  is refused.

Rules for `update` and `rollback` of the bot:

- The old bot runs until the new release is published. Then it is stopped with its own
  unit, and only after that the unit is replaced. The trial and the activation are those
  of an install.
- Before `prepared`, the running old bot, the release number and the configuration are
  checked. The configuration is the installed one. Its port must be free or held only by
  the bot account. The files are checked again directly before the stop, so that a change
  during the publication does not stop a working bot.
- The final unit of the old release is rendered again and has to give the recorded
  fingerprint. A bot whose unit came from another template is refused, because a failed
  update could not bring that unit back.
- An update advances beyond the service's own release, not beyond the host-wide number.
  So the newer release can be installed again after a rollback.
- The new release is protected in the provisional reference before the stop, unless it is
  the retained previous release. A rollback has no sequence step. The store admits its
  records only for the previous release, opened again in the same session.
- The older predecessor is removed only after the new bot is active. Its records go before
  the references that name it, also in an uninstall.
- The journal is never shortened and is read for almost every step, against a fixed limit of
  60 seconds from the start of a new bot to the end of its activation. A session therefore
  reads an entry again only when it has changed, as described under the store rules. **The
  time of that part has to be measured on a host before the bot slot is filled.**
- A new bot that does not become ready is not replaced by the old one automatically.
  `recover` does that, so a failure and an interruption are settled in the same way.

`recover` finishes an interrupted bot uninstall, withdraws an interrupted first install,
and gives an interrupted update or rollback up. It does not replay the journal head, and
these rules replace the general ones for the bot:

- An update or rollback is given up as long as both pairs of records are those of the last
  committed transaction. The old unit and its boot link are published again, and the old
  bot is started and has to run with one main process. This is like a reboot of an
  installed bot: there is no new trial, and readiness is not checked. The host is left
  unchanged only if the old bot runs with its own unit and the replacement of the unit has
  not begun. Both releases run the same Node file, so after that a running process does not
  show which release it is.
- The rotation of the records begins with the removal of the older predecessor. From then
  on the operation is finished, and only if the new unit and its boot link are the final
  ones. The missing records are built again from the journal and the old manifest and have
  to give the recorded fingerprints.
- The old unit is rendered again and compared with its recorded fingerprint before the
  first write. A tool with another unit template cannot bring it back and refuses.
- Between the replacement of the unit file and the reload, systemd still shows the other
  release. That is accepted only while it reports that a reload is needed.
- The withdrawn update or rollback leaves the old installation as the current one. The
  store compares it with the last committed transaction. A startup proof is not kept,
  because the old bot may be another process now.

- An install is given up instead of continued. Its configuration is stored only at the
  end, and a new trial would fail again while the cause is still there. Only when the
  current manifest and resource record are both final is the install finished, and only
  if the unit and its boot link are the final ones too.
- `withdrawn` is a settled journal phase of a stock install, update or rollback. For an
  install, the store accepts it only from recovery and only when no manifest, resource record,
  startup proof, reference slot, reservation, manual record or tombstone is left. The
  next install has the same generation and old proof and links to the withdrawn entry.
- A half-written sequence step is completed as recorded. A published release then keeps
  its number and its directory; a reservation without a release is abandoned. The next
  install uses that directory again only if its identity gives the committed publication
  fingerprint. A newer release with the same archive is refused without a write. Only the
  journal of the same service is searched, so another service cannot take the directory over.

- What the host shows now decides the next step. A reboot can start a bot again that
  the journal calls stopped, and a crashed bot without a process comes back by itself.
- A unit that still has its file is always stopped first. While its start waits, for
  example for the network after a boot, systemd shows the same values as for a stopped
  unit. The stop cancels the waiting start.
- A new process has no memory of the old one's files. The authority to stop and remove
  is therefore the recorded resource fingerprint: the bytes of the root-owned unit must
  give it, and link, drop-ins, manager and processes must agree. A unit that root
  replaced with the same bytes cannot be told apart and is accepted. The same physical
  identity is required again directly before the removal. It
  publishes and starts only the old bot of an update or rollback, never a new release.
- Every comparison of the host comes before the first write. Only the published release of
  an install without a committed number is compared later, before that number is
  committed; no unit exists at that point. A refusal before the first write leaves
  everything as it was, also a manual-cleanup record; otherwise that record is cleared
  before the first step. The comparison is repeated after the stop and before the
  removal, so a later refusal can leave a stopped bot and an open journal.
  A finished uninstall or a withdrawn operation is `SERVICE_NOT_PENDING`.
- `acceptServiceDisruption: true` is always required, also when only records are left.
- systemd remembers a failed unit without its file, so `reset-failed` runs before the
  removal, only in the state `failed` and without a process. There is no forced kill:
  systemd does it after 35 seconds, and a process that is still left is a refusal.
- An end inside a native file publication can leave a temporary file that closes the
  store. Recover does not repair that.

The systemd states behind these rules were measured once on 255 with a stand-in for the
bot. A store that was only half created has no transaction, so recover cannot settle it.
The tombstone of a completed uninstall still blocks a new installation, as described
under the store rules.

### Linux x64 daemon successor evidence (isolated qualification only)

The first-install approval does not confer management authority. The
administrator must provision a fresh non-production guest and delegate
exclusive writes to one reviewed controller for one logical transaction.
A separate read-only sampling process, started before G1, must survive
every controller. It appends to one hash-chained record: the manager
projection of the fixed unit and the manager's `LogLevel`, a cursor-chained
excerpt of the PID 1 journal for that unit, `/proc` identity of the main
process, whether the unit's control-group directory exists, the boot ID
and the physical facts of the unit objects. It holds no pidfd, cgroup
event descriptor or bus subscription, and it proves nothing about the time
between two samples. This process is also the registry's observer: it
receives the stop announcement, sends the retirement acknowledgement and
appends both exchanges, with the registry's answers, to the same chain. Its
account and privileges are fixed before G1. Connection evidence comes from
the registry, not from this process. No new ambient issuer,
caller-supplied authority, or adoption of a previously observed
installation is permitted.

This is a lower assurance profile than the G001 exact-stop observation,
which subscribed to manager events and held the original pidfd. Its
records are not G001 evidence and the G001 verifier must keep refusing
them. They need their own profile and offline verifier.

`scripts/linux-successor-journal.mjs` checks canonical evidence **offline**.
It has no CLI selector and does not change the V1 or V3 reader. An external
anchor digest binds the G1 snapshot, installation identity, machine, boot,
collector and original physical evidence commitment. Require the complete
35- or 38-entry V3 install, registration, floor history r0–2, settlement,
original application and template bindings. Preserve this prefix in the
same journal. The only successor paths are:

| Generation | Operation | Current / previous after commit | Committed floor |
| --- | --- | --- | --- |
| G1 | Install A | A / none | 15 |
| G2 | Update to B | B / A | 16 |
| G3 | Roll back to the exact retained A | A / B | 16 |
| G4 | Uninstall | none / none | 16 |
| G2 alternative | Uninstall directly after G1 | none / none | 15 |

Successor records use the private `linux-daemon-successor-v1` profile.
The new generation and nonce identify the service operation; a publication
retains its original binding when its service slot changes. Link O to the
preceding committed F. Each transaction binds a different authorization
commitment, its entire plan, its anchor and the preceding entry digest.
Begin with `prepared`, then one ordered intent/action/observed triple per
step. `committed` is distinct from the last observed step. One unpublished
entry may follow a verified head, including the first prepared or last
committed entry. Validate it separately; never count it as published.
The external head and pending commitments must describe those exact bytes.
Do not repair a head based on this comparison alone.

The same replay projects the reference record that the published head
implies, as canonical bytes. Until the first observed reference change it
is the original G1 record, byte for byte. Afterwards it is a private
schema 4 record bound to the profile, anchor and service. Each slot carries
its service generation, transaction ID and nonce together with the
complete application and shared-template bindings. A keeps its original
schema 3 binding under a new slot after rollback, and B keeps the schema 1
binding observed at publication. Empty references after removal carry the
removing transaction's positive generation. An unpublished entry never
changes the projection. Every slot keeps the shared-template binding of
the G1 record, because the journal has no step that replaces the template.

The projection is the logical record acknowledged by the journal, not an
observation of the reference file. Both agree only while no
reference-changing step is in flight. Once that step's action entry is the
head, or its observed entry is the single pending entry, the file may
already hold the next record. A reader in this profile does not resolve
that case: it refuses. Deriving both candidates for that one step from the
pending commitment is a requirement for a future store reader, which is
not implemented, and such a reader must not loosen the byte comparison.
The public reference validator rejects the schema 4
record on purpose. The private successor controller keeps it at the
service's ordinary path in the CONTROL `reference` directory. The stock
store accepts schema 1 only, so sibling reference inventory and stock
status still cannot read it. A matching
projection is neither a store receipt nor evidence that a file was read.

For a first update there is no published B to inspect. Under the existing
locks, the private successor controller checks the CONTROL records, the
retained offline B, its signed inventory and its compatibility before
`prepared`. Only in `publish-release`, after the floor reservation, does it
authenticate the retained A bundle and require that the destination is
absent. An existing destination is refused, never overwritten, but the
reservation then remains. Reopen both publications and verify them in full
in the session that goes on to the service effects; after R1 that is the
recovery session. Protect B in a provisional reference. Rollback instead
reopens the exact previous publication without reservation or reacquisition.
Use each build's own trusted signatures, not a manual digest-pair list.

Unlink enablement, suppress **O**, reload, stop O and prove quiescence
before publishing the separate suppressed **C** drop-in. Keep raw file
CAS and the full manager projection distinct. A systemd control-group stop
may send SIGCONT and eventually SIGKILL in addition to SIGTERM. Forced exit
is failure; never send controller signals as a fallback. A new trial needs
its own peer epoch, registration and PONG within 60 seconds. Observe restart
arming and enablement separately before rotating the retained metadata.

In this order the unit has no reference left when it stops, and systemd
unloads it. Measured on systemd 255.4 with a stand-in unit: immediately
after a clean stop `InvocationID` is empty and `ExecMainPID`,
`ExecMainCode`, `ExecMainStatus` and every timestamp are zero, exactly as
for a unit that never ran. A start and clean stop between two such samples
leaves both samples identical. Properties therefore cannot decide the stop
outcome or the absence of a restart. The PID 1 journal can:

| Question | Primary evidence | Rule |
| --- | --- | --- |
| Did the stop end normally? | PID 1 records for the original `INVOCATION_ID` | The stopping, `Deactivated successfully.` and stopped (`JOB_RESULT=done`) records exist and no record of that unit has `PRIORITY` 4 or below, that is warning or more severe |
| Was the exit forced or late? | The same excerpt and the retained failed unit | `Result` other than `success`, a `timed out. Killing.` or `Killing process` record, or a main exit `killed/9` is failure. The 35 second bound equals the unit's `TimeoutStopSec`, after which the manager kills |
| Was there a restart? | PID 1 records from the stopped record to the end of the quiet interval | No starting, started, failed or restart-scheduled record for the unit, and the set of `INVOCATION_ID` values over the run equals one per expected epoch |

Records are selected by the trusted field `_PID=1`. The excerpt counts
only with one boot ID and the same sequence-domain and sequence-number
check as the first-install journal read. A unit-filtered excerpt has gaps
in its sequence numbers by nature, so completeness is judged on the
unfiltered range between two consecutive cursors: that range must be
contiguous and contain no journal loss or suppression notice. Every sample
records the manager `LogLevel`, which must be `info`, and the unit's
`LogLevelMax`, which must be the default. Property, `/proc` and
control-group samples are secondary: they show that the process, its
control-group directory and the invocation were absent at each sample.
After the unit is unloaded its `ControlGroup` property is always empty and
shows nothing. The earlier requirement that the sockets be gone is met by
the registry's normal close and the absence of the process. While the unit
is still loaded,
unchanged `InvocationID`, `ExecMainPID` and start timestamp between samples
do show that it was not started again. `NRestarts` alone shows nothing,
because a manual start resets it.

While nothing else references the stopped unit, every `show` loads it from
disk again. Until the next start, `NeedDaemonReload` therefore stays `no`,
a changed drop-in is visible before any reload, and the order of dependency
lists is not stable. Step rules must not expect a pending reload while the
unit is stopped. `NeedDaemonReload` also cannot reveal a foreign drop-in
there, so the rules compare `FragmentPath` and `DropInPaths` with their
exact expected values. The reload after the trial drop-in is published and
the one after the instance is removed change nothing visible; their entries
record only that the command ended normally.

Measure 35 seconds from the registry's stop announcement to the first
sample without the process, then 30 seconds in which the excerpt has no
start record. The one-second rule covers one interval per stop: from the
last sample that still shows the process to the end of the quiet interval,
every sample is at most one second after the previous one. Outside that
interval a looser bound applies, which the sampled-evidence profile must
fix together with the cursor rule above. The dispatch tick in the
observer's acknowledgement is the registry's announcement tick, the exit
tick is the first absent sample, and the evidence digest is the chain head.
The observer verifies its whole chain before it answers an announcement, and
that takes longer as the chain grows. It therefore takes one more sample last,
after those reads, and refuses the stop if the process is already gone. The
controller sends the stop only after that answer.

Bracket the boot clock read between two raw monotonic readings, no more
than 10 microseconds apart. Use the conservative ends of those brackets
for upper and lower bounds and retain all three readings. The observer,
registry and controllers must use the guest's initial time namespace. The
G1 gate checks this for the first two; for a controller the operator does.
These checks bound guest time only; they cannot exclude a host pause.

This profile cannot show:

- that the original process was held and seen to exit. It shows only that
  its PID and start time were absent at a sample;
- the exit time more precisely than the gap between two samples, unless
  the profile also uses the monotonic timestamp of the PID 1 records;
- that the daemon handled SIGTERM. With manager `LogLevel` at `info` and
  the unit unloaded, a daemon killed by the default action of SIGTERM
  leaves the same properties and journal records as a clean exit. Only the
  registry's normal close frame distinguishes the two;
- a signal sent to a process other than the main one by another local
  process. That is excluded only by the guest having no other local
  principal.

For uninstall, C is absent and the final service proof has generation zero.
The tombstone and empty references keep the positive transaction generation.
After the tombstone, remove only the owned instance, reload, and prove
absence even if the shared template sentinel remains. Remove startup,
previous (G4 only) and current records by CAS before releasing references.
Afterward only the exact pending anchor and original tombstone can scope
reads of the retained proof for metadata settlement. No service replay,
new acquisition, garbage collection or external-data deletion is admitted.

Consume the one-shot decision before preparing. Failure before preparation
does not authorize another attempt.

After preparation this profile supports recovery at two points of an
update transaction only, and only as a planned hand-over:

| Point | Published head, with no pending entry | First step on re-entry |
| --- | --- | --- |
| R1 | `publish-release` observed | `commit-floor`, after both publications are verified again in full |
| R2 | `stop-old` observed | `prove-quiescence`, performed in full by the new controller |

At R1 the active floor reservation of this transaction is the expected
state, not a pending effect. Everything else is refused: any pending
entry, an intent or action entry as the head, and every interruption of a
rollback or uninstall. Such a refusal is decided in a read-only step that
precedes the recovery session, the classifier and the manual-cleanup
record, and writes nothing to CONTROL. This is an exception to the general
rule below that false recovery is not read-only. Between R1 and its
recovery the new release has no provisional reference yet. That is safe
only because this profile admits no garbage collection.

The stop point is named in the administrator's one-shot delegation as one
of `none`, `R1` or `R2`, and the digest of that delegation is the plan's
authorization commitment. It is never a request field, command-line
argument or environment variable, exists only in the private successor
controller, applies to update only, and takes effect at exactly one place:
after the observed entry is appended, the head is replaced and made
durable and no pending entry remains, before the next intent. Normal and
resumed execution run the same step loop from a different index. A
controller that stops there releases its locks in reverse order, reports
a pending result with a non-zero exit, and never reports success. The
controller currently accepts an update only with `R1` or `R2`; an update
that runs through in one controller is not admitted.

If a refused controller cannot confirm the release of its locks, the result
is ambiguous, whatever it would have reported otherwise, and it keeps its
error code and write count. The write count of a refusal is the sum of the
writes reported by the journal and by the step effects, including those of
the step that failed, and, in a recovery, the hand-over record. Other records
in the sampling chain and the controller's own state files are not counted.

The sampling process waits at most 120 seconds for the admitted controller to
connect. After that, or when it is stopped with SIGTERM, its socket is removed. The
transaction or recovery that was opened for that controller stays used and
cannot be opened again.

Recovery is accepted only at the point the original delegation named. A
run whose delegation named `none` and which happens to end at one of the
two heads is refused like any other interruption. Recovery needs a new
one-shot delegation, which carries both the resumption of that transaction
and the acceptance of the service disruption that follows, and which names
`none` as its own stop point: a recovery is not handed over again. The
plan's authorization commitment stays that of the original delegation,
because every entry of a transaction carries the same plan. The digest of
the recovery delegation is committed by the hand-over record in the
sampling chain. Recovery takes every value it needs from the journal and
that chain, never from the previous controller's memory. For R2 these
include the registry's stop commitment and announcement tick, which is why
the sampling process records its registry exchanges.

Each controller runs as its own transient service unit. Re-entry requires
the same boot and the same sampling process (PID and start time) with an
unbroken chain, the retirement of the previous controller and the new
controller's exclusive locks. A controller that stopped at a hand-over
point exited non-zero, so its unit is `failed`, or already unloaded if it
was collected; neither state is refused. Its retirement is shown by the
PID 1 records of that unit in the chain, the absence of its PID and start
time and the absence of its control-group directory, not by unit
properties.

A fence is one sample and one cursor read. In a resumed run a fence is
required at every step boundary, between an observed entry and the next
intent, and equally before `prepared` and before `committed`. The observed
entry's physical evidence includes the chain head. Otherwise refuse.

A planned hand-over is not crash recovery. This profile neither implements
nor demonstrates recovery after controller loss, power loss or reboot, nor
fault injection at transaction boundaries, and the general recovery matrix
and controller-loss rules below remain unimplemented for it.

The private successor controller implements these requirements for the
isolated Linux x64 daemon qualification only. The stock installation slot
stays `null`, so an installed product cannot run them. Logical consistency
does not demonstrate signature verification, physical observations or
authorization, and cannot activate a writer or advance a service journal.

This ADR approves the contract. The repository now contains source-level
lifecycle CLI/entrypoint, orchestration, protected-store, acquisition, and
Linux/Windows fake service controller implementations with contract tests.
It also contains the private Linux x64 successor controller described above.
That controller changed real systemd state for one daemon in three disposable
Linux x64 guests, using the signed rc.15 and rc.16 application bundles:

| Run | Completed after the G1 install |
| --- | --- |
| S1a | Update stopped at R1, its recovery, rollback, uninstall |
| S1b | Update stopped at R2, its recovery |
| S2 | Uninstall directly after G1 |

The evidence of each run was checked on the host. It is sampled evidence with
the limits listed above, and the daemon talked to a test registry, not to the
bot. The controller's time namespace was compared with PID 1's only in the S1a
rollback, where they were the same. For the other controllers it was not
checked. This ADR records the result; it is not the evidence itself.

These runs do not show a production trust root, production release assets or a
production deployment. They also do not show the Linux bot service, Linux
arm64, any Windows SCM change, or recovery after controller loss, power loss
or reboot. All of these remain unclaimed and require their respective gates.

## Host topology and daemon startup
 A bot may
register daemons from many hosts. Each host has at most one running daemon,
independent of its account, service key, launch mode, workspace or bot connection.
Reconnecting does not start a second daemon. The daemon manages at most one SDK
session per canonical workspace: reserve the path before asynchronous creation,
and do not reuse it until retirement is confirmed. An idle session may be
retired when it has no pending or active work; retirement does not erase consent
or revocation records.

The startup requirement is an exclusive OS lock on the same protected lock
file for all daemon launches on the host. Acquire it before creating sessions
or registering with the bot. Contention or an
indeterminate acquisition fails startup without disturbing the owner. File
existence is not ownership: never delete or replace the file to break the lock.
Keep the lock across idle periods and reconnects; release it last on orderly
shutdown. The OS releases it on process exit. A successor acquiring it has not
thereby proved that a prompt was cancelled or a pending revocation completed.

Daemon startup neither creates nor opens the host decision database. Existing
database files are not migrated or removed. Holding the lock does not grant
the workload or a session controller write privileges.

**Integration boundary.** The lock proves exclusive daemon ownership, not
freshness of the database or completion of an SDK stop. After a restart, an
empty session pool is not a revocation receipt. A completed stop requires
durably recorded revocation and evidence that all prior holders, including
sessions still being created, can no longer start SDK calls.

**Profile-sharing design (not a startup feature).** Keep the service account's
decision for a specific personal profile in a protected host configuration
file, not SQLite. The intended daemon reads it on startup and on file change,
applies a changed decision in memory, then notifies affected active sessions.
No valid matching allow means no sharing. This setting does not need a
separate file lock; it neither authorizes other resources nor constitutes an
emergency stop of work already in progress.

## Deployment trust and immutable artifacts

Application and Shawl deployment signatures use separate purpose-specific
deployment trust stores: `deployment-keys/application-trusted.json` and
`deployment-keys/shawl-trusted.json`. Their key IDs and public-key
fingerprints must be disjoint from the native-addon trust store and from each
other. Native-addon verification remains an independent mandatory check; a
deployment signature cannot replace or weaken it.

Only Ed25519 is accepted for this deployment contract. Signatures use these
purpose-separated preimages:

```text
UTF8("gjc-remote/application-deployment/v1") || 0x00 || canonicalApplicationManifest
UTF8("gjc-remote/shawl-deployment/v1")       || 0x00 || canonicalShawlManifest
```

The outer application manifest is a separate release asset. Its
`manifestFingerprint` hashes canonical manifest fields excluding only that
fingerprint field. The signature covers the complete canonical manifest,
including the fingerprint.

The gzip POSIX-tar archive contains one metadata entry, `bundle-files.json`, and
only regular payload files. The inventory does not list itself. Its
`inventoryFingerprint` excludes only that field. `treeFingerprint` hashes the
canonical UTF-8-sorted payload record array of exact
`{path,size,sha256,executablePolicy}` objects. Payload counts and unpacked bytes
exclude the inventory; archive entry count is payload count plus one. The outer
manifest binds the inventory bytes and hash, tree, archive bytes and hash,
source commit/tree/tag/lock, platform tuple, entrypoints, runtime floors, native
contract, wire capabilities, release sequence, and compatibility contract.

Remote acquisition accepts only a bounded release selector for the fixed
`kogangdon/gjc-remote` release origin. The manifest and signature bootstrap
asset names are fixed by platform and architecture. The signed archive name is
validated before its URL is constructed. Offline acquisition accepts only an
exact platform-complete set of absolute retained file paths. Neither mode
accepts a caller URL, ambient credential, cookie, or arbitrary header.

Application and Shawl sequences have independent, host-wide protected floors.
A lower sequence refuses. An equal sequence is accepted only for identical
manifest bytes. An active reservation is replayable only by its exact
transaction. Update must advance beyond the service's current application
sequence. Explicit rollback alone may select the retained predecessor without
reacquisition; it never lowers a floor.

## Exact service identity

The bot service key is `bot`. A daemon instance key is:

```text
<display-slug>-<sha256(exact UTF-8 bytes of HOST_ID)>
```

The display slug uses only ASCII alphanumeric runs, lower-cases ASCII letters,
collapses every non-ASCII-alphanumeric run to one hyphen, removes edge hyphens,
uses `host` when empty, and is at most 32 characters. The full lower-case
SHA-256 suffix is mandatory.

`HOST_ID` remains the exact protocol value: nonempty, at most 128 UTF-16 code
units, no Unicode `Cc` or `Cf` character, no U+2028 or U+2029, and no unpaired
surrogate. The `Cf` exclusion includes bidi markers, zero-width formatting
characters, soft hyphen, BOM, and astral format tags. It is not trimmed,
normalized, case-folded, or limited to 128 UTF-8 bytes. Leading and trailing
non-control/non-format whitespace and canonically equivalent but byte-distinct
Unicode values therefore remain distinct. Raw `HOST_ID` is protected input and
preprovisioned daemon configuration only; it is not written to service names,
descriptions, journals, manifests, public status, or controller logs.

## Request and authority boundary

Stdin is non-TTY strict UTF-8 JSON, at most 256 KiB, with no BOM, duplicate key,
or trailing data. Every object has exact keys. Paths are absolute strict text
at most 4,096 UTF-8 bytes. Principal objects are canonical, use one platform
kind, are pairwise distinct across `management`, `bot`, `recovery`, `daemon`,
and `system`, and fix system to `uid:0` or `S-1-5-18`. Role JSON is at most
32 KiB. The exact five-role tuple is common protected input for every
operation, including status, so a read can open only the already-existing
protected root and shared lock under the same authority; there is no ambient
role or ownership fallback.

Install supplies source, immutable role-specific external configuration, and
an absence/sequence-floor CAS. Update reuses persisted configuration, supplies
a source, and acknowledges disruption. Rollback uses only the retained exact
predecessor. Uninstall preserves external state and sequence floors. Recover
continues only the exact active transaction and may perform a disruptive step
only when its request acknowledges disruption. Status accepts only
`schemaVersion`, `target`, and `roles`; it has no source, configuration,
expected CAS, disruption acknowledgement, or password. It is read-only and
creates no lock, file, receipt, or platform action.

Recovery captures the validated disruption acknowledgement before callbacks.
After exact transaction, classifier/original-phase, and continuation-authority
admission, `acceptServiceDisruption: false` refuses a service-changing route
with `SERVICE_PENDING` before optional compatibility/acquisition callbacks,
payload publication, sequence-floor progression, tombstone preparation, or
pre-activation observer/startup-proof replay. Stop, suppressed-resource
publication/replacement, trial start, restart-policy arming, final activation,
and resource removal each retain a caller-side permission backstop, including
replay-capable calls that might turn out to be no-ops. Acknowledgement never
substitutes for ownership, CAS, epoch/cursor, readiness, or native proof.

False recovery is not read-only. Existing classifier reconciliation can
resolve pending journal records or promote trial/boundary evidence before
refusal. Existing manual-cleanup handling remains available. An uninstall
already at `resource-removed` or `references-released` may finish only its
existing metadata tail when `continue`/`resume` selects that tail; an earlier
stop/retrial/activation selector cannot use the later-looking phase as an
exception. Original admitted phase and branch order remain authoritative,
not a fresh tail advanced by classification. This does not introduce new
platform classifier outcomes or establish concrete post-removal reachability.

The isolated Linux successor profile is the exception stated in its own
section. There both refusals, of an unsupported head and of a request
without disruption acceptance, are decided before the classifier and the
manual-cleanup record and write nothing. The manual-cleanup handling
described above does not apply to that profile.

The Linux bot is a second exception, stated in its own section. Its `recover` always
needs the acknowledgement, also for the metadata tail, and compares before it writes.

Permission denial and the local returned-result checks (shape, classifier
names, original phase, not-in-trial, or missing transaction) report actual
cumulative session plus distinct service controller writes,
including admitted classifier reconciliation. Unsupported/pending results
remain refused; genuinely write-free earlier stale checks remain zero.
Existing continuation-authority helper failures and general thrown-classifier
error normalization are not changed. Cleanup keeps
the existing primary error snapshot and separately records cumulative cleanup
evidence; it does not retroactively rewrite the primary write count.

A Windows password, when required, is optional protected stdin, at most 16 KiB
UTF-8, with no NUL or unpaired surrogate. It is passed directly to the native
SCM call and is never persisted or echoed.

SYSTEM/root is the privileged mechanism executor, not mapping authority.
Configured mapping/inventory role bindings must agree with the five-role tuple
before the first service write. Any narrower existing authority validator still
applies at its own boundary; this decision does not normalize or broaden it.

## Compatibility admission

Every signed application manifest contains complete sorted readable and
writable format sets for the closed bot mapping-reader, daemon app-session, and
workspace-lifecycle domains, plus a format-registry fingerprint. Preflight
inventories retained format markers without modifying them.

Before candidate start:

1. candidate readable formats contain all observed retained formats and all
   formats the current release can write; and
2. predecessor readable formats contain all observed retained formats and all
   formats the candidate can write.

A plain channel map has no format marker, is read by every release and is never
written by the service, so it adds no retained format. On Windows it is accepted
only without any trace of the management authority beside it and only with hosts
that the bot configuration names. A configuration made by the management
authority is refused: its access lists and several of its records do not pass the
preflight yet.

The SDK profile/auth/config/session domain remains opaque. Its fingerprint binds
the exact SDK package version and integrity, config schema, and audited
settings/model/auth/session source contracts. Current, candidate, predecessor,
and the preprovisioned interactive identity must be equal. There is no SDK
migration or nonrollbackable override in v1. Wire, native, runtime, role,
entrypoint, and effective configuration contracts are exact.

### Native build identity and signed update preflight

An addon digest identifies a particular build, not the ABI. For a signed
archive comparison, verify each application signature and independently
verify each embedded native signature using the installed trust roots.
Require the raw native manifest digest named by that application, the
actual addon bytes named by that native manifest, and matching inventory
and aliases. Keep the native manifest path, ABI and revision, N-API,
package version, capabilities and signatures exact across builds. Neither
matching hashes between versions nor a manually approved hash pair is a
substitute for these checks. The proposed update must advance both semantic
version and release sequence.

`verify-update` checks both roles' archive contracts only. It cannot observe
installed retained formats, assert activation or mint a transferable
capability. The existing live predicate retains the identical-build
restriction until the service can authenticate the current and candidate
publications in the same protected session before mutation, repeat the
checks on recovery, and restrict rollback to the exact retained predecessor
without lowering the floor.

## Ownership and transaction proof

Every mutation takes locks in the order `artifact -> shared-template ->
service-key`. Each transaction has a new 128-bit lower-case hexadecimal nonce.
Canonical SHA-256 records bind:

- **O**: exact committed predecessor, or verified absence for install;
- **C**: verified candidate manifest, immutable release, sequence, and
  compatibility;
- **T**: O, C, operation, service key, generation, transaction ID/nonce,
  expected before/after resource snapshots, platform suppression state, and
  the preceding journal fingerprint; and
- **F**: exact final service manifest, resource proof, release, generation, and
  activation.

Before every non-atomic platform call, the controller persists and fsyncs an
intent. It performs one action, queries the exact result, then persists and
fsyncs an observed receipt. Recovery accepts only the declared before or after
state for that action.

Legal durable tuple families are limited to:

1. stable O with final-old activation;
2. T-marked O with C staged/provisionally referenced and activation suppressed;
3. C configured under T in the exact suppressed/manual-trial state, including
   an exact running trial process;
4. stable F with C current, O previous, and final-new activation; and
5. uninstall tombstone with T-marked/deletion-pending/absent resource and
   retained or releasing references.

A cross-transaction, unmarked, recreated, mixed, malformed, or proof-incomplete
resource is not adopted because it resembles an expected service. It enters an
absorbing, sanitized `manual-cleanup` state and remains untouched. Recover may
clear that state only after the recorded operator action has already produced
the exact expected absence or stable O proof. The bot's `recover` is the exception: it
clears the record of its own uninstall or first install after its comparison, and accepts a unit that was
recreated with exactly the recorded bytes.

### Protected metadata store

The lifecycle domain consumes the already verified, role-bound
`createServiceNative({roles})` facade. The JavaScript store captures exactly the
nine bounded native metadata operations; roles are already captured by that
facade and are not repeated at individual calls. No JavaScript filesystem
fallback, caller root, environment root, trust-root override, arbitrary path
writer, or generic record codec exists.

The native control root has these fixed singular namespaces:

```text
transaction/  manifest/  reference/  tombstone/
floor/        manual/    locks/
```

The internal consumer surface is fixed rather than generic:

```text
createServiceStore({native,roles,target,platform,architecture})
  .bootstrap()
  .openReadOnly()
  .openMutation()
  .openRecovery()

session:
  read|publish|remove Manifest
  read|publish|remove ResourceProof
  read|publish|remove StartupProof
  readJournal / appendJournal
  retainDeploymentEnvelope / readRetainedDeploymentEnvelope
  read|publish Tombstone
  read|publish|clear ManualCleanup
  read|publish References / observeZeroReferences
  observe ApplicationPublication / observe ShawlPublication
  createSharedTemplateBinding
  read|reserve|commit|abandon application or Shawl floor
  assert application or Shawl rollback
  close
```

The spelled methods carry their record type and slot; there is no arbitrary
namespace, filename, path, JSON-schema callback, or byte-write method.

Native-derived fixed root path, root and namespace identities, the native
role-binding fingerprint, root nonce, native binding fingerprint, exact shared role tuple, and shared
service-role fingerprint are recorded in `floor/store-registration.json`. The
native role-binding fingerprint is an opaque native-domain value; it is not
computed with or compared to the shared service-role fingerprint. The
registration binds both values without claiming that their hash algorithms are
equivalent. The native root and namespace owners must also equal the registered
shared management principal. Reopening requires the complete current native
binding and exact shared role tuple to equal the protected registration. The
native root path remains protected registration data and is never returned in a
public lifecycle/status receipt.

On Windows, the service base is `\gjc-remote` on the OS installation drive
(for example `C:\gjc-remote`), derived by the native OS API rather than an
environment variable. Control, staging, releases and Shawl share this base.
Inventory and native-reader stores use the same OS-derived base with separate
`native` and `native-reader` subdirectories and their own exact role ACLs.
There is no alternate-root fallback or automatic adoption of the former
ProgramData service or inventory stores. Directory identities, witnesses and role ACLs
remain mandatory; relocation does not change the NTFS directory-flush
contract or authorize volume flushing.

Bootstrap is create-exclusive. It initializes registration and zero floors only
while holding the live handle returned for a genuinely new native control root.
Only a validated, preflighted install may dispatch bootstrap after an exact
zero-write, non-ambiguous absent-store refusal. Its expected service generation
and applicable sequence floors must explicitly be zero, and resource proof must
be null. Other operations never initialize an absent store. Only an exact
zero-write, non-ambiguous already-existing root collision may reopen mutation
and continue through the ordinary fenced stale/CAS checks.
If that operation becomes partial, a later process does not reinterpret the
existing root as new or recreate missing registration, locks, witnesses, or
floors. Missing, replaced, or torn registered metadata is manual cleanup rather
than sequence zero.

`floor/history` is a create-new physical history root whose retained native
directory identity is part of the immutable registration. An immutable
registration-incarnation receipt records the registration file's native facts
and exact canonical-record digest. Reopening compares the live registration
facts to that independent receipt, so replacing the registration with identical
bytes does not preserve its authority.

For one exact service key, the protected layout is:

```text
transaction/<service-key>/head.json
transaction/<service-key>/entry-<16-digit-sequence>.json
manifest/<service-key>/current.json
manifest/<service-key>/previous.json
manifest/<service-key>/current-resource.json
manifest/<service-key>/previous-resource.json
manifest/<service-key>/startup.json
manifest/<service-key>/deployment-<application|shawl>-<manifest-fingerprint>.json
reference/<service-key>.json
tombstone/<service-key>/current.json
manual/<service-key>/current.json
floor/<scope>.json
floor/<scope>.witness.json
floor/history/registration-incarnation.json
floor/history/<scope>-r<16-digit-revision>-bootstrap/state.json
floor/history/<scope>-r<16-digit-revision>-<action>-<transaction-fingerprint>-<service-key>/intent.json
floor/history/<scope>-r<16-digit-revision>-<action>-<transaction-fingerprint>-<service-key>/state.json
```

Records are strict bounded canonical JSON. Reads retain native file facts and
exact bytes in session-private bindings. Mutation accepts only the immutable
read receipt from the same live session; a caller-created object, consumed
receipt, cross-session receipt, changed physical identity, changed ACL facts,
or changed bytes cannot satisfy CAS. Raw `HOST_ID` and service passwords never
enter a record; only the already-derived service key appears in protected
service and floor-history names. Current/previous manifests and resource proofs
plus the startup proof
have matching exact-CAS publish and removal operations; tombstones and floors
deliberately have no removal operation.

The deployment files in the existing per-service `manifest` namespace retain
the exact signed application or Shawl envelope pair outside the immutable
payload. Their private canonical schema binds service, component, tuple,
purpose, manifest fingerprint, and canonical base64 copies of the original
bounded manifest and signature bytes. The filename is derived internally from
the closed purpose and verified fingerprint; no caller path, filename, schema,
trust callback, or generic byte writer is exposed. Namespace validation admits
only the fixed lifecycle files and those exactly typed deployment names and
records.

Creating a retained pair first runs the installed module's pinned provenance
verifier over copied bounded bytes and checks the complete application
candidate relation (fingerprint, sequence, tree, and compatibility) or exact
Shawl candidate fingerprint and tuple. It then requires an exact retained
phase of the currently active logical install/update transaction. A committed
historical transaction, another service, an unretained phase, rollback, or
uninstall cannot authorize a new pair. Recovery remains restricted to its
already admitted logical transaction. The existing artifact and service-key
fences remain held throughout the operation. Creation is no-replace: an
existing byte-identical pair is idempotent, while a different, corrupt, or
colliding record is never overwritten or repaired.

Reading a retained pair is authorized only when that purpose/fingerprint is in
this service's current, previous, or provisional artifact bindings, or is
named by this service's exact pending journal/floor evidence. Merely existing
as an older cache record grants no authority. Every read decodes the bounded
canonical base64 fields and reruns the installed pinned verifier, returning
its newly frozen receipt and module-local branded manifest rather than
deserializing authority. The verified application archive/tree or Shawl
executable also has to match the authorizing reference, full pending candidate,
or exact floor sequence. A required missing or invalid pair fails closed; the
store does not download or fall back. Read-only remains zero-write. This slice
retains evidence conservatively and deliberately exposes no removal or garbage
collection operation. Failures preserve the cumulative session write count but
do not expose the retained bytes, derived filename/path, or signing-key data.

Read-only sessions use `read-existing` roots/directories and
`shared-existing` artifact, shared-template, and service-key locks. They never
create or repair a root, namespace, lock/witness pair, service directory, floor,
or record. A missing root is absent; a missing registered lock is pending; a
torn or recreated binding is manual cleanup. Mutation verifies existing global
lock identities before acquiring exclusive locks. A pending journal entry,
non-committed latest lifecycle record, provisional artifact reference, floor
intent, or active floor reservation refuses a normal mutation session and is
available only through the recovery session. Handles close in reverse
dependency and reverse lock order: service child directories, fixed namespace
directories, service-key lock, shared-template lock, artifact lock, then the
control root. Errors preserve the aggregate count of earlier native writes; no
later failure resets that count to zero. A valid `writes` count reported by a
failed native call is added to the session total exactly once before the error
is rethrown, so later replay and cleanup retain the mutation evidence.

Recovery admission is host-wide for floor work. Every incomplete application
or Shawl history entry and every active reservation identifies one service key
and an exact transaction phase fingerprint. Journal-backed pending floor
scopes must resolve to one logical transaction; floor-only scopes must instead
agree on one unresolved fingerprint and its service/transaction labels.
Another service cannot enter recovery. A logical transaction identity includes
operation, component, service key, tuple, generation, nonce, and the complete
immutable O/C/T/F proofs; it deliberately excludes phase, substep, predecessor
link, and phase-record fingerprint. Every floor, tombstone, manual-cleanup, and
journal fingerprint used as journal-backed authority is first resolved to an
exact retained journal record. Different retained phase records are compatible
only when their complete logical identities match. A floor-only crash with no
journal record remains unresolved and replayable only by the one exact recorded
phase fingerprint; it cannot authorize journal or metadata writes, and
completing that exact floor replay never promotes either the open session or a
subsequent recovery session. For journal-backed recovery, every new floor
transition—including the first write to an otherwise empty Shawl
floor—requires that exact phase record to already exist in the protected
journal. An unappended later phase with the same logical identity has no floor
authority. Recovery metadata writes are then matched to the resolved logical
transaction. A tombstone never turns recovery into an unrestricted metadata
session.

The journal retains immutable canonical transaction records and a CAS head.
Each entry names the exact predecessor fingerprint. Records within a
transaction keep transaction ID/nonce and O/C/T/F identity fixed; a subsequent
transaction begins only after a committed record, advances service generation,
and binds its O fingerprint to the prior F fingerprint. An immutable entry
written before a failed head update is the sole permissible pending record and
only its exact byte-equivalent replay may advance the head. After that replay,
a correctly predecessor-linked later phase with the same complete logical
identity may advance; recovery does not freeze the transaction at the first
phase fingerprint. This metadata rule does not certify
that an OS action occurred: later platform service controllers must supply and validate
their concrete observations before appending the corresponding record.

The journal is read again for almost every step. A Linux mutation or recovery session
verifies every entry once, when it is opened. After that it lists the directory each time
and reads an entry again only if its size, modification time or status-change time differs.
The head is read each time, and names, order, count and identity are always compared. The
search for references of all services is separate and still reads every journal completely.

- **A change of the content that leaves all three values equal is noticed only by the next
  session.** Ordinary writes change them. Exceptions are a clock that root has changed, a
  write to the disk below the file system, a memory mapping that was already writable, and a
  write of the same size within one tick of the file system clock.
- An entry that was replaced by a file with another inode number is refused, also with the
  same content. Changed times alone, for example after a backup, are accepted if content and
  identity are the same.
- The management and recovery accounts can write to these files as well. The locks keep out
  only other sessions of this program.
- Read-only sessions, Windows and the V3 first install read every entry each time.

Application and Shawl floors are independent. Each stores highest reserved
sequence and fingerprint, committed sequence/fingerprint/publication binding,
the exact committing transaction, an optional exact active reservation, and a
monotonically advancing floor revision. Before replacing either mutable member,
the store creates a uniquely named revision directory and append-only intent
that binds the prior floor/witness native facts, prior history-state
fingerprint, intended records, service key, action, and full transaction. The
witness then publishes the action-specific intent, the primary floor changes,
and the witness becomes stable. A final append-only state records the new
floor/witness native facts. This admits the exact transaction at every
directory/intent/witness/floor/state crash boundary and detects same-byte
physical replacement or coherent restoration of an older pair while later
history remains. It does not claim reconstruction or rollback detection after
an operator destroys every independent history anchor.

Application update admission advances beyond that service's current application
sequence, not beyond an identical host-wide committed floor. Thus a sibling may
reuse the same signed higher application release. Host-wide high-water,
same-sequence fingerprint conflict, and active-reservation checks remain
closed. An application update may likewise reuse the identical already-admitted
Shawl release; Shawl does not need an artificial sequence increment.
Abandoning a reservation clears only the active transaction and preserves the
highest reserved value. Every external deployment-manifest
entrypoint—application/Shawl reserve, commit, immutable-publication observation,
and rollback assertion—first requires the exact deeply frozen manifest object
branded by this installed module instance's pinned-trust verifier. The check
precedes cloning or schema validation. A serialized/caller-built manifest, a
manifest verified only with explicit fixture trust, or a brand issued by a
different module instance refuses. Commit additionally requires a same-session
re-open of the exact immutable content-addressed directory. Rollback requires
that same-session immutable-directory observation to equal the exact
`previous` reference slot, only observes the retained lower sequence, and never
rewrites a floor. Reading and replay-validating stored lifecycle, journal,
reference, and floor records does not require a live deployment brand; any new
operation that exercises deployment-manifest authority must reverify pinned
provenance and supply the newly branded manifest object.

Each service has one strict reference record with `current`, `previous`, and
`provisional` slots. Slots bind complete application and, where applicable,
Shawl or shared-template artifact identities. Updating one service is an exact
CAS under the artifact fence and cannot replace a sibling's record.
Same-generation writes may change only the provisional slot. A one-generation
rotation may promote that provisional slot or the immediate previous slot,
retain the complete old current slot—including generation, transaction ID,
nonce, and every artifact binding—only as previous, or clear all slots for
uninstall; generation jumps and arbitrary artifact substitution refuse.
Recovery adds operation-specific authorization: install/update/rollback
candidate slots must carry the active transaction labels and the exact
application tree and application/Shawl manifest provenance recorded by C.
An all-empty next generation is admitted only for the exact tombstoned
uninstall transition to absence. Merely observing another immutable artifact
and copying the active labels does not make it the transaction candidate. The
store does not delete payload directories. It can emit a canonical zero-reference
observation containing the provenance binding, closed physical target
(fixed root, content-addressed name, and retained directory identity), current reference-directory
identity, artifact-lock identity, and complete sorted reference-record
fingerprints. References compare that physical target, so two signed manifests
for one Shawl executable still protect the same directory; conflicting
identity evidence is ambiguous. Before emitting the observation, the store
reconciles every surviving committed journal F with required current/previous
manifest, resource, and reference records. Missing sibling inventory refuses.
This is protected metadata consistency evidence, not OS truth or an unfenced
permission boolean.

Tombstones and floors are not removable through the store lifecycle API and
survive uninstall cleanup. A tombstone blocks a new lifecycle and unrelated
recovery writes. A manual-cleanup record is absorbing until recovery compares
its journal-bound complete O-proof fingerprint, the complete supplied O proof,
and the exact file CAS. The store never adopts a mismatch. Validating that
canonical proof does not observe or certify SCM/systemd/process state; the
later platform service controller remains responsible for producing the concrete physical
observation before it calls the store.

Recovery record authorization distinguishes record provenance from active
transaction authority. An exact O manifest or resource keeps the predecessor
transaction's original provenance and may be copied to `previous` or restored
to `current`; an exact F record is bound by the active transaction's complete
final proof. Current O removal during update/rollback is admitted only after
the complete O manifest/resource pair is retained in `previous`. When an
install whose O is absence is abandoned, exact-CAS removal is permitted only
for that install's exact F manifest/resource and active startup proof. A
foreign, merely same-service, or unrelated record remains non-removable.
For generation three and later, the older `previous` pair is removable only
when the immediately preceding committed transaction names it as O, the
committed transaction before that supplies its slot provenance, and the
surviving reference record contains both exact current and previous slots.
Each slot must also match the corresponding committed C application tree and
application/Shawl manifest provenance. That independent journal/reference
evidence remains sufficient across a restart between removing the old pair
and between publishing its replacement for update, rollback, or tombstoned
uninstall. It does not excuse a missing pair in stable committed F, and it
never authorizes removal of a foreign record.

### Recovery matrix

| Durable boundary | Exact acceptable observation | Recovery |
|---|---|---|
| Prepared through source verification | Stable O; no candidate reference | Reverify or abandon without service change |
| Sequence reserved/acquiring | O plus exact transaction staging and reservation | Replay exact acquisition; delete only exact transaction temporary bytes |
| Release published | O plus exact immutable C, provisional reference absent/present | Replay or record the exact reference |
| Transition marker/suppression | Exact O or declared T state | Replay the one pending write/query |
| Stopping/quiescent | Exact T lineage running, stopping, or empty | Supervisor stop, bounded lineage poll, then exact-tree handling |
| Candidate resource published | Exact old or C resource under T | Replay C or record exact query |
| Trial start intent/action | Empty tree or the new exact invocation/child epoch under executable suppression | Start or continue only that exact trial boundary |
| Starting/startup evidence | Exact current trial epoch and continuous source cursor | Resume while fresh; otherwise stop, quiesce, and retrial |
| Startup observed/final activation | Fresh same-epoch receipt plus a declared activation substate | Complete one activation action at a time; epoch change resuppresses and retrials |
| Committed | Stable F and required references | Idempotently finish reference rotation and exact zero-reference GC |
| Tombstone/removal | Exact T/tombstone resource or exact absence | Continue stop/removal; never remove a recreated resource |
| Any state outside the declared pair | Foreign, hybrid, torn, ambiguous, overflow, or unsafe survivor | Sanitized manual cleanup; no adoption or inferred deletion |

Stopping proves no drain or migration. It acknowledges that pending work may
fail, asks the selected supervisor to stop first, and then bounds exact-lineage
cleanup. An ambiguous, overflowing, or surviving tree stays suppressed and
requires manual cleanup.

## Executable trial and final activation

### Linux

A candidate or predecessor trial is loaded but **disabled and unmasked**, has
`Restart=no`, no false `Condition*`/`Assert*`, and no owned or foreign inbound
activator. The proof-owned enablement link is absent. Only after querying that
exact state does the controller call `systemctl start` with fixed arguments. A
zero exit is insufficient: a new InvocationID, MainPID/start time, cgroup, and
executable lineage must be observed.

The owned bot unit and invariant daemon template explicitly set
`Slice=system.slice`. Effective `Slice` and `ControlGroup` must agree with the
native exact-unit cgroup namespace; another hierarchy is a refusal, not a reason
to scan a broader slice. Unit, drop-in and enablement publication uses closed
native resource selectors and ownership CAS. The existing global systemd
parents retain their ownership and ACLs. A daemon enablement link targets the
shared template, while its link name identifies the concrete instance.

After current-run startup proof, final activation is split into two journaled
actions: publish/query `Restart=on-failure` while still disabled, then
create/query only the proof-owned `multi-user.target.wants` link. Link creation
is the boot-activation linearization point.

### Windows

`SERVICE_DISABLED` is limited to the retained-handle first-create protection
window while exact DACL and transition ownership are established. It is not a
startable candidate state. Before candidate or predecessor trial, SCM must
query exactly `SERVICE_DEMAND_START`, empty failure actions, and a suppressed
failure-actions flag under T. Only then may the controller call `StartServiceW`.
API success is insufficient: a new Shawl wrapper and child PID/start/executable
epoch must be observed.

The native launch binds the protected `homeDirectory` into the fixed `HOME`
and `USERPROFILE` environment keys for both components. It neither accepts a
general environment map nor changes profiles or APPDATA. Component-local
`.env` remains tied to the configured working directory. These launch arguments
do not replace effective-home and SDK-state verification.

`START_PENDING` may report an invalid or zero PID. Its receipt acknowledges a
start request only; even a nonzero SCM PID is not an observed process epoch.
Deletion likewise remains pending until retained handles close and exact
absence is observed.

After current-run startup proof, final activation is split into two journaled
actions: set/query `SERVICE_AUTO_START` while actions remain empty, then
set/query the bounded three-at-10-seconds wrapper failure actions with a
600-second reset period and then no further action. AUTO_START is
the boot-activation linearization point. Shawl child restart, SCM wrapper
restart, reboot activation, clean exit, and intentional stop remain distinct.

A Windows update or rollback replaces a running service in this order.

- **Before the first write:** the numbers of application and Shawl are compared with their
  floors, the service has to run as recorded, and the installed release is verified. The
  recorded configuration of the old service must be reproducible from its release and the
  present `.env`, runtime and scope catalog. Otherwise nothing could bring it back.
- **Native module:** each release is verified by its own signature, so two releases may have
  different native builds. Signature, package, manifest, trust file and addon of the
  installed release are compared with its signed inventory, also in the copy below
  `node_modules` that the service loads. Contract version, revision and path must be equal.
  A controller with another list of native capabilities refuses an earlier installation.
- **Directly before the stop**, the same configuration is read and planned again, and the log
  observer is opened once with the new launch. A change on the way refuses while the old
  service still runs.
- **The old service stops with its own configuration.** Only then is it replaced. If it had
  to be terminated, or ended without reporting its stop (exit code 1067), the operation ends
  there with `SERVICE_PENDING` and the old configuration, because Windows may restart such a
  service by itself.
- **Published directories are used again** only if a committed reference or the committed
  sequence of a withdrawn transaction names their exact identity. Every release brings the
  same Shawl executable with another manifest, so that manifest may differ.

`recover` settles an interrupted Windows operation from what the service manager shows, not
from the journal head. An install is given up and its service removed. An uninstall is
finished. After an update or rollback the old service is configured again and started,
without a new readiness check. Once the rotation of the records has begun, only the records
are finished.

- **Only a recorded configuration is touched:** the old, trial or final one, or an exact step
  between them. For a step, start type, restart actions and marker are replaced by the
  recorded values, and the fingerprint is calculated again by the rule of the native module.
- **A stopped service names no process.** It is touched only with a proof that its processes
  have ended: `quiescent/observed` after the last trial start and the last recorded stop, a
  trial boundary of another boot without a later recorded stop, exit code 1077 (not started
  since the computer was started), or an install that never reached its start. With automatic
  start nothing is proved, because Windows can start the service at any moment. With restart
  actions only exit code 1077 or an end that this run has seen counts, because Windows also
  restarts a service that ended abnormally. Without a
  proof, `recover` refuses with `SERVICE_PROCESS_AMBIGUOUS` before the first write, and the
  computer has to be restarted. Directly before `recover` starts the old service, it records
  `stopping/intent` again, so that an earlier `quiescent/observed` no longer counts.
- **Stop:** automatic start and restart actions are taken away first. Every process below the
  wrapper has to end. A wrapper that does not stop is terminated.
- **Restore:** old marker, old command line, start, one wrapper with exactly one application,
  then automatic start and restart actions. Once `stopping` is recorded, the service is always
  stopped and started again.
- **Host authority** is read only if the old service has to be configured again. A changed
  `.env`, runtime or scope catalog then refuses before the first write.

The management account reads processes and log files of the service account and the state of
the daemon. None of them admits an administrator, so the native module borrows a privilege
under these rules:

- **Only after `ERROR_ACCESS_DENIED`** of the plain open, only for one more open of the same
  object, and only on a duplicate token of the calling thread. `SeDebugPrivilege` is used for
  a process, `SeBackupPrivilege` for a log file, for an object below a state root of the
  daemon, and for the SDK profile root. If the thread cannot be given its identity back, the
  process ends at once.
- **A log file** opened this way must have one name and belong to the account of the service.
- **A process tree** is refused as a whole if one descendant belongs to another account or
  started before its parent. Windows reuses process IDs, so a foreign process can look like a
  child, and the tree is what a forced stop terminates.
- **Daemon state** below a work directory or workspace root must belong to the daemon account.
  Next to the exact list, only the lists that the service token and the SDK set are accepted:
  full access for the daemon account, optionally full access for SYSTEM and read access for one
  logon session, and no other entry. The root itself, state of the bot, configuration and the
  SDK installation keep the exact comparison.
- **The SDK profile root** is writable for the daemon and private to it: one inheritable entry
  with full access for the daemon account. Parts of the SDK set this list themselves and replace
  any other one, so no other list is accepted. The folder holds credentials. Its identity and list are
  compared with the attestation of the operator; what is in it is neither listed nor read.
- The access list of the log directory stays as it is. An inheritable entry would give access
  for good and would invalidate directories that operators have prepared.

The records and the native answers have these limits. **The complete commands have not run
against a real SCM yet.** Single native functions ran in one disposable Windows 11 guest.

- The native reader returns the directory that contains a published file. For the
  nested bot and daemon entrypoints that is not the release root, so only owner
  and volume are compared with the root. `shawl.exe` lies directly in its root and
  must have exactly that identity.
- The trial boundary carries the fingerprint of the effective `.env`. The manifest
  and the resource proof carry the fingerprint of the service configuration. They
  are different values and are never compared. The platform resource fingerprint
  covers the effective configuration, because it contains the complete launch
  command line.
- The boundary is bound to the latest transaction. An update, rollback or uninstall
  therefore removes the startup proof and then the boundary directly before `prepared`,
  after it has checked that the recorded service is installed, unchanged and running. A
  failure in between leaves the service running and the operation repeatable, but `status`
  then reports no startup evidence.
- The native process tree cannot be read for a root that has exited. Quiescence is
  proved by reading every process captured before the stop again: each PID must be
  absent or belong to a process with another start time. A child created after the
  capture is not visible; Shawl's kill-on-close job is relied on for it. A stop that
  is resumed while it is already pending has no captured tree, so a wrapper that then
  ends by itself is not reported as quiescent.
- The native configuration fingerprint changes with the start type and the failure
  actions. The state between the two activation steps is therefore neither the
  declared trial nor the declared final resource. It is accepted only when it equals
  the planned state of a launch whose planned trial is the declared one.
- Shawl reports its service as running before it starts the child. The trial tree is
  captured only after the child epoch is known.
- The preshutdown timeout is planned as 180000 ms and set before the ownership marker,
  because the Windows default depends on the build. Shawl does not accept that control,
  so the value has no runtime effect.
- A service account has one spelling in every fingerprint, the one that the planner
  resolves from the role SID. The SCM can report a local account as `.\user`.
- `stopping/observed` means that the service has taken the stop request. The same
  process may still be reported as running, because Shawl reports the stop from another
  thread. Only the end of every captured process proves quiescence.

### Controller loss and reboot

Controller death does not stop a running trial process and is not a watchdog.
Automatic platform activation remains suppressed, but Shawl's selected child
policy may still operate while its wrapper survives. The Windows host and the Linux bot
never continue a trial: `recover` gives the operation up or finishes its records.
Elsewhere, same-boot recovery may
continue only from the persisted exact boundary and current epoch. Otherwise it
stops the exact tree, proves quiescence, and performs a fresh trial. Reboot while
suppressed leaves the service stopped and requires a fresh trial. Reboot or an
epoch change after partial/final activation invalidates the old startup receipt;
recovery resuppresses and retrials rather than declaring readiness
retrospectively.

## Startup evidence and read-only status

The startup gate lasts at most 60 seconds from its captured explicit-start
boundary. It binds boot, resource and release proof, Linux InvocationID or
Windows wrapper/child epoch, exact process lineage, and a continuous journal or
log cursor. Bot readiness requires current-epoch listener/login and the exact
configured connected-host set at the decision boundary. Daemon readiness
requires the exact target registration attempt and `registration accepted`.
Neither is a live health protocol.

Status uses only closed dimensions:

- ownership: `absent | owned | foreign | ambiguous`
- service: `missing | stopped | running | transitioning | unknown`
- activation: `enabled | suppressed-controller-startable | disabled-not-startable | drifted | unknown`
- tree: `empty | exact-current | ambiguous | overflow | unknown`
- startup evidence: `none | fresh-current-epoch | historical-current-epoch | invalidated | unavailable`
- connectivity: `last-observed-connected | last-observed-disconnected | startup-only | unknown`
- provider health: `unknown`
- workspace health: `unknown`
- recovery: `clean | pending | manual-cleanup`

A startup receipt becomes historical after its bounded gate. Reboot, resource
change, process epoch change, or evidence-source gap invalidates it. Missing
evidence is unavailable. Daemon status cannot infer a same-PID disconnect from
its existing startup-only markers. Status never downloads, creates, waits,
repairs, starts, stops, enables, rotates logs, or exposes raw identity, path,
command, query, credential, environment, prompt, or log content.

## Consequences

- Unified tuple bundles can store files unused by a single-role host.
- Content addressing avoids a mutable current-pointer race and makes exact
  reference-based cleanup possible.
- Purpose-isolated deployment trust limits key reuse, but reviewed production
  public keys and signed application/Shawl assets remain mandatory release-owner
  gates.
- Windows continues to report Shawl as
  `project-attested-unsigned-upstream`; this ADR does not claim Authenticode or
  source-to-binary provenance.
- Candidate and predecessor start are executable before automatic activation,
  but a trial process may outlive controller failure.
- Some Windows crashes between service creation and the protected ownership
  marker intentionally require operator cleanup.
- External state is byte-preserved; incompatible state or SDK identity blocks
  the operation rather than invoking a migration.
- Disk retention includes current, predecessor, and proof-owned temporary
  artifacts plus per-service signed deployment-envelope evidence until exact
  recovery or a later proven-unreferenced garbage-collection design.

## Alternatives rejected

- Split component release sets: adds sibling finality and compatibility states
  without changing lockstep coordination.
- Reuse the native-addon key: violates trust-purpose isolation.
- Mutable checkout, `latest`, package-manager install, or post-extraction build:
  introduces downgrade and TOCTOU behavior.
- Caller URLs: introduce a privileged SSRF and provenance surface.
- Independent shell/PowerShell journals: duplicate ownership and recovery rules.
- `shawl add`, password-bearing command lines, or localized `sc.exe` parsing:
  do not meet credential and exact-query requirements.
- Direct Node/Bun SCM service, NSSM, WinSW, or a new wrapper: changes or degrades
  the approved supervisor contract.
- A systemd mask/false condition or Windows disabled trial: also prevents the
  controller's explicit start and therefore cannot prove candidate startup.
- A resident monitor or new health protocol: outside #240.

## Evidence and remaining gates

The shared schemas, private protected-store implementation, lifecycle
CLI/entrypoint, acquisition/orchestration, Linux/Windows service controllers, fake-native
model tests, and this ADR are contract source, not platform evidence.
Production support remains blocked until the source implementation is paired
with the following independently reviewed deployment and evidence gates:

1. a real purpose-isolated deployment public key and nonempty pinned trust
   store;
2. signed application and Shawl manifests/assets accepted through the
   implemented pinned-only, module-local provenance brand;
3. safe streaming acquisition, extraction, immutable publication, and exact
   garbage collection integrated with the retained-envelope store and sequence
   floors;
4. native revision-4 primitives and least-privilege service facade;
5. production-authorized systemd and SCM/Shawl service controller deployments implementing
   every intent/action/observed boundary;
6. source-level lifecycle orchestration, CLI, recovery fault injection, and
   no-mutation status tests paired with production qualification; and
7. source-bound real evidence on separately authorized disposable Linux x64,
   Linux arm64, and Windows x64 hosts.

The disposable-host gate is a production qualification requirement, not a claim
that every native primitive check requires a VM. A separately and explicitly
authorized general Windows host may exercise the bounded SCM primitive scenario
(create disabled, protect, demand, disable, delete, and observe absence). Its
receipt must identify general-host evidence and must not be promoted to
disposable-host qualification, production provenance, or full lifecycle evidence.
This does not add shared-workstation Windows as a supported lifecycle target.
The scenario must refuse pre-existing services and retain the native signature,
Launch, role, ownership, ACL, and compare-and-swap guards. It may not create
accounts, provision paths, start a service, adopt an existing resource, or
automatically reconcile an uncertain failure by deleting newly observed state.

No service command, key generation, signing, release, deployment, or host
mutation is authorized or evidenced by this ADR.
