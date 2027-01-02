# Native inventory publisher

`gjc-remote-inventory` is the host-local management publisher for the verified
native inventory capability. It has no portable filesystem fallback. Its
authority is limited to capability-derived inventory evidence; it is not route
authority. Issue #44 remains the sole authority for routes, mappings,
authorization, and their persistence.

## Provisioning and invocation

Before publishing, provision both host leaves under their actual native actors:

- the management inventory leaf under M; and
- the daemon reader leaf for the same host under D.

On Windows, these leaves are separate OS-drive subtrees:
`<OS-drive>:\gjc-remote\native\<host-key>` for management inventory and
`<OS-drive>:\gjc-remote\native-reader\<host-key>` for the daemon reader.
These remain the historical v0.4.0-rc.14 candidate paths, sharing the OS-derived base with
service state. The layout was introduced by merged PR #259 (source commit
`91fe87f7baa5b8da9e501f1f74f77ee7385bab76`) and is present in published and
deployed rc.8. Published rc.7 remains immutable and continues to use ProgramData
for inventory/native-reader state. rc.9 was deployed; its CLI and SDK archive
contents matched the signed release, application signatures were verified, and
protected ACLs were verified. The canonical Windows SCM install was refused
before journal creation with `SERVICE_INVALID` and zero writes because the JS
service controller rejected valid opaque native lock handles. No SCM mutation occurred, and
no service was installed or qualified. Published rc.10 removes the
unnecessary JS service controller lock-handle input and shape check;
authority validation and lock lifetime remain at the existing native/session
boundary. It also projects the already-exported `read_win32_boot_clock`
capability through the `serviceNative` role facade without adding a native ABI
capability, and fixes native observation-directory EOF handling so complete
enumeration reaches canonical ordering for ordinary mixed-case SDK directories.
Read-only Windows launch planning accepts the future signed artifact locations
before publication. Service creation and launch changes retain mandatory
materialized artifact byte and ACL verification; runtime, configuration, log,
and SDK checks remain mandatory even during planning.
Published rc.10 is immutable, from tag source
`56de3e3eb77530fe5380b02870e2ad087412ea6a`. Deployment and foreground bot
readiness were verified; canonical Windows service installation refused with
zero writes at the SDK compatibility listing's generic JSON node bound.
Signed rc.10 contains native-control 2.0.0 (contract 5 revision 1) and SDK
0.16.7. The historical rc.11 candidate included PR #263 (merge `c4a2ebe5`): it
fixed that hashing bound, validated SDK sidecars against observed package facts,
and added explicit inventory-base provisioning. These changes are not present
in the signed rc.10 runtime. That historical preparation was not publication,
signing, or deployment and does not replace any immutable rc.1 through rc.10
asset.

### Current SDK 0.19.0 tracked-input integration — locally qualified subset

The current SDK-only source pin is official unpatched **0.19.0**. SDK contract
version/SRI defaults remain unchanged, as does native C++. The issue #231
integration uses `submitUserMessage` for active steering/follow-up with tracked
admission, execution, terminal, and cancellation ownership. Admission is not
execution or completion. Delivery is sequential within each queue, not a global
FIFO. Execution receipts establish logical-run cohorts: joined submissions can
share the originating run's terminal, not independent per-submission generations.
Public events and terminals must follow proven cohort ownership rather than
prompt text, arrival order, or the newest invoke.

Workflow gates require a deliberate, uniquely proven owner. Bounded buffering/time
limits may resolve an ownership race; unresolved ambiguity fails explicitly rather
than guessing an owner, silently dropping a gate, or synthesizing an answer.
Genuine primary/joined Ask and late successor consumption are locally qualified;
ambiguous promoted overlap still fails `SDK_TRACKED_INPUT_GATE_OWNERSHIP` without
presentation, answer or continuation. Universal gate support is not claimed.
Queue removal requires positive SDK proof of removal before execution; unknown or
running cancellation outcomes do not prove removal. Running cancellation stays
nonterminal `cancellation_pending`, not interruption or completed cancellation,
with ownership retained until an authoritative terminal outcome.

Idle input still uses real SDK prompts, and root prompts/model changes remain
serialized. No Broker/Router/subprocess redesign, new feature flag, or opt-in is
introduced. The [current tracked-input evidence](../docs/daemon-workspace-verification.md#current-tracked-input-evidence)
records post-review Windows focused **474/474** and unrestricted workspace
**2897 tests, 2887 pass, 0 fail, 10 existing skips**, using credentialless mock
providers. The consumed-PASS basic-root provider smoke qualifies **PRE-REVIEW source
only**; later router/fatal-retirement fixes and final test corrections were not
provider rerun. It does not qualify current behavioral source, active-control
provider behavior or isolation and cannot be replayed. Five prior independent lanes
plus final test-correction review statically **APPROVE**, not independent runtime
evidence; exact-head CI remains pending. Issue #231 stays **OPEN**.
PR #274 and 0.18 receipts below remain historical and their consumed
paid/provider smoke grants cannot be reused. This integration provides no native/
service/security/platform/release/install/sign/deploy qualification, excludes issue
#273, and cannot reuse or alter prior immutable release identities.

### Historical SDK 0.19.0 adoption evidence (PR #274)

These receipts belong to the SDK adoption in
[PR #274](https://github.com/kogangdon/gjc-remote/pull/274), not the tracked-input
feature. Windows focused tests passed 265/265,
native SDK/build contracts 70/70, and unrestricted workspace tests recorded
2739 pass, zero fail and 10 skips out of 2749. Canonical imports and one newly
authorized same-profile provider smoke passed in that adoption campaign; the grant
was consumed and is not renewed here. Its final review and exact-head CI/landing
history is preserved in the [0.19.0 adoption evidence](../docs/daemon-workspace-verification.md#current-sdk-only-0190-evidence).
No historical native fixture, SDK receipt or static approval qualifies the new
tracked-input feature or any native/service behavior.
Upstream #6578 is CLOSED and #6700 is CLOSED UNMERGED; the actual #6970 repair
appears in official 0.19.0 release notes. Inclusion is not local workflow-gate
qualification. That adoption retained gate/admission containment and active-control
fail-closed policy; active cancellation was nonterminal `cancellation_pending`.
The existing uninstall generation defect is separately tracked in
[issue #273](https://github.com/kogangdon/gjc-remote/issues/273) and is **not repaired**
by the SDK adoption or tracked-input integration. Source 0.19.0 authorizes neither installation nor signing
nor reuse of immutable rc.14/rc.12 identities.

### Historical SDK 0.18.12 source evidence (PR #265)

These receipts describe the prior official unpatched 0.18.12 source snapshot,
not current tracked-input qualification. Its native lifetime/ACL/publication/construction/
fixture repairs were excluded and deferred; main native code was freshly built unchanged.
Post-admission parent-run SDK-only receipts recorded Windows focused **333/333 passed**, zero
skips, bounded workspace **2704 tests: 2700 passed, 0 failed, 4 skipped**, and
actual isolated credentialless Linux **248/248 passed** without provider calls.
The workspace retained the [nine explicit historical authority exclusions](../docs/verification/issue62-evidence.md#unchanged-authority-exclusions-and-limits);
four reported skips do not represent those exclusions and are not passes.

One separately authorized native Windows provider smoke **passed**, using the
existing `codex-eco` runtime-only child override: three exact A-B-A `SMOKE_OK`
responses, heartbeat, three successful invoke terminals, exit 0, and ephemeral
relay port free. No optional model query, wrapper retry, or wrapper persistent
profile write occurred. Same-profile basic continuity is not isolation or a
proven #247 disconnect fix. In that historical snapshot, active daemon controls
remained fail-closed and active cancellation remained nonterminal `cancellation_pending`; aggregate
oracle success does not establish standalone SDK abort support. The 0.18.12
snapshot did not include the later #6970 workflow guard repair; #6763's approval
binding is distinct. The smoke was not repeated after the historical fixture/test-only
changes; SDK runtime/package/lock were unchanged within that cohort. Historical receipts are
`artifacts/sdk-first-0.18.12-admission2-focused.json`,
`artifacts/sdk-first-0.18.12-admission2-workspace.json`, and
`artifacts/sdk-first-0.18.12-admission2-wsl-final.json`; see the
[historical SDK-only evidence record](../docs/verification/issue62-evidence.md#historical-01812-parent-observations).

No private native fixture or combined-worktree result qualified that SDK-only snapshot.
Local receipts are unshipped and alone do not approve landing. Both original P2s and
owner-admission are verified and independently cleared in
`artifacts/sdk-first-0.18.12-final-review.json`: static agent review APPROVE,
zero P0/P1/P2, not independent runtime or CI/merge/deployment approval.
Historical review/landing belongs to [PR #265](https://github.com/kogangdon/gjc-remote/pull/265),
not the 0.19.0 upgrade; each run qualifies only its exact pins.
Native/service/security/fault/OOM/noDump, signing, signed deployment,
installation, release, support, and production qualification remain excluded.

### Native inventory provisioning contract

Service state uses different children of `<OS-drive>:\gjc-remote`, including
`service-control`, `staging`, `releases`, and `supervisors\shawl`. Before
inventory operations, the platform container must already exist with its
canonical witness and exact ACL. Unreleased native-control 2.1.0 (contract 5,
revision 3) adds an explicit management-only operation for its two inventory
parents:

```text
gjc-remote-inventory provision-bases
```

Provide exactly `{}` as EOF-terminated non-terminal standard input and the
same `GJC_INVENTORY_ROLE_BINDINGS` described below. The public equivalent is
`await provisionInventoryBases({ roles })`. No path, profile, or host override
is accepted. Success reports `{inventoryBase,readerBase,writes}` with four
writes. The fixed `native` parent is owned by M and `native-reader` by D;
both use their exact protected role ACLs. Provisioning requires management's
native authority and the privileges needed to establish D ownership.

Both names must be absent. Existing objects refuse without adoption or ACL
repair. Partial failure cleans up only verified creations from that operation;
unproven cleanup is an ambiguous manual-cleanup refusal. Preserve its receipt
and do not retry blindly. This operation does not create the platform container,
host leaves, inventory documents, or reader floor, and never changes the
container's witness or ACL. Linux refuses this Windows-only operation.
There is no ProgramData fallback or migration.
The OS-derived paths retain the exact ownership and ACL checks, no-reparse
protection, and NTFS directory-flush requirements; flush errors refuse without
a volume-flush fallback.

Isolated CI run [37167043415](https://github.com/kogangdon/gjc-remote/actions/runs/37167043415)
and main CI run [37167663638](https://github.com/kogangdon/gjc-remote/actions/runs/37167663638)
qualified this source operation on disposable GitHub-hosted Windows VMs:
four writes, exactly four explicit ACEs per parent with M/D ownership, native
directory flush, unchanged container/witness, and duplicate refusal with zero
writes. The three standard CI users for bot, recovery, and daemon are authorized
only on those disposable VMs; this is not a local E2E opt-in or authorization
to create production accounts. This evidence does not qualify production M/D
flush, deployment, SCM installation/startup, mapping authority, reboot,
power-loss durability, or provider health.

The publisher creates neither leaf and never creates, replaces, or advances the
reader floor. UNC workspace inputs are accepted by the schema but are
deterministically refused by the native capability when no supported
containment primitive exists.

Publication accepts exactly one operand:

```text
gjc-remote-inventory publish
```

Standard input must be non-terminal and contain exactly one EOF-terminated,
strict UTF-8 JSON document no larger than 1 MiB:

```json
{"hostId":"host-a","expectedInventoryGeneration":0,"workspaces":[]}
```

The document has exactly `hostId`, `expectedInventoryGeneration`, and
`workspaces`. `expectedInventoryGeneration` is a safe integer from zero through
`Number.MAX_SAFE_INTEGER`; workspaces are at most 64 exact
`{workspaceId,sourcePlatform,workDir}` records. `workspaceId` is a unique
1–128-byte `[A-Za-z0-9][A-Za-z0-9._-]*` token. `sourcePlatform` is `posix`,
`windows-drive`, or `windows-unc`; `workDir` is nonempty strict text of at most
4096 UTF-8 bytes. BOMs, invalid UTF-8, duplicate or unknown keys, unsafe
numbers, controls, and trailing data are refused.

The only role input is `GJC_INVENTORY_ROLE_BINDINGS`, at most 32 KiB, containing
strict JSON with exact keys `management`, `bot`, `recovery`, `daemon`, and
`system`. Each value is an exact canonical `{kind,value}` principal. All values
must use the local platform kind, be pairwise distinct, and `system` must be
`uid:0` on Linux or `S-1-5-18` on Windows. No payload, path, host, generation,
or principal fallback is read from the environment or command line.

## Results and operations

Success writes one canonical JSON line, the public publisher receipt:

```text
{commitFingerprint,inventoryFingerprint,inventoryGeneration,status,writes}
```

Failure writes one canonical JSON line to standard error and exits nonzero:

```text
{ambiguous,code,operation,status,writes}
```

It never writes input, paths, principals, messages, or causes to either stream.

Publishing is generation-CAS. Genesis requires expected generation zero and
publishes generation one. A valid accepted inventory can advance exactly one
generation. A published inventory awaiting the daemon reader floor is pending:
the identical candidate is unchanged, while a semantic change is refused.
The reader floor is read-only here. A malformed, partial, conflicting, or
ambiguous publication produces or respects the absorbing manual-cleanup marker;
operators reconcile it externally and preserve its evidence before retrying.

Inventory records are evidence from retained native workspace facts (canonical
path plus root and storage identity), not claimed routing data. Native serving
and readiness serving flags remain false; this publisher does not enable either.

## Candidate native service substrate

The synchronous package factory is `createServiceNative({ roles })`. Its
options object has exactly the one own data property `roles`. That value has
exactly `management`, `bot`, `recovery`, `daemon`, and `system`, each an exact
canonical `{kind,value}` principal. All five values use the local platform kind,
are pairwise distinct, and pin `system` to `S-1-5-18` on Windows or `uid:0` on
Linux. The factory snapshots and freezes those values before loading native
code, so later caller mutation cannot change authority.

The factory always uses the package's `loadVerifiedAddon()` path and current
platform/ABI/manifest/provenance checks. Callers cannot supply a loader, addon
or manifest path, trust store, platform, or service root. It returns a frozen
facade containing exactly these 43 native methods:

```text
set_exact_service_acl                 verify_exact_service_acl
read_file_facts_no_follow             read_boot_id
read_process_facts                    enumerate_process_tree
read_linux_service_cgroup             terminate_linux_service_cgroup
open_win32_service                    close_win32_service
query_win32_service                   create_win32_service_disabled
protect_win32_service                 set_win32_service_marker
configure_win32_service_launch        set_win32_service_start_type
set_win32_service_failure_actions     set_win32_service_failure_actions_flag
start_win32_service                   stop_win32_service
delete_win32_service                  terminate_win32_service_tree
open_service_root                     open_service_directory
acquire_service_lock                  close_service_handle
read_service_file                     publish_service_file_atomic
remove_service_object_exact           list_service_directory
publish_service_directory_no_replace  open_linux_service_scope
read_linux_service_object             publish_linux_service_object
remove_linux_service_object           begin_service_artifact_write
write_service_artifact_chunk          finish_service_artifact_write
open_service_artifact_reader          read_service_artifact_chunk
remove_service_artifact_file_exact    seal_service_directory
open_service_artifact_source
```

Each public method has the corresponding native capability signature with its
single `roles` parameter removed. The captured tuple is inserted only at that
declared position. Authority-bearing public examples include
`set_exact_service_acl(path, profile)`,
`verify_exact_service_acl(path, profile)`,
`open_win32_service(name, serviceRole, access)`,
`plan_win32_service_resource(name, serviceRole, launch,
applicationManifestFingerprint, phase)`,
`create_win32_service_disabled(name, serviceRole, launch, servicePassword)`,
`open_service_root(rootKind, access)`,
`open_linux_service_scope(serviceKey, access)`, and
`open_service_artifact_source(path, maxBytes, expectedFacts)`. All other signatures are
unchanged. The facade also projects the existing zero-argument
`read_win32_boot_clock()` without exposing the other self-observation
capabilities. Every wrapper rejects missing or extra arguments and otherwise
passes values, opaque handles, byte buffers, receipts, and native errors
unchanged. It exposes no raw addon, management, inventory, workspace-serving,
generic dispatch, filesystem fallback, or role-substitution surface.

`list_service_directory` adds `state` to each regular file below the control root:
one opaque string with its size, times and other file system values. It is there to notice that
a file has changed, not to prove its content. The store does not use it on Windows yet. The private successor addon does not return it.
**Use the addon that was built from the same commit as the JavaScript.** The contract
revision is unchanged, so neither it nor the release builder notices an addon of an earlier
build. A Linux mutation or recovery session refuses such an addon with `SERVICE_UNSUPPORTED`
before its first journal entry. The V3 first install does not, because it reads every entry
each time.

The record APIs retain their 16 MiB bound. Artifact writers and readers instead
stream files up to 2 GiB using chunks of 1 byte through 1 MiB. A zero-byte file
uses no write chunks; a positive-size read at offset zero proves empty EOF.
Offsets must match exactly. The standard writer requires the declared
size/hash, durable content and parent metadata at finish, and one of `service-staging-file`,
`service-release-file`, or `service-release-executable`. Closing an unfinished
writer leaves its identifiable partial in staging; it never implies completion.
Shared artifact-fact validation has the separate 2 GiB bound; metadata-fact
validation and the nine record primitives still stop at 16 MiB.

**Private Linux x64 successor lock controller.** The separately built
`native_successor_controller.node` is not an application addon or the
first-install controller. Its surface is `native_control_contract`
(`successorSessionVersion: 2`) and 25 methods in this fixed order:
`open_successor_control`, `acquire_successor_lock`, `close_service_handle`,
then `open_successor_artifact_root`, `open_service_directory`,
`read_service_file`, `list_service_directory`,
`publish_service_file_atomic`, `remove_service_object_exact`,
`begin_service_artifact_write`, `write_service_artifact_chunk`,
`finish_service_artifact_write`, `seal_service_directory`,
`publish_service_directory_no_replace`, `open_service_external_root`,
`read_service_external_object`, `read_file_facts_no_follow`,
`verify_exact_service_acl`, `open_linux_service_scope`,
`read_linux_service_object`, `publish_linux_service_object`,
`remove_linux_service_object`, `read_boot_id`, `read_process_facts` and
`read_linux_service_cgroup`. The first three only acquire existing locks.
Every later method reuses the stock implementation behind one extra
gate: exactly the artifact, shared-template and successor service-key locks
are held, exclusive, on one CONTROL root, with no uncertain retirement. The
gate checks the CONTROL root once, after the first two locks and directly
before the last lock's own objects; the method behind it can check it again. A
refusal writes nothing. Allowed targets are only the one successor key's
transaction, manifest, tombstone and manual directories, the reference,
floor and floor history files named by the contract, existing release
roots read-only, and this transaction's `<key>-<nonce>-application`
staging scratch, whose directories may nest to the scratch, `candidate` and 64 release-tree levels (`kSuccessorPlaceDepth`, tied to the sealed-closure depth limit). Create-only and compare-and-set operands must match the
file kind, a directory cannot be removed, and a release is published only
by a no-replace rename into a 64-hex name. Systemd reads, publishes and
removals accept `daemon-dropin` and `enablement-link` for that exact key.
Only null-key `read-existing` scopes can read `daemon-template` and
`enablement-directory`; neither can be changed. The key's
`daemon-dropin-directory` may be read, never created, and removed only
at teardown with a matching snapshot, mutate scope and current rank-3
service-key lock. Writers must cooperate on the same locks. Removal checks
emptiness and identity before and after no-replace isolation. Success requires
parent fsync and observed absence. Uncertain close retires the controller even
at zero writes; failures after isolation (one write) or removal (two writes)
require manual cleanup without retry or restoration. A cgroup read is limited to that key's
unit. There is no create, repair, terminate, install,
path-based write, artifact reader or process-tree API. The separate Ed25519
integrity verifier requires independent source-tree, policy and
signing-key pins. This is still an inert foundation: a verifier result or
the presence of these methods is not authority to load the image or change
a service.

For `finish_service_artifact_write`, only an error carries an own boolean data
property `writerConsumed`, settled for that call alone. `true` means the native
writer wrapper was retired during that invocation; it does not claim that every
underlying OS close was confirmed. A `false` result means the caller must drain
the still-owned writer inside the operation lease. Do not close it again when
the property is `true`, even when the finish error reports uncertain OS cleanup.
Successful finish values and every non-finish response keep their existing
shape.

The isolated administrator must retain the original CONTROL binding,
root witness, history directory, registration and incarnation identities
and both registration record digests. For each existing lock retain both
the lock and its witness identities. Never derive the expected values from
the names being checked at recovery. Acquire only the artifact, shared
template and exact daemon service-key locks, in that order, on one root.
The first two take a null key. Release in reverse order, after releasing
every handle derived from the root. The controller requires Linux
`/proc/self/fdinfo` lock evidence. Missing or changed objects are not
adopted, recreated or repaired. On uncertain retirement drain the remaining
handles and discard the controller process.

**Private Linux x64 first-install controller.** Only the pinned offline
daemon install with no predecessor, generation 1, uses `linux-package-v3`
and schema 3 package transactions and application bindings. Require exactly
`controllerSessionVersion: 3` and `controllerDurability: 'syncfs-v2'`.
No batch ABI, public method, status mutation, downgrade or V2 adoption.
The signed application and stock ABI 5.3 remain separate. Independently pin
the adapter and loader source. Open the protected image once, nofollow;
check bytes, manifest, provenance and commitment before synchronous
`process.dlopen` via `/proc/self/fd/<fd>` on that same descriptor. Check
exact exports and contract before private capture; close once in `finally`.
A build measurement does not authorize the installed copy.

The store owns one exclusive operation from candidate claim through
settlement. Bind the retained source, manifest, archive, inventory, service,
transaction, roles, locks, reserved floor and head, root nonce, scratch,
destination, mount and deadline. Claim once before the first await. Deliver
the exact privately retained `bundle-files.json` bytes first through the
same session, then resume the paused parser. No injectable writer, alternate
inventory, generic mutation through a second handle or independent publish.

Stream one file at a time with bounded path depth, explicit start and end,
contiguous offsets and at most 1 MiB per data frame. Empty files use no data
frames. Create exclusively relative to retained parents with nofollow and
close-on-exec. Handle short writes; zero progress fails. Check held and
named identity, mount, type, single link for files, owner, mode and exact
ACL readback; close each child once before its parent. Partial mutation,
lost authority or uncertain close fences the session. Preserve cumulative
effects even on exceptions. File completion is not durability.

Require exact archive exhaustion and checked source retirement. Verify
compatibility, hash actual staged inventory and every derived critical file
including nested native aliases, then compare one bottom-up physical listing
per directory against ordered expectations and creation identities. Ordinary
files have structural evidence, **not** observed content digests. Same-size
damage and inventory inconsistencies may go undetected.

Native initialization requires stable Linux 5.17 or later; unknown versions
and release candidates refuse. On a trusted local filesystem retain the
new candidate root's original open description before the first write.
Keep scratch and candidate creation self and parent `fsync`s. Only inside
proven session lineage defer interior creation, dirty retirement and final
directory ACL flushes, including the root's. Still apply and verify final
ACLs bottom-up. After full reauthorization with a stable root and all
children closed, call `syncfs` exactly once on that original descriptor.
Unrelated writes can delay it or cause errors. Any error, even `EINTR`,
`ENOSPC` or foreign `EIO`, precludes intent and requires manual review.
The standard writer, CONTROL, marker and journal barriers are unchanged.

Revalidate locks, roles, paths, mount, floor, reservation, head, absence
and absolute acquisition deadline after sealing before `publication-intent`
and immediately before `RENAME_NOREPLACE`. After rename attempt both parent
`fsync`s independently despite expiry or cancellation. Verify source absence
and destination identity and mount, reauthenticate and settle the matching
`publication-observed` record and head. Ambiguity leaves unresolved intent
or pending head, never sequence commit or activation. No automatic recovery,
retry or deletion. See [ADR 0006](../docs/adr/0006-native-service-lifecycle.md)
for the failure matrix and scope of the staging experiments.

The historical V2 [dwait Linux observation fixture](../docs/deployment/platforms/linux.md#first-test-installation)
uses separate running-only and stopped-only management copies with inert
install slots. The latter requires the original, previously evaluated
invocation; it cannot authorize a stop or accept the never-started sentinel. Its V2
service controller registers the same probe-only object it returns, so primary failures
cannot hide scope-close uncertainty. The bootstrap worker checks the typed
manager observations before sealing success; an unconfirmed descriptor
close is never retried or reported as clean. This does not activate status
in the stock package or change the signed command host.

For the [V3 first-install observation](../docs/deployment/platforms/linux.md#first-test-installation),
`scripts/prepare-linux-v3-status.mjs` builds separate nonroot readers from
the independently inspected private candidate and committed journal entry.
It does not reuse a `dwait` installation or select a service at runtime.
The observation verifier accepts up to 40,000 JSON nodes for the repeated
samples only, still within 1 MiB and depth 32. All other exact-stop documents
retain their 10,000-node bound. Neither a successful status nor a validated
offline observation alone proves a complete installation report.

An owned reader retains its parent/root and artifact fence. An external-source
reader retains every no-follow ancestor and the regular file, grants no write
authority, and checks physical/security identity and digest through EOF.
`expectedFacts` is either `null` for a new observation or the exact prior facts;
the V1 second archive pass must reopen against those facts. V3 instead
rewinds the authenticated compressed file on the same descriptor for one
inventory-first inflate, repeating the complete compressed length and digest
check through EOF. It never replays an existing candidate. V1 artifact cleanup uses
exact facts and streaming hashes rather than file-sized expected byte buffers.
Directories seal bottom-up after their children have final profiles; publication
requires a sealed closure and never replaces an existing release. Artifact scans
allow 100,001 immediate entries, including the inventory; control scans retain
their 100,000-entry limit.

The package-private offline acquisition reader uses only retained native source
handles, verifies bounded byte counts and hashes through EOF, and closes readers
on failure or cancellation. Signed asset reads require the installed verifier's
exact manifest brand. Offline input makes no transport-origin claim and does not
replace independent native-addon provenance verification.

The private GitHub transport uses fixed release-asset routes, bundled certificate
roots, at most three approved HTTPS redirects, bounded headers and bodies, and
one ten-minute source lifetime. It accepts no caller URL, credentials, request
options, or trust override. Modeled transport tests are not live TLS evidence.

The V1 private archive verifier uses pinned `tar` 7.5.22 with explicit raw framing
checks and two complete passes. Its accepted gzip subset is one member with no
optional fields, zero MTIME, and portable OS byte 255. Tar contains regular
ustar files, zero padding, and exactly two terminal zero blocks. A local PAX
header may carry `path`, an equal-size assertion, `mtime`, and `SCHILY.nlink=1`;
other rewrites, global metadata, links, special files, and extra bytes refuse.
Its synthetic name must remain `PaxHeader/<single-component>`, whether encoded
entirely in the name field or split across ustar prefix/name fields for Unicode
basenames. That metadata name supplies no payload-path authority.
The release builder must emit this subset. Inspection is not extraction,
publication, or deployment-signature authority.

V1 session-owned artifact access requires freshly verified retained signatures and
an exact same-transaction sequence reservation or authenticated committed replay
before staging writes. An identical globally committed release from another
transaction does not supply that admission. Borrowed access prevents parent
mutation or close; staged readers release their native child on verified EOF,
cancellation, or failure. Root bootstrap retries only a nonambiguous,
zero-local-write `SERVICE_ALREADY_EXISTS` result from `create-new`; it never
turns an unregistered external parent into existing-mode adoption.

V1 private session collection uses
`collectPublishedArtifact({purpose, manifest, transaction, publication})`.
It requires an installed-branded manifest, same-session publication, committed
transaction, freshly verified retained signature, and fresh complete
cross-service reference checks under the existing exclusive artifact fence.
A zero-reference observation alone is not deletion authority. Protected
`manual/<service-key>/artifact-cleanup.json` intent retains exact ownership and
progress through `payload-removing`, `inventory-removing`, and `root-removing`.
Application inventory is removed after payload files and descendant directories.
`recoverPublishedArtifactCollection()` takes no target arguments and derives
authority from that retained intent. Collection never creates or repairs fixed
roots, and never removes journals, floors, retained signatures, or external state.
Scratch cleanup uses the same intent record as a scope-discriminated union
(`scope: 'scratch'`) with phases candidate-payload, candidate-inventory,
candidate-root, asset, marker, and scratch-root removal, each CAS-published
before its destructive boundary. Admission requires a committed transaction
with residue or durable floor-history abandon evidence; an active reservation
refuses. A partial staged asset without a candidate is removed by exact native
facts under the artifact fence. A partial candidate is cleaned only when the
complete staged archive freshly passes the authentic two-pass inspection on
every restart; unknown entries always refuse. Missing, corrupt, or incomplete
archive evidence with a nonempty candidate requires manual cleanup. Regression
evidence for both scopes is modeled, not protected-root or platform deletion
proof.

The private acquisition orchestrator composes these boundaries under one
ten-minute lifetime. Only the private Linux bot host uses a fixed 30 minutes, for
an offline release. It retains signed envelopes before reserving floors and
requires the caller's authenticated `sequence-reserved` journal before requesting
asset bodies or opening artifact access. Publication closes each borrowed access
before committing its floor; the caller still owns journal transitions,
references, activation, and the session itself. Closing acquisition cancels its
resources but does not delete partial artifacts or close the caller's session.
GitHub acquisition requires `native: null`; offline acquisition uses only the
role-bound readonly source facade.
Returned resources are registered before post-call deadline checks. Failed
closes retain ownership for retry, including offline readers; errors expose
closed diagnostic codes and validated cumulative session write counts.

The private native-manifest verifier independently uses the installed native
trust store and requires the bundled native keyset to match its complete
normalized key identities. Empty, development-only, foreign, or changed bundled
pins cannot replace installed authority. The application manifest's native
`manifestFingerprint` is SHA-256 of the original signed native manifest bytes.
The frozen result authenticates metadata and an approved addon digest only:
actual streamed bytes must match before publication, and normal native loading
and export verification remain required before activation.

Acquisition also requires the primary
`node_modules/@gjc-remote/native-control` package and every nested alias to match
the root native-control file set, sizes, hashes, and executable policies,
excluding each package's nested `node_modules`. Marker-as-file, dependency-only
shadow packages, and Windows noncanonical alias spelling refuse. Authenticated
platform and architecture fields identify the signed target, not observed
execution. Composition tests use real fixture signatures, archive parsing, and
offline readers with modeled store/native boundaries; they do not prove real
store fencing, protected-root publication, TLS, or platform execution.

A win32 release also contains closed packages: `node_modules/<name>/package.json`
with `"exports": {}` and no other file. The release builder adds one for every
package that code of the release names literally, or declares as an optional or
peer dependency, and that the release does not contain. Node and Bun then stop
there instead of looking in the folders above the release, where an ordinary
account can create `C:\node_modules`. The build receipt lists them in
`closedPackages`. The release and install checks accept one only directly below
the root `node_modules` and only with these exact bytes, and count it as absent,
so a missing required package still refuses. A name that is computed at run time
is not closed.

Seal and publication verify the complete descendant tree, not just directory
profiles. Closure is bounded to 100,001 files, 6,400,064 containing directories,
64 path segments, 4,096 UTF-8 path bytes, and 2 GiB plus 32 MiB of file content.
Empty directories, special files, unsealed descendants, and identity/hash drift
refuse. Once sealing enters security application, failure poisons and closes its
directory authority. These walks are synchronous; maximum-sized tree performance
remains a disposable-host gate.

Final profiling is publication preparation, not a staging confidentiality
guarantee. On Windows, workload tokens with `SeChangeNotifyPrivilege` can bypass
ancestor traversal checks and read a known final-profile payload path before
publication. This grants neither staging directory listing nor content writes;
unsealed staging files and control records retain their private leaf ACLs.

`open_service_root` returns the native-verified fixed path in
`rootBinding.rootPath`, also bound by its root witness. It is for protected launch
assembly, not an environment override or a field to copy into public lifecycle receipts. Windows native role
admission requires existing user accounts for non-SYSTEM roles; factory shape
validation does not provision accounts or establish their effective permissions.

The fixed Windows daemon command passes Bun `--config=<file>` and `--no-env-file` before
its entrypoint. The configuration file must be joined with `=`: Bun runs the file after a
separate `--config` as its script and ends without an error.
The application's pinned dotenv loader still reads the external cwd `.env`;
Bun must not prepopulate values from `.env.local`, environment-specific files,
or its own variable expansion. Node bot arguments do not receive this Bun flag.
Effective runtime options and machine/service environment remain preflight
obligations; this flag alone does not prove the effective configuration.

Fixed intermediary containers distinguish native-created managed directories
from preserved safe external directories. Managed creation records independent
history before exposing the fixed name. Only `create-new` may register an
unchanged safe external container, after ruling out prior lifecycle roots,
witnesses, pending markers, and other service history. Existing-container reads
never register or repair: unregistered or inconsistent evidence returns
zero-write manual cleanup. Registration needs child-add rights at the verified
outside anchor and, on Windows, identity-verified durability access including
`FILE_GENERIC_READ | FILE_GENERIC_WRITE`, checked before the first write.
Ordinary inspection needs only read/traverse/security rights.
Pre-existing parent ownership, ACLs, and unrelated contents are not normalized.
Managed intermediaries grant workload traversal while control and unsealed
staging children retain private profiles.

Owned Windows profiles retain `WRITE_DAC | WRITE_OWNER` for management, recovery,
and system so protected objects can undergo authorized profile transitions.
Workload, preserved-container, and external log permissions are not broadened.
An already-correct management owner is preserved during ACL application; owner
changes require existing authority, never automatic privilege enabling.

The unpublished revision-4 service primitives are separate from inventory and
mapping authority. Their SHA-256 operations use maintained operating-system
providers: CNG/BCrypt on Windows and the kernel `AF_ALG` `hash`/`sha256` provider
on Linux. Linux service support requires `CONFIG_CRYPTO_USER_API_HASH` and a
SHA-256 implementation. Missing or failing providers refuse the operation;
there is no handwritten hash or fallback digest. Existing inventory operations
do not acquire service authority through this addition.

A local native build or fixture-signed load is not production provenance.
Deployment signing uses the separate policy in
[`deployment-keys/README.md`](deployment-keys/README.md); a bundled native addon
still needs its own independently trusted signature. Production qualification
and protected-root evidence require a separately authorized disposable host.
An explicitly authorized general Windows host may run the narrowly scoped SCM
primitive scenario described below; this does not qualify it as a supported
shared-workstation lifecycle deployment. The ordinary native test suite does
not perform SCM mutations.
Its temporary-file source tests exercise real read/identity behavior under the
current OS caller. Its empty temporary-directory ACL test exercises repeated
application and a final-directory profile transition under the actual M/S caller.
These do not prove cross-account recovery or workload access, protected-root
bootstrap, artifact writes, sealing, GC, or service operation.

### Explicitly authorized Windows SCM primitive checks

The standalone verifier supports general and disposable Windows x64 hosts:

```text
node native-control/test-fixtures/service-scm.mjs --host-mode general-host --fixture <protected-fixture.json>
node native-control/test-fixtures/service-scm.mjs --host-mode disposable-host --fixture <protected-fixture.json>
```

This replaces the obsolete disposable-only script and its spread-argument
Launch tuple. Do not declare a workstation disposable to run a check. Neither
administrator membership nor this documentation authorizes host mutation.
An operator must authorize the exact service, preprovisioned role accounts,
Launch paths, and change scope before invoking the command. The fixture is
sensitive input: restrict access to the operator and do not commit it or its
password. The verifier does not create accounts, payload directories, keys,
configuration, or deployment assets and does not grant filesystem permissions.

The fixture is strict JSON with exactly these fields:

- `schemaVersion`: `1`; `platform`: `win32-x64`.
- `hostMode`: the exact CLI mode; `evidenceKind`: `real-general-host` or
  `real-disposable-host`, matching that mode.
- `acknowledgement`: `authorize-current-host-scm-primitives` for general hosts
  or `authorize-disposable-host-scm-primitives` for disposable hosts.
- `serviceRole`: `bot` or `daemon`; `serviceName`: exactly `GJCRemoteBot` or
  `GJCRemoteDaemon-<serviceKey>` under the existing topology. No alternate names.
- `roles`: the existing five-role Windows SID tuple. The service account is
  derived natively from the selected role; there is no account-name override.
- `launch`: the complete current 27-field Windows Launch record, including
  pinned runtime version/revision, bootstrap/config identities, content hashes,
  log names, and the derived `runtimePolicyFingerprint`. Missing, extra or
  inconsistent fields refuse before creation; the old positional tuple refuses.
- `servicePassword`: `null` or the existing account's nonempty password.
- `transitionProof`: a lowercase 64-hex transition identifier.
- `changeScope`: exactly `["create-disabled","protect","demand","disable",
  "delete","observe-absence"]` in that order.

Both modes require the current addon manifest's signature to verify against the
package's pinned native release trust store. A development-key or unsigned load
is not an alternative. Native materialized Launch hash, ACL, account and CAS
checks remain authoritative. Any existing target service causes refusal rather
than adoption. Only the handle created by this execution is used for mutations;
after any failure the verifier closes handles but never queries a fresh snapshot
to authorize cleanup. A failure may leave a disabled or demand-start service:
retain its receipt and reconcile ownership/state explicitly before any cleanup.
Even a cleanup failure is reported, not hidden as success.

The scenario never starts a service: it creates disabled, protects the service,
changes demand then disabled, deletes it, closes retained handles, and observes
actual absence under a fixed five-second/101-attempt bound. Deletion acceptance
alone is not success. JSON receipts identify host evidence kind, exact service,
Launch fingerprint, input/source/artifact hashes, observed cleanup and a bounded
failure code; they omit passwords and raw native exception messages. Preserve
stdout and the process exit code for both successful and failed executions.

Receipts remain `scope=native-scm-primitives-only` and
`productionProvenance=not-verified`, even when the native signature is valid.
General-host success is not disposable-host qualification. Neither mode proves
application/Shawl deployment provenance, service start/stop/recovery/uninstall,
production readiness, or complete lifecycle behavior. These remain separate
authorization and evidence gates in ADR 0006.

### Service bootstrap refusal boundary

An explicitly service-claimed launch must pass the signed bootstrap guard before
application code runs. Native addon verification, self-configuration observation,
process-epoch observation and bootstrap policy refusal all stop the launch with
`SERVICE_BOOTSTRAP_REFUSED`. A valid native signature does not imply that the
current working directory, protected configuration or process epoch is valid.
An ordinary non-service launch performs no bootstrap native work.

Native failures expose only bounded diagnostic metadata, never their original
message, stack, cause, file paths, environment or configuration contents. Native
error accounting is trusted only for a known code and the operation matching
the current bootstrap stage, captured from own data properties. Known write
counts and ambiguity are preserved; missing, mismatched or untrusted accounting
must not be reported as proven zero writes. Existing policy refusal reasons remain
stable. Captured configuration bytes are cleared after policy evaluation and on
later observation failure, and configuration/context is published only after
successful validation. These guards do not relax native trust, ACL or ownership
checks and do not qualify service startup or full lifecycle behavior.

## Native addon build reproducibility

Windows Release builds deliberately replace, rather than append to, node-gyp's
inherited compiler, librarian, and linker `AdditionalOptions`. The linker
replacement contains `/Brepro` and `/PDBALTPATH:%_PDB%`: the first removes
variation in linker-controlled PE/COFF metadata, while the second embeds only
the PDB filename instead of an absolute build-machine path. Do not change the
`AdditionalOptions=` keys to appending `AdditionalOptions`; doing so
reintroduces Node's LLVM-only `-opt:lldltojobs=2` option and causes MSVC
`link.exe` to fail with `LNK1117`.

Each CI build leg first uploads a seven-day, platform-specific relay named
`native-control-staging-linux-x64`,
`native-control-staging-linux-arm64`, or
`native-control-staging-win32-x64`. These staging artifacts exist before the
tests run, so they can exist when a suite job, a container job or a promotion
leg later fails. They are CI-internal handoffs, not signing inputs, and must
never be signed. A second relay, `native-control-build-*`, carries the whole
build directory to the suite jobs of the same run. It is not a signing input
either.

Pull requests exercise these staging paths, but promotion is intentionally
skipped. Only a `push` run whose source ref is exactly `refs/heads/main`, and
whose every build, suite and container-contract matrix succeeds, retains the unsigned
addon and build manifest for seven days for all supported targets as
`native-control-unsigned-linux-x64`,
`native-control-unsigned-linux-arm64`, and
`native-control-unsigned-win32-x64`.

Before signing, verify from GitHub's run metadata that the run belongs to the
trusted repository `kogangdon/gjc-remote`, its event is exactly `push`, its exact
source commit matches the proposed release commit, and its source ref is exactly
`refs/heads/main`. Require both an overall CI workflow conclusion of `success`
and separate explicit release authorization for that exact commit and ref. A
green workflow, including a successful `pull_request` workflow from an untrusted
source, is neither release provenance nor release authorization; the presence
of an individual artifact is not sufficient.

The supported artifact-backed rerun window is seven days from staging upload.
Within that window, a failed promotion can reuse a retained staging artifact.
After any required staging artifact has expired, use `Re-run all jobs` for the
full CI workflow so every build, suite and container-contract matrix runs and produces
fresh staging artifacts; a promotion-only or failed-jobs rerun after expiry is
not supported. An expired promoted signing input also requires `Re-run all
jobs`. Retention is bounded and does not bypass the overall-workflow success
requirement.

Matching bytes from clean builds with the same pinned source, toolchain, and
checkout path demonstrate reproducibility only. They do not establish
independent source provenance, and byte-for-byte identity is not promised
across toolchain versions. External signing and independent provenance
verification remain separate requirements.

Local Windows checks produced identical binaries across two clean builds at
one path. A build at a different checkout path still differed, despite the
normalized embedded PDB filename. Cross-path reproducibility is not established.

### Automated signed native verification

`Signed native verification` is a manual-only Actions workflow. It runs the
existing signed bytes on native Linux x64 (`ubuntu-24.04`), Linux ARM64
(`ubuntu-24.04-arm`), and Windows x64 (`windows-2022`) runners with Node 26.7.0
and Bun 1.4.2. Runner availability remains subject to repository entitlement.
It has only read permissions and does not sign, build, publish, or install
services.

Dispatch `.github/workflows/signed-native-verification.yml` with:

- The workflow must first land on the default `main` branch through an
  authorized reviewed PR before GitHub exposes manual dispatch. Verification
  requires dispatch from the exact current main workflow revision; feature
  branches and stale workflow revisions are refused.
- `source_run_id`: a completed successful trusted main `CI` push run.
- `source_commit`: that run's exact 40-character commit.
- `signatures_json`: one JSON object keyed by `linux-x64`, `linux-arm64`, and
  `win32-x64`, whose values are the existing public
  `native-control.manifest.json.sig` sidecars. Never submit private keys.

The workflow refuses foreign repositories, PR runs, different commits,
non-main runs, unsuccessful runs, missing/ambiguous/expired inputs, and staging
artifacts. It downloads the three promoted `native-control-unsigned-*`
artifacts from the specified run. No rebuild or re-signing occurs: signatures
must verify over those exact manifest bytes against committed production trust.
The checked-out verifier/trust revision is recorded separately from the
artifact source commit; a commit label is not embedded source provenance.
Expired inputs require the existing full-CI rerun procedure, not a trust bypass.

The verifier checks platform identity, addon hash and manifest contract,
production signature, normal loader exports, and in-memory tampering rejection
for addon, manifest, and signature. Per-platform artifacts preserve Node/Bun
receipts and source-run metadata even when a later step fails. A partial
receipt artifact is not a passing matrix: require all three jobs and both
runtime receipts to succeed. A missing receipt or failed job is not success.

For local verification of an already signed directory:

```sh
node scripts/verify-signed-native.mjs --input-dir /path/to/signed-target \
  --target linux-x64 --source-commit <40-character-commit> --output /new/receipt.json
```

Use `bun` instead of `node` for the second runtime. Receipt paths must be new;
the signed originals are not overwritten. The repository's shared workspace
package must be resolvable. The workflow links only that local package and
does not install or execute the SDK dependency tree.

This establishes signed native runtime compatibility, not an independent
source rebuild, application/Shawl signing, service lifecycle evidence, or
release authorization. Local Node 26.7.0 container validation found the current
Linux x64 addon requires `GLIBC_2.38`: Debian Bookworm could not load it;
Debian Trixie/glibc 2.41 loaded it. Do not infer compatibility with every Linux
distribution from the Ubuntu runner result.

## Signed application update preflight

Compare two local signed application bundles without changing a service:

```sh
node native-control/scripts/build-service-release.mjs verify-update \
  --current /absolute/current --candidate /absolute/candidate \
  --platform linux --architecture x64
```

Each directory must contain exactly the application deployment manifest,
its `.sig` and the named archive. No key or fingerprint list is accepted.
Both application signatures and both embedded native signatures must verify
against the installed purpose-specific roots. Each addon must match **its
own** signed metadata, inventory and package aliases. The native addon
hashes may differ. The native ABI, package, N-API and capability contracts,
target, runtime, wire, entrypoints, SDK closure and bidirectional format
compatibility must still pass. Both SemVer and the release sequence must
advance strictly.

The `signed-service-update-preflight` receipt is an offline comparison,
not proof of installed ownership, origin CI, actual native loading, Shawl,
live retained data or permission to activate or roll back. A refusal
returns exit 1 with `writes: 0`. Existing service commands keep their
stricter admission until they can revalidate both physical publications
under service locks.

## Unsigned application release tooling

Repository-local `build:service-release` and `verify:service-release` npm scripts
invoke the private builder; they do not sign, publish, install, or activate a
release. Build takes exactly `--source`, `--output`, `--platform`,
`--architecture`, `--release-sequence`, `--signing-key-id`, `--native-addon`,
`--native-manifest`, and `--native-signature`. Verify takes only `--candidate`.
Output must be a new directory outside the source tree.
The rc.16 candidate uses `--release-sequence 16`, SDK 0.20.0, and the
existing native and deployment trust roots. Build only from the reviewed
final merge tagged `v0.4.0-rc.16`, not from the preparation branch.
The general unsigned builder and verifier do not accept rc.15. The separate Linux
first-install path verifies only the original Linux x64 rc.15 application
from `1c5c6d4ee81f3ca6261937180a778891f62301ce`, including the historical
contract, archive and manifest pins. Its controller source is measured
separately. No historical release can be rebuilt through this path.
For the historical rc.14 candidate, `--release-sequence 14` matched the pinned contract;
its build and candidate verification rejected every other sequence. That historical
recipe does not authorize building the current SDK source under the rc.14 identity.

`deploy/native/release-contract.json` fixes the repository, release tag, supported
tuples, Bun 1.4.2 recipe, runtime versions, and source selection. The deployment
format registry is code-owned (`shared/deployment-format-registry.js`) and is
injected by the builder; the serialized contract must not carry it.
Signed `v0.4.0-rc.10` contains native-control 2.0.0 (contract 5, revision 1).
Historical rc.14 source metadata selected application `0.4.0-rc.14`, release tag
`v0.4.0-rc.14`, and sequence 14, with native-control 2.1.0 (contract 5,
revision 3), unchanged N-API 8, and official unpatched SDK 0.18.12. These are historical
candidate facts, not the current SDK pin or authorization to recreate that identity.
Current 0.19.0 source must not sign, install or reuse immutable rc.14 or signed
rc.12 (`6af3ef0b`) identities. The historical candidate carried the rc.13 lineage
(PR #267's installation-contract repairs at `24079e3c`),
PR #269's creation-accounting repair and PR #270's owned Win32 lineage scopes.
Any future release's local tag must identify
the independently reviewed, CI-verified final main merge, not the PR head.
Local tagging, unsigned building, application signing, protected installation,
and external publication are distinct gates; this preparation admits none of
the later gates by itself. Revalidate sequence floors and reservations before
each protected attempt, and preserve rc.12/rc.11/rc.10 assets and all existing state.
The tag workflow uses the
same Bun 1.4.2 producer version. Existing rc.1 through rc.12 releases and
artifacts remain historical, immutable inputs; rc.14 identities likewise are not
reusable. A later release must select its
own version and sequence and build from a clean checkout of its exact immutable
tag, with that commit recorded in its source manifest.
The rc.5 native addon moves
Windows service state under the OS installation drive's `\gjc-remote`
directory and does not migrate the old ProgramData service store. PR #259
moved Windows inventory and daemon-reader state beneath that same OS-derived
base. Published and deployed rc.8 used these paths; published rc.7
remains immutable and continues resolving inventory and native-reader state
under ProgramData. Current source does not migrate or fall back to those
paths.
The rc.6 native addon fixes Windows management-auth private ACL validation to
require only the effective management and SYSTEM roles (PR #255), without
zero-rights bot or recovery ACEs.
The rc.7 native addon fixes Windows retained-handle deletion (PR #257) using
`ReOpenFile` for an independent file instance bound to the retained handle and
POSIX unlink semantics, without garbage-collection dependence or a fallback.
Application inventory hashes use the existing deployment `INVENTORY_LIMITS`
for both canonical hash operations (32 MiB, depth 16, and 600,032 JSON nodes),
so full-size signed inventories remain within the established bounds. Lifecycle
errors are newly owned rather than mutations of immutable dependency errors;
safe error codes, ambiguity, and accumulated session/service controller writes are
preserved.

Fresh native-control outputs must come from their exact immutable release tag
commit's successful main-CI promotion inputs. The version string alone does not
identify these outputs: record each signed manifest's addon SHA-256 in the
release notes. The known fix parent `8bfcb91` is not a source commit, and rc.9
or earlier native signing inputs must never be reused. The native-control 2.1.0
changes are source preparation only, not signing, installation, or deployment.
Signed/live deployment qualification remains separate from source-level and
unsigned-audit evidence.
The source must be clean Git state at that tag with canonical `bun.lock` and
both separate public trust resources tracked. Git hooks/fsmonitor and replacement
objects cannot supply authority; configured executable filters refuse before
cleanliness checks. Native metadata/signature and actual addon bytes must match
independently installed native pins. These checks do not execute the addon.

Materialization uses actual frozen production Bun installation with fresh cache
and HOME, fixed npm registry, and ignored scripts. Complete selected workspace
and dependency files, resolved dependency edges, native aliases, and SDK source
contracts are checked again from the unsigned archive. Windows producers refuse
Linux targets because their filesystem metadata cannot preserve POSIX executable
policy. Executable-mode authority is per target. Git executable blobs, package
bins and the native addon are required on every target. For the remaining
non-workspace package files a Linux target takes the policy from the producer
filesystem mode, while a win32 target ignores the mode and forbids them, so the
executable policy of a win32 bundle no longer depends on the producing OS.
Whether a whole win32 bundle is reproduced byte for byte across producers has
not been measured. Archive modes are projected from inventory policy rather than
inferred again while packing.

The signed rc.16 win32 bundle predates this rule. It was cross-produced on Linux
and records 54 required files, 28 of them non-bin package files that only
carried an executable bit; the signed rc.15 win32 bundle records exactly the
26 that this rule yields. Their SDK external-state contract
fingerprints therefore differ. The bundle is kept as published and its production
contract is the file at tag `v0.4.0-rc.16`. Do not install rc.16 on Windows: a
Windows host on rc.15 cannot update to it, and a Windows host installed from it
cannot update to a later bundle built with this rule. The Windows path is rc.15
directly to the next signed release. Applying this rule to the signed rc.16 win32
inventory offline reproduces the rc.15 fingerprint; a real rebuilt bundle has not
been checked yet.

Modeled Bun-process tests demonstrate builder behavior, not real registry/SRI
materialization. The separately invoked `test-fixtures/service-release-real-bun.mjs`
requires `--acknowledge-real-bun-fixture-build`; it uses synthetic temporary Git
state and ephemeral fixture trust only. Its outputs are test evidence, never
operation proof, or production signing authority.

## Lifecycle evidence harness

Successful recovery returns the strict recovery result: `operation: "recover"`,
`transactionId`, `transactionFingerprint`, and `writes`. It does not expose a
mutation-only `serviceGeneration` result field or substitute the original
transaction's operation for the CLI command. The journal still records the
original install/update/rollback/uninstall operation and generation; the
recovery result retains the actual store/service controller write count. Recovery admission
keeps an uninstall's schema-valid absent final generation zero distinct from
its positive transaction generation; stable final generations must still match
their transaction. Uninstall continuation skips suppressed-resource publication
and trial startup but retains the stop required by `stop-and-continue`.
Modeled classifier/session/service controller coverage does not establish that a concrete
platform classifier supports the modeled uninstall state. These recovery
repairs do not change disruption-acknowledgment enforcement or establish real
systemd/SCM recovery evidence.

Separate recovery permission enforcement now captures the validated
`acceptServiceDisruption` before callbacks. A false request refuses a selected
service-changing route with `SERVICE_PENDING` before optional acquisition,
payload/floor progression, tombstone preparation, or pre-activation
observer/startup replay. Caller-side guards also precede stop, suppressed
publication/replacement, trial start, restart-policy arming, activation, and
removal, even when a service controller might replay them without a new platform write.

False is not a read-only/status request: admitted classifier journal/boundary
reconciliation and manual-cleanup records can write. An already-removed
uninstall at `resource-removed`/`references-released` may complete the existing
metadata tail only when `continue`/`resume` actually selects it; a disruptive
classifier cannot obtain this exception from a later-looking phase. Existing
ownership/CAS/epoch/proof checks and true-path behavior remain required.
The local returned-result validation checks and permission denials count
recorded session plus distinct service controller writes; existing authority-helper and
thrown-classifier error handling is unchanged. Later cleanup evidence remains
separate from the primary error snapshot. These are source/model contract guarantees,
not new concrete classifier, protected-store, systemd, or SCM qualification.
The detailed boundary is in [ADR 0006](../docs/adr/0006-native-service-lifecycle.md).

Uninstall final absence proof and transaction sequencing have distinct
generations: `final.serviceGeneration` is zero with null manifest/resource
fingerprints and `disabled-not-startable` activation, while the transaction,
tombstone and cleared reference record retain `old.serviceGeneration + 1`.
Stable install/update/rollback final proofs retain the incremented generation.
The issue #273 source repair does not relax ownership, CAS, journal, or absent
proof validation, and does not establish real systemd/SCM uninstall evidence.
SDK adoption and tracked-input evidence above remain their historical cohorts;
neither cohort repaired this independently tracked lifecycle defect.

`node scripts/service-lifecycle-evidence.js generate --output <outside-checkout>/service-lifecycle-evidence.json --acknowledge-service-lifecycle-fixture`
creates a bounded, canonical, fixture-only lifecycle receipt. The harness
creates temporary source, worktree, and configuration roots outside the
checkout, uses fake native and in-memory model inputs, and performs no service,
systemd, SCM, protected-root, host, key, or signing operation. Its receipt is
limited to the modeled operation matrix, crash/recovery classifications,
external-sentinel byte preservation, startup/status observations, and explicit
safe platform service controller refusals. It contains no fixture paths, secrets, or raw
diagnostics; generation also fences the source fingerprint and verifies
identity-safe cleanup before returning.

The receipt labels these claims as `fakeEvidence`. They are not human gates:
real systemd and SCM operation, a disposable-host run, and production signing
remain separate `humanGates` requiring independent authorization and evidence.
Verify a receipt without executing anything with:

```text
node scripts/service-lifecycle-evidence.js verify --receipt <outside-checkout>/service-lifecycle-evidence.json
```

The acknowledgement is intentionally required for generation. A fixture receipt
must never be presented as service-operation, platform, deployment, or release
provenance.
