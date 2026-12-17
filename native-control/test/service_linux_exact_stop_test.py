"""Controlled OFFLINE tests only: no live proc reads, subprocesses or signals.

Run separately with unittest discovery; never execute the installed ADMIN helper
as a test. These doubles model lifetime-bound pidfds rather than numeric kills.
"""

import ast
import copy
import errno
import pathlib
import types
import unittest
from unittest import mock

SOURCE = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "linux-first-install-exact-stop.py"
stop = types.ModuleType("exact_stop_offline_subject")
stop.__file__ = str(SOURCE)
exec(compile(SOURCE.read_bytes(), str(SOURCE), "exec"), stop.__dict__)


def seal(record, field):
    record[field] = stop.sha256(stop.canonical({key: value for key, value in record.items() if key != field}))


class Fixture:
    def __init__(self):
        self.now = 102_000_000_000
        self.original = {
            "serviceKey": "g004-" + "a" * 64, "serviceGeneration": 1,
            "manifestFingerprint": "b" * 64, "resourceProof": "c" * 64,
            "applicationManifestFingerprint": "d" * 64,
            "bootId": "01234567-89ab-cdef-0123-456789abcdef", "invocationId": "e" * 32,
            "pid": 42001, "startTicks": "123456", "owner": {"uid": 1003, "gid": 1003, "groups": [1003]},
            "executable": {"path": stop.G + "/controller/runtime/bin/bun", "device": "1", "inode": "30", "sha256": stop.sha256(b"bun")},
            "cgroup": "/system.slice/gjc-remote-daemon@g004-" + "a" * 64 + ".service",
            "networkNamespace": {"device": "4", "inode": "100"}, "pidNamespace": {"device": "4", "inode": "101"},
            "mountNamespace": {"device": "4", "inode": "102"}, "trialSocketInode": "123456789",
        }
        roles = {key: {"kind": "uid", "value": "uid:" + str(value)} for key, value in
                 (("system", 0), ("management", 1000), ("bot", 1001), ("recovery", 1002), ("daemon", 1003))}
        configuration = {"runtimePath": self.original["executable"]["path"], "workingDirectory": "/var/lib/gjc-first-install/work",
                         "homeDirectory": "/var/lib/gjc-first-install/home", "logDirectory": "/var/log/gjc-first-install/daemon"}
        resource = {
            "schemaVersion": 1, "kind": "service-resource-proof", "serviceKey": self.original["serviceKey"],
            "component": "daemon", "platform": "linux", "architecture": "x64", "operation": "install", "serviceGeneration": 1,
            "applicationManifestFingerprint": self.original["applicationManifestFingerprint"], "shawlManifestFingerprint": None,
            "configurationFingerprint": stop.sha256(stop.canonical(configuration)), "rolesFingerprint": stop.sha256(stop.canonical(roles)),
            "transactionId": "txn-g004", "transactionNonce": "a" * 32, "predecessorResourceProof": None,
            "platformResourceFingerprint": "1" * 64, "platformState": copy.deepcopy(stop.FINAL_STATE), "resourceProof": None,
        }
        seal(resource, "resourceProof")
        self.original["resourceProof"] = resource["resourceProof"]
        manifest = {
            "schemaVersion": 1, "kind": "service-manifest", "serviceKey": self.original["serviceKey"], "component": "daemon",
            "platform": "linux", "architecture": "x64", "serviceGeneration": 1,
            "applicationManifestFingerprint": self.original["applicationManifestFingerprint"], "shawlManifestFingerprint": None,
            "predecessorManifestFingerprint": None, "configuration": configuration,
            "configurationFingerprint": resource["configurationFingerprint"], "roles": roles,
            "rolesFingerprint": resource["rolesFingerprint"], "resourceProof": resource["resourceProof"],
            "platformState": copy.deepcopy(stop.FINAL_STATE), "manifestFingerprint": None,
        }
        seal(manifest, "manifestFingerprint")
        self.original["manifestFingerprint"] = manifest["manifestFingerprint"]
        receipt = {
            "schemaVersion": 1, "kind": "service-status", "component": "daemon", "serviceKey": self.original["serviceKey"],
            "platform": "linux", "architecture": "x64", "serviceGeneration": 1,
            "manifestFingerprint": manifest["manifestFingerprint"], "resourceProof": resource["resourceProof"],
            "transactionFingerprint": None, "ownership": "owned", "service": "running", "activation": "enabled", "tree": "unknown",
            "startupEvidence": "unavailable", "connectivityObservation": "unknown", "providerHealth": "unknown", "workspaceHealth": "unknown",
            "supervisorProvenance": "not-applicable", "recovery": "clean", "observedAtMs": 1, "statusFingerprint": None,
        }
        seal(receipt, "statusFingerprint")
        manager = stop.expected_manager(self.original)
        policy = {key: {"path": manager[path], "device": "1", "inode": str(inode), "sha256": "2" * 64,
                        "uid": 0, "mode": 0o644, "accessAcl": None}
                  for key, path, inode in (("template", "FragmentPath", 10), ("dropIn", "DropInPaths", 11))}
        policy["enablement"] = {"path": "/etc/systemd/system/multi-user.target.wants/gjc-remote-daemon@" + self.original["serviceKey"] + ".service",
                                "device": "1", "inode": "12", "target": manager["FragmentPath"], "uid": 0, "mode": 0o777}
        policy["directories"] = [{"path": path, "device": "1", "inode": str(index + 40), "uid": 0,
                                   "mode": 0o755, "accessAcl": None, "defaultAcl": None}
                                  for index, path in enumerate(stop.policy_directories(self.original))]
        self.evidence = {
            "schema": "exact-stop-original/v1", "commitmentSha256": "3" * 64, "collectorSha256": "4" * 64,
            "observedAtBootNs": "99000000000", "installerRetiredAtBootNs": "98000000000", "installerRetirementSha256": "5" * 64,
            "original": self.original, "runningStatus": {"status": "ok", "operation": "status", "writes": 0, "receipt": receipt},
            "statusExitCode": 0, "statusCallerUid": 1000, "manifest": manifest, "resource": resource, "policy": policy, "manager": manager,
        }
        self.permit = {"schema": "exact-stop/v1", "guest": stop.GUEST, "generationRoot": stop.G,
                       "commitmentSha256": "3" * 64, "helperSha256": "6" * 64, "originalEvidenceSha256": None,
                       "issuedAtBootNs": "100000000000", "expiresAtBootNs": "130000000000", "original": self.original}
        self.actor = {"bootId": self.original["bootId"], "pid": 42002, "startTicks": "123999", "owner": copy.deepcopy(self.original["owner"])}
        self.dispatch = {"schema": "exact-stop-dispatch/v1", "commitmentSha256": "3" * 64,
                         "permitSha256": None, "consumed": True, "attempt": 1, "consumedAtBootNs": "101000000000",
                         "actor": copy.deepcopy(self.actor)}

    def encoded(self):
        evidence = stop.canonical(self.evidence)
        self.permit["originalEvidenceSha256"] = stop.sha256(evidence)
        permit = stop.canonical(self.permit)
        self.dispatch["permitSha256"] = stop.sha256(permit)
        return permit, evidence, stop.canonical(self.dispatch)


class FakeLinux:
    """The original lifetime and its replacement are different kernel objects."""
    def __init__(self, fixture=None):
        self.fixture = fixture or Fixture()
        self.permit_sha256 = None
        self.dispatch_sha256 = None
        self.consumed = False
        self.reader_retired = True
        self.original_lifetime = {"alive": True, "signals": []}
        self.replacement = {"alive": True, "signals": []}
        self.opened = []
        self.closed = []
        self.send_attempts = 0
        self.manager_reads = 0
        self.process_reads = 0
        self.policy_reads = 0
        self.manager_change = None
        self.process_change = None
        self.send_change = None
        self.close_error = False

    def clock(self):
        return self.fixture.now

    def admit(self):
        permit_bytes, evidence_bytes, dispatch_bytes = self.fixture.encoded()
        result = stop.validate_documents(permit_bytes, evidence_bytes, dispatch_bytes, self.fixture.actor, self.clock())
        self.permit_sha256, self.dispatch_sha256 = stop.sha256(permit_bytes), stop.sha256(dispatch_bytes)
        self.consumed = True
        return result

    def pidfd_open(self, pid):
        self.opened.append(pid)
        return self.original_lifetime

    def manager(self, original):
        self.manager_reads += 1
        value = copy.deepcopy(self.fixture.evidence["manager"])
        if self.manager_change:
            self.manager_change(self, value)
        return value

    def verify_policy(self, _policy):
        self.policy_reads += 1

    def process(self, original):
        self.process_reads += 1
        value = {"identity": copy.deepcopy(original), "state": "R" if self.process_reads == 1 else "S",
                 "cgroupPids": [original["pid"]], "children": []}
        if self.process_change:
            self.process_change(self, value)
        return value

    def pidfd_alive(self, fd):
        return fd["alive"]

    def send_term(self, fd):
        self.send_attempts += 1
        if self.send_change:
            self.send_change(self, fd)
        if not fd["alive"]:
            raise ProcessLookupError(errno.ESRCH, "controlled original lifetime exited")
        fd["signals"].append("SIGTERM")

    def close_pidfd(self, fd):
        if self.close_error:
            raise OSError(errno.EIO, "controlled close failure")
        self.closed.append(fd)


class ExactStopTests(unittest.TestCase):
    def test_wrong_original_executable_refuses_before_pidfd(self):
        for path in (stop.G + "/runtime/bun", "/opt/gjc-remote/releases/" + "a" * 64 + "/bun"):
            with self.subTest(path=path):
                system = FakeLinux()
                system.fixture.original["executable"]["path"] = path
                result = stop.run_admin(system)
                self.assertEqual((result["code"], result["signalAttempts"]), ("EXECUTABLE_MISMATCH", 0))
                self.assertEqual(system.opened, [])

    def test_live_collection_checks_staged_image_and_network_at_both_ends(self):
        original = Fixture().original
        bun = original["executable"]["path"]
        prefix = "/proc/42001"
        cgroup = "/sys/fs/cgroup" + original["cgroup"]
        files = {
            prefix + "/stat": b"42001 (bun) S " + b"0 " * 18 + b"123456",
            prefix + "/cgroup": ("0::" + original["cgroup"] + "\n").encode(),
            prefix + "/status": b"status",
            "/proc/sys/kernel/random/boot_id": original["bootId"].encode(),
            cgroup + "/cgroup.procs": b"42001\n",
            prefix + "/task/42001/children": b"",
        }
        entries = {cgroup: [], prefix + "/fd": ["3"], prefix + "/task": ["42001"]}
        collector = stop.Linux()
        collector.read = lambda path, limit: files[path]
        collector.entries = lambda path, limit: entries[path]
        collector.protected_open = lambda path: {bun: 7}[path]
        stable = (4, 100)
        for image, mode, first, last, refusal in (
                (bun, 0o555, stable, stable, None),
                (bun + ".other", 0o555, stable, stable, "EXECUTABLE_MISMATCH"),
                (bun, 0o755, stable, stable, "POLICY_MODE_MISMATCH"),
                (bun, 0o555, (5, 100), stable, "NETWORK_NAMESPACE_MISMATCH"),
                (bun, 0o555, stable, (5, 100), "NETWORK_NAMESPACE_MISMATCH"),
                (bun, 0o555, stable, (4, 999), "NETWORK_NAMESPACE_MISMATCH")):
            with self.subTest(image=image, mode=mode, first=first, last=last), mock.patch.object(stop, "os") as os, \
                    mock.patch.object(stop, "status_owner", return_value=original["owner"]):
                network = iter((first, last))
                def observed(path):
                    device, inode = next(network) if path == prefix + "/ns/net" else {
                        prefix + "/exe": (1, 30), prefix + "/ns/pid": (4, 101), prefix + "/ns/mnt": (4, 102),
                    }[path]
                    return types.SimpleNamespace(st_dev=device, st_ino=inode)
                os.stat.side_effect = observed
                os.readlink.side_effect = {prefix + "/exe": image, prefix + "/fd/3": "socket:[123456789]"}.__getitem__
                os.fstat.return_value = types.SimpleNamespace(st_dev=1, st_ino=30, st_mode=mode, st_size=3,
                                                              st_mtime_ns=1, st_ctime_ns=1)
                os.read.side_effect = [b"bun", b""]
                if refusal is None:
                    self.assertEqual(collector.process(original)["identity"], original)
                else:
                    with self.assertRaises(stop.Refusal) as raised:
                        collector.process(original)
                    self.assertEqual(raised.exception.code, refusal)

    def test_single_original_r_to_s_gets_one_pidfd_term_not_a_stop_claim(self):
        system = FakeLinux()
        result = stop.run_admin(system)
        self.assertEqual(result["outcome"], "delivered")
        self.assertEqual(result["signalAttempts"], 1)
        self.assertFalse(result["stoppedAccepted"])
        self.assertEqual(system.original_lifetime["signals"], ["SIGTERM"])
        self.assertEqual(system.replacement["signals"], [])
        self.assertEqual(system.opened, [42001])
        self.assertEqual(system.closed, [system.original_lifetime])
        self.assertEqual((system.manager_reads, system.policy_reads, system.process_reads), (2, 2, 2))
        self.assertEqual((result["storeWrites"], result["policyWrites"]), (0, 0))

    def test_pid_reuse_after_final_guard_cannot_signal_replacement_or_retry(self):
        system = FakeLinux()
        system.send_change = lambda _system, fd: fd.update(alive=False)
        result = stop.run_admin(system)
        self.assertEqual((result["outcome"], result["signalAttempts"], result["after"]), ("esrch", 1, "exited"))
        self.assertEqual(system.send_attempts, 1)
        self.assertEqual(system.original_lifetime["signals"], [])
        self.assertEqual(system.replacement["signals"], [])
        self.assertTrue(result["permitConsumed"])

    def test_replacement_before_final_guard_refuses_without_signal(self):
        system = FakeLinux()
        def replace(subject, value):
            if subject.process_reads == 2:
                subject.original_lifetime["alive"] = False
                value["identity"]["startTicks"] = "999999"
        system.process_change = replace
        result = stop.run_admin(system)
        self.assertEqual(result["signalAttempts"], 0)
        self.assertEqual(system.send_attempts, 0)
        self.assertEqual(system.replacement["signals"], [])
        self.assertEqual(result["before"], "matched")
        self.assertEqual(result["after"], "exited")

    def test_extra_child_extra_cgroup_member_zombie_or_owner_change_refuse(self):
        for mutate in (lambda value: value["children"].append(42003),
                       lambda value: value["cgroupPids"].append(42003),
                       lambda value: value.update(state="Z"),
                       lambda value: value["identity"]["owner"].update(uid=1004),
                       lambda value: value["identity"].update(startTicks="999999"),
                       lambda value: value["identity"].update(bootId="ffffffff-ffff-ffff-ffff-ffffffffffff"),
                       lambda value: value["identity"].update(invocationId="0" * 32),
                       lambda value: value["identity"]["executable"].update(inode="999"),
                       lambda value: value["identity"]["networkNamespace"].update(inode="999")):
            with self.subTest(mutation=mutate):
                system = FakeLinux()
                system.process_change = lambda _system, value: mutate(value)
                self.assertEqual(stop.run_admin(system)["signalAttempts"], 0)
                self.assertEqual(system.original_lifetime["signals"], [])

    def test_force_restart_policy_restart_job_or_changed_invocation_refuses(self):
        for key, value in (("Restart", "always"), ("RestartForceExitStatus", "SIGTERM"),
                           ("RestartPreventExitStatus", "1"), ("SuccessExitStatus", "1"),
                           ("Job", "1"), ("NRestarts", "1"), ("InvocationID", "0" * 32),
                           ("NeedDaemonReload", "yes"), ("ControlPID", "42003")):
            with self.subTest(key=key):
                system = FakeLinux()
                system.manager_change = lambda _system, view: view.update({key: value})
                self.assertEqual(stop.run_admin(system)["signalAttempts"], 0)

    def test_changed_physical_policy_has_no_dispatch(self):
        system = FakeLinux()
        def changed(_policy):
            raise stop.Refusal("PHYSICAL_POLICY_MISMATCH")
        system.verify_policy = changed
        self.assertEqual(stop.run_admin(system)["signalAttempts"], 0)
        self.assertEqual(system.send_attempts, 0)

    def test_policy_change_on_final_guard_preserves_before_but_sends_nothing(self):
        system = FakeLinux()
        def changed(_policy):
            system.policy_reads += 1
            if system.policy_reads == 2:
                raise stop.Refusal("PHYSICAL_POLICY_MISMATCH")
        system.verify_policy = changed
        result = stop.run_admin(system)
        self.assertEqual((result["before"], result["after"], result["signalAttempts"]), ("matched", "alive", 0))
        self.assertEqual(system.send_attempts, 0)

    def test_wrong_generation_missing_permit_or_unconsumed_or_replayed_actor_refuse(self):
        for mutate in (lambda fixture: fixture.original.update(serviceGeneration=2),
                       lambda fixture: fixture.permit.update(guest="other-guest"),
                       lambda fixture: fixture.permit.update(generationRoot="/tmp/untrusted"),
                       lambda fixture: fixture.dispatch.update(consumed=False),
                       lambda fixture: fixture.dispatch.update(attempt=2),
                       lambda fixture: fixture.actor.update(pid=42004),
                       lambda fixture: fixture.actor.update(startTicks="124000"),
                       lambda fixture: fixture.evidence.update(installerRetiredAtBootNs="110000000000"),
                       lambda fixture: fixture.evidence.update(statusCallerUid=0),
                       lambda fixture: fixture.evidence["runningStatus"].update(writes=1)):
            with self.subTest(mutation=mutate):
                fixture = Fixture()
                mutate(fixture)
                system = FakeLinux(fixture)
                self.assertEqual(stop.run_admin(system)["signalAttempts"], 0)
                self.assertEqual(system.opened, [])

    def test_expiry_between_guards_prevents_signal(self):
        system = FakeLinux()
        def expired(subject, _value):
            if subject.process_reads == 2:
                subject.fixture.now = 131_000_000_000
        system.process_change = expired
        self.assertEqual(stop.run_admin(system)["signalAttempts"], 0)

    def test_pidfd_unavailable_or_original_exit_is_not_a_numeric_fallback(self):
        for code in (errno.ENOSYS, errno.ESRCH, errno.EPERM):
            with self.subTest(code=code):
                system = FakeLinux()
                def unavailable(_pid):
                    raise OSError(code, "controlled pidfd refusal")
                system.pidfd_open = unavailable
                self.assertEqual(stop.run_admin(system)["signalAttempts"], 0)
                self.assertEqual(system.send_attempts, 0)

    def test_delivery_error_counts_one_attempt_without_retry_and_preserves_observations(self):
        system = FakeLinux()
        def failed(_subject, _fd):
            raise OSError(errno.EPERM, "private controlled diagnostic")
        system.send_change = failed
        result = stop.run_admin(system)
        self.assertEqual((result["outcome"], result["signalAttempts"]), ("failed", 1))
        self.assertEqual((result["before"], result["after"]), ("matched", "alive"))
        self.assertEqual(system.send_attempts, 1)
        self.assertNotIn(b"private controlled diagnostic", stop.canonical(result))

    def test_reader_timeout_is_no_dispatch_and_no_reader_cleanup_signal(self):
        system = FakeLinux()
        def timeout(_original):
            system.reader_retired = False
            raise stop.Refusal("MANAGER_READER_TIMEOUT")
        system.manager = timeout
        result = stop.run_admin(system)
        self.assertEqual(result["signalAttempts"], 0)
        self.assertFalse(result["managerReaderRetired"])
        self.assertTrue(result["pidfdClosed"])

    def test_close_uncertainty_never_hides_prior_signal(self):
        system = FakeLinux()
        system.close_error = True
        result = stop.run_admin(system)
        self.assertEqual((result["outcome"], result["signalAttempts"]), ("delivered", 1))
        self.assertFalse(result["pidfdClosed"])
        self.assertEqual(result["code"], "PIDFD_RETIREMENT_UNCONFIRMED")

    def test_strict_parser_rejects_duplicate_fraction_bom_controls_and_noncanonical_bytes(self):
        for data in (b'{"a":1,"a":1}', b'{"a":1.0}', b'\xef\xbb\xbf{}', b'{"a":"\\n"}', b'{ "a":1}', b'{}\n'):
            with self.subTest(data=data):
                with self.assertRaises(stop.Refusal):
                    stop.parse_document(data)

    def test_stat_comm_parentheses_and_r_s_do_not_enter_start_identity(self):
        for state in ("R", "S"):
            suffix = [state] + ["0"] * 18 + ["123456"]
            self.assertEqual(stop.proc_stat(("42001 (name ) with ( parens) " + " ".join(suffix)).encode()), (state, "123456"))

    def test_real_effective_saved_ids_capabilities_and_tracing_are_not_invented_defaults(self):
        data = ("Uid:\t1003\t1003\t1003\t1003\nGid:\t1003\t1003\t1003\t1003\nGroups:\t1003\nTracerPid:\t0\n" +
                "".join(key + ":\t0000000000000000\n" for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"))).encode()
        self.assertEqual(stop.status_owner(data), {"uid": 1003, "gid": 1003, "groups": [1003]})
        for changed in (data.replace(b"Uid:\t1003", b"Uid:\t0"), data.replace(b"TracerPid:\t0", b"TracerPid:\t2"),
                        data.replace(b"CapEff:\t0000000000000000", b"CapEff:\t0000000000000001"),
                        data.replace(b"CapAmb:\t0000000000000000\n", b"")):
            with self.subTest(data=changed):
                with self.assertRaises(stop.Refusal):
                    stop.status_owner(changed)

    def test_source_has_one_pidfd_signal_site_and_no_lifecycle_or_numeric_kill(self):
        tree = ast.parse(SOURCE.read_bytes())
        sites = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)]
        self.assertEqual(sum(node.func.attr == "pidfd_send_signal" for node in sites), 1)
        self.assertFalse(any(node.func.attr in ("kill", "killpg", "terminate", "send_signal") for node in sites))
        self.assertNotIn("SIGKILL", SOURCE.read_text())
        self.assertEqual(sum(node.func.attr == "Popen" for node in sites), 1)


if __name__ == "__main__":
    unittest.main()
