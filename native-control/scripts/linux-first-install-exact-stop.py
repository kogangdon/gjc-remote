"""G004 ADMIN source, not a checkout runner or a general stop interface.

Only the independently committed, protected copy at HELPER_PATH may run, as the
original daemon UID, under /usr/bin/python3 -I -S, with no arguments. The OS
provisioner issues PERMIT after installer retirement and owned/running evidence.
It atomically consumes that permit outside daemon control, binds DISPATCH to the
one released actor's own PID/start, and NEVER relaunches after any outcome. This
module neither issues/consumes permits nor selects a guest/user/privilege.

A delivered signal is NOT stopped acceptance. A separately admitted read-only
collector must supply the exit and >=30s no-replacement evidence to the private
JS verifier. No unit, store, policy, installation or permit file is modified.
"""

import errno
import hashlib
import json
import os
import re
import select
import selectors
import signal
import stat
import subprocess
import sys
import time

G = "/opt/gjc-first-install/g003-first-install-v1"
HELPER_PATH = G + "/controller/native-control/scripts/linux-first-install-exact-stop.py"
EVIDENCE_ROOT = "/etc/gjc-first-install/g003-first-install-v1"
PERMIT_PATH = EVIDENCE_ROOT + "/exact-stop.json"
ORIGINAL_PATH = EVIDENCE_ROOT + "/exact-stop-original.json"
DISPATCH_PATH = EVIDENCE_ROOT + "/exact-stop-dispatch.json"
BUN_PATH = G + "/controller/runtime/bin/bun"
GUEST = "gjc-issue240-first-install"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
DOCUMENT_BYTES = 1024 * 1024
MAX_AGE_NS = 30_000_000_000
MANAGER_TIMEOUT_NS = 2_000_000_000
MANAGER_BYTES = 16 * 1024
HASH = re.compile(r"[0-9a-f]{64}\Z")
DECIMAL = re.compile(r"(?:0|[1-9][0-9]{0,19})\Z")
SERVICE_KEY = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?-[0-9a-f]{64}\Z")
BOOT = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
MANAGER_KEYS = (
    "LoadState", "UnitFileState", "Type", "User", "UID", "ActiveState",
    "SubState", "InvocationID", "MainPID", "ControlPID", "ControlGroup",
    "Restart", "RestartUSec", "RestartForceExitStatus", "RestartPreventExitStatus",
    "SuccessExitStatus", "NeedDaemonReload", "Job", "NRestarts", "Result",
    "ExecMainCode", "ExecMainStatus", "FragmentPath", "DropInPaths",
    "KillSignal", "KillMode", "TimeoutStopUSec",
)
FINAL_STATE = {
    "schemaVersion": 1, "kind": "linux-service-state", "phase": "final",
    "loaded": True, "masked": False, "unitFileState": "enabled",
    "restartPolicy": "on-failure", "inboundActivatorCount": 0,
    "hasStartBlockingCondition": False, "activation": "enabled",
}
STATUS_KEYS = (
    "schemaVersion", "kind", "component", "serviceKey", "platform", "architecture",
    "serviceGeneration", "manifestFingerprint", "resourceProof", "transactionFingerprint",
    "ownership", "service", "activation", "tree", "startupEvidence",
    "connectivityObservation", "providerHealth", "workspaceHealth",
    "supervisorProvenance", "recovery", "observedAtMs", "statusFingerprint",
)
MANIFEST_KEYS = (
    "schemaVersion", "kind", "serviceKey", "component", "platform", "architecture",
    "serviceGeneration", "applicationManifestFingerprint", "shawlManifestFingerprint",
    "predecessorManifestFingerprint", "configuration", "configurationFingerprint",
    "roles", "rolesFingerprint", "resourceProof", "platformState", "manifestFingerprint",
)
RESOURCE_KEYS = (
    "schemaVersion", "kind", "serviceKey", "component", "platform", "architecture",
    "operation", "serviceGeneration", "applicationManifestFingerprint", "shawlManifestFingerprint",
    "configurationFingerprint", "rolesFingerprint", "transactionId", "transactionNonce",
    "predecessorResourceProof", "platformResourceFingerprint", "platformState", "resourceProof",
)


class Refusal(Exception):
    def __init__(self, code):
        self.code = code


def require(condition, code="EVIDENCE_INVALID"):
    if not condition:
        raise Refusal(code)


def exact(value, keys):
    require(type(value) is dict and set(value) == set(keys))
    return value


def uint(value, minimum=0, maximum=0x7fffffff):
    require(type(value) is int and minimum <= value <= maximum)
    return value


def decimal(value):
    require(type(value) is str and DECIMAL.fullmatch(value) is not None)
    return int(value)


def digest(value):
    require(type(value) is str and HASH.fullmatch(value) is not None)
    return value


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(value, field):
    digest(value[field])
    require(sha256(canonical({k: v for k, v in value.items() if k != field})) == value[field])


def parse_document(data):
    require(type(data) is bytes and 1 <= len(data) <= DOCUMENT_BYTES)

    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result)
            result[key] = value
        return result

    def invalid(_value):
        raise Refusal("EVIDENCE_INVALID")

    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=pairs,
                           parse_float=invalid, parse_constant=invalid)
        nodes = [0]

        def inspect(item, depth=0):
            nodes[0] += 1
            require(depth <= 32 and nodes[0] <= 10_000)
            if type(item) is str:
                require(all(not (ord(c) < 32 or 127 <= ord(c) <= 159 or
                                 0xd800 <= ord(c) <= 0xdfff or ord(c) in (0x2028, 0x2029)) for c in item))
            elif type(item) is int:
                require(abs(item) <= 9007199254740991)
            elif type(item) is list:
                for child in item:
                    inspect(child, depth + 1)
            elif type(item) is dict:
                for key, child in item.items():
                    inspect(key, depth + 1)
                    inspect(child, depth + 1)
            else:
                require(item is None or type(item) is bool)

        inspect(value)
        require(canonical(value) == data)
        return value
    except (ValueError, UnicodeError, RecursionError, OverflowError):
        raise Refusal("EVIDENCE_INVALID") from None


def file_fact(value, policy=False):
    exact(value, ("path", "device", "inode", "sha256") + (("uid", "mode", "accessAcl") if policy else ()))
    require(type(value["path"]) is str and value["path"].startswith("/"))
    require(all(part not in ("", ".", "..") for part in value["path"].split("/")[1:]))
    decimal(value["device"])
    require(decimal(value["inode"]) > 0)
    digest(value["sha256"])
    if policy:
        require(type(value["uid"]) is int and value["uid"] == 0 and
                type(value["mode"]) is int and value["mode"] == 0o644 and value["accessAcl"] is None)


def namespace(value):
    exact(value, ("device", "inode"))
    decimal(value["device"])
    require(decimal(value["inode"]) > 0)


def owner(value):
    exact(value, ("uid", "gid", "groups"))
    uint(value["uid"], 1, 0xfffffffe)
    uint(value["gid"], 1, 0xfffffffe)
    require(type(value["groups"]) is list and len(value["groups"]) <= 256)
    for group in value["groups"]:
        uint(group, 0, 0xfffffffe)
    require(value["groups"] == sorted(set(value["groups"])))


def original_identity(value):
    exact(value, ("serviceKey", "serviceGeneration", "manifestFingerprint", "resourceProof",
                  "applicationManifestFingerprint", "bootId", "invocationId", "pid", "startTicks",
                  "owner", "executable", "cgroup", "networkNamespace", "pidNamespace", "mountNamespace", "trialSocketInode"))
    require(type(value["serviceKey"]) is str and SERVICE_KEY.fullmatch(value["serviceKey"]) is not None)
    require(type(value["serviceGeneration"]) is int and value["serviceGeneration"] == 1)
    for key in ("manifestFingerprint", "resourceProof", "applicationManifestFingerprint"):
        digest(value[key])
    require(type(value["bootId"]) is str and BOOT.fullmatch(value["bootId"]) is not None)
    require(type(value["invocationId"]) is str and re.fullmatch(r"[0-9a-f]{32}", value["invocationId"]) is not None)
    uint(value["pid"], 1)
    require(decimal(value["startTicks"]) > 0)
    require(decimal(value["trialSocketInode"]) > 0)
    owner(value["owner"])
    file_fact(value["executable"])
    require(value["executable"]["path"] == BUN_PATH, "EXECUTABLE_MISMATCH")
    for key in ("networkNamespace", "pidNamespace", "mountNamespace"):
        namespace(value[key])
    require(value["cgroup"] == "/system.slice/gjc-remote-daemon@" + value["serviceKey"] + ".service")
    return value


def expected_manager(original):
    unit = "gjc-remote-daemon@" + original["serviceKey"] + ".service"
    return {
        "LoadState": "loaded", "UnitFileState": "enabled", "Type": "simple",
        "User": "gjc-daemon", "UID": str(original["owner"]["uid"]), "ActiveState": "active",
        "SubState": "running", "InvocationID": original["invocationId"], "MainPID": str(original["pid"]),
        "ControlPID": "0", "ControlGroup": original["cgroup"], "Restart": "on-failure",
        "RestartUSec": "10s", "RestartForceExitStatus": "", "RestartPreventExitStatus": "",
        "SuccessExitStatus": "", "NeedDaemonReload": "no", "Job": "", "NRestarts": "0",
        "Result": "success", "ExecMainCode": "0", "ExecMainStatus": "0",
        "FragmentPath": "/etc/systemd/system/gjc-remote-daemon@.service",
        "DropInPaths": "/etc/systemd/system/" + unit + ".d/50-gjc-release.conf",
        "KillSignal": "15", "KillMode": "control-group", "TimeoutStopUSec": "35s",
    }


def policy_directories(original):
    return sorted(("/", "/etc", "/etc/systemd", "/etc/systemd/system",
                   "/etc/systemd/system/gjc-remote-daemon@" + original["serviceKey"] + ".service.d",
                   "/etc/systemd/system/multi-user.target.wants"))


def validate_documents(permit_bytes, evidence_bytes, dispatch_bytes, actor, now):
    permit = parse_document(permit_bytes)
    exact(permit, ("schema", "guest", "generationRoot", "commitmentSha256", "helperSha256",
                   "originalEvidenceSha256", "issuedAtBootNs", "expiresAtBootNs", "original"))
    require(permit["schema"] == "exact-stop/v1" and permit["guest"] == GUEST and permit["generationRoot"] == G)
    for key in ("commitmentSha256", "helperSha256", "originalEvidenceSha256"):
        digest(permit[key])
    original = original_identity(permit["original"])
    issued, expires = decimal(permit["issuedAtBootNs"]), decimal(permit["expiresAtBootNs"])
    require(0 < expires - issued <= MAX_AGE_NS and issued <= now <= expires, "PERMIT_EXPIRED")
    require(sha256(evidence_bytes) == permit["originalEvidenceSha256"])
    evidence = parse_document(evidence_bytes)
    exact(evidence, ("schema", "commitmentSha256", "collectorSha256", "observedAtBootNs",
                     "installerRetiredAtBootNs", "installerRetirementSha256", "original", "runningStatus",
                     "statusExitCode", "statusCallerUid", "manifest", "resource", "policy", "manager"))
    require(evidence["schema"] == "exact-stop-original/v1" and evidence["original"] == original and
            evidence["commitmentSha256"] == permit["commitmentSha256"])
    digest(evidence["collectorSha256"])
    digest(evidence["installerRetirementSha256"])
    require(decimal(evidence["installerRetiredAtBootNs"]) < decimal(evidence["observedAtBootNs"]) <= issued)
    require(0 <= now - decimal(evidence["observedAtBootNs"]) <= MAX_AGE_NS, "STALE_ORIGINAL_EVIDENCE")
    manifest, resource = evidence["manifest"], evidence["resource"]
    exact(manifest, MANIFEST_KEYS)
    exact(resource, RESOURCE_KEYS)
    fingerprint(manifest, "manifestFingerprint")
    fingerprint(resource, "resourceProof")
    for record in (manifest, resource):
        require(type(record["schemaVersion"]) is int and record["schemaVersion"] == 1 and
                type(record["serviceGeneration"]) is int and record["component"] == "daemon" and
                record["platform"] == "linux" and record["architecture"] == "x64" and
                record["shawlManifestFingerprint"] is None and canonical(record["platformState"]) == canonical(FINAL_STATE))
        for key in ("serviceKey", "serviceGeneration", "resourceProof", "applicationManifestFingerprint"):
            require(record[key] == original[key])
    require(manifest["kind"] == "service-manifest" and manifest["predecessorManifestFingerprint"] is None and
            manifest["manifestFingerprint"] == original["manifestFingerprint"])
    require(resource["kind"] == "service-resource-proof" and resource["operation"] == "install" and
            resource["predecessorResourceProof"] is None)
    digest(resource["platformResourceFingerprint"])
    require(type(resource["transactionId"]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", resource["transactionId"]) is not None and
            type(resource["transactionNonce"]) is str and re.fullmatch(r"[0-9a-f]{32}", resource["transactionNonce"]) is not None)
    configuration = exact(manifest["configuration"], ("runtimePath", "workingDirectory", "homeDirectory", "logDirectory"))
    for path in configuration.values():
        require(type(path) is str and path.startswith("/") and len(path.encode("utf-8")) <= 4096 and
                all(part not in ("", ".", "..") for part in path.split("/")[1:]))
    require(configuration["runtimePath"] == original["executable"]["path"])
    require(manifest["configurationFingerprint"] == resource["configurationFingerprint"] == sha256(canonical(manifest["configuration"])))
    require(manifest["rolesFingerprint"] == resource["rolesFingerprint"] == sha256(canonical(manifest["roles"])))
    roles = exact(manifest["roles"], ("system", "management", "recovery", "bot", "daemon"))
    role_uids = []
    for role, principal in roles.items():
        exact(principal, ("kind", "value"))
        require(principal["kind"] == "uid" and type(principal["value"]) is str and
                re.fullmatch(r"uid:(?:0|[1-9][0-9]{0,9})", principal["value"]) is not None)
        role_uids.append(uint(int(principal["value"][4:]), 0, 0xfffffffe))
    require(len(set(role_uids)) == 5 and roles["system"]["value"] == "uid:0" and
            roles["daemon"]["value"] == "uid:" + str(original["owner"]["uid"]))
    require(type(evidence["statusExitCode"]) is int and evidence["statusExitCode"] == 0 and
            type(evidence["statusCallerUid"]) is int and evidence["statusCallerUid"] == int(roles["management"]["value"][4:]) != 0)
    status = exact(evidence["runningStatus"], ("status", "operation", "writes", "receipt"))
    require(status["status"] == "ok" and status["operation"] == "status" and type(status["writes"]) is int and status["writes"] == 0)
    receipt = exact(status["receipt"], STATUS_KEYS)
    fingerprint(receipt, "statusFingerprint")
    for key in ("serviceKey", "serviceGeneration", "manifestFingerprint", "resourceProof"):
        require(receipt[key] == original[key])
    uint(receipt["observedAtMs"], 0, 9007199254740991)
    require(type(receipt["schemaVersion"]) is int and receipt["schemaVersion"] == 1 and
            type(receipt["serviceGeneration"]) is int and receipt["kind"] == "service-status" and
            receipt["component"] == "daemon" and receipt["platform"] == "linux" and receipt["architecture"] == "x64" and
            receipt["ownership"] == "owned" and receipt["service"] == "running" and receipt["activation"] == "enabled" and
            receipt["recovery"] == "clean" and receipt["transactionFingerprint"] is None and receipt["tree"] == "unknown" and
            receipt["providerHealth"] == "unknown" and receipt["workspaceHealth"] == "unknown" and
            receipt["supervisorProvenance"] == "not-applicable" and
            receipt["startupEvidence"] in ("none", "historical-current-epoch", "invalidated", "unavailable") and
            receipt["connectivityObservation"] in ("startup-only", "unknown"))
    policy = exact(evidence["policy"], ("template", "dropIn", "enablement", "directories"))
    for key in ("template", "dropIn"):
        file_fact(policy[key], policy=True)
    link = exact(policy["enablement"], ("path", "device", "inode", "target", "uid", "mode"))
    namespace({"device": link["device"], "inode": link["inode"]})
    require(type(link["uid"]) is int and link["uid"] == 0 and type(link["mode"]) is int and link["mode"] == 0o777)
    require(type(policy["directories"]) is list and len(policy["directories"]) == len(policy_directories(original)))
    for directory in policy["directories"]:
        exact(directory, ("path", "device", "inode", "uid", "mode", "accessAcl", "defaultAcl"))
        namespace({"device": directory["device"], "inode": directory["inode"]})
        require(type(directory["uid"]) is int and directory["uid"] == 0 and type(directory["mode"]) is int and
                directory["mode"] == 0o755 and directory["accessAcl"] is None and directory["defaultAcl"] is None)
    require([item["path"] for item in policy["directories"]] == policy_directories(original))
    manager = expected_manager(original)
    require(policy["template"]["path"] == manager["FragmentPath"] and policy["dropIn"]["path"] == manager["DropInPaths"])
    require(link["path"] == "/etc/systemd/system/multi-user.target.wants/gjc-remote-daemon@" + original["serviceKey"] + ".service" and
            link["target"] == policy["template"]["path"])
    require(evidence["manager"] == manager, "MANAGER_POLICY_MISMATCH")
    dispatch = parse_document(dispatch_bytes)
    exact(dispatch, ("schema", "commitmentSha256", "permitSha256", "consumed", "attempt", "consumedAtBootNs", "actor"))
    require(dispatch["schema"] == "exact-stop-dispatch/v1" and dispatch["consumed"] is True and
            type(dispatch["attempt"]) is int and dispatch["attempt"] == 1 and
            dispatch["permitSha256"] == sha256(permit_bytes) and dispatch["commitmentSha256"] == permit["commitmentSha256"])
    require(issued <= decimal(dispatch["consumedAtBootNs"]) <= now <= expires)
    exact(dispatch["actor"], ("bootId", "pid", "startTicks", "owner"))
    require(dispatch["actor"] == actor and actor["bootId"] == original["bootId"] and
            actor["owner"] == original["owner"] and actor["pid"] != original["pid"], "DISPATCH_ACTOR_MISMATCH")
    return permit, evidence, dispatch


def proc_stat(data):
    # comm may itself contain ')' and whitespace. Fields after its LAST ') '
    # begin with state (field 3); starttime is field 22.
    text = data.decode("utf-8", "strict")
    end = text.rfind(") ")
    require(end >= 0 and re.match(r"[1-9][0-9]* \(", text) is not None)
    fields = text[end + 2:].split()
    require(len(fields) >= 20)
    require(decimal(fields[19]) > 0)
    return fields[0], fields[19]


def status_owner(data):
    fields = {}
    for line in data.decode("ascii", "strict").splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            require(key not in fields)
            fields[key] = value.strip()
    for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        require(re.fullmatch(r"[0-9a-fA-F]{16}", fields.get(key, "")) is not None and int(fields[key], 16) == 0, "CREDENTIAL_MISMATCH")
    require(fields.get("TracerPid") == "0", "CREDENTIAL_MISMATCH")
    uids = [int(item) for item in fields["Uid"].split()]
    gids = [int(item) for item in fields["Gid"].split()]
    require(len(uids) == len(gids) == 4 and len(set(uids)) == len(set(gids)) == 1, "CREDENTIAL_MISMATCH")
    value = {"uid": uids[0], "gid": gids[0], "groups": sorted(set(int(item) for item in fields["Groups"].split()))}
    owner(value)
    return value


class Linux:
    def __init__(self):
        self.reader_retired = True
        self.permit_sha256 = None
        self.dispatch_sha256 = None
        self.consumed = False

    def clock(self):
        require(hasattr(time, "clock_gettime_ns") and hasattr(time, "CLOCK_BOOTTIME"), "BOOT_CLOCK_UNAVAILABLE")
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME)

    def read(self, path, limit):
        with open(path, "rb", buffering=0) as handle:
            data = handle.read(limit + 1)
        require(len(data) <= limit, "OBSERVATION_LIMIT")
        return data

    def entries(self, path, limit):
        names = []
        with os.scandir(path) as entries:
            for entry in entries:
                require(len(names) < limit, "OBSERVATION_LIMIT")
                names.append(entry.name)
        return names

    def no_acl(self, fd):
        for name in ("system.posix_acl_access", "system.posix_acl_default"):
            try:
                os.getxattr(fd, name)
            except OSError as error:
                require(error.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP), "ACL_UNAVAILABLE")
            else:
                raise Refusal("NONROOT_POLICY_ACL")

    def protected_open(self, path, directory=False):
        require(path == "/" or path.startswith("/") and all(part not in ("", ".", "..") for part in path.split("/")[1:]))
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            parts = [] if path == "/" else path.split("/")[1:]
            for index, part in enumerate(parts):
                parent = os.fstat(fd)
                require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0 and parent.st_mode & 0o022 == 0, "UNSAFE_PARENT")
                self.no_acl(fd)
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
                if index < len(parts) - 1 or directory:
                    flags |= os.O_DIRECTORY
                child = os.open(part, flags, dir_fd=fd)
                os.close(fd)
                fd = child
            leaf = os.fstat(fd)
            require((stat.S_ISDIR(leaf.st_mode) if directory else stat.S_ISREG(leaf.st_mode) and leaf.st_nlink == 1) and
                    leaf.st_uid == 0 and leaf.st_mode & 0o022 == 0,
                    "UNSAFE_INSTALLED_FILE")
            self.no_acl(fd)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def protected_bytes(self, path, limit=DOCUMENT_BYTES, fact=None, mode=None, digest_only=False):
        fd = self.protected_open(path)
        try:
            before = os.fstat(fd)
            if mode is not None:
                require(stat.S_IMODE(before.st_mode) == mode, "POLICY_MODE_MISMATCH")
            require(before.st_size <= limit, "OBSERVATION_LIMIT")
            chunks = []
            checksum = hashlib.sha256()
            count = 0
            while True:
                chunk = os.read(fd, min(65536, limit + 1 - count))
                if not chunk:
                    break
                count += len(chunk)
                require(count <= limit, "OBSERVATION_LIMIT")
                checksum.update(chunk)
                if not digest_only:
                    chunks.append(chunk)
            after = os.fstat(fd)
            require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                    (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), "INSTALLED_FILE_CHANGED")
            if fact is not None:
                observed = {"path": path, "device": str(after.st_dev), "inode": str(after.st_ino), "sha256": checksum.hexdigest()}
                if "uid" in fact:
                    observed.update(uid=after.st_uid, mode=stat.S_IMODE(after.st_mode), accessAcl=None)
                require(fact == observed,
                        "PHYSICAL_POLICY_MISMATCH")
            return checksum.hexdigest() if digest_only else b"".join(chunks)
        finally:
            os.close(fd)

    def ns(self, path):
        value = os.stat(path)
        return {"device": str(value.st_dev), "inode": str(value.st_ino)}

    def actor(self):
        _, start = proc_stat(self.read("/proc/self/stat", 8192))
        return {"bootId": self.read("/proc/sys/kernel/random/boot_id", 64).decode("ascii").strip(),
                "pid": os.getpid(), "startTicks": start, "owner": status_owner(self.read("/proc/self/status", 16384))}

    def admit(self):
        require(sys.platform == "linux" and os.uname().machine == "x86_64", "WRONG_PLATFORM")
        require(sys.flags.isolated == 1 and sys.flags.no_site == 1 and len(sys.argv) == 1 and
                os.path.abspath(__file__) == HELPER_PATH and os.getcwd() == "/" and dict(os.environ) == ENV, "UNTRUSTED_LAUNCH")
        require(os.getresuid()[0] != 0 and len(set(os.getresuid())) == len(set(os.getresgid())) == 1, "CREDENTIAL_MISMATCH")
        require(os.readlink("/proc/self/fd/0") == "/dev/null" and
                all(stat.S_ISFIFO(os.fstat(fd).st_mode) for fd in (1, 2)), "UNTRUSTED_DESCRIPTORS")
        for name in self.entries("/proc/self/fd", 16):
            if name.isdigit() and int(name) > 2:
                try:
                    os.fstat(int(name))
                except OSError as error:
                    require(error.errno == errno.EBADF, "UNTRUSTED_DESCRIPTORS")
                else:
                    raise Refusal("UNTRUSTED_DESCRIPTORS")
        permit_bytes = self.protected_bytes(PERMIT_PATH, mode=0o644)
        evidence_bytes = self.protected_bytes(ORIGINAL_PATH, mode=0o644)
        dispatch_bytes = self.protected_bytes(DISPATCH_PATH, mode=0o644)
        permit, evidence, dispatch = validate_documents(permit_bytes, evidence_bytes, dispatch_bytes, self.actor(), self.clock())
        self.permit_sha256, self.dispatch_sha256 = sha256(permit_bytes), sha256(dispatch_bytes)
        self.consumed = True
        require(sha256(self.protected_bytes(HELPER_PATH)) == permit["helperSha256"], "HELPER_CHANGED")
        require(self.ns("/proc/self/ns/pid") == permit["original"]["pidNamespace"], "PID_NAMESPACE_MISMATCH")
        return permit, evidence, dispatch

    def manager(self, original):
        # Read-only private ADMIN guard; this does not change status H. Timeout
        # refuses, closes pipes and reports uncertain reader retirement; it NEVER
        # signals the reader, retries it, or substitutes a manager stop operation.
        self.protected_bytes("/usr/bin/systemctl", limit=32 * 1024 * 1024, mode=0o755, digest_only=True)
        child = subprocess.Popen(
            ["/usr/bin/systemctl", "show", "gjc-remote-daemon@" + original["serviceKey"] + ".service",
             "--all", "--no-pager", "--property=" + ",".join(MANAGER_KEYS)],
            cwd="/", env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, close_fds=True,
        )
        self.reader_retired = False
        selector = selectors.DefaultSelector()
        output = bytearray()
        output_count = 0
        stderr_seen = False
        deadline = self.clock() + MANAGER_TIMEOUT_NS
        try:
            for stream in (child.stdout, child.stderr):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ)
            while selector.get_map() or child.poll() is None:
                remaining = deadline - self.clock()
                require(remaining > 0, "MANAGER_READER_TIMEOUT")
                for key, _events in selector.select(min(remaining / 1_000_000_000, 0.02)):
                    chunk = os.read(key.fd, 4096)
                    output_count += len(chunk)
                    require(output_count <= MANAGER_BYTES, "MANAGER_READER_LIMIT")
                    if not chunk:
                        selector.unregister(key.fileobj)
                    elif key.fileobj is child.stderr:
                        stderr_seen = True
                    else:
                        output.extend(chunk)
            require(child.returncode == 0 and not stderr_seen, "MANAGER_READER_FAILED")
            text = bytes(output).decode("utf-8", "strict")
            require(text.endswith("\n"), "MANAGER_OUTPUT_INVALID")
            values = {}
            for line in text[:-1].split("\n"):
                key, separator, value = line.partition("=")
                require(separator == "=" and key in MANAGER_KEYS and key not in values and
                        all(32 <= ord(c) < 127 for c in value), "MANAGER_OUTPUT_INVALID")
                values[key] = value
            require(set(values) == set(MANAGER_KEYS), "MANAGER_OUTPUT_INVALID")
            return values
        finally:
            selector.close()
            child.stdout.close()
            child.stderr.close()
            self.reader_retired = child.poll() is not None

    def verify_policy(self, policy):
        for directory in policy["directories"]:
            fd = self.protected_open(directory["path"], directory=True)
            try:
                value = os.fstat(fd)
                require(directory == {"path": directory["path"], "device": str(value.st_dev), "inode": str(value.st_ino),
                                      "uid": value.st_uid, "mode": stat.S_IMODE(value.st_mode), "accessAcl": None, "defaultAcl": None},
                        "PHYSICAL_POLICY_MISMATCH")
            finally:
                os.close(fd)
        for key in ("template", "dropIn"):
            self.protected_bytes(policy[key]["path"], fact=policy[key], mode=0o644)
        link = policy["enablement"]
        parent_path, name = link["path"].rsplit("/", 1)
        # Opening an impossible sentinel with the regular protected opener is
        # inappropriate for a link. Retain its no-follow parent chain instead.
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for part in parent_path.split("/")[1:]:
                value = os.fstat(fd)
                require(value.st_uid == 0 and value.st_mode & 0o022 == 0, "UNSAFE_PARENT")
                self.no_acl(fd)
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd)
                fd = child
            value = os.fstat(fd)
            require(value.st_uid == 0 and value.st_mode & 0o022 == 0, "UNSAFE_PARENT")
            self.no_acl(fd)
            before = os.stat(name, dir_fd=fd, follow_symlinks=False)
            target = os.readlink(name, dir_fd=fd)
            after = os.stat(name, dir_fd=fd, follow_symlinks=False)
            require(stat.S_ISLNK(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1 and
                    (before.st_dev, before.st_ino, before.st_ctime_ns) == (after.st_dev, after.st_ino, after.st_ctime_ns) and
                    str(after.st_dev) == link["device"] and str(after.st_ino) == link["inode"] and target == link["target"],
                    "PHYSICAL_POLICY_MISMATCH")
        finally:
            os.close(fd)

    def process(self, original):
        prefix = "/proc/" + str(original["pid"])
        state, start = proc_stat(self.read(prefix + "/stat", 8192))
        network = self.ns(prefix + "/ns/net")
        require(network == original["networkNamespace"], "NETWORK_NAMESPACE_MISMATCH")
        executable = original["executable"]
        require(os.readlink(prefix + "/exe") == BUN_PATH, "EXECUTABLE_MISMATCH")
        self.protected_bytes(BUN_PATH, limit=256 * 1024 * 1024, fact=executable, mode=0o555, digest_only=True)
        image = os.stat(prefix + "/exe")
        require(str(image.st_dev) == executable["device"] and str(image.st_ino) == executable["inode"], "EXECUTABLE_MISMATCH")
        identity = dict(original)
        identity.update({"startTicks": start, "owner": status_owner(self.read(prefix + "/status", 16384)),
                         "bootId": self.read("/proc/sys/kernel/random/boot_id", 64).decode("ascii").strip(),
                         "networkNamespace": network, "pidNamespace": self.ns(prefix + "/ns/pid"),
                         "mountNamespace": self.ns(prefix + "/ns/mnt")})
        require(self.read(prefix + "/cgroup", 4096) == ("0::" + original["cgroup"] + "\n").encode("ascii"), "CGROUP_MISMATCH")
        cgroup = "/sys/fs/cgroup" + original["cgroup"]
        entries = self.entries(cgroup, 256)
        require(all(not os.path.isdir(cgroup + "/" + name) for name in entries), "CGROUP_SUBTREE")
        members = [int(item) for item in self.read(cgroup + "/cgroup.procs", 4096).split()]
        descriptors = self.entries(prefix + "/fd", 4096)
        require(sum(os.readlink(prefix + "/fd/" + name) == "socket:[" + original["trialSocketInode"] + "]"
                    for name in descriptors) == 1, "ORIGINAL_SOCKET_CHANGED")
        tasks = self.entries(prefix + "/task", 4096)
        require(len(tasks) >= 1 and all(re.fullmatch(r"[1-9][0-9]*", tid) is not None for tid in tasks), "TASK_LIMIT")
        children = []
        for tid in tasks:
            children.extend(int(item) for item in self.read(prefix + "/task/" + tid + "/children", 4096).split())
        require(self.ns(prefix + "/ns/net") == network, "NETWORK_NAMESPACE_MISMATCH")
        final_state, final_start = proc_stat(self.read(prefix + "/stat", 8192))
        require(start == final_start, "PROCESS_REPLACED")
        require(state in ("R", "S") and final_state in ("R", "S"), "PROCESS_NOT_LIVE")
        return {"identity": identity, "state": final_state, "cgroupPids": members, "children": children}

    def pidfd_open(self, pid):
        require(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"), "PIDFD_UNAVAILABLE")
        return os.pidfd_open(pid, 0)

    def pidfd_alive(self, fd):
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        return not poller.poll(0)

    def send_term(self, fd):
        signal.pidfd_send_signal(fd, signal.SIGTERM, None, 0)

    def close_pidfd(self, fd):
        os.close(fd)


def guard(system, permit, evidence, fd):
    original = permit["original"]
    require(system.clock() <= decimal(permit["expiresAtBootNs"]), "PERMIT_EXPIRED")
    require(system.manager(original) == evidence["manager"], "MANAGER_POLICY_MISMATCH")
    system.verify_policy(evidence["policy"])
    observed = system.process(original)
    require(observed["identity"] == original and observed["state"] in ("R", "S"), "PROCESS_REPLACED")
    require(observed["cgroupPids"] == [original["pid"]] and observed["children"] == [], "NOT_SINGLE_PROCESS")
    require(system.pidfd_alive(fd), "ORIGINAL_EXITED")
    require(system.clock() <= decimal(permit["expiresAtBootNs"]), "PERMIT_EXPIRED")
    require(system.clock() - decimal(evidence["observedAtBootNs"]) <= MAX_AGE_NS, "STALE_ORIGINAL_EVIDENCE")


def run_admin(system):
    # Private orchestration seam for deterministic OFFLINE doubles. CLI target
    # authority is solely Linux.admit()'s three fixed root-controlled documents.
    # permitConsumed=False means unverified, NEVER permission to reissue/retry.
    result = {
        "schema": "exact-stop-admin/v1", "scope": "ADMIN", "outcome": "blocked", "code": "EVIDENCE_UNAVAILABLE",
        "permitSha256": None, "dispatchSha256": None, "permitConsumed": False, "signalAttempts": 0,
        "dispatchAtBootNs": None, "completedAtBootNs": None, "before": "unavailable", "after": "unavailable",
        "pidfdClosed": True, "managerReaderRetired": True, "storeWrites": 0, "policyWrites": 0,
        "stoppedAccepted": False,
    }
    fd = None
    try:
        permit, evidence, _dispatch = system.admit()
        fd = system.pidfd_open(permit["original"]["pid"])
        result["pidfdClosed"] = False
        guard(system, permit, evidence, fd)
        result["before"] = "matched"
        # A second full physical/process/manager guard after pidfd acquisition;
        # neither scheduler R<->S nor a late numeric PID reuse retargets the fd.
        guard(system, permit, evidence, fd)
        result["dispatchAtBootNs"] = str(system.clock())
        require(int(result["dispatchAtBootNs"]) <= decimal(permit["expiresAtBootNs"]), "PERMIT_EXPIRED")
        result["signalAttempts"] = 1
        try:
            system.send_term(fd)
            result.update(outcome="delivered", code="ORIGINAL_SIGTERM_DELIVERED")
        except ProcessLookupError:
            result.update(outcome="esrch", code="ORIGINAL_EXITED_AT_SEND")
        except OSError:
            result.update(outcome="failed", code="SIGNAL_DELIVERY_UNCONFIRMED")
    except Refusal as error:
        result["code"] = error.code
    except (OSError, ValueError, KeyError, TypeError, UnicodeError):
        pass
    finally:
        if fd is not None:
            try:
                result["after"] = "alive" if system.pidfd_alive(fd) else "exited"
            except (OSError, Refusal):
                pass
            try:
                system.close_pidfd(fd)
                result["pidfdClosed"] = True
            except OSError:
                result["code"] = "PIDFD_RETIREMENT_UNCONFIRMED"
        result["permitSha256"] = system.permit_sha256
        result["dispatchSha256"] = system.dispatch_sha256
        result["permitConsumed"] = system.consumed
        result["managerReaderRetired"] = system.reader_retired
        try:
            result["completedAtBootNs"] = str(system.clock())
        except (OSError, Refusal):
            pass
    return result


def main():
    result = run_admin(Linux())
    try:
        sys.stdout.buffer.write(canonical(result) + b"\n")
        sys.stdout.buffer.flush()
    except OSError:
        return 3  # Delivery/receipt loss never authorizes another invocation.
    return 0 if result["outcome"] == "delivered" and result["pidfdClosed"] and result["managerReaderRetired"] else 1


if __name__ == "__main__":
    sys.exit(main())
