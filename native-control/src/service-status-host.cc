// Private Linux H. Standalone, single-threaded; no JS, libuv or addon ABI.
// Source/fixture packet only: integration and kernel qualification are separate.
#ifndef __linux__
#error The private status host requires Linux
#endif
#if !defined(__x86_64__) && !defined(__aarch64__)
#error The private status host requires a qualified x64 or arm64 profile
#endif
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "service-status-wire.h"
#include <cerrno>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <elf.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/if_alg.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <map>
#include <memory>
#include <poll.h>
#include <signal.h>
#include <string>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <utility>

namespace {
namespace wire = gjc_status_wire;
using wire::Bytes;
using wire::Require;
constexpr uint64_t kSecond = 1000000000;
constexpr size_t kOutputLimit = 64 * 1024;
constexpr off_t kExecutableLimit = 128 * 1024 * 1024;
constexpr size_t kChildrenLimit = 4096;
// A failed close is once-only and unresolved, including EINTR. Never retry it
// or convert process reclamation into explicit-close evidence.
bool closes_confirmed = true;
struct Fd {
  int n = -1;
  Fd() = default;
  explicit Fd(int value) : n(value) {}
  Fd(const Fd&) = delete;
  Fd& operator=(const Fd&) = delete;
  Fd(Fd&& other) noexcept : n(other.n) { other.n = -1; }
  Fd& operator=(Fd&& other) noexcept {
    Close(); n = other.n; other.n = -1; return *this;
  }
  ~Fd() { Close(); }
  void Close() {
    if (n < 0) return;
    const int once = n; n = -1;
    if (close(once) != 0) closes_confirmed = false;
  }
};
struct Failure : wire::Error {
  int number;
  Failure(const char* reason, int value) : wire::Error(reason), number(value) {}
};
void System(bool ok, const char* reason) {
  if (!ok) throw Failure(reason, errno);
}
uint64_t Now() {
  timespec t{};
  System(clock_gettime(CLOCK_MONOTONIC, &t) == 0, "CLOCK");
  Require(t.tv_sec >= 0 && t.tv_nsec >= 0 && t.tv_nsec < 1000000000 &&
    uint64_t(t.tv_sec) <= (UINT64_MAX - uint64_t(t.tv_nsec)) / kSecond, "CLOCK_RANGE");
  return uint64_t(t.tv_sec) * kSecond + uint64_t(t.tv_nsec);
}
void Nonblocking(int fd) {
  const int flags = fcntl(fd, F_GETFL);
  System(flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0, "NONBLOCK");
  System(fcntl(fd, F_SETFD, FD_CLOEXEC) == 0, "CLOEXEC");
}
void UnixStream(int fd) {
  sockaddr_un address{}; socklen_t length = sizeof(address);
  System(getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0, "CONTROL_SOCKET");
  Require(address.sun_family == AF_UNIX, "CONTROL_FAMILY");
  int type = 0; length = sizeof(type);
  System(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) == 0, "CONTROL_TYPE");
  Require(type == SOCK_STREAM, "CONTROL_TYPE");
  length = sizeof(address);
  System(getpeername(fd, reinterpret_cast<sockaddr*>(&address), &length) == 0, "CONTROL_PEER");
  Nonblocking(fd);
}
uint64_t Decimal(const std::string& s, const char* reason = "DEADLINE") {
  Require(!s.empty() && (s.size() == 1 || s[0] != '0'), reason);
  uint64_t value = 0;
  for (char c : s) {
    Require(c >= '0' && c <= '9' && value <= (UINT64_MAX - uint64_t(c - '0')) / 10, reason);
    value = value * 10 + uint64_t(c - '0');
  }
  return value;
}
#ifndef GJC_STATUS_HOST_FIXTURE
uint32_t HostId(const std::string& s, const char* reason) {
  const uint64_t value = Decimal(s, reason);
  Require(value >= 1 && value <= INT32_MAX, reason);
  return uint32_t(value);
}
#endif
Bytes Hex(const std::string& s, size_t length) {
  Require(s.size() == length * 2, "HEX");
  Bytes bytes(length);
  for (size_t i = 0; i < s.size(); ++i) {
    const char c = s[i];
    Require((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'), "HEX");
    bytes[i / 2] |= uint8_t((c <= '9' ? c - '0' : c - 'a' + 10) << ((i & 1) ? 0 : 4));
  }
  return bytes;
}
struct Options {
  wire::Nonce nonce{};
  uint64_t deadline = 0;
  std::string executable;
  Bytes digest;
  bool barrier = false;
#ifndef GJC_STATUS_HOST_FIXTURE
  std::string unit;
  uid_t host_uid = 0;
  gid_t host_gid = 0;
#endif
};
#ifndef GJC_STATUS_HOST_FIXTURE
bool Unit(const std::string& s);
#endif
Options Arguments(int argc, char** argv) {
  Options o; bool nonce = false, deadline = false, executable = false, digest = false;
  for (int i = 1; i < argc; i += 2) {
    Require(i + 1 < argc, "ARGUMENTS");
    const std::string key(argv[i]), value(argv[i + 1]);
    if (key == "--nonce" && !nonce) {
      const Bytes b = Hex(value, 16); std::copy(b.begin(), b.end(), o.nonce.begin()); nonce = true;
    } else if (key == "--deadline-ns" && !deadline) {
      o.deadline = Decimal(value); deadline = true;
    } else if (key == "--executable" && !executable) {
      Require(!value.empty() && value[0] == '/' && value.size() <= 4096, "EXECUTABLE");
      o.executable = value; executable = true;
    } else if (key == "--sha256" && !digest) {
      o.digest = Hex(value, 32); digest = true;
#ifdef GJC_STATUS_HOST_FIXTURE
    } else if (key == "--fixture-barrier-fd" && value == "5" && !o.barrier) {
      o.barrier = true;
#else
    } else if (key == "--unit" && o.unit.empty()) {
      Require(Unit(value), "UNIT");
      o.unit = value;
    } else if (key == "--host-uid" && o.host_uid == 0) {
      o.host_uid = uid_t(HostId(value, "HOST_UID"));
    } else if (key == "--host-gid" && o.host_gid == 0) {
      o.host_gid = gid_t(HostId(value, "HOST_GID"));
#endif
    } else throw wire::Error("ARGUMENTS");
  }
  Require(nonce && deadline && executable && digest, "ARGUMENTS");
#ifdef GJC_STATUS_HOST_FIXTURE
  Require(o.executable != "/usr/bin/systemctl", "FIXTURE_ONLY");
#else
  Require(o.host_uid != 0 && o.host_gid != 0 && !o.unit.empty(), "ARGUMENTS");
  Require(o.executable == "/usr/bin/systemctl", "COMMAND_PROFILE");
#endif
  return o;
}
void HostCredentials(const Options& options) {
#ifdef GJC_STATUS_HOST_FIXTURE
  // The isolated fixture retains its own compile-time identity policy and CLI.
  (void)options;
  Require(getuid() == geteuid() && getgid() == getegid() && geteuid() != 0, "UNPRIVILEGED_HOST");
#else
  uid_t real_uid = 0, effective_uid = 0, saved_uid = 0;
  gid_t real_gid = 0, effective_gid = 0, saved_gid = 0;
  System(getresuid(&real_uid, &effective_uid, &saved_uid) == 0, "HOST_GETRESUID");
  System(getresgid(&real_gid, &effective_gid, &saved_gid) == 0, "HOST_GETRESGID");
  Require(real_uid == options.host_uid && effective_uid == options.host_uid && saved_uid == options.host_uid,
    "HOST_UID");
  Require(real_gid == options.host_gid && effective_gid == options.host_gid && saved_gid == options.host_gid,
    "HOST_GID");
  const int count = getgroups(0, nullptr);
  System(count >= 0, "HOST_GROUPS");
  std::vector<gid_t> groups(size_t(count), gid_t{});
  System(getgroups(count, groups.data()) == count, "HOST_GROUPS");
  Require(std::all_of(groups.begin(), groups.end(), [&](gid_t group) { return group == options.host_gid; }),
    "HOST_GROUPS");
  struct __user_cap_header_struct header{};
  header.version = _LINUX_CAPABILITY_VERSION_3;
  struct __user_cap_data_struct capabilities[_LINUX_CAPABILITY_U32S_3]{};
  System(syscall(SYS_capget, &header, capabilities) == 0, "HOST_CAPGET");
  for (const auto& capability : capabilities)
    Require(capability.effective == 0 && capability.permitted == 0 && capability.inheritable == 0,
      "HOST_CAPABILITIES");
  // Linux ambient capabilities are a subset of both permitted and inheritable.
#endif
  System(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0, "NO_NEW_PRIVS");
  System(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1, "NO_NEW_PRIVS_VERIFY");
}
#ifndef GJC_STATUS_HOST_FIXTURE
bool LowerHex(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }
bool AlphaNumeric(char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); }
bool Unit(const std::string& s) {
  if (s == "gjc-remote-bot.service") return true;
  const std::string prefix = "gjc-remote-daemon@", suffix = ".service";
  if (s.size() < prefix.size() + suffix.size() + 66 || s.compare(0, prefix.size(), prefix) != 0 ||
      s.compare(s.size() - suffix.size(), suffix.size(), suffix) != 0) return false;
  const std::string key = s.substr(prefix.size(), s.size() - prefix.size() - suffix.size());
  const size_t head = key.size() - 65;
  if (head < 1 || head > 32 || key[head] != '-' || !AlphaNumeric(key[0]) || !AlphaNumeric(key[head - 1])) return false;
  for (size_t i = 0; i < head; ++i) if (!AlphaNumeric(key[i]) && key[i] != '-') return false;
  for (size_t i = head + 1; i < key.size(); ++i) if (!LowerHex(key[i])) return false;
  return true;
}
#endif
// argv codec, private application bytes: BE count u32, then (BE length u32,
// printable ASCII bytes) per argument. Includes argv[0]; no terminators/trailer.
std::vector<std::string> Argv(const Bytes& bytes, const Options& options) {
  Require(bytes.size() >= 4 && bytes.size() <= wire::kMaximumPayload, "ARGV");
  const uint32_t count = wire::Read32(bytes.data());
  Require(count >= 1 && count <= 64, "ARGV_COUNT");
  size_t offset = 4; std::vector<std::string> args;
  for (uint32_t i = 0; i < count; ++i) {
    Require(bytes.size() - offset >= 4, "ARGV_LENGTH");
    const uint32_t length = wire::Read32(bytes.data() + offset); offset += 4;
    Require(length <= 4096 && length <= bytes.size() - offset, "ARGV_LENGTH");
    for (size_t j = 0; j < length; ++j) Require(bytes[offset + j] >= 0x20 && bytes[offset + j] <= 0x7e, "ARGV_ASCII");
    args.emplace_back(reinterpret_cast<const char*>(bytes.data() + offset), length); offset += length;
  }
  Require(offset == bytes.size() && args[0] == options.executable, "ARGV_PROFILE");
#ifndef GJC_STATUS_HOST_FIXTURE
  // Exactly the projections of service-linux.js and service-linux-status.js. No recover, journal,
  // mutation, global manager query, arbitrary property list or option injection.
  static const std::string properties = "--property=LoadState,UnitFileState,Type,User,UID,Description,SyslogIdentifier,ActiveState,SubState,InvocationID,MainPID,ExecMainStartTimestamp,Restart,ConditionResult,AssertResult,Conditions,Asserts,RefuseManualStart,TriggeredBy,WantedBy,RequiredBy,Before,Requires,Requisite,BindsTo,PartOf,Conflicts,Slice,EnvironmentFiles,WorkingDirectory,ControlGroup,FragmentPath,DropInPaths,Environment,ExecStart,RestartUSec,KillSignal,KillMode,TimeoutStopUSec,UMask,After,Wants,StartLimitIntervalUSec,StartLimitBurst,NeedDaemonReload";
  Require(args.size() == 4 && args[1] == "show" && args[2] == options.unit &&
    (args[3] == properties || args[3] == "--property=LoadState,ActiveState,SubState,MainPID"), "COMMAND_PROFILE");
#endif
  return args;
}

// Responder state machine. Application admission occurs only after complete
// request assembly. Local stop reserves an unknown drain even with no decoded
// header: a delayed handed-off request must not be overtaken by local DONE.
class Protocol {
 public:
  explicit Protocol(const wire::Nonce& value) : nonce(value), decoder(value) {}
  wire::Nonce nonce;
  wire::Decoder decoder;
  wire::Counter sequence;
  struct Message { wire::Type type; uint64_t id; Bytes bytes; size_t offset = 0; bool canceled = false; };
  std::deque<Message> queue;
  Bytes active;
  size_t active_used = 0;
  wire::Type active_type = wire::CHECK;
  bool active_complete = false;
  bool stopped = false, received_stop = false, settled = false, done_reserved = false, done_received = false;
  Bytes stop;
  uint64_t last_id = 0, outstanding = 0;
  bool ready = false, admitted = false, result_queued = false;
  bool assembling = false, draining = false, drain_known = false;
  wire::Type assembly_type = wire::CHECK, drain_type = wire::CHECK;
  uint32_t total = 0, used = 0, drain_total = 0, drain_used = 0;
  uint64_t drain_id = 0;
  Bytes request;
  void Queue(wire::Type type, uint64_t id, Bytes bytes, bool canceled = false) {
    Require(queue.size() < 4, "QUEUE_LIMIT");
    queue.push_back({type, id, std::move(bytes), 0, canceled});
  }
  void Cancellation(uint64_t id) {
    Require(!result_queued, "CORRELATION");
    outstanding = id; ready = true; admitted = false; result_queued = true;
    Queue(wire::RESULT, id, {}, true);
  }
  void Stop(const Bytes& bytes, bool local) {
    if (local && stopped) return;
    if (!stopped) {
      stopped = true; stop = bytes;
      if (local) { Require(queue.size() < 4, "QUEUE_LIMIT"); queue.push_front({wire::STOP, 0, bytes}); }
    }
    if (local && !admitted && !result_queued) {
      draining = true; drain_known = assembling;
      if (assembling) { drain_type = assembly_type; drain_id = outstanding; drain_total = total; drain_used = used; }
    }
    if (assembling && assembly_type != wire::DONE) {
      assembling = false; request.clear(); Cancellation(outstanding);
    } else if (ready && !admitted && !result_queued) {
      // Complete framing does not force application admission. A STOP in the
      // same input batch can still cancel the deferred native admission.
      request.clear(); Cancellation(outstanding); draining = drain_known = false;
    }
    if (!local) draining = drain_known = false;
  }
  void Receive(const wire::Header& h, const Bytes& p) {
    Require(!settled, "SETTLED");
    if (h.type == wire::STOP) {
      Require(!received_stop && p.size() <= wire::kMaximumStop, "STOP");
      received_stop = true; Stop(p, false); return;
    }
    // H chooses peer-owned DONE. No gratuitous local DONE race with W's DONE.
    Require(h.type == wire::CHECK || h.type == wire::INVOKE || h.type == wire::DONE, "TYPE_ROLE");
    const auto c = wire::DecodeChunk(h.type, p);
    if (draining && h.type != wire::DONE) {
      if (!drain_known) {
        Require(c.offset == 0 && h.request_id > last_id && outstanding == 0, "REQUEST_ORDER");
        last_id = h.request_id; drain_known = true; drain_type = h.type; drain_id = h.request_id;
        drain_total = c.total; drain_used = 0; Cancellation(h.request_id);
      }
      Require(h.type == drain_type && h.request_id == drain_id && c.total == drain_total && c.offset == drain_used, "CHUNK_ORDER");
      drain_used += uint32_t(c.count);
      if (drain_used == drain_total) draining = drain_known = false;
      return;
    }
    if (!assembling) {
      Require(c.offset == 0, "CHUNK_ORDER");
      if (h.type == wire::DONE) {
        Require(outstanding == 0 && !done_reserved && !done_received, "DONE_ORDER");
        done_reserved = true; draining = drain_known = false;
      } else {
        Require(!stopped && !done_reserved && outstanding == 0 && h.request_id > last_id, "REQUEST_ORDER");
        outstanding = last_id = h.request_id; ready = admitted = result_queued = false;
      }
      assembling = true; assembly_type = h.type; total = c.total; used = 0; request.resize(total);
    }
    Require(h.type == assembly_type && (h.type == wire::DONE || h.request_id == outstanding) &&
      c.total == total && c.offset == used, "CHUNK_ORDER");
    std::copy(p.begin() + c.prefix, p.end(), request.begin() + used); used += uint32_t(c.count);
    if (used != total) return;
    assembling = false;
    if (h.type == wire::DONE) {
      done_received = true; request.clear(); Queue(wire::ACK, 0, {});
    } else ready = true;
  }
  void Result(Bytes bytes) {
    Require(outstanding != 0 && ready && admitted && !result_queued, "CORRELATION");
    result_queued = true; Queue(wire::RESULT, outstanding, std::move(bytes));
  }
  bool HasOutput() const { return !active.empty() || !queue.empty(); }
  void Frame() {
    if (!active.empty() || queue.empty()) return;
    Message& m = queue.front(); Bytes payload;
    active_type = m.type;
    if (m.type == wire::STOP || m.type == wire::ACK) { payload = m.bytes; active_complete = true; }
    else {
      const size_t prefix = 13 + (stopped ? stop.size() : 0);
      const size_t count = std::min(wire::kMaximumChunk - prefix, m.bytes.size() - m.offset);
      payload.resize(prefix + count);
      wire::Write32(payload.data(), uint32_t(m.bytes.size())); wire::Write32(payload.data() + 4, uint32_t(m.offset));
      payload[8] = uint8_t((stopped ? 1 : 0) | (m.canceled ? 2 : 0));
      wire::Write32(payload.data() + 9, uint32_t(stopped ? stop.size() : 0));
      if (stopped) std::copy(stop.begin(), stop.end(), payload.begin() + 13);
      std::copy(m.bytes.begin() + m.offset, m.bytes.begin() + m.offset + count, payload.begin() + prefix);
      m.offset += count; active_complete = m.offset == m.bytes.size();
    }
    active = wire::Encode(m.type, m.id, payload, nonce, sequence); active_used = 0;
    // The active frame owns its message independently of a subsequently queued
    // priority STOP. Continuations stay behind STOP, never ahead of it.
    Message message = std::move(m); queue.pop_front();
    if (!active_complete) queue.push_front(std::move(message));
  }
  void Write(int fd) {
    for (size_t turn = 0; turn < 4; ++turn) {
      Frame(); if (active.empty()) return;
      const ssize_t n = send(fd, active.data() + active_used, active.size() - active_used, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n < 0 && errno == EINTR) return;
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
      System(n > 0, "CONTROL_WRITE"); active_used += size_t(n);
      if (active_used != active.size()) return;
      if (active_complete && active_type == wire::RESULT) {
        outstanding = 0; ready = admitted = result_queued = false;
      }
      if (active_type == wire::ACK) { settled = true; draining = drain_known = false; }
      active.clear(); active_used = 0;
    }
  }
};

bool Same(const struct stat& a, const struct stat& b) {
  return a.st_dev == b.st_dev && a.st_ino == b.st_ino && a.st_size == b.st_size &&
    a.st_mode == b.st_mode && a.st_uid == b.st_uid && a.st_gid == b.st_gid && a.st_nlink == b.st_nlink &&
    a.st_mtim.tv_sec == b.st_mtim.tv_sec && a.st_mtim.tv_nsec == b.st_mtim.tv_nsec &&
    a.st_ctim.tv_sec == b.st_ctim.tv_sec && a.st_ctim.tv_nsec == b.st_ctim.tv_nsec;
}
void ExecutableMetadata(const struct stat& s) {
  Require(S_ISREG(s.st_mode) && s.st_size >= off_t(sizeof(Elf64_Ehdr)) && s.st_size <= kExecutableLimit &&
    (s.st_mode & 0111) != 0 && (s.st_mode & (S_IWGRP | S_IWOTH | S_ISUID | S_ISGID)) == 0, "EXECUTABLE_METADATA");
#ifdef GJC_STATUS_HOST_FIXTURE
  Require(s.st_uid == geteuid(), "FIXTURE_OWNER");
#else
  Require(s.st_uid == 0, "EXECUTABLE_OWNER");
#endif
}
void Elf(int fd) {
  Elf64_Ehdr h{};
  System(pread(fd, &h, sizeof(h), 0) == ssize_t(sizeof(h)), "ELF_READ");
  Require(std::memcmp(h.e_ident, ELFMAG, SELFMAG) == 0 && h.e_ident[EI_CLASS] == ELFCLASS64 &&
    h.e_ident[EI_DATA] == ELFDATA2LSB && h.e_ident[EI_VERSION] == EV_CURRENT && h.e_version == EV_CURRENT &&
    h.e_ehsize == sizeof(h) && (h.e_type == ET_EXEC || h.e_type == ET_DYN), "ELF");
#if defined(__x86_64__)
  Require(h.e_machine == EM_X86_64, "ELF_ARCH");
#elif defined(__aarch64__)
  Require(h.e_machine == EM_AARCH64, "ELF_ARCH");
#else
#error Unqualified native host architecture
#endif
}
// Incremental kernel hash. One bounded chunk per event-loop turn; both sends and
// digest reads are nonblocking. No JS/userland hash and no AF_ALG fallback.
class Hash {
 public:
  Fd transform, operation;
  off_t offset = 0;
  struct stat before{};
  void Start(int executable) {
    System(fstat(executable, &before) == 0, "EXECUTABLE_STAT"); ExecutableMetadata(before); Elf(executable);
    transform = Fd(socket(AF_ALG, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
    System(transform.n >= 0, "AF_ALG");
    sockaddr_alg address{}; address.salg_family = AF_ALG;
    std::memcpy(address.salg_type, "hash", sizeof("hash")); std::memcpy(address.salg_name, "sha256", sizeof("sha256"));
    System(bind(transform.n, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0, "AF_ALG_BIND");
    operation = Fd(accept4(transform.n, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
    System(operation.n >= 0, "AF_ALG_ACCEPT"); offset = 0;
  }
  bool Step(int executable, const Bytes& expected) {
    if (offset < before.st_size) {
      uint8_t bytes[65536]; const size_t count = size_t(std::min<off_t>(sizeof(bytes), before.st_size - offset));
      const ssize_t n = pread(executable, bytes, count, offset);
      if (n < 0 && errno == EINTR) return false;
      Require(n == ssize_t(count), "HASH_READ");
      const ssize_t sent = send(operation.n, bytes, count,
        MSG_NOSIGNAL | MSG_DONTWAIT | (offset + off_t(count) < before.st_size ? MSG_MORE : 0));
      if (sent < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return false;
      Require(sent == ssize_t(count), "HASH_SEND"); offset += off_t(count); return false;
    }
    uint8_t digest[32]; const ssize_t n = recv(operation.n, digest, sizeof(digest), MSG_DONTWAIT);
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return false;
    Require(n == 32 && std::equal(expected.begin(), expected.end(), digest), "HASH_MISMATCH");
    struct stat after{}; System(fstat(executable, &after) == 0, "HASH_STAT");
    Require(Same(before, after), "EXECUTABLE_CHANGED"); ExecutableMetadata(after);
    operation.Close(); transform.Close(); return true;
  }
  void Close() { operation.Close(); transform.Close(); }
};

uint32_t NativeArch() {
#if defined(__x86_64__)
  return AUDIT_ARCH_X86_64;
#else
  return AUDIT_ARCH_AARCH64;
#endif
}
bool DescendantFilter() {
  std::vector<sock_filter> b;
  auto load = [&](uint32_t offset) { b.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offset)); };
  auto ret = [&](uint32_t value) { b.push_back(BPF_STMT(BPF_RET | BPF_K, value)); };
  auto eq = [&](uint32_t value, uint8_t yes, uint8_t no) { b.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, yes, no)); };
  const uint32_t denied = SECCOMP_RET_ERRNO | EPERM;
  load(offsetof(seccomp_data, arch)); eq(NativeArch(), 1, 0); ret(SECCOMP_RET_KILL_PROCESS);
  load(offsetof(seccomp_data, nr));
#if defined(__x86_64__)
  b.push_back(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000, 0, 1)); ret(SECCOMP_RET_KILL_PROCESS);
#endif
  const int forbidden[] = {
    SYS_setsid, SYS_setpgid, SYS_unshare, SYS_setns, SYS_ptrace, SYS_process_vm_writev,
  };
  for (int number : forbidden) { eq(uint32_t(number), 0, 1); ret(denied); }
  eq(SYS_clone3, 0, 1); ret(SECCOMP_RET_ERRNO | ENOSYS);
  // clone: SIGCHLD, no sharing except a qualified VM|VFORK pair; independent
  // CHILD_SETTID/CLEARTID are allowed. High flag word and every other bit denied.
  const size_t clone_jump = b.size(); eq(SYS_clone, 0, 0);
  const size_t begin = b.size();
  load(offsetof(seccomp_data, args[0]) + 4); eq(0, 1, 0); ret(denied);
  load(offsetof(seccomp_data, args[0]));
  constexpr uint32_t allowed = 0xff | CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID | CLONE_VM | CLONE_VFORK;
  b.push_back(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, ~allowed)); eq(0, 1, 0); ret(denied);
  load(offsetof(seccomp_data, args[0])); b.push_back(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xff)); eq(SIGCHLD, 1, 0); ret(denied);
  load(offsetof(seccomp_data, args[0])); b.push_back(BPF_STMT(BPF_ALU | BPF_AND | BPF_K, CLONE_VM | CLONE_VFORK));
  eq(0, 2, 0); eq(CLONE_VM | CLONE_VFORK, 1, 0); ret(denied); ret(SECCOMP_RET_ALLOW);
  b[clone_jump].jf = uint8_t(b.size() - begin);
  load(offsetof(seccomp_data, nr));
  eq(SYS_prctl, 0, 4);
  load(offsetof(seccomp_data, args[0])); eq(PR_SET_CHILD_SUBREAPER, 0, 1); ret(denied); ret(SECCOMP_RET_ALLOW);
  ret(SECCOMP_RET_ALLOW);
  sock_fprog program{static_cast<unsigned short>(b.size()), b.data()};
  return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 &&
    syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) == 0;
}
// Setup record: HST1, type u8 (1 READY, 2 failure), stage u8, reserved u16,
// errno u32 BE. EOF after GO is channel evidence, NOT successful-exec proof.
Bytes SetupRecord(uint8_t type, uint8_t stage, uint32_t number) {
  Bytes b(12); std::memcpy(b.data(), "HST1", 4); b[4] = type; b[5] = stage; wire::Write32(b.data() + 8, number); return b;
}
[[noreturn]] void ChildFailure(int fd, uint8_t stage) {
  const int error = errno; const Bytes b = SetupRecord(2, stage, uint32_t(error));
  (void)send(fd, b.data(), b.size(), MSG_NOSIGNAL); _exit(127);
}
[[noreturn]] void Child(int setup, int executable, int input, int output, int error, char** argv) {
  if (setsid() < 0) ChildFailure(setup, 1);
  // Duplicate sources above all destination slots before moving anything.
  int sources[] = {input, output, error, setup, executable}; int temporary[5];
  for (size_t i = 0; i < 5; ++i) {
    temporary[i] = fcntl(sources[i], F_DUPFD_CLOEXEC, 10);
    if (temporary[i] < 0) ChildFailure(setup, 2);
  }
  for (int i = 0; i < 5; ++i) {
    if (dup3(temporary[i], i, i >= 3 ? O_CLOEXEC : 0) < 0) ChildFailure(temporary[3], 2);
  }
  if (syscall(SYS_close_range, 5u, ~0u, 0u) != 0) ChildFailure(3, 3);
  sigset_t mask; sigemptyset(&mask);
  struct sigaction action{}; action.sa_handler = SIG_DFL; sigemptyset(&action.sa_mask);
  for (int signal : {SIGPIPE, SIGTERM, SIGINT, SIGHUP, SIGCHLD})
    if (sigaction(signal, &action, nullptr) != 0) ChildFailure(3, 4);
  if (sigprocmask(SIG_SETMASK, &mask, nullptr) != 0) ChildFailure(3, 4);
  if (!DescendantFilter()) ChildFailure(3, 5);
  const Bytes ready = SetupRecord(1, 0, 0);
  if (send(3, ready.data(), ready.size(), MSG_NOSIGNAL) != ssize_t(ready.size())) _exit(127);
  char go = 0; ssize_t n;
  do { n = recv(3, &go, 1, 0); } while (n < 0 && errno == EINTR);
  if (n != 1 || go != 'G') _exit(126);
  char lang[] = "LANG=C", locale[] = "LC_ALL=C", path[] = "PATH=/usr/bin:/bin";
  char pager[] = "SYSTEMD_PAGER=cat", colors[] = "SYSTEMD_COLORS=0";
  char* env[] = {lang, locale, path, pager, colors, nullptr};
  syscall(SYS_execveat, 4, "", argv, env, AT_EMPTY_PATH);
  ChildFailure(3, 6);
}

// Bounded procfs enumeration: every error/overflow is unresolved, never empty.
std::vector<pid_t> Children() {
  const std::string path = "/proc/self/task/" + std::to_string(syscall(SYS_gettid)) + "/children";
  Fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW)); System(fd.n >= 0, "CHILDREN_OPEN");
  std::string text; char chunk[4096];
  for (;;) {
    const ssize_t n = read(fd.n, chunk, sizeof(chunk));
    if (n < 0 && errno == EINTR) continue;
    System(n >= 0, "CHILDREN_READ"); if (n == 0) break;
    Require(text.size() + size_t(n) <= 65536, "CHILDREN_OVERFLOW"); text.append(chunk, size_t(n));
  }
  std::vector<pid_t> result; size_t i = 0;
  while (i < text.size()) {
    if (text[i] == ' ' || text[i] == '\n' || text[i] == '\t') { ++i; continue; }
    Require(text[i] >= '1' && text[i] <= '9', "CHILDREN_PARSE"); uint64_t value = 0;
    while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
      Require(value <= (uint64_t(INT_MAX) - uint64_t(text[i] - '0')) / 10, "CHILDREN_PARSE");
      value = value * 10 + uint64_t(text[i++] - '0');
    }
    Require(i == text.size() || text[i] == ' ' || text[i] == '\n' || text[i] == '\t', "CHILDREN_PARSE");
    Require(result.size() < kChildrenLimit && std::find(result.begin(), result.end(), pid_t(value)) == result.end(), "CHILDREN_OVERFLOW");
    result.push_back(pid_t(value));
  }
  fd.Close(); return result;
}
int Pidfd(pid_t pid) { return int(syscall(SYS_pidfd_open, pid, 0u)); }
void SignalPidfd(int fd, int signal) {
  if (syscall(SYS_pidfd_send_signal, fd, signal, nullptr, 0u) != 0 && errno != ESRCH)
    throw Failure("PIDFD_SIGNAL", errno);
}
// Linux P_PIDFD value; libc headers need not expose this kernel >=5.9 API.
constexpr idtype_t kPidfd = static_cast<idtype_t>(3);
struct Command {
  Fd executable, setup, output, error, leader_fd;
  Hash hash;
  struct stat pinned{};
  std::vector<std::string> args;
  std::vector<char*> argv;
  std::map<pid_t, Fd> children;
  pid_t leader = -1;
  bool hashing = false, second_hash = false, qualified = false, ready = false, go = false;
  bool leader_zombie = false, leader_reaped = false, child_empty = false, echild = false;
  bool stdout_eof = false, stderr_eof = false, setup_eof = false;
  bool cleanup = false, term_sent = false, finished = false;
  bool barrier_event_sent = false, barrier_permission = false;
  uint64_t kill_at = 0;
  uint32_t reaped_descendants = 0, stage = 0, launch_errno = 0;
  int leader_status = 0;
  Bytes out, err, setup_bytes, barrier_event;
  size_t barrier_used = 0;
  void FailureStage(uint32_t value, int number) {
    if (stage == 0) { stage = value; launch_errno = uint32_t(number); }
    hashing = false; hash.Close(); cleanup = true;
  }
  void Begin(const Bytes& bytes, const Options& options) {
    try {
      args = Argv(bytes, options);
      executable = Fd(open(options.executable.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
      System(executable.n >= 0, "EXECUTABLE_OPEN");
      hash.Start(executable.n); pinned = hash.before; hashing = true;
    } catch (const Failure& e) { FailureStage(10, e.number); }
      catch (const wire::Error&) { FailureStage(10, 0); }
  }
  void Fork() {
    int pair[2]; System(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0, "SETUP_PAIR");
    Fd parent(pair[0]), child(pair[1]);
    int pipes[2]; System(pipe2(pipes, O_CLOEXEC) == 0, "STDOUT_PIPE");
    Fd stdout_read(pipes[0]), stdout_write(pipes[1]);
    System(pipe2(pipes, O_CLOEXEC) == 0, "STDERR_PIPE");
    Fd stderr_read(pipes[0]), stderr_write(pipes[1]);
    Fd input(open("/dev/null", O_RDONLY | O_CLOEXEC | O_NOFOLLOW)); System(input.n >= 0, "DEVNULL");
    Nonblocking(parent.n); Nonblocking(stdout_read.n); Nonblocking(stderr_read.n);
    argv.clear(); for (std::string& arg : args) argv.push_back(arg.data()); argv.push_back(nullptr);
    leader = fork(); System(leader >= 0, "FORK");
    if (leader == 0) Child(child.n, executable.n, input.n, stdout_write.n, stderr_write.n, argv.data());
    // Own the leader immediately, including every partial-launch failure.
    setup = std::move(parent); output = std::move(stdout_read); error = std::move(stderr_read);
    leader_fd = Fd(Pidfd(leader)); System(leader_fd.n >= 0, "LEADER_PIDFD");
  }
  void Setup() {
    if (setup.n < 0 || setup_eof) return;
    uint8_t bytes[24];
    for (size_t turn = 0; turn < 4; ++turn) {
      const ssize_t n = recv(setup.n, bytes, sizeof(bytes), MSG_DONTWAIT);
      if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return;
      System(n >= 0, "SETUP_READ");
      if (n == 0) {
        setup_eof = true; Require(setup_bytes.empty(), "SETUP_PARTIAL");
        if (!go && stage == 0) FailureStage(11, 0);
        setup.Close();
        return;
      }
      Require(setup_bytes.size() + size_t(n) <= 24, "SETUP_OVERFLOW");
      setup_bytes.insert(setup_bytes.end(), bytes, bytes + n);
      while (setup_bytes.size() >= 12) {
        const uint8_t* b = setup_bytes.data();
        Require(std::memcmp(b, "HST1", 4) == 0 && b[6] == 0 && b[7] == 0, "SETUP_RECORD");
        if (b[4] == 1) {
          Require(!ready && !go && b[5] == 0 && wire::Read32(b + 8) == 0, "SETUP_READY"); ready = true;
        } else {
          Require(b[4] == 2 && b[5] >= 1 && b[5] <= 6, "SETUP_FAILURE");
          FailureStage(b[5], int(wire::Read32(b + 8)));
        }
        setup_bytes.erase(setup_bytes.begin(), setup_bytes.begin() + 12);
      }
    }
  }
  void Output(Fd& fd, Bytes& saved, bool& eof, Protocol& protocol) {
    if (fd.n < 0 || eof) return;
    uint8_t bytes[8192];
    for (size_t turn = 0; turn < 8; ++turn) {
      const ssize_t n = read(fd.n, bytes, sizeof(bytes));
      if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return;
      System(n >= 0, "OUTPUT_READ");
      if (n == 0) { eof = true; fd.Close(); return; }
      const size_t count = std::min(size_t(n), kOutputLimit - saved.size());
      saved.insert(saved.end(), bytes, bytes + count);
      if (count != size_t(n)) protocol.Stop(Bytes{'O','U','T','P','U','T','_','L','I','M','I','T'}, true);
    }
  }
  void Observe() {
    const std::vector<pid_t> direct = Children();
    for (pid_t pid : direct) {
      if (pid == leader || children.count(pid)) continue;
      Require(children.size() < kChildrenLimit, "PIDFD_OVERFLOW");
      Fd fd(Pidfd(pid)); System(fd.n >= 0, "CHILD_PIDFD"); children.emplace(pid, std::move(fd));
    }
    // A missing tracked child cannot be silently forgotten or signaled by a
    // recycled numeric PID. H is the only wait owner; disappearance is an error.
    for (const auto& entry : children)
      Require(std::find(direct.begin(), direct.end(), entry.first) != direct.end(), "CHILD_DISAPPEARED");
    if (leader > 0 && !leader_reaped) {
      if (leader_fd.n < 0) { leader_fd = Fd(Pidfd(leader)); System(leader_fd.n >= 0, "LEADER_PIDFD"); }
      siginfo_t info{};
      System(waitid(kPidfd, id_t(leader_fd.n), &info, WEXITED | WSTOPPED | WNOHANG | WNOWAIT) == 0, "LEADER_OBSERVE");
      if (info.si_pid) {
        if (info.si_code == CLD_EXITED || info.si_code == CLD_KILLED || info.si_code == CLD_DUMPED) leader_zombie = true;
        else if (info.si_code == CLD_STOPPED || info.si_code == CLD_TRAPPED) cleanup = true;
      }
    }
    for (auto it = children.begin(); it != children.end();) {
      siginfo_t info{};
      System(waitid(kPidfd, id_t(it->second.n), &info, WEXITED | WSTOPPED | WNOHANG) == 0, "CHILD_WAIT");
      if (info.si_pid && (info.si_code == CLD_EXITED || info.si_code == CLD_KILLED || info.si_code == CLD_DUMPED)) {
        Require(reaped_descendants != UINT32_MAX, "REAP_OVERFLOW"); ++reaped_descendants;
        it->second.Close(); it = children.erase(it);
      } else {
        if (info.si_pid) cleanup = true;
        ++it;
      }
    }
    if (leader_zombie) cleanup = true;
    // Re-enumerate AFTER reaps: double-fork adoption may have added children.
    const auto after = Children();
    child_empty = children.empty() && std::all_of(after.begin(), after.end(), [this](pid_t p) { return p == leader && !leader_reaped; });
  }
  void Cleanup(uint64_t now) {
    if (!cleanup || leader < 0) return;
    if (!term_sent) { term_sent = true; kill_at = now > UINT64_MAX - 200000000 ? UINT64_MAX : now + 200000000; }
    const int signal = now >= kill_at ? SIGKILL : SIGTERM;
    // The WNOWAIT leader pins this PGID. Before READY use only owned pidfds.
    if (ready && !leader_reaped && kill(-leader, signal) != 0 && errno != ESRCH) throw Failure("GROUP_SIGNAL", errno);
    if (leader_fd.n >= 0 && !leader_reaped) SignalPidfd(leader_fd.n, signal);
    for (auto& entry : children) SignalPidfd(entry.second.n, signal);
  }
  void Barrier(int fd) {
    if (barrier_permission) return;
    // Fixture-only sideband includes the retained leader PID for independent
    // /proc filter-before-READY inspection; this is not a public wire type.
    if (barrier_event.empty()) barrier_event = SetupRecord(1, 0, uint32_t(leader));
    if (barrier_used < barrier_event.size()) {
      const ssize_t n = send(fd, barrier_event.data() + barrier_used, barrier_event.size() - barrier_used, MSG_DONTWAIT | MSG_NOSIGNAL);
      if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return;
      System(n > 0, "BARRIER_WRITE"); barrier_used += size_t(n);
    }
    barrier_event_sent = barrier_used == barrier_event.size();
    if (!barrier_event_sent) return;
    uint8_t permission[2]; const ssize_t n = recv(fd, permission, sizeof(permission), MSG_DONTWAIT);
    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return;
    Require(n == 1 && permission[0] == 'G', "BARRIER_PERMISSION"); barrier_permission = true;
  }
  void Advance(const Options& options, Protocol& protocol, int barrier, bool control_drained) {
    if (finished) return;
    if (protocol.stopped && !cleanup) FailureStage(12, 0);
    if (hashing && !cleanup && !control_drained && leader < 0) return;
    if (hashing && !cleanup && control_drained) {
      if (!hash.Step(executable.n, options.digest)) return;
      hashing = false;
      Require(Same(pinned, hash.before), "EXPECTATION_CHANGED"); qualified = true;
      if (!second_hash) Fork();
    }
    if (leader > 0) {
      Setup(); Output(output, out, stdout_eof, protocol); Output(error, err, stderr_eof, protocol);
      Observe();
      if (protocol.stopped && !cleanup) FailureStage(12, 0);
      if (ready && !go && !cleanup && !hashing) {
        if (!control_drained) return;
        if (options.barrier) { Barrier(barrier); if (!barrier_permission) return; }
        if (!second_hash) {
          hash.Start(executable.n); Require(Same(pinned, hash.before), "EXPECTATION_CHANGED");
          hashing = second_hash = true; return;
        }
        // Caller drains control and checks CLOCK_MONOTONIC each turn. Check it
        // again at the actual GO decision; GO still is not an exec-time proof.
        if (Now() >= options.deadline || protocol.stopped) { protocol.Stop(Bytes{'D','E','A','D','L','I','N','E'}, true); FailureStage(12, 0); }
        else {
          struct stat current{}; System(fstat(executable.n, &current) == 0, "GO_STAT");
          Require(Same(pinned, current), "GO_EXPECTATION");
          const char permission = 'G'; const ssize_t n = send(setup.n, &permission, 1, MSG_DONTWAIT | MSG_NOSIGNAL);
          if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return;
          System(n == 1, "GO_WRITE"); go = true;
        }
      }
      Cleanup(Now());
      if (!leader_reaped && leader_zombie && child_empty && stdout_eof && stderr_eof && setup_eof) {
        const pid_t waited = waitpid(leader, &leader_status, WNOHANG);
        System(waited == leader, "LEADER_REAP"); leader_reaped = true; leader_fd.Close();
      }
      if (!leader_reaped) return;
    } else { stdout_eof = stderr_eof = setup_eof = false; child_empty = Children().empty(); }
    if (!child_empty || !Children().empty()) return;
    siginfo_t info{}; errno = 0;
    const int waited = waitid(P_ALL, 0, &info, WEXITED | WNOHANG | WNOWAIT);
    echild = waited < 0 && errno == ECHILD;
    if (!echild) return;
    hash.Close(); executable.Close(); setup.Close(); output.Close(); error.Close(); leader_fd.Close();
    if (!closes_confirmed) return;
    finished = true;
  }
  Bytes Result() const {
    Require(finished && echild && child_empty && closes_confirmed, "NATIVE_UNRESOLVED");
    // Private result v1, 40-byte fixed prefix, BE u32 fields:
    // version, kind(1 reaped exit/2 reaped signal/3 launch refusal), stage,
    // errno, exitCode(UINT32_MAX absent), signal(0 absent), evidence flags,
    // H-reaped nonleader count, stdout length, stderr length; then raw bytes.
    // Flags: real stdout EOF=1, stderr EOF=2, child-empty=4, leader-reaped=8,
    // ECHILD=16, owned run descriptors explicitly closed=32, READY=64, GO=128,
    // real setup EOF=256, executable qualified=512. No successful-exec bit.
    uint32_t kind = 3, code = UINT32_MAX, signal = 0;
    if (leader_reaped) {
      if (WIFEXITED(leader_status)) { code = uint32_t(WEXITSTATUS(leader_status)); if (stage == 0) kind = 1; }
      else if (WIFSIGNALED(leader_status)) { signal = uint32_t(WTERMSIG(leader_status)); if (stage == 0) kind = 2; }
    }
    const uint32_t flags = (stdout_eof ? 1 : 0) | (stderr_eof ? 2 : 0) | (child_empty ? 4 : 0) |
      (leader_reaped ? 8 : 0) | (echild ? 16 : 0) | 32 | (ready ? 64 : 0) | (go ? 128 : 0) |
      (setup_eof ? 256 : 0) | (qualified ? 512 : 0);
    const uint32_t fields[] = {1, kind, stage, launch_errno, code, signal, flags, reaped_descendants, uint32_t(out.size()), uint32_t(err.size())};
    Bytes bytes(40 + out.size() + err.size());
    for (size_t i = 0; i < 10; ++i) wire::Write32(bytes.data() + i * 4, fields[i]);
    std::copy(out.begin(), out.end(), bytes.begin() + 40); std::copy(err.begin(), err.end(), bytes.begin() + 40 + out.size());
    return bytes;
  }
};

class Host {
 public:
  explicit Host(Options value) : options(std::move(value)), protocol(options.nonce) {}
  Options options;
  Protocol protocol;
  Fd control{3}, barrier, signals, timer;
  std::unique_ptr<Command> command;
  bool poisoned = false, peer_eof = false, control_drained = false;
  void Poison() {
    poisoned = true;
    // Never let peer loss/protocol failure wait for a W ACK to stop native work.
    try { protocol.Stop(Bytes{'P','E','E','R','L','O','S','S'}, true); } catch (...) {}
    if (command) command->cleanup = true;
    control.Close();
  }
  void Input() {
    control_drained = false;
    if (control.n < 0 || peer_eof) return;
    uint8_t bytes[8192];
    // Bounded input work prevents a malicious fragmented peer starving timers,
    // output drainage, adopted-child observation or STOP cleanup.
    for (size_t turn = 0; turn < 8; ++turn) {
      const size_t capacity = std::min(sizeof(bytes), protocol.decoder.RequiredBytes());
      const ssize_t n = recv(control.n, bytes, capacity, MSG_DONTWAIT);
      if (n < 0 && errno == EINTR) return;
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        // Only an observed EAGAIN with complete framing permits forward work.
        // Fairness exhaustion and EINTR do not prove the control queue drained.
        control_drained = !protocol.decoder.Pending() && !protocol.assembling;
        return;
      }
      System(n >= 0, "CONTROL_READ");
      if (n == 0) {
        peer_eof = true; protocol.decoder.End();
        Require(protocol.settled && !protocol.HasOutput() && !protocol.assembling && !protocol.draining && protocol.outstanding == 0, "PREMATURE_EOF"); return;
      }
      protocol.decoder.Push(bytes, size_t(n), [this](const wire::Header& h, const Bytes& p) { protocol.Receive(h, p); });
    }
  }
  void Initialize() {
    HostCredentials(options);
    for (int fd = 0; fd < 3; ++fd) System(fcntl(fd, F_GETFD) >= 0, "STANDARD_DESCRIPTOR");
    UnixStream(control.n);
#ifndef GJC_STATUS_HOST_FIXTURE
    // fd4 is the inherited image used for exec. close_range does not report
    // per-descriptor close errors; consume this known obligation separately.
    Fd image(4);
    image.Close();
    if (!closes_confirmed) return;
    System(syscall(SYS_close_range, 5u, ~0u, 0u) == 0, "CLOSE_RANGE");
#else
    if (options.barrier) { barrier = Fd(5); UnixStream(5); }
    // No inherited descriptors beyond the explicitly granted fixture barrier.
    if (!options.barrier) { System(syscall(SYS_close_range, 4u, ~0u, 0u) == 0, "CLOSE_RANGE"); }
    else {
      System(syscall(SYS_close_range, 4u, 4u, 0u) == 0, "CLOSE_RANGE");
      System(syscall(SYS_close_range, 6u, ~0u, 0u) == 0, "CLOSE_RANGE");
    }
#endif
    struct sigaction action{}; action.sa_handler = SIG_DFL; sigemptyset(&action.sa_mask);
    System(sigaction(SIGCHLD, &action, nullptr) == 0, "SIGCHLD_DEFAULT");
    sigset_t mask; sigemptyset(&mask);
    for (int signal : {SIGCHLD, SIGTERM, SIGINT, SIGHUP}) sigaddset(&mask, signal);
    System(sigprocmask(SIG_BLOCK, &mask, nullptr) == 0, "SIGNAL_BLOCK");
    System(prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0, "SUBREAPER");
    int value = 0; System(prctl(PR_GET_CHILD_SUBREAPER, &value, 0, 0, 0) == 0 && value == 1, "SUBREAPER_VERIFY");
    Fd probe(Pidfd(getpid())); System(probe.n >= 0, "PIDFD_PROBE"); SignalPidfd(probe.n, 0); probe.Close();
    Require(Children().empty(), "PREEXISTING_CHILDREN");
    signals = Fd(signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK)); System(signals.n >= 0, "SIGNALFD");
    timer = Fd(timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK)); System(timer.n >= 0, "TIMERFD");
    itimerspec spec{}; spec.it_value.tv_sec = time_t(options.deadline / kSecond); spec.it_value.tv_nsec = long(options.deadline % kSecond);
    // Zero absolute deadline means already expired; timerfd zero disarms, so
    // Now() is authoritative regardless of whether a timer can be armed.
    System(timerfd_settime(timer.n, TFD_TIMER_ABSTIME, &spec, nullptr) == 0, "DEADLINE_TIMER");
  }
  void Events() {
    signalfd_siginfo info{};
    for (size_t turn = 0; turn < 16; ++turn) {
      const ssize_t n = read(signals.n, &info, sizeof(info));
      if (n < 0 && (errno == EINTR || errno == EAGAIN)) break;
      System(n == ssize_t(sizeof(info)), "SIGNAL_READ");
      if (info.ssi_signo != SIGCHLD) protocol.Stop(Bytes{'S','I','G','N','A','L'}, true);
    }
    uint64_t expirations;
    const ssize_t n = read(timer.n, &expirations, sizeof(expirations));
    Require(n == ssize_t(sizeof(expirations)) || (n < 0 && (errno == EAGAIN || errno == EINTR)), "TIMER_READ");
    if (Now() >= options.deadline) protocol.Stop(Bytes{'D','E','A','D','L','I','N','E'}, true);
  }
  int Run() {
    Initialize();
    if (!closes_confirmed) return 3;
    for (;;) {
      try { Input(); Events(); } catch (const wire::Error&) { Poison(); }
      if (!poisoned && control_drained && !protocol.stopped && protocol.ready && !protocol.admitted && !protocol.result_queued) {
        protocol.admitted = true;
        if (protocol.assembly_type == wire::CHECK) {
          if (!protocol.request.empty()) Poison(); else protocol.Result({});
        } else {
          Require(!command, "COMMAND_OVERLAP"); command.reset(new Command()); command->Begin(protocol.request, options);
        }
        protocol.request.clear();
      }
      if (command) {
        try { command->Advance(options, protocol, barrier.n, control_drained); }
        catch (const Failure& e) { command->FailureStage(13, e.number); }
        catch (const wire::Error&) { command->FailureStage(13, 0); }
        // Even a failed /proc observation must not gate signals to already
        // pinned children or the retained leader's group.
        try { command->Cleanup(Now()); }
        catch (const wire::Error&) { command->cleanup = true; }
        if (command->finished) {
          if (!poisoned) protocol.Result(command->Result());
          command.reset();
        }
      }
      try {
        if (!poisoned) protocol.Write(control.n);
        if (protocol.settled) {
          // Refuse a coalesced trailing header rather than accepting it as EOF.
          Input(); Require(!protocol.decoder.Pending(), "SETTLED_PARTIAL");
          Require(!command && !protocol.HasOutput(), "NATIVE_UNRESOLVED");
          control.Close(); barrier.Close(); signals.Close(); timer.Close();
          return closes_confirmed ? 0 : 3;
        }
      } catch (const wire::Error&) { Poison(); }
      if (poisoned && !command) {
        barrier.Close(); signals.Close(); timer.Close(); return 2;
      }
      pollfd items[] = {
        {control.n, short(POLLIN | (protocol.HasOutput() ? POLLOUT : 0)), 0},
        {signals.n, POLLIN, 0}, {timer.n, POLLIN, 0},
        {command ? command->output.n : -1, POLLIN, 0},
        {command ? command->error.n : -1, POLLIN, 0},
        {command ? command->setup.n : -1, POLLIN, 0},
        {barrier.n, short(POLLIN | (command && command->ready && !command->barrier_event_sent ? POLLOUT : 0)), 0},
      };
      const int timeout = command && command->hashing ? 0 : 20;
      const int result = poll(items, sizeof(items) / sizeof(items[0]), timeout);
      if (result < 0 && errno != EINTR) Poison();
    }
  }
};
}  // namespace
int main(int argc, char** argv) {
  try { Host host(Arguments(argc, argv)); return host.Run(); }
  catch (const wire::Error& e) { std::fprintf(stderr, "STATUS_HOST_%s\n", e.what()); return 2; }
  catch (...) { std::fprintf(stderr, "STATUS_HOST_INTERNAL\n"); return 2; }
}
