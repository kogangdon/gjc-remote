// One-shot Linux first-install operation. The installer supplies its verified
// CONTROL binding, never a path option, fd, command or cleanup request.
#include <dirent.h>
#include <endian.h>
#include <fcntl.h>
#include <linux/if_alg.h>
#include <pwd.h>
#include <sys/acl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>

namespace {
using std::string;
using std::string_view;
using std::to_string;

#ifndef GJC_HOST_STATE_TEST
namespace os {
using ::close;
using ::fchown;
using ::fremovexattr;
using ::fstat;
using ::fsync;
using ::getpwnam_r;
using ::mkdirat;
using ::openat;
using ::renameat2;
using ::unlinkat;
bool Root() {
  return getuid() == 0 && geteuid() == 0 && getgid() == getegid();
}
}  // namespace os
#endif

constexpr char kControl[] = "/var/lib/gjc-remote/service-control";
constexpr char kContainerWitness[] = ".gjc-service-var-lib-container.v1";
constexpr char kRootWitness[] = ".gjc-service-control-root.v1";
constexpr const char* kChildren[] = {
    "floor", "locks", "manifest", "manual", "reference", "tombstone", "transaction"};
constexpr const char* kParents[] = {"/", "var", "lib", "gjc-remote"};
constexpr char kAccess[] = "system.posix_acl_access";
constexpr char kDefault[] = "system.posix_acl_default";
constexpr char kInvalid[] = "SERVICE_INVALID";
constexpr char kDenied[] = "SERVICE_ACCESS_DENIED";
constexpr char kExists[] = "SERVICE_ALREADY_EXISTS";
constexpr char kIo[] = "SERVICE_IO_FAILED";
constexpr char kManual[] = "SERVICE_MANUAL_CLEANUP";
constexpr size_t kMaxInput = 16384;

struct Refusal { const char* code; };
struct SystemError { int number; };

void Require(bool condition, const char* code = "SERVICE_STALE") {
  if (!condition) throw Refusal{code};
}

int Check(int value) {
  if (value < 0) throw SystemError{errno};
  return value;
}

struct Binding {
  uint64_t device, inode;
  uid_t bot, daemon, management, recovery, system;
  string nonce;
};

bool Nonce(string_view text) {
  return text.size() == 32 && text.find_first_not_of("0123456789abcdef") == string_view::npos;
}

// All variable tokens are canonical ASCII decimals or lowercase hex. Matching
// the complete wire grammar excludes escapes, duplicate keys and trailing data.
struct Request {
  string_view bytes;

  void Take(string_view literal) {
    Require(bytes.substr(0, literal.size()) == literal, kInvalid);
    bytes.remove_prefix(literal.size());
  }

  uint64_t Decimal() {
    uint64_t number = 0;
    const auto parsed = std::from_chars(bytes.data(), bytes.data() + bytes.size(), number);
    Require(parsed.ec == std::errc{} && (bytes.front() != '0' || parsed.ptr == bytes.data() + 1), kInvalid);
    bytes.remove_prefix(parsed.ptr - bytes.data());
    return number;
  }

  uid_t Principal() {
    Take(R"({"kind":"uid","value":"uid:)");
    auto uid = Decimal();
    Require(uid < UINT32_MAX, kInvalid);
    Take("\"}");
    return static_cast<uid_t>(uid);
  }

  Binding Parse() {
    Binding b{};
    Take(R"({"controlRoot":{"device":")");
    b.device = Decimal();
    Take(R"(","inode":")");
    b.inode = Decimal();
    Take(R"(","path":")");
    Take(kControl);
    Take(R"(","platform":"linux","roles":{"bot":)");
    b.bot = Principal();
    Take(R"(,"daemon":)");
    b.daemon = Principal();
    Take(R"(,"management":)");
    b.management = Principal();
    Take(R"(,"recovery":)");
    b.recovery = Principal();
    Take(R"(,"system":)");
    b.system = Principal();
    std::array<uid_t, 5> ids{b.bot, b.daemon, b.management, b.recovery, b.system};
    std::sort(ids.begin(), ids.end());
    Require(b.system == 0 && std::adjacent_find(ids.begin(), ids.end()) == ids.end(), kInvalid);
    Take(R"(},"rootNonce":")");
    b.nonce = bytes.substr(0, 32);
    Require(Nonce(b.nonce), kInvalid);
    bytes.remove_prefix(32);
    Take(R"("},"schemaVersion":1})");
    Require(bytes.empty(), kInvalid);
    return b;
  }
};

struct Result {
  const char* failure = nullptr;
  int writes = 0;
  bool ambiguous = false;
  bool close_failed = false;
  const char* temporary = "absent";
  dev_t device = 0;
  ino_t inode = 0;
  uid_t owner = 0;

  void SystemFailure(int number) {
    switch (number) {
      case EEXIST: case ENOTEMPTY: failure = kExists; break;
      case EACCES: case EPERM: failure = kDenied; break;
      case ENOENT: case ENOTDIR: case ELOOP: case ENOSYS: case EOPNOTSUPP:
        failure = kIo;
        break;
      default:
        failure = kIo;
        ambiguous = true;
    }
  }

  string Reply() const {
    string text = "{\"ambiguous\":";
    text += ambiguous ? "true" : "false";
    text += R"(,"cleanup":{"descriptors":")";
    text += close_failed ? "uncertain" : "closed";
    text += string(R"(","temporary":")") + temporary + "\"}";
    if (failure) {
      text += string(R"(,"code":")") + failure + "\"";
    } else {
      text += R"(,"device":")" + to_string(device) + R"(","inode":")" + to_string(inode) +
              R"(","mode":16832,"owner":"uid:)" + to_string(owner) +
              R"(","path":"/var/lib/gjc-remote/host-state")";
    }
    text += R"(,"schemaVersion":1,"status":")";
    text += failure ? "refused" : "prepared";
    return text + R"(","writes":)" + to_string(writes) + "}\n";
  }
};

// Bounded by the fixed tree: four parents, CONTROL and its children, two
// witnesses, staging and payload, plus transient opens/hash sockets.
// Never retry a failed close.
struct Descriptors {
  std::array<int, 11 + std::size(kChildren)> held{};
  size_t count = 0;
  Result& result;

  explicit Descriptors(Result& r) : result(r) {}
  Descriptors(const Descriptors&) = delete;
  Descriptors& operator=(const Descriptors&) = delete;

  int Keep(int fd) {
    Check(fd);
    if (count == held.size()) {
      Closed(os::close(fd));
      throw Refusal{kIo};
    }
    held[count++] = fd;
    return fd;
  }

  int Open(int parent, const char* name, bool directory = true) {
    return Keep(os::openat(parent, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK |
                                        (directory ? O_DIRECTORY : 0)));
  }

  void Closed(int status) {
    if (status != 0) {
      result.close_failed = result.ambiguous = true;
      result.failure = kManual;
    }
  }

  void Close(int fd) {
    Require(count && held[count - 1] == fd, kIo);
    --count;
    Closed(os::close(fd));
    Require(!result.close_failed, kManual);
  }

  ~Descriptors() {
    while (count) Closed(os::close(held[--count]));
  }
};

string Hex(const unsigned char* data, size_t length) {
  constexpr char digits[] = "0123456789abcdef";
  string text;
  for (size_t i = 0; i < length; ++i) {
    text += digits[data[i] >> 4];
    text += digits[data[i] & 15];
  }
  return text;
}

string Sha256(Descriptors& files, const string& bytes) {
  int transform = files.Keep(socket(AF_ALG, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
  sockaddr_alg address{};
  address.salg_family = AF_ALG;
  std::memcpy(address.salg_type, "hash", sizeof("hash"));
  std::memcpy(address.salg_name, "sha256", sizeof("sha256"));
  Check(bind(transform, reinterpret_cast<sockaddr*>(&address), sizeof(address)));
  int operation = files.Keep(accept4(transform, nullptr, nullptr, SOCK_CLOEXEC));
  unsigned char digest[32];
  Require(send(operation, bytes.data(), bytes.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(bytes.size()) &&
          recv(operation, digest, sizeof(digest), 0) == sizeof(digest), kIo);
  files.Close(operation);
  files.Close(transform);
  return Hex(digest, sizeof(digest));
}

string Field(const string& value) {
  uint64_t length = htobe64(value.size());
  return string(reinterpret_cast<const char*>(&length), sizeof(length)) + value;
}

string Fingerprint(Descriptors& files, const Binding& b) {
  string input = Field("gjc-remote/service-roles/v1");
  for (uid_t id : {b.management, b.bot, b.recovery, b.daemon, b.system}) {
    input += Field("uid:" + to_string(id));
  }
  return Sha256(files, input);
}

string AclText(acl_t acl) {
  Require(acl != nullptr, kDenied);
  ssize_t size = 0;
  char* text = acl_to_text(acl, &size);
  bool valid = text && size >= 0 && size <= 16384;
  string value;
  try {
    if (valid) value.assign(text, size);
  } catch (...) {
    acl_free(text);
    acl_free(acl);
    throw;
  }
  if (text && acl_free(text) != 0) valid = false;
  Require(acl_free(acl) == 0 && valid, kDenied);
  return value;
}

string Security(Descriptors& files, int fd, bool external) {
  string access = Sha256(files, AclText(acl_get_fd(fd)));
  if (!external) return access;
  // Match the store's distinction between an empty default ACL and ENODATA.
  string path = "/proc/self/fd/" + to_string(fd);
  errno = 0;
  acl_t defaults = acl_get_file(path.c_str(), ACL_TYPE_DEFAULT);
  Require(defaults || errno == ENODATA, kDenied);
  return Sha256(files, Field("gjc-remote/service-external-directory-security/v1") +
                       Field(access) + Field(defaults ? AclText(defaults) : "none"));
}

struct stat Stat(int fd) {
  struct stat s{};
  Check(os::fstat(fd, &s));
  return s;
}

auto StatKey(const struct stat& s) {
  return std::make_tuple(s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
                         s.st_size, s.st_mtim.tv_sec, s.st_mtim.tv_nsec,
                         s.st_ctim.tv_sec, s.st_ctim.tv_nsec);
}

using Attribute = std::optional<string>;
Attribute Xattr(int fd, const char* name) {
  char buffer[8192];
  ssize_t size = fgetxattr(fd, name, buffer, sizeof(buffer));
  if (size < 0) {
    if (errno == ENODATA) return std::nullopt;
    if (errno == ERANGE) throw Refusal{kDenied};
    throw SystemError{errno};
  }
  return string(buffer, size);
}

struct Identity {
  dev_t device;
  ino_t inode;
  mode_t mode;
  uid_t uid;
  gid_t gid;
  Attribute access, defaults;

  bool operator==(const Identity& other) const {
    return std::tie(device, inode, mode, uid, gid, access, defaults) ==
           std::tie(other.device, other.inode, other.mode, other.uid, other.gid,
                    other.access, other.defaults);
  }
};

Identity Capture(int fd) {
  const auto s = Stat(fd);
  Identity id{s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
              Xattr(fd, kAccess), Xattr(fd, kDefault)};
  Require(StatKey(s) == StatKey(Stat(fd)));
  return id;
}

string IdentityText(Descriptors& files, int fd, const string& profile) {
  auto id = Capture(fd);
  string hash = Security(files, fd, profile == "service-preserved-container-directory");
  Require(id == Capture(fd));
  return profile + ":" + to_string(id.device) + ":" + to_string(id.inode) + ":" +
         to_string(id.mode) + ":uid:" + to_string(id.uid) + ":" + hash;
}

// Inspect raw entries, not only the effective mode or ACL mask. Linux's
// posix_acl_xattr ABI uses a little-endian version and 8-byte entries.
using Entries = std::map<std::pair<int, uint32_t>, unsigned>;
Entries Decode(const Attribute& raw) {
  Entries entries;
  if (!raw) return entries;
  Require(raw->size() >= 4 && (raw->size() - 4) % 8 == 0, kDenied);
  auto word = [&](size_t offset) {
    uint32_t value;
    std::memcpy(&value, raw->data() + offset, sizeof(value));
    return le32toh(value);
  };
  Require(word(0) == 2, kDenied);
  bool named = false;
  for (size_t i = 4; i < raw->size(); i += 8) {
    int tag = word(i) & 0xffff;
    unsigned permissions = word(i) >> 16;
    uint32_t id = word(i + 4);
    bool qualified = tag == ACL_USER || tag == ACL_GROUP;
    named |= qualified;
    Require((qualified || tag == ACL_USER_OBJ || tag == ACL_GROUP_OBJ ||
             tag == ACL_MASK || tag == ACL_OTHER) && (qualified == (id != UINT32_MAX)) &&
            permissions <= 7 && entries.emplace(std::make_pair(tag, id), permissions).second, kDenied);
  }
  for (int tag : {ACL_USER_OBJ, ACL_GROUP_OBJ, ACL_OTHER}) {
    Require(entries.count({tag, UINT32_MAX}), kDenied);
  }
  Require(!named || entries.count({ACL_MASK, UINT32_MAX}), kDenied);
  return entries;
}

void VerifyAnchor(int fd, const Binding& b) {
  auto s = Stat(fd);
  Require(S_ISDIR(s.st_mode) && s.st_uid == 0 && !(s.st_mode & 07022), kDenied);
  auto access = Decode(Xattr(fd, kAccess));
  auto defaults = Decode(Xattr(fd, kDefault));
  for (auto entries : {&access, &defaults}) {
    for (const auto& [key, permissions] : *entries) {
      Require(key.first == ACL_USER_OBJ || !(permissions & 2), kDenied);
    }
  }
  auto mask = access.find({ACL_MASK, UINT32_MAX});
  for (auto uid : {b.bot, b.daemon}) {
    auto user = access.find({ACL_USER, uid});
    unsigned permissions = user == access.end() ? s.st_mode & 7 : user->second & mask->second;
    Require(permissions & 1, kDenied);
  }
  Require(StatKey(s) == StatKey(Stat(fd)));
}

void VerifyRoles(int fd, const Binding& b, bool container = false, bool directory = true) {
  auto s = Stat(fd);
  mode_t expected_mode = directory ? S_IFDIR | 0770 : S_IFREG | 0660;
  Require(s.st_mode == expected_mode && s.st_uid == b.management &&
          (directory || s.st_nlink == 1), kDenied);
  unsigned mode = directory ? 7 : 6;
  Entries expected{{{ACL_USER_OBJ, UINT32_MAX}, mode}, {{ACL_GROUP_OBJ, UINT32_MAX}, 0},
                   {{ACL_MASK, UINT32_MAX}, mode}, {{ACL_OTHER, UINT32_MAX}, 0},
                   {{ACL_USER, b.recovery}, mode}, {{ACL_USER, b.system}, mode}};
  if (container) {
    expected[{ACL_USER, b.bot}] = 5;
    expected[{ACL_USER, b.daemon}] = 5;
  }
  Require(Decode(Xattr(fd, kAccess)) == expected && !Xattr(fd, kDefault), kDenied);
  Require(StatKey(s) == StatKey(Stat(fd)));
}

string ReadWitness(int fd, const Binding& b) {
  VerifyRoles(fd, b, false, false);
  auto before = Stat(fd);
  Require(before.st_size > 0 && before.st_size <= 65536);
  string text(before.st_size, '\0');
  for (size_t offset = 0; offset < text.size();) {
    ssize_t size = pread(fd, text.data() + offset, text.size() - offset, offset);
    if (size < 0) throw SystemError{errno};
    Require(size > 0);
    offset += size;
  }
  Require(StatKey(before) == StatKey(Stat(fd)));
  return text;  // compared byte-for-byte, including the terminal LF
}

struct Witness {
  int parent;
  const char* name;
  int fd;
  Identity id;
  string text;
};

struct Operation {
  const Binding& b;
  Result& result;
  Descriptors files;
  int parents[4]{};
  Identity parent_ids[4]{};
  int control = -1;
  Identity control_id{};
  int children[std::size(kChildren)]{};
  Identity child_ids[std::size(kChildren)]{};
  Witness witnesses[2]{};

  Operation(const Binding& binding, Result& r) : b(binding), result(r), files(r) {}

  void Named(int parent, const char* name, const Identity& expected) {
    int fd = files.Open(parent, name);
    Require(Capture(fd) == expected);
    files.Close(fd);
  }

  void VerifyParent(size_t i) {
    if (i < 3) VerifyAnchor(parents[i], b);
    else VerifyRoles(parents[i], b, true);
  }

  void Revalidate() {
    for (size_t i = 0; i < 4; ++i) {
      VerifyParent(i);
      Require(Capture(parents[i]) == parent_ids[i]);
      Named(i ? parents[i - 1] : AT_FDCWD, kParents[i], parent_ids[i]);
    }
    VerifyRoles(control, b);
    Require(Capture(control) == control_id);
    Named(parents[3], "service-control", control_id);
    for (size_t i = 0; i < std::size(kChildren); ++i) {
      VerifyRoles(children[i], b);
      Require(Capture(children[i]) == child_ids[i]);
      Named(control, kChildren[i], child_ids[i]);
    }
    for (const auto& w : witnesses) {
      int named = files.Open(w.parent, w.name, false);
      Require(Capture(named) == w.id && Capture(w.fd) == w.id &&
              ReadWitness(named, b) == w.text && ReadWitness(w.fd, b) == w.text);
      files.Close(named);
    }
  }

  void Absent() {
    struct stat s{};
    if (fstatat(parents[3], "host-state", &s, AT_SYMLINK_NOFOLLOW) == 0) throw Refusal{kExists};
    if (errno != ENOENT) throw SystemError{errno};
  }

  void OpenJoin() {
    for (size_t i = 0; i < 4; ++i) {
      parents[i] = files.Open(i ? parents[i - 1] : AT_FDCWD, kParents[i]);
      VerifyParent(i);
      parent_ids[i] = Capture(parents[i]);
    }
    int lib = parents[2], container = parents[3];
    control = files.Open(container, "service-control");
    VerifyRoles(control, b);
    control_id = Capture(control);
    Require(control_id.device == b.device && control_id.inode == b.inode);
    string roles = Fingerprint(files, b);
    int cw = files.Open(lib, kContainerWitness, false);
    string container_text = ReadWitness(cw, b);
    const string prefix = "GJC_REMOTE_SERVICE_CONTAINER_V1\nvar-lib-gjc-remote\ngjc-remote\nmanaged\n";
    Require(container_text.compare(0, prefix.size(), prefix) == 0);
    string nonce = container_text.substr(prefix.size(), 32);
    string internal = IdentityText(files, container, "service-internal-container-directory");
    Require(Nonce(nonce) && container_text == prefix + nonce + "\n" + roles + "\n" +
            IdentityText(files, lib, "service-preserved-container-directory") + "\n" + internal + "\n");
    int rw = files.Open(container, kRootWitness, false);
    string root_text = ReadWitness(rw, b);
    string expected = string("GJC_REMOTE_SERVICE_ROOT_V1\ncontrol\n") + kControl + "\n" +
        b.nonce + "\n" + roles + "\n" + internal + "\n" +
        IdentityText(files, control, "service-control-directory") + "\n7\n";
    for (size_t i = 0; i < std::size(kChildren); ++i) {
      const char* name = kChildren[i];
      int child = files.Open(control, name);
      VerifyRoles(child, b);
      children[i] = child;
      child_ids[i] = Capture(child);
      expected += string(name) + "\t" + IdentityText(files, child, "service-control-directory") + "\n";
    }
    Require(root_text == expected);
    witnesses[0] = {lib, kContainerWitness, cw, Capture(cw), container_text};
    witnesses[1] = {container, kRootWitness, rw, Capture(rw), root_text};
    Revalidate();
    Absent();
  }

  void Changed(int status) {
    Check(status);
    ++result.writes;
  }

  void MakePrivate(int fd) {
    Changed(fchmod(fd, 0700));
    for (auto name : {kAccess, kDefault}) {
      int status = os::fremovexattr(fd, name);
      if (status < 0 && errno == ENODATA) continue;
      Changed(status);
    }
  }

  void VerifyPrivate(int fd, uid_t uid, std::optional<gid_t> gid = {}) {
    auto s = Stat(fd);
    Require(s.st_mode == (S_IFDIR | 0700) && s.st_uid == uid && (!gid || s.st_gid == *gid) &&
            !Xattr(fd, kAccess) && !Xattr(fd, kDefault), kDenied);
    Require(StatKey(s) == StatKey(Stat(fd)));
  }

  void Empty(int fd) {
    auto before = Stat(fd);
    // Fresh open description for each scan (dup would share the old offset).
    int copy = Check(os::openat(fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    DIR* stream = fdopendir(copy);
    if (!stream) {
      int error = errno;
      files.Closed(os::close(copy));
      throw SystemError{error};
    }
    bool empty = true;
    errno = 0;
    while (auto* entry = readdir(stream)) {
      if (std::strcmp(entry->d_name, ".") && std::strcmp(entry->d_name, "..")) {
        empty = false;
        break;
      }
    }
    int error = errno;
    files.Closed(closedir(stream));
    Require(!result.close_failed, kManual);
    if (error) throw SystemError{error};
    Require(empty && StatKey(before) == StatKey(Stat(fd)));
  }

  void VerifyPublished(int fd, const Identity& id, gid_t gid) {
    int named = files.Open(parents[3], "host-state");
    Require(Capture(named) == id && Capture(fd) == id);
    VerifyPrivate(named, b.daemon, gid);
    VerifyPrivate(fd, b.daemon, gid);
    Empty(fd);
    files.Close(named);
  }

  void Run() {
    struct passwd account{}, *found = nullptr;
    char buffer[65536];
    int error = os::getpwnam_r("gjc-daemon", &account, buffer, sizeof(buffer), &found);
    if (error) throw SystemError{error};
    Require(found && found->pw_uid == b.daemon && found->pw_gid != UINT32_MAX, kDenied);
    gid_t gid = found->pw_gid;
    OpenJoin();
    int lib = parents[2], container = parents[3];
    unsigned char random[16];
    Require(getrandom(random, sizeof(random), 0) == sizeof(random), kIo);
    string name = ".gjc-host-state-" + Hex(random, sizeof(random));
    result.temporary = "unknown";
    Changed(os::mkdirat(lib, name.c_str(), 0700));
    result.temporary = "retained";
    int staging = files.Open(lib, name.c_str());
    auto s = Stat(staging);
    Require(s.st_uid == 0 && S_ISDIR(s.st_mode));
    MakePrivate(staging);
    VerifyPrivate(staging, 0);
    Identity staging_id = Capture(staging);
    Changed(os::mkdirat(staging, "payload", 0700));
    int payload = files.Open(staging, "payload");
    Changed(os::fchown(payload, b.daemon, gid));
    MakePrivate(payload);
    VerifyPrivate(payload, b.daemon, gid);
    Empty(payload);
    Identity id = Capture(payload);
    Check(os::fsync(payload));
    Check(os::fsync(staging));
    Check(os::fsync(lib));
    Revalidate();
    Named(lib, name.c_str(), staging_id);
    Named(staging, "payload", id);
    Absent();
    Changed(os::renameat2(staging, "payload", container, "host-state", RENAME_NOREPLACE));
    Check(os::fsync(container));
    Check(os::fsync(staging));
    Revalidate();
    VerifyPublished(payload, id, gid);
    VerifyPrivate(staging, 0);
    Require(Capture(staging) == staging_id);
    Empty(staging);
    Named(lib, name.c_str(), staging_id);
    // No rollback/adoption. Only remove our verified empty staging directory.
    result.temporary = "unknown";
    result.ambiguous = true;
    Changed(os::unlinkat(lib, name.c_str(), AT_REMOVEDIR));
    result.temporary = "removed";
    result.ambiguous = false;
    Check(os::fsync(lib));
    Revalidate();
    VerifyPublished(payload, id, gid);
    result.device = id.device;
    result.inode = id.inode;
    result.owner = b.daemon;
  }
};

Result Prepare(string_view input) {
  Result result;
  try {
    Require(!input.empty() && input.size() <= kMaxInput, kInvalid);
    Binding binding = Request{input}.Parse();
    Require(os::Root(), kDenied);
    Operation(binding, result).Run();  // drain retained descriptors before replying
  } catch (Refusal error) {
    result.failure = error.code;
    if (result.writes && error.code != kExists) result.ambiguous = true;
  } catch (SystemError error) {
    result.SystemFailure(error.number);
  } catch (...) {
    result.failure = kIo;
    result.ambiguous = true;
  }
  if (result.close_failed) result.failure = kManual;
  return result;
}
}  // namespace

#ifndef GJC_HOST_STATE_TEST
int main(int argc, char**) {
  char input[kMaxInput + 1];
  size_t size = 0;
  if (argc == 1) {
    while (size < sizeof(input)) {
      ssize_t count = read(STDIN_FILENO, input + size, sizeof(input) - size);
      if (count < 0 && errno == EINTR) continue;
      if (count < 0) size = 0;
      if (count <= 0) break;
      size += count;
    }
  }
  Result result = Prepare({input, size});
  string reply = result.Reply();
  if (write(STDOUT_FILENO, reply.data(), reply.size()) != static_cast<ssize_t>(reply.size())) return 1;
  return result.failure ? 1 : 0;
}
#endif
