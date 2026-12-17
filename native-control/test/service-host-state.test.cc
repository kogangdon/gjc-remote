// Compile this translation unit alone. Run as an ordinary user in a temporary
// working directory. No credential changes, production roots or services.
#ifdef NDEBUG
#error This test harness requires assertions.
#endif
#include <dirent.h>
#include <fcntl.h>
#include <pwd.h>
#include <sys/acl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <cassert>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <string_view>

namespace {
namespace fs = std::filesystem;
using std::string;
using std::string_view;

void SetAcl(const fs::path& path, const char* text, acl_type_t type = ACL_TYPE_ACCESS) {
  acl_t acl = acl_from_text(text);
  assert(acl && acl_valid(acl) == 0);
  assert(acl_set_file(path.c_str(), type, acl) == 0);
  assert(acl_free(acl) == 0);
}

ino_t Inode(const fs::path& path) {
  struct stat s{};
  assert(lstat(path.c_str(), &s) == 0);
  return s.st_ino;
}

struct Model {
  fs::path root, lib, container, target;
  std::set<ino_t> anchors;
  ino_t payload = 0, foreign = 0;
  int root_fd = -1, removals = 0, syncs = 0;
  bool published = false;
  string fault;
} model;

int Fail(int error = EIO) {
  errno = error;
  return -1;
}

namespace os {
bool Root() { return true; }

int getpwnam_r(const char* name, struct passwd* entry, char*, size_t, struct passwd** found) {
  assert(string_view(name) == "gjc-daemon");
  entry->pw_uid = model.fault == "account" ? 1004 : 1003;
  entry->pw_gid = 2003;
  *found = entry;
  return 0;
}

int openat(int parent, const char* name, int flags) {
  assert((flags & O_NOFOLLOW) && (flags & O_CLOEXEC) && (flags & O_NONBLOCK));
  if (parent == AT_FDCWD) {
    assert(string_view(name) == "/");
    int fd = ::open(model.root.c_str(), flags);
    if (model.root_fd == -1) model.root_fd = fd;
    return fd;
  }
  assert(name[0] != '/');
  return ::openat(parent, name, flags);
}

int fstat(int fd, struct stat* s) {
  int status = ::fstat(fd, s);
  if (!status) {
    s->st_uid = model.anchors.count(s->st_ino) ? 0 : 1000;
    if (s->st_ino == model.payload) {
      s->st_uid = 1003;
      s->st_gid = 2003;
    }
  }
  return status;
}

int mkdirat(int parent, const char* name, mode_t mode) {
  assert(mode == 0700);
  int status = ::mkdirat(parent, name, mode);
  if (!status && string_view(name) != "payload") {
    assert(string_view(name).find(".gjc-host-state-") == 0);
    model.anchors.insert(Inode(model.lib / name));
    if (model.fault == "lost-mkdir") return Fail();
  }
  return status;
}

int fchown(int fd, uid_t uid, gid_t gid) {
  assert(uid == 1003 && gid == 2003);
  if (model.fault == "chown") return Fail(EPERM);
  struct stat s{};
  assert(::fstat(fd, &s) == 0);
  model.payload = s.st_ino;
  if (model.fault == "anchor-race") {
    fs::rename(model.root / "var", model.root / "old");
    fs::create_directory(model.root / "var");
  }
  if (model.fault == "witness-race") {
    auto path = model.container / ".gjc-service-control-root.v1";
    fs::rename(path, model.container / "old");
    fs::copy_file(model.container / "old", path);
  }
  if (model.fault == "witness-content") {
    std::ofstream(model.lib / ".gjc-service-var-lib-container.v1", std::ios::app) << "bad\n";
  }
  if (model.fault == "child-race") {
    auto control = model.container / "service-control";
    fs::rename(control / "floor", control / "old");
    fs::create_directory(control / "floor");
  }
  return 0;
}

int fremovexattr(int fd, const char* name) {
  // Some filesystems return success even when there was no ACL to remove.
  int status = ::fremovexattr(fd, name);
  if (!status) ++model.removals;
  return status;
}

int fsync(int fd) {
  ++model.syncs;
  if (model.fault == "sync" && model.syncs == 4) return Fail();
  return ::fsync(fd);
}

int renameat2(int src, const char* old_name, int dst, const char* new_name, unsigned flags) {
  assert(flags == RENAME_NOREPLACE && string_view(old_name) == "payload" &&
         string_view(new_name) == "host-state" && model.syncs == 3);
  if (model.fault == "collision") {
    fs::create_directory(model.target);
    model.foreign = Inode(model.target);
  }
  int status = ::renameat2(src, old_name, dst, new_name, flags);
  if (status) return status;
  model.published = true;
  if (model.fault == "lost-rename") return Fail();
  if (model.fault == "swap") {
    fs::rename(model.target, model.container / "published");
    fs::create_directory(model.target);
    model.foreign = Inode(model.target);
  }
  if (model.fault == "access" || model.fault == "defaults") {
    SetAcl(model.target, "u::rwx,u:1050:rwx,g::---,m::---,o::---",
           model.fault == "access" ? ACL_TYPE_ACCESS : ACL_TYPE_DEFAULT);
  }
  if (model.fault == "nonempty") std::ofstream(model.target / "foreign") << "keep";
  return 0;
}

int unlinkat(int parent, const char* name, int flags) {
  assert(model.published && flags == AT_REMOVEDIR && model.syncs == 5);
  assert(string_view(name).find(".gjc-host-state-") == 0);
  int status = ::unlinkat(parent, name, flags);
  if (!status && model.fault == "lost-rmdir") return Fail();
  return status;
}

int close(int fd) {
  assert(::close(fd) == 0);
  if ((model.fault == "terminal-close" && fd == model.root_fd) ||
      (model.fault == "close" && model.published)) return Fail();
  return 0;
}
}  // namespace os
}  // namespace

#define GJC_HOST_STATE_TEST
#include "../src/service-host-state.cc"

namespace {
void Managed(const fs::path& path, bool container = false) {
  fs::create_directory(path);
  SetAcl(path, container ? "u::rwx,u:0:rwx,u:1001:r-x,u:1002:rwx,u:1003:r-x,g::---,m::rwx,o::---"
                         : "u::rwx,u:0:rwx,u:1002:rwx,g::---,m::rwx,o::---");
}

void Save(const fs::path& path, const string& text) {
  std::ofstream(path) << text;
  SetAcl(path, "u::rw-,u:0:rw-,u:1002:rw-,g::---,m::rw-,o::---");
}

// Producer vectors, not values computed by the operation under test. Generated
// with node:crypto SHA-256 and Buffer.writeBigUInt64BE(byteLength) before each
// field (addon.cc HashField, ServiceStoreRolesFingerprint, CaptureExternalAncestorIdentity).
// Role fields: gjc-remote/service-roles/v1, uid:1000, uid:1001, uid:1002,
// uid:1003, uid:0. Anchor access hash is over the literal 0755 libacl text.
constexpr char kProducerRoles[] =
    "99a3b2f30e1ce067ea5dbd74e45b37cb06e0511431443bc5c5832e2edccfd403";
constexpr char kAnchorAccess[] =
    "f90b250b5bd867015e779f378b7f03e300be51d7cdaa8954c7877276d0ed3d63";
constexpr char kEmptyDefault[] =
    "ee94cfaf5cb9d51020dee38aa35a268652544502d6875f294cbd72ab69b728c5";
constexpr char kMissingDefault[] =
    "a67d6c2ef6ecdfefa57f639e9a14d754633fc620b118e33794cefc091f9b7909";

// Named ACLs use the host's NSS spelling, so take their text directly from
// libacl, independently of the helper's descriptor and serialization code.
string ProducerAcl(const fs::path& path, acl_type_t type) {
  acl_t acl = acl_get_file(path.c_str(), type);
  if (!acl) {
    assert(type == ACL_TYPE_DEFAULT && errno == ENODATA);
    return "none";
  }
  ssize_t length = 0;
  char* text = acl_to_text(acl, &length);
  assert(text && length >= 0);
  string result(text, length);
  assert(acl_free(text) == 0);
  assert(acl_free(acl) == 0);
  return result;
}

string ProducerAnchorHash(Descriptors& files) {
  string access = ProducerAcl(model.lib, ACL_TYPE_ACCESS);
  assert(access == "user::rwx\ngroup::r-x\nother::r-x\n");
  assert(Sha256(files, access) == kAnchorAccess);
  string defaults = ProducerAcl(model.lib, ACL_TYPE_DEFAULT);
  if (defaults.empty()) return kEmptyDefault;
  if (defaults == "none") return kMissingDefault;
  // The inherited ACL scenario includes a host-dependent user name.
  string encoded;
  for (string_view field : {string_view("gjc-remote/service-external-directory-security/v1"),
                            string_view(kAnchorAccess), string_view(defaults)}) {
    for (int shift = 56; shift >= 0; shift -= 8) {
      encoded += static_cast<char>((uint64_t(field.size()) >> shift) & 255);
    }
    encoded += field;
  }
  return Sha256(files, encoded);
}

string Fixture(const string& fault) {
  model = Model{};
  model.fault = fault;
  char root[] = "fixture-XXXXXX";
  assert(mkdtemp(root));
  model.root = root;
  model.lib = model.root / "var/lib";
  model.container = model.lib / "gjc-remote";
  model.target = model.container / "host-state";
  auto control = model.container / "service-control";
  fs::create_directories(model.lib);
  for (auto path : {model.root, model.root / "var", model.lib}) {
    model.anchors.insert(Inode(path));
    assert(chmod(path.c_str(), 0755) == 0);
  }
  Managed(model.container, true);
  Managed(control);
  if (fault == "inherited") {
    SetAcl(model.lib, "u::rwx,u:1050:r-x,g::---,m::r-x,o::r-x", ACL_TYPE_DEFAULT);
  }
  Result result;
  Descriptors files(result);
  struct stat metadata{};
  assert(stat(control.c_str(), &metadata) == 0);
  Binding b{metadata.st_dev, metadata.st_ino, 1001, 1003, 1000, 1002, 0, string(32, 'c')};
  // ServiceStoreIdentityText: real fixture device/inode, fixed decimal
  // S_IFDIR|0755 and S_IFDIR|0770 modes and modeled root/management owners.
  auto physical = [&](const fs::path& path) {
    return to_string(metadata.st_dev) + ":" + to_string(Inode(path));
  };
  auto managed = [&](const fs::path& path) {
    return physical(path) + ":16888:uid:1000:" + Sha256(files, ProducerAcl(path, ACL_TYPE_ACCESS));
  };
  string anchor = "service-preserved-container-directory:" + physical(model.lib) +
                  ":16877:uid:0:" + ProducerAnchorHash(files);
  string internal = "service-internal-container-directory:" + managed(model.container);
  auto cw = model.lib / ".gjc-service-var-lib-container.v1";
  auto rw = model.container / ".gjc-service-control-root.v1";
  Save(cw, "GJC_REMOTE_SERVICE_CONTAINER_V1\nvar-lib-gjc-remote\ngjc-remote\nmanaged\n" +
           string(32, 'b') + "\n" + kProducerRoles + "\n" + anchor + "\n" + internal + "\n");
  string text = "GJC_REMOTE_SERVICE_ROOT_V1\ncontrol\n/var/lib/gjc-remote/service-control\n" +
                b.nonce + "\n" + kProducerRoles + "\n" + internal + "\nservice-control-directory:" +
                managed(control) + "\n7\n";
  // ServiceRootWitnessContent serializes the producer's directory map in key order.
  for (const char* name : {"floor", "locks", "manifest", "manual", "reference", "tombstone", "transaction"}) {
    Managed(control / name);
    text += string(name) + "\tservice-control-directory:" + managed(control / name) + "\n";
  }
  Save(rw, text);
  if (fault == "inode") ++b.inode;
  if (fault == "nonce") b.nonce.assign(32, 'f');
  if (fault == "roles") b.management = 1050;
  if (fault == "missing") fs::remove(cw);
  if (fault == "hardlink") fs::create_hard_link(rw, model.container / "link");
  if (fault == "writable") assert(chmod(model.lib.c_str(), 0757) == 0);
  if (fault == "masked") SetAcl(model.lib, "u::rwx,u:1050:rwx,g::r-x,m::r-x,o::r-x");
  if (fault == "link") {
    fs::rename(control, model.container / "old");
    fs::create_directory_symlink("old", control);
  }
  if (fault == "child") {
    fs::rename(control / "floor", control / "old");
    Managed(control / "floor");
  }
  if (fault == "directory") fs::create_directory(model.target);
  if (fault == "symlink") fs::create_symlink("missing", model.target);
  if (fault == "file") std::ofstream(model.target) << "keep";
  if (fault == "fifo") assert(mkfifo(model.target.c_str(), 0600) == 0);
  if (fs::symlink_status(model.target).type() != fs::file_type::not_found) model.foreign = Inode(model.target);
  model.root_fd = -1;
  return R"({"controlRoot":{"device":")" + to_string(b.device) + R"(","inode":")" + to_string(b.inode) +
         R"(","path":"/var/lib/gjc-remote/service-control","platform":"linux","roles":{)"
         R"("bot":{"kind":"uid","value":"uid:1001"},"daemon":{"kind":"uid","value":"uid:1003"},)"
         R"("management":{"kind":"uid","value":"uid:)" + to_string(b.management) +
         R"("},"recovery":{"kind":"uid","value":"uid:1002"},"system":{"kind":"uid","value":"uid:0"}},)"
         R"("rootNonce":")" + b.nonce + R"("},"schemaVersion":1})";
}

int FdCount() {
  int count = 0;
  for ([[maybe_unused]] const auto& entry : fs::directory_iterator("/proc/self/fd")) ++count;
  return count;
}

void Scenario(const string& fault, int writes, const char* temporary, bool ambiguous,
              const char* code = nullptr) {
  string request = Fixture(fault);
  int descriptors = FdCount();
  Result r = Prepare(request);
  assert(FdCount() == descriptors);
  if (r.writes != writes + model.removals || bool(r.failure) != (writes != 7 || code != nullptr)) {
    std::cerr << fault << ": " << r.Reply();
    std::abort();
  }
  assert(r.ambiguous == ambiguous && string_view(r.temporary) == temporary);
  if (code) assert(r.failure && string_view(r.failure) == code);
  assert(r.close_failed == (fault == "close" || fault == "terminal-close"));
  if (model.foreign) assert(Inode(model.target) == model.foreign);
  else if (model.published) assert(Inode(model.target) == model.payload);
  else assert(!fs::exists(model.target));
  auto lib = fault == "anchor-race" ? model.root / "old/lib" : model.lib;
  int staging = 0;
  for (const auto& entry : fs::directory_iterator(lib)) {
    if (entry.path().filename().string().find(".gjc-host-state-") == 0) ++staging;
  }
  assert(staging == (string_view(temporary) == "retained" || fault == "lost-mkdir"));
  if (!r.failure) {
    assert(model.syncs == 6 && r.inode == model.payload && r.owner == 1003);
    assert(fs::is_empty(model.target));
    struct stat s{};
    assert(stat(model.target.c_str(), &s) == 0 && s.st_mode == (S_IFDIR | 0700));
    for (auto name : {kAccess, kDefault}) {
      assert(getxattr(model.target.c_str(), name, nullptr, 0) == -1 && errno == ENODATA);
    }
    if (fault == "inherited") assert(model.removals >= 2);
    std::cout << r.Reply();
  }
  fs::remove_all(model.root);
}
}  // namespace

int main() {
  if (!getuid() || !geteuid() || getuid() != geteuid() || getgid() != getegid()) return 1;
  Scenario("success", 7, "removed", false);
  Scenario("inherited", 7, "removed", false);
  for (auto name : {"directory", "symlink", "file", "fifo"}) Scenario(name, 0, "absent", false, kExists);
  for (auto name : {"inode", "nonce", "missing", "hardlink", "writable", "masked", "link", "child", "account"}) {
    Scenario(name, 0, "absent", false);
  }
  Scenario("roles", 0, "absent", false, kDenied);
  Scenario("collision", 5, "retained", false, kExists);
  for (auto name : {"anchor-race", "witness-race", "witness-content", "child-race"}) {
    Scenario(name, 5, "retained", true);
  }
  for (auto name : {"swap", "access", "defaults", "nonempty", "sync"}) Scenario(name, 6, "retained", true);
  Scenario("chown", 3, "retained", false, kDenied);
  Scenario("close", 6, "retained", true, kManual);
  Scenario("terminal-close", 7, "removed", true, kManual);
  Scenario("lost-mkdir", 0, "unknown", true, kIo);
  Scenario("lost-rename", 5, "retained", true, kIo);
  Scenario("lost-rmdir", 6, "unknown", true, kIo);
}
