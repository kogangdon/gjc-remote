// Private non-root policy harness. No credentials or service paths are used.
#include <node_api.h>
#include <grp.h>
#include <pwd.h>
#include <unistd.h>
#include <cerrno>
#include <sys/stat.h>
#include <sys/acl.h>
#include <acl/libacl.h>
#include <cstring>
#include <vector>

namespace {
bool PrivateFixture() {
  struct stat st{};
  return getuid() == 1000 && geteuid() == 1000 && fstat(fixtureFd, &st) == 0 &&
      S_ISDIR(st.st_mode) && st.st_uid == 1000 && (st.st_mode & 07777) == 0700 &&
      st.st_dev == fixtureDevice && st.st_ino == fixtureInode;
}

// libacl's default ACL rendering may resolve named principals through NSS.
char* FixtureAclText(acl_t acl, ssize_t* length) {
  auto* text = acl_to_any_text(acl, nullptr, '\n', TEXT_NUMERIC_IDS);
  if (text && length) *length = static_cast<ssize_t>(std::strlen(text));
  return text;
}

#ifdef GJC_INSTALL_SESSION_V3
int FixtureSync(int fd);
int FixtureAcl(int fd, acl_t acl);
int FixtureStatx(int fd, const char* path, int flags, unsigned mask, struct statx* result);
#define statx(...) FixtureStatx(__VA_ARGS__)
#define acl_set_fd FixtureAcl
#else
struct Barrier {
  int fd;
  mode_t mode;
  off_t size;
};
std::vector<Barrier> barriers;
unsigned failAt = 0;
size_t readSize = 0, reads = 0;
bool grow = false;

int FixtureSync(int fd) {
  struct stat st{};
  if (fstat(fd, &st) != 0 || fsync(fd) != 0) return -1;
  barriers.push_back({fd, st.st_mode, st.st_size});
  // Report failure after a possible durable mutation.
  if (barriers.size() == failAt) {
    errno = EIO;
    return -1;
  }
  return 0;
}

ssize_t FixtureRead(int fd, void* bytes, size_t size) {
  if (++reads == 1) {
    readSize = size;
    if (grow && pwrite(fd, "x", 1, 0) != 1) return -1;
  }
  return read(fd, bytes, size);
}
#endif

unsigned rootChecks = 0, lookups = 0, groupLists = 0;
uid_t mismatched = 0;
bool missing = false, oversized = false, groupFailure = false, member = false;
int FixtureLookup(uid_t uid, passwd* record, char* buffer, size_t, passwd** result) {
  ++lookups;
  if (oversized) return ERANGE;
  record->pw_uid = uid == mismatched ? uid + 1 : uid;
  record->pw_gid = getegid();
  buffer[0] = 0;
  record->pw_name = buffer;
  *result = missing ? nullptr : record;
  return 0;
}
int FixtureGroups(const char*, gid_t, gid_t* groups, int* size) {
  ++groupLists;
  if (groupFailure) return -1;
  *size = 1;
  groups[0] = member ? getegid() : getegid() + 1;
  return 1;
}
}  // namespace

#define getpwuid_r FixtureLookup
#define getpwuid(uid) (static_cast<void>(uid), static_cast<struct passwd*>(nullptr))
#define getgrouplist FixtureGroups
#define acl_to_text FixtureAclText
#define fsync FixtureSync
#pragma push_macro("NAPI_MODULE")
#undef NAPI_MODULE
#define NAPI_MODULE(module, initializer)
#include "owned-addon.cc"
#pragma pop_macro("NAPI_MODULE")
#undef getpwuid_r
#undef getpwuid
#undef getgrouplist
#undef acl_to_text

#ifdef GJC_INSTALL_SESSION_V3
// The private copy of Init runs the real kernel and descriptor-intrinsics
// preflight, then returns only InstallFixtureInit's bounded export table.
NAPI_MODULE(NODE_GYP_MODULE_NAME, Init)
#else
namespace {
#define CHECK(test) do { if (!(test)) { napi_throw_error(env, nullptr, #test); return nullptr; } } while (false)

bool FixtureFinish(ServiceStoreHandle* writer, ServiceAclProfile final_profile,
                   const std::string& digest, uint32_t* count) {
  // No privileged service root or lock in this fixture.
  const auto RevalidateServiceArtifactStream = [](ServiceStoreHandle* file) {
    ServiceStoreIdentity identity;
    return CaptureServiceStoreIdentity(file->object, file->roles, file->profile, &identity) &&
        SameServiceStoreIdentity(identity, file->identity);
  };
#include "finish.inc"
#undef fsync
  *count = writes;
  return valid;
}

napi_value CheckIo(napi_env env, napi_value exports, int base, uid_t user) {
  using Profile = ServiceAclProfile;
  const InventoryRoles control{geteuid(), user, user + 1, user + 2, 0};
  const InventoryRoles artifact{user, user + 1, user + 2, user + 3, geteuid()};
  ServiceStoreIdentity identity;
  uint32_t writes;
  for (auto profile : {Profile::StagingFile, Profile::ControlFile}) {
    const bool staging = profile == Profile::StagingFile;
    for (size_t size : {0u, 3u}) {
      const std::vector<uint8_t> bytes(size, 42);
      const unsigned syncs = staging && !size ? 1 : 2;
      for (unsigned failure = 0; failure <= syncs + 1; ++failure) {
        int fd = -1;
        barriers.clear();
        failAt = failure;
        writes = 0;
        const bool ok = CreateServiceStoreFile(base, "create", staging ? artifact : control,
            profile, bytes, &identity, &writes, &fd) && FlushServiceStoreDirectory(base);
        CHECK(ok == !failure && barriers.size() == (failure ? failure : syncs + 1));
        CHECK(S_ISREG(barriers[0].mode) && barriers[0].size == 0);
        if (syncs == 2 && failure != 1) {
          CHECK(barriers[1].fd == barriers[0].fd && barriers[1].size == static_cast<off_t>(size));
        }
        const bool created = !failure || failure > syncs;
        CHECK(writes == (created && size ? 3u : 2u));
        if (created) {
          CHECK(fd == barriers[0].fd && lseek(fd, 0, SEEK_CUR) == 0);
          CHECK(barriers.back().fd == base && S_ISDIR(barriers.back().mode));
          CHECK(close(fd) == 0);
        } else {
          CHECK(fd == -1);
        }
        CHECK(unlinkat(base, "create", 0) == 0);
      }
    }
  }

  ServiceStoreHandle parent;
  parent.roles = artifact;
  parent.object = base;
  parent.root_kind = "staging";
  for (auto profile : {Profile::StagingFile, Profile::ReleaseFile, Profile::ReleaseExecutable}) {
    const bool seal = profile != Profile::StagingFile;
    const unsigned syncs = seal ? 3 : 2;
    for (size_t size : {0u, 3u}) {
      const std::vector<uint8_t> bytes(size, 42);
      std::string digest;
      CHECK(HashServiceStoreBytes(bytes, &digest));
      for (unsigned failure = 0; failure <= syncs; ++failure) {
        ServiceStoreHandle writer;
        writer.parent = &parent;
        writer.roles = artifact;
        writer.profile = Profile::StagingFile;
        writer.stream_limit = size;
        failAt = writes = 0;
        CHECK(CreateServiceStoreFile(base, "finish", artifact, writer.profile, {},
                                     &writer.identity, &writes, &writer.object));
        const int fd = writer.object;
        CHECK(!size || write(fd, bytes.data(), size) == static_cast<ssize_t>(size));
        barriers.clear();
        failAt = failure;
        reads = 0;
        CHECK(FixtureFinish(&writer, profile, digest, &writes) == !failure);
        CHECK(barriers.size() == (failure ? failure : syncs));
        CHECK(barriers[0].fd == fd && (barriers[0].mode & S_IWUSR) &&
              barriers[0].size == static_cast<off_t>(size));
        CHECK(writes == (seal && failure != 1 ? 1u : 0u));
        if (writes) {
          CHECK(barriers[1].fd == fd && !(barriers[1].mode & S_IWUSR));
          CHECK(bool(barriers[1].mode & S_IXUSR) == (profile == Profile::ReleaseExecutable));
        }
        if (!failure || failure == syncs) CHECK(barriers.back().fd == base);
        if (failure) {
          CHECK(reads == 0);
        } else {
          CHECK(readSize == (size ? size : 1) && reads == (size ? 2u : 1u));
          CHECK(lseek(fd, 0, SEEK_CUR) == 0);
        }
        CHECK(close(fd) == 0 && unlinkat(base, "finish", 0) == 0);
      }
    }
  }
  failAt = writes = 0;
  int fd = -1;
  CHECK(CreateServiceStoreFile(base, "hash", artifact, Profile::StagingFile, {},
                               &identity, &writes, &fd));
  ServiceStoreFileFacts facts;
  reads = 0;
  grow = true;
  CHECK(!HashRetainedServiceArtifact(fd, &parent, false, 1, &facts));
  grow = false;
  CHECK(readSize == 1 && reads == 1);
  constexpr size_t limit = 1024 * 1024;
  CHECK(ftruncate(fd, limit + 1) == 0);
  reads = 0;
  CHECK(!HashRetainedServiceArtifact(fd, &parent, false, limit, &facts) && reads == 0);
  CHECK(HashRetainedServiceArtifact(fd, &parent, false, limit + 1, &facts));
  CHECK(readSize == limit && reads == 3 && facts.size == limit + 1);
  CHECK(close(fd) == 0 && unlinkat(base, "hash", 0) == 0);
  ServiceSetUint32(env, exports, "ioChecks", 1);
  return exports;
}

napi_value CheckRevalidation(napi_env env, napi_value exports) {
  using Kind = ServiceStoreHandleKind;
  using Profile = ServiceAclProfile;
  CHECK(PrivateFixture());
  const int base = openat(fixtureFd, fixtureBase, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat st{};
  CHECK(base >= 0 && fstat(base, &st) == 0 &&
        st.st_uid == geteuid() && !(st.st_mode & 0077));
  CHECK(mkdirat(base, "anchor", 0700) == 0);
  const int anchor = openat(base, "anchor", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
  CHECK(anchor >= 0 && fchmod(anchor, 0755) == 0);
  const uid_t user = geteuid() >= 60001 && geteuid() <= 60004 ? 60005 : 60001;
  if (!CheckIo(env, exports, base, user)) return nullptr;
  AnchorAccounts sweep;
  const auto access = [&](mode_t mode) {
    return PrincipalCanAccess(anchor, user, mode, false, &sweep);
  };
  CHECK(access(S_IXUSR) && access(S_IRUSR | S_IXUSR));
  ServiceSetUint32(env, exports, "simpleLookups", lookups);
  ServiceSetUint32(env, exports, "simpleGroupLists", groupLists);
  mismatched = user + 1;
  CHECK(!PrincipalCanAccess(anchor, user + 1, S_IXUSR, false, &sweep));
  mismatched = 0;
  for (unsigned pass = 0; pass < 2; ++pass) {
    for (uid_t uid = user; uid < user + 4; ++uid) {
      CHECK(PrincipalCanAccess(anchor, uid, S_IXUSR, false, &sweep));
    }
  }
  CHECK(lookups == 5 && groupLists == 0);
  CHECK(fchmod(anchor, 0711) == 0 && access(S_IXUSR) && !access(S_IRUSR | S_IXUSR));
  CHECK(fchmod(anchor, 0700) == 0 && !access(S_IXUSR) && groupLists == 0);
  CHECK(fchmod(anchor, 0750) == 0 && !access(S_IXUSR));
  member = true;
  CHECK(access(S_IXUSR) && groupLists == 2);
  groupFailure = true;
  CHECK(!access(S_IXUSR) && groupLists == 3);
  CHECK(fchmod(anchor, 0755) == 0 && !PrincipalCanAccess(anchor, user, S_IXUSR, false));
  CHECK(groupLists == 4);
  missing = true;
  AnchorAccounts next;
  CHECK(!PrincipalCanAccess(anchor, user, S_IXUSR, false, &next));
  missing = false;
  oversized = true;
  const auto before = lookups;
  CHECK(!PrincipalCanAccess(anchor, user, S_IXUSR, false, &next) && lookups == before + 9);
  oversized = false;
  CHECK(PrincipalCanAccess(anchor, user, S_IXUSR, false, &next));
  const auto setAcl = [&](const char* text, bool named = false) {
    acl_t acl = acl_from_text(text);
    acl_entry_t entry;
    acl_permset_t permissions;
    const bool ok = acl && (!named || (acl_create_entry(&acl, &entry) == 0 &&
        acl_set_tag_type(entry, ACL_USER) == 0 && acl_set_qualifier(entry, &user) == 0 &&
        acl_get_permset(entry, &permissions) == 0 && acl_clear_perms(permissions) == 0)) &&
        acl_valid(acl) == 0 && acl_set_fd(anchor, acl) == 0;
    if (acl) acl_free(acl);
    return ok;
  };
  CHECK(setAcl("u::rwx,g::r-x,m::r-x,o::r-x") && !access(S_IXUSR) && groupLists == 5);
  groupFailure = false;
  CHECK(setAcl("u::rwx,g::r-x,m::r-x,o::r-x", true));
  CHECK(!access(S_IXUSR) && groupLists == 5);
  CHECK(setAcl("u::rwx,g::r-x,m::---,o::r-x") && !access(S_IXUSR));
  member = false;
  CHECK(access(S_IXUSR) && groupLists == 7);
  CHECK(close(anchor) == 0);

  // Model a management-owned control tree beneath a private temporary base.
  // No test writes can reach the production service namespace.
  InventoryRoles roles{};
  roles.management = geteuid();
  roles.recovery = user;
  roles.bot = user + 1;
  roles.daemon = user + 2;
  CHECK(BuildPosixServiceAcl(base, roles, Profile::InternalContainerDirectory, true));
  ServiceStoreHandle chain[7];
  auto& root = chain[0];
  root.kind = Kind::Root;
  root.binding_parent = base;
  root.fixed_parent_path = fixtureBase;
  root.root_kind = "control";
  CHECK(CaptureServiceStoreIdentity(base, roles, Profile::InternalContainerDirectory,
                                    &root.binding_parent_identity));
  for (size_t i = 0; i < std::size(chain); ++i) {
    auto& h = chain[i];
    h.name = "level" + std::to_string(i);
    h.roles = roles;
    h.root = &root;
    h.parent = i ? &chain[i - 1] : nullptr;
    const int parent = i ? h.parent->object : base;
    CHECK(mkdirat(parent, h.name.c_str(), 0700) == 0);
    CHECK(ServiceStoreOpenRelativeDirectory(parent, h.name, false, &h.object));
    CHECK(BuildPosixServiceAcl(h.object, roles, h.profile, true));
    CHECK(CaptureServiceStoreIdentity(h.object, roles, h.profile, &h.identity));
  }
  CHECK(CaptureServiceStoreRootPath(&root, &root.root_path));
  const auto makeFile = [&](int parent, const char* name, ServiceStoreIdentity* id) {
    int fd = openat(parent, name, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW, 0600);
    if (fd < 0 || !BuildPosixServiceAcl(fd, roles, Profile::ControlFile, true) ||
        !CaptureServiceStoreIdentity(fd, roles, Profile::ControlFile, id)) return -1;
    return fd;
  };
  root.witness_name = "witness";
  const int witness = makeFile(base, "witness", &root.witness_identity);
  CHECK(witness >= 0 && RevalidateServiceStoreHandle(&root) && rootChecks == 1);
  auto& leaf = chain[6];
  const auto validate = [&]() { return RevalidateServiceStoreHandle(&leaf); };
  rootChecks = 0;
  CHECK(validate());
  ServiceSetUint32(env, exports, "deepRootChecks", rootChecks);
  ServiceStoreHandle lock;
  lock.kind = Kind::Lock;
  lock.root = &root;
  lock.roles = roles;
  lock.lock_held = lock.exclusive = true;
  lock.scope = "artifact";
  lock.binding_parent = root.object;
  lock.binding_parent_identity = root.identity;
  lock.name = "lock";
  lock.witness_name = "lock-witness";
  lock.object = makeFile(root.object, "lock", &lock.identity);
  const int proof = makeFile(root.object, "lock-witness", &lock.witness_identity);
  rootChecks = 0;
  CHECK(lock.object >= 0 && proof >= 0 && ServiceLockAuthorizes(&leaf, &lock, true));
  ServiceSetUint32(env, exports, "targetAndLockChecks", rootChecks);
  // The listing shows a write into a CONTROL file by its size and times, also when the size
  // stays, and shows no change after a read. Directories have no such value.
  leaf.root_kind = "control";  // As a directory opened below the control root.
  ServiceStoreIdentity record_identity;
  const int record = makeFile(leaf.object, "record", &record_identity);
  CHECK(record >= 0 && write(record, "one", 3) == 3 && mkdirat(leaf.object, "child", 0700) == 0);
  int child = -1;
  CHECK(ServiceStoreOpenRelativeDirectory(leaf.object, "child", false, &child) &&
        BuildPosixServiceAcl(child, roles, Profile::ControlDirectory, true) && close(child) == 0);
  const auto state = [&](std::string* value) {
    std::vector<ServiceStoreDirectoryEntry> entries;
    bool overflow = false;
    if (!EnumerateServiceStoreDirectory(&leaf, 10, false, &entries, &overflow) || entries.size() != 2 ||
        entries[0].name != "child" || !entries[0].state.empty() || entries[1].name != "record") return false;
    *value = entries[1].state;
    return !value->empty();
  };
  std::string before_write, after_read, after_write, after_touch;
  std::vector<uint8_t> content;
  ServiceStoreFileFacts record_facts;
  bool record_absent = false;
  CHECK(state(&before_write));
  CHECK(ReadServiceStoreFileRetained(&leaf, "record", 16, &content, &record_facts, &record_absent) &&
        !record_absent && content.size() == 3 && state(&after_read) && after_read == before_write);
  // Longer than one tick of the coarse clock that the kernel uses for file times.
  usleep(20000);
  CHECK(pwrite(record, "two", 3, 0) == 3 && state(&after_write) && after_write != before_write);
  // Restored modification times still leave a changed status time.
  struct stat written{};
  usleep(20000);
  CHECK(fstat(record, &written) == 0);
  const timespec restored[2] = {written.st_atim, written.st_mtim};
  CHECK(futimens(record, restored) == 0 && state(&after_touch) && after_touch != after_write);
  CHECK(close(record) == 0 && unlinkat(leaf.object, "record", 0) == 0 &&
        unlinkat(leaf.object, "child", AT_REMOVEDIR) == 0);
  ServiceSetUint32(env, exports, "stateChecks", 1);
  CHECK(write(proof, "x", 1) == 1 && !ServiceLockAuthorizes(&leaf, &lock, true));
  CHECK(close(proof) == 0 && close(lock.object) == 0);
  chain[2].poisoned = true;
  CHECK(!validate());
  chain[2].poisoned = false;
  root.closed = true;
  CHECK(!validate());
  root.closed = false;
  chain[3].root = &leaf;
  CHECK(!validate());
  chain[3].root = &root;
  chain[4].kind = Kind::Lock;
  CHECK(!validate());
  chain[4].kind = Kind::Directory;
  chain[4].parent = nullptr;
  CHECK(!validate());
  chain[4].parent = &chain[3];
  CHECK(validate());
  CHECK(renameat(root.object, "level1", root.object, "moved") == 0 && !validate());
  CHECK(renameat(root.object, "moved", root.object, "level1") == 0 && validate());
  CHECK(fchmod(chain[2].object, 0700) == 0 && !validate());
  CHECK(BuildPosixServiceAcl(chain[2].object, roles, Profile::ControlDirectory, true) && validate());
  CHECK(write(witness, "x", 1) == 1 && !validate());
  CHECK(close(witness) == 0);
  for (auto& h : chain) CHECK(close(h.object) == 0);
  CHECK(close(base) == 0);
  return exports;
}
#undef CHECK

napi_value CheckOptPolicy(napi_env env, napi_value exports) {
  using Profile = ServiceAclProfile;
  struct Expected {
    Profile profile;
    size_t owner;
    uint8_t modes[5];
    uint8_t mask;
  };
  const Expected cases[] = {
    {Profile::StagingDirectory, 4, {5, 0, 5, 0, 7}, 5},
    {Profile::StagingFile, 4, {4, 0, 4, 0, 6}, 4},
    {Profile::ReleaseDirectory, 4, {5, 5, 5, 5, 7}, 5},
    {Profile::ReleaseFile, 4, {4, 4, 4, 4, 4}, 4},
    {Profile::ReleaseExecutable, 4, {5, 5, 5, 5, 5}, 5},
    {Profile::InternalContainerDirectory, 0, {7, 5, 7, 5, 7}, 7},
    {Profile::ControlDirectory, 0, {7, 0, 7, 0, 7}, 7},
    {Profile::ControlFile, 0, {6, 0, 6, 0, 6}, 6},
  };
  for (const auto& item : cases) {
    bool exact = ServiceProfileOwner(item.profile) == item.owner &&
        PosixServiceAclMask(item.profile) == item.mask;
    for (size_t role = 0; role < 5; ++role) {
      exact = exact && ServiceRoleMode(item.profile, role) == item.modes[role];
    }
    if (!exact) {
      napi_throw_error(env, nullptr, ServiceProfileText(item.profile));
      return nullptr;
    }
  }
  for (const auto* kind : {"staging", "releases"}) {
    if (ServiceContainerProfile(kind) != Profile::ReleaseDirectory ||
        ServiceWitnessProfile(kind) != Profile::ReleaseFile) {
      napi_throw_error(env, nullptr, "incorrect artifact container or witness");
      return nullptr;
    }
  }
  InventoryRoles roles{};
  roles.management = geteuid();
  if (geteuid() == 0 || LinuxArtifactMutationActor(roles) ||
      ServiceContainerProfile("control") != Profile::InternalContainerDirectory ||
      ServiceWitnessProfile("control") != Profile::ControlFile) {
    napi_throw_error(env, nullptr, "incorrect mutation or control policy");
    return nullptr;
  }
  struct stat metadata{};
  metadata.st_nlink = 1;
  metadata.st_mode = S_IFREG | 0440;
  bool safe = LinuxArtifactMetadataSafe(metadata);
  metadata.st_uid = geteuid();
  safe = safe && !LinuxArtifactMetadataSafe(metadata);
  metadata.st_uid = 0;
  metadata.st_nlink = 2;
  safe = safe && !LinuxArtifactMetadataSafe(metadata);
  metadata.st_mode = S_IFDIR | 0750;
  safe = safe && LinuxArtifactMetadataSafe(metadata);
  for (auto bits : {S_ISUID, S_ISGID, S_ISVTX, S_IWGRP, S_IWOTH}) {
    metadata.st_mode = S_IFDIR | 0750 | bits;
    safe = safe && !LinuxArtifactMetadataSafe(metadata);
  }
  if (!safe) {
    napi_throw_error(env, nullptr, "unsafe Linux artifact metadata policy");
    return nullptr;
  }
  ServiceSetUint32(env, exports, "profiles", sizeof(cases) / sizeof(cases[0]));
  return CheckRevalidation(env, exports);
}
}  // namespace

NAPI_MODULE(NODE_GYP_MODULE_NAME, CheckOptPolicy)
#endif
