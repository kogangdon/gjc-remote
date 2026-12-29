// Private V3 unit target, substituted for the controller include inside the
// anonymous namespace. No stock addon exports, service paths or real syncfs.
#undef fsync
#undef acl_set_fd
#undef statx

std::string fault, trace;
int originalCandidate = -1, sourceParent = -1, destinationParent = -1;
bool expired = false;
unsigned attempts = 0, aclCalls = 0;

void Record(const char* event) {
  if (!trace.empty()) trace += ' ';
  trace += event;
}

// Alter only the named mount observation, leaving held identity and all
// other statx results intact. No bind mount or privilege is needed.
int FixtureStatx(int fd, const char* path, int flags, unsigned mask, struct statx* result) {
  const int status = statx(fd, path, flags, mask, result);
  if (status == 0 && fault == "mount" && fd == originalCandidate &&
      std::strcmp(path, "bundle-files.json") == 0 && (result->stx_mask & STATX_MNT_ID)) {
    result->stx_mnt_id ^= 1;
    Record("mount");
  }
  return status;
}

int FixtureClosedir(DIR* stream) {
  const int status = closedir(stream);
  if (status != 0 || fault != "closedir") return status;
  Record("closedir");
  errno = EIO;
  return -1;
}

napi_status FixtureDetached(napi_env env, napi_value backing, bool* detached) {
  const auto status = napi_is_detached_arraybuffer(env, backing, detached);
  if (status == napi_ok && *detached) Record("detached");
  return status;
}

int FixtureSync(int fd) {
  const char* event = fd == sourceParent ? "source" : fd == destinationParent ? "destination" : "sync";
  Record(event);
  if (fsync(fd) != 0) return -1;
  if (fault == event || fault == "both") {
    errno = EIO;
    return -1;
  }
  return 0;
}

int FixtureAcl(int fd, acl_t acl) {
  if (++aclCalls == (fault == "stage" ? 1u : fault == "release" ? 2u : 0u)) {
    errno = EIO;
    return -1;
  }
  return acl_set_fd(fd, acl);
}

int FixtureBarrier(int fd) {
  Record(fd == originalCandidate ? "barrier" : "wrong-fd");
  if (fd != originalCandidate || fault == "EIO" || fault == "ENOSPC" || fault == "EINTR") {
    errno = fault == "ENOSPC" ? ENOSPC : fault == "EINTR" ? EINTR : EIO;
    return -1;
  }
  if (fault == "layout") {
    const timespec times[] = {{0, UTIME_OMIT}, {1, 0}};
    if (futimens(fd, times) == 0) Record("changed");
  }
  if (fault == "lock") gServiceStoreLocks.back()->exclusive = false;
  if (fault == "expire-barrier") expired = true;
  return 0;
}

int FixtureClock(clockid_t clock, timespec* now) {
  if (clock != CLOCK_REALTIME || fault == "clock") return -1;
  *now = {expired ? 101 : 100, 123000000};
  return 0;
}

ssize_t FixtureWrite(int fd, const void* data, size_t size) {
  Record("write");
  ++attempts;
  if (fault == "zero") return 0;
  if (fault == "oversized") return size + 1;
  if (fault == "partial" || fault == "expire-write") {
    if (fault == "expire-write") expired = true;
    if (attempts == 1) return write(fd, data, 1);
    errno = EIO;
    return -1;
  }
  if (fault == "interrupt" && attempts == 1) {
    errno = EINTR;
    return -1;
  }
  return write(fd, data, size);
}

int FixtureClose(int fd) {
  Record("close");
  const int result = close(fd);
  if (fault != "close") return result;
  errno = EIO;
  return -1;
}

ssize_t FixtureUnexpectedRead(int, void*, size_t, off_t = 0) {
  Record("unexpected-read");
  errno = EIO;
  return -1;
}

long FixtureRename(int from, const std::string& name, int to, const std::string& target, unsigned flags) {
  Record("rename");
  if (from != sourceParent || to != destinationParent || flags != 1) return -1;
  const long result = RenameAt2(from, name, to, target, flags);
  if (fault == "expire-rename") expired = true;
  if (fault == "late-error" && result == 0) {
    errno = EIO;
    return -1;
  }
  return result;
}

#define clock_gettime FixtureClock
#define read FixtureUnexpectedRead
#define pread FixtureUnexpectedRead
#define write FixtureWrite
#define close FixtureClose
#define syncfs FixtureBarrier
#define RenameAt2 FixtureRename
#define napi_is_detached_arraybuffer FixtureDetached
#include "service-install-batch-linux.inc"
#undef napi_is_detached_arraybuffer
#undef RenameAt2
#undef syncfs
#undef close
#undef write
#undef pread
#undef read
#undef clock_gettime

// The only non-production authority seam: these anchors are local fixture
// objects, not registered roots or CONTROL locks. Still prove their held and
// named identities, mount, owner and exact ACL. Directory recursion is stock.
bool FixtureAnchor(ServiceStoreHandle* handle) {
  ServiceStoreIdentity actual;
  return InstallNamedHandle(handle, handle->binding_parent, handle->kind == ServiceStoreHandleKind::Root) &&
      CaptureServiceStoreIdentity(handle->object, handle->roles, handle->profile, &actual) &&
      SameServiceStoreIdentity(actual, handle->identity);
}

#define REQUIRE(condition) do { if (!(condition)) { napi_throw_error(env, nullptr, #condition); return nullptr; } } while (false)

napi_value FixtureCreate(napi_env env, napi_callback_info info) {
  napi_value args[1], result;
  uint32_t index;
  REQUIRE(PrivateFixture() && InventoryArgs(env, info, 1, args) && InventoryUint32(env, args[0], &index) &&
      gServiceStoreLocks.empty() && napi_create_object(env, &result) == napi_ok);
  originalCandidate = sourceParent = destinationParent = -1;
  fault.clear();
  trace.clear();
  expired = false;
  const auto name = std::to_string(index);
  REQUIRE(mkdirat(fixtureFd, name.c_str(), 0700) == 0);
  int base = openat(fixtureFd, name.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct Cleanup {
    int& fd;
    ~Cleanup() { if (fd >= 0) close(fd); }
  } cleanup{base};
  struct stat metadata{};
  REQUIRE(base >= 0 && fstat(base, &metadata) == 0 && metadata.st_uid == 1000 &&
      (metadata.st_mode & 07777) == 0700 && InstallSameMount(fixtureFd, base, name.c_str()));
  ServiceStoreHandle* staging = nullptr;
  for (const std::string label : {"staging", "releases", "artifact", "service-key"}) {
    const bool directory = label == "staging" || label == "releases";
    auto* handle = new ServiceStoreHandle;
    handle->env = env;
    napi_value object = WrapServiceStoreHandle(env, handle);
    REQUIRE(object && napi_set_named_property(env, result, label.c_str(), object) == napi_ok);
    handle->kind = directory ? ServiceStoreHandleKind::Root : ServiceStoreHandleKind::Lock;
    handle->access = ServiceStoreAccess::Write;
    handle->root = directory ? handle : staging;
    handle->root_kind = directory ? label : "control";
    handle->root_nonce = std::string(32, 'a');
    handle->name = label;
    handle->binding_parent = fcntl(base, F_DUPFD_CLOEXEC, 0);
    handle->roles = {60001, 60002, 60003, 60004, 1000};
    REQUIRE(ServiceStoreRolesFingerprint(handle->roles, &handle->roles_fingerprint));
    handle->profile = directory ? ServiceAclProfile::ReleaseDirectory : ServiceAclProfile::StagingFile;
    if (directory) {
      REQUIRE(mkdirat(base, label.c_str(), 0700) == 0);
      if (label == "staging") staging = handle;
    }
    const int flags = directory ? O_DIRECTORY | O_RDONLY : O_RDWR | O_EXCL | O_CREAT;
    handle->object = openat(base, label.c_str(), flags | O_NOFOLLOW | O_CLOEXEC, 0600);
    REQUIRE(handle->binding_parent >= 0 && handle->object >= 0 &&
        BuildPosixServiceAcl(handle->object, handle->roles, handle->profile, true) &&
        CaptureServiceStoreIdentity(handle->object, handle->roles, handle->profile, &handle->identity) &&
        FixtureAnchor(handle));
    if (!directory) {
      handle->scope = label;
      if (label == "service-key") handle->service_key = "bot-" + std::string(64, 'a');
      REQUIRE(flock(handle->object, LOCK_EX | LOCK_NB) == 0);
      handle->exclusive = handle->lock_held = true;
      gServiceStoreLocks.push_back(handle);
    }
    if (label == "service-key") {
      REQUIRE(napi_create_reference(env, object, 0, &handle->service_lock_weak) == napi_ok);
    }
    if (label == "releases") destinationParent = handle->object;
  }
  REQUIRE(close(std::exchange(base, -1)) == 0);
  trace.clear();
  return result;
}

napi_value FixtureWatch(napi_env env, napi_callback_info info) {
  napi_value args[1];
  ServiceStoreHandle* root = nullptr;
  REQUIRE(InventoryArgs(env, info, 1, args) && ServiceStoreHandleArg(env, args[0], &root) &&
      originalCandidate == -1 && root->install_fresh && IsInstallCandidateName(root->parent, root->name));
  originalCandidate = root->object;
  sourceParent = root->parent->object;
  return args[0];
}

napi_value FixtureFault(napi_env env, napi_callback_info info) {
  napi_value args[1];
  REQUIRE(InventoryArgs(env, info, 1, args) && InventoryString(env, args[0], &fault));
  trace.clear();
  expired = fault == "expired";
  attempts = aclCalls = 0;
  return args[0];
}

napi_value FixtureWrongNonce(napi_env env, napi_callback_info info) {
  napi_value args[1];
  ServiceStoreHandle* child = nullptr;
  REQUIRE(InventoryArgs(env, info, 1, args) && ServiceStoreHandleArg(env, args[0], &child));
  auto session = child->install_session.lock();
  REQUIRE(session && child->parent == session->root && session->Local(child) &&
      child->root_nonce == std::string(32, 'a'));
  child->root_nonce.front() = 'b';
  REQUIRE(RevalidateServiceStoreHandle(child));
  return args[0];
}

napi_value FixtureTrace(napi_env env, napi_callback_info) {
  napi_value result;
  REQUIRE(napi_create_string_utf8(env, trace.data(), trace.size(), &result) == napi_ok);
  return result;
}

// A directory as it exists below the control root, with one record and one directory in it.
// It has its own roles, because the management account owns such files. No service root is used.
napi_value FixtureControl(napi_env env, napi_callback_info info) {
  napi_value args[1];
  ServiceStoreHandle* parent = nullptr;
  REQUIRE(PrivateFixture() && InventoryArgs(env, info, 1, args) && ServiceStoreHandleArg(env, args[0], &parent) &&
      parent->kind == ServiceStoreHandleKind::Root && mkdirat(parent->object, "control", 0700) == 0);
  auto* handle = new ServiceStoreHandle;
  handle->env = env;
  handle->kind = ServiceStoreHandleKind::Directory;
  handle->access = ServiceStoreAccess::Write;
  handle->root_kind = "control";
  handle->name = "control";
  handle->roles = {1000, 60002, 60003, 60004, 60001};
  handle->roles_fingerprint = parent->roles_fingerprint;
  handle->profile = ServiceAclProfile::ControlDirectory;
  handle->parent = parent;
  handle->root = parent;
  handle->object = openat(parent->object, "control", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  ++parent->children;
  napi_value object = WrapServiceStoreHandle(env, handle);
  REQUIRE(object && napi_create_reference(env, args[0], 1, &handle->parent_ref) == napi_ok && handle->object >= 0 &&
      BuildPosixServiceAcl(handle->object, handle->roles, handle->profile, true) &&
      CaptureServiceStoreIdentity(handle->object, handle->roles, handle->profile, &handle->identity) &&
      mkdirat(handle->object, "child", 0700) == 0);
  const int child = openat(handle->object, "child", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  const int file = openat(handle->object, "record", O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
  const bool made = child >= 0 && file >= 0 &&
      BuildPosixServiceAcl(child, handle->roles, ServiceAclProfile::ControlDirectory, true) &&
      BuildPosixServiceAcl(file, handle->roles, ServiceAclProfile::ControlFile, true);
  if (child >= 0) close(child);
  if (file >= 0) close(file);
  REQUIRE(made);
  return object;
}

napi_value OpenServiceDirectory(napi_env, napi_callback_info);
napi_value CloseServiceHandle(napi_env, napi_callback_info);
napi_value ListServiceDirectory(napi_env, napi_callback_info);
napi_value BeginServiceArtifactWrite(napi_env, napi_callback_info);

napi_value InstallFixtureInit(napi_env env, napi_value exports) {
  REQUIRE(PrivateFixture());
  for (const auto* release : {"5.17.0", "5.17.1-arch1-1", "6.0.0", "6.18.58.1-microsoft-standard-WSL2"}) {
    REQUIRE(InstallSyncKernel(release));
  }
  for (const auto* release : {"4.19.0", "5.8.0", "5.16.99", "5.17.0-rc1", "6.1.0-0.rc2.fc",
       "5.17.0-rc.1", "5.17.0-rc-1", "6.1.0-0.rc.2.fc", "6.1.0-RC_2", "6.1.0-rC+2",
       "5.17", "5.17.x", "linux", "6.1.0foo", "6.1.0-", "999999999999.0.0", "05.17.0"}) {
    REQUIRE(!InstallSyncKernel(release));
  }
  REQUIRE(!InstallPublicationInTime(100122) && !InstallPublicationInTime(100123) &&
      InstallPublicationInTime(100124) && InstallPublicationInTime(700123) && !InstallPublicationInTime(700124));
  fault = "clock";
  REQUIRE(!InstallPublicationInTime(100124));
  fault.clear();
  REQUIRE(InstallUtf8("file") && !InstallUtf8("\xc0\x80") && !InstallUtf8("\xed\xa0\x80"));
  const napi_property_descriptor methods[] = {
    {"create", nullptr, FixtureCreate, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"watch", nullptr, FixtureWatch, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"fault", nullptr, FixtureFault, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"wrongNonce", nullptr, FixtureWrongNonce, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"trace", nullptr, FixtureTrace, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"open", nullptr, OpenServiceDirectory, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"close", nullptr, CloseServiceHandle, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"list", nullptr, ListServiceDirectory, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"control", nullptr, FixtureControl, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"generic", nullptr, BeginServiceArtifactWrite, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"begin_install_v3", nullptr, BeginInstallV3, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"consume_install_v3", nullptr, ConsumeInstallV3, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"seal_install_v3", nullptr, SealInstallV3, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"publish_install_v3", nullptr, PublishInstallV3, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"close_install_v3", nullptr, CloseInstallV3, nullptr, nullptr, nullptr, napi_default, nullptr},
  };
  REQUIRE(napi_define_properties(env, exports, std::size(methods), methods) == napi_ok);
  return exports;
}
#undef REQUIRE
