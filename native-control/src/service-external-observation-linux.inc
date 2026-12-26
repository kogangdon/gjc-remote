// Read-only external observations. This does not grant publication authority or
// exclude a trusted writer after the observation; callers must bind that policy
// separately. Every positive result retires its temporary descriptors explicitly.

struct LinuxExternalFd {
  int value = -1;
  bool retirement_failed = false;
  explicit LinuxExternalFd(int fd = -1) : value(fd) {}
  LinuxExternalFd(const LinuxExternalFd&) = delete;
  LinuxExternalFd& operator=(const LinuxExternalFd&) = delete;
  LinuxExternalFd(LinuxExternalFd&& other) noexcept
      : value(std::exchange(other.value, -1)),
        retirement_failed(std::exchange(other.retirement_failed, false)) {}
  LinuxExternalFd& operator=(LinuxExternalFd&& other) noexcept {
    if (this != &other) {
      Close();
      value = std::exchange(other.value, -1);
      retirement_failed = std::exchange(other.retirement_failed, false) || retirement_failed;
    }
    return *this;
  }
  ~LinuxExternalFd() { Close(); }
  bool Close() {
    if (value >= 0 && close(std::exchange(value, -1)) != 0) retirement_failed = true;
    return !retirement_failed;
  }
};

bool LinuxExternalName(const std::string& name) {
  if (!ValidServiceStoreComponent(name)) return false;
  // Reject malformed UTF-8, Unicode controls/surrogates and line separators,
  // rather than letting N-API replace a filesystem name on serialization.
  for (size_t offset = 0; offset < name.size();) {
    const uint8_t first = static_cast<uint8_t>(name[offset++]);
    uint32_t point = first;
    size_t continuation = 0;
    uint32_t minimum = 0;
    if (first >= 0xc2 && first <= 0xdf) {
      point &= 0x1f; continuation = 1; minimum = 0x80;
    } else if (first >= 0xe0 && first <= 0xef) {
      point &= 0x0f; continuation = 2; minimum = 0x800;
    } else if (first >= 0xf0 && first <= 0xf4) {
      point &= 0x07; continuation = 3; minimum = 0x10000;
    } else if (first >= 0x80) {
      return false;
    }
    if (continuation > name.size() - offset) return false;
    for (size_t index = 0; index < continuation; ++index) {
      const uint8_t next = static_cast<uint8_t>(name[offset++]);
      if ((next & 0xc0) != 0x80) return false;
      point = (point << 6) | (next & 0x3f);
    }
    if (point < minimum || point < 0x20 ||
        (point >= 0x7f && point <= 0x9f) ||
        (point >= 0xd800 && point <= 0xdfff) || point > 0x10ffff ||
        point == 0x2028 || point == 0x2029 || point == 0xfffd) return false;
  }
  return true;
}

bool LinuxExternalPath(const std::string& path, bool absolute,
                       std::vector<std::string>* components) {
  if (path.empty() || path.size() >= 4096 ||
      (absolute && path.front() != '/')) return false;
  if (!ValidServiceRelativePath(absolute ? path.substr(1) : path,
                                components)) return false;
  for (const auto& component : *components) {
    if (!LinuxExternalName(component)) return false;
  }
  return true;
}

bool LinuxExternalSameMetadata(const struct stat& left,
                               const struct stat& right) {
  return left.st_dev == right.st_dev && left.st_ino == right.st_ino &&
      left.st_mode == right.st_mode && left.st_uid == right.st_uid &&
      left.st_gid == right.st_gid && left.st_nlink == right.st_nlink &&
      left.st_size == right.st_size && left.st_blocks == right.st_blocks &&
      left.st_mtim.tv_sec == right.st_mtim.tv_sec &&
      left.st_mtim.tv_nsec == right.st_mtim.tv_nsec &&
      left.st_ctim.tv_sec == right.st_ctim.tv_sec &&
      left.st_ctim.tv_nsec == right.st_ctim.tv_nsec;
}

std::string LinuxExternalDirectoryState(const struct stat& metadata) {
  std::ostringstream state;
  state << metadata.st_dev << ':' << metadata.st_ino << ':'
        << metadata.st_uid << ':' << metadata.st_gid << ':'
        << metadata.st_mode << ':' << metadata.st_nlink << ':'
        << metadata.st_size << ':' << metadata.st_blocks << ':'
        << metadata.st_mtim.tv_sec << ':' << metadata.st_mtim.tv_nsec << ':'
        << metadata.st_ctim.tv_sec << ':' << metadata.st_ctim.tv_nsec;
  return state.str();
}

bool LinuxExternalEmptyDefaultAcl(int object) {
  return HasEmptyInventoryDefaultAcl(object);
}

bool LinuxExternalSecurity(int object, const struct stat& metadata,
                           std::string* fingerprint) {
  std::string access;
  if (!ServiceSecurityFingerprint(object, &access) ||
      (S_ISDIR(metadata.st_mode) && !LinuxExternalEmptyDefaultAcl(object))) {
    return false;
  }
  Sha256 hash;
  if (!hash.Ready()) return false;
  HashField(&hash, "gjc-remote/linux-external-security/v1");
  HashField(&hash, access);
  HashField(&hash, std::to_string(metadata.st_gid));
  HashField(&hash, S_ISDIR(metadata.st_mode) ? "empty-default-acl" : "file");
  *fingerprint = hash.Finish();
  return ValidServiceFingerprint(*fingerprint);
}

bool LinuxExternalImmutableAcl(int object, bool directory) {
  acl_t acl = acl_get_fd(object);
  if (!acl) return false;
  bool owner = false, group = false, other = false, valid = acl_valid(acl) == 0;
  size_t count = 0;
  acl_entry_t entry;
  int cursor = ACL_FIRST_ENTRY, result = 0;
  while (valid && (result = acl_get_entry(acl, cursor, &entry)) == 1) {
    cursor = ACL_NEXT_ENTRY;
    ++count;
    acl_tag_t tag;
    acl_permset_t permissions;
    if (acl_get_tag_type(entry, &tag) != 0 ||
        acl_get_permset(entry, &permissions) != 0) { valid = false; break; }
    const int read = acl_get_perm(permissions, ACL_READ);
    const int write = acl_get_perm(permissions, ACL_WRITE);
    const int execute = acl_get_perm(permissions, ACL_EXECUTE);
    if (read < 0 || write < 0 || execute < 0) { valid = false; break; }
    if (tag == ACL_USER_OBJ) {
      valid = !owner && read == 1 && (!directory || execute == 1);
      owner = true;
    } else if (tag == ACL_GROUP_OBJ) {
      valid = !group && read == 1 && write == 0 &&
          (!directory || execute == 1);
      group = true;
    } else if (tag == ACL_OTHER) {
      valid = !other && read == 1 && write == 0 &&
          (!directory || execute == 1);
      other = true;
    } else {
      valid = false;
    }
  }
  acl_free(acl);
  return valid && result == 0 && count == 3 && owner && group && other;
}

bool LinuxExternalRootConfigAccess(acl_t acl, const InventoryRoles& roles,
                                   ServiceAclProfile profile) {
  const bool bot = profile == ServiceAclProfile::BotConfigDirectory ||
      profile == ServiceAclProfile::BotConfigFile;
  if (!bot && profile != ServiceAclProfile::DaemonConfigDirectory &&
      profile != ServiceAclProfile::DaemonConfigFile) return false;
  if (!acl || acl_valid(acl) != 0) return false;
  const bool directory = ServiceProfileDirectory(profile);
  const uint8_t reader_mode = directory ? 5 : 4;
  const uid_t readers[] = {roles.management, roles.recovery, bot ? roles.bot : roles.daemon};
  bool owner = false, group = false, other = false, mask = false, seen[3]{};
  size_t count = 0;
  bool valid = true;
  acl_entry_t entry;
  int cursor = ACL_FIRST_ENTRY, result = 0;
  while (valid && (result = acl_get_entry(acl, cursor, &entry)) == 1) {
    cursor = ACL_NEXT_ENTRY;
    ++count;
    acl_tag_t tag;
    acl_permset_t permissions;
    if (acl_get_tag_type(entry, &tag) != 0 ||
        acl_get_permset(entry, &permissions) != 0) { valid = false; break; }
    const int read = acl_get_perm(permissions, ACL_READ);
    const int write = acl_get_perm(permissions, ACL_WRITE);
    const int execute = acl_get_perm(permissions, ACL_EXECUTE);
    if (read < 0 || write < 0 || execute < 0) { valid = false; break; }
    const uint8_t mode = (read ? 4 : 0) | (write ? 2 : 0) | (execute ? 1 : 0);
    if (tag == ACL_USER_OBJ) {
      valid = !owner && mode == (directory ? 7 : 6);
      owner = true;
    } else if (tag == ACL_USER) {
      uid_t* uid = static_cast<uid_t*>(acl_get_qualifier(entry));
      bool matched = false;
      if (uid) for (size_t index = 0; index < 3; ++index) {
        if (*uid == readers[index] && !seen[index] && mode == reader_mode) {
          seen[index] = true;
          matched = true;
          break;
        }
      }
      if (uid) acl_free(uid);
      valid = matched;
    } else if (tag == ACL_GROUP_OBJ) {
      valid = !group && mode == 0;
      group = true;
    } else if (tag == ACL_MASK) {
      valid = !mask && mode == reader_mode;
      mask = true;
    } else if (tag == ACL_OTHER) {
      valid = !other && mode == 0;
      other = true;
    } else {
      valid = false;
    }
  }
  return valid && result == 0 && count == 7 && owner && group && other && mask &&
      seen[0] && seen[1] && seen[2];
}

bool LinuxExternalPrivateRetainedAcl(int object, const struct stat& metadata,
                                    const InventoryRoles& roles,
                                    ServiceAclProfile profile) {
  const bool bot = profile == ServiceAclProfile::BotRetainedDirectory;
  if (!bot && profile != ServiceAclProfile::DaemonRetainedDirectory) return false;
  if (metadata.st_mode != (S_IFDIR | 0700) ||
      metadata.st_uid != (bot ? roles.bot : roles.daemon)) return false;
  acl_t actual = acl_get_fd(object);
  acl_t expected = acl_from_text("u::rwx,g::---,o::---");
  const bool exact = actual && expected && acl_valid(actual) == 0 &&
      acl_cmp(actual, expected) == 0;
  if (actual) acl_free(actual);
  if (expected) acl_free(expected);
  return exact;
}

bool CaptureLinuxExternalIdentity(int object, const InventoryRoles& roles,
                                  ServiceAclProfile profile,
                                  ServiceStoreIdentity* identity) {
  struct stat before{}, after{};
  if (object < 0 || !ServiceProfileExternal(profile) ||
      fstat(object, &before) != 0 ||
      ServiceProfileDirectory(profile) != static_cast<bool>(S_ISDIR(before.st_mode)) ||
      (!S_ISDIR(before.st_mode) && (!S_ISREG(before.st_mode) || before.st_nlink != 1)) ||
      before.st_nlink == 0 || before.st_size < 0 || (before.st_mode & 07000) != 0) {
    errno = ESTALE;
    return false;
  }
  bool authorized = BuildPosixServiceAcl(object, roles, profile, false) ||
      LinuxExternalPrivateRetainedAcl(object, before, roles, profile);
  if (!authorized && before.st_uid == roles.system && before.st_gid == 0) {
    acl_t acl = acl_get_fd(object);
    authorized = LinuxExternalRootConfigAccess(acl, roles, profile);
    if (acl) acl_free(acl);
  }
  if (profile == ServiceAclProfile::SdkInstallDirectory ||
      profile == ServiceAclProfile::SdkInstallFile) {
    // A product release uses the native root-owned release profiles. External
    // SDK sources may instead use the separate immutable input policy.
    authorized = authorized || BuildPosixServiceAcl(object, roles,
        S_ISDIR(before.st_mode) ? ServiceAclProfile::ReleaseDirectory
                              : ServiceAclProfile::ReleaseFile, false) ||
        (!S_ISDIR(before.st_mode) && BuildPosixServiceAcl(object, roles,
            ServiceAclProfile::ReleaseExecutable, false)) ||
        (before.st_uid == roles.system &&
         LinuxExternalImmutableAcl(object, S_ISDIR(before.st_mode)));
  }
  if (!authorized || !LinuxExternalSecurity(object, before, &identity->security_sha256)) {
    errno = EACCES;
    return false;
  }
  if (fstat(object, &after) != 0 || !LinuxExternalSameMetadata(before, after)) {
    errno = ESTALE;
    return false;
  }
  identity->profile = profile;
  identity->device = static_cast<uint64_t>(before.st_dev);
  identity->inode = static_cast<uint64_t>(before.st_ino);
  identity->mode = static_cast<uint32_t>(before.st_mode);
  identity->owner = "uid:" + std::to_string(before.st_uid);
  return true;
}

bool InferLinuxExternalPolicy(int object, const InventoryRoles& roles,
                              ServiceExternalProfile profile,
                              ServiceExternalAclPolicy* policy,
                              ServiceStoreIdentity* identity) {
  const ServiceExternalAclPolicy candidates[] = {
    ServiceExternalAclPolicy::Bot, ServiceExternalAclPolicy::Daemon,
    ServiceExternalAclPolicy::SdkInstall,
  };
  size_t matches = 0;
  for (const auto candidate : candidates) {
    if (!ServiceExternalPolicyAllowed(profile, candidate)) continue;
    ServiceStoreIdentity observed;
    if (CaptureLinuxExternalIdentity(object, roles,
            ServiceExternalDirectoryProfile(profile, candidate), &observed)) {
      ++matches;
      *policy = candidate;
      *identity = observed;
    }
  }
  if (matches != 1) { errno = EACCES; return false; }
  return true;
}

bool CaptureLinuxExternalAncestor(int object, const InventoryRoles& roles,
                                  ServiceExternalProfile profile,
                                  ServiceExternalAclPolicy policy,
                                  ServiceStoreIdentity* identity,
                                  bool system_config = false,
                                  AnchorAccounts* accounts = nullptr) {
  struct stat before{}, after{};
  if (fstat(object, &before) != 0 || !S_ISDIR(before.st_mode) ||
      before.st_nlink == 0 || (before.st_mode & 07000) != 0) {
    errno = EACCES;
    return false;
  }
  const uid_t workload = policy == ServiceExternalAclPolicy::Bot
      ? roles.bot : roles.daemon;
  const bool workload_owner = profile == ServiceExternalProfile::RetainedState &&
      policy != ServiceExternalAclPolicy::Unresolved && before.st_uid == workload;
  if ((system_config && before.st_uid != roles.system) ||
      (before.st_uid != roles.system && before.st_uid != roles.management &&
       before.st_uid != roles.recovery && !workload_owner)) {
    errno = EACCES;
    return false;
  }
  // A foreign group/user may traverse but must not create, unlink or replace a
  // path component. The intended retained-state owner is the only workload
  // allowed to control its own ancestors. Default ACLs are always refused.
  acl_t acl = acl_get_fd(object);
  bool valid = acl && acl_valid(acl) == 0;
  acl_entry_t entry;
  int cursor = ACL_FIRST_ENTRY, result = 0;
  while (valid && (result = acl_get_entry(acl, cursor, &entry)) == 1) {
    cursor = ACL_NEXT_ENTRY;
    acl_tag_t tag;
    acl_permset_t permissions;
    if (acl_get_tag_type(entry, &tag) != 0 ||
        acl_get_permset(entry, &permissions) != 0) { valid = false; break; }
    const int writable = acl_get_perm(permissions, ACL_WRITE);
    if (writable < 0) { valid = false; break; }
    if (tag == ACL_USER) {
      uid_t* uid = static_cast<uid_t*>(acl_get_qualifier(entry));
      valid = uid && (writable == 0 || *uid == roles.system ||
          (!system_config && (*uid == roles.management || *uid == roles.recovery ||
                              (workload_owner && *uid == workload))));
      if (uid) acl_free(uid);
    } else if (tag == ACL_GROUP_OBJ || tag == ACL_GROUP || tag == ACL_OTHER) {
      valid = writable == 0;
    } else if (tag != ACL_USER_OBJ && tag != ACL_MASK) {
      valid = false;
    }
  }
  if (acl) acl_free(acl);
  if (!valid || result != 0 || !LinuxExternalEmptyDefaultAcl(object) ||
      !LinuxExternalSecurity(object, before, &identity->security_sha256)) {
    errno = EACCES;
    return false;
  }
  // A private retained root remains private when probing a missing child.
  // Only the matching workload traverses its exact, default-free 0700 ACL.
  const bool private_retained = workload_owner &&
      LinuxExternalPrivateRetainedAcl(object, before, roles,
          ServiceExternalDirectoryProfile(profile, policy));
  const uid_t readers[] = {roles.management, roles.recovery, workload};
  for (size_t index = private_retained ? 2 : 0; index < 3; ++index) {
    if (index == 2 && policy == ServiceExternalAclPolicy::Unresolved) continue;
    if (!PrincipalCanAccess(object, readers[index], S_IXUSR, false, accounts)) {
      errno = EACCES;
      return false;
    }
  }
  if (fstat(object, &after) != 0 || !LinuxExternalSameMetadata(before, after)) {
    errno = ESTALE;
    return false;
  }
  identity->profile = ServiceAclProfile::PreservedContainerDirectory;
  identity->device = static_cast<uint64_t>(before.st_dev);
  identity->inode = static_cast<uint64_t>(before.st_ino);
  identity->mode = static_cast<uint32_t>(before.st_mode);
  identity->owner = "uid:" + std::to_string(before.st_uid);
  return true;
}

bool LinuxExternalNamedMetadata(int object, int parent, const std::string& name,
                                const std::string& path,
                                const struct stat& expected) {
  struct stat held{}, named{};
  std::string actual_path;
  return fstat(object, &held) == 0 &&
      LinuxExternalSameMetadata(expected, held) &&
      fstatat(parent, name.c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0 &&
      LinuxExternalSameMetadata(held, named) &&
      CaptureServiceStoreObjectPath(object, &actual_path) && actual_path == path;
}

bool RevalidateLinuxExternalRoot(ServiceStoreHandle* handle) {
  if (!ServiceStoreNativeHandleOpen(handle) ||
      handle->kind != ServiceStoreHandleKind::ExternalRoot ||
      handle->poisoned || !ServiceActorAuthorized(handle->roles) ||
      handle->external_ancestors.empty() ||
      handle->external_ancestors.size() != handle->external_ancestor_identities.size() ||
      handle->external_components.size() + 1 != handle->external_ancestors.size()) {
    errno = ESTALE;
    return false;
  }
  ServiceExternalProfile profile;
  std::string fingerprint;
  if (!ParseServiceExternalProfile(handle->external_profile, &profile) ||
      !ServiceStoreRolesFingerprint(handle->roles, &fingerprint) ||
      fingerprint != handle->roles_fingerprint ||
      (!handle->external_root_absent &&
       !ServiceExternalPolicyAllowed(profile, handle->external_policy))) {
    errno = ESTALE;
    return false;
  }
  const uid_t principals[] = {handle->roles.management, handle->roles.bot,
    handle->roles.recovery, handle->roles.daemon, handle->roles.system};
  for (const uid_t principal : principals) {
    if (!getpwuid(principal)) { errno = EACCES; return false; }
  }
  const bool system_config = profile == ServiceExternalProfile::Config &&
      !handle->external_root_absent && handle->identity.owner == "uid:0";
  AnchorAccounts accounts;
  LinuxExternalFd named_root(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
  ServiceStoreIdentity actual;
  bool valid = named_root.value >= 0 &&
      CaptureLinuxExternalAncestor(named_root.value, handle->roles, profile,
          handle->external_policy, &actual, system_config, &accounts) &&
      SameServiceStoreIdentity(actual, handle->external_ancestor_identities.front());
  if (!named_root.Close()) { errno = EIO; return false; }
  std::string path = "/";
  for (size_t index = 0; valid && index < handle->external_ancestors.size(); ++index) {
    valid = CaptureLinuxExternalAncestor(handle->external_ancestors[index],
        handle->roles, profile, handle->external_policy, &actual, system_config, &accounts) &&
        SameServiceStoreIdentity(actual, handle->external_ancestor_identities[index]);
    if (!valid || index == 0) continue;
    if (path.back() != '/') path.push_back('/');
    path += handle->external_components[index - 1];
    LinuxExternalFd named(openat(handle->external_ancestors[index - 1],
        handle->external_components[index - 1].c_str(),
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    std::string held_path;
    valid = named.value >= 0 &&
        CaptureLinuxExternalAncestor(named.value, handle->roles, profile,
            handle->external_policy, &actual, system_config, &accounts) &&
        SameServiceStoreIdentity(actual, handle->external_ancestor_identities[index]) &&
        CaptureServiceStoreObjectPath(handle->external_ancestors[index], &held_path) &&
        held_path == path;
    if (!named.Close()) { errno = EIO; return false; }
  }
  if (!valid) { errno = ESTALE; return false; }
  if (handle->external_root_absent) {
    struct stat missing{}, anchor{};
    valid = !handle->external_missing_segments.empty() &&
        CaptureLinuxExternalAncestor(handle->object, handle->roles, profile,
            handle->external_policy, &actual, system_config, &accounts) &&
        SameServiceStoreIdentity(actual, handle->binding_parent_identity) &&
        SameServiceStoreIdentity(actual, handle->external_ancestor_identities.back()) &&
        fstat(handle->object, &anchor) == 0 &&
        LinuxExternalDirectoryState(anchor) == handle->stream_state &&
        fstatat(handle->object, handle->external_missing_segments.front().c_str(),
                &missing, AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
  } else {
    struct stat metadata{};
    valid = CaptureLinuxExternalIdentity(handle->object, handle->roles,
        handle->identity.profile, &actual) &&
        SameServiceStoreIdentity(actual, handle->identity) &&
        fstat(handle->object, &metadata) == 0 &&
        LinuxExternalDirectoryState(metadata) == handle->stream_state &&
        LinuxExternalNamedMetadata(handle->object, handle->external_ancestors.back(),
            handle->name, handle->external_absolute_path, metadata);
  }
  if (!valid) errno = ESTALE;
  return valid && ServiceActorAuthorized(handle->roles);
}

napi_value LinuxExternalError(napi_env env, const char* operation, int error) {
  const bool denied = error == EACCES || error == EPERM;
  const bool limit = error == EFBIG || error == EOVERFLOW;
  const bool stale = error == ESTALE || error == ELOOP || error == ENOTDIR ||
      error == ENOENT || error == EEXIST;
  ServiceObservationError(env, denied ? "SERVICE_ACCESS_DENIED" :
      limit ? "SERVICE_OUTPUT_LIMIT" : stale ? "SERVICE_STALE" : "SERVICE_IO_FAILED",
      operation, denied ? "access-denied" : limit ? "limit" :
      stale ? "identity-changed" : "io", !denied && !limit);
  return nullptr;
}

napi_value OpenLinuxServiceExternalRoot(napi_env env, const std::string& path,
                                      const std::string& profile_text,
                                      ServiceExternalProfile profile,
                                      const InventoryRoles& roles) {
  constexpr const char* operation = "open_service_external_root";
  std::vector<std::string> components;
  if (!LinuxExternalPath(path, true, &components)) {
    ServiceObservationError(env, "SERVICE_INVALID", operation, "invalid-input");
    return nullptr;
  }
  auto handle = std::unique_ptr<ServiceStoreHandle, void(*)(ServiceStoreHandle*)>(
      new ServiceStoreHandle(), [](ServiceStoreHandle* value) {
        CloseServiceStoreNative(value, true);
        delete value;
      });
  const auto fail = [&](int error) -> napi_value {
    if (!CloseServiceStoreNative(handle.get(), true)) error = EIO;
    return LinuxExternalError(env, operation, error);
  };
  handle->env = env;
  handle->kind = ServiceStoreHandleKind::ExternalRoot;
  handle->access = ServiceStoreAccess::Read;
  handle->root_kind = "external-observation";
  handle->external_profile = profile_text;
  handle->external_absolute_path = path;
  handle->fixed_parent_path = "/";
  handle->roles = roles;
  handle->external_ancestors.reserve(components.size());
  handle->external_ancestor_identities.reserve(components.size());
  handle->external_components.reserve(components.size());
  if (!ServiceStoreRolesFingerprint(roles, &handle->roles_fingerprint)) return fail(EIO);
  LinuxExternalFd root(open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
  if (root.value < 0) return fail(errno);
  // Infer the leaf policy before admitting ancestors belonging to a retained
  // workload. All ancestors stay retained and are checked before any receipt.
  handle->external_ancestors.push_back(std::exchange(root.value, -1));
  int current = handle->external_ancestors.back();
  std::string current_path = "/";
  for (size_t index = 0; index < components.size(); ++index) {
    LinuxExternalFd next(openat(current, components[index].c_str(),
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (next.value < 0) {
      const int error = errno;
      if (error != ENOENT) return fail(error);
      handle->external_root_absent = true;
      handle->external_missing_segments.assign(components.begin() + index, components.end());
      handle->object = fcntl(current, F_DUPFD_CLOEXEC, 0);
      if (handle->object < 0) return fail(errno);
      struct stat anchor{};
      if (fstat(current, &anchor) != 0) return fail(errno);
      handle->stream_state = LinuxExternalDirectoryState(anchor);
      if (profile == ServiceExternalProfile::RetainedState) {
        if (anchor.st_uid == roles.bot) handle->external_policy = ServiceExternalAclPolicy::Bot;
        if (anchor.st_uid == roles.daemon) handle->external_policy = ServiceExternalAclPolicy::Daemon;
      }
      break;
    }
    if (current_path.back() != '/') current_path.push_back('/');
    current_path += components[index];
    std::string actual;
    struct stat metadata{};
    if (fstat(next.value, &metadata) != 0 ||
        !LinuxExternalNamedMetadata(next.value, current, components[index],
                                    current_path, metadata) ||
        !CaptureServiceStoreObjectPath(next.value, &actual) || actual != current_path) {
      const bool closed = next.Close();
      return fail(closed ? ESTALE : EIO);
    }
    if (index + 1 == components.size()) {
      if (!InferLinuxExternalPolicy(next.value, roles, profile,
              &handle->external_policy, &handle->identity)) {
        const int error = errno;
        const bool closed = next.Close();
        return fail(closed ? error : EIO);
      }
      handle->name = components[index];
      handle->stream_state = LinuxExternalDirectoryState(metadata);
      handle->object = std::exchange(next.value, -1);
    } else {
      handle->external_components.push_back(components[index]);
      handle->external_ancestors.push_back(std::exchange(next.value, -1));
      current = handle->external_ancestors.back();
    }
  }
  for (int ancestor : handle->external_ancestors) {
    ServiceStoreIdentity identity;
    const bool system_config = profile == ServiceExternalProfile::Config &&
        !handle->external_root_absent && handle->identity.owner == "uid:0";
    if (!CaptureLinuxExternalAncestor(ancestor, roles, profile,
            handle->external_policy, &identity, system_config)) return fail(errno);
    for (const auto& previous : handle->external_ancestor_identities) {
      if (previous.device == identity.device && previous.inode == identity.inode) return fail(ESTALE);
    }
    if (!handle->external_root_absent && identity.device == handle->identity.device &&
        identity.inode == handle->identity.inode) return fail(ESTALE);
    handle->external_ancestor_identities.push_back(identity);
  }
  if (handle->external_root_absent) {
    handle->binding_parent_identity = handle->external_ancestor_identities.back();
  }
  if (!RevalidateLinuxExternalRoot(handle.get())) return fail(errno);
  napi_value result, wrapped;
  ServiceStoreHandle* retained = handle.release();
  wrapped = WrapServiceStoreHandle(env, retained);
  if (!wrapped) return LinuxExternalError(env, operation, EIO);
  napi_create_object(env, &result);
  napi_set_named_property(env, result, "handle", wrapped);
  ServiceSetString(env, result, "profile", profile_text);
  ServiceSetString(env, result, "absolutePath", path);
  ServiceObservationSetNullableIdentity(env, result, "rootIdentity",
      retained->external_root_absent ? nullptr : &retained->identity);
  napi_value absence;
  if (retained->external_root_absent) {
    absence = ServiceObservationAbsenceValue(env, retained->binding_parent_identity,
                                            retained->external_missing_segments);
  } else {
    napi_get_null(env, &absence);
  }
  napi_set_named_property(env, result, "absence", absence);
  ServiceSetUint32(env, result, "writes", 0);
  return result;
}

struct LinuxExternalObject {
  LinuxExternalFd object;
  int parent = -1;
  std::string name;
  std::string path;
  ServiceStoreIdentity identity;
  struct stat metadata{};
};

bool LinuxExternalHistoryIdentity(const LinuxExternalObject& object,
                                  ServiceStoreIdentity* identity) {
  *identity = object.identity;
  Sha256 hash;
  if (!hash.Ready()) return false;
  HashField(&hash, "gjc-remote/linux-external-observation-state/v1");
  HashField(&hash, object.identity.security_sha256);
  HashField(&hash, LinuxExternalDirectoryState(object.metadata));
  identity->security_sha256 = hash.Finish();
  return ValidServiceFingerprint(identity->security_sha256);
}

bool OpenLinuxExternalObject(int parent, const std::string& parent_path,
                             const std::string& name, bool directory,
                             const InventoryRoles& roles, ServiceAclProfile profile,
                             LinuxExternalObject* output,
                             bool system_config = false) {
  output->parent = parent;
  output->name = name;
  output->path = parent_path + (parent_path.back() == '/' ? "" : "/") + name;
  if (output->path.size() >= 4096) { errno = EOVERFLOW; return false; }
  output->object.value = openat(parent, name.c_str(), O_RDONLY | O_NONBLOCK |
      O_CLOEXEC | O_NOFOLLOW | (directory ? O_DIRECTORY : 0));
  if (output->object.value < 0) return false;
  if (!CaptureLinuxExternalIdentity(output->object.value, roles, profile,
                                    &output->identity) ||
      fstat(output->object.value, &output->metadata) != 0) return false;
  if (system_config && (output->metadata.st_uid != roles.system || output->metadata.st_gid != 0)) {
    errno = EACCES;
    return false;
  }
  return LinuxExternalNamedMetadata(output->object.value, parent, name,
                                     output->path, output->metadata);
}

bool RevalidateLinuxExternalObject(const LinuxExternalObject& object,
                                   const InventoryRoles& roles) {
  ServiceStoreIdentity identity;
  return CaptureLinuxExternalIdentity(object.object.value, roles,
      object.identity.profile, &identity) &&
      SameServiceStoreIdentity(identity, object.identity) &&
      LinuxExternalNamedMetadata(object.object.value, object.parent,
          object.name, object.path, object.metadata);
}

struct LinuxExternalObjects {
  std::vector<LinuxExternalObject> values;
  bool Close() {
    bool closed = true;
    for (auto iterator = values.rbegin(); iterator != values.rend(); ++iterator) {
      closed = iterator->object.Close() && closed;
    }
    return closed;
  }
  bool Revalidate(const InventoryRoles& roles) const {
    for (const auto& object : values) {
      if (!RevalidateLinuxExternalObject(object, roles)) return false;
    }
    return true;
  }
};

bool PrepareLinuxExternalHistory(const ServiceStoreHandle* root,
                                 const LinuxExternalObjects& opened,
                                 const LinuxExternalObjects& entries,
                                 const std::string& relative,
                                 std::map<std::string, ServiceStoreIdentity>* history,
                                 uint64_t* count, uint64_t* name_bytes) {
  *count = opened.values.size() + entries.values.size() + 1;
  *name_bytes = relative.size();
  for (const auto* objects : {&opened, &entries}) {
    for (const auto& object : objects->values) {
      *name_bytes += object.path.size() - root->external_absolute_path.size() - 1;
    }
  }
  if (root->external_observed_entries > 100000ULL ||
      *count > 100000ULL - root->external_observed_entries ||
      root->external_observed_name_bytes > 64ULL * 1024ULL * 1024ULL ||
      *name_bytes > 64ULL * 1024ULL * 1024ULL - root->external_observed_name_bytes) {
    errno = EOVERFLOW;
    return false;
  }
  // Private metadata-bound history also rejects aliases across separate reads.
  // Index once per call rather than comparing every pair of observed paths.
  std::map<std::pair<uint64_t, uint64_t>, std::string> physical_paths;
  physical_paths.emplace(std::make_pair(root->identity.device, root->identity.inode), "");
  for (size_t index = 0; index < root->external_ancestor_identities.size(); ++index) {
    const auto& ancestor = root->external_ancestor_identities[index];
    physical_paths.emplace(std::make_pair(ancestor.device, ancestor.inode), "/" + std::to_string(index));
  }
  for (const auto& previous : root->directory_identities) {
    physical_paths.emplace(std::make_pair(previous.second.device, previous.second.inode), previous.first);
  }
  for (const auto* objects : {&opened, &entries}) {
    for (const auto& object : objects->values) {
      const std::string key = object.path.substr(root->external_absolute_path.size() + 1);
      ServiceStoreIdentity identity;
      if (!LinuxExternalHistoryIdentity(object, &identity)) { errno = EIO; return false; }
      const auto previous = root->directory_identities.find(key);
      if (previous != root->directory_identities.end() &&
          !SameServiceStoreIdentity(previous->second, identity)) { errno = ESTALE; return false; }
      const auto alias = physical_paths.emplace(std::make_pair(identity.device, identity.inode), key);
      if (!alias.second && alias.first->second != key) { errno = ESTALE; return false; }
      history->emplace(key, std::move(identity));
    }
  }
  size_t additions = 0;
  for (const auto& entry : *history) {
    if (root->directory_identities.find(entry.first) == root->directory_identities.end()) ++additions;
  }
  if (root->directory_identities.size() + additions > 100000ULL) { errno = EOVERFLOW; return false; }
  return true;
}

bool ReadLinuxExternalBytes(const LinuxExternalObject& object, uint64_t maximum,
                            bool first_line, std::vector<uint8_t>* bytes) {
  const uint64_t size = static_cast<uint64_t>(object.metadata.st_size);
  if (!first_line && size > maximum) { errno = EFBIG; return false; }
  bytes->resize(static_cast<size_t>(std::min(size, maximum)));
  size_t offset = 0;
  while (offset < bytes->size()) {
    const ssize_t count = pread(object.object.value, bytes->data() + offset,
        bytes->size() - offset, static_cast<off_t>(offset));
    if (count <= 0) { errno = count == 0 ? ESTALE : errno; return false; }
    offset += static_cast<size_t>(count);
  }
  if (first_line) {
    const auto newline = std::find(bytes->begin(), bytes->end(), '\n');
    if (newline != bytes->end()) {
      bytes->resize(static_cast<size_t>(newline - bytes->begin()) + 1);
    } else if (size > maximum) {
      errno = EFBIG;
      return false;
    }
  }
  return true;
}

bool SnapshotLinuxExternalDirectory(int directory, const std::string& path,
                                    const InventoryRoles& roles,
                                    ServiceExternalProfile profile,
                                    ServiceExternalAclPolicy policy,
                                    LinuxExternalObjects* entries,
                                    bool system_config = false) {
  LinuxExternalFd scan(openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
  if (scan.value < 0) return false;
  DIR* listing = fdopendir(scan.value);
  if (!listing) {
    const int error = errno;
    if (!scan.Close()) { errno = EIO; return false; }
    errno = error;
    return false;
  }
  std::unique_ptr<DIR, int(*)(DIR*)> listing_guard(listing, closedir);
  scan.value = -1;
  int error = 0;
  uint64_t name_bytes = 0;
  std::set<std::string> names;
  for (;;) {
    errno = 0;
    const dirent* entry = readdir(listing);
    if (!entry) { error = errno; break; }
    const size_t length = strnlen(entry->d_name, 256);
    const std::string name(entry->d_name, length);
    if (name == "." || name == "..") continue;
    if (length == 256 || !LinuxExternalName(name) || !names.insert(name).second) {
      error = ESTALE; break;
    }
    name_bytes += name.size();
    if (entries->values.size() >= 10000 || name_bytes > 64ULL * 1024ULL * 1024ULL) {
      error = EOVERFLOW; break;
    }
    struct stat named{};
    if (fstatat(directory, name.c_str(), &named, AT_SYMLINK_NOFOLLOW) != 0) {
      error = errno; break;
    }
    const bool is_directory = S_ISDIR(named.st_mode);
    if (!is_directory && (!S_ISREG(named.st_mode) || named.st_nlink != 1)) {
      error = ESTALE; break;
    }
    entries->values.emplace_back();
    LinuxExternalObject& child = entries->values.back();
    if (!OpenLinuxExternalObject(directory, path, name, is_directory, roles,
            is_directory ? ServiceExternalDirectoryProfile(profile, policy)
                         : ServiceExternalFileProfile(profile, policy), &child, system_config) ||
        !LinuxExternalSameMetadata(named, child.metadata)) {
      error = errno ? errno : ESTALE; break;
    }
  }
  if (closedir(listing_guard.release()) != 0) error = EIO;
  if (error != 0) { errno = error; return false; }
  std::sort(entries->values.begin(), entries->values.end(),
      [](const LinuxExternalObject& left, const LinuxExternalObject& right) {
        return left.name < right.name;
      });
  std::set<std::pair<uint64_t, uint64_t>> identities;
  for (const auto& entry : entries->values) {
    if (!identities.emplace(entry.identity.device, entry.identity.inode).second) {
      errno = ESTALE;
      return false;
    }
  }
  return true;
}

bool LinuxExternalListsEqual(const LinuxExternalObjects& first,
                             const LinuxExternalObjects& second) {
  if (first.values.size() != second.values.size()) return false;
  for (size_t index = 0; index < first.values.size(); ++index) {
    if (first.values[index].name != second.values[index].name ||
        !SameServiceStoreIdentity(first.values[index].identity, second.values[index].identity) ||
        !LinuxExternalSameMetadata(first.values[index].metadata, second.values[index].metadata)) {
      return false;
    }
  }
  return true;
}

napi_value LinuxExternalObservationValue(napi_env env, const char* kind,
                                       const ServiceStoreIdentity* identity,
                                       const ServiceStoreIdentity* anchor,
                                       const std::vector<std::string>& missing,
                                       const std::vector<uint8_t>* bytes,
                                       const LinuxExternalObjects* entries) {
  napi_value result, value;
  napi_create_object(env, &result);
  ServiceSetString(env, result, "kind", kind);
  ServiceObservationSetNullableIdentity(env, result, "identity", identity);
  if (anchor) value = ServiceObservationAbsenceValue(env, *anchor, missing);
  else napi_get_null(env, &value);
  napi_set_named_property(env, result, "absence", value);
  if (bytes) napi_create_buffer_copy(env, bytes->size(), bytes->data(), nullptr, &value);
  else napi_get_null(env, &value);
  napi_set_named_property(env, result, "bytes", value);
  if (entries) {
    napi_create_array_with_length(env, entries->values.size(), &value);
    for (uint32_t index = 0; index < entries->values.size(); ++index) {
      const auto& entry = entries->values[index];
      napi_value item;
      napi_create_object(env, &item);
      ServiceSetString(env, item, "name", entry.name);
      ServiceSetString(env, item, "kind", S_ISDIR(entry.metadata.st_mode) ? "directory" : "file");
      napi_set_named_property(env, item, "identity", ServiceStoreIdentityValue(env, entry.identity));
      napi_set_element(env, value, index, item);
    }
  } else napi_get_null(env, &value);
  napi_set_named_property(env, result, "entries", value);
  ServiceSetUint32(env, result, "writes", 0);
  return result;
}

napi_value ReadLinuxServiceExternalObject(napi_env env, ServiceStoreHandle* root,
                                         const std::string& relative,
                                         const std::string& mode, uint64_t maximum) {
  constexpr const char* operation = "read_service_external_object";
  std::vector<std::string> components;
  if (!relative.empty() && !LinuxExternalPath(relative, false, &components)) {
    ServiceObservationError(env, "SERVICE_INVALID", operation, "invalid-input");
    return nullptr;
  }
  if (mode != "facts" && mode != "directory" && mode != "bytes" && mode != "first-line") {
    ServiceObservationError(env, "SERVICE_UNSUPPORTED", operation, "unsupported");
    return nullptr;
  }
  const bool directory = mode == "directory";
  const bool bytes_mode = mode == "bytes";
  const bool first_line = mode == "first-line";
  if (((directory || mode == "facts") && maximum != 0) ||
      ((bytes_mode || first_line) && (maximum == 0 ||
          maximum > (first_line ? 16ULL * 1024ULL : 1024ULL * 1024ULL))) ||
      (bytes_mode && !components.empty() && components.back() == ".env" && maximum > 256ULL * 1024ULL)) {
    ServiceObservationError(env, "SERVICE_INVALID", operation, "invalid-input");
    return nullptr;
  }
  if (!ServiceActorAuthorized(root->roles)) return LinuxExternalError(env, operation, EACCES);
  if (!RevalidateLinuxExternalRoot(root)) return LinuxExternalError(env, operation, errno);
  if (root->external_components.size() + root->external_missing_segments.size() +
      components.size() + (root->external_root_absent ? 0 : 1) > 64) {
    return LinuxExternalError(env, operation, EOVERFLOW);
  }
  if (root->external_root_absent) {
    if (root->external_observed_entries >= 100000ULL ||
        root->external_observed_name_bytes > 64ULL * 1024ULL * 1024ULL ||
        relative.size() > 64ULL * 1024ULL * 1024ULL - root->external_observed_name_bytes) {
      return LinuxExternalError(env, operation, EOVERFLOW);
    }
    std::vector<std::string> missing = root->external_missing_segments;
    missing.insert(missing.end(), components.begin(), components.end());
    if (!RevalidateLinuxExternalRoot(root)) return LinuxExternalError(env, operation, errno);
    ++root->external_observed_entries;
    root->external_observed_name_bytes += relative.size();
    return LinuxExternalObservationValue(env, "absent", nullptr,
        &root->binding_parent_identity, missing, nullptr, nullptr);
  }
  ServiceExternalProfile profile;
  if (!ParseServiceExternalProfile(root->external_profile, &profile)) {
    return LinuxExternalError(env, operation, ESTALE);
  }
  const bool system_config = profile == ServiceExternalProfile::Config && root->identity.owner == "uid:0";
  LinuxExternalObjects opened, first, second;
  const auto retire = [&]() {
    const bool second_closed = second.Close();
    const bool first_closed = first.Close();
    const bool opened_closed = opened.Close();
    return second_closed && first_closed && opened_closed;
  };
  const auto fail = [&](int error) -> napi_value {
    if (!retire()) { root->poisoned = true; error = EIO; }
    return LinuxExternalError(env, operation, error);
  };
  int current = root->object;
  std::string current_path = root->external_absolute_path;
  ServiceStoreIdentity current_identity = root->identity;
  for (size_t index = 0; index < components.size(); ++index) {
    const bool is_directory = index + 1 < components.size() || directory;
    opened.values.emplace_back();
    auto& next = opened.values.back();
    if (!OpenLinuxExternalObject(current, current_path, components[index], is_directory,
            root->roles, is_directory ? ServiceExternalDirectoryProfile(profile, root->external_policy)
                                     : ServiceExternalFileProfile(profile, root->external_policy), &next, system_config)) {
      const int error = errno;
      if (error != ENOENT) return fail(error);
      // Only ENOENT anchored to a still-identical retained parent is absence.
      struct stat missing{};
      if (!next.object.Close()) return fail(EIO);
      opened.values.pop_back();
      if (!opened.Revalidate(root->roles) || !RevalidateLinuxExternalRoot(root) ||
          fstatat(current, components[index].c_str(), &missing, AT_SYMLINK_NOFOLLOW) == 0 ||
          errno != ENOENT || !opened.Revalidate(root->roles) ||
          !RevalidateLinuxExternalRoot(root)) return fail(ESTALE);
      const std::vector<std::string> segments(components.begin() + index, components.end());
      std::map<std::string, ServiceStoreIdentity> history;
      uint64_t count = 0, name_bytes = 0;
      if (!PrepareLinuxExternalHistory(root, opened, first, relative, &history,
                                       &count, &name_bytes)) return fail(errno);
      if (!retire()) { root->poisoned = true; return LinuxExternalError(env, operation, EIO); }
      root->directory_identities.merge(history);
      root->external_observed_entries += count;
      root->external_observed_name_bytes += name_bytes;
      return LinuxExternalObservationValue(env, "absent", nullptr,
          &current_identity, segments, nullptr, nullptr);
    }
    if (next.identity.device == root->identity.device && next.identity.inode == root->identity.inode) {
      return fail(ESTALE);
    }
    for (size_t prior = 0; prior + 1 < opened.values.size(); ++prior) {
      if (next.identity.device == opened.values[prior].identity.device &&
          next.identity.inode == opened.values[prior].identity.inode) return fail(ESTALE);
    }
    current = next.object.value;
    current_path = next.path;
    current_identity = next.identity;
  }
  std::vector<uint8_t> content, rechecked_content;
  if (directory) {
    struct stat before{}, after{};
    if (fstat(current, &before) != 0 ||
        !SnapshotLinuxExternalDirectory(current, current_path, root->roles, profile,
            root->external_policy, &first, system_config) ||
        !SnapshotLinuxExternalDirectory(current, current_path, root->roles, profile,
            root->external_policy, &second, system_config)) return fail(errno);
    if (!LinuxExternalListsEqual(first, second) || !first.Revalidate(root->roles) ||
        !second.Revalidate(root->roles) || fstat(current, &after) != 0 ||
        !LinuxExternalSameMetadata(before, after)) return fail(ESTALE);
  } else if (bytes_mode || first_line) {
    if (!ReadLinuxExternalBytes(opened.values.back(), maximum, first_line, &content) ||
        !ReadLinuxExternalBytes(opened.values.back(), maximum, first_line, &rechecked_content)) {
      return fail(errno);
    }
    if (content != rechecked_content) return fail(ESTALE);
  }
  if (!opened.Revalidate(root->roles) || !RevalidateLinuxExternalRoot(root) ||
      !first.Revalidate(root->roles) || !second.Revalidate(root->roles)) return fail(ESTALE);
  std::map<std::string, ServiceStoreIdentity> history;
  uint64_t count = 0, name_bytes = 0;
  if (!PrepareLinuxExternalHistory(root, opened, first, relative, &history,
                                   &count, &name_bytes)) return fail(errno);
  if (!ServiceActorAuthorized(root->roles)) return fail(EACCES);
  if (!retire()) { root->poisoned = true; return LinuxExternalError(env, operation, EIO); }
  root->directory_identities.merge(history);
  root->external_observed_entries += count;
  root->external_observed_name_bytes += name_bytes;
  return LinuxExternalObservationValue(env, directory ? "directory" : "file",
      &current_identity, nullptr, {}, bytes_mode || first_line ? &content : nullptr,
      directory ? &first : nullptr);
}
