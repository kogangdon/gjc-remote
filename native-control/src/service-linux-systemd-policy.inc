// Linux-local systemd policy only. G002 store ACLs are deliberately unrelated.
// Exact root:root 0644/0755 base ACLs permit nonroot reads, never policy writes.

struct LinuxSystemdDescriptor {
  int value = -1;
  explicit LinuxSystemdDescriptor(int object = -1) : value(object) {}
  ~LinuxSystemdDescriptor() { if (value >= 0) close(value); }
  LinuxSystemdDescriptor(const LinuxSystemdDescriptor&) = delete;
  LinuxSystemdDescriptor& operator=(const LinuxSystemdDescriptor&) = delete;
  bool Close() { return value < 0 || close(std::exchange(value, -1)) == 0; }
};

bool LinuxSystemdExactAccessAcl(acl_t acl, bool directory) {
  if (!acl || acl_valid(acl) != 0) return false;
  bool owner = false, group = false, other = false;
  size_t count = 0;
  acl_entry_t entry;
  int cursor = ACL_FIRST_ENTRY;
  int found = 0;
  while ((found = acl_get_entry(acl, cursor, &entry)) == 1) {
    cursor = ACL_NEXT_ENTRY;
    ++count;
    acl_tag_t tag;
    acl_permset_t permissions;
    if (acl_get_tag_type(entry, &tag) != 0 ||
        acl_get_permset(entry, &permissions) != 0) return false;
    const int read = acl_get_perm(permissions, ACL_READ);
    const int write = acl_get_perm(permissions, ACL_WRITE);
    const int execute = acl_get_perm(permissions, ACL_EXECUTE);
    if (read < 0 || write < 0 || execute < 0) return false;
    const int mode = (read ? 4 : 0) | (write ? 2 : 0) | (execute ? 1 : 0);
    if (tag == ACL_USER_OBJ) {
      if (owner || mode != (directory ? 7 : 6)) return false;
      owner = true;
    } else if (tag == ACL_GROUP_OBJ) {
      if (group || mode != (directory ? 5 : 4)) return false;
      group = true;
    } else if (tag == ACL_OTHER) {
      if (other || mode != (directory ? 5 : 4)) return false;
      other = true;
    } else {
      // Named users/groups and masks are not this root-only policy, even if
      // their current effective write permission happens to be masked out.
      return false;
    }
  }
  return found == 0 && count == 3 && owner && group && other;
}

bool LinuxSystemdDefaultAclEmpty(acl_t defaults) {
  if (!defaults) return false;
  acl_entry_t entry;
  return acl_get_entry(defaults, ACL_FIRST_ENTRY, &entry) == 0;
}

bool LinuxSystemdEmptyDefaultAcl(int directory) {
  const std::string descriptor = "/proc/self/fd/" + std::to_string(directory);
  errno = 0;
  acl_t defaults = acl_get_file(descriptor.c_str(), ACL_TYPE_DEFAULT);
  if (!defaults) return errno == ENODATA;
  const bool empty = LinuxSystemdDefaultAclEmpty(defaults);
  acl_free(defaults);
  return empty;
}

bool LinuxSystemdPolicyMetadata(const struct stat& metadata, bool directory) {
  const mode_t expected = directory ? S_IFDIR | 0755 : S_IFREG | 0644;
  return metadata.st_uid == 0 && metadata.st_gid == 0 &&
      metadata.st_mode == expected && (directory || metadata.st_nlink == 1);
}

bool SameLinuxSystemdMetadata(const struct stat& left, const struct stat& right) {
  return left.st_dev == right.st_dev && left.st_ino == right.st_ino &&
      left.st_mode == right.st_mode && left.st_uid == right.st_uid &&
      left.st_gid == right.st_gid && left.st_nlink == right.st_nlink &&
      left.st_size == right.st_size &&
      left.st_mtim.tv_sec == right.st_mtim.tv_sec &&
      left.st_mtim.tv_nsec == right.st_mtim.tv_nsec &&
      left.st_ctim.tv_sec == right.st_ctim.tv_sec &&
      left.st_ctim.tv_nsec == right.st_ctim.tv_nsec;
}

bool VerifyLinuxSystemdPolicy(int object, bool directory) {
  struct stat before{}, after{};
  if (object < 0 || fstat(object, &before) != 0 ||
      !LinuxSystemdPolicyMetadata(before, directory)) return false;
  acl_t access = acl_get_fd(object);
  const bool exact = LinuxSystemdExactAccessAcl(access, directory);
  if (access) acl_free(access);
  return exact && (!directory || LinuxSystemdEmptyDefaultAcl(object)) &&
      fstat(object, &after) == 0 && SameLinuxSystemdMetadata(before, after);
}

bool VerifyLinuxTrustedSystemdDirectory(int directory) {
  return VerifyLinuxSystemdPolicy(directory, true);
}

bool CaptureLinuxSystemdIdentity(int object, bool directory,
                                 ServiceStoreIdentity* identity) {
  if (!VerifyLinuxSystemdPolicy(object, directory)) return false;
  const bool captured = directory
      ? CaptureExternalAncestorIdentity(object, identity)
      : CaptureExternalServiceFileIdentity(object, identity);
  return captured && VerifyLinuxSystemdPolicy(object, directory);
}

bool LinuxSystemdNamedIdentityMatches(
    int parent, const std::string& name, const ServiceStoreIdentity& identity,
    bool directory) {
  struct stat named{};
  return fstatat(parent, name.c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0 &&
      LinuxSystemdPolicyMetadata(named, directory) &&
      static_cast<uint64_t>(named.st_dev) == identity.device &&
      static_cast<uint64_t>(named.st_ino) == identity.inode &&
      static_cast<uint32_t>(named.st_mode) == identity.mode &&
      "uid:" + std::to_string(named.st_uid) == identity.owner;
}

bool LinuxSystemdMutationActor() {
  return getuid() == 0 && geteuid() == 0;
}

bool ApplyLinuxSystemdPolicy(int object, bool directory, uint32_t* writes) {
  if (!LinuxSystemdMutationActor() || fchown(object, 0, 0) != 0) return false;
  ++*writes;
  acl_t access = acl_from_text(directory
      ? "u::rwx,g::r-x,o::r-x" : "u::rw-,g::r--,o::r--");
  const bool applied = access && acl_set_fd(object, access) == 0;
  if (access) acl_free(access);
  if (!applied || fchmod(object, directory ? 0755 : 0644) != 0) return false;
  if (directory) {
    const std::string descriptor = "/proc/self/fd/" + std::to_string(object);
    if (acl_delete_def_file(descriptor.c_str()) != 0 && errno != ENODATA) return false;
  }
  return fsync(object) == 0 && VerifyLinuxSystemdPolicy(object, directory);
}

bool OpenLinuxSystemdScope(ServiceStoreHandle* scope) {
  scope->external_ancestors.reserve(3);
  scope->external_ancestor_identities.reserve(3);
  LinuxSystemdDescriptor current(open("/",
      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
  const char* segments[] = {"etc", "systemd", "system"};
  for (const char* segment : segments) {
    ServiceStoreIdentity identity;
    if (!CaptureLinuxSystemdIdentity(current.value, true, &identity)) return false;
    LinuxSystemdDescriptor next(openat(current.value, segment,
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    if (next.value < 0) return false;
    scope->external_ancestors.push_back(current.value);
    current.value = -1;
    scope->external_ancestor_identities.push_back(std::move(identity));
    current.value = std::exchange(next.value, -1);
  }
  if (!CaptureLinuxSystemdIdentity(current.value, true, &scope->identity)) return false;
  std::string canonical;
  if (!CaptureServiceStoreObjectPath(current.value, &canonical) ||
      canonical != "/etc/systemd/system") return false;
  scope->object = std::exchange(current.value, -1);
  return RevalidateLinuxSystemdScope(scope);
}

bool RevalidateLinuxSystemdScope(ServiceStoreHandle* scope) {
  if (!ServiceStoreNativeHandleOpen(scope) || scope->roles.system != 0 ||
      !ServiceActorAuthorized(scope->roles) ||
      scope->external_ancestors.size() != 3 ||
      scope->external_ancestor_identities.size() != 3) return false;
  LinuxSystemdDescriptor named_root(open("/",
      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
  ServiceStoreIdentity root_identity;
  const bool root_exact = CaptureLinuxSystemdIdentity(
          named_root.value, true, &root_identity) &&
      SameServicePhysicalIdentity(root_identity, scope->external_ancestor_identities[0]);
  const bool root_closed = named_root.Close();
  if (!root_exact || !root_closed) return false;
  const char* segments[] = {"etc", "systemd", "system"};
  for (size_t index = 0; index < 4; ++index) {
    const int held = index < 3 ? scope->external_ancestors[index] : scope->object;
    const ServiceStoreIdentity& expected = index < 3
        ? scope->external_ancestor_identities[index] : scope->identity;
    ServiceStoreIdentity actual;
    if (!CaptureLinuxSystemdIdentity(held, true, &actual) ||
        !SameServicePhysicalIdentity(actual, expected)) return false;
    if (index == 0) continue;
    LinuxSystemdDescriptor named(openat(scope->external_ancestors[index - 1],
        segments[index - 1], O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    ServiceStoreIdentity named_identity;
    const bool exact = CaptureLinuxSystemdIdentity(named.value, true, &named_identity) &&
        SameServicePhysicalIdentity(named_identity, expected);
    const bool closed = named.Close();
    if (!exact || !closed) return false;
  }
  std::string canonical;
  return CaptureServiceStoreObjectPath(scope->object, &canonical) &&
      canonical == "/etc/systemd/system";
}
