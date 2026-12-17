// Linux x64 private controller only. The parser and the authenticated inventory
// live in the store; this session never represents ordinary file bytes as hashed.
bool ServiceDirectoryStateToken(int directory, std::string* token);
bool ServiceArtifactStateToken(int file, std::string* token);
bool ServiceStoreNumber(napi_env, napi_value, uint64_t, uint64_t*);
bool RebindPublishedServiceDirectory(napi_env, ServiceStoreHandle*, napi_value,
                                     ServiceStoreHandle*, const std::string&,
                                     const ServiceStoreIdentity&);

constexpr uint64_t kInstallFileLimit = 2ULL * 1024 * 1024 * 1024;
constexpr uint64_t kInstallInventoryLimit = 32ULL * 1024 * 1024;
constexpr uint64_t kInstallFrameLimit = 1024 * 1024;
const napi_type_tag kInstallSessionTag = {0x496e7374616c6c53ULL, 0x657373696f6e5633ULL};

bool InstallUtf8(const std::string& name) {
  size_t i = 0;
  while (i < name.size()) {
    const uint8_t lead = name[i++];
    if (lead < 0x80) continue;
    if (lead < 0xc2 || lead > 0xf4) return false;
    const size_t extra = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
    if (extra > name.size() - i) return false;
    const uint8_t second = name[i];
    if ((lead == 0xe0 && second < 0xa0) || (lead == 0xed && second >= 0xa0) ||
        (lead == 0xf0 && second < 0x90) || (lead == 0xf4 && second >= 0x90)) return false;
    for (size_t j = 0; j < extra; ++j) {
      if ((name[i++] & 0xc0) != 0x80) return false;
    }
  }
  return true;
}

// Linux 5.8 added writeback error reporting, but sync_filesystem() ignored
// filesystem sync callback errors until 5.17. Accept stable X.Y.Z + distro suffix.
bool InstallSyncKernel(std::string_view release) {
  unsigned version[3]{};
  for (size_t i = 0; i < 3; ++i) {
    const char* begin = release.data();
    const auto part = std::from_chars(begin, begin + release.size(), version[i]);
    if (part.ec != std::errc{} || (part.ptr - begin > 1 && *begin == '0')) return false;
    release.remove_prefix(part.ptr - begin);
    if (i < 2) {
      if (release.empty() || release.front() != '.') return false;
      release.remove_prefix(1);
    }
  }
  if (!release.empty()) {
    if (release.front() != '-' && release.front() != '+' && release.front() != '.') return false;
    if (release.size() == 1 && release.front() != '+') return false;
    const auto letter = [](char c) {
      return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
    };
    for (size_t i = 1; i < release.size(); ++i) {
      const char c = release[i];
      if ((c == 'r' || c == 'R') && i + 1 < release.size() &&
          (release[i + 1] == 'c' || release[i + 1] == 'C') &&
          (i + 2 == release.size() || !letter(release[i + 2]))) return false;
      if (!letter(c) && !(c >= '0' && c <= '9') &&
          c != '-' && c != '.' && c != '+' && c != '_') return false;
    }
  }
  return version[0] > 5 || (version[0] == 5 && version[1] >= 17);
}

bool InstallPublicationInTime(uint64_t deadline_ms) {
  timespec now{};
  if (clock_gettime(CLOCK_REALTIME, &now) != 0 || now.tv_sec < 0) return false;
  const uint64_t current_ms = static_cast<uint64_t>(now.tv_sec) * 1000 +
      static_cast<uint64_t>(now.tv_nsec) / 1000000;
  return current_ms < deadline_ms && deadline_ms - current_ms <= 600000;
}

bool IsInstallCandidateName(const ServiceStoreHandle* parent, const std::string& name) {
  return parent && parent->root_kind == "staging" && parent->parent == parent->root &&
      parent->kind == ServiceStoreHandleKind::Directory && name == "candidate";
}

// This negative guard deliberately does not depend on the live session, ACL,
// role, or access mode. A different handle cannot authorize generic mutation.
bool InstallCandidateDirectory(const ServiceStoreHandle* directory) {
  for (auto* d = directory; d && d->parent; d = d->parent) {
    if (IsInstallCandidateName(d->parent, d->name)) return true;
  }
  return false;
}

bool InstallLayoutCurrent(const ServiceStoreHandle* directory) {
  std::string current;
  return !directory->install_layout_state.empty() &&
      ServiceDirectoryStateToken(directory->object, &current) &&
      current == directory->install_layout_state;
}

bool InstallNamedHandle(ServiceStoreHandle* handle, int parent, bool directory) {
  struct stat held{}, named{};
  return ServiceStoreNativeHandleOpen(handle) && !handle->poisoned &&
      fstat(handle->object, &held) == 0 &&
      fstatat(parent, handle->name.c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0 &&
      (directory ? S_ISDIR(held.st_mode) && LinuxArtifactMetadataSafe(held)
                 : S_ISREG(held.st_mode) && held.st_nlink == 1) &&
      held.st_dev == handle->identity.device && held.st_ino == handle->identity.inode &&
      held.st_mode == handle->identity.mode && held.st_dev == named.st_dev &&
      held.st_ino == named.st_ino && held.st_mode == named.st_mode &&
      held.st_uid == named.st_uid && InstallSameMount(parent, handle->object, handle->name.c_str());
}

struct InstallFile {
  int fd = -1;
  ServiceStoreHandle* parent = nullptr;
  napi_ref parent_ref = nullptr;
  std::string name, state;
  uint64_t size = 0, offset = 0;
  bool executable = false;
  ServiceStoreIdentity identity;

  bool Bound() const {
    struct stat held{}, named{};
    return fstat(fd, &held) == 0 && S_ISREG(held.st_mode) && LinuxArtifactMetadataSafe(held) &&
        held.st_size == static_cast<off_t>(offset) &&
        InstallSameMount(parent->object, fd, name.c_str()) &&
        fstatat(parent->object, name.c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0 &&
        held.st_dev == named.st_dev && held.st_ino == named.st_ino &&
        held.st_mode == named.st_mode && held.st_uid == named.st_uid &&
        held.st_nlink == named.st_nlink && held.st_size == named.st_size;
  }

  bool Exact() const {
    ServiceStoreIdentity current;
    std::string token;
    return Bound() && CaptureServiceStoreIdentity(fd, parent->roles, identity.profile, &current) &&
        SameServiceStoreIdentity(identity, current) && ServiceArtifactStateToken(fd, &token) &&
        token == state;
  }

  bool Apply(ServiceAclProfile profile, uint32_t* writes) {
    bool mutated = false;
    bool applied = false;
    try {
      applied = BuildPosixServiceAcl(fd, parent->roles, profile, true,
                                     &mutated, ServiceAclSync::InstallSession);
    } catch (...) {
      if (mutated) ++*writes;
      throw;
    }
    if (mutated) ++*writes;
    ServiceStoreIdentity current;
    if (!applied || !mutated || !CaptureServiceStoreIdentity(fd, parent->roles, profile, &current) ||
        (profile != ServiceAclProfile::StagingFile &&
         (current.device != identity.device || current.inode != identity.inode)) ||
        !ServiceArtifactStateToken(fd, &state)) return false;
    identity = std::move(current);
    return Exact();
  }

  bool Retire(napi_env env) {
    bool ok = fd < 0 || close(std::exchange(fd, -1)) == 0;
    if (parent_ref && napi_delete_reference(env, std::exchange(parent_ref, nullptr)) != napi_ok) ok = false;
    parent = nullptr;
    return ok;
  }
};

struct InstallFrame {
  napi_value parent_value = nullptr;
  ServiceStoreHandle* parent = nullptr;
  std::string name;
  uint64_t size = 0, offset = 0;
  bool executable = false, final = false;
  size_t length = 0;
  const uint8_t* data = nullptr;

  bool Parse(napi_env env, napi_value value) {
    const char* fields[] = {"parentHandle", "name", "size", "executable", "offset", "data", "final"};
    napi_value v[7];
    if (!InventoryOrdinaryDataObject(env, value, fields, 7, v) ||
        !ServiceStoreHandleArg(env, v[0], &parent) || !InventoryString(env, v[1], &name) ||
        !ValidServiceStoreComponent(name) || !ServiceStoreNumber(env, v[2], kInstallFileLimit, &size) ||
        napi_get_value_bool(env, v[3], &executable) != napi_ok ||
        !ServiceStoreNumber(env, v[4], size, &offset) ||
        napi_get_value_bool(env, v[6], &final) != napi_ok) return false;
    parent_value = v[0];
    // Some Node versions accept other ArrayBufferViews in napi_is_buffer.
    bool buffer = false, same = false, ordinary = false, detached = false;
    napi_value sample, expected, prototype, backing;
    napi_typedarray_type type;
    void* raw = nullptr;
    if (napi_is_buffer(env, v[5], &buffer) != napi_ok || !buffer ||
        napi_create_buffer(env, 0, nullptr, &sample) != napi_ok ||
        napi_get_prototype(env, sample, &expected) != napi_ok ||
        napi_get_prototype(env, v[5], &prototype) != napi_ok ||
        napi_strict_equals(env, prototype, expected, &same) != napi_ok || !same ||
        napi_get_typedarray_info(env, v[5], &type, &length, &raw, &backing, nullptr) != napi_ok ||
        type != napi_uint8_array || (length && !raw) || length > kInstallFrameLimit ||
        napi_is_arraybuffer(env, backing, &ordinary) != napi_ok || !ordinary ||
        napi_is_detached_arraybuffer(env, backing, &detached) != napi_ok || detached ||
        (!length && size) || length > size - offset || final != (offset + length == size)) return false;
    data = static_cast<const uint8_t*>(raw);
    return true;
  }
};

// Only the N-API session owns the state. Store handles carry weak back-links;
// the original description, both locks and the active parent are pinned by refs.
struct InstallSession {
  napi_env env = nullptr;
  ServiceStoreHandle *root = nullptr, *lock = nullptr, *service = nullptr;
  napi_ref root_ref = nullptr, lock_ref = nullptr, service_ref = nullptr;
  std::string binding, archive, key;
  uint64_t deadline = 0, files = 0, bytes = 0;
  bool failed = false, closed = false, sealed = false, published = false;
  bool uncertain = false, inventory = true;
  const char* error = "SERVICE_INVALID";
  InstallFile file;
  // Only directories created in this session can be reopened. A sealed child
  // leaves the pending set; a parent listing must observe its release ACL.
  using DirectoryKey = std::pair<uint64_t, std::string>;
  std::map<DirectoryKey, ServiceStoreIdentity> pending;

  bool Close() {
    if (closed) return false;
    closed = true;
    bool ok = file.Retire(env);
    for (auto ref : {root_ref, lock_ref, service_ref}) {
      if (ref && napi_delete_reference(env, ref) != napi_ok) ok = false;
    }
    pending.clear();
    uncertain = uncertain || !ok;
    return !uncertain;
  }
  ~InstallSession() { if (!closed) Close(); }

  bool Fenced() const {
    return !failed && !closed && !published && InstallPublicationInTime(deadline) &&
        LinuxArtifactMutationActor(root->roles) && lock->lock_held && service->lock_held &&
        lock->exclusive && service->exclusive && lock->scope == "artifact" &&
        service->scope == "service-key" && service->service_key == key &&
        service->root == lock->root && service->roles_fingerprint == root->roles_fingerprint &&
        lock->roles_fingerprint == root->roles_fingerprint &&
        InstallNamedHandle(lock, lock->binding_parent, false) &&
        InstallNamedHandle(service, service->binding_parent, false);
  }

  bool Authorized() const {
    return Fenced() && ServiceLockAuthorizes(root, lock, true) &&
        RevalidateServiceStoreHandle(service) && InstallPublicationInTime(deadline);
  }

  bool Local(ServiceStoreHandle* parent, bool writing = true) const {
    if (!Fenced() || sealed || !parent || parent->env != env ||
        (writing && parent->access != ServiceStoreAccess::Write)) return false;
    for (size_t depth = 0; depth < 64 && parent; ++depth, parent = parent->parent) {
      if (parent->kind != ServiceStoreHandleKind::Directory || parent->root != root->root ||
          parent->root_kind != "staging" || parent->root_nonce != root->root_nonce ||
          parent->roles_fingerprint != root->roles_fingerprint || !parent->parent ||
          parent->install_session.lock().get() != this ||
          parent->profile != ServiceAclProfile::StagingDirectory ||
          !InstallNamedHandle(parent, parent->parent->object, true)) return false;
      if (parent == root) {
        return InstallNamedHandle(root->parent, root->root->object, true) &&
            InstallNamedHandle(root->root, root->root->binding_parent, true);
      }
    }
    return false;
  }

  bool AllowDirectory(ServiceStoreHandle* parent, const std::string& name,
                      bool create, const ServiceStoreIdentity& expected) const {
    if (inventory || !Local(parent, create) || file.parent) return false;
    size_t depth = 0;
    for (auto* d = parent; d != root; d = d->parent) {
      if (++depth >= 63) return false;
    }
    const auto entry = pending.find({parent->identity.inode, name});
    if (create) return files && pending.size() < 100001ULL * 64 && entry == pending.end();
    return entry != pending.end() && SameServiceStoreIdentity(expected, entry->second);
  }

  bool AcceptDirectory(ServiceStoreHandle* child, bool create) noexcept {
    try {
      if (!Local(child, create)) return false;
      if (!create) return true;
      child->parent->install_layout_state.clear();
      return pending.emplace(DirectoryKey{child->parent->identity.inode, child->name}, child->identity).second;
    } catch (...) { return false; }
  }

  bool ReadyToSeal(ServiceStoreHandle* directory) const {
    return !file.parent && !files && !bytes && !directory->children && Local(directory) &&
        (directory != root || pending.empty());
  }

  bool Begin(napi_env e, napi_value* args) {
    env = e;
    const char* fields[] = {"serviceKey", "transactionNonce", "bindingSha256", "archiveSha256",
                            "deadlineMs", "files", "bytes"};
    napi_value v[7];
    std::string nonce;
    if (!InventoryOrdinaryDataObject(env, args[2], fields, 7, v) ||
        !InventoryString(env, v[0], &key) || !ValidServiceInstanceKey(key) ||
        !InventoryString(env, v[1], &nonce) || nonce.size() != 32 ||
        nonce.find_first_not_of("0123456789abcdef") != std::string::npos ||
        !InventoryString(env, v[2], &binding) || !ValidServiceFingerprint(binding) ||
        !InventoryString(env, v[3], &archive) || !ValidServiceFingerprint(archive) ||
        !ServiceStoreNumber(env, v[4], 9007199254740991ULL, &deadline) ||
        !ServiceStoreNumber(env, v[5], 100001, &files) || !files ||
        !ServiceStoreNumber(env, v[6], kInstallFileLimit + kInstallInventoryLimit, &bytes) || !bytes ||
        !ServiceStoreHandleArg(env, args[0], &root) || !ServiceStoreHandleArg(env, args[1], &lock) ||
        root->env != env || lock->env != env || !root->install_fresh || root->children || root->lock != lock ||
        !IsInstallCandidateName(root->parent, root->name) || !root->parent->install_fresh ||
        root->parent->name != key + "-" + nonce + "-application" ||
        root->parent->profile != ServiceAclProfile::StagingDirectory ||
        root->profile != ServiceAclProfile::StagingDirectory || root->access != ServiceStoreAccess::Write ||
        lock->kind != ServiceStoreHandleKind::Lock || !lock->install_session.expired() ||
        !lock->exclusive || lock->scope != "artifact" || gServiceStoreLocks.empty() ||
        gServiceStoreLocks.front() != lock) return false;
    for (auto* held : gServiceStoreLocks) {
      if (held->env == env && held->scope == "service-key" && held->service_key == key) service = held;
    }
    napi_value service_object;
    if (!service || !service->service_lock_weak || !Authorized() ||
        napi_get_reference_value(env, service->service_lock_weak, &service_object) != napi_ok ||
        !service_object || napi_create_reference(env, service_object, 1, &service_ref) != napi_ok ||
        napi_create_reference(env, args[0], 1, &root_ref) != napi_ok ||
        napi_create_reference(env, args[1], 1, &lock_ref) != napi_ok) return false;
    root->install_fresh = false;
    return true;
  }

  bool Consume(const InstallFrame& frame, uint32_t* writes) {
    if (!files || frame.size > bytes || !Local(frame.parent) ||
        (inventory && (frame.parent != root || frame.name != "bundle-files.json" ||
                       frame.executable || !frame.size || frame.size > kInstallInventoryLimit))) return false;
    if (!file.parent) {
      if (frame.offset || (files == 1 && frame.size != bytes) ||
          napi_create_reference(env, frame.parent_value, 1, &file.parent_ref) != napi_ok) return false;
      file.parent = frame.parent;
      file.name = frame.name;
      file.size = frame.size;
      file.executable = frame.executable;
      file.offset = 0;
      file.fd = openat(file.parent->object, file.name.c_str(),
                       O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
      if (file.fd < 0) {
        error = errno == EEXIST ? "SERVICE_ALREADY_EXISTS" : "SERVICE_IO_FAILED";
        return false;
      }
      ++*writes;
      file.parent->install_layout_state.clear();
      if (!file.Bound() || !file.Apply(ServiceAclProfile::StagingFile, writes)) return false;
    } else if (file.parent != frame.parent || file.name != frame.name || file.size != frame.size ||
               file.executable != frame.executable || file.offset != frame.offset || !file.Exact()) {
      return false;
    }
    size_t cursor = 0;
    while (cursor < frame.length) {
      if (!InstallPublicationInTime(deadline)) return false;
      const ssize_t count = write(file.fd, frame.data + cursor, frame.length - cursor);
      if (count < 0 && errno == EINTR) continue;
      if (count <= 0) {
        error = "SERVICE_IO_FAILED";
        return false;
      }
      if (!file.offset) ++*writes;
      if (static_cast<size_t>(count) > frame.length - cursor) return false;
      cursor += count;
      file.offset += count;
    }
    if (!Local(file.parent) || !ServiceArtifactStateToken(file.fd, &file.state) || !file.Exact()) return false;
    if (!frame.final) return true;
    if (!file.Apply(file.executable ? ServiceAclProfile::ReleaseExecutable : ServiceAclProfile::ReleaseFile,
                    writes) || !Local(file.parent)) return false;
    if (!file.Retire(env)) {
      uncertain = true;
      return false;
    }
    inventory = false;
    --files;
    bytes -= frame.size;
    return InstallPublicationInTime(deadline);
  }

  bool Seal(ServiceStoreHandle* directory, const ServiceStoreIdentity& expected, uint32_t* writes) {
    struct stat before{}, after{};
    if (!ReadyToSeal(directory) || !SameServiceStoreIdentity(directory->identity, expected) ||
        !Authorized() || !ServiceLockAuthorizes(directory, lock, true) ||
        fstat(directory->object, &before) != 0 ||
        !InstallLayoutCurrent(directory) || !InstallPublicationInTime(deadline)) return false;
    bool mutated = false, applied = false;
    try {
      applied = BuildPosixServiceAcl(directory->object, directory->roles,
          ServiceAclProfile::ReleaseDirectory, true, &mutated, ServiceAclSync::InstallSession);
    } catch (...) {
      if (mutated) ++*writes;
      throw;
    }
    if (mutated) ++*writes;
    ServiceStoreIdentity identity;
    if (!applied || !mutated || !CaptureServiceStoreIdentity(directory->object, directory->roles,
            ServiceAclProfile::ReleaseDirectory, &identity) ||
        identity.device != expected.device || identity.inode != expected.inode) return false;
    directory->profile = identity.profile;
    directory->identity = identity;
    // ACL changes advance ctime, not the directory entry set or its mtime.
    if (!ServiceLockAuthorizes(directory, lock, true) ||
        !ServiceDirectoryStateToken(directory->object, &directory->install_layout_state) ||
        fstat(directory->object, &after) != 0 || before.st_nlink != after.st_nlink ||
        before.st_mtim.tv_sec != after.st_mtim.tv_sec || before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
        !InstallPublicationInTime(deadline)) return false;
    if (directory != root) return pending.erase({directory->parent->identity.inode, directory->name}) == 1;
    // Even a failed syncfs can advance the error cursor. No replacement fd,
    // retry, or authority until post-barrier checks on this description pass.
    if (!Authorized() || !InstallLayoutCurrent(root) || !InstallPublicationInTime(deadline) ||
        syncfs(root->object) != 0 || !Authorized() || !InstallLayoutCurrent(root) ||
        !InstallPublicationInTime(deadline)) return false;
    sealed = true;
    return true;
  }

  bool Publish(napi_value destination_value, napi_value intent, uint32_t* writes) {
    const char* fields[] = {"bindingSha256", "sourceIdentity"};
    napi_value v[2];
    ServiceStoreHandle* destination = nullptr;
    ServiceStoreIdentity expected;
    std::string digest;
    if (!sealed || !InventoryOrdinaryDataObject(env, intent, fields, 2, v) ||
        !InventoryString(env, v[0], &digest) || digest != binding ||
        !ServiceStoreIdentityArg(env, v[1], &expected) || !SameServiceStoreIdentity(root->identity, expected) ||
        !ServiceStoreHandleArg(env, destination_value, &destination) || destination->env != env ||
        destination->kind != ServiceStoreHandleKind::Root || destination->root_kind != "releases" ||
        destination->access != ServiceStoreAccess::Write || root->children ||
        root->profile != ServiceAclProfile::ReleaseDirectory ||
        root->identity.device != destination->identity.device || !Authorized() ||
        !ServiceLockAuthorizes(destination, lock, true) || !InstallSameMount(root->object, destination->object) ||
        !InstallLayoutCurrent(root)) return false;
    struct stat entry{};
    if (fstatat(destination->object, archive.c_str(), &entry, AT_SYMLINK_NOFOLLOW) == 0) {
      error = "SERVICE_ALREADY_EXISTS";
      return false;
    }
    if (errno != ENOENT) {
      uncertain = true;
      return false;
    }
    if (!Authorized() || !ServiceLockAuthorizes(destination, lock, true) || !InstallLayoutCurrent(root) ||
        !InstallPublicationInTime(deadline)) return false;
    if (RenameAt2(root->parent->object, root->name, destination->object, archive, 1) != 0) {
      uncertain = errno != EEXIST && errno != ENOTEMPTY;
      if (!uncertain) error = "SERVICE_ALREADY_EXISTS";
      if (uncertain) {
        // A late error does not establish that no rename took place.
        FlushServiceStoreDirectory(root->parent->object);
        FlushServiceStoreDirectory(destination->object);
      }
      return false;
    }
    ++*writes;
    // From rename on, no deadline/cancellation check may skip reconciliation.
    const bool source_synced = FlushServiceStoreDirectory(root->parent->object);
    const bool destination_synced = FlushServiceStoreDirectory(destination->object);
    const bool source_absent = fstatat(root->parent->object, root->name.c_str(), &entry,
                                      AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT;
    if (!RebindPublishedServiceDirectory(env, root, destination_value, destination, archive, expected)) return false;
    int reopened = -1;
    const bool observed = ServiceStoreNamedDirectoryExact(destination->object, archive, destination->roles,
                                                          expected, &reopened);
    const bool mount = observed && InstallSameMount(destination->object, reopened, archive.c_str());
    const bool retired = reopened >= 0 && close(reopened) == 0;
    const bool current = ServiceLockAuthorizes(root, lock, true) &&
        ServiceLockAuthorizes(destination, lock, true) && RevalidateServiceStoreHandle(service);
    published = true;
    return source_synced && destination_synced && source_absent && mount && retired && current;
  }
};

void InstallHandleRetired(ServiceStoreHandle* handle, bool released) {
  auto session = handle->install_session.lock();
  if (!session || session->closed) return;
  if (!released) session->uncertain = true;
  if (!released || handle == session->root || handle == session->lock || handle == session->service ||
      handle == session->file.parent) session->failed = true;
}

struct InstallStep {
  InstallSession* session;
  bool complete = false;
  explicit InstallStep(InstallSession* s) : session(s) {}
  ~InstallStep() { if (session && !complete) session->failed = true; }
};

using InstallOwner = std::shared_ptr<InstallSession>;
void FinalizeInstallSession(napi_env, void* raw, void*) {
  delete static_cast<InstallOwner*>(raw);
}

InstallSession* InstallSessionArg(napi_env env, napi_value value) {
  bool tagged = false;
  void* raw = nullptr;
  if (!value || napi_check_object_type_tag(env, value, &kInstallSessionTag, &tagged) != napi_ok ||
      !tagged || napi_unwrap(env, value, &raw) != napi_ok || !raw) return nullptr;
  auto* session = static_cast<InstallOwner*>(raw)->get();
  return session->env == env && !session->closed ? session : nullptr;
}

napi_value BeginInstallV3(napi_env env, napi_callback_info info) {
  napi_value args[3], object, result, writes;
  try {
    auto owner = std::make_unique<InstallOwner>(std::make_shared<InstallSession>());
    if (!gInventoryValidationActive && InventoryArgs(env, info, 3, args) && (*owner)->Begin(env, args) &&
        napi_create_object(env, &object) == napi_ok && napi_type_tag_object(env, object, &kInstallSessionTag) == napi_ok &&
        napi_create_object(env, &result) == napi_ok && napi_create_uint32(env, 0, &writes) == napi_ok &&
        napi_set_named_property(env, result, "session", object) == napi_ok &&
        napi_set_named_property(env, result, "writes", writes) == napi_ok &&
        napi_wrap(env, object, owner.get(), FinalizeInstallSession, nullptr, nullptr) == napi_ok) {
      (*owner)->root->install_session = *owner;
      (*owner)->lock->install_session = *owner;
      (*owner)->service->install_session = *owner;
      owner.release();
      return result;
    }
  } catch (...) {
    ServiceError(env, "SERVICE_IO_FAILED", "begin_install_v3");
    return nullptr;
  }
  ServiceError(env, "SERVICE_INVALID", "begin_install_v3");
  return nullptr;
}

enum class InstallOperation { Consume, Seal, Publish, Close };

napi_value RunInstallStep(napi_env env, napi_callback_info info, InstallOperation operation,
                          const char* name, size_t arity) {
  napi_value args[3]{}, handle = nullptr, identity = nullptr, result, count;
  const bool exact = InventoryArgs(env, info, arity, args);
  auto* session = InstallSessionArg(env, args[0]);
  InstallStep step(session);
  uint32_t writes = 0;
  bool ok = false;
  try {
    if (session && exact && !gInventoryValidationActive && operation == InstallOperation::Close) {
      ok = session->Close();
    } else if (session && exact && !gInventoryValidationActive && !session->failed && !session->published) {
      if (operation == InstallOperation::Consume) {
        InstallFrame frame;
        ok = frame.Parse(env, args[1]) && session->Consume(frame, &writes);
        if (ok && frame.final) identity = ServiceStoreIdentityValue(env, session->file.identity);
        else if (ok) ok = napi_get_null(env, &identity) == napi_ok;
      } else if (operation == InstallOperation::Seal) {
        ServiceStoreHandle* directory = nullptr;
        ServiceStoreIdentity expected;
        ok = ServiceStoreIdentityArg(env, args[2], &expected) &&
            ServiceStoreHandleArg(env, args[1], &directory) && session->Seal(directory, expected, &writes);
        if (ok) {
          handle = args[1];
          identity = ServiceStoreIdentityValue(env, directory->identity);
        }
      } else if (operation == InstallOperation::Publish) {
        ok = napi_get_reference_value(env, session->root_ref, &handle) == napi_ok && handle &&
            session->Publish(args[1], args[2], &writes);
        if (ok) identity = ServiceStoreIdentityValue(env, session->root->identity);
      }
    }
    if (ok && napi_create_object(env, &result) == napi_ok &&
        napi_create_uint32(env, writes, &count) == napi_ok &&
        (!handle || napi_set_named_property(env, result, "handle", handle) == napi_ok) &&
        (!identity || napi_set_named_property(env, result, "identity", identity) == napi_ok) &&
        napi_set_named_property(env, result, "writes", count) == napi_ok) {
      step.complete = true;
      return result;
    }
  } catch (...) {
    // Retire through the same path as syscall failures. Never retry close.
    if (session) session->error = "SERVICE_IO_FAILED";
  }
  const bool partial = session && session->file.fd >= 0;
  if (session && !session->closed && !session->file.Retire(env)) session->uncertain = true;
  const bool ambiguous = writes || partial || (session && session->uncertain);
  const bool expired = session && !InstallPublicationInTime(session->deadline);
  ServiceError(env, ambiguous ? "SERVICE_MANUAL_CLEANUP" :
      expired ? "SERVICE_ACQUISITION_DEADLINE_EXCEEDED" :
      session ? session->error : "SERVICE_INVALID", name, writes, ambiguous);
  return nullptr;
}

napi_value ConsumeInstallV3(napi_env env, napi_callback_info info) {
  return RunInstallStep(env, info, InstallOperation::Consume, "consume_install_v3", 2);
}
napi_value SealInstallV3(napi_env env, napi_callback_info info) {
  return RunInstallStep(env, info, InstallOperation::Seal, "seal_install_v3", 3);
}
napi_value PublishInstallV3(napi_env env, napi_callback_info info) {
  return RunInstallStep(env, info, InstallOperation::Publish, "publish_install_v3", 3);
}
napi_value CloseInstallV3(napi_env env, napi_callback_info info) {
  return RunInstallStep(env, info, InstallOperation::Close, "close_install_v3", 1);
}
