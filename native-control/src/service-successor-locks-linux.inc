// Private Linux x64 build only. Authority over a service is NOT inferred
// from these values. The independent G1 observer must retain the originals.
constexpr char kSuccessorKey[] =
    "gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134";

// Directory names below a staging or releases root: the scratch, candidate and a
// release tree of up to kServiceSealedDepthLimit (64) levels. addon.cc ties this to
// that limit with a static_assert; the successor rules must never be tighter.
constexpr size_t kSuccessorPlaceDepth = 66;

bool SuccessorActor(const InventoryRoles& roles) {
  if (successor_retirement_uncertain || getuid() != 0 || geteuid() != 0 || getgid() != 0 || getegid() != 0 ||
      roles.system != 0 || roles.management != 1000 || roles.bot != 999 ||
      roles.daemon != 997 || roles.recovery != 995) return false;
  gid_t group = 0;
  const int groups = getgroups(1, &group);
  if (groups < 0 || (groups != 0 && group != 0)) return false;
  struct passwd record{};
  std::vector<char> buffer;
  return LookupPrincipal(roles.management, &record, &buffer) && record.pw_gid == 1000 &&
         LookupPrincipal(roles.bot, &record, &buffer) && record.pw_gid == 989 &&
         LookupPrincipal(roles.daemon, &record, &buffer) && record.pw_gid == 988;
}

bool SuccessorOriginArg(napi_env env, napi_value value, SuccessorOrigin* origin) {
  const char* keys[] = {"bindingFingerprint", "rootWitness", "history",
      "registration", "registrationSha256", "incarnation", "incarnationSha256"};
  napi_value fields[7];
  return InventoryOrdinaryDataObject(env, value, keys, 7, fields) &&
      InventoryString(env, fields[0], &origin->binding) && ValidServiceFingerprint(origin->binding) &&
      ServiceStoreIdentityArg(env, fields[1], &origin->witness) &&
      ServiceStoreIdentityArg(env, fields[2], &origin->history) &&
      ServiceStoreIdentityArg(env, fields[3], &origin->registration) &&
      InventoryString(env, fields[4], &origin->registration_sha256) &&
      ValidServiceFingerprint(origin->registration_sha256) &&
      ServiceStoreIdentityArg(env, fields[5], &origin->incarnation) &&
      InventoryString(env, fields[6], &origin->incarnation_sha256) &&
      ValidServiceFingerprint(origin->incarnation_sha256) &&
      origin->witness.profile == ServiceAclProfile::ControlFile &&
      origin->history.profile == ServiceAclProfile::ControlDirectory &&
      origin->registration.profile == ServiceAclProfile::ControlFile &&
      origin->incarnation.profile == ServiceAclProfile::ControlFile;
}

bool SuccessorNamedObject(int parent, const char* name, int fd, bool directory) {
  struct stat named{}, held{};
  return fstat(fd, &held) == 0 && fstatat(parent, name, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
      (directory ? S_ISDIR(held.st_mode) : S_ISREG(held.st_mode) && held.st_nlink == 1) &&
      named.st_dev == held.st_dev && named.st_ino == held.st_ino && named.st_mode == held.st_mode &&
      InstallSameMount(parent, fd, name);
}

bool SuccessorRecord(int parent, const char* name, const InventoryRoles& roles,
                     const ServiceStoreIdentity& expected, const std::string& sha) {
  int fd = -1;
  if (!ServiceStoreOpenRelativeFile(parent, name, false, &fd)) return false;
  ServiceStoreIdentity actual;
  std::vector<uint8_t> bytes;
  Sha256 digest;
  const bool ok = SuccessorNamedObject(parent, name, fd, false) &&
      CaptureServiceStoreIdentity(fd, roles, ServiceAclProfile::ControlFile, &actual) &&
      SameServiceStoreIdentity(expected, actual) && ServiceStoreReadBytes(fd, 1024 * 1024, &bytes) &&
      !bytes.empty() && digest.Ready() && digest.Update(bytes.data(), bytes.size()) &&
      digest.Finish() == sha && SuccessorNamedObject(parent, name, fd, false);
  return close(fd) == 0 && ok;
}

bool CheckSuccessorOrigin(ServiceStoreHandle* root) {
  if (root->root != root || root->kind != ServiceStoreHandleKind::Root ||
      root->root_kind != "control" || !SuccessorActor(root->roles) ||
      !SameServiceStoreIdentity(root->origin.witness, root->witness_identity) ||
      root->origin.binding != root->binding_fingerprint ||
      !SuccessorNamedObject(root->binding_parent, root->name.c_str(), root->object, true)) return false;
  const auto expected = root->directory_identities.find("floor");
  int floor = -1, history = -1;
  if (expected == root->directory_identities.end() ||
      !ServiceStoreOpenRelativeDirectory(root->object, "floor", false, &floor)) return false;
  ServiceStoreIdentity actual;
  const auto& origin = root->origin;
  const bool matched = SuccessorNamedObject(root->object, "floor", floor, true) &&
      CaptureServiceStoreIdentity(floor, root->roles, ServiceAclProfile::ControlDirectory, &actual) &&
      SameServiceStoreIdentity(actual, expected->second) &&
      ServiceStoreOpenRelativeDirectory(floor, "history", false, &history) &&
      SuccessorNamedObject(floor, "history", history, true) &&
      CaptureServiceStoreIdentity(history, root->roles, ServiceAclProfile::ControlDirectory, &actual) &&
      SameServiceStoreIdentity(actual, origin.history) &&
      SuccessorRecord(floor, "store-registration.json", root->roles,
                      origin.registration, origin.registration_sha256) &&
      SuccessorRecord(history, "registration-incarnation.json", root->roles,
                      origin.incarnation, origin.incarnation_sha256) &&
      SuccessorNamedObject(floor, "history", history, true) &&
      SuccessorNamedObject(root->object, "floor", floor, true);
  const bool history_closed = history < 0 || close(history) == 0;
  return close(floor) == 0 && history_closed && matched;
}

// Re-taking flock could silently fill an interval during which another
// process had the lock. Inspect the kernel's record for this description.
bool SuccessorOwnsLock(const ServiceStoreHandle* handle) {
  if (!handle->lock_held || !handle->exclusive || !ServiceStoreNativeHandleOpen(handle)) return false;
  struct stat st{};
  if (fstat(handle->object, &st) != 0 || st.st_nlink != 1 || !S_ISREG(st.st_mode)) return false;
  char expected[128];
  const int length = std::snprintf(expected, sizeof(expected), "%02x:%02x:%llu",
      major(st.st_dev), minor(st.st_dev), static_cast<unsigned long long>(st.st_ino));
  if (length <= 0 || static_cast<size_t>(length) >= sizeof(expected)) return false;
  const auto path = "/proc/self/fdinfo/" + std::to_string(handle->object);
  const int fd = open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return false;
  char input[4096];
  const ssize_t size = read(fd, input, sizeof(input));
  char extra;
  const bool complete = size > 0 && size < static_cast<ssize_t>(sizeof(input)) &&
      input[size - 1] == '\n' && read(fd, &extra, 1) == 0;
  if (close(fd) != 0 || !complete) return false;
  std::istringstream stream(std::string(input, static_cast<size_t>(size)));
  std::string line;
  bool found = false;
  while (std::getline(stream, line)) {
    if (line.rfind("lock:", 0) != 0) continue;
    std::istringstream row(line);
    std::string label, number, kind, mode, access, pid, object, start, end, trailing;
    if (found || !(row >> label >> number >> kind >> mode >> access >> pid >> object >> start >> end) ||
        (row >> trailing) || label != "lock:" || number != "1:" || kind != "FLOCK" ||
        mode != "ADVISORY" || access != "WRITE" || pid != std::to_string(getpid()) ||
        object != expected || start != "0" || end != "EOF") return false;
    found = true;
  }
  return found;
}

// rank 1..3 is the prefix needed to acquire that rank; rank 4 means all three
// ranks are already held (the gate for the CONTROL read/write surface).
// All locks are on this one root. Check it once, after the earlier locks and
// directly before the last lock's own objects, so that no change that lasts
// until then is missed.
bool SuccessorLockPrefix(napi_env env, ServiceStoreHandle* root, int rank) {
  if (!root || root->env != env || !SuccessorActor(root->roles) ||
      rank < 1 || rank > 4 || gServiceStoreLocks.size() != static_cast<size_t>(rank - 1)) return false;
  for (int index = 0; index < rank - 1; ++index) {
    auto* prior = gServiceStoreLocks[index];
    if (!prior || prior->env != env || prior->root != root || !prior->exclusive ||
        !prior->lock_held || prior->lock_rank != index + 1 ||
        prior->kind != ServiceStoreHandleKind::Lock || prior->poisoned) return false;
    const bool last = index == rank - 2;
    if (!(last ? RevalidateServiceStoreHandle(prior)
               : SuccessorOwnsLock(prior) && RevalidateServiceLockObjects(prior))) return false;
  }
  return true;
}

// Exactly the artifact, shared-template and successor service-key locks, in
// that order, all exclusive, on one CONTROL root, each still owned in the
// kernel's flock table. Rejections made through this gate write nothing.
bool SuccessorAllLocksHeld(napi_env env, ServiceStoreHandle** root_out) {
  // The latch is also refused first by SuccessorActor inside SuccessorLockPrefix below.
  if (successor_retirement_uncertain || gServiceStoreLocks.size() != 3) return false;
  auto* first = gServiceStoreLocks[0];
  auto* root = first ? first->root : nullptr;
  if (!root || root->kind != ServiceStoreHandleKind::Root || root->root != root ||
      root->root_kind != "control" || root->poisoned ||
      !SuccessorLockPrefix(env, root, 4)) return false;
  static const char* const scopes[] = {"artifact", "shared-template", "service-key"};
  for (size_t index = 0; index < 3; ++index) {
    auto* held = gServiceStoreLocks[index];
    // Kernel ownership is also refused first in SuccessorLockPrefix.
    if (!held || held->kind != ServiceStoreHandleKind::Lock || held->root != root ||
        held->scope != scopes[index] || !SuccessorOwnsLock(held)) return false;
  }
  // Also refused at acquisition: AcquireServiceLock requires rank 3 to carry kSuccessorKey.
  if (gServiceStoreLocks[2]->service_key != kSuccessorKey) return false;
  *root_out = root;
  return true;
}

thread_local bool successor_callback_active = false;

class SuccessorCallbackGuard {
 public:
  SuccessorCallbackGuard() {
    if (successor_callback_active) return;
    successor_callback_active = true;
    entered_ = true;
  }

  SuccessorCallbackGuard(const SuccessorCallbackGuard&) = delete;
  SuccessorCallbackGuard& operator=(const SuccessorCallbackGuard&) = delete;

  ~SuccessorCallbackGuard() {
    if (entered_) successor_callback_active = false;
  }

  bool entered() const { return entered_; }

 private:
  bool entered_ = false;
};

class SuccessorLockPins {
 public:
  SuccessorLockPins() = default;
  SuccessorLockPins(const SuccessorLockPins&) = delete;
  SuccessorLockPins& operator=(const SuccessorLockPins&) = delete;

  ~SuccessorLockPins() { Reset(); }

  bool PinPrefix(napi_env env, size_t count) {
    if (count > refs_.size() || count_ != 0 ||
        gServiceStoreLocks.size() != count) return false;
    env_ = env;
    for (size_t index = 0; index < count; ++index) {
      ServiceStoreHandle* handle = gServiceStoreLocks[index];
      napi_value wrapped = nullptr;
      if (!handle || handle->env != env || !handle->weak_self ||
          napi_get_reference_value(env, handle->weak_self, &wrapped) != napi_ok ||
          !wrapped ||
          napi_create_reference(env, wrapped, 1, &refs_[count_]) != napi_ok) {
        Reset();
        return false;
      }
      ++count_;
    }
    return true;
  }

  bool PinCurrentPrefix(napi_env env) {
    return gServiceStoreLocks.size() <= 2 &&
        PinPrefix(env, gServiceStoreLocks.size());
  }

  bool Reset() {
    bool clean = true;
    while (count_ != 0) {
      --count_;
      if (napi_delete_reference(env_, refs_[count_]) != napi_ok) {
        clean = false;
        cleanup_failed_ = true;
      }
      refs_[count_] = nullptr;
    }
    env_ = nullptr;
    return clean;
  }

  bool cleanup_failed() const { return cleanup_failed_; }

 private:
  std::array<napi_ref, 3> refs_{};
  size_t count_ = 0;
  napi_env env_ = nullptr;
  bool cleanup_failed_ = false;
};

// staging and releases roots opened from the held CONTROL root. They have no
// origin record of their own; the actor and the opt-root kind are the claim.
bool SuccessorOptRootAllowed(const ServiceStoreHandle* root) {
  return root->root == root && root->kind == ServiceStoreHandleKind::Root &&
      ServiceOptRoot(root->root_kind) && SuccessorActor(root->roles) &&
      root->parent && root->parent->kind == ServiceStoreHandleKind::Root &&
      root->parent->root_kind == "control" && RevalidateServiceStoreHandle(root->parent);
}

// ---- Restrictions on the exported CONTROL read/write surface. ----
// Every predicate below is a pure refusal rule. The accepted calls are
// served by the unchanged shared implementation in addon.cc.

struct SuccessorPlace {
  ServiceStoreHandle* root = nullptr;
  std::vector<std::string> path;  // directory names below the root
};

// Locate a handle below the single held CONTROL root. An opt root is accepted
// only when it was opened from that same CONTROL root.
bool SuccessorPlaceOf(ServiceStoreHandle* handle, ServiceStoreHandle* control,
                      SuccessorPlace* place) {
  if (!handle || !control) return false;
  std::vector<std::string> reversed;
  ServiceStoreHandle* cursor = handle;
  while (cursor && cursor->kind == ServiceStoreHandleKind::Directory) {
    // Unreachable bound: SuccessorDirectoryOpenAllowed never admits a directory deeper than
    // kSuccessorPlaceDepth names, so no chain is longer than that.
    if (reversed.size() >= kSuccessorPlaceDepth) return false;
    reversed.push_back(cursor->name);
    cursor = cursor->parent;
  }
  if (!cursor || cursor->kind != ServiceStoreHandleKind::Root ||
      cursor != handle->root) return false;
  if (cursor->root_kind == "control") {
    if (cursor != control) return false;
  } else if (!ServiceOptRoot(cursor->root_kind) || cursor->parent != control) {
    return false;
  }
  place->root = cursor;
  place->path.assign(reversed.rbegin(), reversed.rend());
  return true;
}

// Redundant with ServiceStoreHandleArg (open handle) and ServiceLockAuthorizes (kind Lock, lock_held)
// in every shared body: the only open Lock handles are the three in gServiceStoreLocks.
bool SuccessorHeldLockArg(napi_env env, napi_value value, ServiceStoreHandle** lock) {
  return ServiceStoreHandleArg(env, value, lock) &&
      std::find(gServiceStoreLocks.begin(), gServiceStoreLocks.end(), *lock) !=
          gServiceStoreLocks.end();
}

bool SuccessorSameRoles(const InventoryRoles& left, const InventoryRoles& right) {
  return left.management == right.management && left.bot == right.bot &&
      left.recovery == right.recovery && left.daemon == right.daemon &&
      left.system == right.system;
}

// "<key>-<32 lowercase hex>-application": the staging scratch of one transaction.
bool SuccessorScratchName(const std::string& name) {
  const std::string key = kSuccessorKey;
  const std::string suffix = "-application";
  if (name.size() != key.size() + 1 + 32 + suffix.size() ||
      name.compare(0, key.size(), key) != 0 || name[key.size()] != '-' ||
      name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) return false;
  const std::string nonce = name.substr(key.size() + 1, 32);
  return nonce.find_first_not_of("0123456789abcdef") == std::string::npos;
}

bool SuccessorControlPlace(const SuccessorPlace& place) {
  return place.root && place.root->root_kind == "control" &&
      (place.path.empty() || place.path[0] != "locks");
}

bool SuccessorStagingScratch(const SuccessorPlace& place) {
  return place.root && place.root->root_kind == "staging" &&
      !place.path.empty() && SuccessorScratchName(place.path[0]);
}

bool SuccessorServiceNamespace(const std::string& name) {
  return name == "transaction" || name == "manifest" ||
      name == "tombstone" || name == "manual";
}

bool SuccessorDirectoryOpenAllowed(const SuccessorPlace& place, const std::string& name,
                                   bool create, bool write) {
  const auto& path = place.path;
  if (!place.root) return false;
  if (place.root->root_kind == "control") {
    if (path.empty()) {
      return !create && name != "locks" && ServiceControlChild(name);
    }
    if (path.size() == 1) {
      if (SuccessorServiceNamespace(path[0])) {
        return name == kSuccessorKey && (!create || path[0] == "tombstone");
      }
      return path[0] == "floor" && name == "history" && !create;
    }
    return path.size() == 2 && path[0] == "floor" && path[1] == "history";
  }
  if (place.root->root_kind == "releases") return !create && !write && path.size() < kSuccessorPlaceDepth;
  if (place.root->root_kind != "staging" || path.size() >= kSuccessorPlaceDepth) return false;
  return path.empty() ? SuccessorScratchName(name) : SuccessorScratchName(path[0]);
}

bool SuccessorEntryName(const std::string& name) {
  return name.size() == 27 && name.compare(0, 6, "entry-") == 0 &&
      name.compare(22, 5, ".json") == 0 &&
      name.substr(6, 16).find_first_not_of("0123456789") == std::string::npos;
}

bool SuccessorManifestName(const std::string& name) {
  return name == "current.json" || name == "previous.json" ||
      name == "current-resource.json" || name == "previous-resource.json" ||
      name == "startup.json";
}

// expected_null is whether the caller's compare-and-set operand is null.
bool SuccessorPublishAllowed(const SuccessorPlace& place, const std::string& name,
                             bool expected_null) {
  if (!SuccessorControlPlace(place) || place.path.empty()) return false;
  const auto& path = place.path;
  if (path.size() == 2 && path[1] == kSuccessorKey) {
    if (path[0] == "transaction") {
      if (SuccessorEntryName(name)) return expected_null;
      return name == "head.json" && !expected_null;
    }
    if (path[0] == "manifest") return SuccessorManifestName(name);
    if (path[0] == "tombstone") return name == "current.json" && expected_null;
    return false;
  }
  if (path.size() == 1) {
    if (path[0] == "reference") return name == std::string(kSuccessorKey) + ".json" && !expected_null;
    if (path[0] == "floor") {
      return (name == "application-linux-x64.json" ||
              name == "application-linux-x64.witness.json") && !expected_null;
    }
    return false;
  }
  return path.size() == 3 && path[0] == "floor" && path[1] == "history" &&
      (name == "intent.json" || name == "state.json") && expected_null;
}

bool SuccessorRemoveAllowed(const SuccessorPlace& place, const std::string& name) {
  return SuccessorControlPlace(place) && place.path.size() == 2 &&
      place.path[0] == "manifest" && place.path[1] == kSuccessorKey &&
      SuccessorManifestName(name);
}

constexpr char kSuccessorReleasePrefix[] = "/opt/gjc-remote/releases/";

// /opt/gjc-remote/releases/<component>[/<component>...] with no empty or dot
// components. root_only additionally requires exactly one 64-hex component.
bool SuccessorReleasesPath(const std::string& path, bool root_only) {
  const std::string prefix = kSuccessorReleasePrefix;
  if (path.size() <= prefix.size() || path.size() > 4096 ||
      path.compare(0, prefix.size(), prefix) != 0) return false;
  const std::string rest = path.substr(prefix.size());
  if (root_only) return ValidServiceFingerprint(rest);
  size_t start = 0;
  for (;;) {
    const size_t end = rest.find('/', start);
    const std::string part = rest.substr(start, end == std::string::npos ? end : end - start);
    if (part.empty() || part == "." || part == "..") return false;
    if (end == std::string::npos) return true;
    start = end + 1;
  }
}

// Hold the preceding JS wrapper as long as a later rank is live. Pinning
// just the root lets GC drop the artifact lock underneath a service lock.
bool PinSuccessorLock(napi_env env, ServiceStoreHandle* handle, napi_value wrapped) {
  if (napi_create_reference(env, wrapped, 0, &handle->weak_self) != napi_ok) return false;
  if (gServiceStoreLocks.empty()) return handle->lock_rank == 1;
  auto* previous = gServiceStoreLocks.back();
  napi_value object = nullptr;
  if (!previous->weak_self ||
      napi_get_reference_value(env, previous->weak_self, &object) != napi_ok || !object ||
      napi_create_reference(env, object, 1, &handle->lock_ref) != napi_ok) return false;
  handle->lock = previous;
  ++previous->children;
  return true;
}
