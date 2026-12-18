// Private Linux x64 build only. Authority over a service is NOT inferred
// from these values. The independent G1 observer must retain the originals.
constexpr char kSuccessorKey[] =
    "gjc-first-install-daemon-16ea138cc41a90c78d3a0fbea270c0df7b512cbdfcb441879ec7cca455022134";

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

bool SuccessorLockPrefix(napi_env env, ServiceStoreHandle* root, int rank) {
  if (!root || root->env != env || !SuccessorActor(root->roles) ||
      rank < 1 || rank > 3 || gServiceStoreLocks.size() != static_cast<size_t>(rank - 1)) return false;
  for (int index = 0; index < rank - 1; ++index) {
    auto* prior = gServiceStoreLocks[index];
    if (!prior || prior->env != env || prior->root != root || !prior->exclusive ||
        !prior->lock_held || prior->lock_rank != index + 1 ||
        !RevalidateServiceStoreHandle(prior)) return false;
  }
  return true;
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
