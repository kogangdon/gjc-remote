// Read-only Linux release-location authority, included by addon.cc.
// All paths start at the fixed releases namespace. Retained descriptors bind
// every name, exact ACL, history witness, and absence before returning a receipt.

constexpr const char* kLinuxServiceReleasesPath = "/opt/gjc-remote/releases";

struct LinuxServiceArtifactFd {
  int value = -1;
  explicit LinuxServiceArtifactFd(int fd = -1) : value(fd) {}
  ~LinuxServiceArtifactFd() { Retire(); }
  LinuxServiceArtifactFd(const LinuxServiceArtifactFd&) = delete;
  LinuxServiceArtifactFd& operator=(const LinuxServiceArtifactFd&) = delete;
  LinuxServiceArtifactFd(LinuxServiceArtifactFd&& other) noexcept
      : value(std::exchange(other.value, -1)) {}
  LinuxServiceArtifactFd& operator=(LinuxServiceArtifactFd&&) = delete;

  bool Retire() noexcept {
    // Linux may already have reused the descriptor even on EINTR.
    const int fd = std::exchange(value, -1);
    return fd < 0 || close(fd) == 0;
  }

  bool Reject(int error) noexcept {
#ifdef GJC_INSTALL_SESSION_V3
    if (!Retire()) error = EIO;
#endif
    errno = error;
    return false;
  }
};

bool SameLinuxServiceArtifactMetadata(const struct stat& left,
                                     const struct stat& right) {
  return S_ISREG(left.st_mode) && S_ISREG(right.st_mode) &&
      left.st_nlink == 1 && right.st_nlink == 1 &&
      left.st_dev == right.st_dev && left.st_ino == right.st_ino &&
      left.st_mode == right.st_mode && left.st_uid == right.st_uid &&
      left.st_gid == right.st_gid && left.st_size == right.st_size &&
      left.st_mtim.tv_sec == right.st_mtim.tv_sec &&
      left.st_mtim.tv_nsec == right.st_mtim.tv_nsec &&
      left.st_ctim.tv_sec == right.st_ctim.tv_sec &&
      left.st_ctim.tv_nsec == right.st_ctim.tv_nsec;
}

bool CaptureLinuxServiceArtifactDirectory(
    int object, const InventoryRoles& roles, ServiceAclProfile profile,
    ServiceStoreIdentity* identity) {
  const bool captured = profile == ServiceAclProfile::PreservedContainerDirectory
      ? VerifyBootstrapAnchor(object, roles, true) &&
          LinuxArtifactAnchorPermissions(object, roles) &&
          CaptureExternalAncestorIdentity(object, identity)
      : CaptureServiceStoreIdentity(object, roles, profile, identity);
  if (!captured) errno = EACCES;
  return captured;
}

struct LinuxServiceArtifactDirectory {
  LinuxServiceArtifactFd object;
  std::string name;
  std::string path;
  ServiceStoreIdentity identity;
};

struct LinuxServiceArtifactWitness {
  LinuxServiceArtifactFd object;
  size_t parent = 0;
  std::string name;
  ServiceStoreIdentity identity;
  struct stat metadata{};
  std::vector<uint8_t> bytes;
};

struct LinuxServiceArtifactObservation {
  const InventoryRoles& roles;
  std::vector<LinuxServiceArtifactDirectory> directories;
  std::vector<LinuxServiceArtifactWitness> witnesses;
  std::vector<std::pair<size_t, std::string>> absences;

  explicit LinuxServiceArtifactObservation(const InventoryRoles& value)
      : roles(value) {}

  bool Retire() noexcept {
#ifdef GJC_INSTALL_SESSION_V3
    bool retired = true;
    for (auto witness = witnesses.rbegin(); witness != witnesses.rend();
         ++witness) {
      if (!witness->object.Retire()) retired = false;
    }
    for (auto directory = directories.rbegin(); directory != directories.rend();
         ++directory) {
      const bool directory_retired = directory->object.Retire();
      if (!directory_retired) retired = false;
    }
    return retired;
#else
    return true;
#endif
  }

  bool OpenRoot() {
    LinuxServiceArtifactDirectory root;
    root.object.value = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    root.path = "/";
    if (root.object.value < 0 ||
        !CaptureLinuxServiceArtifactDirectory(
            root.object.value, roles,
            ServiceAclProfile::PreservedContainerDirectory, &root.identity)) {
      return root.object.Reject(errno);
    }
    directories.push_back(std::move(root));
    return true;
  }

  bool OpenDirectory(const std::string& name, ServiceAclProfile profile,
                     bool* absent) {
    *absent = false;
    if (directories.empty() || !ValidServiceStoreComponent(name)) {
      errno = EINVAL;
      return false;
    }
    LinuxServiceArtifactDirectory next;
    next.name = name;
    next.path = directories.back().path;
    if (next.path.back() != '/') next.path.push_back('/');
    next.path += name;
    if (next.path.size() >= 4096) {
      errno = ENAMETOOLONG;
      return false;
    }
    if (!ServiceStoreOpenRelativeDirectory(
            directories.back().object.value, name, false, &next.object.value)) {
      *absent = errno == ENOENT;
      return false;
    }
    if (!CaptureLinuxServiceArtifactDirectory(
            next.object.value, roles, profile, &next.identity)) {
      return next.object.Reject(errno);
    }
    std::string path;
    if (!CaptureServiceStoreObjectPath(next.object.value, &path) ||
        path != next.path) {
      return next.object.Reject(ESTALE);
    }
    directories.push_back(std::move(next));
    return true;
  }

  bool ObserveAbsence(size_t parent, const std::string& name) {
    struct stat named{};
    if (fstatat(directories[parent].object.value, name.c_str(),
                &named, AT_SYMLINK_NOFOLLOW) == 0) {
      errno = EEXIST;
      return false;
    }
    if (errno != ENOENT) return false;
    absences.emplace_back(parent, name);
    return true;
  }

  bool ReadWitness(size_t parent, const std::string& name, bool* absent) {
    *absent = false;
    LinuxServiceArtifactWitness witness;
    witness.parent = parent;
    witness.name = name;
    witness.object.value = openat(
        directories[parent].object.value, name.c_str(),
        O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (witness.object.value < 0) {
      *absent = errno == ENOENT;
      return *absent && ObserveAbsence(parent, name);
    }
    if (fstat(witness.object.value, &witness.metadata) != 0) {
      return witness.object.Reject(errno);
    }
    if (!S_ISREG(witness.metadata.st_mode) || witness.metadata.st_nlink != 1) {
      return witness.object.Reject(ESTALE);
    }
    if (!CaptureServiceStoreIdentity(
            witness.object.value, roles, ServiceAclProfile::ReleaseFile,
            &witness.identity)) {
      return witness.object.Reject(EACCES);
    }
    if (!ServiceStoreReadBytes(witness.object.value, 64 * 1024, &witness.bytes) ||
        !WitnessStable(witness)) {
      return witness.object.Reject(ESTALE);
    }
    witnesses.push_back(std::move(witness));
    return true;
  }

  bool WitnessStable(const LinuxServiceArtifactWitness& witness) const {
    struct stat held{}, named{};
    ServiceStoreIdentity identity;
    std::vector<uint8_t> bytes;
    return fstat(witness.object.value, &held) == 0 &&
        SameLinuxServiceArtifactMetadata(witness.metadata, held) &&
        CaptureServiceStoreIdentity(
            witness.object.value, roles, ServiceAclProfile::ReleaseFile,
            &identity) && SameServiceStoreIdentity(identity, witness.identity) &&
        ServiceStoreReadBytes(witness.object.value, 64 * 1024, &bytes) &&
        bytes == witness.bytes &&
        fstat(witness.object.value, &held) == 0 &&
        SameLinuxServiceArtifactMetadata(witness.metadata, held) &&
        fstatat(directories[witness.parent].object.value, witness.name.c_str(),
                &named, AT_SYMLINK_NOFOLLOW) == 0 &&
        SameLinuxServiceArtifactMetadata(held, named);
  }

  bool DirectoriesStable() const {
    LinuxServiceArtifactFd named_root(
        open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
    ServiceStoreIdentity root_identity;
    if (directories.empty() || named_root.value < 0 ||
        !CaptureLinuxServiceArtifactDirectory(
            named_root.value, roles, directories.front().identity.profile,
            &root_identity) ||
        !SameServiceStoreIdentity(root_identity, directories.front().identity)) {
      return false;
    }
    for (size_t index = 0; index < directories.size(); ++index) {
      const auto& directory = directories[index];
      ServiceStoreIdentity held;
      if (!CaptureLinuxServiceArtifactDirectory(
              directory.object.value, roles, directory.identity.profile, &held) ||
          !SameServiceStoreIdentity(held, directory.identity)) return false;
      if (index == 0) continue;
      LinuxServiceArtifactFd named;
      ServiceStoreIdentity named_identity;
      std::string path;
      if (!ServiceStoreOpenRelativeDirectory(
              directories[index - 1].object.value, directory.name, false,
              &named.value) ||
          !CaptureLinuxServiceArtifactDirectory(
              named.value, roles, directory.identity.profile, &named_identity) ||
          !SameServiceStoreIdentity(named_identity, directory.identity) ||
          !CaptureServiceStoreObjectPath(directory.object.value, &path) ||
          path != directory.path) return false;
#ifdef GJC_INSTALL_SESSION_V3
      if (!named.Retire()) return false;
#endif
    }
#ifdef GJC_INSTALL_SESSION_V3
    return named_root.Retire();
#else
    return true;
#endif
  }

  bool Revalidate() const {
    if (!DirectoriesStable()) return false;
    for (const auto& witness : witnesses) {
      if (!WitnessStable(witness)) {
        errno = ESTALE;
        return false;
      }
    }
    for (const auto& absence : absences) {
      struct stat named{};
      if (fstatat(directories[absence.first].object.value,
                  absence.second.c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0 ||
          errno != ENOENT) {
        errno = ESTALE;
        return false;
      }
    }
    return DirectoriesStable();
  }
};

// Only the managed container is valid. Never adopt a preserved /opt subtree.
bool ObserveLinuxServiceReleasesRoot(
    LinuxServiceArtifactObservation* observation, bool* root_present,
    std::vector<std::string>* missing_prefix) {
  *root_present = false;
  ServiceContainerSpec spec;
  std::string parent_path, root_name, root_witness, roles_fingerprint;
  if (!ResolveServiceBaseContainer("releases", &spec) ||
      spec.anchor_path != "/opt" || spec.name != "gjc-remote" ||
      !ResolveServiceStoreRoot(
          "releases", &parent_path, &root_name, &root_witness) ||
      parent_path != "/opt/gjc-remote" || root_name != "releases" ||
      !ServiceStoreRolesFingerprint(observation->roles, &roles_fingerprint)) {
    errno = EIO;
    return false;
  }
  bool absent = false;
  if (!observation->OpenRoot() ||
      !observation->OpenDirectory(
          "opt", ServiceAclProfile::PreservedContainerDirectory, &absent)) {
    return false;
  }
  const size_t anchor = observation->directories.size() - 1;
  if (!observation->ObserveAbsence(
          anchor, ".gjc-service-" + spec.identity + ".pending") ||
      !observation->ReadWitness(anchor, spec.witness_name, &absent)) return false;
  if (absent) {
    if (!observation->ObserveAbsence(anchor, spec.name)) return false;
    *missing_prefix = {spec.name, root_name};
    return true;
  }
  const auto& container_witness = observation->witnesses.back();
  const std::string container_bytes(
      container_witness.bytes.begin(), container_witness.bytes.end());
  std::string disposition, nonce;
  if (!ServiceContainerWitnessNonce(
          container_bytes, spec, roles_fingerprint, &disposition, &nonce) ||
      disposition != "managed") {
    errno = ESTALE;
    return false;
  }
  if (!observation->OpenDirectory(
          spec.name, ServiceAclProfile::ReleaseDirectory, &absent)) {
    return false;
  }
  const size_t container = observation->directories.size() - 1;
  if (container_bytes != ServiceContainerWitnessContent(
          spec, disposition, nonce, roles_fingerprint,
          observation->directories[anchor].identity,
          observation->directories[container].identity)) {
    errno = ESTALE;
    return false;
  }
  if (!observation->ReadWitness(container, root_witness, &absent)) return false;
  if (absent) {
    if (!observation->ObserveAbsence(container, root_name)) return false;
    *missing_prefix = {root_name};
    return true;
  }
  const auto& release_witness = observation->witnesses.back();
  const std::string release_bytes(
      release_witness.bytes.begin(), release_witness.bytes.end());
  if (!observation->OpenDirectory(
          root_name, ServiceAclProfile::ReleaseDirectory, &absent)) return false;
  if (observation->directories.back().path != kLinuxServiceReleasesPath ||
      !ServiceRootWitnessNonce(
          release_bytes, "releases", kLinuxServiceReleasesPath,
          roles_fingerprint, &nonce) ||
      release_bytes != ServiceRootWitnessContent(
          "releases", kLinuxServiceReleasesPath, nonce, roles_fingerprint,
          observation->directories[container].identity,
          observation->directories.back().identity, {})) {
    errno = ESTALE;
    return false;
  }
  *root_present = true;
  return true;
}

napi_value LinuxServiceArtifactLocationError(
    napi_env env, const char* operation, int error) {
  const bool denied = error == EACCES || error == EPERM;
  const bool io = error == EIO || error == ENOMEM ||
      error == EMFILE || error == ENFILE;
  ServiceObservationError(
      env, denied ? "SERVICE_ACCESS_DENIED" :
          io ? "SERVICE_IO_FAILED" : "SERVICE_STALE",
      operation, denied ? "access-denied" : io ? "io" : "identity-changed",
      !denied);
  return nullptr;
}

napi_value PlanLinuxServiceArtifactLocation(
    napi_env env, const std::string& root_kind,
    const std::string& artifact_fingerprint, const std::string& relative_path,
    const InventoryRoles& roles,
    const std::vector<std::string>& location_components) {
  const char* operation = "plan_service_artifact_location";
  if (root_kind != "releases") {
    ServiceObservationError(env, "SERVICE_UNSUPPORTED", operation, "unsupported");
    return nullptr;
  }
  std::string absolute_path = kLinuxServiceReleasesPath;
  for (const auto& component : location_components) {
    absolute_path.push_back('/');
    absolute_path += component;
  }
  if (absolute_path.size() >= 4096) {
    ServiceObservationError(env, "SERVICE_INVALID", operation, "invalid-input");
    return nullptr;
  }
  LinuxServiceArtifactObservation observation(roles);
  const auto fail = [&](int error) {
    return LinuxServiceArtifactLocationError(env, operation,
        observation.Retire() ? error : EIO);
  };
  bool root_present = false;
  std::vector<std::string> missing_segments;
  if (!ObserveLinuxServiceReleasesRoot(
          &observation, &root_present, &missing_segments)) {
    return fail(errno);
  }
  bool existing_identity_present = false;
  if (!root_present) {
    missing_segments.insert(missing_segments.end(),
        location_components.begin(), location_components.end());
  } else {
    for (size_t index = 0; index < location_components.size(); ++index) {
      const size_t parent = observation.directories.size() - 1;
      bool absent = false;
      if (index + 1 < location_components.size() &&
          observation.OpenDirectory(
              location_components[index], ServiceAclProfile::ReleaseDirectory,
              &absent)) continue;
      if (index + 1 < location_components.size() && !absent) {
        return fail(errno);
      }
      if (!observation.ObserveAbsence(parent, location_components[index])) {
        if (errno == EEXIST && index + 1 == location_components.size()) {
          if (!observation.Retire()) {
            return LinuxServiceArtifactLocationError(env, operation, EIO);
          }
          ServiceObservationError(
              env, "SERVICE_PENDING", operation, "absence-unproven", true);
          return nullptr;
        }
        return fail(errno);
      }
      missing_segments.assign(location_components.begin() + index,
                              location_components.end());
      existing_identity_present = true;
      break;
    }
  }
  if (missing_segments.empty() || !observation.Revalidate()) {
    return fail(ESTALE);
  }
  if (!ServiceActorAuthorized(roles)) {
    return fail(EACCES);
  }
  const ServiceStoreIdentity& anchor = observation.directories.back().identity;
  const std::string anchor_fingerprint = ServiceObservationIdentityFingerprint(
      anchor, "gjc-remote/linux-location-anchor/v1");
  Sha256 intent;
  if (!ValidServiceFingerprint(anchor_fingerprint) || !intent.Ready()) {
    return fail(EIO);
  }
  HashField(&intent, "gjc-remote/linux-location-intent/v1");
  HashField(&intent, root_kind);
  HashField(&intent, artifact_fingerprint);
  HashField(&intent, relative_path);
  HashField(&intent, kLinuxServiceReleasesPath);
  HashField(&intent, absolute_path);
  HashField(&intent, anchor_fingerprint);
  HashField(&intent, "missing-segments");
  HashField(&intent, std::to_string(missing_segments.size()));
  for (const auto& segment : missing_segments) HashField(&intent, segment);
  HashField(&intent, existing_identity_present
      ? ServiceStoreIdentityText(anchor) : "no-existing-release-directory");
  const std::string intent_fingerprint = intent.Finish();
  if (!observation.Retire() || !ValidServiceFingerprint(intent_fingerprint)) {
    return LinuxServiceArtifactLocationError(env, operation, EIO);
  }
  napi_value result, segments, value;
  napi_create_object(env, &result);
  ServiceSetUint32(env, result, "schemaVersion", 1);
  ServiceSetString(env, result, "rootKind", root_kind);
  ServiceSetString(env, result, "artifactFingerprint", artifact_fingerprint);
  ServiceSetString(env, result, "relativePath", relative_path);
  ServiceSetString(env, result, "absoluteRoot", kLinuxServiceReleasesPath);
  ServiceSetString(env, result, "absolutePath", absolute_path);
  ServiceSetString(env, result, "anchorIdentityFingerprint", anchor_fingerprint);
  napi_create_array_with_length(env, missing_segments.size(), &segments);
  for (uint32_t index = 0; index < missing_segments.size(); ++index) {
    napi_create_string_utf8(env, missing_segments[index].c_str(),
        missing_segments[index].size(), &value);
    napi_set_element(env, segments, index, value);
  }
  napi_set_named_property(env, result, "missingSegments", segments);
  ServiceObservationSetNullableIdentity(env, result, "existingDirectoryIdentity",
      existing_identity_present ? &anchor : nullptr);
  ServiceSetString(env, result, "intentFingerprint", intent_fingerprint);
  ServiceSetUint32(env, result, "writes", 0);
  return result;
}

bool LinuxServiceArtifactFileStable(
    int file, int parent, const std::string& name,
    const std::string& expected_path, const InventoryRoles& roles,
    const ServiceStoreIdentity& identity, const struct stat& before) {
  struct stat held{}, named{};
  ServiceStoreIdentity actual;
  std::string path;
  return fstat(file, &held) == 0 &&
      SameLinuxServiceArtifactMetadata(before, held) &&
      CaptureServiceStoreIdentity(file, roles, identity.profile, &actual) &&
      SameServiceStoreIdentity(actual, identity) &&
      fstatat(parent, name.c_str(), &named, AT_SYMLINK_NOFOLLOW) == 0 &&
      SameLinuxServiceArtifactMetadata(held, named) &&
      CaptureServiceStoreObjectPath(file, &path) && path == expected_path;
}

napi_value ResolveLinuxServiceArtifactLocation(
    napi_env env, ServiceStoreHandle* directory,
    const std::string& relative_path, const std::string& expected_sha256,
    const std::vector<std::string>& components) {
  const char* operation = "resolve_service_artifact_location";
  if (directory->root_kind != "releases") {
    ServiceObservationError(env, "SERVICE_UNSUPPORTED", operation, "unsupported");
    return nullptr;
  }
  if (!ServiceActorAuthorized(directory->roles)) {
    return LinuxServiceArtifactLocationError(env, operation, EACCES);
  }
  ServiceStoreHandle* root = directory->root;
  if (!root || root->kind != ServiceStoreHandleKind::Root || root->root != root ||
      root->root_kind != "releases" || root->root_path != kLinuxServiceReleasesPath ||
      root->fixed_parent_path != "/opt/gjc-remote" || root->name != "releases" ||
      root->profile != ServiceAclProfile::ReleaseDirectory ||
      root->roles_fingerprint != directory->roles_fingerprint) {
    return LinuxServiceArtifactLocationError(env, operation, ESTALE);
  }
  std::vector<ServiceStoreHandle*> retained_directories;
  for (ServiceStoreHandle* current = directory; current != root;
       current = current->parent) {
    if (!current || current->kind != ServiceStoreHandleKind::Directory ||
        current->root != root || current->root_kind != "releases" ||
        current->profile != ServiceAclProfile::ReleaseDirectory ||
        current->roles_fingerprint != root->roles_fingerprint ||
        !ValidServiceStoreComponent(current->name) ||
        retained_directories.size() >= 64) {
      return LinuxServiceArtifactLocationError(env, operation, ESTALE);
    }
    retained_directories.push_back(current);
  }
  LinuxServiceArtifactObservation observation(directory->roles);
  LinuxServiceArtifactFd file;
  const auto retire = [&]() {
#ifdef GJC_INSTALL_SESSION_V3
    const bool leaf_retired = file.Retire();
    const bool observation_retired = observation.Retire();
    return leaf_retired && observation_retired;
#else
    return true;
#endif
  };
  const auto fail = [&](int error) {
    return LinuxServiceArtifactLocationError(env, operation,
        retire() ? error : EIO);
  };
  bool root_present = false;
  std::vector<std::string> missing_prefix;
  if (!ObserveLinuxServiceReleasesRoot(
          &observation, &root_present, &missing_prefix)) {
    return fail(errno);
  }
  if (!root_present ||
      !SameServiceStoreIdentity(observation.directories.back().identity,
                                root->identity) ||
      !RevalidateServiceStoreHandle(directory)) {
    return fail(ESTALE);
  }
  for (auto current = retained_directories.rbegin();
       current != retained_directories.rend(); ++current) {
    bool absent = false;
    if (!observation.OpenDirectory((*current)->name,
            ServiceAclProfile::ReleaseDirectory, &absent)) {
      return fail(errno);
    }
    ServiceStoreIdentity held;
    std::string path;
    if (!CaptureServiceStoreIdentity((*current)->object, directory->roles,
            ServiceAclProfile::ReleaseDirectory, &held) ||
        !SameServiceStoreIdentity(held, (*current)->identity) ||
        !SameServiceStoreIdentity(held, observation.directories.back().identity) ||
        !CaptureServiceStoreObjectPath((*current)->object, &path) ||
        path != observation.directories.back().path) {
      return fail(ESTALE);
    }
  }
  for (size_t index = 0; index + 1 < components.size(); ++index) {
    bool absent = false;
    if (!observation.OpenDirectory(components[index],
            ServiceAclProfile::ReleaseDirectory, &absent)) {
      return fail(errno);
    }
  }
  const auto& containing = observation.directories.back();
  const std::string& leaf = components.back();
  const std::string absolute_path = containing.path + "/" + leaf;
  if (absolute_path.size() >= 4096) {
    if (!retire()) return LinuxServiceArtifactLocationError(env, operation, EIO);
    ServiceObservationError(env, "SERVICE_INVALID", operation, "invalid-input");
    return nullptr;
  }
  file.value = openat(containing.object.value, leaf.c_str(),
      O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
  if (file.value < 0) {
    return fail(errno);
  }
  struct stat before{};
  if (fstat(file.value, &before) != 0 ||
      !S_ISREG(before.st_mode) || before.st_nlink != 1) {
    return fail(ESTALE);
  }
  ServiceStoreIdentity identity;
  if (!CaptureAllowedServiceFileIdentity(file.value, directory, &identity)) {
    return fail(EACCES);
  }
  if (!observation.Revalidate()) {
    return fail(ESTALE);
  }
  ServiceStoreFileFacts facts;
  if (!HashRetainedServiceArtifact(
          file.value, directory, false, kServiceArtifactMaxBytes, &facts) ||
      facts.sha256 != expected_sha256 ||
      !SameServiceStoreIdentity(identity, facts.identity) ||
      !LinuxServiceArtifactFileStable(file.value, containing.object.value,
          leaf, absolute_path, directory->roles, identity, before) ||
      !RevalidateServiceStoreHandle(directory) || !observation.Revalidate() ||
      !LinuxServiceArtifactFileStable(file.value, containing.object.value,
          leaf, absolute_path, directory->roles, identity, before)) {
    return fail(ESTALE);
  }
  if (!ServiceActorAuthorized(directory->roles)) {
    return fail(EACCES);
  }
  if (!retire()) return LinuxServiceArtifactLocationError(env, operation, EIO);
  napi_value result;
  napi_create_object(env, &result);
  ServiceSetUint32(env, result, "schemaVersion", 1);
  ServiceSetString(env, result, "publishedPath", relative_path);
  ServiceSetString(env, result, "absolutePath", absolute_path);
  napi_set_named_property(env, result, "directoryIdentity",
      ServiceStoreIdentityValue(env, containing.identity));
  napi_set_named_property(env, result, "fileIdentity",
      ServiceStoreIdentityValue(env, identity));
  ServiceSetString(env, result, "fileSha256", facts.sha256);
  ServiceSetUint32(env, result, "writes", 0);
  return result;
}
