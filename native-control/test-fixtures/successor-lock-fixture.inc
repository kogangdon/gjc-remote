// Compiled only into the private nonroot test translation unit. The fixture
// replaces OS provisioning and credentials, not lock acquisition or release.
static constexpr int kFixtureDir = O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC;

bool FixturePrivateRoot() {
  struct stat st{};
  return getuid() == 1000 && geteuid() == 1000 && fstat(fixtureFd, &st) == 0 &&
      S_ISDIR(st.st_mode) && st.st_uid == 1000 && (st.st_mode & 07777) == 0700 &&
      st.st_dev == fixtureDevice && st.st_ino == fixtureInode;
}

bool FixtureObject(int fd, const InventoryRoles& roles, ServiceAclProfile profile,
                   ServiceStoreIdentity* identity) {
  return fd >= 0 && BuildPosixServiceAcl(fd, roles, profile, true) &&
      CaptureServiceStoreIdentity(fd, roles, profile, identity);
}

bool FixtureFile(int parent, const std::string& name, const InventoryRoles& roles,
                 const std::string& data, ServiceStoreIdentity* identity) {
  const int fd = openat(parent, name.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  const bool ok = write(fd, data.data(), data.size()) == static_cast<ssize_t>(data.size()) &&
      FixtureObject(fd, roles, ServiceAclProfile::ControlFile, identity);
  return close(fd) == 0 && ok;
}

napi_value FixtureControl(napi_env env, napi_callback_info) {
  if (!FixturePrivateRoot() || mkdirat(fixtureFd, "control", 0700) != 0) return nullptr;
  auto* root = new ServiceStoreHandle();
  root->env = env;
  root->root = root;
  root->root_kind = "control";
  root->kind = ServiceStoreHandleKind::Root;
  root->access = ServiceStoreAccess::Write;
  root->roles.management = 1000;
  root->roles.bot = 999;
  root->roles.daemon = 997;
  root->roles.recovery = 995;
  root->roles.system = 0;
  root->root_nonce = std::string(32, '1');
  root->origin.binding = root->binding_fingerprint = std::string(64, '2');
  root->name = "control";
  root->binding_parent = dup(fixtureFd);
  root->object = openat(fixtureFd, "control", kFixtureDir);
  const auto& roles = root->roles;
  const auto dir = ServiceAclProfile::ControlDirectory;
  if (!ServiceStoreRolesFingerprint(roles, &root->roles_fingerprint) ||
      !FixtureObject(root->object, roles, dir, &root->identity) ||
      mkdirat(root->object, "locks", 0700) || mkdirat(root->object, "floor", 0700)) return nullptr;
  int locks = openat(root->object, "locks", kFixtureDir);
  int floor = openat(root->object, "floor", kFixtureDir);
  if (mkdirat(floor, "history", 0700)) return nullptr;
  int history = openat(floor, "history", kFixtureDir);
  if (!FixtureObject(locks, roles, dir, &root->directory_identities["locks"]) ||
      !FixtureObject(floor, roles, dir, &root->directory_identities["floor"]) ||
      !FixtureObject(history, roles, dir, &root->origin.history) ||
      !FixtureFile(floor, "store-registration.json", roles, "registration", &root->origin.registration) ||
      !FixtureFile(history, "registration-incarnation.json", roles, "incarnation", &root->origin.incarnation)) return nullptr;
  Sha256 registration, incarnation;
  registration.Update("registration");
  incarnation.Update("incarnation");
  root->origin.registration_sha256 = registration.Finish();
  root->origin.incarnation_sha256 = incarnation.Finish();
  napi_value result;
  napi_create_object(env, &result);
  for (const std::string scope : {"artifact", "shared-template", "service-key"}) {
    const std::string key = scope == "service-key" ? kSuccessorKey : "";
    std::string name, witness;
    int rank;
    ServiceStoreIdentity original, marker;
    if (!ServiceLockNames(scope, key, &name, &witness, &rank) ||
        !FixtureFile(locks, name, roles, "", &original) ||
        !FixtureFile(root->object, witness, roles, ServiceLockWitnessContent(root, scope, key, original), &marker)) return nullptr;
    napi_value pair;
    napi_create_object(env, &pair);
    napi_set_named_property(env, pair, "lock", ServiceStoreIdentityValue(env, original));
    napi_set_named_property(env, pair, "witness", ServiceStoreIdentityValue(env, marker));
    napi_set_named_property(env, result, scope.c_str(), pair);
  }
  if (close(locks) || close(floor) || close(history)) return nullptr;
  napi_set_named_property(env, result, "handle", WrapServiceStoreHandle(env, root));
  ServiceSetString(env, result, "key", kSuccessorKey);
  return result;
}

napi_value FixtureDropFlock(napi_env env, napi_callback_info info) {
  napi_value args[1];
  ServiceStoreHandle* held = nullptr;
  if (!FixturePrivateRoot() || !InventoryArgs(env, info, 1, args) ||
      !ServiceStoreHandleArg(env, args[0], &held) || held->kind != ServiceStoreHandleKind::Lock ||
      flock(held->object, LOCK_UN) != 0) return nullptr;
  return args[0];
}
