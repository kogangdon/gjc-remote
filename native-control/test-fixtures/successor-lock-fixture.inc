// Compiled only into the private nonroot test translation unit. The fixture
// replaces OS provisioning and credentials, not lock acquisition or release.
static constexpr int kFixtureDir = O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC;

// The roles of the fixture CONTROL root, for the seams that plant objects with its ACL rules.
InventoryRoles fixtureRoles{};
napi_ref fixtureReenterCallback = nullptr;
bool fixtureReenterNext = false;
bool fixtureClearWeakAfterPins = false;

void SuccessorFixtureAfterPins(napi_env env) {
  if (fixtureClearWeakAfterPins) {
    fixtureClearWeakAfterPins = false;
    for (ServiceStoreHandle* handle : gServiceStoreLocks) {
      if (!handle || !handle->weak_self) continue;
      if (napi_delete_reference(env, handle->weak_self) == napi_ok) handle->weak_self = nullptr;
    }
  }
  if (!fixtureReenterNext) return;
  fixtureReenterNext = false;
  napi_value callback = nullptr, global = nullptr, result = nullptr;
  if (fixtureReenterCallback &&
      napi_get_reference_value(env, fixtureReenterCallback, &callback) == napi_ok && callback &&
      napi_get_global(env, &global) == napi_ok) {
    napi_call_function(env, global, callback, 0, nullptr, &result);
  }
  bool pending = false;
  if (napi_is_exception_pending(env, &pending) == napi_ok && pending) {
    napi_value ignored;
    napi_get_and_clear_last_exception(env, &ignored);
  }
  if (fixtureReenterCallback) {
    napi_delete_reference(env, fixtureReenterCallback);
    fixtureReenterCallback = nullptr;
  }
}

napi_value FixtureReenter(napi_env env, napi_callback_info info) {
  napi_value args[1];
  napi_valuetype type;
  if (!InventoryArgs(env, info, 1, args) ||
      napi_typeof(env, args[0], &type) != napi_ok || type != napi_function) return nullptr;
  if (fixtureReenterCallback) napi_delete_reference(env, fixtureReenterCallback);
  if (napi_create_reference(env, args[0], 1, &fixtureReenterCallback) != napi_ok) return nullptr;
  fixtureReenterNext = true;
  napi_value result;
  napi_get_undefined(env, &result);
  return result;
}

napi_value FixtureClearWeakDuringNextCall(napi_env env, napi_callback_info info) {
  napi_value args[1];
  if (!InventoryArgs(env, info, 0, args)) return nullptr;
  fixtureClearWeakAfterPins = true;
  napi_value result;
  napi_get_undefined(env, &result);
  return result;
}

napi_value FixtureLockCount(napi_env env, napi_callback_info info) {
  napi_value args[1];
  if (!InventoryArgs(env, info, 0, args)) return nullptr;
  napi_value result;
  napi_create_uint32(env, static_cast<uint32_t>(gServiceStoreLocks.size()), &result);
  return result;
}

napi_value FixtureClearLockWeak(napi_env env, napi_callback_info info) {
  napi_value args[1];
  ServiceStoreHandle* handle = nullptr;
  if (!InventoryArgs(env, info, 1, args) ||
      !ServiceStoreHandleArg(env, args[0], &handle) ||
      handle->kind != ServiceStoreHandleKind::Lock || !handle->weak_self ||
      napi_delete_reference(env, handle->weak_self) != napi_ok) return nullptr;
  handle->weak_self = nullptr;
  napi_value result;
  napi_get_boolean(env, true, &result);
  return result;
}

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

// The directory that holds CONTROL. The complete root check also reads this
// directory's own ACL, which the private fixture directory cannot have.
int FixtureContainer() {
#ifdef FIXTURE_FULL_ROOT
  if (mkdirat(fixtureFd, "base", 0700) != 0) return -1;
  return openat(fixtureFd, "base", kFixtureDir);
#else
  return dup(fixtureFd);
#endif
}

napi_value FixtureControl(napi_env env, napi_callback_info) {
  const int container = FixturePrivateRoot() ? FixtureContainer() : -1;
  if (container < 0 || mkdirat(container, "control", 0700) != 0) return nullptr;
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
#ifdef FIXTURE_ARTIFACTS
  root->roles.system = 1000;  // maps the artifact owner to the test user, see successor-artifact-fixture.inc
#else
  root->roles.system = 0;
#endif
  fixtureRoles = root->roles;
  root->root_nonce = std::string(32, '1');
  root->origin.binding = root->binding_fingerprint = std::string(64, '2');
  root->name = "control";
  root->binding_parent = container;
  root->object = openat(container, "control", kFixtureDir);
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
  // The remaining CONTROL namespaces and the per-key directories below them,
  // so the restricted read/write surface has real objects to act on.
  napi_value identities;
  napi_create_object(env, &identities);
  for (const std::string name : {"transaction", "manifest", "reference", "tombstone", "manual"}) {
    if (mkdirat(root->object, name.c_str(), 0700)) return nullptr;
    int directory = openat(root->object, name.c_str(), kFixtureDir);
    if (!FixtureObject(directory, roles, dir, &root->directory_identities[name])) return nullptr;
    if (name == "transaction" || name == "manifest") {
      if (mkdirat(directory, kSuccessorKey, 0700)) return nullptr;
      int keyed = openat(directory, kSuccessorKey, kFixtureDir);
      ServiceStoreIdentity keyed_identity;
      if (!FixtureObject(keyed, roles, dir, &keyed_identity) || close(keyed)) return nullptr;
      napi_set_named_property(env, identities, (name + "/" + kSuccessorKey).c_str(),
                              ServiceStoreIdentityValue(env, keyed_identity));
    }
    if (close(directory)) return nullptr;
  }
  for (const auto& [name, identity] : root->directory_identities) {
    napi_set_named_property(env, identities, name.c_str(), ServiceStoreIdentityValue(env, identity));
  }
  napi_set_named_property(env, identities, "floor/history", ServiceStoreIdentityValue(env, root->origin.history));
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
#ifdef FIXTURE_FULL_ROOT
  root->fixed_parent_path = "base";
  root->witness_name = "root-witness";
  root->witness_bytes = "root witness";
  if (!FixtureObject(container, roles, ServiceAclProfile::InternalContainerDirectory, &root->binding_parent_identity) ||
      !FixtureFile(container, root->witness_name, roles, root->witness_bytes, &root->witness_identity) ||
      !CaptureServiceStoreRootPath(root, &root->root_path)) return nullptr;
  root->origin.witness = root->witness_identity;
#endif
  napi_set_named_property(env, result, "handle", WrapServiceStoreHandle(env, root));
  ServiceSetString(env, result, "key", kSuccessorKey);
  napi_set_named_property(env, result, "identities", identities);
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
#ifdef FIXTURE_FULL_ROOT
std::string fixtureTrace, fixtureMoveAfter;

// Called in the real code where it checks the CONTROL root and a lock's witness.
void FixtureChecked(ServiceStoreHandle* handle) {
  const std::string name = handle->kind == ServiceStoreHandleKind::Root ? "root" : handle->scope;
  fixtureTrace += (fixtureTrace.empty() ? "" : " ") + name;
  if (name != fixtureMoveAfter) return;
  fixtureMoveAfter.clear();
  if (renameat(handle->root->object, "locks", handle->root->object, "locks.moved") != 0) fixtureTrace += " failed";
}

napi_value FixtureTrace(napi_env env, napi_callback_info) {
  napi_value result;
  napi_create_string_utf8(env, fixtureTrace.c_str(), NAPI_AUTO_LENGTH, &result);
  fixtureTrace.clear();
  return result;
}

napi_value FixtureMoveLocksAfter(napi_env env, napi_callback_info info) {
  napi_value args[1];
  if (!InventoryArgs(env, info, 1, args) || !InventoryString(env, args[0], &fixtureMoveAfter)) return nullptr;
  return args[0];
}

// Report the n-th close from now as failed after it released the descriptor.
// Returns how many of the closes asked for before did not happen.
napi_value FixtureLoseClose(napi_env env, napi_callback_info info) {
  napi_value args[1], result;
  uint32_t next = 0;
  if (!InventoryArgs(env, info, 1, args) || !InventoryUint32(env, args[0], &next)) return nullptr;
  napi_create_uint32(env, std::exchange(fixtureLoseClose, next), &result);
  successor_retirement_uncertain = false;
  return result;
}

napi_value FixturePoison(napi_env env, napi_callback_info info) {
  napi_value args[2];
  ServiceStoreHandle* handle = nullptr;
  if (!InventoryArgs(env, info, 2, args) || !ServiceStoreHandleArg(env, args[0], &handle) ||
      napi_get_value_bool(env, args[1], &handle->poisoned) != napi_ok) return nullptr;
  return args[0];
}

napi_value FixtureRetakeFlock(napi_env env, napi_callback_info info) {
  napi_value args[1];
  ServiceStoreHandle* held = nullptr;
  if (!InventoryArgs(env, info, 1, args) || !ServiceStoreHandleArg(env, args[0], &held) ||
      held->kind != ServiceStoreHandleKind::Lock || flock(held->object, LOCK_EX | LOCK_NB) != 0) return nullptr;
  return args[0];
}
#endif
#ifdef FIXTURE_SURFACE
#include "successor-artifact-fixture.inc"
#endif
