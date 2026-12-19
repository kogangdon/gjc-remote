// Compiled only into the private nonroot test translation unit of
// service-successor-surface.test.js, after successor-lock-fixture.inc.
// Included only by service-successor-surface.test.js (FIXTURE_SURFACE).
// "optbase" below the private fixture directory stands in for /opt/gjc-remote
// (holding the staging and releases roots and their witnesses). The test maps the
// artifact owner (system role 1000) and the root actor to the test user and
// replaces the OS provisioning of that container through source substitutions;
// the three-lock gate, the place rules, the name rules and every ACL, identity,
// witness and revalidation check stay real.

#define FIXTURE_REQUIRE(condition) do { if (!(condition)) { napi_throw_error(env, nullptr, #condition); return nullptr; } } while (false)

// Stands in for PrepareServiceBaseContainer on the opt roots: the container is
// the private directory, captured with the real release-directory ACL rule.
ServiceContainerState FixtureBase(const InventoryRoles& roles, ServiceStoreIdentity* identity) {
  const int fd = openat(fixtureFd, "optbase", kFixtureDir);
  if (fd < 0) return ServiceContainerState::IoFailed;
  const bool ok = CaptureServiceStoreIdentity(fd, roles, ServiceAclProfile::ReleaseDirectory, identity);
  return close(fd) == 0 && ok ? ServiceContainerState::Ready : ServiceContainerState::AccessDenied;
}

// lose(handle): the next close of that handle's descriptor reports failure after the
// descriptor was released (a lost acknowledgement), which latches retirement.
napi_value FixtureLose(napi_env env, napi_callback_info info) {
  napi_value args[1];
  ServiceStoreHandle* handle = nullptr;
  FIXTURE_REQUIRE(InventoryArgs(env, info, 1, args) && ServiceStoreHandleArg(env, args[0], &handle));
  fixtureLostFd = handle->object;
  return args[0];
}

// artifacts(): create the container, the staging and releases roots and their witnesses.
napi_value FixtureArtifacts(napi_env env, napi_callback_info) {
  const auto roles = fixtureRoles;
  FIXTURE_REQUIRE(FixturePrivateRoot() && mkdirat(fixtureFd, "optbase", 0700) == 0);
  const int base = openat(fixtureFd, "optbase", kFixtureDir);
  ServiceStoreIdentity base_identity;
  std::string roles_fingerprint;
  FIXTURE_REQUIRE(base >= 0 && FixtureObject(base, roles, ServiceAclProfile::ReleaseDirectory, &base_identity) &&
      ServiceStoreRolesFingerprint(roles, &roles_fingerprint));
  for (const std::string kind : {"staging", "releases"}) {
    const std::string name = kind == "staging" ? ".staging" : "releases";
    FIXTURE_REQUIRE(mkdirat(base, name.c_str(), 0700) == 0);
    const int root = openat(base, name.c_str(), kFixtureDir);
    ServiceStoreIdentity root_identity, witness_identity;
    std::string root_path;
    FIXTURE_REQUIRE(root >= 0 && FixtureObject(root, roles, ServiceStoreRootProfile(kind), &root_identity) &&
        CaptureServiceStoreObjectPath(root, &root_path));
    const std::string content = ServiceRootWitnessContent(kind, root_path, std::string(32, '3'),
        roles_fingerprint, base_identity, root_identity, {});
    const int witness = openat(base, (".gjc-service-" + kind + "-root.v1").c_str(),
        O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    FIXTURE_REQUIRE(witness >= 0 && write(witness, content.data(), content.size()) == static_cast<ssize_t>(content.size()) &&
        FixtureObject(witness, roles, ServiceAclProfile::ReleaseFile, &witness_identity));
    FIXTURE_REQUIRE(close(witness) == 0 && close(root) == 0);
  }
  FIXTURE_REQUIRE(close(base) == 0);
  napi_value result;
  napi_get_undefined(env, &result);
  return result;
}

// seed(directory below CONTROL, name, data, 'file' | 'directory') -> identity:
// plants an object the restricted surface cannot create itself.
napi_value FixtureSeed(napi_env env, napi_callback_info info) {
  napi_value args[4];
  std::string directory, name, data, kind;
  FIXTURE_REQUIRE(FixturePrivateRoot() && InventoryArgs(env, info, 4, args) &&
      InventoryString(env, args[0], &directory) && InventoryString(env, args[1], &name) &&
      InventoryString(env, args[2], &data) && InventoryString(env, args[3], &kind));
  int fd = openat(fixtureFd, "control", kFixtureDir);
  size_t start = 0;
  while (fd >= 0 && start < directory.size()) {
    const size_t end = directory.find('/', start);
    const std::string part = directory.substr(start, end == std::string::npos ? end : end - start);
    const int next = openat(fd, part.c_str(), kFixtureDir);
    FIXTURE_REQUIRE(close(fd) == 0);
    fd = next;
    if (end == std::string::npos) break;
    start = end + 1;
  }
  FIXTURE_REQUIRE(fd >= 0);
  ServiceStoreIdentity identity;
  if (kind == "directory") {
    FIXTURE_REQUIRE(mkdirat(fd, name.c_str(), 0700) == 0);
    const int created = openat(fd, name.c_str(), kFixtureDir);
    FIXTURE_REQUIRE(FixtureObject(created, fixtureRoles, ServiceAclProfile::ControlDirectory, &identity) && close(created) == 0);
  } else {
    FIXTURE_REQUIRE(FixtureFile(fd, name, fixtureRoles, data, &identity));
  }
  FIXTURE_REQUIRE(close(fd) == 0);
  return ServiceStoreIdentityValue(env, identity);
}

// deepRelease(count) -> identities of a chain of release directories below
// releases/<64 x e>: level 1 is the fingerprint directory, level n is named n<n>.
napi_value FixtureDeepRelease(napi_env env, napi_callback_info info) {
  napi_value args[1], list;
  uint32_t count = 0;
  FIXTURE_REQUIRE(FixturePrivateRoot() && InventoryArgs(env, info, 1, args) && InventoryUint32(env, args[0], &count));
  const int base = openat(fixtureFd, "optbase", kFixtureDir);
  FIXTURE_REQUIRE(base >= 0);
  int current = openat(base, "releases", kFixtureDir);
  FIXTURE_REQUIRE(close(base) == 0 && current >= 0);
  napi_create_array_with_length(env, count, &list);
  for (uint32_t level = 1; level <= count; ++level) {
    const std::string name = level == 1 ? std::string(64, 'e') : "n" + std::to_string(level);
    FIXTURE_REQUIRE(mkdirat(current, name.c_str(), 0700) == 0);
    const int next = openat(current, name.c_str(), kFixtureDir);
    ServiceStoreIdentity identity;
    FIXTURE_REQUIRE(next >= 0 && FixtureObject(next, fixtureRoles, ServiceAclProfile::ReleaseDirectory, &identity) && close(current) == 0);
    current = next;
    napi_set_element(env, list, level - 1, ServiceStoreIdentityValue(env, identity));
  }
  FIXTURE_REQUIRE(close(current) == 0);
  return list;
}

// closeNegative() -> errno of the successor build's close(-1), which must leave
// a negative descriptor alone without latching retirement.
napi_value FixtureCloseNegative(napi_env env, napi_callback_info) {
  napi_value result;
  const int status = close(-1);
  FIXTURE_REQUIRE(status == -1);
  napi_create_int32(env, errno, &result);
  return result;
}
// openLocks(controlRoot) -> a directory handle for CONTROL/locks, built the way
// open_service_directory builds one. The surface refuses to open it, so this is the
// only way to prove the read rule that excludes it.
napi_value FixtureOpenLocks(napi_env env, napi_callback_info info) {
  napi_value args[1];
  ServiceStoreHandle* root = nullptr;
  FIXTURE_REQUIRE(InventoryArgs(env, info, 1, args) && ServiceStoreHandleArg(env, args[0], &root) &&
      root->kind == ServiceStoreHandleKind::Root && root->root_kind == "control");
  auto* handle = new ServiceStoreHandle();
  handle->env = env;
  handle->kind = ServiceStoreHandleKind::Directory;
  handle->access = ServiceStoreAccess::Read;
  handle->root_kind = "control";
  handle->root_nonce = root->root_nonce;
  handle->roles_fingerprint = root->roles_fingerprint;
  handle->roles = root->roles;
  handle->profile = ServiceAclProfile::ControlDirectory;
  handle->identity = root->directory_identities["locks"];
  handle->name = "locks";
  handle->parent = root;
  handle->root = root->root;
  handle->namespace_name = "locks";
  handle->object = openat(root->object, "locks", kFixtureDir);
  if (handle->object < 0) { delete handle; FIXTURE_REQUIRE(false); }
  ++root->children;
  FIXTURE_REQUIRE(napi_create_reference(env, args[0], 1, &handle->parent_ref) == napi_ok);
  napi_value wrapped = WrapServiceStoreHandle(env, handle);
  FIXTURE_REQUIRE(wrapped);
  return wrapped;
}
#undef FIXTURE_REQUIRE
