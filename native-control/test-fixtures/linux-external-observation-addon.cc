// Private non-root, owned-temp adapter for the production observation helpers.
// It is not a service root authority and is never built into the product.
#ifndef __linux__
#error Linux external observation fixture requires Linux
#endif
#ifndef NAPI_VERSION
#define NAPI_VERSION 8
#endif
#include <node_api.h>
#include <grp.h>
#include <unistd.h>
#include <string>

namespace {
// Counts the group lookups of the production code. For a decision that depends
// on membership, a test can also replace their answer.
unsigned fixtureGroupLists = 0;
std::string fixtureGroupAnswer = "real";
int FixtureGroupList(const char* user, gid_t group, gid_t* groups, int* count) {
  ++fixtureGroupLists;
  if (fixtureGroupAnswer == "real") return getgrouplist(user, group, groups, count);
  if (fixtureGroupAnswer == "fail") return -1;
  groups[0] = fixtureGroupAnswer == "member" ? getegid() : getegid() + 1;
  return *count = 1;
}
}  // namespace

#define getgrouplist FixtureGroupList
#pragma push_macro("NAPI_MODULE")
#undef NAPI_MODULE
#define NAPI_MODULE(module, initializer)
#include "../src/addon.cc"
#pragma pop_macro("NAPI_MODULE")
#undef getgrouplist

namespace {

bool LinuxExternalFixtureParent(const std::string& path,
                                 const InventoryRoles& roles,
                                 LinuxExternalFd* directory) {
  const std::string name = std::filesystem::path(path).filename().string();
  if (geteuid() == 0 || roles.management != geteuid() ||
      name.rfind("gjc-linux-external-observation-", 0) != 0) return false;
  std::vector<std::string> components;
  if (!LinuxExternalPath(path, true, &components)) return false;
  directory->value = OpenDirectoryNoFollow(path);
  struct stat metadata{};
  return directory->value >= 0 && fstat(directory->value, &metadata) == 0 &&
      S_ISDIR(metadata.st_mode) && metadata.st_uid == geteuid();
}

napi_value PrepareLinuxExternalFixture(napi_env env, napi_callback_info info) {
  napi_value args[2];
  std::string path;
  InventoryRoles roles{};
  LinuxExternalFd directory;
  if (!InventoryArgs(env, info, 2, args) ||
      !InventoryString(env, args[0], &path) || !InventoryRolesArg(env, args[1], &roles) ||
      !LinuxExternalFixtureParent(path, roles, &directory)) {
    Throw(env, "ERR_EXTERNAL_FIXTURE", "invalid owned temporary fixture");
    return nullptr;
  }
  // Only these pre-created, owned objects may receive test-setup ACLs.
  const char* files[] = {"plain.txt", "empty.txt", ".env", "long-line.txt"};
  bool valid = true;
  for (const char* name : files) {
    LinuxExternalFd file(openat(directory.value, name,
        O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW));
    struct stat metadata{};
    valid = file.value >= 0 && fstat(file.value, &metadata) == 0 &&
        S_ISREG(metadata.st_mode) && metadata.st_uid == geteuid() && metadata.st_nlink == 1 &&
        BuildPosixServiceAcl(file.value, roles, ServiceAclProfile::DaemonConfigFile, true);
    if (!file.Close()) valid = false;
    if (!valid) break;
  }
  LinuxExternalFd nested(openat(directory.value, "nested",
      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
  LinuxExternalFd value(nested.value < 0 ? -1 : openat(nested.value, "value.txt",
      O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW));
  struct stat nested_metadata{}, value_metadata{};
  valid = valid && nested.value >= 0 && value.value >= 0 &&
      fstat(nested.value, &nested_metadata) == 0 && nested_metadata.st_uid == geteuid() &&
      fstat(value.value, &value_metadata) == 0 && S_ISREG(value_metadata.st_mode) &&
      value_metadata.st_uid == geteuid() && value_metadata.st_nlink == 1 &&
      BuildPosixServiceAcl(value.value, roles, ServiceAclProfile::DaemonConfigFile, true) &&
      BuildPosixServiceAcl(nested.value, roles, ServiceAclProfile::DaemonConfigDirectory, true) &&
      BuildPosixServiceAcl(directory.value, roles, ServiceAclProfile::DaemonConfigDirectory, true);
  const bool value_closed = value.Close();
  const bool nested_closed = nested.Close();
  const bool directory_closed = directory.Close();
  if (!valid || !value_closed || !nested_closed || !directory_closed) {
    Throw(env, "ERR_EXTERNAL_FIXTURE", "temporary fixture ACL setup or retirement failed");
    return nullptr;
  }
  napi_value result;
  napi_get_undefined(env, &result);
  return result;
}

napi_value SetLinuxExternalFixtureDefault(napi_env env, napi_callback_info info) {
  napi_value args[2];
  std::string path;
  InventoryRoles roles{};
  LinuxExternalFd directory;
  if (!InventoryArgs(env, info, 2, args) ||
      !InventoryString(env, args[0], &path) || !InventoryRolesArg(env, args[1], &roles) ||
      !LinuxExternalFixtureParent(path, roles, &directory)) {
    Throw(env, "ERR_EXTERNAL_FIXTURE", "invalid owned temporary default ACL fixture");
    return nullptr;
  }
  acl_t defaults = acl_from_text("u::rwx,g::---,o::---");
  const std::string descriptor = "/proc/self/fd/" + std::to_string(directory.value);
  const bool changed = defaults && acl_set_file(descriptor.c_str(), ACL_TYPE_DEFAULT, defaults) == 0;
  if (defaults) acl_free(defaults);
  const bool closed = directory.Close();
  if (!changed || !closed) {
    Throw(env, "ERR_EXTERNAL_FIXTURE", "temporary default ACL setup or retirement failed");
    return nullptr;
  }
  napi_value result;
  napi_get_undefined(env, &result);
  return result;
}

napi_value InspectLinuxExternalFixture(napi_env env, napi_callback_info info) {
  napi_value args[6];
  std::string path, relative, mode;
  InventoryRoles roles{};
  uint64_t maximum = 0;
  napi_valuetype callback_type;
  LinuxExternalFd directory;
  if (!InventoryArgs(env, info, 6, args) ||
      !InventoryString(env, args[0], &path) || !InventoryRolesArg(env, args[1], &roles) ||
      !InventoryString(env, args[2], &relative) ||
      (relative != "" && relative != "plain.txt" && relative != "empty.txt" &&
       relative != ".env" && relative != "long-line.txt" && relative != "nested") ||
      !InventoryString(env, args[3], &mode) ||
      (mode != "facts" && mode != "directory" && mode != "bytes" && mode != "first-line") ||
      !ServiceStoreNumber(env, args[4], 1024ULL * 1024ULL, &maximum) ||
      napi_typeof(env, args[5], &callback_type) != napi_ok ||
      (callback_type != napi_function && callback_type != napi_null) ||
      !LinuxExternalFixtureParent(path, roles, &directory)) {
    Throw(env, "ERR_EXTERNAL_FIXTURE", "invalid bounded owned temporary observation");
    return nullptr;
  }
  LinuxExternalObjects opened, first, second;
  const auto retire = [&]() {
    const bool second_closed = second.Close();
    const bool first_closed = first.Close();
    const bool opened_closed = opened.Close();
    const bool directory_closed = directory.Close();
    return second_closed && first_closed && opened_closed && directory_closed;
  };
  const auto fail = [&](int error) -> napi_value {
    if (!retire()) error = EIO;
    return LinuxExternalError(env, "inspect_owned_fixture", error);
  };
  ServiceStoreIdentity identity;
  if (!CaptureLinuxExternalIdentity(directory.value, roles,
          ServiceAclProfile::DaemonConfigDirectory, &identity)) return fail(errno);
  int object = directory.value;
  std::string object_path = path;
  struct stat before{}, after{};
  if (!relative.empty()) {
    opened.values.emplace_back();
    auto& leaf = opened.values.back();
    if (!OpenLinuxExternalObject(directory.value, path, relative, mode == "directory", roles,
            mode == "directory" ? ServiceAclProfile::DaemonConfigDirectory
                                : ServiceAclProfile::DaemonConfigFile, &leaf)) return fail(errno);
    object = leaf.object.value;
    object_path = leaf.path;
    identity = leaf.identity;
  } else if (mode != "directory") {
    return fail(EINVAL);
  }
  if (fstat(object, &before) != 0) return fail(errno);
  std::vector<uint8_t> bytes;
  if (mode == "directory") {
    if (!SnapshotLinuxExternalDirectory(object, object_path, roles,
            ServiceExternalProfile::Config, ServiceExternalAclPolicy::Daemon, &first)) return fail(errno);
  } else if (mode == "bytes" || mode == "first-line") {
    if (!ReadLinuxExternalBytes(opened.values.back(), maximum, mode == "first-line", &bytes)) return fail(errno);
  }
  if (callback_type == napi_function) {
    napi_value global, returned;
    napi_get_global(env, &global);
    if (napi_call_function(env, global, args[5], 0, nullptr, &returned) != napi_ok) {
      retire();
      return nullptr;
    }
  }
  if (mode == "directory" && !SnapshotLinuxExternalDirectory(object, object_path, roles,
          ServiceExternalProfile::Config, ServiceExternalAclPolicy::Daemon, &second)) return fail(errno);
  const bool stable = opened.Revalidate(roles) && first.Revalidate(roles) && second.Revalidate(roles) &&
      fstat(object, &after) == 0 && LinuxExternalSameMetadata(before, after) &&
      (mode != "directory" || LinuxExternalListsEqual(first, second));
  if (!retire()) return LinuxExternalError(env, "inspect_owned_fixture", EIO);
  napi_value result, observation;
  napi_create_object(env, &result);
  ServiceSetBoolean(env, result, "stable", stable);
  if (stable) {
    observation = LinuxExternalObservationValue(env, mode == "directory" ? "directory" : "file",
        &identity, nullptr, {}, mode == "bytes" || mode == "first-line" ? &bytes : nullptr,
        mode == "directory" ? &first : nullptr);
  } else {
    napi_get_null(env, &observation);
  }
  napi_set_named_property(env, result, "observation", observation);
  return result;
}

napi_value ClassifyLinuxExternalRootConfig(napi_env env, napi_callback_info info) {
  napi_value args[3];
  std::string text, profile_text;
  InventoryRoles roles{};
  ServiceAclProfile profile;
  if (!InventoryArgs(env, info, 3, args) ||
      !InventoryString(env, args[0], &text) ||
      !InventoryRolesArg(env, args[1], &roles) ||
      !InventoryString(env, args[2], &profile_text) ||
      !ParseServiceAclProfile(profile_text, &profile)) {
    Throw(env, "ERR_EXTERNAL_FIXTURE", "invalid root-config ACL predicate input");
    return nullptr;
  }
  // A predicate unit double, never claimed as observed root ownership.
  acl_t acl = acl_from_text(text.c_str());
  const bool allowed = LinuxExternalRootConfigAccess(acl, roles, profile);
  if (acl) acl_free(acl);
  napi_value result;
  napi_get_boolean(env, allowed, &result);
  return result;
}

napi_value CheckPrivateDaemonAncestor(napi_env env, napi_callback_info info) {
  napi_value args[2];
  std::string path;
  InventoryRoles roles{};
  LinuxExternalFd directory;
  if (!InventoryArgs(env, info, 2, args) ||
      !InventoryString(env, args[0], &path) || !InventoryRolesArg(env, args[1], &roles) ||
      !LinuxExternalFixtureParent(path, roles, &directory)) {
    Throw(env, "ERR_EXTERNAL_FIXTURE", "invalid owned temporary ancestor");
    return nullptr;
  }
  // Model this nonroot test owner as the workload, without changing credentials.
  std::swap(roles.daemon, roles.management);
  ServiceStoreIdentity identity;
  struct stat metadata{};
  const auto accepts = [&](ServiceExternalAclPolicy policy) {
    return CaptureLinuxExternalAncestor(directory.value, roles,
        ServiceExternalProfile::RetainedState, policy, &identity);
  };
  const bool valid = fstatat(directory.value, ".gjc-remote-session", &metadata,
                             AT_SYMLINK_NOFOLLOW) != 0 && errno == ENOENT &&
      !accepts(ServiceExternalAclPolicy::Bot) && accepts(ServiceExternalAclPolicy::Daemon);
  napi_value result;
  napi_get_boolean(env, valid, &result);
  return result;
}

// The decision on one owned ancestor, without and with the account sweep, and
// the group lookups of each. "missing" gives the recovery role no account.
napi_value CompareLinuxExternalAncestor(napi_env env, napi_callback_info info) {
  napi_value args[5];
  std::string path, text, policy_text, answer;
  InventoryRoles roles{};
  LinuxExternalFd directory;
  if (!InventoryArgs(env, info, 5, args) ||
      !InventoryString(env, args[0], &path) || !InventoryRolesArg(env, args[1], &roles) ||
      !InventoryString(env, args[2], &text) || !InventoryString(env, args[3], &policy_text) ||
      !InventoryString(env, args[4], &answer) ||
      (policy_text != "bot" && policy_text != "daemon" && policy_text != "unresolved") ||
      !LinuxExternalFixtureParent(path, roles, &directory)) {
    Throw(env, "ERR_EXTERNAL_FIXTURE", "invalid owned temporary ancestor comparison");
    return nullptr;
  }
  acl_t acl = acl_from_text(text.c_str());
  const bool changed = acl && acl_valid(acl) == 0 && acl_set_fd(directory.value, acl) == 0;
  if (acl) acl_free(acl);
  if (!changed) {
    Throw(env, "ERR_EXTERNAL_FIXTURE", "temporary ancestor ACL setup failed");
    return nullptr;
  }
  const auto policy = policy_text == "bot" ? ServiceExternalAclPolicy::Bot
      : policy_text == "daemon" ? ServiceExternalAclPolicy::Daemon : ServiceExternalAclPolicy::Unresolved;
  if (answer == "missing") roles.recovery = 4000000000U;
  napi_value result;
  napi_create_object(env, &result);
  fixtureGroupAnswer = answer == "missing" ? "member" : answer;
  AnchorAccounts accounts;
  for (AnchorAccounts* sweep : {static_cast<AnchorAccounts*>(nullptr), &accounts}) {
    ServiceStoreIdentity identity;
    fixtureGroupLists = 0;
    const bool allowed = CaptureLinuxExternalAncestor(directory.value, roles,
        ServiceExternalProfile::Config, policy, &identity, false, sweep);
    ServiceSetBoolean(env, result, sweep ? "sweep" : "plain", allowed);
    ServiceSetUint32(env, result, sweep ? "sweepLookups" : "plainLookups", fixtureGroupLists);
  }
  fixtureGroupAnswer = "real";
  fixtureGroupLists = 0;
  return result;
}

napi_value TakeLinuxExternalGroupLists(napi_env env, napi_callback_info) {
  napi_value result;
  napi_create_uint32(env, std::exchange(fixtureGroupLists, 0u), &result);
  return result;
}

napi_value InitLinuxExternalObservationFixture(napi_env env, napi_value exports) {
  // Exercise the real descriptor-safe role parser, including its captured
  // intrinsics. Keep all production exports private to this initialization;
  // only the bounded owned-temp methods below are exposed by this fixture.
  napi_value initialized;
  if (napi_create_object(env, &initialized) != napi_ok ||
      Init(env, initialized) == nullptr) return nullptr;
  napi_property_descriptor methods[] = {
    {"prepareOwnedFixture", nullptr, PrepareLinuxExternalFixture, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"setOwnedDefaultAcl", nullptr, SetLinuxExternalFixtureDefault, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"inspectOwnedFixture", nullptr, InspectLinuxExternalFixture, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"classifyRootConfigAcl", nullptr, ClassifyLinuxExternalRootConfig, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"checkPrivateDaemonAncestor", nullptr, CheckPrivateDaemonAncestor, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"compareAncestor", nullptr, CompareLinuxExternalAncestor, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"takeGroupLists", nullptr, TakeLinuxExternalGroupLists, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"open_service_external_root", nullptr, OpenServiceExternalRoot, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"read_service_external_object", nullptr, ReadServiceExternalObject, nullptr, nullptr, nullptr, napi_default, nullptr},
    {"close_service_handle", nullptr, CloseServiceHandle, nullptr, nullptr, nullptr, napi_default, nullptr},
  };
  napi_define_properties(env, exports, sizeof(methods) / sizeof(methods[0]), methods);
  return exports;
}
NAPI_MODULE(NODE_GYP_MODULE_NAME, InitLinuxExternalObservationFixture)
}  // namespace
