// Test-only, read-only adapter for the production publication comparator.
// Compile into a private fixture addon, never the production target or loader.
// Inputs are independently created owned temp objects, not service namespaces.
#ifndef __linux__
#error Linux publication comparison fixture requires Linux
#endif
#ifndef NAPI_VERSION
#define NAPI_VERSION 8
#endif
#include <node_api.h>
#pragma push_macro("NAPI_MODULE")
#undef NAPI_MODULE
#define NAPI_MODULE(module, initializer)
#include "../src/addon.cc"
#pragma pop_macro("NAPI_MODULE")

namespace {
struct LinuxPublishFixtureFd {
  int value = -1;
  ~LinuxPublishFixtureFd() { if (value >= 0) close(value); }
  bool Close() {
    return value < 0 || close(std::exchange(value, -1)) == 0;
  }
};

bool ReadLinuxPublishFixtureSnapshot(
    int parent, const std::string& name, LinuxServiceObjectType type,
    LinuxServiceObjectSnapshot* snapshot, LinuxPublishFixtureFd* retained) {
  struct stat metadata{};
  if (fstatat(parent, name.c_str(), &metadata, AT_SYMLINK_NOFOLLOW) != 0 ||
      metadata.st_uid != geteuid()) return false;
  if (type == LinuxServiceObjectType::Directory) {
    retained->value = openat(parent, name.c_str(),
        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    snapshot->state = "directory";
    // Capture actual physical/security facts, without granting or claiming an
    // exact service ACL. Only identity-comparison behavior is under test.
    return retained->value >= 0 &&
        CaptureExternalAncestorIdentity(
            retained->value, &snapshot->directory_identity);
  }
  if (type == LinuxServiceObjectType::File) {
    retained->value = openat(parent, name.c_str(),
        O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    snapshot->state = "file";
    return retained->value >= 0 &&
        HashRetainedServiceArtifact(retained->value, nullptr, true,
                                    64 * 1024, &snapshot->file_facts) &&
        ServiceStoreReadBytes(retained->value, 64 * 1024, &snapshot->bytes);
  }
  if (!S_ISLNK(metadata.st_mode)) return false;
  std::array<char, 4097> target{};
  const ssize_t size = readlinkat(parent, name.c_str(), target.data(),
                                 target.size() - 1);
  if (size <= 0 || size >= static_cast<ssize_t>(target.size() - 1)) return false;
  snapshot->state = "symlink";
  snapshot->target.assign(target.data(), static_cast<size_t>(size));
  snapshot->link_facts.device = static_cast<uint64_t>(metadata.st_dev);
  snapshot->link_facts.inode = static_cast<uint64_t>(metadata.st_ino);
  snapshot->link_facts.mode = static_cast<uint32_t>(metadata.st_mode);
  snapshot->link_facts.owner = "uid:" + std::to_string(metadata.st_uid);
  return true;
}

napi_value LinuxPublishFixtureFacts(
    napi_env env, LinuxServiceObjectType type,
    const LinuxServiceObjectSnapshot& snapshot) {
  if (type == LinuxServiceObjectType::Directory) {
    return LinuxParentIdentityValue(env, snapshot.directory_identity);
  }
  return type == LinuxServiceObjectType::File
      ? ServiceStoreFileFactsValue(env, snapshot.file_facts)
      : LinuxSymlinkFactsValue(env, snapshot.link_facts);
}

napi_value CompareLinuxPublication(napi_env env, napi_callback_info info) {
  napi_value args[4];
  std::string parent_path, published_name, actual_name, kind;
  if (geteuid() == 0 || !InventoryArgs(env, info, 4, args) ||
      !InventoryString(env, args[0], &parent_path) || parent_path.empty() ||
      parent_path.front() != '/' ||
      !InventoryString(env, args[1], &published_name) ||
      !ValidServiceStoreComponent(published_name) ||
      !InventoryString(env, args[2], &actual_name) ||
      !ValidServiceStoreComponent(actual_name) ||
      !InventoryString(env, args[3], &kind) ||
      (kind != "directory" && kind != "global-directory" &&
       kind != "file" && kind != "symlink")) {
    Throw(env, "ERR_PUBLISH_COMPARISON_FIXTURE", "invalid non-root fixture input");
    return nullptr;
  }
  LinuxServiceObjectSpec spec;
  spec.type = kind == "file" ? LinuxServiceObjectType::File
      : kind == "symlink" ? LinuxServiceObjectType::Symlink
                          : LinuxServiceObjectType::Directory;
  LinuxPublishFixtureFd parent, published_object, actual_object;
  parent.value = OpenDirectoryNoFollow(parent_path);
  struct stat parent_metadata{};
  if (parent.value < 0 || fstat(parent.value, &parent_metadata) != 0 ||
      parent_metadata.st_uid != geteuid() ||
      (parent_metadata.st_mode & 0077) != 0) {
    Throw(env, "ERR_PUBLISH_COMPARISON_FIXTURE", "fixture parent is not private and owned");
    return nullptr;
  }
  LinuxServiceObjectSnapshot published, actual;
  if (!ReadLinuxPublishFixtureSnapshot(parent.value, published_name, spec.type,
          &published, &published_object) ||
      !ReadLinuxPublishFixtureSnapshot(parent.value, actual_name, spec.type,
          &actual, &actual_object)) {
    Throw(env, "ERR_PUBLISH_COMPARISON_FIXTURE", "unable to observe owned fixture objects");
    return nullptr;
  }
  const bool matches = LinuxPublishedServiceObjectMatches(spec, published, actual);
  const bool published_closed = published_object.Close();
  const bool actual_closed = actual_object.Close();
  const bool parent_closed = parent.Close();
  if (!published_closed || !actual_closed || !parent_closed) {
    Throw(env, "ERR_PUBLISH_COMPARISON_FIXTURE", "fixture descriptor close failed");
    return nullptr;
  }
  napi_value result, match;
  napi_create_object(env, &result);
  napi_get_boolean(env, matches, &match);
  napi_set_named_property(env, result, "matches", match);
  napi_set_named_property(env, result, "publishedFacts",
      LinuxPublishFixtureFacts(env, spec.type, published));
  napi_set_named_property(env, result, "actualFacts",
      LinuxPublishFixtureFacts(env, spec.type, actual));
  ServiceSetString(env, result, "publishedTarget", published.target);
  ServiceSetString(env, result, "actualTarget", actual.target);
  ServiceSetUint32(env, result, "writes", 0);
  return result;
}

napi_value ClassifyLinuxSystemdAccessAcl(napi_env env, napi_callback_info info) {
  napi_value args[2];
  std::string text, kind;
  if (!InventoryArgs(env, info, 2, args) ||
      !InventoryString(env, args[0], &text) ||
      !InventoryString(env, args[1], &kind) ||
      (kind != "file" && kind != "directory")) {
    Throw(env, "ERR_PUBLISH_COMPARISON_FIXTURE", "invalid ACL unit input");
    return nullptr;
  }
  acl_t access = acl_from_text(text.c_str());
  const bool allowed = LinuxSystemdExactAccessAcl(access, kind == "directory");
  if (access) acl_free(access);
  napi_value result;
  napi_get_boolean(env, allowed, &result);
  return result;
}

napi_value ClassifyLinuxSystemdMetadata(napi_env env, napi_callback_info info) {
  napi_value args[5];
  uint32_t mode, uid, gid, links;
  std::string kind;
  if (!InventoryArgs(env, info, 5, args) ||
      !InventoryUint32(env, args[0], &mode) ||
      !InventoryUint32(env, args[1], &uid) ||
      !InventoryUint32(env, args[2], &gid) ||
      !InventoryUint32(env, args[3], &links) ||
      !InventoryString(env, args[4], &kind) ||
      (kind != "file" && kind != "directory")) {
    Throw(env, "ERR_PUBLISH_COMPARISON_FIXTURE", "invalid metadata unit input");
    return nullptr;
  }
  // Explicit unit doubles, not observed root ownership or authorization.
  struct stat metadata{};
  metadata.st_mode = mode;
  metadata.st_uid = uid;
  metadata.st_gid = gid;
  metadata.st_nlink = links;
  napi_value result;
  napi_get_boolean(env, LinuxSystemdPolicyMetadata(metadata, kind == "directory"), &result);
  return result;
}

napi_value ClassifyLinuxSystemdDefaultAcl(napi_env env, napi_callback_info info) {
  napi_value args[1];
  std::string text;
  if (!InventoryArgs(env, info, 1, args) || !InventoryString(env, args[0], &text)) {
    Throw(env, "ERR_PUBLISH_COMPARISON_FIXTURE", "invalid default ACL unit input");
    return nullptr;
  }
  acl_t defaults = text.empty() ? acl_init(0) : acl_from_text(text.c_str());
  const bool empty = LinuxSystemdDefaultAclEmpty(defaults);
  if (defaults) acl_free(defaults);
  napi_value result;
  napi_get_boolean(env, empty, &result);
  return result;
}

napi_value InspectOwnedLinuxSystemdPolicy(napi_env env, napi_callback_info info) {
  napi_value args[3];
  std::string parent_path, name, kind;
  if (geteuid() == 0 || !InventoryArgs(env, info, 3, args) ||
      !InventoryString(env, args[0], &parent_path) || parent_path.empty() ||
      parent_path.front() != '/' || !InventoryString(env, args[1], &name) ||
      !ValidServiceStoreComponent(name) || !InventoryString(env, args[2], &kind) ||
      (kind != "file" && kind != "directory")) {
    Throw(env, "ERR_PUBLISH_COMPARISON_FIXTURE", "invalid owned policy input");
    return nullptr;
  }
  LinuxPublishFixtureFd parent, object;
  parent.value = OpenDirectoryNoFollow(parent_path);
  struct stat parent_metadata{}, metadata{};
  if (parent.value < 0 || fstat(parent.value, &parent_metadata) != 0 ||
      parent_metadata.st_uid != geteuid() || (parent_metadata.st_mode & 0077) != 0) {
    Throw(env, "ERR_PUBLISH_COMPARISON_FIXTURE", "policy fixture parent is not private");
    return nullptr;
  }
  const bool directory = kind == "directory";
  object.value = openat(parent.value, name.c_str(),
      O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW | (directory ? O_DIRECTORY : 0));
  if (object.value < 0 || fstat(object.value, &metadata) != 0 ||
      metadata.st_uid != geteuid() ||
      (directory ? !S_ISDIR(metadata.st_mode) : !S_ISREG(metadata.st_mode))) {
    Throw(env, "ERR_PUBLISH_COMPARISON_FIXTURE", "policy fixture object is not owned");
    return nullptr;
  }
  acl_t access = acl_get_fd(object.value);
  const bool access_allowed = LinuxSystemdExactAccessAcl(access, directory);
  if (access) acl_free(access);
  const bool defaults_empty = !directory || LinuxSystemdEmptyDefaultAcl(object.value);
  const bool metadata_allowed = LinuxSystemdPolicyMetadata(metadata, directory);
  const bool policy_allowed = VerifyLinuxSystemdPolicy(object.value, directory);
  const bool object_closed = object.Close();
  const bool parent_closed = parent.Close();
  if (!object_closed || !parent_closed) {
    Throw(env, "ERR_PUBLISH_COMPARISON_FIXTURE", "policy fixture close failed");
    return nullptr;
  }
  napi_value result, value;
  napi_create_object(env, &result);
  const std::pair<const char*, bool> results[] = {
    {"accessAllowed", access_allowed}, {"defaultsEmpty", defaults_empty},
    {"metadataAllowed", metadata_allowed}, {"policyAllowed", policy_allowed},
  };
  for (const auto& field : results) {
    napi_get_boolean(env, field.second, &value);
    napi_set_named_property(env, result, field.first, value);
  }
  ServiceSetString(env, result, "device", std::to_string(metadata.st_dev));
  ServiceSetString(env, result, "inode", std::to_string(metadata.st_ino));
  ServiceSetString(env, result, "owner", "uid:" + std::to_string(metadata.st_uid));
  ServiceSetUint32(env, result, "mode", metadata.st_mode);
  ServiceSetUint32(env, result, "links", metadata.st_nlink);
  ServiceSetUint32(env, result, "writes", 0);
  return result;
}

napi_value InitLinuxPublishFixture(napi_env env, napi_value exports) {
  napi_property_descriptor methods[] = {
    {"comparePublication", nullptr, CompareLinuxPublication, nullptr, nullptr,
     nullptr, napi_default, nullptr},
    {"classifyAccessAcl", nullptr, ClassifyLinuxSystemdAccessAcl, nullptr, nullptr,
     nullptr, napi_default, nullptr},
    {"classifyMetadata", nullptr, ClassifyLinuxSystemdMetadata, nullptr, nullptr,
     nullptr, napi_default, nullptr},
    {"classifyDefaultAcl", nullptr, ClassifyLinuxSystemdDefaultAcl, nullptr, nullptr,
     nullptr, napi_default, nullptr},
    {"inspectOwnedPolicy", nullptr, InspectOwnedLinuxSystemdPolicy, nullptr, nullptr,
     nullptr, napi_default, nullptr},
  };
  napi_define_properties(env, exports, sizeof(methods) / sizeof(methods[0]), methods);
  return exports;
}
}  // namespace
NAPI_MODULE(NODE_GYP_MODULE_NAME, InitLinuxPublishFixture)
