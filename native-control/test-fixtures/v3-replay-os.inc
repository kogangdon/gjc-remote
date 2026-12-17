// Only for a disposable single-trial, single JS isolate copy of addon.cc.
// No process credentials are changed. A retained O_PATH description pins each
// inode independently of the product's data, lock and syncfs descriptions.
#if !defined(REPLAY_TEST_COPY) || !defined(GJC_INSTALL_SESSION_V3) || !defined(__linux__) || !defined(__x86_64__)
#error Linux replay test copy only
#endif

namespace replay {
constexpr char base[] = "/tmp/issue240-v3.dOLVdnYf";
constexpr int directory = O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC;
constexpr int pin = O_PATH | O_NOFOLLOW | O_CLOEXEC;
constexpr uid_t physicalManagement = 61000;

int denied(int line = __builtin_LINE()) {
  static unsigned reported = 0;
  if (reported++ < 5) fprintf(stderr, "replay: OS denial line %d\n", line);
  errno = EACCES;
  return -1;
}

bool component(std::string_view name) {
  return !name.empty() && name.size() <= 255 && name != "." && name != ".." &&
      name.find('/') == name.npos && name.find('\\') == name.npos;
}

bool under(const std::string& path, const std::string& prefix) {
  return path == prefix || (path.size() > prefix.size() && path[prefix.size()] == '/' &&
      path.compare(0, prefix.size(), prefix) == 0);
}

bool writableTree(const std::string& path) {
  return under(path, "/opt/gjc-remote") || path == "/opt/.gjc-service-opt-container.v1" ||
      path == "/opt/.gjc-service-opt-gjc-remote.pending" ||
      path == "/var/lib/.gjc-service-var-lib-gjc-remote.pending" ||
      path == "/var/lib/gjc-remote" ||
      path == "/var/lib/.gjc-service-var-lib-container.v1" ||
      path == "/var/lib/gjc-remote/.gjc-service-control-root.v1" ||
      under(path, "/var/lib/gjc-remote/service-control");
}

bool daemonAnchor(const std::string& path) {
  return path == "/var/lib/gjc-remote/host-state" || path == "/var/lib/gjc-first-install/host-state" ||
      path == "/var/lib/gjc-first-install/home" ||
      path == "/var/lib/gjc-first-install/work" || path == "/var/log/gjc-first-install";
}

bool seedPath(const std::string& path) {
  return path == "/" || path == "/opt" || path == "/var" || path == "/var/lib" ||
      path == "/root" || path == "/home" || path == "/home/management" ||
      path == "/home/bot" || path == "/home/recovery" ||
      path == "/var/log" || path == "/var/lib/gjc-first-install" || path == "/var/lib/gjc-remote" ||
      path == "/etc" || path == "/etc/passwd" || path == "/etc/group" ||
      path == "/etc/gjc-remote" || path == "/etc/gjc-first-install" ||
      path == "/etc/gjc-first-install/g003-first-install-v1" ||
      path == "/etc/gjc-first-install/g003-first-install-v1/service-authority.json" ||
      (path.rfind("/etc/gjc-remote/daemon-", 0) == 0 && path.compare(path.size() - 4, 4, ".env") == 0) ||
      path == "/opt/gjc-first-install" || under(path, "/opt/gjc-first-install/g003-first-install-v1") ||
      under(path, "/offline") || daemonAnchor(path);
}

bool absenceProbe(const std::string& path) {
  if (path == "/.gjc" || path == "/var/.gjc" || path == "/var/lib/.gjc" ||
      path == "/var/lib/gjc-first-install/.gjc" ||
      path == "/var/lib/gjc-first-install/work/.gjc-remote-session") return true;
  const auto parent = path.substr(0, path.rfind('/'));
  if (parent != "/var/lib/gjc-first-install/work" && parent != "/var/lib/gjc-first-install/home") return false;
  const auto name = path.substr(parent.size() + 1);
  return name == ".gjc" || name == ".env" || name == ".env.local" || name == ".env.development" ||
      name == ".env.development.local" || name == "bunfig.toml" || name == ".bunfig.toml";
}

struct Object {
  int held;
  Object* parent;
  std::string name;
  uid_t uid;
  gid_t gid;
  bool created;

  std::string path() const {
    if (!parent) return "/";
    return (parent->parent ? parent->path() : "") + "/" + name;
  }
};

struct Trial {
  int baseFd = -1, outer = -1, root = -1;
  std::string physical;
  uint64_t mount = 0;
  dev_t device = 0;
  // A single device and mount are admitted. std::map keeps parent pointers stable.
  std::map<ino_t, Object> objects;
  bool ready = false, management = false;

  ~Trial() {
    for (const auto& item : objects) close(item.second.held);
    for (int fd : {root, outer, baseFd}) if (fd >= 0) close(fd);
  }
} trial;

bool realActor() { return getuid() == 1000 && geteuid() == 1000; }

bool privateDirectory(int fd) {
  struct stat st{};
  return fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == 1000 && (st.st_mode & 07777) == 0700;
}

bool physicalPath(int fd, const std::string& expected) {
  const std::string link = "/proc/self/fd/" + std::to_string(fd);
  std::array<char, 4097> path;
  const auto n = readlink(link.c_str(), path.data(), path.size());
  return n > 0 && size_t(n) < path.size() && std::string_view(path.data(), n) == expected;
}

bool contained() {
  return trial.ready && realActor() && privateDirectory(trial.outer) && physicalPath(trial.root, trial.physical);
}

bool measured(int fd, const char* name, struct stat* st) {
  struct statx sx{};
  const int flags = *name ? AT_SYMLINK_NOFOLLOW : AT_EMPTY_PATH;
  if (fstatat(fd, name, st, flags) != 0) return false;
  if (st->st_uid != 1000 || st->st_dev != trial.device || !st->st_nlink ||
      !(S_ISDIR(st->st_mode) || (S_ISREG(st->st_mode) && st->st_nlink == 1)) ||
      statx(fd, name, flags, STATX_MNT_ID | STATX_INO, &sx) != 0 || !(sx.stx_mask & STATX_MNT_ID) ||
      sx.stx_mnt_id != trial.mount || sx.stx_ino != st->st_ino) {
    denied();
    return false;
  }
  return true;
}

Object* observed(int fd, struct stat* st, bool checkPath = false) {
  if (trial.ready && realActor() && measured(fd, "", st)) {
    auto it = trial.objects.find(st->st_ino);
    if (it != trial.objects.end()) {
      Object& object = it->second;
      if (!checkPath || physicalPath(fd, trial.physical + (object.parent ? object.path() : ""))) {
        st->st_uid = object.uid;
        st->st_gid = object.gid;
        return &object;
      }
    }
  }
  denied();
  return nullptr;
}

Object* retain(int fd, Object* parent, const std::string& name, bool created) {
  struct stat st{}, retained{};
  if (!measured(fd, "", &st)) return nullptr;
  int held = parent ? openat(parent->held, name.c_str(), pin) : openat(fd, ".", pin);
  if (held < 0) return nullptr;
  Object object{held, parent, name, 0, 0, created};
  // Only the system actor can create. Anchor ownership is assigned once,
  // before admission, never inferred from the path of a reopened object.
  if (!created && daemonAnchor(object.path())) { object.uid = 997; object.gid = 988; }
  if (!created && object.path() == "/home/management") { object.uid = 1000; object.gid = 1000; }
  if (!created && object.path() == "/home/bot") { object.uid = 999; object.gid = 989; }
  if (!created && object.path() == "/home/recovery") { object.uid = 995; object.gid = 987; }
  if (!measured(held, "", &retained) || retained.st_ino != st.st_ino ||
      !physicalPath(fd, trial.physical + (parent ? object.path() : "")) ||
      trial.objects.count(st.st_ino)) {
    close(held);
    denied();
    return nullptr;
  }
  return &trial.objects.emplace(st.st_ino, std::move(object)).first->second;
}

bool seed(int fd, Object* parent, const std::string& name, unsigned depth) {
  if (depth > 10 || trial.objects.size() > 256) return false;
  Object* object = retain(fd, parent, name, false);
  struct stat st{};
  if (!object || !seedPath(object->path()) || fstat(fd, &st) != 0) return false;
  if (S_ISREG(st.st_mode)) return true;
  int scan = openat(fd, ".", directory);
  DIR* stream = scan >= 0 ? fdopendir(scan) : nullptr;
  if (!stream) { if (scan >= 0) close(scan); return false; }
  bool ok = true;
  while (ok) {
    errno = 0;
    const dirent* entry = readdir(stream);
    if (!entry) { ok = !errno; break; }
    std::string child(entry->d_name);
    if (child == "." || child == "..") continue;
    int next = component(child) ? openat(fd, child.c_str(), pin) : -1;
    if (next < 0) { ok = false; break; }
    ok = seed(next, object, child, depth + 1);
    if (close(next)) ok = false;
  }
  return closedir(stream) == 0 && ok;
}

bool start() {
  const char* raw = getenv("TEST_ROOT");
  const std::string prefix = std::string(base) + "/";
  if (!realActor() || !raw || std::string_view(raw).substr(0, prefix.size()) != prefix ||
      !component(raw + prefix.size())) return false;
  int tmp = open("/tmp", directory);
  if (tmp < 0) return false;
  trial.baseFd = openat(tmp, base + 5, directory);
  if (close(tmp) || !privateDirectory(trial.baseFd)) return false;
  trial.outer = openat(trial.baseFd, raw + prefix.size(), directory);
  if (!privateDirectory(trial.outer)) return false;
  struct stat st{};
  struct statx sx{};
  if (fstat(trial.baseFd, &st) || statx(trial.baseFd, "", AT_EMPTY_PATH, STATX_MNT_ID, &sx) ||
      !(sx.stx_mask & STATX_MNT_ID)) return false;
  trial.device = st.st_dev;
  trial.mount = sx.stx_mnt_id;
  if (!measured(trial.outer, "", &st)) return false;
  trial.physical = std::string(raw) + "/rootfs";
  trial.root = openat(trial.outer, "rootfs", directory);
  return trial.root >= 0 && seed(trial.root, nullptr, "", 0);
}

Object* parentFor(int fd, const char* name, bool mutation) {
  struct stat st{};
  Object* parent = observed(fd, &st, true);
  if (parent && S_ISDIR(st.st_mode) && name && component(name)) {
    const auto path = (parent->parent ? parent->path() : "") + "/" + name;
    if (mutation ? (!trial.management && contained() && writableTree(path)) :
        (seedPath(path) || writableTree(path) || absenceProbe(path)))
      return parent;
  }
  denied();
  return nullptr;
}

int openRoot(const char* path, int flags) {
  if (!path || strcmp(path, "/") || flags != directory || !contained()) return denied();
  const int fd = openat(trial.outer, "rootfs", flags);
  if (fd < 0) return -1;
  struct stat st{};
  auto* root = observed(fd, &st, true);
  if (root && !root->parent) return fd;
  close(fd);
  return denied();
}

int relative(int fd, const char* name, int flags, mode_t mode = 0) {
  const bool create = flags & O_CREAT;
  const bool mutation = create || (flags & O_ACCMODE) != O_RDONLY;
  if (!(flags & O_NOFOLLOW) || (flags & ~(O_ACCMODE | O_CREAT | O_EXCL | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW)) ||
      (create && !(flags & O_EXCL))) return denied();
  struct stat st{};
  if (name && !strcmp(name, ".") && flags == directory && observed(fd, &st, true))
    return openat(fd, ".", flags);
  Object* parent = parentFor(fd, name, mutation);
  if (!parent) return denied();
  int child = openat(fd, name, flags | O_CLOEXEC, mode);
  if (child < 0) return -1;
  Object* object = create ? retain(child, parent, name, true) : observed(child, &st);
  if (object && object->parent == parent && object->name == name) return child;
  close(child);
  return denied();
}

int make(int fd, const char* name, mode_t mode) {
  Object* parent = parentFor(fd, name, true);
  if (!parent) return denied();
  if (mkdirat(fd, name, mode)) return -1;
  int child = openat(fd, name, pin | O_DIRECTORY);
  if (child < 0) return -1;
  Object* object = retain(child, parent, name, true);
  return close(child) == 0 && object ? 0 : denied();
}

int named(int fd, const char* name, struct stat* st, int flags) {
  Object* parent = parentFor(fd, name, false);
  if (!parent || flags != AT_SYMLINK_NOFOLLOW) return denied();
  if (!measured(fd, name, st)) return -1;
  auto it = trial.objects.find(st->st_ino);
  if (it == trial.objects.end() || it->second.parent != parent || it->second.name != name) return denied();
  st->st_uid = it->second.uid;
  st->st_gid = it->second.gid;
  return 0;
}

int mountInfo(int fd, const char* name, int flags, unsigned mask, struct statx* out) {
  if (mask != STATX_MNT_ID || !name ||
      (*name ? (flags != AT_SYMLINK_NOFOLLOW || !component(name)) : flags != AT_EMPTY_PATH)) return denied();
  return statx(fd, name, flags, mask, out);
}

int removeName(int fd, const char* name, int flags) {
  struct stat st{};
  if (!parentFor(fd, name, true) || named(fd, name, &st, AT_SYMLINK_NOFOLLOW)) return denied();
  if (unlinkat(fd, name, flags)) return -1;
  auto it = trial.objects.find(st.st_ino);
  const int held = it->second.held;
  trial.objects.erase(it);
  return close(held);
}

long call(long number, int from, const char* oldName, int to, const char* newName, unsigned flags) {
  if (number != SYS_renameat2 || (flags != 1 && flags != 2)) return denied();
  Object* source = parentFor(from, oldName, true);
  Object* target = parentFor(to, newName, true);
  struct stat before{}, displaced{};
  if (!source || !target || named(from, oldName, &before, AT_SYMLINK_NOFOLLOW) ||
      (flags == 2 && named(to, newName, &displaced, AT_SYMLINK_NOFOLLOW))) return denied();
  if (syscall(number, from, oldName, to, newName, flags)) return -1;
  if (before.st_ino == replayMetrics.origin.second) {
    ++replayMetrics.renamed;
    replayMetrics.from = ReplayDirectory(from);
    replayMetrics.to = ReplayDirectory(to);
  }
  auto& moved = trial.objects.at(before.st_ino);
  moved.parent = target;
  moved.name = newName;
  if (flags == 2) {
    auto& other = trial.objects.at(displaced.st_ino);
    other.parent = source;
    other.name = oldName;
  }
  return 0;
}
long call(long, ...) { return denied(); }

Object* mutableObject(int fd) {
  struct stat st{};
  Object* obj = observed(fd, &st, true);
  if (obj && obj->created && !trial.management && contained() && writableTree(obj->path())) return obj;
  denied();
  return nullptr;
}

int transition(int fd, uid_t uid, gid_t gid) {
  Object* obj = mutableObject(fd);
  if (!obj || gid != gid_t(-1) || (uid != 0 && uid != 1000 && uid != 999 && uid != 995 && uid != 997)) return denied();
  obj->uid = uid;
  return 0;
}

int descriptor(const char* path) {
  constexpr std::string_view prefix = "/proc/self/fd/";
  std::string_view value(path);
  if (value.substr(0, prefix.size()) != prefix) return denied();
  value.remove_prefix(prefix.size());
  int fd = -1;
  auto parsed = std::from_chars(value.data(), value.data() + value.size(), fd);
  struct stat st{};
  return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() && fd >= 0 &&
      observed(fd, &st, true) ? fd : denied();
}

ssize_t link(const char* path, char* out, size_t capacity) {
  int fd = descriptor(path);
  if (fd < 0) return -1;
  struct stat st{};
  auto* obj = observed(fd, &st, true);
  if (!obj) return -1;
  const auto logical = obj->path();
  const size_t n = std::min(capacity, logical.size());
  memcpy(out, logical.data(), n);
  return n;
}

// Keep physical UID 1000 solely in the owner class. Inverse-map only
// observed entries. Never rewrite the mask, owner permissions or mode.
bool translate(acl_t acl, bool physical) {
  acl_entry_t entry;
  int state = ACL_FIRST_ENTRY, rc;
  while ((rc = acl_get_entry(acl, state, &entry)) == 1) {
    state = ACL_NEXT_ENTRY;
    acl_tag_t tag;
    if (acl_get_tag_type(entry, &tag)) return false;
    if (tag != ACL_USER) continue;
    auto* id = static_cast<uid_t*>(acl_get_qualifier(entry));
    if (!id) return false;
    const uid_t uid = *id;
    acl_free(id);
    const uid_t from = physical ? 1000 : physicalManagement;
    const uid_t to = physical ? physicalManagement : 1000;
    if (uid == to || (uid == from && acl_set_qualifier(entry, &to))) return false;
  }
  return rc == 0;
}

acl_t accessAcl(int fd) {
  struct stat st{};
  if (!observed(fd, &st)) return nullptr;
  acl_t acl = acl_get_fd(fd);
  if (acl && !translate(acl, false)) { acl_free(acl); denied(); return nullptr; }
  return acl;
}

int setAcl(int fd, acl_t acl) {
  if (!mutableObject(fd)) return denied();
  acl_t copy = acl_dup(acl);
  if (!copy) return -1;
  int result = translate(copy, true) ? acl_set_fd(fd, copy) : denied();
  acl_free(copy);
  return result;
}

acl_t defaults(const char* path, acl_type_t type) {
  if (descriptor(path) < 0 || type != ACL_TYPE_DEFAULT) { denied(); return nullptr; }
  acl_t acl = acl_get_file(path, type);
  if (acl && !translate(acl, false)) { acl_free(acl); denied(); return nullptr; }
  return acl;
}

char* text(acl_t acl, ssize_t* size) {
  // libacl's default rendering would call ambient getpwuid/getgrgid.
  char* result = acl_to_any_text(acl, nullptr, '\n', TEXT_NUMERIC_IDS);
  if (result && size) *size = static_cast<ssize_t>(strlen(result));
  return result;
}

FILE* accounts(const char* file) {
  int etc = relative(trial.root, "etc", directory);
  if (etc < 0) return nullptr;
  int fd = relative(etc, file, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  int rc = close(etc);
  if (fd < 0) return nullptr;
  struct stat st{};
  FILE* input = rc == 0 && !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size <= 16384 ? fdopen(fd, "r") : nullptr;
  if (!input) close(fd);
  return input;
}

int lookup(uid_t uid, passwd* row, char* data, size_t size, passwd** out) {
  *out = nullptr;
  FILE* input = accounts("passwd");
  if (!input) return EACCES;
  passwd* found = nullptr;
  int rc;
  while ((rc = fgetpwent_r(input, row, data, size, &found)) == 0 && found) {
    if (found->pw_uid == uid) { *out = found; break; }
  }
  if (fclose(input)) return EIO;
  return rc;
}

passwd* lookup(uid_t uid) {
  static thread_local passwd row;
  static thread_local char data[4096];
  passwd* result = nullptr;
  return lookup(uid, &row, data, sizeof(data), &result) == 0 ? result : nullptr;
}

int groups(const char* name, gid_t primary, gid_t* out, int* count) {
  FILE* input = accounts("group");
  if (!input) return denied();
  std::set<gid_t> values;
  group row{}, *found = nullptr;
  char buffer[4096];
  int rc;
  while ((rc = fgetgrent_r(input, &row, buffer, sizeof(buffer), &found)) == 0 && found) {
    if (row.gr_gid == primary) values.insert(primary);
    for (char** member = row.gr_mem; member && *member; ++member)
      if (!strcmp(name, *member)) values.insert(row.gr_gid);
  }
  if (fclose(input) || rc != ENOENT || !values.count(primary)) return denied();
  int capacity = *count;
  *count = static_cast<int>(values.size());
  if (*count > capacity) return -1;
  std::copy(values.begin(), values.end(), out);
  return *count;
}

bool prepareHost() {
  if (!contained() || trial.management) return false;
  Object* seed = nullptr;
  Object* container = nullptr;
  for (auto& item : trial.objects) {
    auto& obj = item.second;
    if (!obj.created && obj.uid == 997 && obj.path() == "/var/lib/gjc-first-install/host-state") seed = &obj;
    if (obj.created && obj.uid == 1000 && obj.path() == "/var/lib/gjc-remote") container = &obj;
  }
  struct stat st{};
  if (!seed || !container || !observed(seed->held, &st, true) ||
      !observed(container->held, &st, true) ||
      syscall(SYS_renameat2, seed->parent->held, "host-state", container->held, "host-state", 1)) return false;
  seed->parent = container;
  return observed(seed->held, &st, true) == seed && st.st_uid == 997 && (st.st_mode & 07777) == 0700;
}

int sync(int fd, bool barrier) {
  struct stat st{};
  if (trial.management || !contained() || !observed(fd, &st, true)) return denied();
  if (!barrier) return ReplaySync(fd);
  int rc = ReplaySyncfs(fd);
  const char* scenario = getenv("REPLAY_CASE");
  if (rc == 0 && scenario && !strcmp(scenario, "late-eio")) { errno = EIO; return -1; }
  if (rc == 0) ReplaySealed(fd);
  return rc;
}
}  // namespace replay

bool ReplayReady() {
  static const bool started = replay::start();
  replay::trial.ready = started;
  return replay::contained();
}

int ReplayOwner(int fd) {
  struct stat st{};
  return replay::contained() && replay::observed(fd, &st, true) ? static_cast<int>(st.st_uid) : -1;
}

bool ReplaySelectManagement() {
  if (!replay::contained() || replay::trial.management) return false;
  replay::trial.management = true;
  return true;
}

// Restrict interception to the disposable translation unit, after headers.
#define getuid() (replay::trial.ready && replay::realActor() ? uid_t(replay::trial.management ? 1000 : 0) : uid_t(-1))
#define geteuid() getuid()
#define getpwuid(...) replay::lookup(__VA_ARGS__)
#define getpwuid_r(...) replay::lookup(__VA_ARGS__)
#define getgrouplist(...) replay::groups(__VA_ARGS__)
#define open(...) replay::openRoot(__VA_ARGS__)
#define openat(...) replay::relative(__VA_ARGS__)
#define mkdirat(...) replay::make(__VA_ARGS__)
#define fstat(fd, st) (replay::observed(fd, st) ? 0 : -1)
#define fstatat(...) replay::named(__VA_ARGS__)
#define statx(...) replay::mountInfo(__VA_ARGS__)
#define fchown(...) replay::transition(__VA_ARGS__)
#define fchmod(fd, mode) (replay::mutableObject(fd) ? fchmod(fd, mode) : -1)
#define ftruncate(fd, len) (replay::mutableObject(fd) ? ftruncate(fd, len) : -1)
#define write(fd, data, len) (replay::mutableObject(fd) ? write(fd, data, len) : ssize_t(-1))
#define readlink(...) replay::link(__VA_ARGS__)
#define syscall(...) replay::call(__VA_ARGS__)
#define unlinkat(...) replay::removeName(__VA_ARGS__)
#define acl_get_fd(...) replay::accessAcl(__VA_ARGS__)
#define acl_set_fd(...) replay::setAcl(__VA_ARGS__)
#define acl_get_file(...) replay::defaults(__VA_ARGS__)
#define acl_delete_def_file(path) (replay::mutableObject(replay::descriptor(path)) ? acl_delete_def_file(path) : -1)
#define acl_to_text(...) replay::text(__VA_ARGS__)
#define fsync(fd) replay::sync(fd, false)
#define syncfs(fd) replay::sync(fd, true)
#define opendir(...) (replay::denied(), static_cast<DIR*>(nullptr))
#define readlinkat(...) replay::denied()
#define symlinkat(...) replay::denied()
#define fchownat(...) replay::denied()
#define linkat(...) replay::denied()
#define renameat(...) replay::denied()
