// Test translation unit only. Observe the actual held objects with real stat,
// before any logical owner translation. Count by identity, never by phase.
#include <cerrno>
#include <chrono>
#include <set>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include <cstdlib>
#include <cstdint>
#include <cstring>

namespace {
using ReplayId = std::pair<dev_t, ino_t>;
struct ReplayMetrics {
  ReplayId scratch{}, origin{};
  int original_fd = -1;
  std::set<ReplayId> descendants;
  uint64_t initial = 0, interior = 0, other = 0, regular = 0;
  uint64_t barrier = 0, seal = 0, barrier_ns = 0, interior_ns = 0;
  uint64_t start = 0, end = 0;
  ReplayId from{}, to{};
  unsigned sourceFlush = 0, destinationFlush = 0, renamed = 0;
  unsigned lostClose = 0;
  bool expect_parent = false;
} replayMetrics;

uint64_t ReplayTime() {
  using namespace std::chrono;
  return duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
}

bool ReplayImmediate() {
#ifdef REPLAY_CONTROL
  return true;
#else
  return false;
#endif
}

ReplayId ReplayDirectory(int fd) {
  struct stat st{};
  if (fstat(fd, &st) || st.st_uid != 1000 || !S_ISDIR(st.st_mode)) std::abort();
  return {st.st_dev, st.st_ino};
}

void ReplayScratch(int fd) {
  auto& m = replayMetrics;
  if (m.start) std::abort();
  m.start = ReplayTime();
  m.scratch = ReplayDirectory(fd);
}

void ReplayOrigin(int fd) {
  auto& m = replayMetrics;
  if (m.original_fd != -1) std::abort();
  m.original_fd = fd;
  m.origin = ReplayDirectory(fd);
}

void ReplayInterior(int fd) {
  replayMetrics.descendants.insert(ReplayDirectory(fd));
}

bool ReplayLoseClose(const char* scenario) {
  const char* requested = std::getenv("REPLAY_CASE");
  if (!replayMetrics.renamed || !requested || std::strcmp(requested, scenario) ||
      replayMetrics.lostClose) return false;
  ++replayMetrics.lostClose;
  return true;
}

int ReplaySync(int fd) {
  auto& m = replayMetrics;
  struct stat st{};
  if (fstat(fd, &st) || st.st_uid != 1000) std::abort();
  const ReplayId id{st.st_dev, st.st_ino};
  if (m.renamed && id == m.from) ++m.sourceFlush;
  if (m.renamed && id == m.to) ++m.destinationFlush;
  bool interior = false;
  if (S_ISREG(st.st_mode)) ++m.regular;
  else if (!S_ISDIR(st.st_mode)) std::abort();
  else if (m.expect_parent) {
    ++m.initial;
    m.expect_parent = false;
  } else if ((m.initial == 0 && id == m.scratch) || (m.initial == 2 && id == m.origin)) {
    ++m.initial;
    m.expect_parent = true;
  } else if (id == m.origin || m.descendants.count(id)) {
    ++m.interior;
    interior = true;
  } else ++m.other;
  const auto start = ReplayTime();
  const int result = ::fsync(fd);
  const int error = errno;
  if (interior) m.interior_ns += ReplayTime() - start;
  errno = error;
  return result;
}

int ReplaySyncfs(int fd) {
  auto& m = replayMetrics;
  if (++m.barrier != 1 || fd != m.original_fd || ReplayDirectory(fd) != m.origin) std::abort();
  const auto start = ReplayTime();
  const int result = ::syncfs(fd);
  const int error = errno;
  m.barrier_ns = ReplayTime() - start;
  errno = error;
  return result;
}

void ReplaySealed(int fd) {
  auto& m = replayMetrics;
  if (++m.seal != 1 || fd != m.original_fd || m.barrier != 1 || ReplayDirectory(fd) != m.origin) std::abort();
  m.end = ReplayTime();
}
}  // namespace
