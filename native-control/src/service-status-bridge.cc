// Private Linux W bridge, independent of the production addon and SDK.
// request(CHECK|INVOKE, requestId BigInt, Buffer) -> {requestId,payload,stop,canceled}
// finish(Buffer) -> {payload,protocolSettled:true}; accepts peer-owned DONE too.
// stop(Buffer) records/sends a first local STOP. evidence() is observation only.
// close() is a separate once-only attempt, also permitted after poisoning.
// No method executes commands, reaps processes, or claims native cleanup from ACK.
#ifndef __linux__
#error The private status bridge requires Linux
#endif
#ifndef NAPI_VERSION
#define NAPI_VERSION 8
#elif NAPI_VERSION != 8
#error The private status bridge is pinned to NAPI8
#endif
#include <node_api.h>
#include "service-status-wire.h"
#include <cerrno>
#include <climits>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <poll.h>
#include <set>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

namespace {
namespace wire = gjc_status_wire;
using wire::Bytes;
using wire::Require;
struct Failure : wire::Error {
  int number;
  Failure(const char* reason, int number) : wire::Error(reason), number(number) {}
};
void Napi(napi_status status) { Require(status == napi_ok, "NAPI"); }
void System(bool success, const char* reason) {
  if (!success) throw Failure(reason, errno);
}
// File descriptors are process-wide, including across Node worker environments.
// Never let two wrappers both close the same adopted descriptor. Do not retain
// the lock across any NAPI call: allocation may trigger another finalizer.
std::mutex ownership_mutex;
std::set<int> owned_descriptors;
void ReleaseDescriptor(int descriptor) {
  std::lock_guard<std::mutex> lock(ownership_mutex);
  owned_descriptors.erase(descriptor);
}
class DescriptorClaim {
 public:
  explicit DescriptorClaim(int descriptor) : descriptor_(descriptor) {
    std::lock_guard<std::mutex> lock(ownership_mutex);
    Require(owned_descriptors.insert(descriptor).second, "DESCRIPTOR_OWNED");
  }
  ~DescriptorClaim() { if (reserved_) ReleaseDescriptor(descriptor_); }
  void Transfer() noexcept { reserved_ = false; }
 private:
  int descriptor_;
  bool reserved_ = true;
};
struct Message {
  Bytes payload, stop;
  uint64_t request_id = 0;
  bool stop_present = false, canceled = false;
};
class Bridge {
 public:
  explicit Bridge(int descriptor, const wire::Nonce& nonce)
      : fd(descriptor), nonce(nonce), decoder(nonce) {}
  ~Bridge() {
    // Kernel reclamation is not explicit-close evidence. Never retry close,
    // including EINTR: on Linux the descriptor may already have been reused.
    if (fd >= 0) { const int owned = fd; fd = -1; ::close(owned); ReleaseDescriptor(owned); }
  }
  int fd;
  wire::Nonce nonce;
  wire::Decoder decoder;
  wire::Counter outgoing;
  bool stopped = false, received_stop = false, settled = false;
  bool close_attempted = false, explicitly_closed = false;
  int close_errno = 0;
  Bytes stop_bytes, received_stop_bytes;
  std::string failure;
  int failure_errno = 0;
  uint64_t last_id = 0, outstanding = 0;
  bool request_ready = false, result_ready = false, done_sent = false, peer_done = false;
  bool done_reserved = false;
  bool assembling = false, assembly_stop_present = false;
  wire::Type assembly_type = wire::CHECK;
  uint32_t assembly_total = 0, assembly_used = 0;
  Bytes assembly_bytes, assembly_stop;
  Message result, done;

  void Guard() const {
    if (!failure.empty()) throw Failure(failure.c_str(), failure_errno);
    Require(fd >= 0 && !close_attempted, "CLOSED");
    Require(!settled, "SETTLED");
  }
  void Poison(const wire::Error& error, int number = 0) {
    if (failure.empty()) { failure = error.what(); failure_errno = number; }
    settled = false;
  }
  void ObserveStop(const Bytes& bytes) {
    if (!stopped) { stopped = true; stop_bytes = bytes; }
  }
  void Receive(const wire::Header& header, const Bytes& payload) {
    Require(!settled, "SETTLED");
    if (header.type == wire::STOP) {
      Require(payload.size() <= wire::kMaximumStop, "STOP");
      Require(!received_stop, "DUPLICATE_STOP");
      received_stop = true;
      received_stop_bytes = payload;
      ObserveStop(payload);
      return;
    }
    if (header.type == wire::ACK) {
      Require(payload.empty() && done_sent && outstanding == 0 && !assembling, "ACK_ORDER");
      settled = true;
      return;
    }
    Require(header.type == wire::RESULT || header.type == wire::DONE, "REQUEST_ORDER");
    const auto chunk = wire::DecodeChunk(header.type, payload);
    if (header.type == wire::RESULT) {
      Require(!received_stop || (chunk.stop_present && chunk.stop == received_stop_bytes), "STOP_SNAPSHOT");
    }
    if (!assembling) {
      Require(chunk.offset == 0, "CHUNK");
      if (header.type == wire::RESULT) {
        Require(outstanding != 0 && header.request_id == outstanding &&
          (request_ready || chunk.canceled) && (!chunk.canceled || stopped), "CORRELATION");
      } else {
        Require(outstanding == 0 && !done_reserved && !peer_done, "DONE_ORDER");
      }
      assembling = true;
      assembly_type = header.type;
      assembly_total = chunk.total;
      assembly_used = 0;
      assembly_stop_present = false;
      assembly_stop.clear();
      assembly_bytes.resize(chunk.total);
    }
    Require(header.type == assembly_type && chunk.total == assembly_total &&
      chunk.offset == assembly_used, "CHUNK_ORDER");
    if (header.type == wire::RESULT) {
      Require(header.request_id == outstanding, "CHUNK_ORDER");
      Require(!assembly_stop_present || (chunk.stop_present && assembly_stop == chunk.stop), "STOP_SNAPSHOT");
      assembly_stop_present = chunk.stop_present;
      assembly_stop = chunk.stop;
      if (chunk.stop_present) ObserveStop(chunk.stop);
    }
    std::copy(payload.begin() + chunk.prefix, payload.end(), assembly_bytes.begin() + assembly_used);
    assembly_used += static_cast<uint32_t>(chunk.count);
    if (assembly_used != assembly_total) return;
    Message message;
    message.payload = std::move(assembly_bytes);
    message.stop = assembly_stop;
    message.stop_present = assembly_stop_present;
    message.canceled = chunk.canceled;
    message.request_id = header.request_id;
    assembling = false;
    if (header.type == wire::RESULT) {
      result = std::move(message);
      result_ready = true;
      outstanding = 0;  // Correlation only. No cleanup/close is implied.
    } else {
      done = std::move(message);
      peer_done = true;
    }
  }
  void ReadAvailable() {
    uint8_t bytes[8192];
    for (;;) {
      // End each read at a frame boundary, so even a partial extra header after
      // ACK is refused rather than silently accepted as successful settlement.
      const size_t capacity = std::min(sizeof(bytes), decoder.RequiredBytes());
      const ssize_t count = recv(fd, bytes, capacity, MSG_DONTWAIT);
      if (count > 0) {
        Require(!settled, "SETTLED");
        decoder.Push(bytes, static_cast<size_t>(count), [this](const wire::Header& h, const Bytes& p) {
          Receive(h, p);
        });
        continue;
      }
      if (count == 0) {
        decoder.End();
        Require(settled, "PREMATURE_EOF");
        return;
      }
      if (errno == EINTR) continue;
      if (errno == EAGAIN || errno == EWOULDBLOCK) return;
      throw Failure("IO_RECEIVE", errno);
    }
  }
  void Wait(bool writing) {
    pollfd item{fd, static_cast<short>(POLLIN | (writing ? POLLOUT : 0)), 0};
    int count;
    do { count = poll(&item, 1, -1); } while (count < 0 && errno == EINTR);
    System(count >= 0, "IO_POLL");
    Require(!(item.revents & POLLNVAL), "IO_DESCRIPTOR");
    // Always observe control input before resuming an active frame. An active
    // frame must still complete; STOP revokes only later request chunks.
    if (item.revents & (POLLIN | POLLHUP | POLLERR)) ReadAvailable();
  }
  void Send(wire::Type type, uint64_t id, const Bytes& payload, bool completes_request = false) {
    const Bytes frame = wire::Encode(type, id, payload, nonce, outgoing);
    size_t used = 0;
    while (used != frame.size()) {
      const ssize_t count = send(fd, frame.data() + used, frame.size() - used, MSG_NOSIGNAL | MSG_DONTWAIT);
      if (count > 0) {
        used += static_cast<size_t>(count);
        // Publish handoff before a coalesced RESULT can be decoded.
        if (used == frame.size() && completes_request) request_ready = true;
        continue;
      }
      if (count < 0 && errno == EINTR) continue;
      if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) { Wait(true); continue; }
      if (count == 0) throw wire::Error("IO_SEND_ZERO");
      throw Failure("IO_SEND", errno);
    }
  }
  Message Request(wire::Type type, uint64_t id, const Bytes& payload) {
    Guard();
    ReadAvailable();
    Require(!stopped && !peer_done && !assembling && outstanding == 0 && id > last_id, "REQUEST_ORDER");
    last_id = id;
    outstanding = id;
    request_ready = result_ready = false;
    size_t offset = 0;
    do {
      // Read STOP before starting each frame, but do not abandon a frame once
      // encoded or partially sent. The responder drains handed-off continuations.
      if (offset != 0) ReadAvailable();
      if (stopped) break;
      Bytes chunk = wire::RequestChunk(payload, offset);
      offset += chunk.size() - 8;
      Send(type, id, chunk, offset == payload.size());
    } while (offset != payload.size());
    while (!result_ready) Wait(false);
    return std::move(result);
  }
  Message Finish(const Bytes& payload) {
    Guard();
    ReadAvailable();
    Require(outstanding == 0 && (!assembling || assembly_type == wire::DONE), "DONE_ORDER");
    // A peer DONE may already be fragmented in flight; finish it before ACK.
    while (decoder.Pending() || assembling) Wait(false);
    if (peer_done) {
      Send(wire::ACK, 0, {});
      settled = true;
      return std::move(done);
    }
    Require(!done_reserved, "DONE_ORDER");
    // Reserve ownership before the first byte. A partial Send may poll and
    // receive a competing peer DONE; it is already forbidden at that point.
    // done_sent remains separate so an ACK before final handoff still fails.
    done_reserved = true;
    size_t offset = 0;
    do {
      Bytes chunk = wire::RequestChunk(payload, offset);
      offset += chunk.size() - 8;
      Send(wire::DONE, 0, chunk);
    } while (offset != payload.size());
    done_sent = true;
    while (!settled) Wait(false);
    Message message;
    message.payload = payload;
    return message;
  }
  void Stop(const Bytes& payload) {
    Guard();
    ReadAvailable();
    if (stopped) return;
    ObserveStop(payload);
    Send(wire::STOP, 0, payload);
  }
  void Close() {
    Require(!close_attempted, "CLOSE_ALREADY_ATTEMPTED");
    close_attempted = true;
    const int owned = fd;
    fd = -1;
    const int result = ::close(owned);
    const int observed_errno = result == 0 ? 0 : errno;
    ReleaseDescriptor(owned);
    if (result != 0) {
      close_errno = observed_errno;
      throw Failure("IO_CLOSE", close_errno);
    }
    explicitly_closed = true;
  }
};

napi_value Undefined(napi_env env) { napi_value value; Napi(napi_get_undefined(env, &value)); return value; }
void Set(napi_env env, napi_value object, const char* key, napi_value value) {
  Napi(napi_set_named_property(env, object, key, value));
}
napi_value Bool(napi_env env, bool value) { napi_value v; Napi(napi_get_boolean(env, value, &v)); return v; }
napi_value Big(napi_env env, uint64_t value) { napi_value v; Napi(napi_create_bigint_uint64(env, value, &v)); return v; }
napi_value Text(napi_env env, const char* value) {
  napi_value v; Napi(napi_create_string_utf8(env, value, NAPI_AUTO_LENGTH, &v)); return v;
}
napi_value Buffer(napi_env env, const Bytes& bytes) {
  napi_value value;
  Napi(napi_create_buffer_copy(env, bytes.size(), bytes.empty() ? nullptr : bytes.data(), nullptr, &value));
  return value;
}
napi_value Null(napi_env env) { napi_value v; Napi(napi_get_null(env, &v)); return v; }
Bytes Input(napi_env env, napi_value value, size_t maximum) {
  bool buffer = false;
  Napi(napi_is_buffer(env, value, &buffer));
  Require(buffer, "BYTES");
  napi_typedarray_type type;
  size_t elements, offset;
  void* data;
  napi_value backing;
  Napi(napi_get_typedarray_info(env, value, &type, &elements, &data, &backing, &offset));
  bool ordinary = false;
  Napi(napi_is_arraybuffer(env, backing, &ordinary));
  Require(ordinary && type == napi_uint8_array, "BYTES");
  size_t length;
  Napi(napi_get_buffer_info(env, value, &data, &length));
  Require(length <= maximum, "LENGTH");
  if (length == 0) return {};
  const auto* start = static_cast<const uint8_t*>(data);
  return Bytes(start, start + length);
}
uint64_t Id(napi_env env, napi_value value) {
  napi_valuetype type;
  Napi(napi_typeof(env, value, &type));
  Require(type == napi_bigint, "UINT64");
  uint64_t id; bool lossless;
  Napi(napi_get_value_bigint_uint64(env, value, &id, &lossless));
  Require(lossless && id != 0, "UINT64");
  return id;
}
double Number(napi_env env, napi_value value) {
  napi_valuetype type; Napi(napi_typeof(env, value, &type));
  Require(type == napi_number, "INVALID");
  double number; Napi(napi_get_value_double(env, value, &number));
  Require(std::isfinite(number) && std::floor(number) == number, "INVALID");
  return number;
}
napi_value Throw(napi_env env, const char* reason, int number = 0) noexcept {
  bool pending = false;
  napi_is_exception_pending(env, &pending);
  if (pending) return nullptr;
  char code[128];
  const int length = std::snprintf(code, sizeof(code), "SERVICE_STATUS_PROTOCOL_%s", reason);
  napi_value message, error;
  if (length < 0 || static_cast<size_t>(length) >= sizeof(code) ||
      napi_create_string_utf8(env, code, NAPI_AUTO_LENGTH, &message) != napi_ok ||
      napi_create_error(env, message, message, &error) != napi_ok) {
    napi_throw_error(env, "SERVICE_STATUS_PROTOCOL_NAPI", "SERVICE_STATUS_PROTOCOL_NAPI");
    return nullptr;
  }
  if (number != 0) {
    napi_value value;
    if (napi_create_int32(env, number, &value) != napi_ok ||
        napi_set_named_property(env, error, "errno", value) != napi_ok) {
      napi_throw_error(env, "SERVICE_STATUS_PROTOCOL_NAPI", "SERVICE_STATUS_PROTOCOL_NAPI");
      return nullptr;
    }
  }
  napi_throw(env, error);
  return nullptr;
}
constexpr napi_type_tag kBridgeTag{0x722f844bd0284571ULL, 0xb1df5807ded64803ULL};
struct Call {
  napi_value self;
  napi_value args[4]{};
  size_t count = 4;
  Bridge* bridge = nullptr;
  Call(napi_env env, napi_callback_info info, bool unwrap) {
    Napi(napi_get_cb_info(env, info, &count, args, &self, nullptr));
    if (unwrap) {
      bool tagged = false;
      Napi(napi_check_object_type_tag(env, self, &kBridgeTag, &tagged));
      Require(tagged, "RECEIVER");
      Napi(napi_unwrap(env, self, reinterpret_cast<void**>(&bridge)));
      Require(bridge != nullptr, "RECEIVER");
    }
  }
  void Arity(size_t expected) { Require(count == expected, "INVALID"); }
};
napi_value Event(napi_env env, const Message& message) {
  napi_value object; Napi(napi_create_object(env, &object));
  Set(env, object, "requestId", Big(env, message.request_id));
  Set(env, object, "payload", Buffer(env, message.payload));
  Set(env, object, "stop", message.stop_present ? Buffer(env, message.stop) : Null(env));
  Set(env, object, "canceled", Bool(env, message.canceled));
  return object;
}
// Catch every C++ exception at the ABI boundary; only wire/IO operations poison
// the endpoint. A malformed JS argument has not changed the wire state.
template <class Work> napi_value Boundary(napi_env env, Work work) {
  try { return work(); }
  catch (const Failure& e) { return Throw(env, e.what(), e.number); }
  catch (const wire::Error& e) { return Throw(env, e.what()); }
  catch (...) { return Throw(env, "INTERNAL"); }
}
template <class Work> auto Protocol(Bridge* bridge, Work work) -> decltype(work()) {
  try { return work(); }
  catch (const Failure& e) { bridge->Poison(e, e.number); throw; }
  catch (const wire::Error& e) { bridge->Poison(e); throw; }
  catch (...) { wire::Error e("INTERNAL"); bridge->Poison(e); throw; }
}
napi_value Request(napi_env env, napi_callback_info info) {
  return Boundary(env, [&] {
    Call call(env, info, true); call.Arity(3);
    const double type = Number(env, call.args[0]);
    Require(type == wire::CHECK || type == wire::INVOKE, "TYPE");
    const uint64_t id = Id(env, call.args[1]);
    const Bytes payload = Input(env, call.args[2], wire::kMaximumPayload);
    call.bridge->Guard();
    const Message result = Protocol(call.bridge, [&] {
      return call.bridge->Request(static_cast<wire::Type>(type), id, payload);
    });
    return Event(env, result);
  });
}
napi_value Finish(napi_env env, napi_callback_info info) {
  return Boundary(env, [&] {
    Call call(env, info, true); call.Arity(1);
    const Bytes payload = Input(env, call.args[0], wire::kMaximumPayload);
    call.bridge->Guard();
    Message message = Protocol(call.bridge, [&] { return call.bridge->Finish(payload); });
    napi_value value = Event(env, message);
    Set(env, value, "protocolSettled", Bool(env, true));
    return value;
  });
}
napi_value Stop(napi_env env, napi_callback_info info) {
  return Boundary(env, [&] {
    Call call(env, info, true); call.Arity(1);
    const Bytes payload = Input(env, call.args[0], wire::kMaximumStop);
    call.bridge->Guard();
    Protocol(call.bridge, [&] { call.bridge->Stop(payload); });
    return Undefined(env);
  });
}
napi_value Evidence(napi_env env, napi_callback_info info) {
  return Boundary(env, [&] {
    Call call(env, info, true); call.Arity(0);
    const Bridge& bridge = *call.bridge;
    napi_value value; Napi(napi_create_object(env, &value));
    Set(env, value, "state", Text(env, bridge.settled ? "SETTLED" :
      (!bridge.failure.empty() ? "POISONED" : (bridge.stopped || bridge.done_sent || bridge.peer_done ? "STOPPING" : "OPEN"))));
    Set(env, value, "protocolSettled", Bool(env, bridge.settled));
    Set(env, value, "outstandingRequestId", bridge.outstanding ? Big(env, bridge.outstanding) : Null(env));
    Set(env, value, "stop", bridge.stopped ? Buffer(env, bridge.stop_bytes) : Null(env));
    Set(env, value, "closeAttempted", Bool(env, bridge.close_attempted));
    Set(env, value, "explicitlyClosed", Bool(env, bridge.explicitly_closed));
    napi_value number; Napi(napi_create_int32(env, bridge.close_errno, &number));
    Set(env, value, "closeErrno", number);
    Set(env, value, "failure", bridge.failure.empty() ? Null(env) : Text(env, bridge.failure.c_str()));
    return value;
  });
}
napi_value Close(napi_env env, napi_callback_info info) {
  return Boundary(env, [&] {
    Call call(env, info, true); call.Arity(0);
    call.bridge->Close();
    return Evidence(env, info);
  });
}
void Finalize(napi_env, void* data, void*) { delete static_cast<Bridge*>(data); }
// This synchronous primitive is usable only AFTER the initial native seed is
// trusted, in isolated trusted bootstrap work, never on F's event loop. It does
// not authenticate a source fd or qualify a runtime. A future verifier must hash
// and authenticate the sealed snapshot BEFORE loading/executing those same bytes.
constexpr uint32_t kMaximumSealedBytes = 16 * 1024 * 1024;
// Linux ABI constants are explicit: old kernels must refuse, not silently use
// legacy executable memfds or mutable/path-based substitutes.
constexpr unsigned kSealedMemfdFlags = 0x01 | 0x02 | 0x10;  // CLOEXEC|ALLOW_SEALING|EXEC
// EXEC on an executable memfd also implies FUTURE_WRITE; require the exact set.
constexpr int kRequiredSeals = 0x08 | 0x04 | 0x02 | 0x01 | 0x20 | 0x10;  // WRITE|GROW|SHRINK|SEAL|EXEC|FUTURE_WRITE
constexpr napi_type_tag kSealedFileTag{0x1938e6991e454a97ULL, 0xb8805b0cdf615b63ULL};
class SealedFile {
 public:
  ~SealedFile() {
    // Finalization is fallback reclamation, never explicit-close evidence.
    if (fd >= 0) {
      const int owned = fd; fd = -1;
      ::close(owned);
      if (claimed) ReleaseDescriptor(owned);
    }
  }
  void Close() {
    if (close_attempted) return;
    close_attempted = true;
    const int owned = fd;
    fd = -1;  // Invalidate BEFORE close; even EINTR is terminal, never retry.
    const int result = ::close(owned);
    close_errno = result == 0 ? 0 : errno;
    explicitly_closed = result == 0;
    if (claimed) { ReleaseDescriptor(owned); claimed = false; }
  }
  int fd = -1;
  bool claimed = false, close_attempted = false, explicitly_closed = false;
  int close_errno = 0;
};
SealedFile* SealedReceiver(napi_env env, napi_value self) {
  bool tagged = false;
  Napi(napi_check_object_type_tag(env, self, &kSealedFileTag, &tagged));
  Require(tagged, "RECEIVER");
  SealedFile* snapshot = nullptr;
  Napi(napi_unwrap(env, self, reinterpret_cast<void**>(&snapshot)));
  Require(snapshot != nullptr, "RECEIVER");
  return snapshot;
}
napi_value SealedDescriptor(napi_env env, napi_callback_info info) {
  return Boundary(env, [&] {
    Call call(env, info, false); call.Arity(0);
    const SealedFile* snapshot = SealedReceiver(env, call.self);
    Require(snapshot->fd >= 0 && !snapshot->close_attempted, "CLOSED");
    napi_value value; Napi(napi_create_int32(env, snapshot->fd, &value));
    return value;
  });
}
napi_value SealedClose(napi_env env, napi_callback_info info) {
  return Boundary(env, [&] {
    Call call(env, info, false); call.Arity(0);
    SealedFile* snapshot = SealedReceiver(env, call.self);
    snapshot->Close();
    napi_value value; Napi(napi_create_object(env, &value));
    Set(env, value, "explicitlyClosed", Bool(env, snapshot->explicitly_closed));
    napi_value number; Napi(napi_create_int32(env, snapshot->close_errno, &number));
    Set(env, value, "closeErrno", number);
    return value;
  });
}
void FinalizeSealed(napi_env, void* data, void*) { delete static_cast<SealedFile*>(data); }
bool SameSource(const struct stat& first, const struct stat& next) {
  // atime is deliberately excluded: our own pread can update it. Metadata is
  // only an instability check, NOT an authenticity or atomic-source guarantee.
  return first.st_dev == next.st_dev && first.st_ino == next.st_ino &&
    first.st_mode == next.st_mode && first.st_nlink == next.st_nlink &&
    first.st_uid == next.st_uid && first.st_gid == next.st_gid &&
    first.st_rdev == next.st_rdev && first.st_size == next.st_size &&
    first.st_mtim.tv_sec == next.st_mtim.tv_sec && first.st_mtim.tv_nsec == next.st_mtim.tv_nsec &&
    first.st_ctim.tv_sec == next.st_ctim.tv_sec && first.st_ctim.tv_nsec == next.st_ctim.tv_nsec;
}
napi_value CreateSealedFile(napi_env env, napi_callback_info info) {
  return Boundary(env, [&] {
    Call call(env, info, false);
    Require(call.count == 2 || call.count == 3, "INVALID");
    mode_t mode = 0500;  // The exact two-argument form remains W/module-only.
    if (call.count == 3) {
      napi_valuetype type;
      Napi(napi_typeof(env, call.args[2], &type));
      Require(type == napi_string, "INVALID");
      constexpr char profile[] = "command-host";
      size_t length = 0;
      Napi(napi_get_value_string_utf8(env, call.args[2], nullptr, 0, &length));
      Require(length == sizeof(profile) - 1, "INVALID");
      char selected[sizeof(profile)]{};
      size_t copied = 0;
      Napi(napi_get_value_string_utf8(env, call.args[2], selected, sizeof(selected), &copied));
      Require(copied == sizeof(profile) - 1 && std::memcmp(selected, profile, sizeof(profile)) == 0, "INVALID");
      mode = 0511;  // H's profile permits execution after its fixed credential drop.
    }
    const double source_number = Number(env, call.args[0]);
    const double maximum = Number(env, call.args[1]);
    Require(source_number >= 0 && source_number <= INT_MAX, "DESCRIPTOR");
    Require(maximum >= 1 && maximum <= kMaximumSealedBytes, "LENGTH");
    const int source = static_cast<int>(source_number);
    // Borrowed source: never close, seek, chmod, claim, or change its fd flags.
    const int flags = fcntl(source, F_GETFL);
    System(flags >= 0, "IO_SOURCE");
    Require((flags & O_ACCMODE) != O_WRONLY && (flags & O_PATH) == 0, "SOURCE_READABLE");
    struct stat before{};
    System(fstat(source, &before) == 0, "IO_SOURCE");
    Require(S_ISREG(before.st_mode), "SOURCE_TYPE");
    Require(before.st_size > 0 && before.st_size <= static_cast<off_t>(maximum), "LENGTH");
    const off_t length = before.st_size;
    auto snapshot = std::make_unique<SealedFile>();
    snapshot->fd = static_cast<int>(syscall(SYS_memfd_create, "gjc-private-code", kSealedMemfdFlags));
    System(snapshot->fd >= 0, "IO_MEMFD");
    DescriptorClaim ownership(snapshot->fd);
    snapshot->claimed = true;
    ownership.Transfer();
    uint8_t bytes[65536];
    off_t offset = 0;
    while (offset < length) {
      const size_t wanted = static_cast<size_t>(std::min<off_t>(sizeof(bytes), length - offset));
      ssize_t count;
      do { count = pread(source, bytes, wanted, offset); } while (count < 0 && errno == EINTR);
      System(count >= 0, "IO_SOURCE_READ");
      Require(count > 0, "SOURCE_CHANGED");
      ssize_t used = 0;
      while (used < count) {
        ssize_t written;
        do { written = pwrite(snapshot->fd, bytes + used, static_cast<size_t>(count - used), offset + used); }
        while (written < 0 && errno == EINTR);
        System(written >= 0, "IO_SNAPSHOT_WRITE");
        Require(written > 0, "IO_SNAPSHOT_WRITE_ZERO");
        used += written;
      }
      offset += count;
    }
    ssize_t extra;
    do { extra = pread(source, bytes, 1, length); } while (extra < 0 && errno == EINTR);
    System(extra >= 0, "IO_SOURCE_READ");
    Require(extra == 0, "SOURCE_CHANGED");
    struct stat after{};
    System(fstat(source, &after) == 0, "IO_SOURCE");
    Require(SameSource(before, after), "SOURCE_CHANGED");
    System(fchmod(snapshot->fd, mode) == 0, "IO_SNAPSHOT_MODE");
    System(fcntl(snapshot->fd, F_ADD_SEALS, kRequiredSeals) == 0, "IO_SNAPSHOT_SEAL");
    const int seals = fcntl(snapshot->fd, F_GET_SEALS);
    System(seals >= 0, "IO_SNAPSHOT_SEALS");
    Require(seals == kRequiredSeals, "SNAPSHOT_SEALS");
    struct stat measured{};
    System(fstat(snapshot->fd, &measured) == 0, "IO_SNAPSHOT");
    Require(measured.st_size == length && measured.st_mode == (S_IFREG | mode), "SNAPSHOT_CHANGED");
    System(fstat(source, &after) == 0, "IO_SOURCE");
    Require(SameSource(before, after), "SOURCE_CHANGED");
    napi_value object, byte_length, measured_seals;
    Napi(napi_create_object(env, &object));
    Napi(napi_create_uint32(env, static_cast<uint32_t>(length), &byte_length));
    Napi(napi_create_int32(env, seals, &measured_seals));
    // Read-only measurements describe THIS sealed object, not source-fd trust.
    const napi_property_descriptor properties[] = {
      {"byteLength", nullptr, nullptr, nullptr, nullptr, byte_length, napi_default, nullptr},
      {"seals", nullptr, nullptr, nullptr, nullptr, measured_seals, napi_default, nullptr},
      {"descriptor", nullptr, SealedDescriptor, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"close", nullptr, SealedClose, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    Napi(napi_define_properties(env, object, sizeof(properties) / sizeof(properties[0]), properties));
    Napi(napi_type_tag_object(env, object, &kSealedFileTag));
    Napi(napi_wrap(env, object, snapshot.get(), FinalizeSealed, nullptr, nullptr));
    snapshot.release();  // No fallible operation after ownership passes to NAPI.
    return object;
  });
}
napi_value Create(napi_env env, napi_callback_info info) {
  return Boundary(env, [&] {
    Call call(env, info, false); call.Arity(2);
    const double number = Number(env, call.args[0]);
    Require(number >= 3 && number <= INT_MAX, "DESCRIPTOR");
    const int fd = static_cast<int>(number);
    const Bytes bytes = Input(env, call.args[1], 16);
    Require(bytes.size() == 16, "NONCE");
    wire::Nonce nonce; std::copy(bytes.begin(), bytes.end(), nonce.begin());
    DescriptorClaim ownership(fd);
    int type = 0; socklen_t size = sizeof(type);
    System(getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) == 0, "IO_SOCKET");
    Require(type == SOCK_STREAM, "SOCKET_TYPE");
    sockaddr_un address{}; size = sizeof(address);
    System(getsockname(fd, reinterpret_cast<sockaddr*>(&address), &size) == 0, "IO_SOCKET");
    Require(address.sun_family == AF_UNIX, "SOCKET_FAMILY");
    size = sizeof(address);
    System(getpeername(fd, reinterpret_cast<sockaddr*>(&address), &size) == 0, "IO_SOCKET");
    Require(address.sun_family == AF_UNIX, "SOCKET_FAMILY");
    const int flags = fcntl(fd, F_GETFD);
    System(flags >= 0, "IO_CLOEXEC");
    System(fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0, "IO_CLOEXEC");
    // Failure leaves the descriptor caller-owned (possibly with CLOEXEC set).
    // Allocate/wrap first, then transfer it with no remaining fallible operation.
    auto bridge = std::make_unique<Bridge>(-1, nonce);
    napi_value object; Napi(napi_create_object(env, &object));
    const napi_property_descriptor methods[] = {
      {"request", nullptr, Request, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"finish", nullptr, Finish, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"stop", nullptr, Stop, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"evidence", nullptr, Evidence, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"close", nullptr, Close, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    Napi(napi_define_properties(env, object, sizeof(methods) / sizeof(methods[0]), methods));
    Napi(napi_type_tag_object(env, object, &kBridgeTag));
    Napi(napi_wrap(env, object, bridge.get(), Finalize, nullptr, nullptr));
    bridge->fd = fd;
    ownership.Transfer();
    bridge.release();
    return object;
  });
}
napi_value Clock(napi_env env, napi_callback_info info) {
  return Boundary(env, [&] {
    Call call(env, info, false); call.Arity(0);
    timespec value{};
    System(clock_gettime(CLOCK_MONOTONIC, &value) == 0, "IO_CLOCK");
    Require(value.tv_sec >= 0 && value.tv_nsec >= 0 && value.tv_nsec < 1000000000, "CLOCK_RANGE");
    const uint64_t seconds = static_cast<uint64_t>(value.tv_sec);
    Require(seconds <= (UINT64_MAX - static_cast<uint64_t>(value.tv_nsec)) / 1000000000ULL, "CLOCK_RANGE");
    return Big(env, seconds * 1000000000ULL + static_cast<uint64_t>(value.tv_nsec));
  });
}
napi_value Init(napi_env env, napi_value exports) {
  return Boundary(env, [&] {
    const napi_property_descriptor functions[] = {
      {"monotonicNs", nullptr, Clock, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"createBridge", nullptr, Create, nullptr, nullptr, nullptr, napi_default, nullptr},
      {"createSealedFile", nullptr, CreateSealedFile, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    Napi(napi_define_properties(env, exports, sizeof(functions) / sizeof(functions[0]), functions));
    return exports;
  });
}
}  // namespace
NAPI_MODULE(service_status_bridge, Init)
