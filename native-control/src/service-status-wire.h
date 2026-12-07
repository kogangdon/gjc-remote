#ifndef GJC_SERVICE_STATUS_WIRE_H
#define GJC_SERVICE_STATUS_WIRE_H

// Private v1 codec shared by W and a future native H. No JS/libuv dependency.
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <vector>

namespace gjc_status_wire {
constexpr size_t kHeaderBytes = 40;
constexpr size_t kMaximumPayload = 256 * 1024;
constexpr size_t kMaximumChunk = 64 * 1024;
constexpr size_t kMaximumStop = 1024;
using Bytes = std::vector<uint8_t>;
using Nonce = std::array<uint8_t, 16>;
enum Type : uint8_t { CHECK = 1, INVOKE = 2, STOP = 3, RESULT = 4, DONE = 5, ACK = 6 };
struct Error : std::runtime_error {
  explicit Error(const char* reason) : std::runtime_error(reason) {}
};
inline void Require(bool condition, const char* reason) {
  if (!condition) throw Error(reason);
}
inline uint32_t Read32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}
inline uint64_t Read64(const uint8_t* p) {
  return (uint64_t(Read32(p)) << 32) | Read32(p + 4);
}
inline void Write32(uint8_t* p, uint32_t n) {
  for (int i = 3; i >= 0; --i) { p[i] = uint8_t(n); n >>= 8; }
}
inline void Write64(uint8_t* p, uint64_t n) {
  for (int i = 7; i >= 0; --i) { p[i] = uint8_t(n); n >>= 8; }
}
struct Counter {
  uint64_t next = 1;
  bool exhausted = false;
  uint64_t Take() {
    Require(!exhausted, "SEQUENCE_EXHAUSTED");
    const uint64_t value = next;
    if (next == std::numeric_limits<uint64_t>::max()) exhausted = true;
    else ++next;
    return value;
  }
};
struct Header {
  uint32_t length;
  Type type;
  uint64_t sequence;
  uint64_t request_id;
};
inline Header DecodeHeader(const uint8_t* p, const Nonce& nonce, const Counter& counter) {
  Require(!counter.exhausted, "SEQUENCE_EXHAUSTED");
  const uint32_t length = Read32(p);
  Require(length <= kMaximumPayload, "LENGTH");
  Require(p[4] == 1, "VERSION");
  Require(p[5] >= CHECK && p[5] <= ACK, "TYPE");
  Require(p[6] == 0 && p[7] == 0, "FLAGS");
  Require(std::equal(nonce.begin(), nonce.end(), p + 8), "NONCE");
  const uint64_t sequence = Read64(p + 24), id = Read64(p + 32);
  Require(sequence != 0, "UINT64");
  Require(sequence == counter.next, "SEQUENCE");
  const Type type = static_cast<Type>(p[5]);
  const bool correlated = type == CHECK || type == INVOKE || type == RESULT;
  Require(correlated == (id != 0), "REQUEST_ID");
  return {length, type, sequence, id};
}
inline Bytes Encode(Type type, uint64_t id, const Bytes& payload, const Nonce& nonce, Counter& counter) {
  Require(payload.size() <= kMaximumPayload, "LENGTH");
  Require(type >= CHECK && type <= ACK, "TYPE");
  Require((type == CHECK || type == INVOKE || type == RESULT) == (id != 0), "REQUEST_ID");
  Bytes bytes(kHeaderBytes + payload.size());
  Write32(bytes.data(), static_cast<uint32_t>(payload.size()));
  bytes[4] = 1;
  bytes[5] = type;
  std::copy(nonce.begin(), nonce.end(), bytes.begin() + 8);
  Write64(bytes.data() + 24, counter.Take());
  Write64(bytes.data() + 32, id);
  std::copy(payload.begin(), payload.end(), bytes.begin() + kHeaderBytes);
  return bytes;
}
struct Chunk {
  uint32_t total;
  uint32_t offset;
  size_t prefix;
  size_t count;
  bool stop_present = false;
  bool canceled = false;
  Bytes stop;
};
inline Chunk DecodeChunk(Type type, const Bytes& bytes) {
  Require(type == CHECK || type == INVOKE || type == RESULT || type == DONE, "TYPE");
  Require(bytes.size() <= kMaximumChunk && bytes.size() >= (type == RESULT ? 13u : 8u), "CHUNK");
  Chunk chunk{Read32(bytes.data()), Read32(bytes.data() + 4), 8, 0, false, false, {}};
  Require(chunk.total <= kMaximumPayload && chunk.offset <= chunk.total, "CHUNK");
  if (type == RESULT) {
    const uint8_t status = bytes[8];
    const uint32_t length = Read32(bytes.data() + 9);
    chunk.stop_present = (status & 1) != 0;
    chunk.canceled = (status & 2) != 0;
    Require(status <= 3 && (chunk.stop_present || length == 0) &&
      (!chunk.canceled || chunk.stop_present) && length <= kMaximumStop &&
      13u + length <= bytes.size(), "STOP_SNAPSHOT");
    chunk.prefix = 13u + length;
    if (chunk.stop_present) chunk.stop.assign(bytes.begin() + 13, bytes.begin() + chunk.prefix);
    Require(!chunk.canceled || (chunk.total == 0 && chunk.offset == 0 && bytes.size() == chunk.prefix),
      "CANCELLATION");
  }
  chunk.count = bytes.size() - chunk.prefix;
  Require(chunk.count <= chunk.total - chunk.offset &&
    (chunk.count != 0 || (chunk.total == 0 && chunk.offset == 0)), "CHUNK");
  return chunk;
}
inline Bytes RequestChunk(const Bytes& bytes, size_t offset) {
  Require(bytes.size() <= kMaximumPayload && offset <= bytes.size(), "CHUNK");
  const size_t count = std::min(kMaximumChunk - 8, bytes.size() - offset);
  Bytes payload(8 + count);
  Write32(payload.data(), static_cast<uint32_t>(bytes.size()));
  Write32(payload.data() + 4, static_cast<uint32_t>(offset));
  std::copy(bytes.begin() + offset, bytes.begin() + offset + count, payload.begin() + 8);
  return payload;
}
// Incremental, one bounded body, callback before the next header. Poisoning and
// endpoint settlement belong to the caller. EOF never means protocol settlement.
class Decoder {
 public:
  explicit Decoder(const Nonce& nonce) : nonce_(nonce) {}
  template <class Consume> void Push(const uint8_t* bytes, size_t length, Consume consume) {
    while (length != 0) {
      if (!body_active_) {
        Require(!sequence_.exhausted, "SEQUENCE_EXHAUSTED");
        const size_t count = std::min(kHeaderBytes - header_used_, length);
        std::copy(bytes, bytes + count, header_bytes_.begin() + header_used_);
        header_used_ += count; bytes += count; length -= count;
        if (header_used_ != kHeaderBytes) continue;
        header_ = DecodeHeader(header_bytes_.data(), nonce_, sequence_);
        body_.resize(header_.length);
        body_active_ = true;
      }
      const size_t count = std::min(body_.size() - body_used_, length);
      std::copy(bytes, bytes + count, body_.begin() + body_used_);
      body_used_ += count; bytes += count; length -= count;
      if (body_used_ != body_.size()) continue;
      sequence_.Take();
      header_used_ = body_used_ = 0;
      body_active_ = false;
      consume(header_, body_);
      body_.clear();
    }
  }
  bool Pending() const { return header_used_ != 0 || body_active_; }
  size_t RequiredBytes() const {
    return body_active_ ? body_.size() - body_used_ : kHeaderBytes - header_used_;
  }
  void End() const { Require(header_used_ == 0 && !body_active_, "PARTIAL_EOF"); }
 private:
  Nonce nonce_;
  Counter sequence_;
  std::array<uint8_t, kHeaderBytes> header_bytes_{};
  Header header_{};
  size_t header_used_ = 0, body_used_ = 0;
  bool body_active_ = false;
  Bytes body_;
};
}  // namespace gjc_status_wire
#endif
