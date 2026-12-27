#pragma once

// The store inside prodigy/dev/tests/fleet_probe_container.cpp: numbered writes
// on disk, and copies of them that follow every pairing. It needs nothing of
// Prodigy, so that prodigy_fleet_probe_unit.cpp can join many of them in one
// process.
//
// Each member numbers the writes it takes itself, 1, 2, 3 and so on, under an
// origin that it drew once for its storage. A copy holds the writes of an
// origin without a gap, so "origin and highest number" says all that it has.
// A member asks each peer it is paired to for what lies beyond that, and the
// peer goes on sending while new writes arrive. An interrupted copy therefore
// goes on where it stopped, from this peer or any other, and a write reaches a
// cluster through whichever cluster has it.

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

static inline uint64_t fleetProbeWallMs(void)
{
  return uint64_t(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

static inline int64_t fleetProbeNowMs(void)
{
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

static inline uint64_t fleetProbeMix(uint64_t value)
{
  value = (value ^ (value >> 30)) * 0xBF58476D1CE4E5B9ull;
  value = (value ^ (value >> 27)) * 0x94D049BB133111EBull;
  return value ^ (value >> 31);
}

// One write, the same on disk and between members.
struct FleetProbeRecord {
  uint64_t origin = 0;
  uint64_t number = 0;
  uint64_t id = 0; // the client's; the same id counts once for each cluster
  uint64_t writtenMs = 0;
  uint32_t cluster = 0; // where the client wrote it
  uint32_t check = 0;

  uint32_t expected(void) const
  {
    return uint32_t(fleetProbeMix(origin ^ fleetProbeMix(number ^ fleetProbeMix(id ^ fleetProbeMix(writtenMs ^ cluster)))));
  }
};
static_assert(sizeof(FleetProbeRecord) == 40);

struct FleetProbeTotal {
  uint64_t count = 0;  // different writes
  uint64_t digest = 0; // equal only for the same writes
};

using FleetProbeHave = std::map<uint64_t, uint64_t>; // origin, highest number

class FleetProbeStore {
public:

  static constexpr uint32_t maximumWrite = 100'000;

  // Reads the writes back and cuts off one that was not written whole. The
  // file begins with this member's origin.
  bool open(const std::string& path)
  {
    fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    if (::pread(fd, &origin, sizeof(origin), 0) != ssize_t(sizeof(origin)) || origin == 0)
    {
      std::random_device random;
      origin = (uint64_t(random()) << 32 | random()) | 1;
      if (::ftruncate(fd, 0) != 0 || ::pwrite(fd, &origin, sizeof(origin), 0) != ssize_t(sizeof(origin)) || ::fsync(fd) != 0) return false;
    }
    end = sizeof(origin);
    std::vector<FleetProbeRecord> block(4096);
    for (;;)
    {
      const ssize_t bytes = ::pread(fd, block.data(), block.size() * sizeof(FleetProbeRecord), off_t(end));
      if (bytes < 0) return false;
      const size_t whole = size_t(bytes) / sizeof(FleetProbeRecord);
      for (size_t index = 0; index < whole; ++index)
      {
        if (!fits(block[index])) return ::ftruncate(fd, off_t(end)) == 0;
        hold(block[index]);
        end += sizeof(FleetProbeRecord);
      }
      if (whole < block.size()) return ::ftruncate(fd, off_t(end)) == 0;
    }
  }

  ~FleetProbeStore()
  {
    if (fd >= 0) ::close(fd);
  }

  uint64_t identity(void) const { return origin; }

  // Takes `count` writes with the ids from `id` on. One that this cluster took
  // before, because the client asked twice, is not taken again. Returns the
  // number of the last own write, or 0 if the disk refused.
  uint64_t write(uint32_t cluster, uint64_t id, uint32_t count)
  {
    std::lock_guard lock(mutex);
    std::vector<FleetProbeRecord> added;
    uint64_t number = writes[origin].size();
    for (uint32_t index = 0; index < count; ++index)
    {
      if (ids[cluster].contains(id + index)) continue;
      FleetProbeRecord record = {origin, ++number, id + index, fleetProbeWallMs(), cluster, 0};
      record.check = record.expected();
      added.push_back(record);
    }
    return keep(added) ? std::max<uint64_t>(number, 1) : 0;
  }

  // Takes writes from a peer. False when it sent something that cannot be.
  bool accept(const std::vector<FleetProbeRecord>& records)
  {
    std::lock_guard lock(mutex);
    std::vector<FleetProbeRecord> added;
    FleetProbeHave next;
    for (const FleetProbeRecord& record : records)
    {
      if (record.check != record.expected() || record.number == 0 || record.origin == 0) return false;
      uint64_t& last = next.try_emplace(record.origin, writes[record.origin].size()).first->second;
      if (record.number <= last) continue; // another peer was faster
      if (record.number != last + 1) return false;
      last = record.number;
      added.push_back(record);
    }
    return keep(added);
  }

  FleetProbeHave have(void)
  {
    std::lock_guard lock(mutex);
    FleetProbeHave found;
    for (const auto& [from, records] : writes)
      if (!records.empty()) found[from] = records.size();
    return found;
  }

  // Up to `limit` writes beyond what a peer has.
  std::vector<FleetProbeRecord> beyond(const FleetProbeHave& peer, size_t limit)
  {
    std::lock_guard lock(mutex);
    std::vector<FleetProbeRecord> found;
    for (const auto& [from, records] : writes)
    {
      const auto known = peer.find(from);
      for (size_t index = known == peer.end() ? 0 : known->second; index < records.size() && found.size() < limit; ++index) found.push_back(records[index]);
    }
    return found;
  }

  // How many writes a peer lacks, and how long ago the oldest was written.
  void behind(const FleetProbeHave& peer, uint64_t& count, uint64_t& oldestMs)
  {
    count = oldestMs = 0;
    const uint64_t now = fleetProbeWallMs();
    std::lock_guard lock(mutex);
    for (const auto& [from, records] : writes)
    {
      const auto known = peer.find(from);
      const size_t has = known == peer.end() ? 0 : known->second;
      if (has >= records.size()) continue;
      count += records.size() - has;
      oldestMs = std::max<uint64_t>({oldestMs, now > records[has].writtenMs ? now - records[has].writtenMs : 0, 1});
    }
  }

  std::map<uint32_t, FleetProbeTotal> totals(void)
  {
    std::lock_guard lock(mutex);
    return total;
  }

  uint64_t version(void)
  {
    std::lock_guard lock(mutex);
    return changes;
  }

  void waitBeyond(uint64_t seen, uint32_t ms)
  {
    std::unique_lock lock(mutex);
    changed.wait_for(lock, std::chrono::milliseconds(ms), [&] { return changes != seen; });
  }

private:

  std::mutex mutex;
  std::condition_variable changed;
  int fd = -1;
  uint64_t end = 0;
  uint64_t origin = 0;
  uint64_t changes = 0;
  std::map<uint64_t, std::vector<FleetProbeRecord>> writes;
  std::map<uint32_t, std::unordered_set<uint64_t>> ids;
  std::map<uint32_t, FleetProbeTotal> total;

  bool fits(const FleetProbeRecord& record)
  {
    return record.check == record.expected() && record.origin != 0 && record.number == writes[record.origin].size() + 1;
  }

  void hold(const FleetProbeRecord& record)
  {
    writes[record.origin].push_back(record);
    if (!ids[record.cluster].insert(record.id).second) return;
    FleetProbeTotal& sum = total[record.cluster];
    ++sum.count;
    sum.digest ^= fleetProbeMix(record.id);
  }

  // On disk first: what a peer or a client is told of survives a crash.
  bool keep(const std::vector<FleetProbeRecord>& records)
  {
    if (records.empty()) return true;
    const size_t bytes = records.size() * sizeof(FleetProbeRecord);
    if (::pwrite(fd, records.data(), bytes, off_t(end)) != ssize_t(bytes) || ::fdatasync(fd) != 0)
    {
      (void)::ftruncate(fd, off_t(end));
      return false;
    }
    end += bytes;
    for (const FleetProbeRecord& record : records) hold(record);
    ++changes;
    changed.notify_all();
    return true;
  }
};

// Frames between two members: what a member has, and writes. Either one empty
// says that its sender is alive.
class FleetProbeWire {
public:

  enum class Kind : uint32_t { hello = 1, have = 2, records = 3 };

  struct Hello {
    uint64_t identity = 0;
    uint32_t group = 0;
    uint32_t cluster = 0;
  };

  static constexpr int64_t beatMs = 1'000;
  static constexpr int64_t silenceMs = 5'000;
  static constexpr size_t batch = 2'000;

  int fd = -1;
  Kind kind = Kind::hello;
  std::vector<uint8_t> body;

  explicit FleetProbeWire(int _fd) : fd(_fd)
  {
    const timeval limit = {.tv_sec = silenceMs / 1'000, .tv_usec = 0};
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
  }

  ~FleetProbeWire() { ::close(fd); }
  FleetProbeWire(const FleetProbeWire&) = delete;
  FleetProbeWire& operator=(const FleetProbeWire&) = delete;

  bool send(Kind what, const void *data, size_t bytes)
  {
    const uint32_t head[2] = {uint32_t(what), uint32_t(bytes)};
    std::vector<uint8_t> frame(sizeof(head) + bytes);
    std::memcpy(frame.data(), head, sizeof(head));
    if (bytes != 0) std::memcpy(frame.data() + sizeof(head), data, bytes);
    for (size_t sent = 0; sent < frame.size();)
    {
      const ssize_t put = ::send(fd, frame.data() + sent, frame.size() - sent, MSG_NOSIGNAL);
      if (put <= 0) return false;
      sent += size_t(put);
    }
    return true;
  }

  bool send(const FleetProbeHave& have)
  {
    std::vector<uint64_t> flat;
    for (const auto& [origin, number] : have) { flat.push_back(origin); flat.push_back(number); }
    return send(Kind::have, flat.data(), flat.size() * sizeof(uint64_t));
  }

  // 1 with a frame, 0 when none came in time, -1 when the connection is over.
  int receive(int waitMs)
  {
    pollfd ready = {.fd = fd, .events = POLLIN, .revents = 0};
    const int found = ::poll(&ready, 1, waitMs);
    if (found == 0) return 0;
    uint32_t head[2] = {};
    if (found < 0 || !take(head, sizeof(head)) || head[0] < 1 || head[0] > 3 || head[1] > batch * sizeof(FleetProbeRecord)) return -1;
    kind = Kind(head[0]);
    body.resize(head[1]);
    return take(body.data(), body.size()) ? 1 : -1;
  }

  template <typename Entry>
  bool read(std::vector<Entry>& entries) const
  {
    if (body.size() % sizeof(Entry) != 0) return false;
    entries.resize(body.size() / sizeof(Entry));
    if (!entries.empty()) std::memcpy(entries.data(), body.data(), body.size());
    return true;
  }

private:

  bool take(void *data, size_t bytes)
  {
    for (size_t had = 0; had < bytes;)
    {
      const ssize_t got = ::recv(fd, static_cast<uint8_t *>(data) + had, bytes - had, 0);
      if (got <= 0) return false;
      had += size_t(got);
    }
    return true;
  }
};

// One member: its store, the peers that copy from it and the peers it copies
// from. Every connection has a thread of its own.
class FleetProbeMember {
public:

  using Event = std::function<void(const char *direction, bool open, uint32_t cluster, uint32_t group)>;

  struct Stream { // to one other cluster
    uint64_t writesBehind = 0;
    uint64_t oldestWaitingMs = 0;
  };

  FleetProbeStore store;
  const uint32_t cluster;
  const uint32_t group;

  FleetProbeMember(uint32_t _cluster, uint32_t _group, Event _event) : cluster(_cluster), group(_group), event(std::move(_event)) {}

  // Gives a peer that connected what it lacks, until it goes. Blocks.
  void supply(int fd)
  {
    FleetProbeWire wire(fd);
    std::vector<FleetProbeWire::Hello> hello;
    if (wire.receive(int(FleetProbeWire::silenceMs)) != 1 || wire.kind != FleetProbeWire::Kind::hello || !wire.read(hello) || hello.size() != 1) return;
    const uint64_t stream = nextStream++;
    event("to", true, hello[0].cluster, hello[0].group);
    supply(wire, hello[0], stream);
    {
      std::lock_guard lock(mutex);
      copies.erase(stream);
    }
    event("to", false, hello[0].cluster, hello[0].group);
  }

  // Copies from a peer until `wanted` says no, and connects again when the
  // connection ends. Blocks.
  void copy(const std::function<int(void)>& dial, const std::function<bool(void)>& wanted, uint32_t otherCluster, uint32_t otherGroup)
  {
    while (wanted())
    {
      if (const int fd = dial(); fd >= 0)
      {
        FleetProbeWire wire(fd);
        const FleetProbeWire::Hello hello = {store.identity(), group, cluster};
        if (wire.send(FleetProbeWire::Kind::hello, &hello, sizeof(hello)) && wire.send(store.have()))
        {
          event("from", true, otherCluster, otherGroup);
          follow(wire, wanted);
          event("from", false, otherCluster, otherGroup);
        }
      }
      if (wanted()) std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
  }

  // How many members of this group here hold every own write up to `number`,
  // this one included; waits for a second one up to `waitMs`.
  uint32_t holders(uint64_t number, uint32_t waitMs)
  {
    const auto count = [&] {
      std::map<uint64_t, uint64_t> confirmed; // by member; one may have several connections
      for (const auto& [_, copy] : copies)
        if (const auto own = copy.have.find(store.identity()); copy.peer.cluster == cluster && copy.peer.group == group && own != copy.have.end())
          confirmed[copy.peer.identity] = std::max(confirmed[copy.peer.identity], own->second);
      return 1 + uint32_t(std::count_if(confirmed.begin(), confirmed.end(), [&](const auto& entry) { return entry.second >= number; }));
    };
    std::unique_lock lock(mutex);
    confirmation.wait_for(lock, std::chrono::milliseconds(waitMs), [&] { return count() > 1; });
    return count();
  }

  // The streams to the same group in other clusters, by cluster.
  std::map<uint32_t, Stream> streams(void)
  {
    std::map<uint32_t, FleetProbeHave> best;
    {
      std::lock_guard lock(mutex);
      for (const auto& [_, copy] : copies)
      {
        if (copy.peer.cluster == cluster || copy.peer.group != group) continue;
        FleetProbeHave& has = best[copy.peer.cluster];
        for (auto [origin, number] : copy.have) has[origin] = std::max(has[origin], number);
      }
    }
    std::map<uint32_t, Stream> found;
    for (const auto& [other, have] : best) store.behind(have, found[other].writesBehind, found[other].oldestWaitingMs);
    return found;
  }

private:

  struct Copy {
    FleetProbeWire::Hello peer;
    FleetProbeHave have;
  };

  Event event;
  std::mutex mutex;
  std::condition_variable confirmation;
  std::atomic<uint64_t> nextStream = 1;
  std::map<uint64_t, Copy> copies;

  void supply(FleetProbeWire& wire, const FleetProbeWire::Hello& peer, uint64_t stream)
  {
    using Kind = FleetProbeWire::Kind;
    FleetProbeHave sent; // or known to be there
    int64_t heardMs = fleetProbeNowMs(), sentMs = heardMs;
    for (bool started = false;;)
    {
      const uint64_t seen = store.version();
      for (int got = 1; got != 0;)
      {
        got = wire.receive(0);
        if (got < 0) return;
        if (got == 0) break;
        std::vector<std::array<uint64_t, 2>> have;
        if (wire.kind != Kind::have || !wire.read(have)) return;
        heardMs = fleetProbeNowMs();
        started = true;
        std::lock_guard lock(mutex);
        Copy& copy = copies[stream];
        copy.peer = peer;
        for (auto [origin, number] : have)
        {
          copy.have[origin] = number;
          uint64_t& last = sent[origin];
          last = std::max(last, number);
        }
        confirmation.notify_all();
      }
      const int64_t now = fleetProbeNowMs();
      if (now - heardMs > FleetProbeWire::silenceMs) return;
      std::vector<FleetProbeRecord> records;
      // During growth a group is paired with others too. It holds none of
      // their writes, because a client names the group it writes to.
      if (started && peer.group == group) records = store.beyond(sent, FleetProbeWire::batch);
      if (!records.empty() || now - sentMs >= FleetProbeWire::beatMs)
      {
        if (!wire.send(Kind::records, records.data(), records.size() * sizeof(FleetProbeRecord))) return;
        for (const FleetProbeRecord& record : records) sent[record.origin] = record.number;
        sentMs = now;
      }
      if (records.empty()) store.waitBeyond(seen, 20);
    }
  }

  void follow(FleetProbeWire& wire, const std::function<bool(void)>& wanted)
  {
    int64_t heardMs = fleetProbeNowMs(), saidMs = heardMs;
    while (wanted())
    {
      const int got = wire.receive(100);
      if (got < 0) return;
      const int64_t now = fleetProbeNowMs();
      std::vector<FleetProbeRecord> records;
      if (got == 1)
      {
        if (wire.kind != FleetProbeWire::Kind::records || !wire.read(records) || !store.accept(records)) return;
        heardMs = now;
      }
      else if (now - heardMs > FleetProbeWire::silenceMs) return;
      if (records.empty() && now - saidMs < FleetProbeWire::beatMs) continue;
      if (!wire.send(store.have())) return;
      saidMs = now;
    }
  }
};
