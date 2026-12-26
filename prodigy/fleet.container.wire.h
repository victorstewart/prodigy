#pragma once

// What a container learns of its fleet, and what a store tells Prodigy back.
//
// ContainerTopic::fleetClusters, Neuron -> Container, whole each time, to every
// container whose plan has a fleet section. Little-endian, packed, 44 + 4n
// bytes:
//   0   version           u8   1
//   1   localTag          u8   this container's cluster
//   2   historyPercent    u8   the most of its storage that writes waiting for
//                              another cluster may hold
//   3   count             u8   n
//   4   rosterGeneration  u64
//   12  retiredTags       32   one bit for each tag whose cluster left for good
//   44  n of { tag u8, state u8, reachable u8, replicates u8 }, ascending by
//       tag, with the container's own cluster among them. When that cluster
//       has been removed from the fleet, one last notice says so: localTag is
//       retired and absent, and no cluster replicates.
// `state` is ProdigyFleetClusterState. `reachable` is this cluster's own view
// of its link, a hint and never a vote. `replicates` is 1 for a cluster whose
// cousins this store exchanges writes with. A store keeps the writes that such
// a cluster has not confirmed, reachable or not, up to historyPercent, and
// drops them once the cluster is retired. It never waits for one.
//
// ContainerTopic::cousinProgress, Container -> Neuron, 20 bytes, from a store
// about one stream of its own shard group, at most once a second for each
// stream while it changes and every 30 seconds while it does not:
//   0   version           u8   1
//   1   fromTag           u8   exactly one of the two is the container's own
//   2   toTag             u8
//   3   state             u8   ProdigyCousinStreamState
//   4   bytesBehind       u64  only the sending side knows it; otherwise 0
//   12  oldestWaitingMs   u64  the same

#include <array>
#include <cstdint>
#include <cstring>

#include <prodigy/fleet.h>

struct ProdigyFleetContainerCluster {
  uint8_t tag = 0;
  ProdigyFleetClusterState state = ProdigyFleetClusterState::joining;
  bool reachable = false;
  bool replicates = false;
};

struct ProdigyFleetContainerNotice {
  static constexpr uint8_t version = 1;
  static constexpr uint32_t fixedBytes = 44;
  static constexpr uint32_t maximumBytes = fixedBytes + 4 * UINT8_MAX;

  uint8_t localTag = 0;
  uint8_t historyPercent = 0;
  uint64_t rosterGeneration = 0;
  std::array<uint8_t, 32> retiredTags = {};
  Vector<ProdigyFleetContainerCluster> clusters;

  bool retired(uint8_t tag) const
  {
    return (retiredTags[tag >> 3] & uint8_t(1u << (tag & 7))) != 0;
  }

  bool valid(void) const
  {
    if (localTag == 0 || rosterGeneration == 0 || historyPercent == 0 || historyPercent > 100 || clusters.size() > UINT8_MAX ||
        retired(0)) return false;
    const bool removed = retired(localTag);
    bool local = removed;
    uint8_t previous = 0;
    for (const ProdigyFleetContainerCluster& cluster : clusters)
    {
      if (cluster.tag <= previous || retired(cluster.tag) || !prodigyFleetClusterStateValid(cluster.state)) return false;
      if (removed && cluster.replicates) return false;
      if (cluster.tag == localTag)
      {
        if (cluster.replicates) return false;
        local = true;
      }
      previous = cluster.tag;
    }
    return local;
  }
};

namespace ProdigyFleetWireDetail {
static inline void put(uint8_t *at, uint64_t value)
{
  for (uint32_t index = 0; index < 8; ++index) at[index] = uint8_t(value >> (8 * index));
}

static inline uint64_t get(const uint8_t *at)
{
  uint64_t value = 0;
  for (uint32_t index = 0; index < 8; ++index) value |= uint64_t(at[index]) << (8 * index);
  return value;
}
} // namespace ProdigyFleetWireDetail

template <typename StringType>
static inline bool prodigyEncodeFleetContainerNotice(const ProdigyFleetContainerNotice& notice, StringType& output)
{
  output.clear();
  if (!notice.valid()) return false;
  uint8_t body[ProdigyFleetContainerNotice::maximumBytes] = {};
  body[0] = ProdigyFleetContainerNotice::version;
  body[1] = notice.localTag;
  body[2] = notice.historyPercent;
  body[3] = uint8_t(notice.clusters.size());
  ProdigyFleetWireDetail::put(body + 4, notice.rosterGeneration);
  std::memcpy(body + 12, notice.retiredTags.data(), notice.retiredTags.size());
  uint8_t *entry = body + ProdigyFleetContainerNotice::fixedBytes;
  for (const ProdigyFleetContainerCluster& cluster : notice.clusters)
  {
    entry[0] = cluster.tag;
    entry[1] = uint8_t(cluster.state);
    entry[2] = cluster.reachable ? 1 : 0;
    entry[3] = cluster.replicates ? 1 : 0;
    entry += 4;
  }
  output.append(body, uint64_t(entry - body));
  return true;
}

static inline bool prodigyDecodeFleetContainerNotice(const uint8_t *body, uint64_t size, ProdigyFleetContainerNotice& notice)
{
  notice = {};
  if (body == nullptr || size < ProdigyFleetContainerNotice::fixedBytes || body[0] != ProdigyFleetContainerNotice::version ||
      size != ProdigyFleetContainerNotice::fixedBytes + 4u * body[3]) return false;
  notice.localTag = body[1];
  notice.historyPercent = body[2];
  notice.rosterGeneration = ProdigyFleetWireDetail::get(body + 4);
  std::memcpy(notice.retiredTags.data(), body + 12, notice.retiredTags.size());
  const uint8_t *entry = body + ProdigyFleetContainerNotice::fixedBytes;
  bool wellFormed = true;
  for (uint32_t index = 0; index < body[3]; ++index, entry += 4)
  {
    wellFormed &= entry[2] <= 1 && entry[3] <= 1;
    notice.clusters.push_back({entry[0], ProdigyFleetClusterState(entry[1]), entry[2] == 1, entry[3] == 1});
  }
  if (wellFormed && notice.valid()) return true;
  notice = {};
  return false;
}

struct ProdigyCousinProgress {
  static constexpr uint8_t version = 1;
  static constexpr uint32_t bytes = 20;

  uint8_t fromTag = 0;
  uint8_t toTag = 0;
  ProdigyCousinStreamState state = ProdigyCousinStreamState::waiting;
  uint64_t bytesBehind = 0;
  uint64_t oldestWaitingMs = 0;

  bool valid(void) const
  {
    return fromTag != 0 && toTag != 0 && fromTag != toTag && state >= ProdigyCousinStreamState::waiting &&
           state <= ProdigyCousinStreamState::behind;
  }

  // The other cluster has everything this side has to give.
  bool caughtUp(void) const
  {
    return state == ProdigyCousinStreamState::streaming && bytesBehind == 0;
  }
};

template <typename StringType>
static inline bool prodigyEncodeCousinProgress(const ProdigyCousinProgress& progress, StringType& output)
{
  output.clear();
  if (!progress.valid()) return false;
  uint8_t body[ProdigyCousinProgress::bytes] = {ProdigyCousinProgress::version, progress.fromTag, progress.toTag, uint8_t(progress.state)};
  ProdigyFleetWireDetail::put(body + 4, progress.bytesBehind);
  ProdigyFleetWireDetail::put(body + 12, progress.oldestWaitingMs);
  output.append(body, sizeof(body));
  return true;
}

static inline bool prodigyDecodeCousinProgress(const uint8_t *body, uint64_t size, ProdigyCousinProgress& progress)
{
  progress = {};
  if (body == nullptr || size != ProdigyCousinProgress::bytes || body[0] != ProdigyCousinProgress::version) return false;
  progress.fromTag = body[1];
  progress.toTag = body[2];
  progress.state = ProdigyCousinStreamState(body[3]);
  progress.bytesBehind = ProdigyFleetWireDetail::get(body + 4);
  progress.oldestWaitingMs = ProdigyFleetWireDetail::get(body + 12);
  if (progress.valid()) return true;
  progress = {};
  return false;
}
