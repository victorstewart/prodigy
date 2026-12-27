#pragma once

// Which clusters of the fleet a deployment runs in, and whether its shard
// groups replicate between them. Included by prodigy/types.h; a plan without
// a "fleet" section keeps the default and its established bytes, and stays in
// the one cluster it was submitted to.

enum class DeploymentFleetScope : uint8_t {
  cluster = 0, // only the cluster it was submitted to
  every = 1,   // every cluster of the fleet, including ones added later
  named = 2,   // exactly `tags`
  count = 3    // `count` clusters, which Mothership chose and keeps: `tags`
};

class DeploymentFleet {
public:

  static constexpr uint8_t defaultHistoryPercent = 25;
  static constexpr uint8_t maximumHistoryPercent = 75;

  DeploymentFleetScope scope = DeploymentFleetScope::cluster;
  // Shard groups with the same number pair as cousins across the clusters of
  // the scope. False for an application that runs in several clusters and
  // coordinates itself, or not at all.
  bool replicate = false;
  // The most of a store's storage that writes waiting for another cluster may
  // hold. Past it, the cluster that fell behind takes a fresh copy.
  uint8_t historyPercent = defaultHistoryPercent;
  // Datacenter tags, ascending. Mothership resolves names to tags before it
  // submits the plan. Empty for `cluster` and `every`.
  Vector<uint8_t> tags;

  bool operator==(const DeploymentFleet& other) const
  {
    return scope == other.scope && replicate == other.replicate && historyPercent == other.historyPercent &&
           tags.size() == other.tags.size() && std::equal(tags.begin(), tags.end(), other.tags.begin());
  }

  bool absent(void) const
  {
    return *this == DeploymentFleet {};
  }

  bool valid(void) const
  {
    if (historyPercent == 0 || historyPercent > maximumHistoryPercent) return false;
    if (scope == DeploymentFleetScope::cluster) return absent();
    if (scope == DeploymentFleetScope::every) return tags.empty();
    if (scope != DeploymentFleetScope::named && scope != DeploymentFleetScope::count) return false;
    if (tags.empty() || tags.size() > UINT8_MAX || tags[0] == 0) return false;
    for (uint32_t index = 1; index < tags.size(); ++index)
      if (tags[index] <= tags[index - 1]) return false;
    return true;
  }

  // True when the plan also runs in cluster `tag`, seen from a cluster that
  // holds the plan.
  bool includes(uint8_t tag) const
  {
    if (tag == 0 || scope == DeploymentFleetScope::cluster) return false;
    return scope == DeploymentFleetScope::every || std::binary_search(tags.begin(), tags.end(), tag);
  }

  bool replicatesWith(uint8_t tag) const
  {
    return replicate && includes(tag);
  }
};

template <typename S>
static void serialize(S&& serializer, DeploymentFleet& fleet)
{
  serializer.value1b(fleet.scope);
  serializer.value1b(fleet.replicate);
  serializer.value1b(fleet.historyPercent);
  serializer.container1b(fleet.tags, UINT8_MAX);
}
