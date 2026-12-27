#pragma once

// Snapshot one immutable ordering per scheduling pass. Changing free pools
// affect fit, never the type's place in this order.
class ProdigyMachineTypeRanks {
  struct Rank {
    size_t preference = SIZE_MAX;
    uint64_t storagePerCore = UINT64_MAX;
    uint64_t imbalance = UINT64_MAX;
    bool operator<(const Rank& other) const
    {
      if (preference != other.preference) return preference < other.preference;
      if (storagePerCore != other.storagePerCore) return storagePerCore < other.storagePerCore;
      return imbalance < other.imbalance;
    }
  };
  bytell_hash_map<String, Rank> ranks;

  Rank rank(const Machine *machine) const
  {
    if (const auto found = ranks.find(machine->slug); found != ranks.end()) return found->second;
    return {};
  }

public:
  explicit ProdigyMachineTypeRanks(const ApplicationDeployment *deployment, const ApplicationConfig *target = nullptr);

  bool before(const Machine *a, const Machine *b) const
  {
    return !ranks.empty() && a && b && !a->slug.equals(b->slug) && rank(a) < rank(b);
  }
};
