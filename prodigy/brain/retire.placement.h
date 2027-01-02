#pragma once
#include <map>
#include <numeric>
#include <optional>
#include <string_view>
#include <tuple>
#include <vector>

// Borrow the scheduler's snapshot only for the duration of this synchronous call.
// Existing hosts have live free pools; prototypes have net deployable resources.
struct RetireMember {
  ApplicationDeployment *deployment;
  ApplicationConfig config;
  uint32_t shardGroup;
};

struct RetireType {
  Machine *prototype;
  uint32_t remaining; // after all charges, including servers awaiting deletion
  std::optional<uint64_t> price;
};

struct RetirePlacement {
  bool possible = false;
  // Every search ended at its limit: nothing is proven without a plan, and
  // with one a cheaper plan may exist.
  bool inconclusive = false;
  std::vector<uint32_t> rentals;
  std::optional<uint64_t> price;
  std::vector<size_t> blocked;
  std::vector<uint32_t> extraBudget;
};

// The search places members in this order. Small ones placed first would take
// the room that only few machines have for a store or a large member.
static inline void sortRetireMembersForPlacement(std::vector<RetireMember>& members)
{
  const auto size = [](const RetireMember& member) {
    return std::tuple(member.deployment->plan.isStateful, member.config.totalMemoryMB(),
                      applicationRequestedCPUMillis(member.config), member.config.totalStorageMB());
  };
  std::stable_sort(members.begin(), members.end(), [&](const auto& a, const auto& b) { return size(a) > size(b); });
}

static inline RetirePlacement calculateRetirePlacement(
    const std::vector<RetireMember>& members, const std::vector<Machine *>& existing,
    const std::vector<RetireType>& types)
{
  struct Host {
    Machine *machine;
    MachineResourcesDelta delta = {};
    Vector<uint32_t> gpus;
    std::vector<size_t> placed;
    explicit Host(Machine *m) : machine(m), gpus(m->availableGPUMemoryMBs)
    {
      std::sort(gpus.begin(), gpus.end());
    }
  };

  // Each rental starts a fresh host. Only an explicit rack joins it to other
  // hosts. A null rack identifies a separate fault domain for every instance.
  std::vector<Host> hosts;
  for (Machine *machine : existing) hosts.emplace_back(machine);
  using RackKey = std::tuple<Rack *, uint64_t, uint32_t>;
  std::map<RackKey, uint32_t> rackCounts;
  auto key = [](Machine *machine, const RetireMember& member) -> RackKey {
    const auto& plan = member.deployment->plan;
    if (plan.isStateful) return {machine->rack, plan.config.applicationID, member.shardGroup};
    return {machine->rack, plan.config.deploymentID(), 0};
  };
  auto fits = [&](const Host& host, const RetireMember& member, bool rental) {
    Machine *machine = host.machine;
    ApplicationDeployment *deployment = member.deployment;
    if (host.placed.size() >= machine->availableContainerSlotsForScheduling()) return false;
    const bool stateful = deployment->plan.isStateful;
    const auto placement = key(machine, member);
    uint32_t onMachine = 0;
    for (size_t index : host.placed)
      if (key(machine, members[index]) == placement) ++onMachine;
    Rack *rack = machine->rack;
    const auto it = rackCounts.find(placement);
    uint32_t onRack = rack ? (it == rackCounts.end() ? 0 : it->second) : onMachine;
    if (stateful)
    {
      if (onRack || (!rental && deployment->machineHostsLiveShardGroupMember(machine, member.shardGroup))) return false;
      for (auto *version = deployment; rack && version; version = version->previous)
        if (version->replicaCountForShardGroupOnRack(member.shardGroup, rack)) return false;
      for (auto *version = deployment->next; rack && version; version = version->next)
        if (version->replicaCountForShardGroupOnRack(member.shardGroup, rack)) return false;
    }
    else
    {
      const auto& limits = deployment->plan.stateless;
      const auto perHost = prodigyStaticPlacementMaximum(deployment->nTarget(), limits.maxPerMachineRatio);
      const auto perRack = prodigyStaticPlacementMaximum(deployment->nTarget(), limits.maxPerRackRatio);
      const uint32_t used = rental ? 0 : deployment->countPerMachine.getIf(machine);
      if (onMachine >= prodigyRemainingPlacementBudget(perHost, used) ||
          onRack >= prodigyRemainingPlacementBudget(perRack, rack ? deployment->countPerRack.getIf(rack) : used))
        return false;
    }

    // Provisioning claims bypass storagePoolFit until an inventory arrives.
    // The approved shape still has two separate bounds, each net of reserves.
    const auto& config = member.config;
    const auto& planned = host.delta.storageReserved;
    // The shape promises one fresh data volume only.
    if (rental && config.storageMB && planned.dataMB) return false;
    if (rental && (planned.artifactMB + config.filesystemMB > machine->storageCapacity.artifactMB ||
                   planned.dataMB + prodigyContainerStorageBackingMB(config.storageMB) > machine->storageCapacity.dataMB))
      return false;
    return ApplicationDeployment::nFitOnMachine(deployment, machine, 1, host.delta, &config, rental, false) != 0;
  };

  RetirePlacement result;
  result.rentals.resize(types.size());
  result.extraBudget.resize(types.size());
  // If quotes are incomplete, minimize machine count. Never value an
  // unquoted machine at zero, or publish a partial sum as a total.
  const bool priced = std::all_of(types.begin(), types.end(), [](const auto& type) { return type.price.has_value(); });
  using Score = std::pair<uint128_t, size_t>;
  struct Step {
    size_t next = 0;
    size_t host = 0;
    size_t rentedType = SIZE_MAX;
    MachineResourcesDelta previous = {};
    Vector<uint32_t> gpus;
    Score score = {};
  };
  std::vector<Step> path(members.size() + 1);
  std::vector<uint32_t> counts(types.size());
  size_t deepest = 0;
  size_t attempts = 0;
  // A member with no individual fit on any current host forces at least
  // one rental. Even the cheapest machine sets a valid lower bound.
  Score lower = {};
  if (!types.empty())
  {
    for (const auto& member : members)
    {
      bool found = false;
      for (const auto& host : hosts)
        if (fits(host, member, false)) { found = true; break; }
      if (found) continue;
      uint64_t minimum = priced ? UINT64_MAX : 1;
      if (priced)
        for (const auto& type : types)
          if (type.remaining) minimum = std::min(minimum, *type.price);
      lower = {minimum, 1};
      break;
    }
  }
  std::optional<Score> best;
  // Enumerate assignments, opening an identical rental only upon its first
  // use. Backtrack on the heap so a large deployment cannot exhaust the stack.
  // False if the limit ended it.
  const auto search = [&](const std::vector<size_t>& order, bool relaxed) {
    size_t depth = 0;
    // The first descent ends after at most one look at each host per member,
    // so it is not counted. In a large cluster it alone would reach the limit.
    bool descending = true;
    bool stopped = false;
    path[0] = {};
    while (true)
    {
      Step& step = path[depth];
      if (depth == members.size() && (!best || step.score < *best))
      {
        if (relaxed)
        {
          for (size_t i = 0; i < types.size(); ++i)
            if (counts[i] > types[i].remaining) result.extraBudget[i] = counts[i] - types[i].remaining;
          return true;
        }
        best = step.score;
        result.rentals = counts;
        if (step.score == lower) return true;
      }
      if (!stopped && depth < members.size() && (!best || step.score < *best) && step.next < hosts.size() + types.size())
      {
        if (!descending && !attempts--)
        {
          // The way back leaves the hosts as the next search needs them.
          stopped = true;
          continue;
        }
        const size_t choice = step.next++;
        const bool open = choice >= hosts.size();
        const size_t type = open ? order[choice - hosts.size()] : SIZE_MAX;
        Score score = step.score;
        if (open)
        {
          if (!relaxed && counts[type] >= types[type].remaining) continue;
          score.first += priced ? *types[type].price : 1;
          ++score.second;
          if (best && score >= *best) continue;
          hosts.emplace_back(types[type].prototype);
        }
        const size_t target = open ? hosts.size() - 1 : choice;
        Host& host = hosts[target];
        const auto& member = members[depth];
        Vector<uint32_t> assigned;
        auto available = host.gpus;
        if (!fits(host, member, target >= existing.size()) ||
            !prodigyAllocateWholeGPUSlots(available, nullptr, nullptr, applicationRequiredWholeGPUs(member.config),
                                         applicationRequiredGPUMemoryMB(member.config), assigned))
        {
          if (open) hosts.pop_back();
          continue;
        }
        step.host = target;
        step.rentedType = type;
        step.previous = host.delta;
        step.gpus = std::move(host.gpus);
        host.gpus = std::move(available);
        prodigyApplyPlannedMachineScalarDelta(host.delta, member.config, 1);
        host.placed.push_back(depth);
        if (host.machine->rack) ++rackCounts[key(host.machine, member)];
        if (open) ++counts[type];
        ++depth;
        deepest = std::max(deepest, depth);
        path[depth].next = 0;
        path[depth].score = score;
        continue;
      }
      if (!depth) return !stopped;
      descending = false;
      Step& undo = path[--depth];
      Host& host = hosts[undo.host];
      if (host.machine->rack) --rackCounts[key(host.machine, members[depth])];
      host.placed.pop_back();
      host.gpus = std::move(undo.gpus);
      host.delta = std::move(undo.previous);
      if (undo.rentedType != SIZE_MAX)
      {
        --counts[undo.rentedType];
        hosts.pop_back();
      }
    }
  };

  // A search that its limit ends finds a plan around the type that it tries
  // first. So each type leads one search, with the others from the largest
  // down, and the cheapest plan counts. The order in which the types were
  // approved decides nothing. The Brain does nothing else meanwhile, so the
  // searches after the first one share a limit.
  const auto size = [&](size_t index) {
    const Machine& machine = *types[index].prototype;
    return std::tuple(machine.memoryMB_available, machine.nLogicalCores_available, machine.storageMB_available,
                      std::string_view(reinterpret_cast<const char *>(machine.slug.data()), machine.slug.size()));
  };
  std::vector<size_t> largestFirst(types.size());
  std::iota(largestFirst.begin(), largestFirst.end(), 0);
  std::stable_sort(largestFirst.begin(), largestFirst.end(), [&](size_t a, size_t b) { return size(a) > size(b); });
  const size_t searches = std::max<size_t>(types.size(), 1);
  bool proven = false;
  for (size_t leading = 0; leading < searches && !proven; ++leading)
  {
    std::vector<size_t> order = largestFirst;
    if (leading) std::rotate(order.begin(), order.begin() + leading, order.begin() + leading + 1);
    attempts = leading ? std::min<size_t>(100000, 400000 / (searches - 1)) : 100000;
    proven = search(order, false);
  }
  result.inconclusive = !proven;
  if (best)
  {
    result.possible = true;
    uint128_t total = 0;
    for (size_t i = 0; i < types.size(); ++i)
    {
      if (!result.rentals[i]) continue;
      if (!types[i].price) return result;
      total += uint128_t(result.rentals[i]) * *types[i].price;
    }
    if (total <= UINT64_MAX) result.price = uint64_t(total);
    return result;
  }
  if (!proven) return result;

  // The first unsatisfiable prefix identifies a joint bottleneck. Also
  // report independent obstacles beyond it, even if DFS never got there.
  result.blocked.push_back(deepest);
  for (size_t i = deepest + 1; i < members.size(); ++i)
  {
    bool found = false;
    for (size_t j = 0; j < hosts.size() + types.size(); ++j)
    {
      if (!attempts--) return result;
      if (j < hosts.size()) found = fits(hosts[j], members[i], false);
      else
      {
        const auto& type = types[j - hosts.size()];
        found = type.remaining && fits(Host(type.prototype), members[i], true);
      }
      if (found) break;
    }
    if (!found) result.blocked.push_back(i);
  }
  // A relaxed search supplies a concrete budget remedy, never approval.
  (void)search(largestFirst, true);
  return result;
}
