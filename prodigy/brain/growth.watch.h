#pragma once

#include <prodigy/types.h>

// What one application's autoscaling has done lately, for its growth alerts.
// It observes sizes and rule readings and only ever names a condition: no
// reading here blocks, delays or undoes a scaling decision. The history is
// this master's own and starts again after a takeover; the alerts about a
// plan's maximums follow from current sizes and need none of it.
class ProdigyGrowthWatch {
public:

  enum class Target : uint8_t {
    copies,
    cores,
    memoryMB,
    storageMB,
    shardGroups,
    count
  };

  static constexpr size_t nTargets = size_t(Target::count);
  static constexpr int64_t doublingWindowMs = 60LL * 60LL * 1000LL;
  // Capacity steps a rule may take without its reading falling 5% before it
  // is worth a look.
  static constexpr uint32_t ineffectiveSteps = 3;

private:

  struct Sample {
    int64_t atMs = 0;
    uint32_t size = 0;
  };

  struct RuleStreak {
    bool started = false;
    double firstValue = 0;
    double lastValue = 0;
    uint64_t capacity = 0;
    uint32_t steps = 0;
  };

  Vector<Sample> samples[nTargets];
  uint32_t smallestStep[nTargets] = {};
  bool heldAtMaximum[nTargets] = {};
  Vector<RuleStreak> streaks;

public:

  static const char *name(Target target)
  {
    switch (target)
    {
      case Target::copies: return "copies";
      case Target::cores: return "cores per member";
      case Target::memoryMB: return "memory MB per member";
      case Target::storageMB: return "storage MB per member";
      case Target::shardGroups: return "shard groups";
      default: return "";
    }
  }

  static Target targetFor(ScalingDimension resource)
  {
    return resource == ScalingDimension::cpu ? Target::cores
        : resource == ScalingDimension::memory ? Target::memoryMB : Target::storageMB;
  }

  // One sample is kept from before the window: the size the window began with.
  // `notable` is the least growth worth reporting, so one copy becoming two
  // is not a doubling.
  void observeSize(Target target, int64_t nowMs, uint32_t size, uint32_t notable)
  {
    auto& history = samples[size_t(target)];
    smallestStep[size_t(target)] = notable;
    if (!history.empty() && history.back().atMs > nowMs) history.clear();
    if (history.empty() || history.back().size != size) history.push_back(Sample {nowMs, size});
    while (history.size() > 1 && history[1].atMs <= nowMs - doublingWindowMs) history.erase(history.begin());
  }

  // The smallest size within the window when the target has at least doubled
  // since, else zero.
  uint32_t doubledFrom(Target target) const
  {
    const auto& history = samples[size_t(target)];
    if (history.empty()) return 0;
    uint32_t smallest = UINT32_MAX;
    for (const Sample& sample : history) smallest = std::min(smallest, sample.size);
    const uint32_t size = history.back().size;
    return smallest > 0 && size - smallest >= smallestStep[size_t(target)] && size / 2 >= smallest ? smallest : 0;
  }

  // Growth a rule asked for and the plan's maximum refused. A later low
  // reading for the same target clears it.
  void holdAtMaximum(Target target, bool held)
  {
    heldAtMaximum[size_t(target)] = held;
  }

  bool held(Target target) const
  {
    return heldAtMaximum[size_t(target)];
  }

  // `capacity` is what the rule's target serves with right now. A step counts
  // once the capacity has grown since the rule last fired.
  void observeRule(size_t rule, bool fired, double value, uint64_t capacity)
  {
    while (streaks.size() <= rule) streaks.push_back(RuleStreak {});
    RuleStreak& streak = streaks[rule];
    if (!fired)
    {
      streak = {};
      return;
    }
    if (!streak.started || value < streak.firstValue * 0.95)
    {
      streak = RuleStreak {true, value, value, capacity, 0};
      return;
    }
    streak.lastValue = value;
    if (capacity > streak.capacity) streak.steps += 1;
    streak.capacity = capacity;
  }

  bool ineffective(size_t rule, double& firstValue, double& lastValue, uint32_t& steps) const
  {
    if (rule >= streaks.size() || streaks[rule].steps < ineffectiveSteps) return false;
    firstValue = streaks[rule].firstValue;
    lastValue = streaks[rule].lastValue;
    steps = streaks[rule].steps;
    return true;
  }
};
