#pragma once

// What an operator device watches: open issues, live load and an
// application's own metrics (MothershipTopic::monitorCluster).
//
// Issues are kept by the master Brain. Once a device is enrolled they are part
// of the durable master authority state, so a new master still holds them.
// Load and application metrics live only in the master's memory, and are
// gathered only while someone keeps asking: a request answers at once from the
// latest sample and starts the next one when that is old. Nothing is sampled,
// sent or stored for them otherwise.

#include <prodigy/types.h>

// NeuronTopic::machineLoad, Neuron -> Brain: counters since boot, so the Brain
// turns two answers into rates and the Neuron keeps no state.
struct MachineLoadSample {
  static constexpr uint32_t maximumContainers = 16384;

  struct Container {
    uint128_t uuid = 0;
    uint64_t cpuUsec = 0;
    uint64_t memoryBytes = 0;
    bool offersMetrics = false;
  };

  int64_t monotonicMs = 0;
  uint64_t cpuBusyTicks = 0;
  uint64_t cpuTotalTicks = 0;
  uint64_t memoryTotalBytes = 0;
  uint64_t memoryAvailableBytes = 0;
  uint64_t storageTotalBytes = 0;
  uint64_t storageFreeBytes = 0;
  uint64_t receivedBytes = 0;
  uint64_t sentBytes = 0;
  Vector<Container> containers;
};

template <typename S>
static void serialize(S&& serializer, MachineLoadSample& sample)
{
  serializer.value8b(sample.monotonicMs);
  serializer.value8b(sample.cpuBusyTicks);
  serializer.value8b(sample.cpuTotalTicks);
  serializer.value8b(sample.memoryTotalBytes);
  serializer.value8b(sample.memoryAvailableBytes);
  serializer.value8b(sample.storageTotalBytes);
  serializer.value8b(sample.storageFreeBytes);
  serializer.value8b(sample.receivedBytes);
  serializer.value8b(sample.sentBytes);
  serializer.container(sample.containers, MachineLoadSample::maximumContainers, [](auto& nested, MachineLoadSample::Container& container) {
    nested.value16b(container.uuid);
    nested.value8b(container.cpuUsec);
    nested.value8b(container.memoryBytes);
    nested.value1b(container.offersMetrics);
  });
}

// What a device sees of one machine.
struct MachineLoad {
  struct Container {
    uint128_t uuid = 0;
    uint64_t deploymentID = 0;
    uint32_t cpuMillis = 0; // thousandths of a core in use
    uint64_t memoryBytes = 0;
    bool offersMetrics = false;
  };

  uint128_t machineUUID = 0;
  int64_t ageMs = 0;
  // The span the rates cover. 0 until a second sample arrives.
  uint32_t spanMs = 0;
  uint32_t cpuPermille = 0; // of the whole machine
  uint64_t memoryTotalBytes = 0;
  uint64_t memoryUsedBytes = 0;
  uint64_t storageTotalBytes = 0;
  uint64_t storageUsedBytes = 0;
  uint64_t receivedBytesPerSecond = 0;
  uint64_t sentBytesPerSecond = 0;
  Vector<Container> containers;
};

template <typename S>
static void serialize(S&& serializer, MachineLoad& load)
{
  serializer.value16b(load.machineUUID);
  serializer.value8b(load.ageMs);
  serializer.value4b(load.spanMs);
  serializer.value4b(load.cpuPermille);
  serializer.value8b(load.memoryTotalBytes);
  serializer.value8b(load.memoryUsedBytes);
  serializer.value8b(load.storageTotalBytes);
  serializer.value8b(load.storageUsedBytes);
  serializer.value8b(load.receivedBytesPerSecond);
  serializer.value8b(load.sentBytesPerSecond);
  serializer.container(load.containers, MachineLoadSample::maximumContainers, [](auto& nested, MachineLoad::Container& container) {
    nested.value16b(container.uuid);
    nested.value8b(container.deploymentID);
    nested.value4b(container.cpuMillis);
    nested.value8b(container.memoryBytes);
    nested.value1b(container.offersMetrics);
  });
}

// The rates between two samples of one machine. A counter that went back means
// a reboot or a restarted container; its rate is then unknown, not huge.
static inline void operatorMachineLoad(const MachineLoadSample *earlier, const MachineLoadSample& sample, MachineLoad& load)
{
  const auto advanced = [](uint64_t now, uint64_t before) { return now > before ? now - before : 0; };
  load.memoryTotalBytes = sample.memoryTotalBytes;
  load.memoryUsedBytes = advanced(sample.memoryTotalBytes, sample.memoryAvailableBytes);
  load.storageTotalBytes = sample.storageTotalBytes;
  load.storageUsedBytes = advanced(sample.storageTotalBytes, sample.storageFreeBytes);
  load.spanMs = 0;
  if (earlier != nullptr && sample.monotonicMs > earlier->monotonicMs)
    load.spanMs = uint32_t(std::min<int64_t>(sample.monotonicMs - earlier->monotonicMs, UINT32_MAX));
  bytell_hash_map<uint128_t, uint64_t> before;
  if (load.spanMs > 0)
  {
    const uint64_t total = advanced(sample.cpuTotalTicks, earlier->cpuTotalTicks);
    if (total > 0) load.cpuPermille = uint32_t(std::min<uint64_t>(1000, advanced(sample.cpuBusyTicks, earlier->cpuBusyTicks) * 1000 / total));
    load.receivedBytesPerSecond = advanced(sample.receivedBytes, earlier->receivedBytes) * 1000 / load.spanMs;
    load.sentBytesPerSecond = advanced(sample.sentBytes, earlier->sentBytes) * 1000 / load.spanMs;
    for (const auto& container : earlier->containers) before.insert_or_assign(container.uuid, container.cpuUsec);
  }
  load.containers.reserve(sample.containers.size());
  for (const auto& container : sample.containers)
  {
    MachineLoad::Container& row = load.containers.emplace_back();
    row.uuid = container.uuid;
    row.memoryBytes = container.memoryBytes;
    row.offersMetrics = container.offersMetrics;
    if (const auto it = before.find(container.uuid); it != before.end())
      row.cpuMillis = uint32_t(std::min<uint64_t>(advanced(container.cpuUsec, it->second) / load.spanMs, UINT32_MAX));
  }
}

// How many machines of one schema the cluster may hold, and how many it does.
struct OperatorMachineBudget {
  static constexpr uint32_t maximumBudgets = 1024;
  static constexpr uint32_t textLimit = 256;

  String schema;
  String providerMachineType;
  MachineLifetime lifetime = MachineLifetime::reserved;
  uint32_t budget = 0;
  uint32_t machines = 0;
};

// MothershipTopic::monitorCluster, request and reply.
struct OperatorMonitoring {
  // budgets needs the operator role, like the change it informs.
  enum class Action : uint8_t { issues = 1, load, applicationMetrics, budgets };
  static constexpr uint32_t currentVersion = 1;
  static constexpr uint32_t failureLimit = 256;
  static constexpr uint32_t maximumRequestBytes = 64;
  static constexpr uint32_t maximumMachines = 4096;

  uint32_t version = currentVersion;
  Action action = Action::issues;
  // applicationMetrics only: the application that answers, usually a companion
  // of the one its metrics describe.
  uint16_t applicationID = 0;
  bool success = false;
  // The newest sample is not here yet; ask again in a second or so.
  bool pending = false;
  String failure;
  Vector<OperatorIssue> issues;
  Vector<MachineLoad> machines;
  int64_t metricsAgeMs = 0;
  Vector<ProdigyApplicationMetric> metrics;
  Vector<OperatorMachineBudget> budgets;
};

template <typename S>
static void serialize(S&& serializer, OperatorMonitoring& monitoring)
{
  serializer.value4b(monitoring.version);
  serializer.value1b(monitoring.action);
  serializer.value2b(monitoring.applicationID);
  serializer.value1b(monitoring.success);
  serializer.value1b(monitoring.pending);
  serializer.text1b(monitoring.failure, OperatorMonitoring::failureLimit);
  serializer.container(monitoring.issues, OperatorIssue::maximumIssues, [](auto& nested, OperatorIssue& issue) { nested.object(issue); });
  serializer.container(monitoring.machines, OperatorMonitoring::maximumMachines, [](auto& nested, MachineLoad& load) { nested.object(load); });
  serializer.value8b(monitoring.metricsAgeMs);
  serializer.container(monitoring.metrics, ProdigyApplicationMetric::maximumMetrics, [](auto& nested, ProdigyApplicationMetric& metric) {
    nested.text1b(metric.group, ProdigyApplicationMetric::textLimit);
    nested.text1b(metric.name, ProdigyApplicationMetric::textLimit);
    nested.value1b(metric.unit);
    nested.value8b(metric.value);
    nested.value4b(metric.stepSeconds);
    nested.container(metric.history, ProdigyApplicationMetric::maximumHistory, [](auto& point, double& value) { point.value8b(value); });
  });
  serializer.container(monitoring.budgets, OperatorMachineBudget::maximumBudgets, [](auto& nested, OperatorMachineBudget& budget) {
    nested.text1b(budget.schema, OperatorMachineBudget::textLimit);
    nested.text1b(budget.providerMachineType, OperatorMachineBudget::textLimit);
    nested.value1b(budget.lifetime);
    nested.value4b(budget.budget);
    nested.value4b(budget.machines);
  });
}

static inline bool operatorMonitoringRequestValid(const OperatorMonitoring& request)
{
  return request.version == OperatorMonitoring::currentVersion && !request.success && !request.pending && request.failure.size() == 0 &&
         request.action >= OperatorMonitoring::Action::issues && request.action <= OperatorMonitoring::Action::budgets &&
         (request.action == OperatorMonitoring::Action::applicationMetrics) == (request.applicationID != 0) &&
         request.issues.empty() && request.machines.empty() && request.metricsAgeMs == 0 && request.metrics.empty() &&
         request.budgets.empty();
}
