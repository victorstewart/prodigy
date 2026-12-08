#pragma once

// Same-container binary update for stateful.allowUpdateInPlace.
//
// The member keeps its container: UUID, fragment and container-network
// address, cgroup, storage volume and data.  Only the app process and its
// Discombobulator-built artifact change:
//
//   1. Neuron verifies and materializes the new artifact beside the live one
//      while the old binary still serves.
//   2. Neuron stops the app gracefully; it persists its state on its normal
//      shutdown path.
//   3. Neuron atomically exchanges the artifact subvolume and adopts the new
//      plan for the same container.
//   4. Neuron starts the new binary in the same container.  It picks up the
//      persisted state from the unchanged storage volume and catches up with
//      its siblings before reporting runtime readiness.
//
// A failure before step 2 leaves the old binary serving (refused).  A failure
// after it restores the previous artifact and plan and restarts the old binary
// in the same container (rolledBack).  Only when that also fails does the
// container stop with its storage retained (failed).  No outcome recreates the
// container.
//
// Wire: Brain -> Neuron NeuronTopic::updateContainerInPlace
//         containerUUID(16) bootstrap{4} (NeuronContainerBootstrap, same uuid)
//       Neuron -> Brain NeuronTopic::updateContainerInPlace
//         containerUUID(16) deploymentID(8) result(1) report{4}
// The receipt for the new process precedes any health or readiness report
// from it on the same control stream.

#include <cstdint>
#include <prodigy/types.h>

enum class ContainerInPlaceUpdateResult : uint8_t {
  applied = 0,
  refused = 1,
  rolledBack = 2,
  failed = 3
};

constexpr inline uint32_t prodigyContainerInPlaceUpdateReportMaximumBytes = 4096;

static inline bool prodigyContainerInPlaceUpdateResultValid(uint8_t result)
{
  return result <= uint8_t(ContainerInPlaceUpdateResult::failed);
}

static inline const char *prodigyContainerInPlaceUpdateResultName(ContainerInPlaceUpdateResult result)
{
  switch (result)
  {
    case ContainerInPlaceUpdateResult::applied: return "applied";
    case ContainerInPlaceUpdateResult::refused: return "refused";
    case ContainerInPlaceUpdateResult::rolledBack: return "rolledBack";
    case ContainerInPlaceUpdateResult::failed: return "failed";
  }
  return "unknown";
}

static inline bool prodigyGPUAssignmentsEqual(const Vector<AssignedGPUDevice>& lhs, const Vector<AssignedGPUDevice>& rhs)
{
  if (lhs.size() != rhs.size()) return false;
  for (uint32_t index = 0; index < lhs.size(); ++index)
  {
    if (!lhs[index].vendor.equals(rhs[index].vendor) || !lhs[index].model.equals(rhs[index].model) ||
        !lhs[index].busAddress.equals(rhs[index].busAddress) || lhs[index].memoryMB != rhs[index].memoryMB)
      return false;
  }
  return true;
}

// The requested plan may change the binary and the application's own
// configuration.  It may not change the container's identity, ownership,
// isolation mode or devices: those belong to the container that survives.
static inline bool prodigyContainerInPlaceUpdateAdmissible(const ContainerPlan& running, const ContainerPlan& requested,
                                                           String *failure = nullptr)
{
  auto refuse = [&](const char *reason) -> bool {
    if (failure) failure->assign(reason);
    return false;
  };
  if (requested.uuid == 0 || requested.uuid != running.uuid) return refuse("in-place update names a different container");
  if (requested.fragment == 0 || requested.fragment != running.fragment)
    return refuse("in-place update would change the container's network identity");
  if (requested.config.applicationID != running.config.applicationID)
    return refuse("in-place update names a different application");
  if (requested.config.deploymentID() == running.config.deploymentID())
    return refuse("in-place update names the running deployment");
  if (requested.config.type != ApplicationType::stateful || running.config.type != ApplicationType::stateful ||
      requested.isStateful == false || running.isStateful == false)
    return refuse("in-place update is only defined for stateful members");
  if (requested.isSystemContainer() || running.isSystemContainer())
    return refuse("system containers are not updated in place");
  if (requested.shardGroup != running.shardGroup) return refuse("in-place update would move the member to another shard group");
  if (requested.config.runAsID != running.config.runAsID)
    return refuse("in-place update would change the execution identity that owns the member's storage");
  if (requested.useHostNetworkNamespace != running.useHostNetworkNamespace)
    return refuse("in-place update would change the container's network namespace");
  if (requested.usesIsolatedCPUs() != running.usesIsolatedCPUs())
    return refuse("in-place update would change the container's CPU isolation mode");
  if (requested.config.nLogicalCores != running.config.nLogicalCores ||
      applicationRequestedCPUMillis(requested.config) != applicationRequestedCPUMillis(running.config))
    return refuse("in-place update would change the container's CPU reservation");
  if (requested.config.isolatedChildMemoryMB != running.config.isolatedChildMemoryMB)
    return refuse("in-place update would change the container's isolated child memory");
  if ((requested.config.storageMB == 0) != (running.config.storageMB == 0) ||
      requested.config.storageMB < running.config.storageMB)
    return refuse("in-place update would remove or shrink the member's storage");
  if (requested.whiteholes.empty() == false || running.whiteholes.empty() == false)
    return refuse("in-place update does not transfer Whitehole bindings");
  bool sameGPUSlots = requested.assignedGPUMemoryMBs.size() == running.assignedGPUMemoryMBs.size();
  for (uint32_t index = 0; sameGPUSlots && index < requested.assignedGPUMemoryMBs.size(); ++index)
    sameGPUSlots = requested.assignedGPUMemoryMBs[index] == running.assignedGPUMemoryMBs[index];
  if (sameGPUSlots == false ||
      prodigyGPUAssignmentsEqual(requested.assignedGPUDevices, running.assignedGPUDevices) == false)
    return refuse("in-place update would change the container's GPU devices");
  if (requested.config.containerBlobSHA256.size() == 0 || requested.config.containerBlobBytes == 0)
    return refuse("in-place update has no verified artifact identity");
  return true;
}

// The quiescent part of an in-place update, after the old process has exited.
// Steps must provide:
//   bool exchangeArtifact(String& report)   atomic exchange of the staged and live artifacts
//   bool adoptPlan(String& report)          adopt the requested plan and resource targets
//   bool startProcess(String& report)       start the app in the same container
//   bool restorePlan(String& report)        restore the previous plan and resource targets
//   void retireArtifact()                   delete the artifact that is no longer live
//   void reportReceipt(ContainerInPlaceUpdateResult, const String&)
// The receipt is reported before control returns to the event loop, so it
// precedes every health report from the started process.
template <typename Steps>
static ContainerInPlaceUpdateResult prodigyCompleteContainerInPlaceUpdate(Steps& steps)
{
  String report = {};
  String rollbackReport = {};
  auto restartPrevious = [&](bool artifactExchanged, bool planAdopted) -> ContainerInPlaceUpdateResult {
    bool restored = true;
    if (planAdopted) restored = steps.restorePlan(rollbackReport);
    if (restored && artifactExchanged) restored = steps.exchangeArtifact(rollbackReport);
    if (restored && steps.startProcess(rollbackReport))
    {
      // The staged (now non-live) artifact is the requested one.
      steps.retireArtifact();
      steps.reportReceipt(ContainerInPlaceUpdateResult::rolledBack, report);
      return ContainerInPlaceUpdateResult::rolledBack;
    }
    String combined = report;
    if (rollbackReport.size() > 0)
    {
      combined.append("; rollback: "_ctv);
      combined.append(rollbackReport);
    }
    steps.reportReceipt(ContainerInPlaceUpdateResult::failed, combined);
    return ContainerInPlaceUpdateResult::failed;
  };

  if (steps.exchangeArtifact(report) == false) return restartPrevious(false, false);
  if (steps.adoptPlan(report) == false) return restartPrevious(true, false);
  if (steps.startProcess(report) == false) return restartPrevious(true, true);
  steps.retireArtifact();
  steps.reportReceipt(ContainerInPlaceUpdateResult::applied, report);
  return ContainerInPlaceUpdateResult::applied;
}
