#pragma once

// Live workload owners for same-cluster rollout admission.
//
// The upgrade planner needs three facts about a workload-bearing cluster that
// no release contract can claim for itself:
//   - live overlap capacity: every active workload keeps serving if any one
//     machine's control plane is transitioning;
//   - public continuity baseline: every active workload is fully healthy
//     before the rollout starts;
//   - an endpoint strategy: stateless instances are retained across the warm
//     Prodigy exec, which is valid only when the retained runtime BPF objects
//     are byte-identical between source and target.
// They are derived here from one authenticated ClusterStatusReport of the
// same master that produced the admission observation. The derivation fails
// closed: an unclassifiable, stateful, transitioning, degraded or
// single-machine workload yields no evidence, and the planner rejects.
#include <prodigy/types.h>
#include <prodigy/mothership/mothership.upgrade.contract.h>

struct MothershipUpgradeWorkloadEvidence {
  bool complete = false;
  bool overlapCapacityProven = false;
  bool baselineHealthy = false;
  String failure = {};
  Vector<MothershipUpgradeWorkloadInput> workloads = {};
};

static inline bool mothershipUpgradeDeploymentActive(DeploymentState state)
{
  return state != DeploymentState::none && state != DeploymentState::decommissioning;
}

static inline void mothershipDeriveUpgradeWorkloadEvidence(const ClusterStatusReport& report,
                                                           uint32_t observedActiveDeploymentCount,
                                                           bool runtimeBPFIdentical,
                                                           MothershipUpgradeWorkloadEvidence& evidence)
{
  evidence = {};
  auto reject = [&](const char *reason) {
    evidence.complete = false;
    evidence.overlapCapacityProven = false;
    evidence.baselineHealthy = false;
    evidence.workloads.clear();
    evidence.failure.assign(reason);
  };

  bool overlap = true, healthy = true;
  for (const ApplicationStatusReport& application : report.applicationReports)
  {
    for (const DeploymentStatusReport& deployment : application.deploymentReports)
    {
      if (!mothershipUpgradeDeploymentActive(deployment.state)) continue;
      const uint64_t deploymentID = (uint64_t(application.applicationID) << 48) | deployment.versionID;
      String deploymentText = {};
      deploymentText.snprintf<"{itoa}"_ctv>(deploymentID);
      uint32_t hostingMachines = 0;
      for (const MachineStatusReport& machine : report.machineReports)
        for (const String& hosted : machine.deploymentIDs)
          if (hosted.equals(deploymentText)) { ++hostingMachines; break; }

      MothershipUpgradeWorkloadInput workload = {};
      workload.applicationID.snprintf<"{itoa}:{itoa}"_ctv>(uint64_t(application.applicationID), deployment.versionID);
      workload.stateful = deployment.isStateful;
      // In-place retention across the warm exec is qualified for stateless
      // instances only. A stateful member additionally needs a writer fence.
      workload.migrationEligible = !deployment.isStateful;
      workload.fencingAvailable = false;
      workload.bridgeProtocolAvailable = false;
      const bool fullyHealthy = deployment.state == DeploymentState::running && deployment.nTarget > 0 &&
          deployment.nHealthy == deployment.nTarget && deployment.nDeployed == deployment.nTarget;
      const bool survivesOneMachine = fullyHealthy && deployment.nHealthy >= 2 && hostingMachines >= 2;
      workload.observedPublicContinuity = fullyHealthy;
      workload.endpointStrategyAvailable = !deployment.isStateful && runtimeBPFIdentical && survivesOneMachine;
      overlap = overlap && !deployment.isStateful && survivesOneMachine;
      healthy = healthy && fullyHealthy;
      evidence.workloads.push_back(std::move(workload));
    }
  }

  // The admission observation counts plans, pending spins and retained
  // failed records too. Any record this report cannot classify as a live
  // deployment keeps the evidence closed rather than being ignored.
  if (evidence.workloads.size() != observedActiveDeploymentCount)
  {
    reject("cluster report does not classify every active deployment record");
    return;
  }
  if (evidence.workloads.empty())
  {
    reject("no active workload to qualify");
    return;
  }
  std::sort(evidence.workloads.begin(), evidence.workloads.end(),
            [](const MothershipUpgradeWorkloadInput& lhs, const MothershipUpgradeWorkloadInput& rhs) {
              const size_t common = std::min(lhs.applicationID.size(), rhs.applicationID.size());
              const int compared = std::memcmp(lhs.applicationID.data(), rhs.applicationID.data(), common);
              return compared != 0 ? compared < 0 : lhs.applicationID.size() < rhs.applicationID.size();
            });
  for (size_t index = 1; index < evidence.workloads.size(); ++index)
    if (evidence.workloads[index].applicationID.equals(evidence.workloads[index - 1].applicationID))
    {
      reject("cluster report names one deployment twice");
      return;
    }
  evidence.complete = true;
  evidence.overlapCapacityProven = overlap;
  evidence.baselineHealthy = healthy;
  if (!healthy) evidence.failure.assign("an active workload is not fully healthy");
  else if (!overlap) evidence.failure.assign("an active workload would lose service if one machine transitions");
}

// Applies derived evidence to planner input. Operator interruption acceptance
// and the empty-cluster receipts keep their existing meaning; this owner only
// admits workload-bearing clusters whose live evidence is complete.
static inline void mothershipApplyUpgradeWorkloadEvidence(const MothershipUpgradeWorkloadEvidence *evidence,
                                                          uint32_t observedActiveDeploymentCount,
                                                          bool stagingCapacityProven,
                                                          MothershipUpgradePlannerInput& input)
{
  input.workloads.clear();
  input.publicBaselineHealthy = false;
  const bool retainedPrivateWorkloads = !input.retainedPrivateWorkloadSHA256.empty();
  const bool workloadBearing = observedActiveDeploymentCount != 0 && !input.operatorAcceptedActiveWorkloadInterruption &&
      !retainedPrivateWorkloads;
  if (workloadBearing && evidence != nullptr && evidence->complete)
  {
    input.workloads = evidence->workloads;
    input.publicBaselineHealthy = evidence->baselineHealthy;
  }
  input.overlapCapacityAvailable = stagingCapacityProven &&
      (observedActiveDeploymentCount == 0 || input.operatorAcceptedActiveWorkloadInterruption ||
       retainedPrivateWorkloads || (evidence != nullptr && evidence->complete && evidence->overlapCapacityProven));
}

// Storage-quota enforcement is a zero-downtime precondition: a container that
// declares storageMB on unquoted storage is refused at its next warm restart,
// cold restart or redeploy. Admission is proven only when every observed
// member reported its containers and none is unenforceable, and no non-Brain
// machine hosts a declared-storage container outside those observations.
//
// Mixed versions fail closed: a controller older than report version 6
// carries no storage observation, so a cluster with active deployments is
// unproven; a member storage record that does not bind its peer observation
// is unproven. Only an empty cluster needs no storage proof.
static inline bool mothershipUpgradeContainerStorageEnforceable(const MothershipUpgradeAdmissionReport& report,
                                                                String *failure = nullptr)
{
  auto fail = [&](const char *reason) { if (failure) failure->assign(reason); return false; };
  if (failure) failure->clear();
  if (report.version < MothershipUpgradeAdmissionReportStorageVersion)
  {
    if (report.activeDeploymentCount == 0) return true;
    return fail("the controller predates container storage observation; storage enforcement is unproven");
  }
  if (report.peers.empty()) return fail("no member reported its container storage");
  if (report.storage.size() != report.peers.size())
    return fail("member container storage observations do not match the observed members");
  for (size_t index = 0; index < report.peers.size(); ++index)
  {
    const ProdigyUpgradeAdmissionPeerObservation& peer = report.peers[index];
    const ProdigyUpgradeAdmissionStorageObservation& storage = report.storage[index];
    if (storage.brainUUID != peer.brainUUID || storage.machineUUID != peer.machineUUID)
      return fail("a member container storage observation is bound to another member");
    if (!storage.observed) return fail("a member did not report its container storage backing");
    if (storage.unenforceableStorageContainers > storage.declaredStorageContainers)
      return fail("a member reported an inconsistent container storage count");
    if (storage.unenforceableStorageContainers != 0)
      return fail("a member hosts a container whose declared storage quota cannot be enforced");
  }
  if (report.unobservedDeclaredStorageMachines != 0)
    return fail("a non-Brain machine hosts a declared-storage container whose backing is unobserved");
  return true;
}
