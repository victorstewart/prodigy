#include <networking/includes.h>
#include <services/debug.h>
#include <services/prodigy.h>
#include <prodigy/types.h>
#include <prodigy/bundle.upgrade.h>
#include <prodigy/mothership/mothership.upgrade.workload.h>
#include <prodigy/upgrade.rollout.receipts.h>
#include <prodigy/upgrade.qualification.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

#include <csignal>
#include <sys/resource.h>

// Unit coverage for the serial-upgrade release gate:
//  - typed per-member rollout receipts and the serial contract validator;
//  - live workload owners for overlap capacity and public baseline;
//  - the qualification receipt format and the hard gate;
//  - the Mothership-journal evaluator.

static int failures = 0;

static void expect(bool value, const char *name)
{
  basics_log("%s: %s\n", value ? "PASS" : "FAIL", name);
  if (!value)
  {
    std::fprintf(stderr, "FAIL: %s\n", name);
    ++failures;
  }
}

static const char *targetDigest = "1111111111111111111111111111111111111111111111111111111111111111";
static const char *otherDigest = "2222222222222222222222222222222222222222222222222222222222222222";
static const char *sourceDigest = "3333333333333333333333333333333333333333333333333333333333333333";
static const char *sourceContractDigest = "4444444444444444444444444444444444444444444444444444444444444444";
static const char *targetContractDigest = "5555555555555555555555555555555555555555555555555555555555555555";
static const char *evidenceDigest = "6666666666666666666666666666666666666666666666666666666666666666";

static constexpr uint128_t masterUUID = 0xa1;
static constexpr uint128_t followerA = 0xb2;
static constexpr uint128_t followerB = 0xc3;
static constexpr uint128_t workerA = 0xd4;
static constexpr uint128_t workerB = 0xe5;
static const char *sourceExecutable = "7777777777777777777777777777777777777777777777777777777777777777";
static const char *targetExecutable = "8888888888888888888888888888888888888888888888888888888888888888";

static String text(const char *value)
{
  String result = {};
  result.assign(value, std::strlen(value));
  return result;
}

// ---------------------------------------------------------------------------
// Receipt log and serial validator.

static void recordFollower(ProdigyUpgradeRolloutReceiptLog& log, uint128_t follower, const char *digest, int64_t& now)
{
  using Kind = ProdigyUpgradeRolloutReceiptKind;
  log.record(Kind::followerTransitionIssued, follower, follower, 1, ++now, 7, String());
  log.record(Kind::registration, follower, follower, 2, ++now, 7, String());
  log.record(Kind::installedBundleDigestVerified, follower, follower, 2, ++now, 7, text(digest));
  log.record(Kind::stateUploaded, follower, follower, 2, ++now, 7, String());
  log.record(Kind::authorityAcknowledged, follower, follower, 2, ++now, 7, String());
  log.record(Kind::followerReady, follower, follower, 2, ++now, 7, String());
}

static void recordWorker(ProdigyUpgradeRolloutReceiptLog& log, uint128_t worker, const char *digest, int64_t& now)
{
  using Kind = ProdigyUpgradeRolloutReceiptKind;
  log.record(Kind::workerTransitionIssued, worker, worker, 0, ++now, 7, String());
  log.record(Kind::workerRegistration, worker, worker, 0, ++now, 7, text(digest));
  log.record(Kind::workerStateUploaded, worker, worker, 0, ++now, 7, String());
}

static ProdigyUpgradeRolloutReport serialReport(const char *installedDigest = targetDigest,
                                                const char *workerDigest = targetDigest, uint32_t workers = 2)
{
  using Kind = ProdigyUpgradeRolloutReceiptKind;
  ProdigyUpgradeRolloutReceiptLog log = {};
  int64_t now = 1000;
  // Workers transition one at a time before any follower.
  log.record(Kind::workerBundleStaged, workerA, workerA, 0, ++now, 7, text(targetDigest));
  if (workers > 1) log.record(Kind::workerBundleStaged, workerB, workerB, 0, ++now, 7, text(targetDigest));
  recordWorker(log, workerA, workerDigest, now);
  if (workers > 1) recordWorker(log, workerB, targetDigest, now);
  log.record(Kind::bundleStaged, followerA, followerA, 1, ++now, 7, String());
  log.record(Kind::bundleStaged, followerB, followerB, 1, ++now, 7, String());
  log.record(Kind::bundleStaged, masterUUID, masterUUID, 1, ++now, 7, String());
  recordFollower(log, followerA, installedDigest, now);
  recordFollower(log, followerB, targetDigest, now);
  log.record(Kind::masterTransferIssued, masterUUID, masterUUID, 1, ++now, 7, String());
  ProdigyUpgradeRolloutReport report = {};
  report.clusterUUID = 0x99;
  report.coordinatorUUID = masterUUID;
  report.coordinatorBootNs = 1;
  report.master = true;
  report.expectedFollowers = 2;
  report.expectedWorkers = workers;
  report.targetBundleSHA256 = text(targetDigest);
  report.receipts = log.receipts;
  return report;
}

static void reorder(ProdigyUpgradeRolloutReport& report, ProdigyUpgradeRolloutReceiptKind kind, uint128_t member,
                    ProdigyUpgradeRolloutReceiptKind beforeKind, uint128_t beforeMember)
{
  size_t from = 0, to = 0;
  for (size_t index = 0; index < report.receipts.size(); ++index)
  {
    if (report.receipts[index].kind == uint8_t(kind) && report.receipts[index].brainUUID == member) from = index;
    if (report.receipts[index].kind == uint8_t(beforeKind) && report.receipts[index].brainUUID == beforeMember) to = index;
  }
  ProdigyUpgradeRolloutReceipt moved = report.receipts[from];
  report.receipts.erase(report.receipts.begin() + from);
  if (from < to) --to;
  report.receipts.insert(report.receipts.begin() + to, moved);
  for (size_t index = 0; index < report.receipts.size(); ++index) report.receipts[index].sequence = index + 1;
}

static void testReceiptLog(void)
{
  using Kind = ProdigyUpgradeRolloutReceiptKind;
  ProdigyUpgradeRolloutReceiptLog log = {};
  expect(!log.record(Kind::stateUploaded, followerA, followerA, 1, 1, 1, String()),
         "receipt log refuses a post-transition fact before the member's registration");
  expect(log.record(Kind::registration, followerA, followerA, 1, 1, 1, String()), "receipt log records a registration");
  expect(!log.record(Kind::registration, followerA, followerA, 1, 2, 1, String()), "receipt log records one receipt per member and kind");
  expect(!log.record(Kind::followerReady, followerA, followerA, 1, 2, 1, String()),
         "receipt log refuses readiness without digest, state upload and authority ACK");
  log.record(Kind::installedBundleDigestVerified, followerA, followerA, 1, 2, 1, text(targetDigest));
  log.record(Kind::stateUploaded, followerA, followerA, 1, 3, 1, String());
  expect(!log.record(Kind::followerReady, followerA, followerA, 1, 4, 1, String()),
         "receipt log refuses readiness without the authority ACK");
  log.record(Kind::authorityAcknowledged, followerA, followerA, 1, 4, 1, String());
  expect(log.record(Kind::followerReady, followerA, followerA, 1, 5, 1, String()),
         "receipt log records readiness after every constituent receipt");
  const uint64_t last = log.receipts.back().sequence;
  log.reset();
  log.record(Kind::bundleStaged, followerA, followerA, 1, 6, 1, String());
  expect(log.receipts.size() == 1 && log.receipts[0].sequence > last, "receipt sequences stay monotonic across operations");
  expect(!log.record(Kind::none, followerA, followerA, 1, 6, 1, String()) &&
             !log.record(Kind::bundleStaged, 0, 0, 1, 6, 1, String()),
         "receipt log refuses an untyped or memberless receipt");
  expect(!log.record(Kind::workerTransitionIssued, workerA, workerA, 0, 7, 1, String()),
         "receipt log refuses a worker transition before that worker staged the target");
  log.record(Kind::workerBundleStaged, workerA, workerA, 0, 7, 1, text(targetDigest));
  expect(!log.record(Kind::workerRegistration, workerA, workerA, 0, 8, 1, text(targetDigest)),
         "receipt log refuses a worker registration before its transition");
  log.record(Kind::workerTransitionIssued, workerA, workerA, 0, 8, 1, String());
  expect(!log.record(Kind::workerStateUploaded, workerA, workerA, 0, 9, 1, String()),
         "receipt log refuses a worker state upload before its target registration");
  expect(log.record(Kind::workerRegistration, workerA, workerA, 0, 9, 1, text(targetDigest)) &&
             log.record(Kind::workerStateUploaded, workerA, workerA, 0, 10, 1, String()),
         "receipt log records a worker's registration and state upload in order");
}

static void testSerialValidator(void)
{
  using Kind = ProdigyUpgradeRolloutReceiptKind;
  String failure = {};
  const ProdigyUpgradeRolloutReport valid = serialReport();
  expect(prodigyValidateSerialRolloutReceipts(valid, true, &failure), "serial rollout with every receipt validates complete");

  ProdigyUpgradeRolloutReport digestMismatch = serialReport(otherDigest);
  expect(!prodigyValidateSerialRolloutReceipts(digestMismatch, false, &failure),
         "validator rejects a verified installed digest other than the target");

  // Issue the second transition before the first follower is ready.
  ProdigyUpgradeRolloutReport overlapping = valid;
  {
    size_t issuedB = 0, readyA = 0;
    for (size_t index = 0; index < overlapping.receipts.size(); ++index)
    {
      if (overlapping.receipts[index].kind == uint8_t(Kind::followerTransitionIssued) && overlapping.receipts[index].brainUUID == followerB) issuedB = index;
      if (overlapping.receipts[index].kind == uint8_t(Kind::followerReady) && overlapping.receipts[index].brainUUID == followerA) readyA = index;
    }
    ProdigyUpgradeRolloutReceipt moved = overlapping.receipts[issuedB];
    overlapping.receipts.erase(overlapping.receipts.begin() + issuedB);
    overlapping.receipts.insert(overlapping.receipts.begin() + readyA, moved);
    for (size_t index = 0; index < overlapping.receipts.size(); ++index) overlapping.receipts[index].sequence = index + 1;
  }
  expect(!prodigyValidateSerialRolloutReceipts(overlapping, false, &failure),
         "validator rejects a second follower transition before the first follower is ready");

  ProdigyUpgradeRolloutReport earlyTransfer = valid;
  {
    ProdigyUpgradeRolloutReceipt transfer = earlyTransfer.receipts.back();
    earlyTransfer.receipts.pop_back();
    size_t readyB = 0;
    for (size_t index = 0; index < earlyTransfer.receipts.size(); ++index)
      if (earlyTransfer.receipts[index].kind == uint8_t(Kind::followerReady) && earlyTransfer.receipts[index].brainUUID == followerB) readyB = index;
    earlyTransfer.receipts.erase(earlyTransfer.receipts.begin() + readyB);
    earlyTransfer.receipts.push_back(transfer);
    for (size_t index = 0; index < earlyTransfer.receipts.size(); ++index) earlyTransfer.receipts[index].sequence = index + 1;
  }
  expect(!prodigyValidateSerialRolloutReceipts(earlyTransfer, false, &failure),
         "validator rejects a master transfer before every follower is ready");

  ProdigyUpgradeRolloutReport unordered = valid;
  std::swap(unordered.receipts[0].sequence, unordered.receipts[1].sequence);
  expect(!prodigyValidateSerialRolloutReceipts(unordered, false, &failure), "validator rejects non-monotonic receipt sequences");

  ProdigyUpgradeRolloutReport staleRegistration = valid;
  for (ProdigyUpgradeRolloutReceipt& receipt : staleRegistration.receipts)
    if (receipt.kind == uint8_t(Kind::registration) && receipt.brainUUID == followerA) receipt.sequence = 0;
  std::sort(staleRegistration.receipts.begin(), staleRegistration.receipts.end(),
            [](const ProdigyUpgradeRolloutReceipt& lhs, const ProdigyUpgradeRolloutReceipt& rhs) { return lhs.sequence < rhs.sequence; });
  for (size_t index = 0; index < staleRegistration.receipts.size(); ++index) staleRegistration.receipts[index].sequence = index + 1;
  expect(!prodigyValidateSerialRolloutReceipts(staleRegistration, false, &failure),
         "validator rejects a registration that predates the member's transition");

  ProdigyUpgradeRolloutReport partial = valid;
  partial.receipts.pop_back();
  expect(prodigyValidateSerialRolloutReceipts(partial, false, &failure) &&
             !prodigyValidateSerialRolloutReceipts(partial, true, &failure),
         "an in-progress rollout is valid but not complete");
  ProdigyUpgradeRolloutReport missingFollower = valid;
  missingFollower.expectedFollowers = 3;
  expect(!prodigyValidateSerialRolloutReceipts(missingFollower, true, &failure),
         "a rollout that skipped an expected follower is not complete");

  // Workers.
  expect(!prodigyValidateSerialRolloutReceipts(serialReport(targetDigest, otherDigest), false, &failure),
         "validator rejects a worker registered on a bundle other than the target");
  ProdigyUpgradeRolloutReport overlappingWorkers = valid;
  reorder(overlappingWorkers, Kind::workerTransitionIssued, workerB, Kind::workerStateUploaded, workerA);
  expect(!prodigyValidateSerialRolloutReceipts(overlappingWorkers, false, &failure),
         "validator rejects a second worker transition before the first worker uploaded its state");
  ProdigyUpgradeRolloutReport followerDuringWorker = valid;
  reorder(followerDuringWorker, Kind::bundleStaged, followerA, Kind::workerStateUploaded, workerB);
  reorder(followerDuringWorker, Kind::followerTransitionIssued, followerA, Kind::workerStateUploaded, workerB);
  expect(!prodigyValidateSerialRolloutReceipts(followerDuringWorker, false, &failure),
         "validator rejects a follower transition while a worker is transitioning");
  ProdigyUpgradeRolloutReport transferBeforeWorker = valid;
  {
    // workerB transitions after the followers and has not uploaded its
    // state when the master transfer is issued.
    Vector<ProdigyUpgradeRolloutReceipt> moved = {}, kept = {};
    for (const ProdigyUpgradeRolloutReceipt& receipt : transferBeforeWorker.receipts)
    {
      bool workerBTransition = receipt.brainUUID == workerB && receipt.kind != uint8_t(Kind::workerBundleStaged);
      (workerBTransition ? moved : kept).push_back(receipt);
    }
    ProdigyUpgradeRolloutReceipt transfer = kept.back();
    kept.pop_back();
    kept.push_back(moved[0]);
    kept.push_back(moved[1]);
    kept.push_back(transfer);
    for (size_t index = 0; index < kept.size(); ++index) kept[index].sequence = index + 1;
    transferBeforeWorker.receipts = kept;
  }
  expect(!prodigyValidateSerialRolloutReceipts(transferBeforeWorker, false, &failure),
         "validator rejects a master transfer before every worker uploaded its target state");
  ProdigyUpgradeRolloutReport missingWorker = valid;
  missingWorker.expectedWorkers = 3;
  expect(!prodigyValidateSerialRolloutReceipts(missingWorker, true, &failure),
         "a rollout that skipped an expected worker is not complete");
  ProdigyUpgradeRolloutReport legacyWithWorkers = valid;
  legacyWithWorkers.version = 1;
  expect(!prodigyValidateSerialRolloutReceipts(legacyWithWorkers, false, &failure),
         "a version-1 rollout report cannot carry worker receipts");
}

// ---------------------------------------------------------------------------
// Workload owners.

static ClusterStatusReport workloadReport(uint32_t hostingMachines, uint32_t healthy, bool stateful)
{
  ClusterStatusReport report = {};
  ApplicationStatusReport application = {};
  application.applicationID = 7;
  DeploymentStatusReport deployment = {};
  deployment.versionID = 3;
  deployment.state = DeploymentState::running;
  deployment.nTarget = 3;
  deployment.nDeployed = 3;
  deployment.nHealthy = healthy;
  deployment.isStateful = stateful;
  application.deploymentReports.push_back(deployment);
  report.applicationReports.push_back(application);
  String deploymentText = {};
  deploymentText.snprintf<"{itoa}"_ctv>((uint64_t(7) << 48) | 3);
  for (uint32_t index = 0; index < 3; ++index)
  {
    MachineStatusReport machine = {};
    if (index < hostingMachines) machine.deploymentIDs.push_back(deploymentText);
    report.machineReports.push_back(machine);
  }
  return report;
}

static void testWorkloadOwners(void)
{
  MothershipUpgradeWorkloadEvidence evidence = {};
  mothershipDeriveUpgradeWorkloadEvidence(workloadReport(3, 3, false), 1, true, evidence);
  expect(evidence.complete && evidence.overlapCapacityProven && evidence.baselineHealthy &&
             evidence.workloads.size() == 1 && evidence.workloads[0].endpointStrategyAvailable &&
             evidence.workloads[0].observedPublicContinuity && evidence.workloads[0].migrationEligible,
         "fully healthy stateless workload on three machines proves overlap and baseline");

  mothershipDeriveUpgradeWorkloadEvidence(workloadReport(3, 3, false), 1, false, evidence);
  expect(evidence.complete && !evidence.workloads[0].endpointStrategyAvailable,
         "retained endpoints need byte-identical runtime BPF objects");

  mothershipDeriveUpgradeWorkloadEvidence(workloadReport(1, 3, false), 1, true, evidence);
  expect(evidence.complete && !evidence.overlapCapacityProven, "single-machine workload has no overlap capacity");

  mothershipDeriveUpgradeWorkloadEvidence(workloadReport(3, 2, false), 1, true, evidence);
  expect(evidence.complete && !evidence.baselineHealthy && !evidence.overlapCapacityProven,
         "degraded workload has neither a healthy baseline nor overlap");

  mothershipDeriveUpgradeWorkloadEvidence(workloadReport(3, 3, true), 1, true, evidence);
  expect(evidence.complete && !evidence.overlapCapacityProven && !evidence.workloads[0].endpointStrategyAvailable,
         "stateful workload is not admitted for warm rollout overlap");

  mothershipDeriveUpgradeWorkloadEvidence(workloadReport(3, 3, false), 2, true, evidence);
  expect(!evidence.complete && evidence.workloads.empty(),
         "evidence closes when the report does not classify every active deployment");

  MothershipUpgradePlannerInput input = {};
  mothershipApplyUpgradeWorkloadEvidence(nullptr, 1, true, input);
  expect(!input.overlapCapacityAvailable && !input.publicBaselineHealthy && input.workloads.empty(),
         "a workload-bearing cluster without evidence stays closed");
  mothershipDeriveUpgradeWorkloadEvidence(workloadReport(3, 3, false), 1, true, evidence);
  mothershipApplyUpgradeWorkloadEvidence(&evidence, 1, false, input);
  expect(!input.overlapCapacityAvailable, "overlap also requires proven staging capacity");
  mothershipApplyUpgradeWorkloadEvidence(&evidence, 1, true, input);
  expect(input.overlapCapacityAvailable && input.publicBaselineHealthy && input.workloads.size() == 1,
         "complete evidence opens the overlap, baseline and workload inputs");
  mothershipApplyUpgradeWorkloadEvidence(nullptr, 0, true, input);
  expect(input.overlapCapacityAvailable && !input.publicBaselineHealthy,
         "an empty cluster keeps its existing staging-only overlap meaning");
}

static void testContainerStorageEnforcement(void)
{
  MothershipUpgradeAdmissionReport report = {};
  report.version = MothershipUpgradeAdmissionReportStorageVersion;
  report.activeDeploymentCount = 1;
  for (uint32_t index = 0; index < 3; ++index)
  {
    ProdigyUpgradeAdmissionPeerObservation peer = {};
    peer.brainUUID = peer.machineUUID = uint128_t(0x100 + index);
    ProdigyUpgradeAdmissionStorageObservation storage = {};
    storage.brainUUID = storage.machineUUID = peer.brainUUID;
    storage.observed = true;
    storage.declaredStorageContainers = 2;
    report.peers.push_back(peer);
    report.storage.push_back(storage);
  }
  String failure = {};
  expect(mothershipUpgradeContainerStorageEnforceable(report, &failure),
         "every member observed with only quota-enforced declared storage is admissible");
  MothershipUpgradeAdmissionReport unenforceable = report;
  unenforceable.storage[1].unenforceableStorageContainers = 1;
  expect(!mothershipUpgradeContainerStorageEnforceable(unenforceable, &failure),
         "one unenforceable declared-storage container refuses admission");
  MothershipUpgradeAdmissionReport unobserved = report;
  unobserved.storage[2].observed = false;
  expect(!mothershipUpgradeContainerStorageEnforceable(unobserved, &failure),
         "a member that did not report storage backing keeps admission closed");
  MothershipUpgradeAdmissionReport worker = report;
  worker.unobservedDeclaredStorageMachines = 1;
  expect(!mothershipUpgradeContainerStorageEnforceable(worker, &failure),
         "a declared-storage container on an unobserved worker keeps admission closed");
  MothershipUpgradeAdmissionReport empty = {};
  empty.version = MothershipUpgradeAdmissionReportStorageVersion;
  expect(!mothershipUpgradeContainerStorageEnforceable(empty, &failure),
         "a report with no member observations proves nothing");
  MothershipUpgradeAdmissionReport missing = report;
  missing.storage.pop_back();
  expect(!mothershipUpgradeContainerStorageEnforceable(missing, &failure),
         "a member without a storage record keeps admission closed");
  MothershipUpgradeAdmissionReport misbound = report;
  misbound.storage[0].brainUUID = misbound.storage[0].machineUUID = uint128_t(0x999);
  expect(!mothershipUpgradeContainerStorageEnforceable(misbound, &failure),
         "a storage record bound to another member keeps admission closed");
}

// Mixed-version peer observation fails closed in both directions and at
// every hop: Brain peer to master, and master to Mothership.
static void testMixedVersionAdmissionObservation(void)
{
  // A controller older than report version 6 carries no storage section.
  MothershipUpgradeAdmissionReport legacy = {};
  legacy.version = 5;
  legacy.clusterUUID = 7;
  legacy.activeDeploymentCount = 2;
  legacy.retainedPrivateWorkloadSHA256 = text(sourceDigest);
  ProdigyUpgradeAdmissionPeerObservation peer = {};
  peer.brainUUID = peer.machineUUID = 0x100;
  legacy.peers.push_back(peer);
  String legacyBytes = {};
  BitseryEngine::serialize(legacyBytes, legacy);
  MothershipUpgradeAdmissionReport decoded = {};
  expect(BitseryEngine::deserializeSafe(legacyBytes, decoded) && decoded.version == 5 && decoded.storage.empty() &&
             decoded.retainedPrivateWorkloadSHA256 == legacy.retainedPrivateWorkloadSHA256 && decoded.peers.size() == 1,
         "a version-5 report decodes in its own shape, without a storage section");
  String failure = {};
  expect(!mothershipUpgradeContainerStorageEnforceable(decoded, &failure) &&
             failure.equal("the controller predates container storage observation; storage enforcement is unproven"_ctv),
         "a workload-bearing cluster under a pre-storage controller is refused with an explicit reason");
  decoded.activeDeploymentCount = 0;
  expect(mothershipUpgradeContainerStorageEnforceable(decoded, &failure),
         "an empty cluster under a pre-storage controller needs no storage proof");

  // A version-6 report round-trips its storage and retained fields.
  MothershipUpgradeAdmissionReport current = legacy;
  current.version = MothershipUpgradeAdmissionReportStorageVersion;
  current.retainedPrivateWorkloadSHA256.clear();
  ProdigyUpgradeAdmissionStorageObservation storage = {};
  storage.brainUUID = storage.machineUUID = 0x100;
  storage.observed = true;
  current.storage.push_back(storage);
  current.unobservedDeclaredStorageMachines = 3;
  String currentBytes = {};
  BitseryEngine::serialize(currentBytes, current);
  MothershipUpgradeAdmissionReport roundTrip = {};
  expect(BitseryEngine::deserializeSafe(currentBytes, roundTrip) && roundTrip.version == current.version &&
             roundTrip.storage.size() == 1 && roundTrip.storage[0].observed &&
             roundTrip.unobservedDeclaredStorageMachines == 3 && roundTrip.retainedPrivateWorkloadSHA256.empty(),
         "a version-6 report carries member storage and the unobserved worker count");

  // Brain peer wire: a version-3 requester decodes only the storage-bearing
  // response; a bare version-2 observation must not decode as one.
  ProdigyUpgradeAdmissionPeerObservation observation = {};
  observation.brainUUID = observation.machineUUID = 0x100;
  observation.receiptVersion = 9;
  observation.installedBundleSHA256 = text(sourceDigest);
  String bare = {};
  BitseryEngine::serialize(bare, observation);
  ProdigyUpgradeAdmissionPeerResponse wrapped = {};
  expect(!BitseryEngine::deserializeSafe(bare, wrapped),
         "a version-2 bare peer observation does not decode as a version-3 response");
  ProdigyUpgradeAdmissionPeerResponse response = {};
  response.observation = observation;
  response.storage = storage;
  String responseBytes = {};
  BitseryEngine::serialize(responseBytes, response);
  ProdigyUpgradeAdmissionPeerObservation olderMaster = {};
  expect(!BitseryEngine::deserializeSafe(responseBytes, olderMaster),
         "a version-3 response is never decoded as a bare observation by an older master");
  expect(BitseryEngine::deserializeSafe(responseBytes, wrapped) && wrapped.storage.observed &&
             wrapped.observation.installedBundleSHA256 == observation.installedBundleSHA256,
         "a version-3 response decodes with its storage observation");
}

// ---------------------------------------------------------------------------
// Qualification receipt and gate.

static ProdigyUpgradeQualificationPair qualificationPair(void)
{
  ProdigyUpgradeQualificationPair pair = {};
  pair.targetBundleSHA256 = text(targetDigest);
  pair.targetContractSHA256 = text(targetContractDigest);
  pair.targetReleaseID = text("candidate-1");
  pair.sourceBundleSHA256 = text(sourceDigest);
  pair.sourceContractSHA256 = text(sourceContractDigest);
  pair.sourceReleaseID = text("live-1");
  return pair;
}

static ProdigyUpgradeQualificationReceipt passingReceipt(const char *caseName)
{
  const ProdigyUpgradeQualificationPair pair = qualificationPair();
  ProdigyUpgradeQualificationReceipt receipt = {};
  receipt.receiptVersion = ProdigyUpgradeQualificationReceiptVersion;
  receipt.scenarioVersion = ProdigyUpgradeQualificationScenarioVersion;
  receipt.caseName = text(caseName);
  receipt.targetBundleSHA256 = pair.targetBundleSHA256;
  receipt.targetContractSHA256 = pair.targetContractSHA256;
  receipt.targetReleaseID = pair.targetReleaseID;
  receipt.sourceBundleSHA256 = pair.sourceBundleSHA256;
  receipt.sourceContractSHA256 = pair.sourceContractSHA256;
  receipt.sourceReleaseID = pair.sourceReleaseID;
  receipt.clusterUUID = text("0x99");
  receipt.operationID = text("0x1234");
  receipt.followerTransitions = 2;
  receipt.probeSamples = 120;
  receipt.probeFailures = 0;
  receipt.faultExcusedFailures = 0;
  receipt.masterSamples = 40;
  receipt.masterlessAtLeastMs = 0;
  receipt.masterlessAtMostMs = 500;
  receipt.masterSampleGapMs = 250;
  receipt.rolloutEvidenceSHA256 = text(evidenceDigest);
  receipt.sealedByMothershipSHA256 = text(evidenceDigest);
  receipt.result = text("pass");
  return receipt;
}

static void writeReceipt(const String& bundlePath, const ProdigyUpgradeQualificationReceipt& receipt)
{
  String path = {}, encoded = {}, caseName = receipt.caseName;
  prodigyUpgradeQualificationReceiptPath(bundlePath, receipt.sourceBundleSHA256, caseName.c_str(), path);
  prodigyEncodeUpgradeQualificationReceipt(receipt, encoded);
  std::filesystem::create_directories(std::filesystem::path(path.c_str()).parent_path());
  std::ofstream(path.c_str(), std::ios::binary | std::ios::trunc).write(reinterpret_cast<const char *>(encoded.data()), encoded.size());
}

static void testReceiptAndGate(void)
{
  String encoded = {}, failure = {};
  const ProdigyUpgradeQualificationReceipt receipt = passingReceipt("serial-normal");
  prodigyEncodeUpgradeQualificationReceipt(receipt, encoded);
  ProdigyUpgradeQualificationReceipt parsed = {};
  expect(prodigyParseUpgradeQualificationReceipt(encoded, parsed, &failure) &&
             prodigyUpgradeQualificationReceiptAdmits(parsed, qualificationPair(), "serial-normal", &failure),
         "canonical passing receipt round-trips and admits its exact pair");

  String reordered = {};
  reordered.assign(encoded);
  reordered.append("result=pass\n"_ctv);
  expect(!prodigyParseUpgradeQualificationReceipt(reordered, parsed, &failure), "receipt parser rejects extra fields");
  String noncanonical = {};
  {
    std::string bytes(reinterpret_cast<const char *>(encoded.data()), encoded.size());
    bytes.replace(bytes.find("probeSamples=120"), std::strlen("probeSamples=120"), "probeSamples=0120");
    noncanonical.assign(bytes.data(), bytes.size());
  }
  expect(!prodigyParseUpgradeQualificationReceipt(noncanonical, parsed, &failure), "receipt parser rejects noncanonical counters");

  ProdigyUpgradeQualificationReceipt failed = receipt;
  failed.probeFailures = 1;
  expect(!prodigyUpgradeQualificationReceiptAdmits(failed, qualificationPair(), "serial-normal", &failure),
         "receipt with a failed probe never admits");
  failed = receipt;
  failed.result = text("fail");
  expect(!prodigyUpgradeQualificationReceiptAdmits(failed, qualificationPair(), "serial-normal", &failure),
         "receipt without a pass result never admits");
  failed = receipt;
  failed.scenarioVersion = ProdigyUpgradeQualificationScenarioVersion + 1;
  expect(!prodigyUpgradeQualificationReceiptAdmits(failed, qualificationPair(), "serial-normal", &failure),
         "receipt from another scenario version never admits");
  ProdigyUpgradeQualificationPair otherSource = qualificationPair();
  otherSource.sourceBundleSHA256 = text(otherDigest);
  expect(!prodigyUpgradeQualificationReceiptAdmits(receipt, otherSource, "serial-normal", &failure),
         "receipt bound to another source release never admits");
  ProdigyUpgradeQualificationPair otherTarget = qualificationPair();
  otherTarget.targetBundleSHA256 = text(otherDigest);
  expect(!prodigyUpgradeQualificationReceiptAdmits(receipt, otherTarget, "serial-normal", &failure),
         "receipt bound to another candidate never admits");
  expect(!prodigyUpgradeQualificationReceiptAdmits(receipt, qualificationPair(), "controller-crash", &failure),
         "receipt for one case never stands in for another case");
  failed = receipt;
  failed.masterlessAtLeastMs = ProdigyUpgradeQualificationSerialNormalMasterlessBoundMs + 1;
  failed.masterlessAtMostMs = 2000;
  expect(!prodigyUpgradeQualificationReceiptAdmits(failed, qualificationPair(), "serial-normal", &failure),
         "serial-normal receipt with a masterless interval beyond the handoff bound never admits");
  failed = receipt;
  failed.masterSamples = 0;
  expect(!prodigyUpgradeQualificationReceiptAdmits(failed, qualificationPair(), "serial-normal", &failure),
         "receipt without master reachability samples never admits");
  failed = receipt;
  failed.masterSampleGapMs = ProdigyUpgradeQualificationMaximumMasterSampleGapMs + 1;
  expect(!prodigyUpgradeQualificationReceiptAdmits(failed, qualificationPair(), "serial-normal", &failure),
         "receipt whose master samples left a gap never admits");
  ProdigyUpgradeQualificationReceipt crashReceipt = passingReceipt("controller-crash");
  crashReceipt.masterlessAtLeastMs = 4000;
  crashReceipt.masterlessAtMostMs = 5000;
  expect(prodigyUpgradeQualificationReceiptAdmits(crashReceipt, qualificationPair(), "controller-crash", &failure),
         "a fault case records its masterless interval without the planned-handoff bound");

  const std::filesystem::path root = std::filesystem::temp_directory_path() /
      ("prodigy-upgrade-gate-" + std::to_string(::getpid()));
  std::filesystem::remove_all(root);
  std::filesystem::create_directories(root);
  String bundlePath = {};
  bundlePath.assign((root / "prodigy.x86_64.bundle.tar.zst").string().c_str());
  expect(!prodigyRequireUpgradeQualification(bundlePath, qualificationPair(), &failure),
         "gate rejects a candidate with no qualification receipts");
  writeReceipt(bundlePath, passingReceipt("serial-normal"));
  writeReceipt(bundlePath, passingReceipt("follower-link-flap"));
  expect(!prodigyRequireUpgradeQualification(bundlePath, qualificationPair(), &failure),
         "gate rejects a candidate missing one required fault case");
  writeReceipt(bundlePath, passingReceipt("controller-crash"));
  expect(prodigyRequireUpgradeQualification(bundlePath, qualificationPair(), &failure),
         "gate admits a candidate with every required case for this exact source");
  expect(!prodigyRequireUpgradeQualification(bundlePath, otherSource, &failure),
         "gate rejects the same candidate for a different source release");
  ProdigyUpgradeQualificationReceipt failedCrash = passingReceipt("controller-crash");
  failedCrash.probeFailures = 2;
  writeReceipt(bundlePath, failedCrash);
  expect(!prodigyRequireUpgradeQualification(bundlePath, qualificationPair(), &failure),
         "gate rejects a candidate whose fault case dropped probes");
  std::filesystem::remove_all(root);
}

// ---------------------------------------------------------------------------
// Evaluator over Mothership journals.

struct JournalScenario {
  String caseName = text("serial-normal");
  bool faultInjected = false;
  bool faultSucceeded = true;
  const char *faultMode = "flap";
  uint32_t faultIndex = 2; // followerA
  int64_t faultStart = 0, faultEnd = 0;
  // Probe failures: public endpoint index (1-based) and time.
  Vector<std::pair<uint32_t, int64_t>> failedProbes = {};
  int64_t probeGapStart = 0, probeGapEnd = 0;
  bool completion = true;
  bool secondIncarnation = false;
  uint32_t endpoints = 1;
  uint32_t probedEndpoints = 0; // 0: every endpoint
  // Topology: machines = master + followers + workers.
  uint32_t machines = 5;
  uint32_t expectedWorkers = 2;
  uint32_t reportWorkers = 2; // workers the coordinator actually transitioned
  // In-place continuity, observed by Mothership.
  uint32_t replacedMachine = 0;     // final PID differs on this machine index
  uint32_t namespaceMachine = 0;    // final network namespace differs
  uint32_t staleExecutableMachine = 0; // final executable is still the source
  uint32_t unobservedMachine = 0;   // no baseline runtime for this machine
  bool baselineAfterDispatch = false;
  uint64_t baselineDispatch = 71;   // the update that observed the baseline
  bool repeatedBaseline = false;
  const char *containersBaseline = "0x10,0x11";
  const char *containersFinal = "0x10,0x11";
  bool unknownContinuityRecord = false;
  // Primary balancer handoff.
  bool primaryBalancerDelta = false;
  uint32_t handoffMachine = 0; // 0: every machine when a delta is admitted
  ProdigyPrimaryBalancerHandoffReceipt::Phase handoffPhase = ProdigyPrimaryBalancerHandoffReceipt::Phase::committed;
  uint128_t handoffOperation = 0x1234;
  bool invalidHandoff = false;
  // Master reachability, sampled by Mothership every masterSampleStepMs from
  // the dispatch to completion. Samples in [unreachableStart, unreachableEnd]
  // reach no master; samples in (masterGapStart, masterGapEnd) are missing.
  bool masterJournal = true;
  int64_t masterSampleStepMs = 250;
  int64_t unreachableStart = 0, unreachableEnd = 0;
  int64_t masterGapStart = 0, masterGapEnd = 0;
  bool malformedMasterRecord = false;
  // Observations whose result never reached the journal, by their time.
  int64_t lostProbe = 0;
  int64_t lostMasterSample = 0;
  bool lostFault = false;
  // Further results in the fault journal; each gets its start.
  Vector<String> otherFaults = {};
  // Text behind the last whole record of the probe journal.
  const char *probeJournalTail = "";
  // The coordinator reports expectedFollowers=0 while workers transition and
  // its follower count only once the follower phase begins.
  bool followerCountAfterWorkers = false;
  // Nonzero: the final poll reports this follower count instead.
  uint32_t changedFollowerCount = 0;
  // Every Brain reaches the target before the promoted master manages its
  // workloads again.
  bool workloadsRecoverLate = false;
  bool completionWorkloadsHealthy = true;
  // Nonempty: these coordinator incarnations, in order, replace the single
  // serial report.
  Vector<ProdigyUpgradeRolloutReport> incarnations = {};
};

static bool workerReceiptKind(uint8_t kind)
{
  using Kind = ProdigyUpgradeRolloutReceiptKind;
  return kind == uint8_t(Kind::workerBundleStaged) || kind == uint8_t(Kind::workerTransitionIssued) ||
      kind == uint8_t(Kind::workerRegistration) || kind == uint8_t(Kind::workerStateUploaded);
}

static const char *machineAddress(uint32_t index)
{
  static const char *addresses[] = {"10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14"};
  return addresses[index - 1];
}

static const char *publicEndpoint(uint32_t index)
{
  static const char *addresses[] = {"198.18.0.1", "198.18.0.2"};
  return addresses[index - 1];
}

static ProdigyUpgradeQualificationVerdict evaluateScenario(const JournalScenario& scenario, String *buildFailure = nullptr)
{
  // Machine 1 = masterUUID, 2 = followerA, 3 = followerB, 4 = workerA, 5 = workerB.
  Vector<ProdigyUpgradeRolloutReport> reports = scenario.incarnations;
  if (reports.empty()) reports.push_back(serialReport(targetDigest, targetDigest, scenario.reportWorkers));
  ProdigyUpgradeQualificationJournals journals = {};
  journals.update.snprintf<"update dispatch=71 operationID=0x1234 targetBundleSHA256={} sourceBundleSHA256={} atMs=10000\n"_ctv>(
      String(targetDigest), String(sourceDigest));
  journals.update.snprintf_add<"update dispatch=70 operationID=0x9999 targetBundleSHA256={} sourceBundleSHA256={} atMs=500\n"_ctv>(
      String(otherDigest), String(sourceDigest));
  // Receipts are observed one per 500ms from 10200ms; repeated polls repeat
  // every receipt seen so far.
  int64_t transferAt = 0;
  size_t observed = 0;
  for (const ProdigyUpgradeRolloutReport& report : reports)
  for (size_t poll = 0; poll < report.receipts.size(); ++poll, ++observed)
  {
    const int64_t observedAt = 10200 + int64_t(observed) * 500;
    uint64_t followers = 2;
    if (scenario.followerCountAfterWorkers && workerReceiptKind(report.receipts[poll].kind)) followers = 0;
    if (scenario.changedFollowerCount != 0 && poll + 1 == report.receipts.size()) followers = scenario.changedFollowerCount;
    for (size_t index = 0; index <= poll; ++index)
    {
      const ProdigyUpgradeRolloutReceipt& receipt = report.receipts[index];
      String member = {}, coordinator = {};
      member.assignItoh(receipt.brainUUID);
      coordinator.assignItoh(report.coordinatorUUID);
      journals.rollout.snprintf_add<"receipt observedAtMs={itoa} coordinator={} coordinatorBootNs={itoa} expectedFollowers={itoa} expectedWorkers={itoa} target={} sequence={itoa} kind={itoa} member={} machine={} memberBootNs={itoa} authorityGeneration=7 bundle={}"_ctv>(
          uint64_t(observedAt), coordinator, uint64_t(report.coordinatorBootNs), followers, uint64_t(report.expectedWorkers), String(targetDigest), receipt.sequence, uint64_t(receipt.kind), member, member,
          uint64_t(receipt.memberBootNs), receipt.bundleSHA256.empty() ? String("-"_ctv) : receipt.bundleSHA256);
      if (report.resumed())
      {
        String resumedFrom = {};
        resumedFrom.assignItoh(report.resumedFromCoordinatorUUID);
        journals.rollout.snprintf_add<" resumedFrom={} resumedFromBootNs={itoa}"_ctv>(
            resumedFrom, uint64_t(report.resumedFromCoordinatorBootNs));
      }
      journals.rollout.append("\n"_ctv);
    }
    if (report.receipts[poll].kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::masterTransferIssued)) transferAt = observedAt;
  }
  if (scenario.secondIncarnation)
  {
    journals.rollout.snprintf_add<"receipt observedAtMs=30000 coordinator=0xb2 coordinatorBootNs=9 expectedFollowers=2 expectedWorkers=2 target={} sequence=1 kind=1 member=0xa1 machine=0xa1 memberBootNs=1 authorityGeneration=8 bundle=-\n"_ctv>(
        String(targetDigest));
  }
  const int64_t completedAt = transferAt + 2000;
  journals.cluster.snprintf_add<"cluster observedAtMs={itoa} brains=3 brainsReady=2 bundle=- workloadsHealthy=0\n"_ctv>(uint64_t(transferAt + 1000));
  // Every Brain is on the target while the promoted master's inventory
  // barrier still holds its workloads.
  if (scenario.workloadsRecoverLate)
    journals.cluster.snprintf_add<"cluster observedAtMs={itoa} brains=3 brainsReady=3 bundle={} workloadsHealthy=0\n"_ctv>(
        uint64_t(transferAt + 1500), String(targetDigest));
  if (scenario.completion)
    journals.cluster.snprintf_add<"cluster observedAtMs={itoa} brains=3 brainsReady=3 bundle={} workloadsHealthy={itoa}\n"_ctv>(
        uint64_t(completedAt), String(targetDigest), uint64_t(scenario.completionWorkloadsHealthy ? 1 : 0));
  for (int64_t at = 8000; at <= completedAt + 5000; at += 250)
  {
    if (scenario.probeGapStart != 0 && at > scenario.probeGapStart && at < scenario.probeGapEnd) continue;
    const uint32_t probed = scenario.probedEndpoints == 0 ? scenario.endpoints : scenario.probedEndpoints;
    for (uint32_t index = 1; index <= probed; ++index)
    {
      // The fault interrupts client traffic through the balancer until it ends.
      bool success = true;
      if (scenario.faultInjected && at >= scenario.faultStart && at < scenario.faultEnd) success = false;
      for (const auto& failed : scenario.failedProbes)
        if (failed.first == index && failed.second == at) success = false;
      const uint64_t id = uint64_t(at) * 10 + index;
      journals.probes.snprintf_add<"start id={itoa} atMs={itoa}\n"_ctv>(id, uint64_t(at));
      if (at == scenario.lostProbe) continue;
      journals.probes.snprintf_add<"probe id={itoa} atMs={itoa} address={} port=19090 success={itoa}\n"_ctv>(
          id, uint64_t(at), String(publicEndpoint(index)), uint64_t(success ? 1 : 0));
    }
  }
  journals.probes.append(String(scenario.probeJournalTail));
  for (int64_t at = 10000; scenario.masterJournal && at <= completedAt; at += scenario.masterSampleStepMs)
  {
    if (scenario.masterGapStart != 0 && at > scenario.masterGapStart && at < scenario.masterGapEnd) continue;
    const bool reachable = !(scenario.unreachableStart != 0 && at >= scenario.unreachableStart && at <= scenario.unreachableEnd);
    journals.master.snprintf_add<"start id={itoa} atMs={itoa}\n"_ctv>(uint64_t(at), uint64_t(at));
    if (at == scenario.lostMasterSample) continue;
    journals.master.snprintf_add<"master id={itoa} observedAtMs={itoa} reachable={itoa} coordinator={}\n"_ctv>(
        uint64_t(at), uint64_t(at), uint64_t(reachable ? 1 : 0), String(reachable ? "0xa0" : "0x0"));
  }
  if (scenario.malformedMasterRecord) journals.master.append("start id=1 atMs=12000\nmaster id=1 observedAtMs=12000 reachable=1 coordinator=0x0\n"_ctv);
  if (scenario.lostFault) journals.faults.append("start id=1 atMs=9000\n"_ctv);
  if (scenario.faultInjected)
    journals.faults.snprintf_add<"start id=2 atMs={itoa}\nfault id=2 mode={} indices={itoa} startMs={itoa} endMs={itoa} success={itoa}\n"_ctv>(
        uint64_t(scenario.faultStart),
        String(scenario.faultMode), uint64_t(scenario.faultIndex), uint64_t(scenario.faultStart), uint64_t(scenario.faultEnd),
        uint64_t(scenario.faultSucceeded ? 1 : 0));

  for (size_t index = 0; index < scenario.otherFaults.size(); ++index)
    journals.faults.snprintf_add<"start id={itoa} atMs=9000\nfault id={itoa} {}\n"_ctv>(
        uint64_t(10 + index), uint64_t(10 + index), scenario.otherFaults[index]);

  // Continuity baseline, journaled by Mothership before dispatch (10000ms).
  // The observation of a previous update is no baseline.
  auto runtimeLine = [&](uint64_t dispatch, uint64_t at, uint32_t index, uint64_t pid, uint64_t net, const char *exe) {
    journals.continuity.snprintf_add<"runtime dispatch={itoa} observedAtMs={itoa} machine={itoa} pid={itoa} start={itoa} mnt={itoa} net={itoa} cgroup={itoa} exe={}\n"_ctv>(
        dispatch, at, uint64_t(index), pid, uint64_t(5000 + index), uint64_t(4026531840ull + index), net, uint64_t(4026531900ull + index),
        String(exe));
  };
  const uint64_t baselineAt = scenario.baselineAfterDispatch ? 10001 : 9000;
  for (uint32_t index = 1; index <= scenario.machines; ++index)
  {
    if (index == scenario.unobservedMachine) continue;
    runtimeLine(70, 100, index, 99, 1, otherDigest);
    runtimeLine(scenario.baselineDispatch, baselineAt, index, 100 + index, 4026532000ull + index, sourceExecutable);
  }
  if (scenario.repeatedBaseline)
    runtimeLine(scenario.baselineDispatch, baselineAt, 1, 101, 4026532001ull, sourceExecutable);
  journals.continuity.append("containers dispatch=70 observedAtMs=100 set=0x99\n"_ctv);
  journals.continuity.snprintf_add<"containers dispatch={itoa} observedAtMs={itoa} set={}\n"_ctv>(
      scenario.baselineDispatch, baselineAt, String(scenario.containersBaseline));
  if (scenario.unknownContinuityRecord) journals.continuity.append("process dispatch=71 observedAtMs=9000 machine=1\n"_ctv);

  ProdigyUpgradeQualificationInput input = {};
  input.caseName = scenario.caseName;
  input.targetBundleSHA256 = text(targetDigest);
  for (uint32_t index = 1; index <= scenario.machines; ++index) input.machineAddresses.push_back(text(machineAddress(index)));
  for (uint32_t index = 1; index <= scenario.endpoints; ++index) input.endpointAddresses.push_back(text(publicEndpoint(index)));
  const uint128_t uuids[] = {masterUUID, followerA, followerB, workerA, workerB};
  for (uint32_t index = 1; index <= scenario.machines; ++index) input.machineUUIDs.push_back(uuids[index - 1]);
  input.expectedFollowers = 2;
  input.expectedWorkers = scenario.expectedWorkers;
  input.finalClusterOnTarget = true;
  input.finalWorkloadsHealthy = true;
  input.sourceExecutableSHA256 = text(sourceExecutable);
  input.targetExecutableSHA256 = text(targetExecutable);
  const bool crashCase = scenario.caseName.equal("controller-crash"_ctv);
  for (uint32_t index = 1; index <= scenario.machines; ++index)
  {
    ProdigyUpgradeQualificationRuntime runtime = {};
    runtime.machineIndex = index;
    runtime.pid = 100 + index;
    runtime.startTime = 5000 + index;
    runtime.mountNamespace = 4026531840ull + index;
    runtime.networkNamespace = 4026532000ull + index;
    runtime.cgroupNamespace = 4026531900ull + index;
    runtime.executableSHA256 = text(index == scenario.staleExecutableMachine ? sourceExecutable : targetExecutable);
    // The deliberately crashed coordinator restarts as a new process.
    if (index == scenario.replacedMachine || (crashCase && index == scenario.faultIndex))
    {
      runtime.pid += 1000;
      runtime.startTime += 1000;
    }
    if (index == scenario.namespaceMachine) runtime.networkNamespace += 1;
    input.runtimeFinal.push_back(runtime);
  }
  input.containersFinal = text(scenario.containersFinal);
  input.primaryBalancerDelta = scenario.primaryBalancerDelta;
  for (uint32_t index = 1; index <= scenario.machines; ++index)
  {
    ProdigyUpgradeQualificationMachineHandoff handoff = {};
    handoff.machineIndex = index;
    const bool holds = scenario.primaryBalancerDelta ? (scenario.handoffMachine == 0 || scenario.handoffMachine != index)
                                                     : scenario.handoffMachine == index;
    if (holds)
    {
      handoff.state = ProdigyUpgradeQualificationHandoffState::valid;
      handoff.record.sourceBundleSHA256 = text(sourceDigest);
      handoff.record.targetBundleSHA256 = text(targetDigest);
      handoff.record.receipt.operationID = scenario.handoffOperation;
      handoff.record.receipt.phase = scenario.handoffPhase;
    }
    if (scenario.invalidHandoff && index == 1) handoff.state = ProdigyUpgradeQualificationHandoffState::invalid;
    input.handoffs.push_back(handoff);
  }
  String failure = {};
  input.operationID = 0x1234;
  if (!prodigyBuildUpgradeQualificationInput(journals, text("0x1234"), 0x99, input, failure))
  {
    if (buildFailure) *buildFailure = failure;
    ProdigyUpgradeQualificationVerdict verdict = {};
    verdict.failure = failure;
    return verdict;
  }
  return prodigyEvaluateUpgradeQualification(input);
}

// controller-crash as it happens: the coordinator (masterUUID) crashes after
// followerA is ready and followerB's transition was issued. followerA, already
// on the target, is promoted and resumes: followerB registers on the target,
// the restarted former coordinator is staged and moved, and the resumed
// coordinator records its own transfer with its verified target digest.
static Vector<ProdigyUpgradeRolloutReport> resumedCrashIncarnations(void)
{
  using Kind = ProdigyUpgradeRolloutReceiptKind;
  ProdigyUpgradeRolloutReport first = serialReport();
  Vector<ProdigyUpgradeRolloutReceipt> kept = {};
  for (const ProdigyUpgradeRolloutReceipt& receipt : first.receipts)
  {
    if (receipt.brainUUID == followerB && receipt.kind != uint8_t(Kind::bundleStaged) &&
        receipt.kind != uint8_t(Kind::followerTransitionIssued)) continue;
    if (receipt.kind == uint8_t(Kind::masterTransferIssued)) continue;
    kept.push_back(receipt);
  }
  first.receipts = kept;

  ProdigyUpgradeRolloutReceiptLog log = {};
  int64_t now = 5000;
  log.record(Kind::registration, followerB, followerB, 3, ++now, 9, String());
  log.record(Kind::installedBundleDigestVerified, followerB, followerB, 3, ++now, 9, text(targetDigest));
  log.record(Kind::stateUploaded, followerB, followerB, 3, ++now, 9, String());
  log.record(Kind::authorityAcknowledged, followerB, followerB, 3, ++now, 9, String());
  log.record(Kind::followerReady, followerB, followerB, 3, ++now, 9, String());
  log.record(Kind::bundleStaged, masterUUID, masterUUID, 4, ++now, 9, String());
  log.record(Kind::bundleStaged, followerA, followerA, 9, ++now, 9, text(targetDigest));
  recordFollower(log, masterUUID, targetDigest, now);
  log.record(Kind::masterTransferIssued, followerA, followerA, 9, ++now, 9, text(targetDigest));
  ProdigyUpgradeRolloutReport second = {};
  second.clusterUUID = 0x99;
  second.coordinatorUUID = followerA;
  second.coordinatorBootNs = 9;
  second.master = true;
  second.expectedFollowers = 2;
  second.expectedWorkers = 2;
  second.targetBundleSHA256 = text(targetDigest);
  second.resumedFromCoordinatorUUID = masterUUID;
  second.resumedFromCoordinatorBootNs = 1;
  second.receipts = log.receipts;
  Vector<ProdigyUpgradeRolloutReport> reports = {};
  reports.push_back(first);
  reports.push_back(second);
  return reports;
}

static void testResumedCoordinatorReceipts(void)
{
  using Kind = ProdigyUpgradeRolloutReceiptKind;
  const Vector<ProdigyUpgradeRolloutReport> reports = resumedCrashIncarnations();
  String failure = {};
  expect(prodigyValidateSerialRolloutReceipts(reports[0], false, &failure) &&
             prodigyValidateSerialRolloutReceipts(reports[1], false, &failure),
         "resumed rollout: the failed and the resumed coordinator logs both obey the serial contract");

  auto rejected = [&](ProdigyUpgradeRolloutReport report, const char *reason) {
    String why = {};
    return !prodigyValidateSerialRolloutReceipts(report, false, &why) && why.equal(reason, std::strlen(reason));
  };
  auto transfer = [](ProdigyUpgradeRolloutReport& report) -> ProdigyUpgradeRolloutReceipt& {
    for (ProdigyUpgradeRolloutReceipt& receipt : report.receipts)
      if (receipt.kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::masterTransferIssued)) return receipt;
    return report.receipts.back();
  };
  ProdigyUpgradeRolloutReport other = reports[1];
  transfer(other).brainUUID = followerB;
  expect(rejected(other, "master transfer names a member other than the coordinator incarnation"),
         "resumed rollout: a transfer naming another Brain is refused");
  ProdigyUpgradeRolloutReport staleBoot = reports[1];
  transfer(staleBoot).memberBootNs = 1;
  expect(rejected(staleBoot, "master transfer names a member other than the coordinator incarnation"),
         "resumed rollout: a transfer naming another boot of the coordinator is refused");
  ProdigyUpgradeRolloutReport undigested = reports[1];
  transfer(undigested).bundleSHA256.clear();
  expect(rejected(undigested, "resumed master transfer lacks the coordinator's verified target digest"),
         "resumed rollout: a transfer without the verified target digest is refused");
  ProdigyUpgradeRolloutReport wrongDigest = reports[1];
  transfer(wrongDigest).bundleSHA256 = text(otherDigest);
  expect(rejected(wrongDigest, "resumed master transfer lacks the coordinator's verified target digest"),
         "resumed rollout: a transfer naming another digest is refused");
  ProdigyUpgradeRolloutReport unready = reports[1];
  for (size_t index = 0; index < unready.receipts.size(); ++index)
    if (unready.receipts[index].kind == uint8_t(Kind::followerReady) && unready.receipts[index].brainUUID == masterUUID)
    {
      unready.receipts.erase(unready.receipts.begin() + index);
      break;
    }
  expect(!prodigyValidateSerialRolloutReceipts(unready, false, &failure),
         "resumed rollout: a transfer before the moved former coordinator is ready is refused");
  ProdigyUpgradeRolloutReport unregistered = reports[1];
  for (size_t index = 0; index < unregistered.receipts.size(); ++index)
    if (unregistered.receipts[index].kind == uint8_t(Kind::followerReady) &&
        unregistered.receipts[index].brainUUID == followerB)
    {
      unregistered.receipts.erase(unregistered.receipts.begin() + index);
      break;
    }
  expect(rejected(unregistered, "resumed master transfer issued before every registered Brain was ready"),
         "resumed rollout: a transfer before an inherited target Brain is ready is refused");
  ProdigyUpgradeRolloutReport untouched = reports[1];
  Vector<ProdigyUpgradeRolloutReceipt> withoutFormer = {};
  for (const ProdigyUpgradeRolloutReceipt& receipt : untouched.receipts)
    if (receipt.brainUUID != masterUUID) withoutFormer.push_back(receipt);
  untouched.receipts = withoutFormer;
  expect(rejected(untouched, "resumed master transfer issued before the failed coordinator was ready on the target"),
         "resumed rollout: a transfer that never moved the failed coordinator is refused");
  ProdigyUpgradeRolloutReport self = reports[1];
  self.resumedFromCoordinatorUUID = self.coordinatorUUID;
  self.resumedFromCoordinatorBootNs = self.coordinatorBootNs;
  expect(rejected(self, "resumed rollout report does not name a different failed coordinator incarnation"),
         "resumed rollout: an incarnation cannot resume from itself");
  ProdigyUpgradeRolloutReport oldVersion = reports[1];
  oldVersion.version = 2;
  expect(!prodigyValidateSerialRolloutReceipts(oldVersion, false, &failure),
         "resumed rollout: a version 2 report cannot claim a resume");
  ProdigyUpgradeRolloutReport normal = serialReport();
  transfer(normal).brainUUID = followerA;
  expect(rejected(normal, "master transfer names a member other than the coordinator incarnation"),
         "an ordinary transfer receipt must name the coordinator itself");
  ProdigyUpgradeRolloutReport digested = serialReport();
  transfer(digested).bundleSHA256 = text(targetDigest);
  expect(rejected(digested, "relinquishing master transfer claims a resumed coordinator's digest"),
         "a relinquishing transfer cannot pass itself off as a resumed one");

  // The report round-trips its resumed predecessor at version 3 only.
  String bytes = {};
  ProdigyUpgradeRolloutReport encoded = reports[1];
  BitseryEngine::serialize(bytes, encoded);
  ProdigyUpgradeRolloutReport decoded = {};
  expect(BitseryEngine::deserializeSafe(bytes, decoded) && decoded.version == 3 &&
             decoded.resumedFromCoordinatorUUID == masterUUID && decoded.resumedFromCoordinatorBootNs == 1,
         "rollout report version 3 carries the resumed coordinator identity");
  ProdigyUpgradeRolloutReport v2 = serialReport();
  v2.version = 2;
  bytes.clear();
  BitseryEngine::serialize(bytes, v2);
  decoded = {};
  expect(BitseryEngine::deserializeSafe(bytes, decoded) && decoded.version == 2 && !decoded.resumed() &&
             prodigyUpgradeRolloutReportVersionSupported(2) && !prodigyUpgradeRolloutReportVersionSupported(4),
         "a version 2 rollout report from a source-version master stays readable");
}

static int64_t firstFollowerReadyObservedAt(void)
{
  const ProdigyUpgradeRolloutReport report = serialReport();
  for (size_t index = 0; index < report.receipts.size(); ++index)
    if (report.receipts[index].kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::followerReady)) return 10200 + int64_t(index) * 500;
  return 0;
}

// evaluateScenario has Mothership observe completion 2000ms after the transfer.
static int64_t completionObservedAt(void)
{
  const ProdigyUpgradeRolloutReport report = serialReport();
  for (size_t index = 0; index < report.receipts.size(); ++index)
    if (report.receipts[index].kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::masterTransferIssued))
      return 10200 + int64_t(index) * 500 + 2000;
  return 0;
}

static void testEvaluator(void)
{
  JournalScenario normal = {};
  String normalBuildFailure = {};
  ProdigyUpgradeQualificationVerdict verdict = evaluateScenario(normal, &normalBuildFailure);
  if (!verdict.pass)
    std::fprintf(stderr, "serial-normal fixture failure: %s %s\n", normalBuildFailure.c_str(), verdict.failure.c_str());
  expect(verdict.pass && verdict.followerTransitions == 2 && verdict.probeFailures == 0 && verdict.probeSamples > 0,
         "serial-normal with continuous successful probes passes");

  JournalScenario dropped = normal;
  dropped.failedProbes.push_back({1, 12000});
  verdict = evaluateScenario(dropped);
  expect(!verdict.pass && verdict.probeFailures == 1, "one failed probe during the rollout fails serial-normal");

  JournalScenario gap = normal;
  gap.probeGapStart = 12000;
  gap.probeGapEnd = 16000;
  expect(!evaluateScenario(gap).pass, "a probe gap longer than the bound fails qualification");

  JournalScenario stopped = normal;
  stopped.probeGapStart = completionObservedAt() - 4000;
  stopped.probeGapEnd = completionObservedAt() + 1;
  verdict = evaluateScenario(stopped);
  expect(!verdict.pass && verdict.failure == "probe stream has a gap during the rollout"_ctv,
         "probes that stop before the rollout completes fail qualification");

  JournalScenario incomplete = normal;
  incomplete.completion = false;
  expect(!evaluateScenario(incomplete).pass, "a rollout Mothership never observed completing fails qualification");

  JournalScenario unexpectedFault = normal;
  unexpectedFault.faultInjected = true;
  unexpectedFault.faultStart = firstFollowerReadyObservedAt() + 100;
  unexpectedFault.faultEnd = unexpectedFault.faultStart + 1000;
  expect(!evaluateScenario(unexpectedFault).pass, "serial-normal rejects an injected fault");

  JournalScenario flap = normal;
  flap.caseName = text("follower-link-flap");
  flap.faultInjected = true;
  flap.faultIndex = 2;
  flap.faultStart = firstFollowerReadyObservedAt() + 100;
  flap.faultEnd = flap.faultStart + 1500;
  verdict = evaluateScenario(flap);
  expect(verdict.pass && verdict.faultExcusedFailures > 0 && verdict.probeFailures == 0,
         "follower link flap excuses public endpoint failures only during its outage");

  JournalScenario failedFlap = flap;
  failedFlap.faultSucceeded = false;
  verdict = evaluateScenario(failedFlap);
  expect(!verdict.pass && verdict.failure == "the test provider failed to inject the fault"_ctv,
         "a fault the provider failed to inject does not qualify a fault case");
  JournalScenario failedUnexpected = unexpectedFault;
  failedUnexpected.faultSucceeded = false;
  expect(!evaluateScenario(failedUnexpected).pass, "serial-normal rejects a failed fault too");

  JournalScenario collateral = flap;
  const int64_t afterRecovery = flap.faultEnd + 1000 - (flap.faultEnd + 1000) % 250;
  collateral.failedProbes.push_back({1, afterRecovery});
  expect(!evaluateScenario(collateral).pass, "a public endpoint failure after it recovered from the fault fails qualification");

  JournalScenario twoEndpoints = normal;
  twoEndpoints.endpoints = 2;
  expect(evaluateScenario(twoEndpoints).pass, "every registered public endpoint sampled continuously passes");
  JournalScenario unprobedEndpoint = twoEndpoints;
  unprobedEndpoint.probedEndpoints = 1;
  expect(!evaluateScenario(unprobedEndpoint).pass, "a registered public endpoint that was never probed fails qualification");
  JournalScenario noEndpoints = normal;
  noEndpoints.endpoints = 0;
  expect(!evaluateScenario(noEndpoints).pass, "a run with no balancer-served public endpoint fails qualification");

  JournalScenario wrongMachine = flap;
  wrongMachine.faultIndex = 3;
  expect(!evaluateScenario(wrongMachine).pass, "a link fault on a follower other than the first transitioned one is rejected");

  JournalScenario early = flap;
  early.faultStart = 10100;
  early.faultEnd = 10600;
  expect(!evaluateScenario(early).pass, "a fault before the first follower's ready receipt is rejected");

  JournalScenario wrongMode = flap;
  wrongMode.faultMode = "crash";
  expect(!evaluateScenario(wrongMode).pass, "fault mode must match the qualification case");

  JournalScenario crash = normal;
  crash.caseName = text("controller-crash");
  crash.faultInjected = true;
  crash.faultMode = "crash";
  crash.faultIndex = 1;
  crash.faultStart = firstFollowerReadyObservedAt() + 100;
  crash.faultEnd = crash.faultStart + 2000;
  expect(evaluateScenario(crash).pass, "controller crash of the coordinator interrupting clients only during the crash passes");

  // The real controller-crash: a promoted target follower resumes the rollout.
  JournalScenario resumed = crash;
  resumed.incarnations = resumedCrashIncarnations();
  String resumedFailure = {};
  verdict = evaluateScenario(resumed, &resumedFailure);
  if (!verdict.pass)
    std::fprintf(stderr, "resumed controller-crash fixture failure: %s %s\n", resumedFailure.c_str(), verdict.failure.c_str());
  expect(verdict.pass && verdict.followerTransitions == 3,
         "controller crash resumed on the target by a promoted follower passes");
  JournalScenario unanchored = resumed;
  unanchored.incarnations[1].resumedFromCoordinatorUUID = followerB;
  verdict = evaluateScenario(unanchored);
  expect(!verdict.pass && verdict.failure == "resumed rollout coordinator names no earlier observed incarnation"_ctv,
         "a resumed coordinator must continue an incarnation Mothership observed");
  JournalScenario unanchoredBoot = resumed;
  unanchoredBoot.incarnations[1].resumedFromCoordinatorBootNs = 2;
  expect(!evaluateScenario(unanchoredBoot).pass, "a resumed coordinator must name the failed incarnation's exact boot");
  JournalScenario borrowedTransfer = resumed;
  for (ProdigyUpgradeRolloutReceipt& receipt : borrowedTransfer.incarnations[1].receipts)
    if (receipt.kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::masterTransferIssued)) receipt.brainUUID = masterUUID;
  expect(!evaluateScenario(borrowedTransfer).pass, "a resumed transfer claiming the failed coordinator's handoff fails");
  JournalScenario unresumedSecond = resumed;
  unresumedSecond.incarnations[1].resumedFromCoordinatorUUID = 0;
  unresumedSecond.incarnations[1].resumedFromCoordinatorBootNs = 0;
  expect(!evaluateScenario(unresumedSecond).pass,
         "a promoted Brain that never relinquished cannot claim the transfer without declaring its resume");

  JournalScenario crashFollower = crash;
  crashFollower.faultIndex = 3;
  expect(!evaluateScenario(crashFollower).pass, "a crash fault must target the rollout coordinator");

  JournalScenario changedCoordinator = normal;
  changedCoordinator.secondIncarnation = true;
  expect(!evaluateScenario(changedCoordinator).pass, "serial-normal rejects a coordinator change");

  // Workers and topology.
  JournalScenario oneWorker = normal;
  oneWorker.machines = 4;
  oneWorker.expectedWorkers = 1;
  oneWorker.reportWorkers = 1;
  expect(!evaluateScenario(oneWorker).pass, "a topology with fewer than two worker machines fails qualification");
  JournalScenario uncountedMachine = normal;
  uncountedMachine.expectedWorkers = 3;
  expect(!evaluateScenario(uncountedMachine).pass, "a worker count that does not account for every machine fails");

  // In-place continuity.
  JournalScenario replaced = normal;
  replaced.replacedMachine = 4;
  expect(!evaluateScenario(replaced).pass, "a worker whose Prodigy process was replaced fails in-place continuity");
  JournalScenario replacedFollower = normal;
  replacedFollower.replacedMachine = 2;
  expect(!evaluateScenario(replacedFollower).pass, "a follower whose Prodigy process was replaced fails in-place continuity");
  JournalScenario crashReplacedOther = crash;
  crashReplacedOther.replacedMachine = 3;
  expect(!evaluateScenario(crashReplacedOther).pass, "controller-crash excuses only the crashed coordinator's new process");
  JournalScenario leftNamespace = normal;
  leftNamespace.namespaceMachine = 5;
  expect(!evaluateScenario(leftNamespace).pass, "a Prodigy process in a different network namespace fails continuity");
  JournalScenario crashLeftNamespace = crash;
  crashLeftNamespace.namespaceMachine = 1;
  expect(!evaluateScenario(crashLeftNamespace).pass, "a crashed coordinator must restart inside its machine namespaces");
  JournalScenario staleExecutable = normal;
  staleExecutable.staleExecutableMachine = 5;
  expect(!evaluateScenario(staleExecutable).pass, "a machine still executing the source Prodigy fails qualification");
  JournalScenario unobserved = normal;
  unobserved.unobservedMachine = 3;
  expect(!evaluateScenario(unobserved).pass, "a machine without a pre-dispatch runtime observation fails qualification");
  JournalScenario lateBaseline = normal;
  lateBaseline.baselineAfterDispatch = true;
  expect(!evaluateScenario(lateBaseline).pass, "continuity observed only after dispatch is not a baseline");
  JournalScenario otherBaseline = normal;
  otherBaseline.baselineDispatch = 72;
  expect(!evaluateScenario(otherBaseline).pass, "continuity observed for another update is not a baseline, however recent");
  JournalScenario repeatedBaseline = normal;
  repeatedBaseline.repeatedBaseline = true;
  expect(!evaluateScenario(repeatedBaseline).pass, "two baselines of one machine for one update are rejected");
  JournalScenario lostContainer = normal;
  lostContainer.containersFinal = "0x10";
  expect(!evaluateScenario(lostContainer).pass, "a container lost during the in-place upgrade fails qualification");
  JournalScenario replacedContainer = normal;
  replacedContainer.containersFinal = "0x10,0x12";
  expect(!evaluateScenario(replacedContainer).pass, "a container replaced during the in-place upgrade fails qualification");
  JournalScenario noContainers = normal;
  noContainers.containersBaseline = "-";
  noContainers.containersFinal = "-";
  expect(!evaluateScenario(noContainers).pass, "a run with no container to keep running proves nothing");
  JournalScenario crashRescheduled = crash;
  crashRescheduled.containersFinal = "0x10,0x12";
  expect(evaluateScenario(crashRescheduled).pass, "controller-crash may reschedule containers but must stay healthy");
  JournalScenario unknownRecord = normal;
  unknownRecord.unknownContinuityRecord = true;
  String continuityFailure = {};
  expect(!evaluateScenario(unknownRecord, &continuityFailure).pass && !continuityFailure.empty(),
         "an unknown continuity record fails closed");

  // Primary balancer handoff phase.
  JournalScenario delta = normal;
  delta.primaryBalancerDelta = true;
  expect(evaluateScenario(delta).pass, "an admitted balancer delta committed on every machine passes");
  JournalScenario deltaVerified = delta;
  deltaVerified.handoffPhase = ProdigyPrimaryBalancerHandoffReceipt::Phase::verified;
  expect(evaluateScenario(deltaVerified).pass, "an admitted balancer delta verified on every machine passes");
  for (ProdigyPrimaryBalancerHandoffReceipt::Phase phase : {ProdigyPrimaryBalancerHandoffReceipt::Phase::prepared,
                                                             ProdigyPrimaryBalancerHandoffReceipt::Phase::applied,
                                                             ProdigyPrimaryBalancerHandoffReceipt::Phase::rolledBack})
  {
    JournalScenario unfinished = delta;
    unfinished.handoffPhase = phase;
    expect(!evaluateScenario(unfinished).pass, "a balancer handoff left prepared, applied or rolled back fails qualification");
  }
  JournalScenario deltaMissing = delta;
  deltaMissing.handoffMachine = 4;
  expect(!evaluateScenario(deltaMissing).pass, "a machine without the admitted balancer handoff fails qualification");
  JournalScenario deltaOtherOperation = delta;
  deltaOtherOperation.handoffOperation = 0x5555;
  expect(!evaluateScenario(deltaOtherOperation).pass, "a balancer handoff for another operation does not satisfy this one");
  JournalScenario unadmitted = normal;
  unadmitted.handoffMachine = 2;
  expect(!evaluateScenario(unadmitted).pass, "a balancer handoff the operation did not admit fails qualification");
  JournalScenario staleUnfinished = normal;
  staleUnfinished.handoffMachine = 2;
  staleUnfinished.handoffOperation = 0x5555;
  staleUnfinished.handoffPhase = ProdigyPrimaryBalancerHandoffReceipt::Phase::applied;
  expect(!evaluateScenario(staleUnfinished).pass, "an unfinished handoff from another operation fails qualification");
  JournalScenario staleFinished = staleUnfinished;
  staleFinished.handoffPhase = ProdigyPrimaryBalancerHandoffReceipt::Phase::committed;
  expect(evaluateScenario(staleFinished).pass, "a committed handoff from an earlier operation does not block qualification");
  JournalScenario invalidJournal = normal;
  invalidJournal.invalidHandoff = true;
  expect(!evaluateScenario(invalidJournal).pass, "an unreadable balancer handoff journal fails closed");

  // Master reachability. A single sample that reaches no master proves no
  // masterless interval; two consecutive ones prove one longer than the
  // planned-handoff bound.
  verdict = evaluateScenario(normal);
  expect(verdict.pass && verdict.masterSamples > 0 && verdict.masterlessAtLeastMs == 0 && verdict.masterlessAtMostMs == 0 &&
             verdict.masterSampleGapMs == 250,
         "serial-normal with a master reachable at every sample records no masterless interval");
  JournalScenario blip = normal;
  blip.unreachableStart = blip.unreachableEnd = 12000;
  verdict = evaluateScenario(blip);
  expect(verdict.pass && verdict.masterlessAtLeastMs == 0 && verdict.masterlessAtMostMs == 500,
         "one sample without a reachable master stays within the planned-handoff bound");
  JournalScenario masterless = normal;
  masterless.unreachableStart = 12000;
  masterless.unreachableEnd = 12250;
  verdict = evaluateScenario(masterless);
  expect(!verdict.pass && verdict.masterlessAtLeastMs == 250 && verdict.masterlessAtMostMs == 750,
         "serial-normal fails when Mothership proves the cluster masterless beyond the planned-handoff bound");
  JournalScenario crashMasterless = crash;
  crashMasterless.unreachableStart = crash.faultStart;
  crashMasterless.unreachableEnd = crash.faultStart + 1500;
  verdict = evaluateScenario(crashMasterless);
  expect(verdict.pass && verdict.masterlessAtLeastMs >= 1250,
         "controller-crash records the masterless interval its fault causes");
  JournalScenario unsampled = normal;
  unsampled.masterJournal = false;
  expect(!evaluateScenario(unsampled).pass, "a rollout without master reachability samples fails qualification");
  JournalScenario masterGap = normal;
  masterGap.masterGapStart = 12000;
  masterGap.masterGapEnd = 16000;
  expect(!evaluateScenario(masterGap).pass, "a gap in master reachability samples fails qualification");
  JournalScenario workersFirst = normal;
  workersFirst.followerCountAfterWorkers = true;
  expect(evaluateScenario(workersFirst).pass,
         "a coordinator that reports its follower count once the follower phase begins still qualifies");
  JournalScenario recounted = normal;
  recounted.changedFollowerCount = 1;
  String recountFailure = {};
  expect(!evaluateScenario(recounted, &recountFailure).pass &&
             recountFailure == "one rollout coordinator incarnation reported two follower counts"_ctv,
         "a coordinator incarnation that changes its follower count fails closed");
  JournalScenario lateWorkloads = normal;
  lateWorkloads.workloadsRecoverLate = true;
  expect(evaluateScenario(lateWorkloads).pass,
         "completion waits for the promoted master to manage every workload again");
  JournalScenario unmanagedWorkloads = normal;
  unmanagedWorkloads.workloadsRecoverLate = true;
  unmanagedWorkloads.completionWorkloadsHealthy = false;
  expect(!evaluateScenario(unmanagedWorkloads).pass,
         "Brains on the target without healthy managed workloads never complete the rollout");
  JournalScenario malformedMaster = normal;
  malformedMaster.malformedMasterRecord = true;
  expect(!evaluateScenario(malformedMaster).pass, "a master sample claiming reachability without a coordinator fails closed");

  // The disk refused a result, or its writer died: only the start is there.
  String buildFailure = {};
  JournalScenario lostProbe = normal;
  lostProbe.lostProbe = 12000;
  expect(!evaluateScenario(lostProbe, &buildFailure).pass &&
             buildFailure == "a probe during the rollout has no recorded result"_ctv,
         "a probe whose result was lost during the rollout fails qualification");
  lostProbe.lostProbe = 8000;
  expect(evaluateScenario(lostProbe).pass, "a probe lost before the update says nothing about the rollout");
  JournalScenario lostSample = normal;
  lostSample.lostMasterSample = 12000;
  expect(!evaluateScenario(lostSample, &buildFailure).pass &&
             buildFailure == "a master sample since the update has no recorded result"_ctv,
         "a master sample whose result was lost during the rollout fails qualification");
  JournalScenario lostFault = normal;
  lostFault.lostFault = true;
  expect(!evaluateScenario(lostFault, &buildFailure).pass && buildFailure == "an injected fault has no recorded result"_ctv,
         "a fault whose result was lost fails qualification");

  // Faults other than the ones the cases name, armed before the dispatch.
  JournalScenario armed = normal;
  armed.otherFaults.push_back(text("mode=target-exec-failed indices=4 startMs=9000 endMs=open success=1"));
  verdict = evaluateScenario(armed);
  expect(!verdict.pass && verdict.failure == "serial-normal run contains an injected fault"_ctv,
         "serial-normal rejects a fault that is still armed from before the dispatch");
  armed.otherFaults[0] = text("mode=link indices=2 startMs=8000 endMs=9000 success=1");
  expect(evaluateScenario(armed).pass, "a fault that ended before the dispatch does not concern the rollout");
  armed.otherFaults[0] = text("mode=management-endpoint indices=- startMs=9000 endMs=10500 success=1");
  verdict = evaluateScenario(armed);
  expect(!verdict.pass && verdict.failure == "serial-normal run contains an injected fault"_ctv,
         "serial-normal rejects a fault that names no machine");
  JournalScenario armedFlap = flap;
  armedFlap.otherFaults.push_back(text("mode=late-revocation indices=4 startMs=9000 endMs=open success=1"));
  verdict = evaluateScenario(armedFlap);
  expect(!verdict.pass && verdict.failure == "more than one fault was injected during the rollout"_ctv,
         "a fault case accepts no fault beside the one it names");
  armed.otherFaults[0] = text("mode=link indices=2 startMs=8000 endMs=closed success=1");
  expect(!evaluateScenario(armed, &buildFailure).pass && buildFailure == "fault journal contains a malformed record"_ctv,
         "a fault with an unreadable end is rejected");
  JournalScenario partial = normal;
  partial.probeJournalTail = "start id=7 atMs=12001\nprobe id=7 atMs=12001 address=198.18.0.1 port=19090 success=1";
  expect(!evaluateScenario(partial, &buildFailure).pass &&
             buildFailure == "a qualification journal ends in an incomplete record"_ctv,
         "a last record without its end fails qualification");
  partial.probeJournalTail = "start id=7 atMs=12001\nprobe id=7 atMs=12001 address=198.18.0.1 port=19090 success=1\n";
  expect(evaluateScenario(partial).pass, "the same record with its end qualifies");
  partial.probeJournalTail = "start id=7 atMs=12001\nstart id=8 atMs=12002\n"
                             "probe id=7 atMs=12001 address=198.18.0.1 port=19090 succ"
                             "probe id=8 atMs=12002 address=198.18.0.1 port=19090 success=1\n";
  expect(!evaluateScenario(partial, &buildFailure).pass && buildFailure == "probe journal contains a malformed record"_ctv,
         "a record behind part of another fails qualification");
  partial.probeJournalTail = "probe id=7 atMs=12001 address=198.18.0.1 port=19090 success=1\n";
  expect(!evaluateScenario(partial, &buildFailure).pass &&
             buildFailure == "probe journal contains a result without its start"_ctv,
         "a result without its start fails qualification");

  ProdigyUpgradeQualificationJournals tampered = {};
  tampered.update.assign("update operationID=0x1234 atMs=10000\n"_ctv);
  ProdigyUpgradeQualificationInput input = {};
  input.targetBundleSHA256 = text(targetDigest);
  expect(!prodigyBuildUpgradeQualificationInput(tampered, text("0x1234"), 0x99, input, buildFailure),
         "a malformed journal record fails closed instead of being skipped");
}

// The file size limit stands in for a full disk: the kernel takes the part of
// the record that still fits and refuses the rest.
static void testJournalWriter(void)
{
  namespace fs = std::filesystem;
  std::string directory = (fs::temp_directory_path() / "prodigy-upgrade-journal-XXXXXX").string();
  if (::mkdtemp(directory.data()) == nullptr)
  {
    expect(false, "journal writer fixture created");
    return;
  }
  const std::string file = directory + "/probes.log";
  const String path(file.c_str());
  auto content = [&] {
    std::ifstream stream(file, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(stream), {});
  };
  String failure = {};
  expect(prodigyAppendUpgradeQualificationJournal(path, "start id=1 atMs=5"_ctv, failure) &&
             prodigyAppendUpgradeQualificationJournal(path, "probe id=1"_ctv, failure) &&
             content() == "start id=1 atMs=5\nprobe id=1\n",
         "journal records are appended as whole lines");

  auto appendWithLimit = [&](uint64_t bytes, const String& line) {
    struct rlimit before = {}, limited = {};
    if (::getrlimit(RLIMIT_FSIZE, &before) != 0) return true;
    auto previous = std::signal(SIGXFSZ, SIG_IGN);
    limited = before;
    limited.rlim_cur = rlim_t(bytes);
    const bool set = ::setrlimit(RLIMIT_FSIZE, &limited) == 0;
    const bool appended = prodigyAppendUpgradeQualificationJournal(path, line, failure);
    (void)::setrlimit(RLIMIT_FSIZE, &before);
    std::signal(SIGXFSZ, previous);
    return !set || appended;
  };
  const std::string whole = content();
#if defined(__APPLE__)
  // Darwin checks the limit against the descriptor's offset, which is 0 here,
  // not against the end of the file it appends to.
  const uint64_t full = 0;
#else
  const uint64_t full = whole.size();
#endif
  expect(!appendWithLimit(full, "start id=2 atMs=6"_ctv) && failure.size() > 0 && content() == whole,
         "a record that a full disk refuses is reported");
  expect(!appendWithLimit(full + 5, "start id=2 atMs=6"_ctv) && failure.size() > 0 && content() == whole + "start",
         "a record that a full disk takes only in part is reported");
  expect(!prodigyAppendUpgradeQualificationJournal(path, "start id=3 atMs=7"_ctv, failure) &&
             failure == "the journal ends in an incomplete record"_ctv && content() == whole + "start",
         "nothing is written behind an incomplete record");
  std::error_code ignored;
  fs::remove_all(directory, ignored);
}

int main(void)
{
  testReceiptLog();
  testSerialValidator();
  testResumedCoordinatorReceipts();
  testWorkloadOwners();
  testContainerStorageEnforcement();
  testMixedVersionAdmissionObservation();
  testReceiptAndGate();
  testEvaluator();
  testJournalWriter();
  if (failures != 0)
  {
    std::fprintf(stderr, "prodigy_upgrade_release_gate_unit failed=%d\n", failures);
    return EXIT_FAILURE;
  }
  basics_log("prodigy_upgrade_release_gate_unit PASS\n");
  return EXIT_SUCCESS;
}
