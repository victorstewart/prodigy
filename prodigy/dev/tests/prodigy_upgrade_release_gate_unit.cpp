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

static ProdigyUpgradeRolloutReport serialReport(const char *installedDigest = targetDigest)
{
  using Kind = ProdigyUpgradeRolloutReceiptKind;
  ProdigyUpgradeRolloutReceiptLog log = {};
  int64_t now = 1000;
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
  report.targetBundleSHA256 = text(targetDigest);
  report.receipts = log.receipts;
  return report;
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
  for (uint32_t index = 0; index < 3; ++index)
  {
    ProdigyUpgradeAdmissionPeerObservation peer = {};
    peer.containerStorageObserved = true;
    peer.declaredStorageContainers = 2;
    report.peers.push_back(peer);
  }
  String failure = {};
  expect(mothershipUpgradeContainerStorageEnforceable(report, &failure),
         "every member observed with only quota-enforced declared storage is admissible");
  MothershipUpgradeAdmissionReport unenforceable = report;
  unenforceable.peers[1].unenforceableStorageContainers = 1;
  expect(!mothershipUpgradeContainerStorageEnforceable(unenforceable, &failure),
         "one unenforceable declared-storage container refuses admission");
  MothershipUpgradeAdmissionReport unobserved = report;
  unobserved.peers[2].containerStorageObserved = false;
  expect(!mothershipUpgradeContainerStorageEnforceable(unobserved, &failure),
         "a member that did not report storage backing keeps admission closed");
  MothershipUpgradeAdmissionReport worker = report;
  worker.unobservedDeclaredStorageMachines = 1;
  expect(!mothershipUpgradeContainerStorageEnforceable(worker, &failure),
         "a declared-storage container on an unobserved worker keeps admission closed");
  MothershipUpgradeAdmissionReport empty = {};
  expect(!mothershipUpgradeContainerStorageEnforceable(empty, &failure),
         "a report with no member observations proves nothing");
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
};

static const char *machineAddress(uint32_t index)
{
  static const char *addresses[] = {"10.0.0.10", "10.0.0.11", "10.0.0.12"};
  return addresses[index - 1];
}

static const char *publicEndpoint(uint32_t index)
{
  static const char *addresses[] = {"198.18.0.1", "198.18.0.2"};
  return addresses[index - 1];
}

static ProdigyUpgradeQualificationVerdict evaluateScenario(const JournalScenario& scenario, String *buildFailure = nullptr)
{
  // Machine 1 = masterUUID, 2 = followerA, 3 = followerB.
  const ProdigyUpgradeRolloutReport report = serialReport();
  ProdigyUpgradeQualificationJournals journals = {};
  journals.update.snprintf<"update operationID=0x1234 targetBundleSHA256={} sourceBundleSHA256={} atMs=10000\n"_ctv>(
      String(targetDigest), String(sourceDigest));
  journals.update.snprintf_add<"update operationID=0x9999 targetBundleSHA256={} sourceBundleSHA256={} atMs=500\n"_ctv>(
      String(otherDigest), String(sourceDigest));
  // Receipts are observed one per 500ms from 10200ms; repeated polls repeat
  // every receipt seen so far.
  int64_t transferAt = 0;
  for (size_t poll = 0; poll < report.receipts.size(); ++poll)
  {
    const int64_t observedAt = 10200 + int64_t(poll) * 500;
    for (size_t index = 0; index <= poll; ++index)
    {
      const ProdigyUpgradeRolloutReceipt& receipt = report.receipts[index];
      String member = {}, coordinator = {};
      member.assignItoh(receipt.brainUUID);
      coordinator.assignItoh(report.coordinatorUUID);
      journals.rollout.snprintf_add<"receipt observedAtMs={itoa} coordinator={} coordinatorBootNs=1 expectedFollowers=2 target={} sequence={itoa} kind={itoa} member={} machine={} memberBootNs={itoa} authorityGeneration=7 bundle={}\n"_ctv>(
          uint64_t(observedAt), coordinator, String(targetDigest), receipt.sequence, uint64_t(receipt.kind), member, member,
          uint64_t(receipt.memberBootNs), receipt.bundleSHA256.empty() ? String("-"_ctv) : receipt.bundleSHA256);
    }
    if (report.receipts[poll].kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::masterTransferIssued)) transferAt = observedAt;
  }
  if (scenario.secondIncarnation)
  {
    journals.rollout.snprintf_add<"receipt observedAtMs=30000 coordinator=0xb2 coordinatorBootNs=9 expectedFollowers=2 target={} sequence=1 kind=1 member=0xa1 machine=0xa1 memberBootNs=1 authorityGeneration=8 bundle=-\n"_ctv>(
        String(targetDigest));
  }
  const int64_t completedAt = transferAt + 2000;
  journals.cluster.snprintf_add<"cluster observedAtMs={itoa} brains=3 brainsReady=2 bundle=-\n"_ctv>(uint64_t(transferAt + 1000));
  if (scenario.completion)
    journals.cluster.snprintf_add<"cluster observedAtMs={itoa} brains=3 brainsReady=3 bundle={}\n"_ctv>(uint64_t(completedAt), String(targetDigest));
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
      journals.probes.snprintf_add<"probe atMs={itoa} address={} port=19090 success={itoa}\n"_ctv>(
          uint64_t(at), String(publicEndpoint(index)), uint64_t(success ? 1 : 0));
    }
  }
  if (scenario.faultInjected)
    journals.faults.snprintf_add<"fault mode={} indices={itoa} startMs={itoa} endMs={itoa} success=1\n"_ctv>(
        String(scenario.faultMode), uint64_t(scenario.faultIndex), uint64_t(scenario.faultStart), uint64_t(scenario.faultEnd));

  ProdigyUpgradeQualificationInput input = {};
  input.caseName = scenario.caseName;
  input.targetBundleSHA256 = text(targetDigest);
  for (uint32_t index = 1; index <= 3; ++index) input.machineAddresses.push_back(text(machineAddress(index)));
  for (uint32_t index = 1; index <= scenario.endpoints; ++index) input.endpointAddresses.push_back(text(publicEndpoint(index)));
  input.machineUUIDs.push_back(masterUUID);
  input.machineUUIDs.push_back(followerA);
  input.machineUUIDs.push_back(followerB);
  input.expectedFollowers = 2;
  input.finalClusterOnTarget = true;
  input.finalWorkloadsHealthy = true;
  String failure = {};
  if (!prodigyBuildUpgradeQualificationInput(journals, text("0x1234"), 0x99, input, failure))
  {
    if (buildFailure) *buildFailure = failure;
    ProdigyUpgradeQualificationVerdict verdict = {};
    verdict.failure = failure;
    return verdict;
  }
  return prodigyEvaluateUpgradeQualification(input);
}

static int64_t firstFollowerReadyObservedAt(void)
{
  const ProdigyUpgradeRolloutReport report = serialReport();
  for (size_t index = 0; index < report.receipts.size(); ++index)
    if (report.receipts[index].kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::followerReady)) return 10200 + int64_t(index) * 500;
  return 0;
}

static void testEvaluator(void)
{
  JournalScenario normal = {};
  ProdigyUpgradeQualificationVerdict verdict = evaluateScenario(normal);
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

  JournalScenario crashFollower = crash;
  crashFollower.faultIndex = 3;
  expect(!evaluateScenario(crashFollower).pass, "a crash fault must target the rollout coordinator");

  JournalScenario changedCoordinator = normal;
  changedCoordinator.secondIncarnation = true;
  expect(!evaluateScenario(changedCoordinator).pass, "serial-normal rejects a coordinator change");

  String buildFailure = {};
  ProdigyUpgradeQualificationJournals tampered = {};
  tampered.update.assign("update operationID=0x1234 atMs=10000\n"_ctv);
  ProdigyUpgradeQualificationInput input = {};
  input.targetBundleSHA256 = text(targetDigest);
  expect(!prodigyBuildUpgradeQualificationInput(tampered, text("0x1234"), 0x99, input, buildFailure),
         "a malformed journal record fails closed instead of being skipped");
}

int main(void)
{
  testReceiptLog();
  testSerialValidator();
  testWorkloadOwners();
  testContainerStorageEnforcement();
  testReceiptAndGate();
  testEvaluator();
  if (failures != 0)
  {
    std::fprintf(stderr, "prodigy_upgrade_release_gate_unit failed=%d\n", failures);
    return EXIT_FAILURE;
  }
  basics_log("prodigy_upgrade_release_gate_unit PASS\n");
  return EXIT_SUCCESS;
}
