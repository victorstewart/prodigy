#pragma once

// Hard Prodigy release gate: zero-downtime serial-upgrade qualification.
//
// A Prodigy bundle may be admitted as a `same-cluster-rollout` target of any
// cluster that is not a Mothership-owned disposable test cluster only when
// that exact bundle passed every required case of the serial-upgrade runtime
// qualification against the exact source bundle being upgraded
// (prodigy/dev/tests/serial_upgrade_runtime_qualification.md).
//
// The receipt binds the candidate bundle digest, so it cannot live inside the
// bundle it qualifies. Mothership seals it from evidence that Mothership itself
// observed on the test cluster; planUpgrade and updateProdigy require it.
// There is deliberately no environment variable, flag or configuration that
// disables this check. Test clusters are exempt only because they are where a
// receipt is produced; the serial-rollout receipt gate still runs there.
#include <prodigy/types.h>
#include <prodigy/brain/timing.knobs.h>
#include <prodigy/sha256.digest.h>
#include <prodigy/upgrade.rollout.receipts.h>
#include <services/filesystem.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

// Bump when the scenario specification changes what a passing run proves.
// Every older receipt then stops admitting a rollout.
// Version 2: probes target balancer-served public (wormhole) endpoints, so
// the primary balancer and its upgrade handoff are under client load.
// Version 3: at least two workers transition serially before the followers,
// each machine's primary-balancer handoff journal is checked, and every
// Prodigy process must be upgraded in place (same process and namespaces,
// target executable) with the original container set still running.
// Version 4: Mothership samples master reachability throughout the rollout,
// and serial-normal's observed masterless interval is bounded.
// Version 5: every endpoint is probed up to the observed completion, a fault
// case's fault must have succeeded, and every probe, fault and master sample
// is journaled before it starts, so one whose result was lost is refused.
inline constexpr uint32_t ProdigyUpgradeQualificationScenarioVersion = 5;
inline constexpr uint32_t ProdigyUpgradeQualificationMinimumWorkers = 2;
inline constexpr uint32_t ProdigyUpgradeQualificationReceiptVersion = 2;
inline constexpr const char *ProdigyUpgradeQualificationRequiredCases[] = {
  "serial-normal",
  "follower-link-flap",
  "controller-crash",
};
inline constexpr uint64_t ProdigyUpgradeQualificationMaximumProbeGapMs = 3'000;
// Master reachability is sampled by the same Mothership loop that drives the
// probes, so it carries the same resolution bound.
inline constexpr uint64_t ProdigyUpgradeQualificationMaximumMasterSampleGapMs = ProdigyUpgradeQualificationMaximumProbeGapMs;
// A planned master handoff is make-before-break: the designated successor is
// elected and has replaced the old master's control listener before it
// answers the relinquish, and the old master forfeits only after every
// follower has answered. Relinquish retries ride the heartbeat while the old master
// still serves, and no election or heartbeat timeout lies on the path. The
// only interval with no listening master is the successor's rebind delay, so
// that is serial-normal's bound. Mothership samples reachability; the
// interval it can prove masterless (first to last consecutive sample without
// a reachable master) must not exceed the bound. The receipt also records the
// conservative span between the reachable samples around the longest run.
inline constexpr uint64_t ProdigyUpgradeQualificationSerialNormalMasterlessBoundMs =
    PRODIGY_BRAIN_MOTHERSHIP_LISTENER_REBIND_DELAY_MS;

static inline bool prodigyUpgradeQualificationCaseKnown(const String& name)
{
  for (const char *required : ProdigyUpgradeQualificationRequiredCases)
    if (name.equal(required, std::strlen(required))) return true;
  return false;
}

struct ProdigyUpgradeQualificationReceipt {
  uint32_t receiptVersion = 0;
  uint32_t scenarioVersion = 0;
  String caseName = {};
  String targetBundleSHA256 = {};
  String targetContractSHA256 = {};
  String targetReleaseID = {};
  String sourceBundleSHA256 = {};
  String sourceContractSHA256 = {};
  String sourceReleaseID = {};
  String clusterUUID = {};
  String operationID = {};
  uint64_t followerTransitions = 0;
  uint64_t probeSamples = 0;
  uint64_t probeFailures = 0;
  uint64_t faultExcusedFailures = 0;
  uint64_t masterSamples = 0;
  uint64_t masterlessAtLeastMs = 0;
  uint64_t masterlessAtMostMs = 0;
  uint64_t masterSampleGapMs = 0;
  String rolloutEvidenceSHA256 = {};
  String sealedByMothershipSHA256 = {};
  String result = {};
};

static inline const char *prodigyUpgradeQualificationReceiptKeys[] = {
  "scenarioVersion", "case", "targetBundleSHA256", "targetContractSHA256", "targetReleaseID",
  "sourceBundleSHA256", "sourceContractSHA256", "sourceReleaseID", "clusterUUID", "operationID",
  "followerTransitions", "probeSamples", "probeFailures", "faultExcusedFailures",
  "masterSamples", "masterlessAtLeastMs", "masterlessAtMostMs", "masterSampleGapMs",
  "rolloutEvidenceSHA256", "sealedByMothershipSHA256", "result",
};

static inline void prodigyEncodeUpgradeQualificationReceipt(const ProdigyUpgradeQualificationReceipt& receipt,
                                                           String& encoded)
{
  encoded.clear();
  encoded.snprintf_add<"prodigy-upgrade-qualification-receipt v{itoa}\n"_ctv>(uint64_t(receipt.receiptVersion));
  encoded.snprintf_add<"scenarioVersion={itoa}\n"_ctv>(uint64_t(receipt.scenarioVersion));
  encoded.snprintf_add<"case={}\n"_ctv>(receipt.caseName);
  encoded.snprintf_add<"targetBundleSHA256={}\n"_ctv>(receipt.targetBundleSHA256);
  encoded.snprintf_add<"targetContractSHA256={}\n"_ctv>(receipt.targetContractSHA256);
  encoded.snprintf_add<"targetReleaseID={}\n"_ctv>(receipt.targetReleaseID);
  encoded.snprintf_add<"sourceBundleSHA256={}\n"_ctv>(receipt.sourceBundleSHA256);
  encoded.snprintf_add<"sourceContractSHA256={}\n"_ctv>(receipt.sourceContractSHA256);
  encoded.snprintf_add<"sourceReleaseID={}\n"_ctv>(receipt.sourceReleaseID);
  encoded.snprintf_add<"clusterUUID={}\n"_ctv>(receipt.clusterUUID);
  encoded.snprintf_add<"operationID={}\n"_ctv>(receipt.operationID);
  encoded.snprintf_add<"followerTransitions={itoa}\n"_ctv>(receipt.followerTransitions);
  encoded.snprintf_add<"probeSamples={itoa}\n"_ctv>(receipt.probeSamples);
  encoded.snprintf_add<"probeFailures={itoa}\n"_ctv>(receipt.probeFailures);
  encoded.snprintf_add<"faultExcusedFailures={itoa}\n"_ctv>(receipt.faultExcusedFailures);
  encoded.snprintf_add<"masterSamples={itoa}\n"_ctv>(receipt.masterSamples);
  encoded.snprintf_add<"masterlessAtLeastMs={itoa}\n"_ctv>(receipt.masterlessAtLeastMs);
  encoded.snprintf_add<"masterlessAtMostMs={itoa}\n"_ctv>(receipt.masterlessAtMostMs);
  encoded.snprintf_add<"masterSampleGapMs={itoa}\n"_ctv>(receipt.masterSampleGapMs);
  encoded.snprintf_add<"rolloutEvidenceSHA256={}\n"_ctv>(receipt.rolloutEvidenceSHA256);
  encoded.snprintf_add<"sealedByMothershipSHA256={}\n"_ctv>(receipt.sealedByMothershipSHA256);
  encoded.snprintf_add<"result={}\n"_ctv>(receipt.result);
}

static inline bool prodigyUpgradeQualificationSafeToken(const String& value, uint64_t maximum = 128)
{
  if (value.empty() || value.size() > maximum) return false;
  for (uint64_t index = 0; index < value.size(); ++index)
  {
    const char c = char(value.data()[index]);
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
          c == '.' || c == '_' || c == '+' || c == '-')) return false;
  }
  return true;
}

static inline bool prodigyUpgradeQualificationParseUnsigned(const String& text, uint64_t& value)
{
  value = 0;
  if (text.empty() || text.size() > 19) return false;
  for (uint64_t index = 0; index < text.size(); ++index)
  {
    const char c = char(text.data()[index]);
    if (c < '0' || c > '9') return false;
    value = value * 10 + uint64_t(c - '0');
  }
  return !(text.size() > 1 && text.data()[0] == '0');
}

// Strict canonical parser: the exact header, every key exactly once, in
// order, and a trailing newline. Anything else is not a receipt.
static inline bool prodigyParseUpgradeQualificationReceipt(const String& text,
                                                          ProdigyUpgradeQualificationReceipt& receipt,
                                                          String *failure = nullptr)
{
  receipt = {};
  auto fail = [&](const char *reason) { if (failure) failure->assign(reason); return false; };
  if (failure) failure->clear();
  if (text.size() > 8192 || text.empty() || text.data()[text.size() - 1] != '\n')
    return fail("qualification receipt is not canonical text");
  Vector<String> lines = {};
  uint64_t start = 0;
  for (uint64_t index = 0; index < text.size(); ++index)
    if (text.data()[index] == '\n')
    {
      lines.push_back(text.substr(start, index - start, Copy::yes));
      start = index + 1;
    }
  constexpr size_t keyCount = std::size(prodigyUpgradeQualificationReceiptKeys);
  String header = {};
  header.snprintf<"prodigy-upgrade-qualification-receipt v{itoa}"_ctv>(uint64_t(ProdigyUpgradeQualificationReceiptVersion));
  if (lines.size() != keyCount + 1 || !lines[0].equals(header))
    return fail("qualification receipt header or field count is unsupported");
  receipt.receiptVersion = ProdigyUpgradeQualificationReceiptVersion;
  String values[keyCount];
  for (size_t index = 0; index < keyCount; ++index)
  {
    const String& line = lines[index + 1];
    const size_t keyLength = std::strlen(prodigyUpgradeQualificationReceiptKeys[index]);
    if (line.size() <= keyLength + 1 ||
        std::memcmp(line.data(), prodigyUpgradeQualificationReceiptKeys[index], keyLength) != 0 ||
        line.data()[keyLength] != '=')
      return fail("qualification receipt fields are missing or out of order");
    values[index] = line.substr(keyLength + 1, line.size() - keyLength - 1, Copy::yes);
  }
  uint64_t scenario = 0;
  if (!prodigyUpgradeQualificationParseUnsigned(values[0], scenario) || scenario > UINT32_MAX ||
      !prodigyUpgradeQualificationParseUnsigned(values[10], receipt.followerTransitions) ||
      !prodigyUpgradeQualificationParseUnsigned(values[11], receipt.probeSamples) ||
      !prodigyUpgradeQualificationParseUnsigned(values[12], receipt.probeFailures) ||
      !prodigyUpgradeQualificationParseUnsigned(values[13], receipt.faultExcusedFailures) ||
      !prodigyUpgradeQualificationParseUnsigned(values[14], receipt.masterSamples) ||
      !prodigyUpgradeQualificationParseUnsigned(values[15], receipt.masterlessAtLeastMs) ||
      !prodigyUpgradeQualificationParseUnsigned(values[16], receipt.masterlessAtMostMs) ||
      !prodigyUpgradeQualificationParseUnsigned(values[17], receipt.masterSampleGapMs))
    return fail("qualification receipt counters are not canonical");
  receipt.scenarioVersion = uint32_t(scenario);
  receipt.caseName = values[1];
  receipt.targetBundleSHA256 = values[2];
  receipt.targetContractSHA256 = values[3];
  receipt.targetReleaseID = values[4];
  receipt.sourceBundleSHA256 = values[5];
  receipt.sourceContractSHA256 = values[6];
  receipt.sourceReleaseID = values[7];
  receipt.clusterUUID = values[8];
  receipt.operationID = values[9];
  receipt.rolloutEvidenceSHA256 = values[18];
  receipt.sealedByMothershipSHA256 = values[19];
  receipt.result = values[20];
  if (!prodigyUpgradeQualificationCaseKnown(receipt.caseName) ||
      !prodigyIsSHA256HexDigest(receipt.targetBundleSHA256) || !prodigyIsSHA256HexDigest(receipt.targetContractSHA256) ||
      !prodigyIsSHA256HexDigest(receipt.sourceBundleSHA256) || !prodigyIsSHA256HexDigest(receipt.sourceContractSHA256) ||
      !prodigyIsSHA256HexDigest(receipt.rolloutEvidenceSHA256) || !prodigyIsSHA256HexDigest(receipt.sealedByMothershipSHA256) ||
      !prodigyUpgradeQualificationSafeToken(receipt.targetReleaseID) || !prodigyUpgradeQualificationSafeToken(receipt.sourceReleaseID) ||
      !prodigyUpgradeQualificationSafeToken(receipt.clusterUUID, 34) || !prodigyUpgradeQualificationSafeToken(receipt.operationID, 34))
    return fail("qualification receipt identity fields are invalid");
  String canonical = {};
  prodigyEncodeUpgradeQualificationReceipt(receipt, canonical);
  if (!canonical.equals(text)) return fail("qualification receipt is not in canonical form");
  return true;
}

// Receipts are release artifacts beside the bundle they qualify:
//   <bundle>.upgrade-qualification/<source bundle SHA-256>.<case>.receipt
static inline void prodigyUpgradeQualificationReceiptPath(const String& targetBundlePath,
                                                          const String& sourceBundleSHA256,
                                                          const char *caseName,
                                                          String& path)
{
  path.assign(targetBundlePath);
  path.append(".upgrade-qualification/"_ctv);
  path.append(sourceBundleSHA256);
  path.append('.');
  path.append(caseName);
  path.append(".receipt"_ctv);
}

struct ProdigyUpgradeQualificationPair {
  String targetBundleSHA256 = {};
  String targetContractSHA256 = {};
  String targetReleaseID = {};
  String sourceBundleSHA256 = {};
  String sourceContractSHA256 = {};
  String sourceReleaseID = {};
};

static inline bool prodigyUpgradeQualificationReceiptAdmits(const ProdigyUpgradeQualificationReceipt& receipt,
                                                           const ProdigyUpgradeQualificationPair& pair,
                                                           const char *caseName,
                                                           String *failure = nullptr)
{
  auto fail = [&](const char *reason) { if (failure) failure->assign(reason); return false; };
  if (receipt.receiptVersion != ProdigyUpgradeQualificationReceiptVersion ||
      receipt.scenarioVersion != ProdigyUpgradeQualificationScenarioVersion)
    return fail("qualification receipt was produced by a different scenario version");
  if (!receipt.caseName.equal(caseName, std::strlen(caseName)))
    return fail("qualification receipt names a different case");
  if (!receipt.result.equal("pass"_ctv) || receipt.probeFailures != 0 || receipt.probeSamples == 0 ||
      receipt.followerTransitions < 2)
    return fail("qualification receipt does not record a passing zero-downtime serial rollout");
  if (receipt.masterSamples == 0 || receipt.masterSampleGapMs > ProdigyUpgradeQualificationMaximumMasterSampleGapMs ||
      receipt.masterlessAtLeastMs > receipt.masterlessAtMostMs ||
      (receipt.caseName.equal("serial-normal"_ctv) &&
       receipt.masterlessAtLeastMs > ProdigyUpgradeQualificationSerialNormalMasterlessBoundMs))
    return fail("qualification receipt does not record a bounded masterless interval");
  if (receipt.targetBundleSHA256 != pair.targetBundleSHA256 ||
      receipt.targetContractSHA256 != pair.targetContractSHA256 ||
      receipt.targetReleaseID != pair.targetReleaseID)
    return fail("qualification receipt is bound to a different target bundle");
  if (receipt.sourceBundleSHA256 != pair.sourceBundleSHA256 ||
      receipt.sourceContractSHA256 != pair.sourceContractSHA256 ||
      receipt.sourceReleaseID != pair.sourceReleaseID)
    return fail("qualification receipt is bound to a different source release");
  return true;
}

// The release gate. Every required case must be present and bind this exact
// source/target pair. No caller-controlled input can relax it.
static inline bool prodigyRequireUpgradeQualification(const String& targetBundlePath,
                                                     const ProdigyUpgradeQualificationPair& pair,
                                                     String *failure = nullptr)
{
  if (failure) failure->clear();
  if (!prodigyIsSHA256HexDigest(pair.targetBundleSHA256) || !prodigyIsSHA256HexDigest(pair.sourceBundleSHA256))
  {
    if (failure) failure->assign("serial-upgrade qualification gate requires exact source and target bundle digests"_ctv);
    return false;
  }
  for (const char *caseName : ProdigyUpgradeQualificationRequiredCases)
  {
    String path = {}, text = {}, reason = {};
    prodigyUpgradeQualificationReceiptPath(targetBundlePath, pair.sourceBundleSHA256, caseName, path);
    Filesystem::openReadAtClose(-1, path, text, 8193);
    ProdigyUpgradeQualificationReceipt receipt = {};
    if (text.empty() || !prodigyParseUpgradeQualificationReceipt(text, receipt, &reason) ||
        !prodigyUpgradeQualificationReceiptAdmits(receipt, pair, caseName, &reason))
    {
      if (failure)
      {
        failure->snprintf<"target bundle lacks a passing serial-upgrade qualification receipt for this source (case={} path={}{}{}); run prodigy/dev/tests/prodigy_dev_serial_upgrade_runtime_qualification.sh"_ctv>(
            String(caseName), path, String(reason.empty() ? "" : " reason="), reason);
      }
      return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// Mothership-observed evidence journals of a disposable test cluster.
// Mothership writes them under <workspace>/upgrade-qualification/ from its own
// probeTestCluster, faultTestCluster, updateProdigy and upgradeRolloutReport
// operations; sealUpgradeQualification evaluates them.

struct ProdigyUpgradeQualificationProbe {
  int64_t atMs = 0;
  String address = {};
  bool success = false;
};

// One Mothership upgradeRolloutReport: whether it reached an active master.
struct ProdigyUpgradeQualificationMasterSample {
  int64_t atMs = 0;
  bool reachable = false;
};

struct ProdigyUpgradeQualificationFault {
  String mode = {};
  uint32_t machineIndex = 0; // 0: the fault names no machine
  int64_t startMs = 0;
  int64_t endMs = 0;
  bool success = false;
};

struct ProdigyUpgradeQualificationObservedReceipt {
  int64_t observedAtMs = 0;
  ProdigyUpgradeRolloutReceipt receipt = {};
};

struct ProdigyUpgradeQualificationIncarnation {
  ProdigyUpgradeRolloutReport report = {};
  Vector<int64_t> observedAtMs = {}; // parallel to report.receipts
};

// One provider-owned Prodigy process of a test machine, observed by
// Mothership from the provider's runtime PID list and /proc.
struct ProdigyUpgradeQualificationRuntime {
  uint32_t machineIndex = 0;
  uint64_t pid = 0;
  uint64_t startTime = 0;
  uint64_t mountNamespace = 0;
  uint64_t networkNamespace = 0;
  uint64_t cgroupNamespace = 0;
  String executableSHA256 = {};
};

enum class ProdigyUpgradeQualificationHandoffState : uint8_t { absent, valid, invalid };

// One test machine's durable primary-balancer handoff journal, read by
// Mothership from that machine's provider-owned /var/lib.
struct ProdigyUpgradeQualificationMachineHandoff {
  uint32_t machineIndex = 0;
  ProdigyUpgradeQualificationHandoffState state = ProdigyUpgradeQualificationHandoffState::absent;
  ProdigyPrimaryBalancerHandoffJournalRecord record = {};
};

struct ProdigyUpgradeQualificationInput {
  String caseName = {};
  String targetBundleSHA256 = {};
  int64_t updateDispatchedAtMs = 0;
  int64_t completionObservedAtMs = 0;
  // Address of every test machine by provider index (1-based); the master at
  // fault time is identified by machine UUID.
  Vector<String> machineAddresses = {};
  Vector<uint128_t> machineUUIDs = {};
  // Balancer-served public endpoints: the address of every wormhole routable
  // prefix registered on the test cluster. Applications never share the host
  // network namespace, so client traffic reaches them only through the
  // Switchboard balancer on the ingress machine.
  Vector<String> endpointAddresses = {};
  Vector<ProdigyUpgradeQualificationProbe> probes = {};
  Vector<ProdigyUpgradeQualificationMasterSample> masterSamples = {};
  Vector<ProdigyUpgradeQualificationFault> faults = {};
  Vector<ProdigyUpgradeQualificationIncarnation> incarnations = {};
  uint32_t expectedFollowers = 0;
  uint32_t expectedWorkers = 0;
  bool finalClusterOnTarget = false;
  bool finalWorkloadsHealthy = false;
  // In-place continuity: the provider runtime and the running container set
  // journaled just before the update was dispatched, and observed again by
  // the sealing Mothership after completion.
  String sourceExecutableSHA256 = {};
  String targetExecutableSHA256 = {};
  Vector<ProdigyUpgradeQualificationRuntime> runtimeBaseline = {};
  Vector<ProdigyUpgradeQualificationRuntime> runtimeFinal = {};
  bool containersBaselineObserved = false;
  String containersBaseline = {};
  String containersFinal = {};
  // Primary-balancer handoff: whether the admitted operation carried a
  // balancer delta, and every machine's journal after completion.
  uint128_t operationID = 0;
  bool primaryBalancerDelta = false;
  Vector<ProdigyUpgradeQualificationMachineHandoff> handoffs = {};
};

static inline const ProdigyUpgradeQualificationRuntime *prodigyUpgradeQualificationRuntimeAt(
    const Vector<ProdigyUpgradeQualificationRuntime>& runtimes, uint32_t machineIndex)
{
  const ProdigyUpgradeQualificationRuntime *found = nullptr;
  for (const ProdigyUpgradeQualificationRuntime& runtime : runtimes)
    if (runtime.machineIndex == machineIndex)
    {
      if (found != nullptr) return nullptr;
      found = &runtime;
    }
  return found;
}

struct ProdigyUpgradeQualificationVerdict {
  bool pass = false;
  String failure = {};
  uint64_t followerTransitions = 0;
  uint64_t probeSamples = 0;
  uint64_t probeFailures = 0;
  uint64_t faultExcusedFailures = 0;
  uint64_t masterSamples = 0;
  uint64_t masterlessAtLeastMs = 0;
  uint64_t masterlessAtMostMs = 0;
  uint64_t masterSampleGapMs = 0;
};

static inline int64_t prodigyUpgradeQualificationFirstObserved(const ProdigyUpgradeQualificationInput& input,
                                                               ProdigyUpgradeRolloutReceiptKind kind,
                                                               uint128_t member = 0,
                                                               uint128_t *observedMember = nullptr)
{
  int64_t first = 0;
  for (const ProdigyUpgradeQualificationIncarnation& incarnation : input.incarnations)
    for (size_t index = 0; index < incarnation.report.receipts.size(); ++index)
    {
      const ProdigyUpgradeRolloutReceipt& receipt = incarnation.report.receipts[index];
      if (receipt.kind != uint8_t(kind) || (member != 0 && receipt.brainUUID != member)) continue;
      const int64_t at = incarnation.observedAtMs[index];
      if (first == 0 || at < first)
      {
        first = at;
        if (observedMember) *observedMember = receipt.brainUUID;
      }
    }
  return first;
}

static inline ProdigyUpgradeQualificationVerdict prodigyEvaluateUpgradeQualification(
    const ProdigyUpgradeQualificationInput& input)
{
  ProdigyUpgradeQualificationVerdict verdict = {};
  auto fail = [&](const char *reason) { verdict.pass = false; verdict.failure.assign(reason); return verdict; };
  const bool normal = input.caseName.equal("serial-normal"_ctv);
  const bool linkFlap = input.caseName.equal("follower-link-flap"_ctv);
  const bool controllerCrash = input.caseName.equal("controller-crash"_ctv);
  if (!normal && !linkFlap && !controllerCrash) return fail("unknown qualification case");
  if (!prodigyIsSHA256HexDigest(input.targetBundleSHA256) || input.updateDispatchedAtMs <= 0 ||
      input.completionObservedAtMs <= input.updateDispatchedAtMs || input.machineAddresses.size() < 3 ||
      input.machineUUIDs.size() != input.machineAddresses.size() || input.expectedFollowers < 2)
    return fail("qualification lacks an update dispatch, completion or three-machine topology");
  if (input.endpointAddresses.empty())
    return fail("qualification has no balancer-served public endpoint to probe");
  if (input.expectedWorkers < ProdigyUpgradeQualificationMinimumWorkers)
    return fail("qualification topology lacks two worker machines");
  if (input.expectedFollowers + 1 + input.expectedWorkers != input.machineAddresses.size())
    return fail("qualification topology does not account for every test machine");
  if (!input.finalClusterOnTarget) return fail("final cluster report does not show every machine healthy on the target bundle");
  if (!input.finalWorkloadsHealthy) return fail("final application report is not fully healthy");

  // Rollout receipts: every incarnation must obey the serial contract, and
  // together they must complete the rollout.
  if (input.incarnations.empty()) return fail("no typed rollout receipts were observed");
  Vector<uint128_t> issuedFollowers = {};
  bool masterTransferIssued = false;
  for (const ProdigyUpgradeQualificationIncarnation& incarnation : input.incarnations)
  {
    if (incarnation.observedAtMs.size() != incarnation.report.receipts.size())
      return fail("rollout receipt observation journal is inconsistent");
    if (incarnation.report.targetBundleSHA256 != input.targetBundleSHA256)
      return fail("rollout coordinator targeted a different bundle");
    // A resumed incarnation must continue one this journal observed earlier.
    if (incarnation.report.resumed())
    {
      bool anchored = false;
      for (const ProdigyUpgradeQualificationIncarnation& prior : input.incarnations)
      {
        if (&prior == &incarnation) break;
        anchored = anchored || (prior.report.coordinatorUUID == incarnation.report.resumedFromCoordinatorUUID &&
                                prior.report.coordinatorBootNs == incarnation.report.resumedFromCoordinatorBootNs);
      }
      if (!anchored) return fail("resumed rollout coordinator names no earlier observed incarnation");
    }
    String reason = {};
    if (!prodigyValidateSerialRolloutReceipts(incarnation.report, false, &reason))
    {
      verdict.failure.assign("rollout receipts violate the serial contract: "_ctv);
      verdict.failure.append(reason);
      return verdict;
    }
    for (const ProdigyUpgradeRolloutReceipt& receipt : incarnation.report.receipts)
    {
      if (receipt.kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::followerTransitionIssued) &&
          std::find(issuedFollowers.begin(), issuedFollowers.end(), receipt.brainUUID) == issuedFollowers.end())
        issuedFollowers.push_back(receipt.brainUUID);
      if (receipt.kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::masterTransferIssued)) masterTransferIssued = true;
    }
  }
  if (normal)
  {
    if (input.incarnations.size() != 1) return fail("serial-normal rollout changed coordinator before the master transfer");
    ProdigyUpgradeRolloutReport report = input.incarnations[0].report;
    report.expectedFollowers = input.expectedFollowers;
    report.expectedWorkers = input.expectedWorkers;
    String reason = {};
    if (!prodigyValidateSerialRolloutReceipts(report, true, &reason))
    {
      verdict.failure.assign("serial-normal rollout is incomplete: "_ctv);
      verdict.failure.append(reason);
      return verdict;
    }
  }
  if (issuedFollowers.size() < input.expectedFollowers) return fail("rollout did not transition every follower");
  for (uint128_t follower : issuedFollowers)
    if (prodigyUpgradeQualificationFirstObserved(input, ProdigyUpgradeRolloutReceiptKind::followerReady, follower) == 0)
      return fail("a transitioned follower never reached a ready receipt");
  if (!masterTransferIssued) return fail("rollout never issued the master transfer");
  verdict.followerTransitions = issuedFollowers.size();
  Vector<uint128_t> issuedWorkers = {};
  for (const ProdigyUpgradeQualificationIncarnation& incarnation : input.incarnations)
    for (const ProdigyUpgradeRolloutReceipt& receipt : incarnation.report.receipts)
      if (receipt.kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::workerTransitionIssued) &&
          std::find(issuedWorkers.begin(), issuedWorkers.end(), receipt.brainUUID) == issuedWorkers.end())
        issuedWorkers.push_back(receipt.brainUUID);
  if (issuedWorkers.size() != input.expectedWorkers) return fail("rollout did not transition every worker");
  for (uint128_t worker : issuedWorkers)
    if (prodigyUpgradeQualificationFirstObserved(input, ProdigyUpgradeRolloutReceiptKind::workerStateUploaded, worker) == 0)
      return fail("a transitioned worker never uploaded its target state");

  // Faults: none for the normal case; exactly one bounded fault at the first
  // follower's ready receipt for the fault cases.
  const ProdigyUpgradeQualificationFault *fault = nullptr;
  for (const ProdigyUpgradeQualificationFault& candidate : input.faults)
  {
    if (candidate.endMs < input.updateDispatchedAtMs || candidate.startMs > input.completionObservedAtMs) continue;
    if (fault != nullptr) return fail("more than one fault was injected during the rollout");
    fault = &candidate;
  }
  int64_t excuseStart = 0, excuseEnd = 0;
  if (normal)
  {
    if (fault != nullptr) return fail("serial-normal run contains an injected fault");
  }
  else
  {
    if (fault == nullptr) return fail("fault case contains no injected fault during the rollout");
    if (fault->machineIndex == 0 || fault->machineIndex > input.machineAddresses.size() ||
        fault->endMs < fault->startMs)
      return fail("injected fault names no test machine");
    if ((linkFlap && !(fault->mode.equal("flap"_ctv) || fault->mode.equal("link"_ctv))) ||
        (controllerCrash && !fault->mode.equal("crash"_ctv)))
      return fail("injected fault mode does not match the case");
    // A fault the provider could not inject proves nothing about surviving it.
    if (!fault->success) return fail("the test provider failed to inject the fault");
    uint128_t firstFollower = 0;
    const int64_t firstReady =
        prodigyUpgradeQualificationFirstObserved(input, ProdigyUpgradeRolloutReceiptKind::followerReady, 0, &firstFollower);
    const int64_t transferAt =
        prodigyUpgradeQualificationFirstObserved(input, ProdigyUpgradeRolloutReceiptKind::masterTransferIssued);
    if (firstReady == 0 || fault->startMs < firstReady || (transferAt != 0 && fault->startMs > transferAt))
      return fail("fault was not injected at the first follower's ready receipt");
    const uint128_t faultedMachine = input.machineUUIDs[fault->machineIndex - 1];
    if (linkFlap && faultedMachine != firstFollower)
      return fail("link fault did not target the first transitioned follower");
    if (controllerCrash)
    {
      bool coordinator = false;
      for (const ProdigyUpgradeQualificationIncarnation& incarnation : input.incarnations)
        if (incarnation.report.coordinatorUUID == faultedMachine) coordinator = true;
      if (!coordinator || faultedMachine == firstFollower)
        return fail("crash fault did not target the rollout coordinator");
    }
    excuseStart = fault->startMs;
    excuseEnd = fault->endMs;
  }

  // Probes: every public endpoint is sampled across the whole window with a
  // bounded gap. In a fault case a failure is excused only from the fault's
  // start until the endpoint's first success at or after the fault's end;
  // every other failure is a continuity failure. Each endpoint must regain
  // service after the fault.
  const bool faultCase = fault != nullptr;
  for (const String& address : input.endpointAddresses)
  {
    int64_t previous = 0;
    bool before = false, after = false, recovered = !faultCase;
    for (const ProdigyUpgradeQualificationProbe& probe : input.probes)
    {
      if (!probe.address.equals(address)) continue;
      if (probe.atMs < input.updateDispatchedAtMs)
      {
        before = before || probe.success;
        previous = probe.atMs;
        continue;
      }
      if (probe.atMs > input.completionObservedAtMs)
      {
        after = after || probe.success;
        if (probe.success && probe.atMs >= excuseEnd) recovered = true;
        continue;
      }
      if (previous != 0 && probe.atMs - previous > int64_t(ProdigyUpgradeQualificationMaximumProbeGapMs))
        return fail("probe stream has a gap during the rollout");
      previous = probe.atMs;
      ++verdict.probeSamples;
      const bool excusable = faultCase && probe.atMs >= excuseStart;
      if (!probe.success)
      {
        if (excusable && !recovered) ++verdict.faultExcusedFailures;
        else ++verdict.probeFailures;
      }
      else if (excusable && probe.atMs >= excuseEnd)
      {
        recovered = true;
      }
    }
    if (!before) return fail("an endpoint was not serving before the update");
    if (!after) return fail("an endpoint was not serving after the rollout completed");
    if (!recovered) return fail("the faulted endpoint never regained service");
    // Probes that stop before the rollout completes say nothing about the rest.
    if (input.completionObservedAtMs - previous > int64_t(ProdigyUpgradeQualificationMaximumProbeGapMs))
      return fail("probe stream has a gap during the rollout");
  }
  if (verdict.probeSamples == 0) return fail("no probe sample covered the rollout");
  if (verdict.probeFailures != 0) return fail("application probes failed outside the injected fault");

  // Master reachability across the rollout. The update was dispatched to a
  // reachable master and completion was observed from one, so both ends
  // bracket the samples. Every case records the interval; serial-normal
  // bounds it (see ProdigyUpgradeQualificationSerialNormalMasterlessBoundMs).
  {
    int64_t previous = input.updateDispatchedAtMs, lastReachable = input.updateDispatchedAtMs;
    int64_t firstUnreachable = 0, lastUnreachable = 0;
    uint64_t gap = 0;
    auto closeRun = [&](int64_t reachableAt) {
      if (firstUnreachable == 0) return;
      verdict.masterlessAtLeastMs = std::max<uint64_t>(verdict.masterlessAtLeastMs, uint64_t(lastUnreachable - firstUnreachable));
      verdict.masterlessAtMostMs = std::max<uint64_t>(verdict.masterlessAtMostMs, uint64_t(reachableAt - lastReachable));
      firstUnreachable = lastUnreachable = 0;
    };
    for (const ProdigyUpgradeQualificationMasterSample& sample : input.masterSamples)
    {
      if (sample.atMs < input.updateDispatchedAtMs || sample.atMs > input.completionObservedAtMs) continue;
      ++verdict.masterSamples;
      gap = std::max<uint64_t>(gap, uint64_t(sample.atMs - previous));
      previous = sample.atMs;
      if (sample.reachable)
      {
        closeRun(sample.atMs);
        lastReachable = sample.atMs;
      }
      else
      {
        if (firstUnreachable == 0) firstUnreachable = sample.atMs;
        lastUnreachable = sample.atMs;
      }
    }
    closeRun(input.completionObservedAtMs);
    verdict.masterSampleGapMs = std::max<uint64_t>(gap, uint64_t(input.completionObservedAtMs - previous));
    if (verdict.masterSamples == 0) return fail("Mothership never sampled master reachability during the rollout");
    if (verdict.masterSampleGapMs > ProdigyUpgradeQualificationMaximumMasterSampleGapMs)
      return fail("master reachability samples have a gap during the rollout");
    if (normal && verdict.masterlessAtLeastMs > ProdigyUpgradeQualificationSerialNormalMasterlessBoundMs)
      return fail("serial-normal left the cluster without a reachable master for longer than a planned handoff allows");
  }

  // In place: every machine's Prodigy process keeps its PID, start time and
  // namespaces across the upgrade and now runs the target executable. A
  // deliberately crashed controller restarts as a new process, but in the
  // same machine namespaces.
  if (!prodigyIsSHA256HexDigest(input.sourceExecutableSHA256) || !prodigyIsSHA256HexDigest(input.targetExecutableSHA256) ||
      input.sourceExecutableSHA256 == input.targetExecutableSHA256)
    return fail("qualification lacks distinct source and target Prodigy executable digests");
  for (uint32_t index = 1; index <= input.machineAddresses.size(); ++index)
  {
    const ProdigyUpgradeQualificationRuntime *before = prodigyUpgradeQualificationRuntimeAt(input.runtimeBaseline, index);
    const ProdigyUpgradeQualificationRuntime *after = prodigyUpgradeQualificationRuntimeAt(input.runtimeFinal, index);
    if (before == nullptr || after == nullptr) return fail("a machine's Prodigy process was not observed before and after the rollout");
    if (before->executableSHA256 != input.sourceExecutableSHA256)
      return fail("a machine was not running the source Prodigy executable before the rollout");
    if (after->executableSHA256 != input.targetExecutableSHA256)
      return fail("a machine is not running the target Prodigy executable after the rollout");
    if (before->mountNamespace != after->mountNamespace || before->networkNamespace != after->networkNamespace ||
        before->cgroupNamespace != after->cgroupNamespace)
      return fail("a machine's Prodigy process left its machine namespaces");
    const bool crashed = controllerCrash && fault != nullptr && fault->machineIndex == index;
    if (!crashed && (before->pid != after->pid || before->startTime != after->startTime))
      return fail("a machine's Prodigy process was replaced instead of upgraded in place");
  }
  // The original containers keep running through the upgrade. A crashed
  // controller may legitimately reschedule; its case requires only health.
  if (!input.containersBaselineObserved || input.containersBaseline.empty())
    return fail("the running container set was not observed before the rollout");
  if (input.containersFinal.empty()) return fail("no container is running after the rollout");
  if (!controllerCrash && input.containersFinal != input.containersBaseline)
    return fail("the original container set did not survive the upgrade");

  // Primary balancer: an admitted balancer delta must end verified or
  // committed for this operation on every machine; without a delta no
  // machine may hold this operation's journal or an unfinished handoff.
  if (input.handoffs.size() != input.machineAddresses.size()) return fail("a machine's balancer handoff journal was not observed");
  for (uint32_t index = 1; index <= input.machineAddresses.size(); ++index)
  {
    const ProdigyUpgradeQualificationMachineHandoff *handoff = nullptr;
    for (const ProdigyUpgradeQualificationMachineHandoff& candidate : input.handoffs)
      if (candidate.machineIndex == index)
      {
        if (handoff != nullptr) return fail("a machine's balancer handoff journal was observed twice");
        handoff = &candidate;
      }
    if (handoff == nullptr) return fail("a machine's balancer handoff journal was not observed");
    if (handoff->state == ProdigyUpgradeQualificationHandoffState::invalid)
      return fail("a machine's balancer handoff journal is invalid");
    using Phase = ProdigyPrimaryBalancerHandoffReceipt::Phase;
    const bool present = handoff->state == ProdigyUpgradeQualificationHandoffState::valid;
    const Phase phase = handoff->record.receipt.phase;
    if (input.primaryBalancerDelta)
    {
      if (!present || handoff->record.receipt.operationID != input.operationID ||
          handoff->record.targetBundleSHA256 != input.targetBundleSHA256 ||
          (phase != Phase::verified && phase != Phase::committed))
        return fail("a machine did not verify the primary balancer handoff for this operation");
    }
    else if (present && (handoff->record.receipt.operationID == input.operationID ||
                         (phase != Phase::verified && phase != Phase::committed)))
    {
      return fail("a machine holds a primary balancer handoff the operation did not admit");
    }
  }
  verdict.pass = true;
  return verdict;
}

// ---------------------------------------------------------------------------
// Journal parsing. Each journal line is `<record> key=value key=value ...`,
// written only by Mothership. Unknown or malformed lines are rejected rather
// than skipped, so a tampered or truncated journal cannot silently drop a
// failed probe or a fault.

struct ProdigyUpgradeQualificationJournals {
  String update = {};
  String rollout = {};
  String probes = {};
  String faults = {};
  String cluster = {};
  String continuity = {};
  String master = {};
};

// Appends one whole line, one writer at a time. A full disk can take only part
// of a line. Nothing is added behind such a part, so it stays the last thing in
// the journal, where the evaluator refuses it.
[[nodiscard]] static inline bool prodigyAppendUpgradeQualificationJournal(const String& path, const String& line, String& failure)
{
  failure.clear();
  String file = {};
  file.assign(path);
  const int fd = ::open(file.c_str(), O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
  int locked = -1;
  while (fd >= 0 && (locked = ::flock(fd, LOCK_EX)) != 0 && errno == EINTR) {}
  struct stat metadata = {};
  char last = '\n';
  bool appended = locked == 0 && ::fstat(fd, &metadata) == 0 && S_ISREG(metadata.st_mode) &&
      (metadata.st_size == 0 || ::pread(fd, &last, 1, metadata.st_size - 1) == 1);
  if (appended && last != '\n')
  {
    (void)::close(fd);
    failure.assign("the journal ends in an incomplete record"_ctv);
    return false;
  }
  String record = {};
  record.assign(line);
  record.append('\n');
  for (uint64_t written = 0; appended && written < record.size();)
  {
    const ssize_t wrote = ::write(fd, record.data() + written, record.size() - written);
    if (wrote > 0) written += uint64_t(wrote);
    else if (wrote == 0 || errno != EINTR) appended = false;
  }
  int error = errno;
  if (fd >= 0 && ::close(fd) != 0 && appended)
  {
    error = errno;
    appended = false;
  }
  if (!appended) failure.assign(std::strerror(error));
  return appended;
}

static inline bool prodigyUpgradeQualificationJournalWhole(const String& text)
{
  return text.empty() || text.data()[text.size() - 1] == '\n';
}

static inline void prodigyUpgradeQualificationSplitLines(const String& text, Vector<String>& lines)
{
  lines.clear();
  uint64_t start = 0;
  for (uint64_t index = 0; index < text.size(); ++index)
    if (text.data()[index] == '\n')
    {
      if (index > start) lines.push_back(text.substr(start, index - start, Copy::yes));
      start = index + 1;
    }
  if (start < text.size()) lines.push_back(text.substr(start, text.size() - start, Copy::yes));
}

// Returns the value of ` key=` in a journal line (the record word is first).
// A line that names the key twice is two damaged records, not one.
static inline bool prodigyUpgradeQualificationJournalField(const String& line, const char *key, String& value)
{
  value.clear();
  const uint64_t keyLength = std::strlen(key);
  bool found = false;
  uint64_t index = 0;
  while (index < line.size())
  {
    while (index < line.size() && line.data()[index] == ' ') ++index;
    const uint64_t start = index;
    while (index < line.size() && line.data()[index] != ' ') ++index;
    const uint64_t length = index - start;
    if (length > keyLength && line.data()[start + keyLength] == '=' &&
        std::memcmp(line.data() + start, key, keyLength) == 0)
    {
      if (found) return false;
      value = line.substr(start + keyLength + 1, length - keyLength - 1, Copy::yes);
      found = true;
    }
  }
  return found;
}

static inline bool prodigyUpgradeQualificationJournalRecord(const String& line, const char *record)
{
  const uint64_t length = std::strlen(record);
  return line.size() > length && line.data()[length] == ' ' && std::memcmp(line.data(), record, length) == 0;
}

static inline bool prodigyUpgradeQualificationJournalUnsigned(const String& line, const char *key, uint64_t& value)
{
  String text = {};
  return prodigyUpgradeQualificationJournalField(line, key, text) && prodigyUpgradeQualificationParseUnsigned(text, value);
}

static inline bool prodigyUpgradeQualificationJournalHex128(const String& line, const char *key, uint128_t& value)
{
  value = 0;
  String text = {};
  if (!prodigyUpgradeQualificationJournalField(line, key, text) || text.size() < 3 || text.size() > 34 ||
      text.data()[0] != '0' || text.data()[1] != 'x') return false;
  for (uint64_t index = 2; index < text.size(); ++index)
  {
    const char c = char(text.data()[index]);
    uint8_t digit = 0;
    if (c >= '0' && c <= '9') digit = uint8_t(c - '0');
    else if (c >= 'a' && c <= 'f') digit = uint8_t(c - 'a' + 10);
    else return false;
    value = (value << 4) | digit;
  }
  return value != 0;
}

// Mothership writes `start id=<id> atMs=<time>` before it probes, samples the
// master or injects a fault, and the result names the same id. If the result
// could not be written, or its writer died, the start remains to show it.
static inline void prodigyUpgradeQualificationStartRecord(uint64_t id, int64_t atMs, String& record)
{
  record.snprintf<"start id={itoa} atMs={itoa}"_ctv>(id, uint64_t(atMs));
}

class ProdigyUpgradeQualificationStarts {
private:

  struct Start {
    uint64_t id = 0;
    int64_t atMs = 0;
    bool finished = false;
  };
  Vector<Start> starts = {};

  Start *find(uint64_t id)
  {
    for (size_t index = starts.size(); index-- > 0;)
      if (starts[index].id == id) return &starts[index];
    return nullptr;
  }

public:

  bool add(const String& line)
  {
    uint64_t id = 0, atMs = 0;
    if (!prodigyUpgradeQualificationJournalUnsigned(line, "id", id) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "atMs", atMs) || id == 0 || find(id) != nullptr) return false;
    Start start = {};
    start.id = id;
    start.atMs = int64_t(atMs);
    starts.push_back(start);
    return true;
  }

  // Every result belongs to exactly one start.
  bool finish(const String& line)
  {
    uint64_t id = 0;
    Start *start = prodigyUpgradeQualificationJournalUnsigned(line, "id", id) ? find(id) : nullptr;
    if (start == nullptr || start->finished) return false;
    start->finished = true;
    return true;
  }

  bool unfinished(int64_t fromMs, int64_t toMs) const
  {
    for (const Start& start : starts)
      if (!start.finished && start.atMs >= fromMs && start.atMs <= toMs) return true;
    return false;
  }
};

// Builds evaluator input from Mothership's journals. The caller supplies the
// machine topology and the final-state facts it observed itself.
static inline bool prodigyBuildUpgradeQualificationInput(const ProdigyUpgradeQualificationJournals& journals,
                                                        const String& operationID,
                                                        uint128_t clusterUUID,
                                                        ProdigyUpgradeQualificationInput& input,
                                                        String& failure)
{
  auto fail = [&](const char *reason) { failure.assign(reason); return false; };
  failure.clear();
  input.updateDispatchedAtMs = 0;
  input.completionObservedAtMs = 0;
  input.probes.clear();
  input.masterSamples.clear();
  input.faults.clear();
  input.incarnations.clear();
  if (!prodigyIsSHA256HexDigest(input.targetBundleSHA256) || clusterUUID == 0)
    return fail("qualification requires a target bundle digest and a cluster identity");
  for (const String *journal : {&journals.update, &journals.rollout, &journals.probes, &journals.faults, &journals.cluster,
                                &journals.continuity, &journals.master})
    if (!prodigyUpgradeQualificationJournalWhole(*journal)) return fail("a qualification journal ends in an incomplete record");

  Vector<String> lines = {};
  uint64_t dispatch = 0;
  prodigyUpgradeQualificationSplitLines(journals.update, lines);
  for (const String& line : lines)
  {
    String operation = {}, target = {};
    uint64_t atMs = 0, id = 0;
    if (!prodigyUpgradeQualificationJournalRecord(line, "update") ||
        !prodigyUpgradeQualificationJournalField(line, "operationID", operation) ||
        !prodigyUpgradeQualificationJournalField(line, "targetBundleSHA256", target) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "dispatch", id) || id == 0 ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "atMs", atMs))
      return fail("update journal contains a malformed record");
    if (!operation.equals(operationID)) continue;
    if (target != input.targetBundleSHA256) return fail("update journal dispatched this operation to a different target");
    if (input.updateDispatchedAtMs == 0 || int64_t(atMs) < input.updateDispatchedAtMs)
    {
      input.updateDispatchedAtMs = int64_t(atMs);
      dispatch = id;
    }
  }
  if (input.updateDispatchedAtMs == 0) return fail("Mothership never dispatched this upgrade operation");

  prodigyUpgradeQualificationSplitLines(journals.rollout, lines);
  for (const String& line : lines)
  {
    uint64_t observedAtMs = 0, coordinatorBootNs = 0, expectedFollowers = 0, expectedWorkers = 0, sequence = 0, kind = 0,
             memberBootNs = 0, authorityGeneration = 0, resumedFromBootNs = 0;
    uint128_t coordinator = 0, member = 0, machine = 0, resumedFrom = 0;
    String resumedFromText = {};
    String target = {}, bundle = {}, machineText = {};
    if (!prodigyUpgradeQualificationJournalRecord(line, "receipt") ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "observedAtMs", observedAtMs) ||
        !prodigyUpgradeQualificationJournalHex128(line, "coordinator", coordinator) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "coordinatorBootNs", coordinatorBootNs) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "expectedFollowers", expectedFollowers) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "expectedWorkers", expectedWorkers) ||
        !prodigyUpgradeQualificationJournalField(line, "target", target) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "sequence", sequence) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "kind", kind) || kind > UINT8_MAX ||
        !prodigyUpgradeQualificationJournalHex128(line, "member", member) ||
        !prodigyUpgradeQualificationJournalField(line, "machine", machineText) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "memberBootNs", memberBootNs) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "authorityGeneration", authorityGeneration) ||
        !prodigyUpgradeQualificationJournalField(line, "bundle", bundle) ||
        coordinatorBootNs > uint64_t(INT64_MAX) || memberBootNs > uint64_t(INT64_MAX))
      return fail("rollout journal contains a malformed receipt");
    // A member whose machine was not yet bound reports 0x0; it stays 0.
    if (!machineText.equal("0x0"_ctv) && !prodigyUpgradeQualificationJournalHex128(line, "machine", machine))
      return fail("rollout journal contains a malformed machine identity");
    // Older journals carry no resume fields; a present field must be whole.
    String resumedFromBootText = {};
    const bool hasResumedFrom = prodigyUpgradeQualificationJournalField(line, "resumedFrom", resumedFromText);
    const bool hasResumedFromBoot = prodigyUpgradeQualificationJournalField(line, "resumedFromBootNs", resumedFromBootText);
    if (hasResumedFrom != hasResumedFromBoot ||
        (hasResumedFrom &&
         ((!resumedFromText.equal("0x0"_ctv) && !prodigyUpgradeQualificationJournalHex128(line, "resumedFrom", resumedFrom)) ||
          !prodigyUpgradeQualificationJournalUnsigned(line, "resumedFromBootNs", resumedFromBootNs) ||
          resumedFromBootNs > uint64_t(INT64_MAX))))
      return fail("rollout journal contains a malformed resumed coordinator identity");
    if (int64_t(observedAtMs) < input.updateDispatchedAtMs) continue;
    ProdigyUpgradeQualificationIncarnation *incarnation = nullptr;
    for (ProdigyUpgradeQualificationIncarnation& candidate : input.incarnations)
      if (candidate.report.coordinatorUUID == coordinator && candidate.report.coordinatorBootNs == int64_t(coordinatorBootNs))
        incarnation = &candidate;
    if (incarnation == nullptr)
    {
      input.incarnations.push_back({});
      incarnation = &input.incarnations.back();
      incarnation->report.clusterUUID = clusterUUID;
      incarnation->report.coordinatorUUID = coordinator;
      incarnation->report.coordinatorBootNs = int64_t(coordinatorBootNs);
      incarnation->report.master = true;
      incarnation->report.version = ProdigyUpgradeRolloutReport::currentVersion;
      incarnation->report.expectedFollowers = uint32_t(std::min<uint64_t>(expectedFollowers, UINT32_MAX));
      incarnation->report.expectedWorkers = uint32_t(std::min<uint64_t>(expectedWorkers, UINT32_MAX));
      incarnation->report.resumedFromCoordinatorUUID = resumedFrom;
      incarnation->report.resumedFromCoordinatorBootNs = int64_t(resumedFromBootNs);
      if (!target.equal("-"_ctv)) incarnation->report.targetBundleSHA256 = target;
    }
    else if (incarnation->report.resumedFromCoordinatorUUID != resumedFrom ||
             incarnation->report.resumedFromCoordinatorBootNs != int64_t(resumedFromBootNs))
    {
      return fail("one rollout coordinator incarnation reported two resumed predecessors");
    }
    else if (!(target.equal("-"_ctv) ? incarnation->report.targetBundleSHA256.empty()
                                     : incarnation->report.targetBundleSHA256 == target))
    {
      return fail("one rollout coordinator incarnation reported two targets");
    }
    else if (incarnation->report.expectedFollowers != expectedFollowers)
    {
      // Workers transition before the Brains, and the coordinator reports
      // its follower count once the follower phase begins. The count may be
      // learned once and never changes after that.
      if (incarnation->report.expectedFollowers != 0 || expectedFollowers == 0 || expectedFollowers > UINT32_MAX)
        return fail("one rollout coordinator incarnation reported two follower counts");
      incarnation->report.expectedFollowers = uint32_t(expectedFollowers);
    }
    size_t position = 0;
    bool duplicate = false;
    for (; position < incarnation->report.receipts.size(); ++position)
    {
      ProdigyUpgradeRolloutReceipt& prior = incarnation->report.receipts[position];
      if (prior.sequence == sequence)
      {
        // Repeated polls re-report the same receipt; it must be identical.
        if (prior.kind != uint8_t(kind) || prior.brainUUID != member || prior.memberBootNs != int64_t(memberBootNs) ||
            prior.authorityGeneration != authorityGeneration ||
            !(bundle.equal("-"_ctv) ? prior.bundleSHA256.empty() : prior.bundleSHA256 == bundle))
          return fail("rollout coordinator rewrote a receipt sequence");
        if (int64_t(observedAtMs) < incarnation->observedAtMs[position]) incarnation->observedAtMs[position] = int64_t(observedAtMs);
        duplicate = true;
        break;
      }
      if (prior.sequence > sequence) break;
    }
    if (duplicate) continue;
    ProdigyUpgradeRolloutReceipt receipt = {};
    receipt.sequence = sequence;
    receipt.kind = uint8_t(kind);
    receipt.brainUUID = member;
    receipt.machineUUID = machine;
    receipt.memberBootNs = int64_t(memberBootNs);
    receipt.authorityGeneration = authorityGeneration;
    if (!bundle.equal("-"_ctv)) receipt.bundleSHA256 = bundle;
    incarnation->report.receipts.insert(incarnation->report.receipts.begin() + position, std::move(receipt));
    incarnation->observedAtMs.insert(incarnation->observedAtMs.begin() + position, int64_t(observedAtMs));
  }

  // A receipt cannot be observed before an earlier-sequenced receipt of the
  // same incarnation was recorded; observation times are monotonic per log.
  int64_t lastTransferObservedAtMs = 0;
  for (ProdigyUpgradeQualificationIncarnation& incarnation : input.incarnations)
  {
    for (size_t index = incarnation.observedAtMs.size(); index-- > 1;)
      if (incarnation.observedAtMs[index - 1] > incarnation.observedAtMs[index])
        incarnation.observedAtMs[index - 1] = incarnation.observedAtMs[index];
    for (size_t index = 0; index < incarnation.report.receipts.size(); ++index)
      if (incarnation.report.receipts[index].kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::masterTransferIssued))
        lastTransferObservedAtMs = std::max(lastTransferObservedAtMs, incarnation.observedAtMs[index]);
  }
  if (lastTransferObservedAtMs == 0) return fail("Mothership never observed the rollout's master transfer receipt");

  // Completion counts Brains only: workers are not rollout coordinators. The
  // Brain count is the coordinator's own expected follower count plus itself.
  uint64_t expectedBrains = 0;
  for (const ProdigyUpgradeQualificationIncarnation& incarnation : input.incarnations)
    expectedBrains = std::max<uint64_t>(expectedBrains, uint64_t(incarnation.report.expectedFollowers) + 1);
  prodigyUpgradeQualificationSplitLines(journals.cluster, lines);
  for (const String& line : lines)
  {
    uint64_t observedAtMs = 0, brains = 0, brainsReady = 0, workloadsHealthy = 0;
    String bundle = {};
    if (!prodigyUpgradeQualificationJournalRecord(line, "cluster") ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "observedAtMs", observedAtMs) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "brains", brains) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "brainsReady", brainsReady) ||
        !prodigyUpgradeQualificationJournalField(line, "bundle", bundle) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "workloadsHealthy", workloadsHealthy) || workloadsHealthy > 1)
      return fail("cluster journal contains a malformed record");
    // Completion is the master's own steady state: every Brain on the target
    // and the promoted master managing every active workload again.
    if (int64_t(observedAtMs) <= lastTransferObservedAtMs || expectedBrains < 3 || brains != expectedBrains ||
        brainsReady != brains || bundle != input.targetBundleSHA256 || workloadsHealthy != 1) continue;
    if (input.completionObservedAtMs == 0 || int64_t(observedAtMs) < input.completionObservedAtMs)
      input.completionObservedAtMs = int64_t(observedAtMs);
  }
  if (input.completionObservedAtMs == 0)
    return fail("Mothership never observed every Brain ready on the target bundle with healthy workloads after the master transfer");

  ProdigyUpgradeQualificationStarts probeStarts = {};
  prodigyUpgradeQualificationSplitLines(journals.probes, lines);
  for (const String& line : lines)
  {
    if (prodigyUpgradeQualificationJournalRecord(line, "start"))
    {
      if (!probeStarts.add(line)) return fail("probe journal contains a malformed start");
      continue;
    }
    uint64_t atMs = 0, port = 0, success = 0;
    ProdigyUpgradeQualificationProbe probe = {};
    if (!prodigyUpgradeQualificationJournalRecord(line, "probe") ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "atMs", atMs) ||
        !prodigyUpgradeQualificationJournalField(line, "address", probe.address) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "port", port) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "success", success) || success > 1)
      return fail("probe journal contains a malformed record");
    if (!probeStarts.finish(line)) return fail("probe journal contains a result without its start");
    probe.atMs = int64_t(atMs);
    probe.success = success == 1;
    input.probes.push_back(std::move(probe));
  }
  if (probeStarts.unfinished(input.updateDispatchedAtMs, input.completionObservedAtMs))
    return fail("a probe during the rollout has no recorded result");
  std::stable_sort(input.probes.begin(), input.probes.end(),
                   [](const ProdigyUpgradeQualificationProbe& lhs, const ProdigyUpgradeQualificationProbe& rhs) {
                     return lhs.atMs < rhs.atMs;
                   });

  // A sample's result is written after the rollout receipts and the cluster
  // state that it observed, so a sample without one may have lost those too.
  ProdigyUpgradeQualificationStarts masterStarts = {};
  prodigyUpgradeQualificationSplitLines(journals.master, lines);
  for (const String& line : lines)
  {
    if (prodigyUpgradeQualificationJournalRecord(line, "start"))
    {
      if (!masterStarts.add(line)) return fail("master journal contains a malformed start");
      continue;
    }
    uint64_t observedAtMs = 0, reachable = 0;
    uint128_t coordinator = 0;
    if (!prodigyUpgradeQualificationJournalRecord(line, "master") ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "observedAtMs", observedAtMs) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "reachable", reachable) || reachable > 1)
      return fail("master journal contains a malformed record");
    String coordinatorText = {};
    if (!prodigyUpgradeQualificationJournalField(line, "coordinator", coordinatorText) ||
        (!coordinatorText.equal("0x0"_ctv) && !prodigyUpgradeQualificationJournalHex128(line, "coordinator", coordinator)) ||
        (reachable == 1) != (coordinator != 0))
      return fail("master journal contains a malformed coordinator");
    if (!masterStarts.finish(line)) return fail("master journal contains a result without its start");
    ProdigyUpgradeQualificationMasterSample sample = {};
    sample.atMs = int64_t(observedAtMs);
    sample.reachable = reachable == 1;
    input.masterSamples.push_back(sample);
  }
  if (masterStarts.unfinished(input.updateDispatchedAtMs, INT64_MAX))
    return fail("a master sample since the update has no recorded result");
  std::stable_sort(input.masterSamples.begin(), input.masterSamples.end(),
                   [](const ProdigyUpgradeQualificationMasterSample& lhs, const ProdigyUpgradeQualificationMasterSample& rhs) {
                     return lhs.atMs < rhs.atMs;
                   });

  ProdigyUpgradeQualificationStarts faultStarts = {};
  prodigyUpgradeQualificationSplitLines(journals.faults, lines);
  for (const String& line : lines)
  {
    if (prodigyUpgradeQualificationJournalRecord(line, "start"))
    {
      if (!faultStarts.add(line)) return fail("fault journal contains a malformed start");
      continue;
    }
    uint64_t startMs = 0, endMs = 0, success = 0;
    String mode = {}, indices = {}, end = {};
    // An open end counts as active ever since.
    const bool stillActive = prodigyUpgradeQualificationJournalField(line, "endMs", end) && end.equal("open"_ctv);
    if (stillActive) endMs = uint64_t(INT64_MAX);
    if (!prodigyUpgradeQualificationJournalRecord(line, "fault") ||
        !prodigyUpgradeQualificationJournalField(line, "mode", mode) ||
        !prodigyUpgradeQualificationJournalField(line, "indices", indices) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "startMs", startMs) ||
        (!stillActive && !prodigyUpgradeQualificationJournalUnsigned(line, "endMs", endMs)) ||
        startMs > uint64_t(INT64_MAX) || endMs > uint64_t(INT64_MAX) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "success", success) || success > 1)
      return fail("fault journal contains a malformed record");
    if (!faultStarts.finish(line)) return fail("fault journal contains a result without its start");
    // Every named machine is a separate fault, and so is one that names none
    // ("-"). A failed provider fault still counts, because it may have disrupted
    // the cluster before failing.
    uint64_t start = 0;
    for (uint64_t index = 0; index <= indices.size(); ++index)
    {
      if (index != indices.size() && indices.data()[index] != ',') continue;
      uint64_t machineIndex = 0;
      if (!indices.equal("-"_ctv) &&
          (!prodigyUpgradeQualificationParseUnsigned(indices.substr(start, index - start, Copy::yes), machineIndex) ||
           machineIndex == 0 || machineIndex > UINT32_MAX))
        return fail("fault journal names an invalid machine index");
      ProdigyUpgradeQualificationFault fault = {};
      fault.mode = mode;
      fault.machineIndex = uint32_t(machineIndex);
      fault.startMs = int64_t(startMs);
      fault.endMs = int64_t(endMs);
      fault.success = success == 1;
      input.faults.push_back(std::move(fault));
      start = index + 1;
    }
  }

  // Nothing says when such a fault ended, so it may have reached the rollout.
  if (faultStarts.unfinished(0, input.completionObservedAtMs)) return fail("an injected fault has no recorded result");

  // Continuity baseline: what this very dispatch observed just before it. An
  // observation of an earlier update says nothing about what ran since.
  input.runtimeBaseline.clear();
  input.containersBaselineObserved = false;
  input.containersBaseline.clear();
  prodigyUpgradeQualificationSplitLines(journals.continuity, lines);
  for (const String& line : lines)
  {
    uint64_t observedAtMs = 0, observedFor = 0;
    if (!prodigyUpgradeQualificationJournalUnsigned(line, "observedAtMs", observedAtMs) ||
        !prodigyUpgradeQualificationJournalUnsigned(line, "dispatch", observedFor))
      return fail("continuity journal contains a malformed record");
    const bool baseline = observedFor == dispatch && observedAtMs <= uint64_t(input.updateDispatchedAtMs);
    if (prodigyUpgradeQualificationJournalRecord(line, "runtime"))
    {
      ProdigyUpgradeQualificationRuntime runtime = {};
      uint64_t machineIndex = 0;
      if (!prodigyUpgradeQualificationJournalUnsigned(line, "machine", machineIndex) || machineIndex == 0 ||
          machineIndex > UINT32_MAX ||
          !prodigyUpgradeQualificationJournalUnsigned(line, "pid", runtime.pid) ||
          !prodigyUpgradeQualificationJournalUnsigned(line, "start", runtime.startTime) ||
          !prodigyUpgradeQualificationJournalUnsigned(line, "mnt", runtime.mountNamespace) ||
          !prodigyUpgradeQualificationJournalUnsigned(line, "net", runtime.networkNamespace) ||
          !prodigyUpgradeQualificationJournalUnsigned(line, "cgroup", runtime.cgroupNamespace) ||
          !prodigyUpgradeQualificationJournalField(line, "exe", runtime.executableSHA256) ||
          !prodigyIsSHA256HexDigest(runtime.executableSHA256))
        return fail("continuity journal contains a malformed runtime record");
      runtime.machineIndex = uint32_t(machineIndex);
      if (!baseline) continue;
      for (const ProdigyUpgradeQualificationRuntime& observed : input.runtimeBaseline)
        if (observed.machineIndex == runtime.machineIndex) return fail("one dispatch observed a machine twice");
      input.runtimeBaseline.push_back(std::move(runtime));
    }
    else if (prodigyUpgradeQualificationJournalRecord(line, "containers"))
    {
      String set = {};
      if (!prodigyUpgradeQualificationJournalField(line, "set", set))
        return fail("continuity journal contains a malformed container record");
      if (!baseline) continue;
      if (input.containersBaselineObserved) return fail("one dispatch observed the container set twice");
      input.containersBaselineObserved = true;
      input.containersBaseline = set.equal("-"_ctv) ? String() : set;
    }
    else
    {
      return fail("continuity journal contains an unknown record");
    }
  }
  return true;
}
