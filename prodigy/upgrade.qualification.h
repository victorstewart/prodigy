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
#include <prodigy/upgrade.rollout.receipts.h>
#include <simdjson.h>

// Bump when the scenario specification changes what a passing run proves.
// Every older receipt then stops admitting a rollout.
inline constexpr uint32_t ProdigyUpgradeQualificationScenarioVersion = 1;
inline constexpr uint32_t ProdigyUpgradeQualificationReceiptVersion = 1;
inline constexpr const char *ProdigyUpgradeQualificationRequiredCases[] = {
  "serial-normal",
  "follower-link-flap",
  "controller-crash",
};
inline constexpr uint64_t ProdigyUpgradeQualificationMaximumProbeGapMs = 3'000;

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
  String rolloutEvidenceSHA256 = {};
  String sealedByMothershipSHA256 = {};
  String result = {};
};

static inline const char *prodigyUpgradeQualificationReceiptKeys[] = {
  "scenarioVersion", "case", "targetBundleSHA256", "targetContractSHA256", "targetReleaseID",
  "sourceBundleSHA256", "sourceContractSHA256", "sourceReleaseID", "clusterUUID", "operationID",
  "followerTransitions", "probeSamples", "probeFailures", "faultExcusedFailures",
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
      !prodigyUpgradeQualificationParseUnsigned(values[13], receipt.faultExcusedFailures))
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
  receipt.rolloutEvidenceSHA256 = values[14];
  receipt.sealedByMothershipSHA256 = values[15];
  receipt.result = values[16];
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

struct ProdigyUpgradeQualificationFault {
  String mode = {};
  uint32_t machineIndex = 0;
  int64_t startMs = 0;
  int64_t endMs = 0;
};

struct ProdigyUpgradeQualificationObservedReceipt {
  int64_t observedAtMs = 0;
  ProdigyUpgradeRolloutReceipt receipt = {};
};

struct ProdigyUpgradeQualificationIncarnation {
  ProdigyUpgradeRolloutReport report = {};
  Vector<int64_t> observedAtMs = {}; // parallel to report.receipts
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
  Vector<ProdigyUpgradeQualificationProbe> probes = {};
  Vector<ProdigyUpgradeQualificationFault> faults = {};
  Vector<ProdigyUpgradeQualificationIncarnation> incarnations = {};
  uint32_t expectedFollowers = 0;
  bool finalClusterOnTarget = false;
  bool finalWorkloadsHealthy = false;
};

struct ProdigyUpgradeQualificationVerdict {
  bool pass = false;
  String failure = {};
  uint64_t followerTransitions = 0;
  uint64_t probeSamples = 0;
  uint64_t probeFailures = 0;
  uint64_t faultExcusedFailures = 0;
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
  if (!input.finalClusterOnTarget) return fail("final cluster report does not show every Brain healthy on the target bundle");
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
  String excusedAddress = {};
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
    excusedAddress = input.machineAddresses[fault->machineIndex - 1];
    excuseStart = fault->startMs;
    excuseEnd = fault->endMs;
  }

  // Probes: every machine endpoint is sampled across the whole window with a
  // bounded gap, and every failure outside the faulted endpoint's outage is a
  // continuity failure. The faulted endpoint must regain service.
  for (const String& address : input.machineAddresses)
  {
    int64_t previous = 0;
    bool before = false, after = false, recovered = !(excusedAddress.equals(address));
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
      const bool excusable = excusedAddress.equals(address) && probe.atMs >= excuseStart;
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
  }
  if (verdict.probeSamples == 0) return fail("no probe sample covered the rollout");
  if (verdict.probeFailures != 0) return fail("application probes failed outside the injected fault");
  verdict.pass = true;
  return verdict;
}
