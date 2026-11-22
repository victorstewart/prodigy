#pragma once

// Shared artifact approval owner. Mothership calls this before planning;
// Brain calls it on its ArtifactIO worker before publishing an admitted bundle.
#include <array>
#include <prodigy/bundle.artifact.h>
#include <prodigy/mothership/mothership.upgrade.contract.h>

class ProdigyApprovedUpgradeBundle {
public:
  String bundleSHA256 = {};
  MothershipUpgradeEnvelope envelope = {};
  MothershipUpgradeContract contract = {};
  String retainedSnapshotPath = {};

  ProdigyApprovedUpgradeBundle(void) = default;
  ProdigyApprovedUpgradeBundle(const ProdigyApprovedUpgradeBundle&) = delete;
  ProdigyApprovedUpgradeBundle& operator=(const ProdigyApprovedUpgradeBundle&) = delete;
  ~ProdigyApprovedUpgradeBundle(void) { reset(); }

  void reset(void)
  {
    if (!retainedSnapshotPath.empty()) (void)::unlink(retainedSnapshotPath.c_str());
    retainedSnapshotPath.clear(); bundleSHA256.clear(); envelope = {}; contract = {};
  }

  bool verifyRetainedSnapshot(String *failure = nullptr) const
  {
    String digest = {};
    if (retainedSnapshotPath.empty() || !prodigyComputeFileSHA256Hex(retainedSnapshotPath, digest, failure) ||
        digest != bundleSHA256)
    {
      if (failure && failure->empty()) failure->assign("approved bundle snapshot changed or is unavailable"_ctv);
      return false;
    }
    return true;
  }
};

static inline bool prodigyExtractFlatBundleEntry(const String& bundlePath, const String& entry,
                                                 String& temporaryPath, uint64_t maximumBytes, String *failure = nullptr)
{
  temporaryPath.assign("/tmp/prodigy-bundle-entry.XXXXXX"_ctv);
  temporaryPath.addNullTerminator();
  int fd = ::mkstemp(reinterpret_cast<char *>(temporaryPath.data()));
  if (fd < 0) { temporaryPath.clear(); if (failure) failure->assign("bundle entry extraction temporary file creation failed"_ctv); return false; }
  (void)::close(fd);
  temporaryPath = temporaryPath.substr(0, std::strlen(temporaryPath.c_str()), Copy::yes);
  String command;
  // bash's file-size limit uses KiB. Bound the writer itself; checking stat
  // only after extraction would let a compressed member exhaust local disk.
  command.snprintf<"ulimit -f {itoa}; exec tar --zstd -xOf "_ctv>((maximumBytes + 1023) / 1024);
  prodigyAppendShellSingleQuoted(command, bundlePath);
  command.append(" "_ctv); prodigyAppendShellSingleQuoted(command, entry);
  command.append(" > "_ctv); prodigyAppendShellSingleQuoted(command, temporaryPath);
  if (!prodigyRunLocalShellCommand(command, failure)) { (void)::unlink(temporaryPath.c_str()); temporaryPath.clear(); return false; }
  struct stat metadata = {};
  if (::stat(temporaryPath.c_str(), &metadata) != 0 || !S_ISREG(metadata.st_mode) || metadata.st_size <= 0 || uint64_t(metadata.st_size) > maximumBytes) { (void)::unlink(temporaryPath.c_str()); temporaryPath.clear(); if (failure) failure->assign("bundle entry extraction exceeded its size bound or was not a nonempty regular file"_ctv); return false; }
  return true;
}

static inline bool prodigyExtractFlatBundleEntryEitherPrefix(const String& bundlePath, const String& entry,
                                                             String& path, uint64_t maximumBytes, String *failure = nullptr)
{
  if (prodigyExtractFlatBundleEntry(bundlePath, entry, path, maximumBytes, failure)) return true;
  String prefixed;
  prefixed.append("./"_ctv); prefixed.append(entry);
  return prodigyExtractFlatBundleEntry(bundlePath, prefixed, path, maximumBytes, failure);
}

// Warm exec retains these kernel programs. A rollout is safe only if the
// bytecode that would be loaded on a cold start is identical at both ends.
inline constexpr const char *prodigyRetainedRuntimeObjects[] = {
  "balancer.ebpf.o", "host.ingress.router.ebpf.o", "host.egress.router.ebpf.o",
  "container.ingress.router.ebpf.o", "container.ingress.router.declared.ebpf.o",
  "container.egress.router.ebpf.o", "container.egress.router.declared.ebpf.o",
  "tunnel_to_nic.ebpf.o"
};

using ProdigyRuntimeBundleMembers = std::array<String, std::size(prodigyRetainedRuntimeObjects)>;

static inline bool prodigyListRuntimeBundleMembers(const String& bundle,
                                                    ProdigyRuntimeBundleMembers& entries,
                                                    String *failure)
{
  String command;
  command.assign("tar --zstd -tf "_ctv);
  prodigyAppendShellSingleQuoted(command, bundle);
  FILE *listing = ::popen(command.c_str(), "r");
  bool valid = listing != nullptr;
  if (listing)
  {
    char line[4096];
    while (valid && std::fgets(line, sizeof(line), listing))
    {
      char *end = std::strchr(line, '\n');
      if (!end) { valid = false; break; }
      *end = '\0';
      const char *name = std::strncmp(line, "./", 2) == 0 ? line + 2 : line;
      for (size_t i = 0; i < entries.size(); ++i)
      {
        if (std::strcmp(name, prodigyRetainedRuntimeObjects[i]) != 0) continue;
        valid = entries[i].empty();
        entries[i].assign(line);
        break;
      }
    }
    const bool readable = std::ferror(listing) == 0;
    const int status = ::pclose(listing);
    valid = valid && readable && status == 0;
  }
  if (!valid && failure) failure->assign("could not read unambiguous runtime BPF member list from approved bundle"_ctv);
  return valid;
}

static inline bool prodigyRuntimeBundleMemberDigest(const String& bundle, const String& entry,
                                                    String& digest, String *failure)
{
  String path;
  if (!prodigyExtractFlatBundleEntry(bundle, entry, path, 64ULL * 1024 * 1024, failure)) return false;
  const bool hashed = prodigyComputeFileSHA256Hex(path, digest, failure);
  (void)::unlink(path.c_str());
  return hashed;
}

static inline bool prodigySameClusterRuntimeBPFIdentical(const ProdigyApprovedUpgradeBundle& source,
                                                         const ProdigyApprovedUpgradeBundle& target,
                                                         String *failure = nullptr)
{
  if (failure) failure->clear();
  ProdigyRuntimeBundleMembers before = {}, after = {};
  if (!prodigyListRuntimeBundleMembers(source.retainedSnapshotPath, before, failure) ||
      !prodigyListRuntimeBundleMembers(target.retainedSnapshotPath, after, failure)) return false;
  for (size_t i = 0; i < before.size(); ++i)
  {
    if (before[i].empty() && after[i].empty()) continue;
    if (!before[i].empty() && !after[i].empty())
    {
      String sourceDigest, targetDigest;
      if (!prodigyRuntimeBundleMemberDigest(source.retainedSnapshotPath, before[i], sourceDigest, failure) ||
          !prodigyRuntimeBundleMemberDigest(target.retainedSnapshotPath, after[i], targetDigest, failure)) return false;
      if (sourceDigest == targetDigest) continue;
    }
    if (failure)
    {
      failure->assign("same-cluster warm upgrade would retain a different runtime BPF object: "_ctv);
      failure->append(prodigyRetainedRuntimeObjects[i]);
      failure->append("; use a fresh cluster deployment"_ctv);
    }
    return false;
  }
  return true;
}

static inline bool prodigyApproveBundleUpgradeContract(const String& bundlePath,
                                                       ProdigyApprovedUpgradeBundle& approved,
                                                       String *failure = nullptr)
{
  approved.reset(); if (failure) failure->clear();
  if (!prodigyApproveBundleArtifact(bundlePath, approved.bundleSHA256, failure)) return false;
  String snapshotPath, contractPath, prodigyPath, mothershipPath, contractBytes;
  auto cleanup = [&] { if (!snapshotPath.empty()) (void)::unlink(snapshotPath.c_str()); if (!contractPath.empty()) (void)::unlink(contractPath.c_str()); if (!prodigyPath.empty()) (void)::unlink(prodigyPath.c_str()); if (!mothershipPath.empty()) (void)::unlink(mothershipPath.c_str()); };
  // Every entry must come from the same approved bytes. Reopening the caller's
  // pathname for each tar invocation would permit a changed bundle to mix an
  // approved digest with a different contract or component.
  snapshotPath.assign("/tmp/prodigy-approved-bundle.XXXXXX"_ctv);
  snapshotPath.addNullTerminator();
  int snapshotFD = ::mkstemp(reinterpret_cast<char *>(snapshotPath.data()));
  if (snapshotFD < 0)
  {
    snapshotPath.clear();
    if (failure) failure->assign("approved bundle snapshot creation failed"_ctv);
    return false;
  }
  (void)::close(snapshotFD);
  snapshotPath = snapshotPath.substr(0, std::strlen(snapshotPath.c_str()), Copy::yes);
  String copyCommand, snapshotDigest;
  copyCommand.assign("cp --reflink=auto -- "_ctv);
  prodigyAppendShellSingleQuoted(copyCommand, bundlePath);
  copyCommand.append(" "_ctv);
  prodigyAppendShellSingleQuoted(copyCommand, snapshotPath);
  if (!prodigyRunLocalShellCommand(copyCommand, failure) ||
      ::chmod(snapshotPath.c_str(), 0400) != 0 ||
      !prodigyComputeFileSHA256Hex(snapshotPath, snapshotDigest, failure) ||
      snapshotDigest != approved.bundleSHA256)
  {
    if (failure && failure->empty()) failure->assign("bundle changed after local approval"_ctv);
    cleanup();
    approved.reset();
    return false;
  }
  constexpr uint64_t maximumContractBytes = 256 * 1024;
  constexpr uint64_t maximumExecutableBytes = 1024ULL * 1024 * 1024;
  if (!prodigyExtractFlatBundleEntryEitherPrefix(snapshotPath, "containers/plans/upgrade-compatibility.json"_ctv, contractPath, maximumContractBytes, failure) ||
      !prodigyExtractFlatBundleEntryEitherPrefix(snapshotPath, "prodigy"_ctv, prodigyPath, maximumExecutableBytes, failure) ||
      !prodigyExtractFlatBundleEntryEitherPrefix(snapshotPath, "tools/mothership"_ctv, mothershipPath, maximumExecutableBytes, failure)) { cleanup(); approved.reset(); return false; }
  Filesystem::openReadAtClose(-1, contractPath, contractBytes, maximumContractBytes + 1);
  if (contractBytes.empty() || contractBytes.size() > maximumContractBytes || !prodigyComputeSHA256Hex(contractBytes, approved.envelope.contractSHA256, failure) || !prodigyComputeFileSHA256Hex(prodigyPath, approved.envelope.prodigySHA256, failure) || !prodigyComputeFileSHA256Hex(mothershipPath, approved.envelope.mothershipSHA256, failure)) { if (failure && failure->empty()) failure->assign("upgrade contract or bundle component extraction failed"_ctv); cleanup(); approved.reset(); return false; }
  approved.envelope.approvedByBundleOwner = true;
  approved.envelope.approvedBundleSHA256 = approved.bundleSHA256;
  const bool parsed = mothershipParseUpgradeContract(contractBytes, approved.envelope, approved.contract, failure);
  if (parsed)
  {
    approved.retainedSnapshotPath = snapshotPath;
    snapshotPath.clear();
  }
  cleanup(); if (!parsed) approved.reset(); return parsed;
}

// Artifact policy validation is shared by Mothership and Brain. It does not
// replace a fresh authority observation or the durable admission record.
static inline bool prodigyValidateSameClusterUpgradeTarget(
    const ProdigyApprovedUpgradeBundle& approved,
    const String& observedTargetArchitecture,
    uint128_t targetClusterUUID,
    String *failure = nullptr)
{
  if (failure) failure->clear();

  if (!mothershipUpgradeValidEnvelope(approved.envelope) ||
      approved.envelope.approvedBundleSHA256 != approved.bundleSHA256 ||
      approved.contract.contractSHA256 != approved.envelope.contractSHA256)
  {
    if (failure) failure->assign("approved bundle contract envelope is incomplete"_ctv);
    return false;
  }

  if (!mothershipUpgradeCanonicalArchitecture(observedTargetArchitecture) ||
      observedTargetArchitecture != approved.contract.architecture)
  {
    if (failure) failure->assign("observed target architecture does not match approved upgrade contract"_ctv);
    return false;
  }

  if (targetClusterUUID == 0)
  {
    if (failure) failure->assign("target cluster UUID is unavailable for update admission"_ctv);
    return false;
  }

  if (approved.contract.disposition == MothershipUpgradeDisposition::unsupported)
  {
    if (failure) failure->assign("approved target release declares upgrades unsupported"_ctv);
    return false;
  }

  if (approved.contract.disposition == MothershipUpgradeDisposition::newClusterRequired)
  {
    if (failure) failure->assign("approved target release requires independent-cluster migration"_ctv);
    return false;
  }

  if (approved.contract.disposition == MothershipUpgradeDisposition::sameClusterCohortRecovery)
  {
    if (failure) failure->assign("approved target release requires same-cluster cohort recovery"_ctv);
    return false;
  }

  if (!approved.contract.compatibility.allCompatible())
  {
    if (failure) failure->assign("approved target release lacks full same-cluster compatibility"_ctv);
    return false;
  }

  if (approved.contract.transportIdentityMode != "preserveClusterIdentity"_ctv)
  {
    if (failure) failure->assign("approved target release does not preserve cluster transport identity"_ctv);
    return false;
  }

  return true;
}

// A cohort recovery stops the whole qualified same-identity cohort before the
// new runtime starts, so its wire axis may be incompatible.  It remains
// stricter than a generic target check on every retained-state axis and leaves
// exact source binding to the immutable recovery admission owner.
static inline bool prodigyValidateRuntimeRecoveryTarget(
    const ProdigyApprovedUpgradeBundle& approved,
    const String& observedTargetArchitecture,
    uint128_t targetClusterUUID,
    String *failure = nullptr)
{
  if (approved.contract.disposition == MothershipUpgradeDisposition::sameClusterRollout)
    return prodigyValidateSameClusterUpgradeTarget(approved, observedTargetArchitecture, targetClusterUUID, failure);

  if (failure) failure->clear();
  if (!mothershipUpgradeValidEnvelope(approved.envelope) ||
      approved.envelope.approvedBundleSHA256 != approved.bundleSHA256 ||
      approved.contract.contractSHA256 != approved.envelope.contractSHA256)
  {
    if (failure) failure->assign("approved bundle contract envelope is incomplete"_ctv);
    return false;
  }
  if (!mothershipUpgradeCanonicalArchitecture(observedTargetArchitecture) ||
      observedTargetArchitecture != approved.contract.architecture)
  {
    if (failure) failure->assign("observed target architecture does not match approved upgrade contract"_ctv);
    return false;
  }
  if (targetClusterUUID == 0)
  {
    if (failure) failure->assign("target cluster UUID is unavailable for update admission"_ctv);
    return false;
  }
  if (approved.contract.disposition != MothershipUpgradeDisposition::sameClusterCohortRecovery ||
      approved.contract.transportIdentityMode != "preserveClusterIdentity"_ctv ||
      approved.contract.minimumHealthyBrains < 3 || approved.contract.requiredFreeBytes == 0 ||
      !approved.contract.compatibility.cohortRecoveryCompatible())
  {
    if (failure) failure->assign("approved target release is not qualified for same-cluster cohort recovery"_ctv);
    return false;
  }
  return true;
}

static inline bool prodigyValidateSameClusterUpgradeRelease(
    const ProdigyApprovedUpgradeBundle& approved,
    const String& observedTargetArchitecture,
    uint128_t targetClusterUUID,
    const MothershipUpgradeIdentity *observedSource,
    bool observedCurrentUpdaterSupportsSerialFollowers,
    String *failure = nullptr)
{
  if (!prodigyValidateSameClusterUpgradeTarget(approved, observedTargetArchitecture,
                                              targetClusterUUID, failure)) return false;

  if (observedSource == nullptr)
  {
    if (failure) failure->assign("observed source release identity is unavailable; typed Brain report is required"_ctv);
    return false;
  }

  if (!mothershipUpgradeDeclaredSource(approved.contract, *observedSource))
  {
    if (failure) failure->assign("observed source release identity is not declared by approved target contract"_ctv);
    return false;
  }

  if (!observedCurrentUpdaterSupportsSerialFollowers)
  {
    if (failure) failure->assign("current updater serial-follower capability is unqualified; typed Brain report is required"_ctv);
    return false;
  }

  return true;
}

// A controller fix may resume an immutable recovery whose runtime target is
// older. Approve that controller independently, and require its release policy
// to name the exact admitted target as a compatible predecessor. This grants
// no new runtime target or admission and does not replace live phase gates.
static inline bool prodigyValidateRuntimeRecoveryDriver(
    const ProdigyApprovedUpgradeBundle& driver,
    const String& executingMothershipSHA256,
    const MothershipUpgradeIdentity& admittedTarget,
    const String& architecture,
    uint128_t clusterUUID,
    String *failure = nullptr)
{
  if (!prodigyIsSHA256HexDigest(executingMothershipSHA256) ||
      executingMothershipSHA256 != driver.contract.mothershipSHA256)
  {
    if (failure) failure->assign("recovery controller does not match the approved driver bundle"_ctv);
    return false;
  }
  if (!prodigyValidateRuntimeRecoveryTarget(driver, architecture, clusterUUID, failure)) return false;
  if (!mothershipUpgradeDeclaredSource(driver.contract, admittedTarget))
  {
    if (failure) failure->assign("observed source release identity is not declared by approved target contract"_ctv);
    return false;
  }
  return true;
}

static inline bool prodigyPreflightLegacySameClusterUpdate(
    const ProdigyApprovedUpgradeBundle& approved,
    const String& observedTargetArchitecture,
    uint128_t targetClusterUUID,
    const MothershipUpgradeIdentity *observedSource,
    bool observedCurrentUpdaterSupportsSerialFollowers,
    String *failure = nullptr)
{
  if (!prodigyValidateSameClusterUpgradeRelease(approved, observedTargetArchitecture,
      targetClusterUUID, observedSource, observedCurrentUpdaterSupportsSerialFollowers, failure)) return false;

  // This command has no durable operation ID or immutable admission receipt.
  // Never treat a locally computed preflight as rollout authorization.
  if (failure) failure->assign("legacy updateProdigy requires a persisted typed admission record before dispatch"_ctv);
  return false;
}
