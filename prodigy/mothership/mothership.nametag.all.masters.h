#pragma once

// Nametag all-masters records that outlive the retired three-site
// orchestration: the initial-seed journal used by retained-recovery repair,
// the seed placement row and private counterpart check used by stateful
// reseed, and the source-baseline readiness predicates.  No member is
// selected, drained, fenced, or retired by these records.

#include <prodigy/types.h>
#include <prodigy/cousin.discovery.h>
#include <prodigy/cousin.route.h>
#include <prodigy/cousin.service.permission.h>
#include <prodigy/mothership/mothership.cluster.types.h>
#include <prodigy/persistent.state.h>

class MothershipNametagAllMastersSite {
public:
  uint128_t clusterUUID = 0;
  uint64_t pulseDeploymentID = 0;
  uint64_t hotDeploymentID = 0;
  uint64_t coldDeploymentID = 0;
  uint64_t radarDeploymentID = 0;
  uint64_t truthDeploymentID = 0;
  uint64_t app6DeploymentID = 0;
};

template <typename S>
static void serialize(S&& serializer, MothershipNametagAllMastersSite& value)
{
  serializer.value16b(value.clusterUUID); serializer.value8b(value.pulseDeploymentID);
  serializer.value8b(value.hotDeploymentID); serializer.value8b(value.coldDeploymentID);
  serializer.value8b(value.radarDeploymentID); serializer.value8b(value.truthDeploymentID); serializer.value8b(value.app6DeploymentID);
}

struct MothershipNametagSeedRouteReference {
  uint8_t site = 0;
  uint16_t applicationID = 0;
  uint32_t shardGroup = 0;
  uint128_t routeUUID = 0;
};
template <typename S> static void serialize(S&& serializer, MothershipNametagSeedRouteReference& value) {
  serializer.value1b(value.site); serializer.value2b(value.applicationID);
  serializer.value4b(value.shardGroup); serializer.value16b(value.routeUUID);
}

struct MothershipNametagSourceRepairPlan {
  uint16_t applicationID = 0;
  uint64_t previousDeploymentID = 0, successorDeploymentID = 0;
  String normalizedPlan, planSHA256, artifactSHA256;
  uint64_t artifactBytes = 0;
  DeploymentIdentityReport predecessor;
};
template <typename S> static void serialize(S&& s, MothershipNametagSourceRepairPlan& v) {
  s.value2b(v.applicationID); s.value8b(v.previousDeploymentID); s.value8b(v.successorDeploymentID);
  s.text1b(v.normalizedPlan, 1024 * 1024); s.text1b(v.planSHA256, 64); s.text1b(v.artifactSHA256, 64);
  s.value8b(v.artifactBytes); s.object(v.predecessor);
}
static inline bool mothershipNametagSourceRepairPlanValid(const MothershipNametagSourceRepairPlan& value,
    bool singleShardStores = false);

class MothershipNametagAllMastersIntent {
public:
  static constexpr uint32_t version = 4;
  static constexpr uint32_t sourceCutVersion = 5;
  static constexpr uint32_t seedRouteVersion = 6;
  static constexpr uint32_t expiredCutRecoveryVersion = 7;
  static constexpr uint32_t radarExpiredCutRecoveryVersion = 8;
  static constexpr uint32_t singleShardSeedVersion = 9;
  static constexpr uint32_t singleShardExpiredCutRecoveryVersion = 10;
  static constexpr uint32_t singleShardRadarExpiredCutRecoveryVersion = 11;
  static constexpr uint32_t legacyHotColdShardGroups = 3;
  uint32_t protocolVersion = version;
  constexpr bool usesSingleShardStores() const {
    return protocolVersion >= singleShardSeedVersion && protocolVersion <= singleShardRadarExpiredCutRecoveryVersion;
  }
  constexpr bool isInitialSeed() const {
    return protocolVersion == seedRouteVersion || protocolVersion == singleShardSeedVersion;
  }
  constexpr bool isRadarExpiredCutRecovery() const {
    return protocolVersion == radarExpiredCutRecoveryVersion || protocolVersion == singleShardRadarExpiredCutRecoveryVersion;
  }
  constexpr bool isExpiredCutRecovery() const {
    return protocolVersion == expiredCutRecoveryVersion || protocolVersion == singleShardExpiredCutRecoveryVersion ||
        isRadarExpiredCutRecovery();
  }
  constexpr uint32_t hotColdShardGroups() const { return usesSingleShardStores() ? 1u : legacyHotColdShardGroups; }
  constexpr uint32_t sourceGroupCount() const { return 2 + 2 * hotColdShardGroups(); }
  constexpr uint32_t sourceBaselineVersion() const {
    return usesSingleShardStores() ? ProdigyNametagSourceBaselineCommand::singleShardVersion :
        ProdigyNametagSourceBaselineCommand::version;
  }
  uint128_t operationUUID = 0;
  uint128_t sourceBaselineOperationUUID = 0;
  // Canonical site order is EWR, ORD, LAN.  Truth is populated only at EWR.
  Vector<MothershipNametagAllMastersSite> sites;
  // Three durable paths for each direct site pair name both local ends: 18
  // authorities total.  Mothership re-loads each exact record and obtains a
  // fresh authenticated readiness receipt before it delivers any seed.
  Vector<CrossClusterMasqueGatewayAuthority> directGatewayAuthorities;
  Vector<MothershipNametagSeedRouteReference> seedRoutes;
  // A new management run retains the original remote bootstrap seed identity.
  // Native preparation fills these witnesses before normal source deployment.
  uint128_t predecessorOperationUUID = 0;
  String predecessorRecordSHA256, initialSeedRecordSHA256, predecessorBaselineSHA256;
  Vector<MothershipNametagSourceRepairPlan> sourceRepairPlans;
};

// Initial remote launches are journaled before installing any bootstrap fence
// or sending a deployment request. The normalized plan bytes remain the owner
// of the plan identity on every retry.
struct MothershipNametagInitialSeedPlan {
  uint8_t site = 0;
  uint16_t applicationID = 0;
  uint64_t deploymentID = 0;
  String normalizedPlan, planSHA256, artifactPath, artifactSHA256;
  uint64_t artifactBytes = 0;
  uint32_t nShardGroups = 0;
};
template <typename S> static void serialize(S&& s, MothershipNametagInitialSeedPlan& v) {
  s.value1b(v.site); s.value2b(v.applicationID); s.value8b(v.deploymentID);
  s.text1b(v.normalizedPlan, 1024 * 1024); s.text1b(v.planSHA256, 64);
  s.text1b(v.artifactPath, 4096); s.text1b(v.artifactSHA256, 64);
  s.value8b(v.artifactBytes); s.value4b(v.nShardGroups);
}
struct MothershipNametagInitialSeedRecord {
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  uint128_t operationUUID = 0, baselineOperationUUID = 0;
  String intentBytes, intentSHA256, baselineReceiptSHA256;
  Vector<MothershipNametagInitialSeedPlan> plans;
  uint8_t dispatchMask = 0, completedMask = 0;
};
template <typename S> static void serialize(S&& s, MothershipNametagInitialSeedRecord& v) {
  s.value4b(v.protocolVersion); s.value16b(v.operationUUID); s.value16b(v.baselineOperationUUID);
  s.text1b(v.intentBytes, 1024 * 1024); s.text1b(v.intentSHA256, 64); s.text1b(v.baselineReceiptSHA256, 64);
  s.container(v.plans, 8); s.value1b(v.dispatchMask); s.value1b(v.completedMask);
}

// Mothership, rather than a caller, selects every seed edge after it has
// authenticated the live deployment reports. Each group has one ORD and one
// LAN route, and each route seeds three replicas. EWR is
// the populated baseline and is never instructed to seed itself. Keeping the target
// identity in the row prevents a later reschedule from silently inheriting a
// seed receipt for a different process.
class MothershipNametagAllMastersSeedPlacement {
public:
  uint8_t site = UINT8_MAX;
  // Store kind is intentionally coarse for native lifecycle routing.  The
  // exact application identity prevents Hot/Cold and Pulse/Radar swaps.
  uint16_t applicationID = 0;
  DeploymentIdentityStoreKind storeKind = DeploymentIdentityStoreKind::unknown;
  uint32_t shardGroup = UINT32_MAX;
  uint128_t targetClusterUUID = 0;
  uint64_t targetDeploymentID = 0;
  uint128_t targetContainerUUID = 0;
  uint128_t sourceClusterUUID = 0;
  uint64_t sourceDeploymentID = 0;
  uint128_t sourceContainerUUID = 0;
  uint64_t seedGeneration = 0;
  // Historic authority fields remain for old store compatibility. They are
  // never interpreted as the EWR source-content proof.
  String fixtureSHA256;
  String expectedCatchupWatermarkSHA256;
  // v6 carries the native source boundary separately from legacy fixture
  // fields. Only these values authorize an EWR-to-remote seed.
  String sourceContentWatermarkSHA256;
  String sourceCatchupWatermarkSHA256;
  bool deliveryApplied = false;
  bool catchupObserved = false;
  ProdigyStatefulStoreReceipt nativeSourceCutReceipt = {.protocolVersion = 0};
};

template <typename S>
static void serialize(S&& serializer, MothershipNametagAllMastersIntent& value)
{
  serializer.value4b(value.protocolVersion); serializer.value16b(value.operationUUID);
  serializer.container(value.sites, 3);
  serializer.container(value.directGatewayAuthorities, 18,
      [](auto& nested, CrossClusterMasqueGatewayAuthority& authority) { nested.object(authority); });
  if (value.protocolVersion >= MothershipNametagAllMastersIntent::sourceCutVersion)
    serializer.value16b(value.sourceBaselineOperationUUID);
  if (value.protocolVersion >= MothershipNametagAllMastersIntent::seedRouteVersion)
    serializer.container(value.seedRoutes, 16, [](auto& nested, MothershipNametagSeedRouteReference& reference) { nested.object(reference); });
  if (value.isExpiredCutRecovery()) {
    serializer.value16b(value.predecessorOperationUUID); serializer.text1b(value.predecessorRecordSHA256, 64);
    serializer.text1b(value.initialSeedRecordSHA256, 64); serializer.text1b(value.predecessorBaselineSHA256, 64);
    serializer.container(value.sourceRepairPlans, 2);
  }
}

static inline uint32_t mothershipNametagAllMastersStoreIndex(uint16_t applicationID)
{
  switch (applicationID) {
    case MeshRegistry::Pulse::applicationID: return 0;
    case MeshRegistry::Hot::applicationID: return 1;
    case MeshRegistry::Cold::applicationID: return 2;
    case MeshRegistry::Radar::applicationID: return 3;
    default: return UINT32_MAX;
  }
}

static inline uint32_t mothershipNametagAllMastersShardGroups(
    const MothershipNametagAllMastersIntent& intent, uint16_t applicationID)
{
  const auto store = mothershipNametagAllMastersStoreIndex(applicationID);
  if (store == UINT32_MAX) return 0;
  return store == 1 || store == 2 ? intent.hotColdShardGroups() : 1;
}

static inline DeploymentIdentityStoreKind mothershipNametagAllMastersStoreKind(uint16_t applicationID)
{
  const auto store = mothershipNametagAllMastersStoreIndex(applicationID);
  if (store == UINT32_MAX) return DeploymentIdentityStoreKind::unknown;
  return store == 1 || store == 2 ? DeploymentIdentityStoreKind::kv : DeploymentIdentityStoreKind::graph;
}

static inline bool mothershipNametagAllMastersSiteIdentityMatches(uint32_t site,
    uint128_t expectedClusterUUID, const MothershipProdigyCluster& cluster)
{
  // Names are operator labels, not geographic authority.  In particular, the
  // retained LAN and each newly created cloud cluster have unique run names.
  if (expectedClusterUUID == 0 || cluster.clusterUUID != expectedClusterUUID) return false;
  if (site < 2)
    return cluster.deploymentMode == MothershipClusterDeploymentMode::remote &&
        cluster.provider == MothershipClusterProvider::vultr &&
        (site == 0 ? cluster.providerScope == "ewr"_ctv : cluster.providerScope == "ord"_ctv);
  return site == 2 && cluster.deploymentMode == MothershipClusterDeploymentMode::local &&
      cluster.provider == MothershipClusterProvider::unknown && cluster.providerScope.empty();
}

static inline bool mothershipNametagAllMastersPreparedSiteMatches(uint32_t site,
    const String& expectedName, const MothershipProdigyCluster& cluster)
{
  return !expectedName.empty() && cluster.name.equal(expectedName) &&
      mothershipNametagAllMastersSiteIdentityMatches(site, cluster.clusterUUID, cluster) &&
      cluster.nBrains == 3 && cluster.topology.machines.size() == 3;
}

static inline bool mothershipNametagAllMastersDirectGatewayTopologyValid(
    const MothershipNametagAllMastersIntent& intent)
{
  if (intent.directGatewayAuthorities.size() != 18) return false;
  const CrossClusterMasqueGatewayAuthority *directions[3][3][3] = {};
  uint128_t siteMachines[3][3] = {};
  uint32_t machineAuthorityCounts[3][3] = {};
  for (const auto& authority : intent.directGatewayAuthorities) {
    if (authority.state != CrossClusterMasqueGatewayState::active || authority.pairUUID == 0 ||
        authority.pairOperationUUID == 0 || authority.localMachineUUID == 0 || authority.peerMachineUUID == 0 ||
        authority.localMachineUUID == authority.peerMachineUUID || authority.localClusterUUID == authority.peerClusterUUID ||
        authority.tunnelSlot >= 3 || authority.gatewaySlot != authority.tunnelSlot) return false;
    uint32_t pairAuthorities = 0;
    for (const auto& other : intent.directGatewayAuthorities) {
      if (other.pairUUID == authority.pairUUID) {
        if (other.pairOperationUUID != authority.pairOperationUUID ||
            !((other.localClusterUUID == authority.localClusterUUID && other.peerClusterUUID == authority.peerClusterUUID) ||
              (other.localClusterUUID == authority.peerClusterUUID && other.peerClusterUUID == authority.localClusterUUID))) return false;
        ++pairAuthorities;
      }
      if (&other != &authority && other.pairOperationUUID == authority.pairOperationUUID &&
          other.pairUUID != authority.pairUUID) return false;
    }
    // One enrolled site pair owns three reciprocal tunnel slots: three local
    // authorities at each end, all bound to the enrollment's one pair UUID.
    if (pairAuthorities != 6) return false;
    uint32_t local = UINT32_MAX, peer = UINT32_MAX;
    for (uint32_t site = 0; site < 3; ++site) {
      if (intent.sites[site].clusterUUID == authority.localClusterUUID) local = site;
      if (intent.sites[site].clusterUUID == authority.peerClusterUUID) peer = site;
    }
    if (local == UINT32_MAX || peer == UINT32_MAX || local == peer || directions[local][peer][authority.tunnelSlot] != nullptr) return false;
    directions[local][peer][authority.tunnelSlot] = &authority;
    uint128_t& machine = siteMachines[local][authority.gatewaySlot];
    if (machine != 0 && machine != authority.localMachineUUID) return false;
    for (uint32_t site = 0; site < 3; ++site) for (uint32_t slot = 0; slot < 3; ++slot)
      if ((site != local || slot != authority.gatewaySlot) && siteMachines[site][slot] == authority.localMachineUUID) return false;
    machine = authority.localMachineUUID;
    if (++machineAuthorityCounts[local][authority.gatewaySlot] > 2) return false;
  }
  for (uint32_t left = 0; left < 3; ++left) for (uint32_t right = left + 1; right < 3; ++right) {
    for (uint32_t path = 0; path < 3; ++path) {
      const auto *forward = directions[left][right][path];
      const auto *reverse = directions[right][left][path];
      if (forward == nullptr || reverse == nullptr || forward->pairUUID != reverse->pairUUID ||
          forward->pairOperationUUID != reverse->pairOperationUUID ||
          forward->localMachineUUID != reverse->peerMachineUUID || forward->peerMachineUUID != reverse->localMachineUUID ||
          forward->tunnelSlot != reverse->tunnelSlot) return false;
    }
  }
  for (uint32_t site = 0; site < 3; ++site) for (uint32_t slot = 0; slot < 3; ++slot)
    if (siteMachines[site][slot] == 0 || machineAuthorityCounts[site][slot] != 2) return false;
  return true;
}

static inline bool mothershipNametagAllMastersIntentValid(const MothershipNametagAllMastersIntent& intent)
{
  if ((intent.protocolVersion != MothershipNametagAllMastersIntent::version &&
       intent.protocolVersion != MothershipNametagAllMastersIntent::sourceCutVersion &&
       !intent.isInitialSeed() &&
       !intent.isExpiredCutRecovery()) ||
      (intent.protocolVersion >= MothershipNametagAllMastersIntent::sourceCutVersion && intent.sourceBaselineOperationUUID == 0) ||
      (intent.protocolVersion == MothershipNametagAllMastersIntent::version && intent.sourceBaselineOperationUUID != 0) ||
      intent.operationUUID == 0 ||
      intent.sites.size() != 3) return false;
  for (uint32_t site = 0; site < intent.sites.size(); ++site) {
    const auto& value = intent.sites[site];
    if (value.clusterUUID == 0 || value.pulseDeploymentID == 0 || value.hotDeploymentID == 0 ||
        value.coldDeploymentID == 0 || value.radarDeploymentID == 0 || value.app6DeploymentID == 0 ||
        ((site == 0) != (value.truthDeploymentID != 0))) return false;
    const uint64_t deploymentIDs[] = {value.pulseDeploymentID, value.hotDeploymentID, value.coldDeploymentID,
                                      value.radarDeploymentID, value.app6DeploymentID, value.truthDeploymentID};
    for (uint32_t left = 0; left < (site == 0 ? 6u : 5u); ++left)
      for (uint32_t right = 0; right < left; ++right)
        if (deploymentIDs[left] == deploymentIDs[right]) return false;
    for (uint32_t other = 0; other < site; ++other)
      if (intent.sites[other].clusterUUID == value.clusterUUID) return false;
  }
  if (intent.protocolVersion >= MothershipNametagAllMastersIntent::seedRouteVersion) {
    if (intent.seedRoutes.size() != 2 * intent.sourceGroupCount()) return false;
    for (uint32_t i = 0; i < intent.seedRoutes.size(); ++i) {
      const auto& route = intent.seedRoutes[i];
      if (route.site < 1 || route.site > 2 || route.routeUUID == 0 ||
          route.shardGroup >= mothershipNametagAllMastersShardGroups(intent, route.applicationID)) return false;
      for (uint32_t j = 0; j < i; ++j)
        if (intent.seedRoutes[j].routeUUID == route.routeUUID ||
            (intent.seedRoutes[j].site == route.site && intent.seedRoutes[j].applicationID == route.applicationID &&
             intent.seedRoutes[j].shardGroup == route.shardGroup)) return false;
    }
  } else if (!intent.seedRoutes.empty()) return false;
  if (intent.isExpiredCutRecovery()) {
    const bool radarOnly = intent.isRadarExpiredCutRecovery();
    if (!intent.predecessorOperationUUID || intent.predecessorOperationUUID == intent.operationUUID ||
        !prodigyIsSHA256HexDigest(intent.predecessorRecordSHA256) || !prodigyIsSHA256HexDigest(intent.initialSeedRecordSHA256) ||
        !prodigyIsSHA256HexDigest(intent.predecessorBaselineSHA256) || intent.sourceRepairPlans.size() != (radarOnly ? 1 : 2)) return false;
    for (size_t i = 0; i < intent.sourceRepairPlans.size(); ++i) {
      const auto& plan = intent.sourceRepairPlans[i];
      const uint16_t app = radarOnly ? MeshRegistry::Radar::applicationID : uint16_t(i + 3);
      const uint64_t deployment = radarOnly ? intent.sites[0].radarDeploymentID : (i ? intent.sites[0].coldDeploymentID : intent.sites[0].hotDeploymentID);
      if (plan.applicationID != app || !mothershipNametagSourceRepairPlanValid(plan, intent.usesSingleShardStores()) ||
          plan.predecessor.nShardGroups != mothershipNametagAllMastersShardGroups(intent, app) ||
          plan.predecessor.clusterUUID != intent.sites[0].clusterUUID || plan.successorDeploymentID != deployment) return false;
    }
  } else if (intent.predecessorOperationUUID || !intent.predecessorRecordSHA256.empty() || !intent.initialSeedRecordSHA256.empty() ||
             !intent.predecessorBaselineSHA256.empty() || !intent.sourceRepairPlans.empty()) return false;
  return mothershipNametagAllMastersDirectGatewayTopologyValid(intent);
}

static inline bool mothershipNametagAllMastersSourceBaselineMatches(const MothershipNametagAllMastersIntent& intent,
    const ProdigyNametagSourceBaselineCommand& command)
{
  if (intent.sites.empty()) return false;
  const auto& site = intent.sites[0];
  return command.protocolVersion == intent.sourceBaselineVersion() &&
      command.operationUUID == intent.sourceBaselineOperationUUID && command.ewrClusterUUID == site.clusterUUID &&
      command.pulseDeploymentID == site.pulseDeploymentID && command.hotDeploymentID == site.hotDeploymentID &&
      command.coldDeploymentID == site.coldDeploymentID && command.radarDeploymentID == site.radarDeploymentID &&
      command.truthDeploymentID == site.truthDeploymentID;
}

static inline bool mothershipNametagCanonicalPlanObserved(const DeploymentIdentityReport& report)
{
  DeploymentPlan plan; String digest;
  if (!BitseryEngine::deserializeSafe(report.normalizedDeploymentPlan, plan) ||
      !prodigyComputeSHA256Hex(report.normalizedDeploymentPlan, digest) || digest != report.canonicalPlanSHA256 ||
      plan.config.applicationID != report.applicationID || plan.config.deploymentID() != report.deploymentID) return false;
  if (report.applicationID != MeshRegistry::Nametag::applicationID)
    return report.nShardGroups == 1 && prodigyNametagCurrentDatabasePlanValid(plan);
  return prodigyNametagCurrentApp6PlanValid(plan);
}

static inline bool mothershipNametagCanonicalDatabasePlansObserved(const DeploymentIdentityReport& pulse,
    const DeploymentIdentityReport& hot, const DeploymentIdentityReport& cold,
    const DeploymentIdentityReport& radar, const DeploymentIdentityReport *truth)
{
  return mothershipNametagCanonicalPlanObserved(pulse) && mothershipNametagCanonicalPlanObserved(hot) &&
      mothershipNametagCanonicalPlanObserved(cold) && mothershipNametagCanonicalPlanObserved(radar) &&
      (!truth || mothershipNametagCanonicalPlanObserved(*truth));
}

static inline bool mothershipNametagInitialSeedRecordValid(const MothershipNametagInitialSeedRecord& record) {
  MothershipNametagAllMastersIntent intent = {}; String digest;
  if (record.protocolVersion != record.version || !record.operationUUID || !record.baselineOperationUUID ||
      record.intentBytes.empty() || !prodigyIsSHA256HexDigest(record.intentSHA256) ||
      !prodigyIsSHA256HexDigest(record.baselineReceiptSHA256) || record.plans.size() != 8 ||
      (record.completedMask & ~record.dispatchMask) || !BitseryEngine::deserializeSafe(record.intentBytes, intent) ||
      !mothershipNametagAllMastersIntentValid(intent) || !intent.isInitialSeed() ||
      intent.operationUUID != record.operationUUID || intent.sourceBaselineOperationUUID != record.baselineOperationUUID ||
      !prodigyComputeSHA256Hex(record.intentBytes, digest) || digest != record.intentSHA256) return false;
  for (size_t i = 0; i < record.plans.size(); ++i) {
    const auto& item = record.plans[i]; DeploymentPlan plan = {}; String planDigest;
    if (item.site < 1 || item.site > 2 || (item.applicationID != 2 && item.applicationID != 3 && item.applicationID != 4 && item.applicationID != 5) ||
        item.nShardGroups != mothershipNametagAllMastersShardGroups(intent, item.applicationID) || item.artifactPath.empty() || item.artifactPath[0] != '/' ||
        !prodigyIsSHA256HexDigest(item.planSHA256) || !prodigyIsSHA256HexDigest(item.artifactSHA256) || !item.artifactBytes ||
        !BitseryEngine::deserializeSafe(item.normalizedPlan, plan) || !prodigyComputeSHA256Hex(item.normalizedPlan, planDigest) || planDigest != item.planSHA256 ||
        !plan.isStateful || plan.config.type != ApplicationType::stateful || plan.stateful.writerMode != StatefulWriterMode::allMasters || plan.useHostNetworkNamespace ||
        (intent.usesSingleShardStores() && !prodigyNametagCurrentDatabasePlanValid(plan)) ||
        !plan.horizontalScalers.empty() || !plan.verticalScalers.empty() || plan.canaryCount || plan.canariesMustLiveForMinutes ||
        !plan.wormholes.empty() || !plan.whiteholes.empty() || plan.config.applicationID != item.applicationID ||
        plan.config.deploymentID() != item.deploymentID || plan.config.containerBlobSHA256 != item.artifactSHA256 || plan.config.containerBlobBytes != item.artifactBytes) return false;
    const auto& site = intent.sites[item.site];
    const uint64_t expected = item.applicationID == 2 ? site.pulseDeploymentID : item.applicationID == 3 ? site.hotDeploymentID :
        item.applicationID == 4 ? site.coldDeploymentID : site.radarDeploymentID;
    if (item.deploymentID != expected) return false;
    for (size_t j = 0; j < i; ++j) if (record.plans[j].site == item.site && record.plans[j].applicationID == item.applicationID) return false;
  }
  return true;
}

static inline bool mothershipNametagAllMastersDeploymentReadyForSeedSelection(const DeploymentIdentityReport& report,
    uint128_t clusterUUID, uint64_t deploymentID, uint16_t applicationID, uint32_t groups,
    DeploymentIdentityStoreKind kind)
{
  if (!prodigyDeploymentIdentityReportVersionSupported(report.version, 4) || !report.found || !report.live || !report.isStateful ||
      report.clusterUUID != clusterUUID || report.deploymentID != deploymentID || report.applicationID != applicationID ||
      report.nShardGroups != groups || report.nTarget != groups * 3 || report.nDeployed != groups * 3 ||
      report.nHealthy != groups * 3 || report.statefulRuntimeCohort.size() != groups * 3) return false;
  for (uint32_t group = 0; group < groups; ++group) {
    uint32_t replicas = 0;
    for (const auto& member : report.statefulRuntimeCohort) {
      if (member.shardGroup != group) continue;
      if (member.storeKind != kind || member.clusterUUID != clusterUUID || member.machineUUID == 0 ||
          member.containerUUID == 0 || member.replicaUUID != member.containerUUID || !member.allMasters) return false;
      ++replicas;
    }
    if (replicas != 3) return false;
  }
  return true;
}

static inline bool mothershipNametagSourceRepairPlanValid(const MothershipNametagSourceRepairPlan& value,
    bool singleShardStores)
{
  DeploymentPlan previous, next; String previousBytes, nextBytes, digest;
  const auto& observed = value.predecessor;
  const auto kind = mothershipNametagAllMastersStoreKind(value.applicationID);
  if ((value.applicationID != 3 && value.applicationID != 4 && value.applicationID != MeshRegistry::Radar::applicationID) || !value.previousDeploymentID ||
      value.successorDeploymentID <= value.previousDeploymentID || !value.artifactBytes ||
      !prodigyIsSHA256HexDigest(value.artifactSHA256) || !prodigyIsSHA256HexDigest(value.planSHA256) ||
      (observed.nShardGroups != 1 && (singleShardStores || kind != DeploymentIdentityStoreKind::kv ||
          observed.nShardGroups != MothershipNametagAllMastersIntent::legacyHotColdShardGroups)) ||
      !mothershipNametagAllMastersDeploymentReadyForSeedSelection(observed, observed.clusterUUID,
          value.previousDeploymentID, value.applicationID, observed.nShardGroups, kind) ||
      !BitseryEngine::deserializeSafe(observed.normalizedDeploymentPlan, previous) ||
      !BitseryEngine::deserializeSafe(value.normalizedPlan, next) ||
      !prodigyComputeSHA256Hex(observed.normalizedDeploymentPlan, digest) || digest != observed.canonicalPlanSHA256 ||
      !prodigyComputeSHA256Hex(value.normalizedPlan, digest) || digest != value.planSHA256 ||
      previous.config.deploymentID() != value.previousDeploymentID || next.config.deploymentID() != value.successorDeploymentID ||
      previous.config.applicationID != value.applicationID || next.config.applicationID != value.applicationID ||
      !previous.isStateful || !next.isStateful || previous.stateful.writerMode != StatefulWriterMode::allMasters || next.stateful.writerMode != StatefulWriterMode::allMasters ||
      (singleShardStores && (!prodigyNametagCurrentDatabasePlanValid(previous) || !prodigyNametagCurrentDatabasePlanValid(next))) ||
      !previous.stateful.allowUpdateInPlace || !next.stateful.allowUpdateInPlace ||
      previous.useHostNetworkNamespace || next.useHostNetworkNamespace ||
      previous.config.containerBlobSHA256 != observed.containerBlobSHA256 ||
      previous.config.containerBlobBytes != observed.containerBlobBytes ||
      next.config.containerBlobSHA256 != value.artifactSHA256 || next.config.containerBlobBytes != value.artifactBytes) return false;
  // This repair admits only a new image/version. Storage, resources, topology,
  // environment, services and every other normalized plan field remain fixed.
  next.config.versionID = previous.config.versionID;
  next.config.containerBlobSHA256 = previous.config.containerBlobSHA256;
  next.config.containerBlobBytes = previous.config.containerBlobBytes;
  return BitseryEngine::serialize(previousBytes, previous) && BitseryEngine::serialize(nextBytes, next) && previousBytes == nextBytes;
}

// Bind the private route to the retained source incarnation and its current
// authenticated discovery address; a route receipt alone does not name a container.
static inline bool mothershipNametagPrivateSeedCounterpartMatches(
    const MothershipNametagAllMastersSeedPlacement& row, const ProdigyStatefulStoreSeedAuthority& authority,
    const CousinRouteRecord& route, const ProdigyLocalCousinServicePermission& subscriber,
    const ProdigyLocalCousinServicePermission& advertiser, uint16_t slot,
    const DeploymentIdentityReport& report, const ProdigyCousinCounterpart& counterpart)
{
  if (route.version != 3 || route.endpointKind != CousinRouteEndpointKind::privateContainer ||
      route.destinationRoutablePrefixUUID != 0 || route.destinationCIDR != 128 ||
      authority.sourceClusterUUID != row.sourceClusterUUID || authority.sourceDeploymentID != row.sourceDeploymentID ||
      authority.sourceContainerUUID != row.sourceContainerUUID || authority.applicationID != row.applicationID ||
      authority.storeKind != row.storeKind || authority.shardGroup != row.shardGroup ||
      !mothershipNametagAllMastersDeploymentReadyForSeedSelection(report, row.sourceClusterUUID,
          row.sourceDeploymentID, row.applicationID, authority.nShardGroups, row.storeKind) ||
      counterpart.containerUUID != row.sourceContainerUUID || counterpart.shardGroup != row.shardGroup ||
      counterpart.shardGroups != authority.nShardGroups || counterpart.routablePrefixUUID != 0 ||
      !counterpart.publicAddress.equals(route.destinationPublicAddress) || counterpart.publicTCPPort != route.destinationTCPPort ||
      !prodigyLocalCousinServicePermissionEqual(counterpart.permission, advertiser) ||
      !prodigyCousinCounterpartMatchesPermission(counterpart, subscriber, slot, true)) return false;
  return std::count_if(report.statefulRuntimeCohort.begin(), report.statefulRuntimeCohort.end(), [&](const auto& member) {
    return member.containerUUID == row.sourceContainerUUID && member.replicaUUID == row.sourceContainerUUID &&
        member.machineUUID == counterpart.nodeUUID && member.clusterUUID == row.sourceClusterUUID &&
        member.shardGroup == row.shardGroup && member.storeKind == row.storeKind && member.allMasters;
  }) == 1;
}

static inline uint128_t mothershipNametagTruthWriterContainerObserved(const DeploymentIdentityReport& report,
    const MothershipNametagAllMastersSite& site)
{
  // Truth's normal single-master group has three physical replicas, not
  // three client-serving writers. Brain observes the selected master from
  // its current runtime advertisement. Truth does not use remote cousin seed
  // receipts, so those receipts cannot establish this placement invariant.
  if (!prodigyDeploymentIdentityReportVersionSupported(report.version, 4) || !report.found || !report.live || !report.isStateful ||
      report.clusterUUID != site.clusterUUID || report.deploymentID != site.truthDeploymentID ||
      report.applicationID != MeshRegistry::Truth::applicationID || report.nShardGroups != 1 ||
      report.nTarget != 3 || report.nDeployed != 3 || report.nHealthy != 3 ||
      report.statefulRuntimeCohort.size() != 3) return 0;
  uint128_t writer = 0;
  for (size_t index = 0; index < report.statefulRuntimeCohort.size(); ++index) {
    const auto& member = report.statefulRuntimeCohort[index];
    if (member.storeKind != DeploymentIdentityStoreKind::truth || member.shardGroup != 0 ||
        member.allMasters || member.clusterUUID != site.clusterUUID || member.machineUUID == 0 ||
        member.containerUUID == 0 || member.replicaUUID != member.containerUUID) return 0;
    for (size_t previous = 0; previous < index; ++previous)
      if (report.statefulRuntimeCohort[previous].containerUUID == member.containerUUID ||
          report.statefulRuntimeCohort[previous].machineUUID == member.machineUUID) return 0;
    if (member.clientServing) {
      if (writer != 0) return 0;
      writer = member.containerUUID;
    }
  }
  return writer;
}

static inline bool mothershipNametagTruthWriterObserved(const DeploymentIdentityReport& report,
    const MothershipNametagAllMastersSite& site)
{
  return mothershipNametagTruthWriterContainerObserved(report, site) != 0;
}

static inline bool mothershipNametagAllMastersSiteReadyForSeedSelection(const MothershipNametagAllMastersSite& site,
    const DeploymentIdentityReport& pulse, const DeploymentIdentityReport& hot,
    const DeploymentIdentityReport& cold, const DeploymentIdentityReport& radar,
    const DeploymentIdentityReport *truth, uint32_t hotColdGroups)
{
  return (hotColdGroups != 1 || mothershipNametagCanonicalDatabasePlansObserved(pulse, hot, cold, radar, truth)) &&
      mothershipNametagAllMastersDeploymentReadyForSeedSelection(pulse, site.clusterUUID, site.pulseDeploymentID,
             MeshRegistry::Pulse::applicationID, 1, DeploymentIdentityStoreKind::graph) &&
      mothershipNametagAllMastersDeploymentReadyForSeedSelection(hot, site.clusterUUID, site.hotDeploymentID,
             MeshRegistry::Hot::applicationID, hotColdGroups, DeploymentIdentityStoreKind::kv) &&
      mothershipNametagAllMastersDeploymentReadyForSeedSelection(cold, site.clusterUUID, site.coldDeploymentID,
             MeshRegistry::Cold::applicationID, hotColdGroups, DeploymentIdentityStoreKind::kv) &&
      mothershipNametagAllMastersDeploymentReadyForSeedSelection(radar, site.clusterUUID, site.radarDeploymentID,
             MeshRegistry::Radar::applicationID, 1, DeploymentIdentityStoreKind::graph) &&
      ((site.truthDeploymentID == 0 && truth == nullptr) || (site.truthDeploymentID != 0 && truth != nullptr &&
       mothershipNametagTruthWriterObserved(*truth, site)));
}
