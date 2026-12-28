// What a fresh machine gets back from the vault.
//
//   prodigy_mothership_vault_unit              runs the checks in this process
//   prodigy_mothership_vault_unit seed DIR     fills the registries in DIR with every kind of record
//   prodigy_mothership_vault_unit compare A B  fails unless B holds what the vault keeps of A
//
// The last two are for prodigy_mothership_secret_store_unit.sh, which moves
// the records with the real command line.
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>

#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/mothership/mothership.fleet.releases.h>
#include <prodigy/mothership/mothership.secret.records.h>

static unsigned failures = 0;

static void expect(bool ok, const char *name, const std::string& detail = {})
{
  std::printf("%s: %s%s%s\n", ok ? "PASS" : "FAIL", name, ok || detail.empty() ? "" : " ", ok ? "" : detail.c_str());
  failures += !ok;
}

static String digest(char value)
{
  String result = {};
  for (uint32_t index = 0; index < 64; ++index) result.append(value);
  return result;
}

template <typename T>
static String digestOf(T value)
{
  String bytes = {}, result = {};
  (void)BitseryEngine::serialize(bytes, value);
  (void)prodigyComputeSHA256Hex(bytes, result);
  return result;
}

constexpr uint128_t remoteUUID = 0xA11, localUUID = 0xA12, leavingUUID = 0xA13, testUUID = 0xA14;
constexpr uint128_t parentOperation = 0xB22, childOperation = 0xD31, unusedOperation = 0xD32;

struct Registries {
  MothershipClusterRegistry clusters;
  MothershipProviderCredentialRegistry credentials;
  MothershipACMEAccountRegistry accounts;
  MothershipSecretRecords records {clusters, credentials, accounts};

  static String at(const std::string& directory, const char *store) { return String((directory + "/" + store).c_str()); }

  explicit Registries(const std::string& directory)
      : clusters(at(directory, "clusters")), credentials(at(directory, "provider_credentials")), accounts(at(directory, "acme_accounts")) {}
};

static bool step(const char *name, bool ok, const String& failure)
{
  if (!ok) expect(false, name, mothershipSecretText(failure));
  return ok;
}

static bool seedCredentials(Registries& to, String& failure)
{
  MothershipProviderCredential key = {}, login = {};
  key.name = "vultr-key"_ctv;
  key.provider = MothershipClusterProvider::vultr;
  key.material.append("SECRET-PROVIDER-KEY"_ctv);
  login.name = "gcp-login"_ctv;
  login.provider = MothershipClusterProvider::gcp;
  login.mode = MothershipProviderCredentialMode::gcloud;
  MothershipACMEAccount account = {};
  account.name = "main"_ctv;
  account.accountEmail = "certificates@example.com"_ctv;
  account.termsAgreed = true;
  return to.credentials.restoreCredentialRecord(key, &failure) && to.credentials.restoreCredentialRecord(login, &failure) &&
         to.accounts.restoreAccountRecord(account, &failure);
}

static bool seedClusters(Registries& to, MothershipProdigyCluster& remote, String& failure)
{
  MothershipPublicIPv6FleetPool pool = {}, recordedPool = {};
  pool.aggregate.network = IPAddress("2602:fac0::", true);
  pool.aggregate.cidr = 40;
  MothershipFleetRecord fleet = {};
  bool created = false;
  if (!to.clusters.registerPublicIPv6FleetPool(pool, recordedPool, &failure) ||
      !to.clusters.createFleet(pool.aggregate, {}, fleet, created, &failure)) return false;

  remote.name = "remote"_ctv;
  remote.clusterUUID = remoteUUID;
  remote.datacenterFragment = 1;
  remote.deploymentMode = MothershipClusterDeploymentMode::remote;
  remote.includeLocalMachine = false;
  remote.provider = MothershipClusterProvider::vultr;
  remote.providerCredentialName = "vultr-key"_ctv;
  remote.remoteProdigyPath = "/root/prodigy"_ctv;
  remote.nBrains = 3;
  remote.bootstrapSshUser = "root"_ctv;
  // A copy: a secret is overwritten when it goes away.
  remote.bootstrapSshKeyPackage.privateKeyOpenSSH.append("SECRET-SSH-KEY"_ctv);
  remote.managementEndpoint.address = {0x26, 0x02, 0xfa, 0xc0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9};
  remote.managementEndpoint.port = 443;
  if (!mothershipPinManagementEndpoint(remote.managementEndpoint, &failure)) return false;
  remote.topology.version = 1;
  for (uint32_t index = 0; index < 3; ++index)
  {
    ClusterMachine machine = {};
    machine.uuid = 0xD10 + index;
    machine.isBrain = true;
    remote.topology.machines.push_back(std::move(machine));
  }
  remote.topology.machines[0].hardware.inventoryComplete = true;
  remote.topology.machines[0].hardware.collectedAtMs = 10;
  remote.topology.machines[0].hardware.cpu.logicalCores = 4;
  remote.topology.machines[0].hardware.memory.totalMB = 8192;
  remote.topology.machines[0].totalLogicalCores = 4;
  remote.topology.machines[0].totalMemoryMB = 8192;

  MothershipProdigyCluster local = {}, leaving = {}, test = {};
  local.name = "local"_ctv;
  local.clusterUUID = localUUID;
  local.datacenterFragment = 2;
  // An older cluster that includes the machine that ran Mothership.
  local.includeLocalMachine = true;
  ClusterMachine member = {};
  member.uuid = 0xD20;
  member.isBrain = true;
  prodigyAppendUniqueClusterMachinePeerAddress(member.peerAddresses, ClusterMachinePeerAddress {"192.0.2.20"_ctv, 24});
  local.topology.version = 1;
  local.topology.machines.push_back(member);
  leaving = local;
  leaving.includeLocalMachine = false; // a test must never get near a local wipe
  leaving.name = "leaving"_ctv;
  leaving.clusterUUID = leavingUUID;
  leaving.datacenterFragment = 3;
  leaving.removalCommitted = true;
  leaving.removalCloudIDs.push_back("machine-still-billed"_ctv);
  test = local;
  test.name = "disposable"_ctv;
  test.clusterUUID = testUUID;
  test.datacenterFragment = 4;
  test.deploymentMode = MothershipClusterDeploymentMode::test;
  for (const MothershipProdigyCluster *cluster : {&remote, &local, &leaving, &test})
    if (!to.clusters.restoreClusterRecord(*cluster, &failure)) return false;

  MothershipDelegatedPublicIPv6Origin origin = {}, recordedOrigin = {};
  origin.siteClusterUUID = localUUID;
  origin.leasedDatacenterFragment = local.datacenterFragment;
  origin.relayMachineUUID = 0xE01;
  origin.siteRouterLinkLocalIPv6 = IPAddress("fe80::1", true);
  return mothershipPublicIPv6DatacenterPrefix(pool.aggregate, local.datacenterFragment, origin.leasedPrefix) &&
         to.clusters.registerDelegatedPublicIPv6Origin(origin, recordedOrigin, &failure);
}

static bool seedCleanup(Registries& to, String& failure)
{
  MothershipLocalMembershipCleanupRecord cleanup = {}, stored = {};
  bool resumed = false;
  cleanup.clusterUUID = localUUID;
  cleanup.desiredSpecSHA256 = digest('a');
  MothershipLocalMembershipCleanupMachine entry = {};
  entry.machine.source = MothershipClusterMachineSource::adopted;
  entry.machine.backing = ClusterMachineBacking::owned;
  entry.machine.kind = MachineConfig::MachineKind::vm;
  entry.machine.lifetime = MachineLifetime::owned;
  entry.machine.isBrain = true;
  entry.machine.ssh.address = "10.66.6.2"_ctv;
  entry.machine.ssh.user = "root"_ctv;
  entry.machine.ssh.port = 22;
  entry.machine.uuid = 0xA02;
  entry.machine.rackUUID = 17;
  cleanup.machines.push_back(entry);
  return to.clusters.admitLocalMembershipCleanup(cleanup, stored, resumed, &failure);
}

static MothershipUpgradeAdmissionRecord admissionOf(uint128_t operation)
{
  MothershipUpgradeAdmissionRecord admission = {};
  admission.clusterUUID = remoteUUID;
  admission.operationID = operation;
  admission.sourceBundleSHA256 = digest('a');
  admission.sourceContractSHA256 = digest('b');
  admission.sourceReleaseID = "source-release"_ctv;
  admission.sourceProdigySHA256 = digest('c');
  admission.sourceMothershipSHA256 = digest('d');
  admission.targetBundleSHA256 = digest('e');
  admission.targetContractSHA256 = digest('f');
  admission.authorityGeneration = 7;
  admission.masterUUID = 0xC33;
  admission.masterBootNs = 8;
  admission.semanticObservationSHA256 = digest('1');
  admission.approvedPath = 1;
  admission.runtimeBPFInventoryIdentical = true;
  admission.observationReceiptVersion = 2;
  admission.observationReportSHA256 = digest('4');
  admission.plannerInputSHA256 = digest('5');
  admission.eligible = true;
  return admission;
}

static bool advanceRecovery(Registries& to, MothershipRemoteRuntimeRecoveryCohortRecord& cohort, MothershipRemoteRuntimeRecoveryPhase phase, String& failure)
{
  cohort.phase = phase;
  for (uint32_t index = 0; index < cohort.members.size(); ++index)
  {
    MothershipRemoteRuntimeRecoveryMember& member = cohort.members[index];
    MothershipRemoteRuntimeRecoveryMember::PhaseReceipt receipt = {};
    MothershipClusterRegistry::remoteRuntimeRecoveryOperationMarker(cohort.operationID, member.machineUUID, phase, receipt.operationMarker);
    receipt.receiptSHA256 = digest(char('0' + uint8_t(phase) + index));
    member.phaseReceipts.push_back(std::move(receipt));
    if (phase != MothershipRemoteRuntimeRecoveryPhase::frozen) continue;
    member.stateSHA256 = digest(char('a' + index));
    member.secretsSHA256 = digest(char('d' + index));
    member.containerInventorySHA256 = digest(char('1' + index));
    member.privateLoaderSHA256 = digest(char('4' + index));
    member.retainedNetworkSHA256 = digest(char('7' + index));
  }
  MothershipRemoteRuntimeRecoveryCohortRecord stored = {};
  bool resumed = false;
  if (!to.clusters.advanceRemoteRuntimeRecoveryCohort(cohort, phase, stored, resumed, &failure)) return false;
  cohort = std::move(stored);
  return true;
}

// Hands the frozen recovery off to another one, which is then the open one.
static bool handOffRecovery(Registries& to, const MothershipProdigyCluster& remote, const MothershipRemoteRuntimeRecoveryCohortRecord& parent, String& failure)
{
  using Phase = MothershipRemoteRuntimeRecoveryPhase;
  MothershipUpgradeAdmissionRecord admission = {};
  bool resumed = false;
  if (!to.clusters.recordUpgradeAdmission(admissionOf(childOperation), admission, resumed, &failure)) return false;
  auto child = parent;
  child.operationID = childOperation;
  child.admissionRecordSHA256 = digestOf(admission);
  child.phase = Phase::admitted;
  for (MothershipRemoteRuntimeRecoveryMember& member : child.members)
  {
    member.sourceProcessPID += 1000;
    member.sourceProcessStartTicks += 1000;
    for (String *proof : {&member.stateSHA256, &member.secretsSHA256, &member.containerInventorySHA256, &member.privateLoaderSHA256, &member.retainedNetworkSHA256}) proof->clear();
    member.phaseReceipts.clear();
  }
  MothershipRemoteRuntimeRecoveryHandoffRecord handoff = {}, storedHandoff = {};
  MothershipRemoteRuntimeRecoveryCohortRecord stored = {};
  handoff.clusterUUID = remoteUUID;
  handoff.parentOperationID = parentOperation;
  handoff.childOperationID = childOperation;
  handoff.parentCohortSHA256 = digestOf(parent);
  handoff.childAdmissionSHA256 = child.admissionRecordSHA256;
  handoff.parentTopology = handoff.declaredTopology = handoff.observedTopology = remote.topology;
  for (char value : {'1', '2', '3'}) handoff.restorationReceiptSHA256.push_back(digest(value));
  return MothershipClusterRegistry::remoteRuntimeRecoveryInitialCohortDigest(child, handoff.childCohortSHA256) &&
         to.clusters.admitRemoteRuntimeRecoveryHandoff(handoff, remote, child, storedHandoff, stored, resumed, &failure);
}

// An unfinished recovery, the frozen one that it follows, and an admission
// that no recovery sealed.
static bool seedRecovery(Registries& to, const MothershipProdigyCluster& remote, const std::string& directory, String& failure)
{
  MothershipUpgradeAdmissionRecord admission = {}, unused = {};
  bool resumed = false;
  if (!to.clusters.recordUpgradeAdmission(admissionOf(parentOperation), admission, resumed, &failure) ||
      !to.clusters.recordUpgradeAdmission(admissionOf(unusedOperation), unused, resumed, &failure)) return false;
  MothershipRemoteRuntimeRecoveryCohortRecord recovery = {}, stored = {};
  recovery.clusterUUID = remoteUUID;
  recovery.operationID = parentOperation;
  recovery.runtimeRoot = remote.remoteProdigyPath;
  recovery.authorityGeneration = admission.authorityGeneration;
  recovery.cohortInterruptionAccepted = true;
  recovery.topologySHA256 = digestOf(remote.topology);
  recovery.admissionRecordSHA256 = digestOf(admission);
  recovery.sourceBundleSHA256 = admission.sourceBundleSHA256;
  recovery.sourceContractSHA256 = admission.sourceContractSHA256;
  recovery.sourceProdigySHA256 = admission.sourceProdigySHA256;
  recovery.sourceMothershipSHA256 = admission.sourceMothershipSHA256;
  recovery.targetBundleSHA256 = admission.targetBundleSHA256;
  recovery.targetContractSHA256 = admission.targetContractSHA256;
  recovery.targetProdigySHA256 = digest('7');
  recovery.targetMothershipSHA256 = digest('8');
  for (uint32_t index = 0; index < 3; ++index)
  {
    MothershipRemoteRuntimeRecoveryMember member = {};
    const std::string number = std::to_string(index + 1);
    member.machineUUID = remote.topology.machines[index].uuid;
    member.linuxMachineID = String((std::string(31, '0') + number).c_str());
    member.bootID = String(("00000000-0000-4000-8000-00000000000" + number).c_str());
    member.sourceProcessPID = 100 + index;
    member.sourceProcessStartTicks = 1000 + index;
    recovery.members.push_back(std::move(member));
  }
  if (!to.clusters.admitRemoteRuntimeRecoveryCohort(recovery, remote, stored, resumed, &failure)) return false;
  for (const auto phase : {MothershipRemoteRuntimeRecoveryPhase::staged, MothershipRemoteRuntimeRecoveryPhase::fenced, MothershipRemoteRuntimeRecoveryPhase::frozen})
    if (!advanceRecovery(to, stored, phase, failure)) return false;
  if (!handOffRecovery(to, remote, stored, failure)) return false;
  String name = {};
  name.assignItoh(childOperation);
  const std::filesystem::path files = std::filesystem::path(directory) / "runtime-recovery" / mothershipSecretText(name);
  std::filesystem::create_directories(files);
  std::ofstream(files / "request.bin", std::ios::binary) << std::string("sealed\0request", 14);
  std::ofstream(files / "evidence.stdout") << "output that nothing reads again";
  return true;
}

static bool seedReseed(Registries& to, String& failure)
{
  MothershipStatefulReseedRecord reseed = {};
  MothershipStatefulReseedIntent& intent = reseed.intent;
  intent.stale.targetClusterUUID = remoteUUID;
  intent.stale.targetDeploymentID = (uint64_t(3) << 48) | 1;
  intent.stale.targetContainerUUID = 0x311;
  intent.stale.applicationID = 3;
  intent.stale.storeKind = DeploymentIdentityStoreKind::kv;
  intent.stale.shardGroup = 1;
  intent.stale.nShardGroups = 3;
  intent.replacementDeploymentID = intent.stale.targetDeploymentID;
  intent.replacementContainerUUID = 0x312;
  intent.seedGeneration = 2;
  intent.source.operationUUID = 0x316;
  intent.source.requestUUID = 0x317;
  intent.source.sourceClusterUUID = remoteUUID;
  intent.source.sourceDeploymentID = intent.stale.targetDeploymentID;
  intent.source.sourceContainerUUID = 0x319;
  intent.source.applicationID = 3;
  intent.source.storeKind = DeploymentIdentityStoreKind::kv;
  intent.source.shardGroup = 1;
  intent.source.nShardGroups = 3;
  intent.source.retainUntilMilliseconds = Time::now<TimeResolution::ms>() + 30 * 60'000;
  MothershipStatefulReseedStageRecord stage = {};
  stage.intent.stale = intent.stale;
  stage.intent.source = intent.source;
  stage.intent.replacementDeploymentID = intent.replacementDeploymentID;
  stage.intent.seedGeneration = intent.seedGeneration;
  DeploymentPlan plan = {};
  plan.config.applicationID = 3;
  plan.config.versionID = 1;
  plan.config.type = ApplicationType::stateful;
  plan.isStateful = true;
  plan.stateful.writerMode = StatefulWriterMode::allMasters;
  (void)BitseryEngine::serialize(stage.intent.replacementPlan, plan);
  (void)prodigyComputeSHA256Hex(stage.intent.replacementPlan, stage.intent.replacementPlanSHA256);
  intent.replacementPlanSHA256 = stage.intent.replacementPlanSHA256;
  bool resumed = false;
  if (!to.clusters.persistStatefulReseedStage(stage, resumed, &failure)) return false;
  stage.replacementContainerUUID = intent.replacementContainerUUID;
  return to.clusters.persistStatefulReseedStage(stage, resumed, &failure) && to.clusters.persistStatefulReseed(reseed, &failure);
}

static bool seed(const std::string& directory)
{
  std::filesystem::create_directories(directory);
  Registries to(directory);
  MothershipProdigyCluster remote = {};
  String failure = {};
  return step("seed_credentials", seedCredentials(to, failure), failure) && step("seed_clusters", seedClusters(to, remote, failure), failure) &&
         step("seed_cleanup", seedCleanup(to, failure), failure) && step("seed_recovery", seedRecovery(to, remote, directory, failure), failure) &&
         step("seed_reseed", seedReseed(to, failure), failure);
}

struct Store {
  std::string name;
  std::vector<std::string> families;
};

static std::vector<Store> stores(void)
{
  return {{"clusters", MothershipClusterRegistry::registryColumnFamilies()},
          {"provider_credentials", MothershipProviderCredentialRegistry::registryColumnFamilies()},
          {"acme_accounts", MothershipACMEAccountRegistry::registryColumnFamilies()},
          {"fleet_releases", MothershipFleetReleaseRegistry::registryColumnFamilies()}};
}

// The stored values of a family, read past the registries. Test clusters and
// what no unfinished recovery needs are left out.
static std::multiset<std::string> storedValues(const std::string& directory, const Store& store, const std::string& family)
{
  std::multiset<std::string> all;
  MothershipInlineTidesDB db(String((directory + "/" + store.name).c_str()), TidesDB::Durability::full, store.families);
  Vector<String> values = {};
  String failure = {};
  if (!db.listValues(String(family.c_str()), values, &failure)) expect(false, "a_family_can_be_read", family + " " + mothershipSecretText(failure));
  for (const String& value : values)
  {
    MothershipProdigyCluster cluster = {};
    MothershipUpgradeAdmissionRecord admission = {};
    if (family == "clusters" && MothershipClusterRegistry::parseClusterRecord(value, cluster) && cluster.clusterUUID == testUUID) continue;
    if (family == "upgrade_admissions" && BitseryEngine::deserializeSafe(value, admission) && admission.operationID == unusedOperation) continue;
    all.insert(mothershipSecretText(value));
  }
  return all;
}

static std::map<std::string, std::string> recoveryFiles(const std::string& directory)
{
  std::map<std::string, std::string> all;
  const std::filesystem::path root = std::filesystem::path(directory) / "runtime-recovery";
  if (std::filesystem::exists(root))
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root))
      if (entry.is_regular_file() && entry.path().extension() == ".bin")
      {
        std::ifstream file(entry.path(), std::ios::binary);
        all[entry.path().lexically_relative(root)] = std::string((std::istreambuf_iterator<char>(file)), {});
      }
  return all;
}

// Every kind must be there in A too, so that a kind that nothing seeds fails.
static void compare(const std::string& from, const std::string& to)
{
  for (const Store& store : stores())
    for (const std::string& family : store.families)
    {
      const MothershipRecordDecision *decision = mothershipRecordDecision(store.name, family);
      if (decision == nullptr || decision->kinds.empty()) continue;
      const auto expected = storedValues(from, store, family), found = storedValues(to, store, family);
      expect(!expected.empty(), ("the_first_machine_holds_" + family).c_str());
      expect(expected == found, ("the_second_machine_holds_the_same_" + family).c_str(), std::to_string(expected.size()) + " and " + std::to_string(found.size()));
    }
  expect(recoveryFiles(from).size() == 1 && recoveryFiles(from) == recoveryFiles(to), "the_second_machine_holds_the_files_of_the_recovery");
  for (const std::string& directory : {from, to})
    for (const auto& entry : std::filesystem::directory_iterator(directory))
    {
      const std::string name = entry.path().filename();
      const bool store = name == "clusters" || name == "provider_credentials" || name == "acme_accounts" || name == "fleet_releases";
      expect(store || mothershipRecordDecision({}, name) != nullptr, "every_file_beside_the_registries_has_a_decision", name);
    }

  Registries first(from), second(to);
  std::vector<MothershipSecretRecord> records, restored;
  String failure = {};
  expect(first.records.collect(records, failure) && second.records.collect(restored, failure), "both_machines_can_be_read", mothershipSecretText(failure));
  std::map<std::string, std::string> left, right;
  std::set<std::string_view> kinds;
  for (const auto& record : records) left[record.key] = record.digest + record.problem, kinds.insert(mothershipSecretKind(record.key)->name);
  for (const auto& record : restored) right[record.key] = record.digest + record.problem;
  expect(left == right, "both_machines_store_the_same_items");
  expect(kinds.size() == std::size(mothershipSecretKinds), "every_kind_of_item_was_compared");
}

static void testDecisions(void)
{
  // A new record family or registry needs a line in mothershipRecordDecisions,
  // which says how a fresh machine gets it back or why it can do without it.
  size_t families = 0;
  for (const Store& store : stores())
    for (const std::string& family : store.families)
    {
      ++families;
      const MothershipRecordDecision *decision = mothershipRecordDecision(store.name, family);
      expect(decision != nullptr && !(decision->kinds.empty() && decision->reason.empty()), "every_record_family_has_a_decision", store.name + "/" + family);
    }
  for (const MothershipRecordDecision& decision : mothershipRecordDecisions)
  {
    if (!decision.store.empty()) --families;
    if (!decision.kinds.empty())
      expect(mothershipSecretKind(std::string(decision.kinds) + "/x") != nullptr, "every_decision_names_a_known_kind", std::string(decision.kinds));
  }
  expect(families == 0, "no_decision_is_left_from_a_removed_family");
}

// A vault in memory, spoken to as `op`.
struct FakeVault {
  std::map<std::string, std::string> items;
  std::map<std::string, uint64_t> versions;
  uint32_t created = 0;
  bool reachable = true;
  size_t largest = 0, writesLeft = SIZE_MAX;

  MothershipSecretStore::Runner runner(void)
  {
    return [this](const std::vector<std::string>& arguments, const std::string& input, std::string& output, std::string& failure) {
      if (!reachable) return failure = "locked", false;
      const std::string verb = arguments[1] + " " + arguments[2];
      if (verb == "item create" || verb == "item edit")
      {
        if (writesLeft == 0) return failure = "went away", false;
        --writesLeft;
        largest = std::max(largest, input.size());
      }
      const auto put = [&](const std::string& id) {
        items[id] = "{\"id\":\"" + id + "\",\"version\":" + std::to_string(++versions[id]) + "," + input.substr(1);
        output = items[id];
      };
      if (verb == "vault list") output = "[{\"id\":\"v1\",\"name\":\"Prodigy\"}]";
      else if (verb == "item create") put("i" + std::to_string(++created));
      else if (verb == "item edit") put(arguments[3]);
      else if (verb == "item get") output = items.at(arguments[3]);
      else if (verb == "item delete") items.erase(arguments[3]);
      else if (verb == "item list")
      {
        output = "[";
        for (const auto& [id, item] : items) output += (output.size() > 1 ? "," : "") + item;
        output += "]";
      }
      else return failure = "unknown verb " + verb, false;
      return true;
    };
  }

  std::string idOf(const std::string& key) const
  {
    for (const auto& [id, item] : items)
      if (item.find("\"prodigy/" + key + "\"") != std::string::npos) return id;
    return {};
  }

  void edit(const std::string& key, const std::string& from, const std::string& to)
  {
    const std::string id = idOf(key);
    std::string& item = items.at(id);
    for (size_t at = item.find(from); at != std::string::npos; at = item.find(from, at + to.size())) item.replace(at, from.size(), to);
  }
};

// One machine that runs Mothership.
struct Controller {
  std::string directory;
  Registries registries;
  MothershipSecretStore store;
  std::vector<MothershipSecretStore::Outcome> outcomes;
  std::string failure;

  Controller(const std::string& path, FakeVault& vault) : directory(path), registries(path), store(path + "/secret_store.json", vault.runner())
  {
    bool created = false;
    expect(store.configure("Prodigy", "", created, failure), "the_vault_can_be_linked", failure);
  }

  std::vector<MothershipSecretRecord> records(void)
  {
    std::vector<MothershipSecretRecord> all;
    String reason = {};
    expect(registries.records.collect(all, reason), "the_records_can_be_read", mothershipSecretText(reason));
    return all;
  }

  bool push(const std::string& replaceKey = {}, const std::string& verifyKey = {})
  {
    outcomes.clear();
    failure.clear();
    return store.push(records(), replaceKey, outcomes, failure, verifyKey);
  }

  bool restore(const std::string& onlyKey = {}, bool replace = false)
  {
    outcomes.clear();
    failure.clear();
    return store.restore(
        onlyKey, replace, [&](const std::string& key) { return registries.records.digest(key); },
        [&](const std::string& key, const std::string& bytes, std::string& reason) { return registries.records.import(key, bytes, reason); }, outcomes, failure);
  }

  const MothershipSecretStore::Outcome *outcome(const std::string& key) const
  {
    for (const auto& candidate : outcomes)
      if (candidate.key == key) return &candidate;
    return nullptr;
  }

  bool takeOver(const std::string& key, bool& ended, bool& reached)
  {
    failure.clear();
    for (const auto& record : records())
      if (record.key == key) return store.takeOver(record, ended, reached, failure);
    return false;
  }
};

static std::string keyOf(const char *kind, uint128_t clusterUUID)
{
  return kind + mothershipClusterSecretKey(clusterUUID).substr(strlen("cluster"));
}

static void testRestore(const std::string& root)
{
  FakeVault vault;
  if (!seed(root + "/first")) return;
  std::filesystem::create_directories(root + "/second");
  std::filesystem::create_directories(root + "/third");
  {
    Controller first(root + "/first", vault), second(root + "/second", vault);
    expect(first.push(), "every_record_is_copied", first.failure);
    expect(!first.outcomes.empty() && vault.items.size() == first.records().size(), "each_record_has_one_item");
    expect(vault.idOf(mothershipClusterSecretKey(testUUID)).empty(), "a_test_cluster_is_not_copied");
    expect(second.restore(), "an_empty_registry_takes_everything", second.failure);
    expect(second.push() && second.outcomes.empty(), "what_was_restored_needs_no_copy", second.failure);
    expect(first.push() && first.outcomes.empty(), "a_restore_changes_nothing_in_the_vault", first.failure);
  }
  compare(root + "/first", root + "/second");

  Controller first(root + "/first", vault), second(root + "/second", vault), third(root + "/third", vault);
  const std::string recovery = keyOf("recovery", remoteUUID), cleanup = keyOf("cleanup", localUUID);

  // An item that this version does not know stays alone, and hides no other.
  vault.edit(recovery, "\"label\":\"record version\",\"value\":\"1\"", "\"label\":\"record version\",\"value\":\"2\"");
  const std::string later = "{\"id\":\"i999\",\"version\":1,\"title\":\"later\",\"tags\":[\"prodigy\",\"prodigy/hologram/x\"],\"fields\":[]}";
  vault.items["i999"] = later;
  expect(!third.restore(), "an_unknown_item_is_reported");
  const auto *unknownVersion = third.outcome(recovery), *unknownKind = third.outcome("hologram/x");
  expect(unknownVersion && unknownVersion->failure.find("version 2") != std::string::npos, "an_unknown_version_is_named");
  expect(unknownKind && unknownKind->failure.find("does not know") != std::string::npos, "an_unknown_kind_is_named");
  size_t refused = 0;
  for (const auto& outcome : third.outcomes) refused += !outcome.failure.empty();
  expect(refused == 2 && third.outcomes.size() == vault.items.size(), "an_unknown_item_stops_no_other");
  expect(vault.items["i999"] == later && third.push() && vault.items["i999"] == later, "an_unknown_item_is_left_alone", third.failure);
  vault.edit(recovery, "\"label\":\"record version\",\"value\":\"2\"", "\"label\":\"record version\",\"value\":\"1\"");
  vault.items.erase("i999");
  expect(third.restore(), "the_rest_can_follow", third.failure);

  // Only one machine runs an unfinished operation.
  const auto& entry = second.store.entries[cleanup];
  expect(entry.restored && !entry.startedOn.empty() && !entry.startedAt.empty(), "a_restored_operation_names_who_started_it");
  expect(!first.store.entries[cleanup].restored, "the_machine_that_started_it_needs_no_permission");
  expect(second.restore() && second.store.entries[cleanup].restored, "a_second_restore_keeps_that", second.failure);
  bool ended = false, reached = false;
  // One host name serves every machine here, so the time has to differ.
  ::usleep(1'100'000);
  expect(second.takeOver(cleanup, ended, reached) && reached && !second.store.entries[cleanup].restored, "a_restored_operation_can_be_taken_over", second.failure);
  expect(!first.push({}, cleanup) && first.outcome(cleanup) && first.outcome(cleanup)->conflict &&
             first.outcome(cleanup)->failure.find("now run by") != std::string::npos,
         "the_first_machine_learns_that_it_was_taken_over");
  expect(!third.takeOver(cleanup, ended, reached) && !ended && third.failure.find("changed it") != std::string::npos, "a_third_machine_cannot_take_it_as_well", third.failure);

  // The operation ends where it runs, and then everywhere.
  std::string reason;
  expect(second.registries.records.drop(cleanup, reason) && second.push() && vault.idOf(cleanup).empty(), "an_ended_operation_leaves_the_vault", second.failure);
  expect(!vault.idOf(mothershipClusterSecretKey(localUUID)).empty() && !vault.idOf(keyOf("origin", localUUID)).empty(), "its_cluster_stays");
  third.outcomes.clear();
  third.failure.clear();
  expect(third.store.dropEnded(third.records(), [&](const std::string& key, std::string& why) { return third.registries.records.drop(key, why); }, third.outcomes, third.failure) &&
             third.registries.records.digest(cleanup).empty() && third.push(),
         "another_machine_forgets_it", third.failure);
  // The machine that started it keeps its record until it is told.
  const auto drop = [&](const std::string& key, std::string& why) { return first.registries.records.drop(key, why); };
  expect(first.store.dropEnded(first.records(), drop, first.outcomes, first.failure) && !first.registries.records.digest(cleanup).empty() &&
             !first.push({}, cleanup) && first.outcome(cleanup) && first.outcome(cleanup)->gone,
         "the_machine_that_started_it_keeps_its_record");
  first.failure.clear();
  expect(first.store.dropEnded(first.records(), drop, first.outcomes, first.failure, cleanup) && first.registries.records.digest(cleanup).empty() && first.push(),
         "until_it_is_told_that_it_ended", first.failure);

  // An operation can be continued while the vault cannot be reached. The next
  // copy says who runs it.
  vault.reachable = false;
  ::usleep(1'100'000);
  expect(second.takeOver(recovery, ended, reached) && !reached, "a_locked_vault_does_not_stop_a_recovery", second.failure);
  expect(!second.push(), "the_missing_copy_is_reported");
  vault.reachable = true;
  expect(second.push(), "the_copy_follows", second.failure);
  expect(!first.push({}, recovery) && first.outcome(recovery) && first.outcome(recovery)->conflict, "and_the_first_machine_learns_of_it");

  // A registry that lost its records deletes none from the vault.
  const size_t held = vault.items.size();
  std::vector<MothershipSecretStore::Outcome> outcomes;
  expect(second.store.push({}, {}, outcomes, reason) && vault.items.size() == held, "an_empty_registry_deletes_nothing");
  // A record that cannot be read is named, and keeps its item.
  auto records = third.records();
  for (auto& record : records)
    if (record.key == mothershipClusterSecretKey(localUUID)) record.problem = "unreadable";
  expect(!third.store.push(records, {}, outcomes, reason) && reason.find("unreadable") != std::string::npos && vault.items.size() == held, "an_unreadable_record_keeps_its_item", reason);

  // A removed cluster takes what belongs to it out of the vault.
  bool kept = false;
  String storeFailure = {};
  expect(third.store.remove(mothershipClusterSecretKey(localUUID), [&] { return third.registries.clusters.removeClusterByIdentity("local"_ctv, &storeFailure); }, kept, reason) && !kept &&
             vault.idOf(mothershipClusterSecretKey(localUUID)).empty() && vault.idOf(keyOf("origin", localUUID)).empty(),
         "a_removed_cluster_leaves_the_vault_whole", reason + mothershipSecretText(storeFailure));
}

// A record that is too large for one item.
static void testLargeRecord(const std::string& root)
{
  FakeVault vault;
  if (!seed(root + "/large")) return;
  std::filesystem::create_directories(root + "/large-copy");
  const std::string key = keyOf("recovery", remoteUUID);
  std::string file;
  for (const auto& entry : std::filesystem::recursive_directory_iterator(root + "/large/runtime-recovery"))
    if (entry.path().filename() == "request.bin") file = entry.path();
  const auto fill = [&](size_t bytes, char salt) {
    std::string text(bytes, salt);
    for (size_t index = 0; index < bytes; index += 97) text[index] = char(index / 97);
    std::ofstream(file, std::ios::binary) << text;
  };
  Controller first(root + "/large", vault), second(root + "/large-copy", vault);
  const size_t records = first.records().size();
  fill(5 << 19, 'a'); // 2.5 MiB
  vault.writesLeft = records - 1 + 1; // the others, and the first part
  expect(!first.push() && vault.idOf(key).empty(), "an_interrupted_copy_names_no_record");
  vault.writesLeft = SIZE_MAX;
  expect(first.push(), "a_large_record_is_copied", first.failure);
  expect(vault.items.size() == records + 2, "a_large_record_has_three_items", std::to_string(vault.items.size()) + " " + std::to_string(records));
  expect(vault.largest < 3u << 19, "no_item_is_large", std::to_string(vault.largest));
  expect(vault.created == records + 2, "an_interrupted_copy_is_continued", std::to_string(vault.created));
  expect(second.restore(), "a_large_record_is_restored", second.failure);
  expect(recoveryFiles(root + "/large") == recoveryFiles(root + "/large-copy"), "its_files_are_the_same");
  fill(3 << 19, 'b'); // 1.5 MiB
  expect(first.push() && vault.items.size() == records + 1, "an_older_part_leaves_the_vault", first.failure);
  expect(!second.push({}, key) && second.outcome(key)->conflict, "another_copy_of_a_large_record_is_a_conflict");
  expect(second.restore(key, true), "a_new_large_record_can_be_taken", second.failure);

  // A part that is missing or belongs elsewhere is never taken for the record.
  std::string part;
  for (const auto& [id, item] : vault.items)
    if (item.find("\"prodigy-part/") != std::string::npos) part = id;
  const std::string whole = vault.items.at(part);
  vault.items[part].replace(whole.find("\"label\":\"record\",\"value\":\"") + 26, 4, "AAAA");
  fill(10, 'c'); // so that a restore is needed
  expect(!first.restore(key, true) && first.failure.find("do not belong together") != std::string::npos, "a_changed_part_is_refused", first.failure);
  vault.items[part] = whole;
  expect(first.restore(key, true), "the_right_part_is_taken", first.failure);

  vault.items[part].replace(whole.find("\"label\":\"record\",\"value\":\"") + 26, 4, "AAAA");
  expect(first.push(key) && second.restore(key, true), "a_changed_part_can_be_stored_again", first.failure + second.failure);

  fill(65 << 20, 'd');
  const auto before = vault.items;
  expect(!first.push() && first.failure.find("65 MiB") != std::string::npos && vault.items == before, "a_record_beyond_every_limit_is_named_and_not_copied", first.failure);
  fill(3 << 19, 'b');
  std::string reason;
  bool ended = false, reached = false;
  expect(first.takeOver(key, ended, reached) && reached && vault.items.size() == records + 1, "a_large_operation_can_be_taken_over", first.failure);
  expect(first.registries.records.drop(key, reason) && first.push() && vault.items.size() == records - 1, "an_ended_large_operation_leaves_no_part", first.failure + reason);
}

int main(int argc, char *argv[])
{
  if (argc == 3 && std::string_view(argv[1]) == "seed") return seed(argv[2]) ? 0 : 1;
  if (argc == 4 && std::string_view(argv[1]) == "compare") compare(argv[2], argv[3]);
  else if (argc == 1)
  {
    std::string scratch = prodigyTestScratchTemplate("prodigy-vault-unit-XXXXXX");
    if (::mkdtemp(scratch.data()) == nullptr) return 1;
    testDecisions();
    testRestore(scratch);
    testLargeRecord(scratch);
    std::filesystem::remove_all(scratch);
  }
  else return 2;
  std::printf("failures=%u\n", failures);
  return failures != 0;
}
