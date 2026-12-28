#pragma once

// A Brain with one machine and one application, for tests of what the clusters
// of a fleet do together: Links stands in for the fleet links, Host runs the
// real ones.

#include <prodigy/prodigy.h>
#include <prodigy/brain/brain.h>
#include <prodigy/brain/fleet.state.h>

#include <chrono>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <vector>

class SharedDNS final : public ProdigyDNSProvider {
public:

  uint32_t upserts = 0;
  uint32_t removes = 0;

  // A single AAAA record, shared by the clusters. Suspend a write to let
  // the roster change while the provider still has the old intent.
  std::set<std::string> values;
  uint32_t additions = 0;
  std::vector<std::set<std::string>> withdrawals;
  bool holdAddition = false;
  bool failWithdrawal = false;
  CoroutineStack *pending = nullptr;

  static std::string text(const String& value)
  {
    return {reinterpret_cast<const char *>(value.data()), size_t(value.size())};
  }

  ProdigyHostTask<bool> addValue(CoroutineStack *stack, const ProdigyDNSRecordBinding& record,
                                const ApiCredential&, String& failure) override
  {
    ++additions;
    if (holdAddition)
    {
      holdAddition = false;
      pending = stack;
      co_await ProdigyHostSuspend(*stack);
      pending = nullptr;
    }
    failure.clear();
    if (record.values.size() != 1 || !record.type.equal("AAAA"_ctv)) co_return false;
    values.insert(text(record.values[0]));
    co_return true;
  }

  ProdigyHostTask<bool> removeValues(CoroutineStack *, const ProdigyDNSRecordBinding& record,
                                    const ApiCredential&, String& failure) override
  {
    auto& batch = withdrawals.emplace_back();
    for (const String& value : record.values) batch.insert(text(value));
    if (failWithdrawal)
    {
      failWithdrawal = false;
      failure.assign("injected DNS failure"_ctv);
      co_return false;
    }
    failure.clear();
    if (batch.empty() || !record.type.equal("AAAA"_ctv)) co_return false;
    for (const auto& value : batch) values.erase(value);
    co_return true;
  }

  bool supportsProvider(const String& provider) const override
  {
    return routableResourceDNSPartEquals(provider, "cloudflare"_ctv, false);
  }

  ProdigyHostTask<bool> upsert(CoroutineStack *, const ProdigyDNSRecordBinding&, const ApiCredential&, String& failure) override
  {
    ++upserts;
    failure.clear();
    co_return true;
  }

  ProdigyHostTask<bool> remove(CoroutineStack *, const ProdigyDNSRecordBinding&, const ApiCredential&, String& failure) override
  {
    ++removes;
    failure.clear();
    co_return true;
  }
};

class FleetBrain final : public Brain {
public:

  void armMachineNeuronControl(Machine *) override {}
  void pushSpinApplicationProgressToMothership(ApplicationDeployment *, const String&) override {}
  void spinApplicationFailed(ApplicationDeployment *, const String&) override {}
  bool persistLocalRuntimeState(void) override { return true; }
};

class FleetIaaS final : public BrainIaaS {
public:

  bool bgp = true;
  void boot(void) override {}
  void configureRuntimeEnvironment(const ProdigyRuntimeEnvironmentConfig&) override {}
  void spinMachines(CoroutineStack *, MachineLifetime, const MachineConfig&, uint32_t, bytell_hash_set<Machine *>&, String&) override {}
  void getMachines(CoroutineStack *, const String&, bytell_hash_set<Machine *>&, String&) override {}
  void getBrains(CoroutineStack *, uint128_t, bool&, bytell_hash_set<BrainView *>&, String&) override {}
  void hardRebootMachine(CoroutineStack *, const String&, String&) override {}
  void reportHardwareFailure(uint128_t, const String&) override {}
  void checkForSpotTerminations(CoroutineStack *, Vector<String>&) override {}
  void destroyMachine(CoroutineStack *, const String&, String&) override {}
  uint32_t supportedMachineKindsMask() const override { return 0; }
  bool bgpEnabledForEnvironment(void) const override { return bgp; }
};

class Links final : public ProdigyFleetLinks {
public:

  ProdigyFleetRoster roster;
  uint8_t tag = 0; // 0: in no fleet
  bool tried = true;
  std::map<uint8_t, bool> connected;
  ProdigyFleetReportedProgress reported;
  bool hasProgress = false;
  ProdigyFleetLinkUser *user = nullptr;
  uint32_t sent = 0;
  ProdigyFleetClientReport last;

  const ProdigyFleetRoster *fleetRoster(void) const override { return tag ? &roster : nullptr; }
  uint8_t fleetTag(void) const override { return tag; }
  bool fleetPeerConnected(uint8_t peer) const override { return connected.contains(peer); }
  bool fleetPeersTried(void) const override { return tried; }
  bool fleetMachineReaches(uint128_t, uint8_t) const override { return true; }

  const ProdigyFleetReportedProgress *fleetProgress(uint16_t applicationID, uint32_t shardGroup, uint8_t fromTag, uint8_t toTag) const override
  {
    const ProdigyFleetReplicationProgress& progress = reported.progress;
    return hasProgress && progress.applicationID == applicationID && progress.shardGroup == shardGroup && progress.fromTag == fromTag &&
            progress.toTag == toTag ? &reported : nullptr;
  }

  void useFleetTopic(ProdigyFleetTopic topic, ProdigyFleetLinkUser *next) override
  {
    if (topic == ProdigyFleetTopic::clients) user = next;
  }

  bool sendFleetBody(uint8_t peer, ProdigyFleetTopic topic, const String& body) override
  {
    if (!connected.contains(peer) || topic != ProdigyFleetTopic::clients) return false;
    ++sent;
    return readFleet(body, last);
  }

  void setRoster(uint8_t count, ProdigyFleetClusterState state = ProdigyFleetClusterState::serving)
  {
    ++roster.generation;
    roster.fleetUUID = 1;
    roster.aggregate = IPPrefix("2600:100::", true, 40);
    roster.sharedIPv4 = IPPrefix("203.0.113.0", false, 24);
    roster.clusters.clear();
    for (uint8_t member = 1; member <= count; ++member)
    {
      ProdigyFleetCluster& cluster = roster.clusters.emplace_back();
      cluster.tag = member;
      cluster.clusterUUID = member;
      cluster.state = state;
    }
  }

  bool receive(uint8_t peer, ProdigyFleetClientReport report)
  {
    String body = {};
    BitseryEngine::serialize(body, report);
    return user->fleetMessage(peer, ProdigyFleetTopic::clients, body);
  }
};

struct Fixture {
  FleetBrain brain;
  FleetIaaS iaas;
  SharedDNS dns;
  Links links;
  uint32_t resent = 0;
  int64_t nowMs = Time::msSinceBoot();
  BrainBase *previous = thisBrain;

  static constexpr uint16_t applicationID = 5;

  Machine machine;
  ApplicationDeployment deployment;
  ContainerView container;

  Fixture()
  {
    thisBrain = &brain;
    brain.iaas = &iaas;
    brain.dnsProvider = &dns;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.nBrains = 1;
    brain.brainConfig.dnsProvider = "cloudflare"_ctv;
    ApplicationApiCredentialSet credentials = {};
    credentials.applicationID = applicationID;
    ApiCredential& credential = credentials.credentials.emplace_back();
    credential.name = "dns"_ctv;
    credential.provider = "cloudflare"_ctv;
    credential.material = "token"_ctv;
    credential.generation = 1;
    brain.apiCredentialSetsByApp.insert_or_assign(applicationID, credentials);
    brain.fleetClients.attach(links, [this] { ++resent; });

    machine.uuid = 11;
    container.uuid = 21;
    container.machine = &machine;
    container.state = ContainerState::healthy;
    container.runtimeReady = true;
    deployment.plan.config.applicationID = applicationID;
    deployment.plan.config.versionID = 1;
    deployment.plan.fleet.scope = DeploymentFleetScope::every;
    Wormhole& wormhole = deployment.plan.wormholes.emplace_back();
    wormhole.name = "api"_ctv;
    wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
    wormhole.routablePrefixUUID = prodigyFleetSharedIPv6UUID;
    wormhole.externalPort = 443;
    wormhole.containerPort = 8443;
    wormhole.layer4 = IPPROTO_TCP;
    deployment.containers.insert(&container);
  }

  ~Fixture()
  {
    brain.deploymentsByApp.clear();
    deployment.containers.clear();
    brain.dnsProvider = nullptr;
    brain.iaas = nullptr;
    thisBrain = previous;
  }

  void run(int64_t ms, const Vector<std::pair<uint8_t, ProdigyFleetClientReport>>& peers = {})
  {
    for (const int64_t endMs = nowMs + ms; nowMs < endMs; nowMs += 1000)
    {
      // Reports carry the clock of the machine; the control only sees ticks.
      for (const auto& [tag, report] : peers) (void)brain.fleetClients.control.peerReport(tag, report, nowMs);
      brain.fleetClients.fleetTick(nowMs);
    }
  }

  void deploy(void) { brain.deploymentsByApp.insert_or_assign(applicationID, &deployment); }

  const DistributableExternalSubnet *shared(void) const
  {
    return findRegisteredRoutablePrefix(brain.brainConfig.distributableExternalSubnets, prodigyFleetSharedIPv6UUID);
  }

  RoutableResourceLease record(bool deleting) const
  {
    RoutableResourceLease lease = {};
    lease.kind = RoutableResourceLeaseKind::dnsRecord;
    lease.owner.applicationID = applicationID;
    lease.owner.deploymentID = deployment.plan.config.deploymentID();
    lease.owner.name = "api"_ctv;
    lease.registeredPrefixUUID = prodigyFleetSharedIPv6UUID;
    lease.address = IPAddress("2600:100::5", true);
    lease.dnsProvider = "cloudflare"_ctv;
    lease.dnsCredentialName = "dns"_ctv;
    lease.dnsZone = "example.com"_ctv;
    lease.dnsName = "api.example.com"_ctv;
    lease.dnsType = "AAAA"_ctv;
    lease.dnsTTL = 60;
    lease.dnsDeletePending = deleting;
    lease.dnsIntentRevision = deleting ? 2 : 1;
    return lease;
  }

  uint32_t records(void) const
  {
    uint32_t count = 0;
    for (const RoutableResourceLease& lease : brain.routableResourceLeaseRuntimeState) count += lease.kind == RoutableResourceLeaseKind::dnsRecord;
    return count;
  }
};

// The wormhole of an application that speaks QUIC at a shared address.
static inline Wormhole sharedQuicWormhole(const IPAddress& address)
{
  Wormhole wormhole = {};
  wormhole.name.assign(address.is6 ? "quic6" : "quic4");
  wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
  wormhole.routablePrefixUUID = address.is6 ? prodigyFleetSharedIPv6UUID : prodigyFleetSharedIPv4UUID;
  wormhole.externalAddress = address;
  wormhole.externalPort = 443;
  wormhole.containerPort = 8443;
  wormhole.layer4 = IPPROTO_UDP;
  wormhole.isQuic = true;
  return wormhole;
}

// What the Brain is to the real fleet state, with one machine.
class Host : public ProdigyFleetHost {
public:

  FleetBrain& brain;
  const uint8_t tag;
  ProdigyFleetControl control {*this};
  ProdigyFleetRouting routing;
  uint32_t routings = 0;

  Host(FleetBrain& brain, uint8_t tag) : brain(brain), tag(tag) {}

  static uint128_t clusterUUID(uint8_t tag) { return 100 + tag; }

  int64_t fleetNowMs(void) const override { return Time::msSinceBoot(); }
  int64_t fleetWallMs(void) const override { return Time::now<TimeResolution::ms>(); }
  bool fleetMaster(void) const override { return brain.fleet.fleetMaster(); }
  uint128_t fleetClusterUUID(void) const override { return clusterUUID(tag); }
  uint8_t fleetDatacenterTag(void) const override { return tag; }
  uint128_t fleetBrainUUID(void) const override { return 1; }
  void fleetBrainPeers(std::vector<BrainPeer>&) const override {}
  void persistFleetState(const ProdigyFleetState&, std::function<void(bool)> done) override { done(true); }
  void sendFleetState(uint128_t, const String&) override {}
  void fleetMachines(std::vector<uint128_t>& machines) const override { machines.push_back(11); }

  void sendFleetRouting(uint128_t, ProdigyFleetRouting& next) override
  {
    routing = next;
    ++routings;
  }

  void fleetSharedPrefixes(bool& decided, Vector<IPPrefix>& prefixes) const override
  {
    ProdigyFleetRouting shared = {};
    brain.fleetClients.control.fillRouting(shared);
    decided = shared.sharedDecided;
    prefixes = shared.sharedPrefixes;
  }

  void startFleetWake(int) override {}
  void stopFleetWake(void) override {}

  void turn(void)
  {
    thisBrain = &brain;
    control.drain();
    control.reconcile();
    brain.fleetClients.fleetTick(fleetNowMs());
  }

  bool until(const std::function<bool()>& done, int64_t limitMs)
  {
    for (const int64_t endMs = fleetNowMs() + limitMs; fleetNowMs() < endMs; std::this_thread::sleep_for(std::chrono::milliseconds(20)))
    {
      turn();
      if (done()) return true;
    }
    return false;
  }
};

// The signed roster of a fleet with the clusters 1 to `count`, as Mothership
// hands it to each of them.
struct SignedFleet {
  ProdigyFleetRoster roster;
  std::vector<ProdigyManagementStaticKey> keys;
  std::array<uint8_t, 32> publicKey = {};
  ProdigySignedFleetRoster signedRoster;

  SignedFleet(const IPPrefix& aggregate, uint8_t count) : keys(count)
  {
    roster.fleetUUID = 9;
    roster.generation = 1;
    roster.aggregate = aggregate;
    for (uint8_t tag = 1; tag <= count; ++tag)
    {
      prodigyManagementGenerateStaticKey(keys[tag - 1]);
      ProdigyFleetCluster& cluster = roster.clusters.emplace_back();
      cluster.tag = tag;
      cluster.clusterUUID = Host::clusterUUID(tag);
      cluster.name.assign("cluster"_ctv);
      cluster.name.append(char('0' + tag));
      cluster.publicKey = keys[tag - 1].publicKey;
      cluster.state = ProdigyFleetClusterState::serving;
    }
    std::array<uint8_t, 32> signingKey = {};
    prodigyFleetGenerateSigningKey(signingKey, publicKey);
    prodigySignFleetRoster(roster, signingKey, signedRoster);
  }

  bool configure(Host& host) const
  {
    ProdigyFleetConfigure join = {};
    join.fleetPublicKey = publicKey;
    join.clusterPrivateKey = keys[host.tag - 1].privateKey;
    join.roster = signedRoster;
    bool success = false;
    host.control.configure(join, [&](ProdigyFleetConfigure& answer) { success = answer.success; });
    return success;
  }
};
