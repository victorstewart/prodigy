#include <prodigy/prodigy.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/brain/brain.h>
#include <prodigy/brain/fleet.state.h>

#include <chrono>
#include <cstdio>
#include <map>
#include <thread>

// The Brain's side of the client addresses a fleet shares
// (prodigy/brain/fleet.client.control.h), on a stand-in for the fleet links and,
// at the end, on the real ones.

static int failed = 0;

static void expect(bool condition, const char *name)
{
  std::printf("%s: %s\n", condition ? "PASS" : "FAIL", name);
  failed += condition ? 0 : 1;
}

class SharedDNS final : public ProdigyDNSProvider {
public:

  uint32_t upserts = 0;
  uint32_t removes = 0;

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

static ProdigyFleetClientReport peerReport(bool ready, bool advertising, bool withApplication)
{
  ProdigyFleetClientReport report = {};
  report.ready = ready;
  report.advertising = advertising;
  report.handover = ProdigyCousinStreamState::streaming;
  if (withApplication) report.applications.push_back({Fixture::applicationID, true});
  return report;
}

static void aloneNothingChanges(void)
{
  Fixture f;
  f.deploy();
  f.run(5000);
  expect(f.brain.brainConfig.distributableExternalSubnets.empty() && !f.brain.fleetClients.control.advertises() && f.links.sent == 0,
         "a_cluster_in_no_fleet_registers_and_sends_nothing");
  const RoutableResourceLease lease = f.record(true);
  expect(f.brain.fleetClients.retirement(lease, f.nowMs) == ProdigyFleetSharedDNS::remove, "and_removes_its_own_records");
  String failure;
  DeploymentPlan plan = f.deployment.plan;
  plan.fleet = {};
  expect(f.brain.fleetClients.admits(plan, failure), "and_admits_any_plan");
}

// The wiring of the Brain itself.
static void brainTicks(void)
{
  Fixture f;
  f.links.tag = 1;
  f.links.setRoster(1);
  f.run(1000);
  f.links.tag = 0;
  expect(f.shared() != nullptr, "a_fleet_that_ended_left_a_prefix");
  f.brain.fleet.tick();
  expect(f.shared() == nullptr, "the_brain_clears_it_away_without_a_fleet");
}

static void joiningServes(void)
{
  Fixture f;
  f.links.tag = 1;
  f.links.setRoster(1);
  f.run(2000);
  expect(f.shared() != nullptr && f.brain.brainConfig.distributableExternalSubnets.size() == 2 && f.brain.fleetClients.problem().empty(),
         "joining_registers_both_shared_prefixes");
  expect(!f.brain.fleetClients.control.advertises() && f.brain.fleetClients.control.reason() == ProdigyFleetClientReason::nothingHealthy,
         "without_an_application_there_is_nothing_to_serve");
  f.deploy();
  f.container.runtimeReady = false;
  f.run(3000);
  expect(!f.brain.fleetClients.control.advertises(), "an_instance_that_is_not_ready_does_not_serve");
  f.container.runtimeReady = true;
  const uint32_t before = f.resent;
  f.run(2000);
  ProdigyFleetRouting routing = {};
  f.brain.fleetClients.control.fillRouting(routing);
  expect(f.brain.fleetClients.control.advertises() && f.resent == before + 1 && routing.sharedDecided && routing.sharedPrefixes.size() == 2,
         "a_healthy_application_makes_the_cluster_serve");
  f.container.processLost = true;
  f.run(20000);
  expect(!f.brain.fleetClients.control.advertises(), "and_its_loss_ends_that");
  f.container.processLost = false;
  f.run(120000);
  expect(f.brain.fleetClients.control.advertises(), "until_it_is_back");

  f.iaas.bgp = false;
  f.run(2000);
  expect(!f.brain.fleetClients.control.advertises() && f.brain.fleetClients.control.reason() == ProdigyFleetClientReason::cannotAnnounce && f.shared(),
         "a_site_without_bgp_runs_the_application_and_announces_nothing_shared");

  String failure;
  DeploymentPlan plan = f.deployment.plan;
  expect(f.brain.fleetClients.admits(plan, failure), "a_shared_address_fits_a_deployment_to_every_cluster");
  plan.fleet = {};
  expect(!f.brain.fleetClients.admits(plan, failure) && failure.size() > 0, "and_no_other");
}

static void machinesReport(void)
{
  Fixture f;
  f.links.tag = 1;
  f.links.setRoster(1);
  f.deploy();
  f.run(3000);
  ProdigyFleetAnnouncing announcing = {};
  announcing.slice = true;
  announcing.sharedPrefixes.push_back(f.shared()->subnet);
  f.brain.machines.insert(&f.machine);
  f.brain.fleetClients.machineAnnounces(f.machine.uuid, std::move(announcing));
  ProdigyFleetStatus status = {};
  f.brain.fleetClients.fillStatus(status);
  expect(!status.advertisingSlice && !status.advertisingShared, "a_machine_without_a_connection_vouches_for_nothing");
  f.machine.neuron.connected = true;
  f.machine.neuron.isFixedFile = true;
  f.machine.neuron.fslot = 1;
  f.run(1000);
  f.brain.fleetClients.fillStatus(status);
  expect(status.advertisingSlice && status.advertisingShared && status.sharedReason.equals("ready"_ctv), "a_connected_machines_report_reaches_the_status");
  f.machine.neuron.connected = false;
  f.machine.neuron.fslot = -1;
  f.brain.machines.erase(&f.machine);
}

static void peersCount(void)
{
  Fixture f;
  f.links.tag = 1;
  f.links.setRoster(2);
  f.links.connected[2] = true;
  f.deploy();
  f.run(1000);
  expect(f.links.sent == 1 && f.links.last.applications.size() == 1 && f.links.last.applications[0].applicationID == Fixture::applicationID,
         "a_peer_whose_link_came_first_is_told");
  expect(f.links.receive(2, peerReport(true, true, true)) && !f.links.user->fleetMessage(2, ProdigyFleetTopic::clients, "x"_ctv),
         "a_report_is_read_and_a_broken_one_refused");

  // The peer holds writes for this cluster.
  f.deployment.plan.isStateful = true;
  f.deployment.plan.fleet.replicate = true;
  f.deployment.nShardGroups = 1;
  f.links.hasProgress = true;
  f.links.reported.progress.applicationID = Fixture::applicationID;
  f.links.reported.progress.fromTag = 2;
  f.links.reported.progress.toTag = 1;
  f.links.reported.progress.state = ProdigyCousinStreamState::copying;
  for (uint32_t second = 0; second < 60; ++second)
  {
    f.links.reported.reportedAtMs = f.nowMs;
    f.run(1000, {{2, peerReport(true, true, true)}});
  }
  expect(!f.brain.fleetClients.control.advertises() && f.brain.fleetClients.control.reason() == ProdigyFleetClientReason::behind,
         "a_cluster_that_still_copies_leaves_clients_to_its_peer");
  f.links.connected.clear();
  f.links.user->fleetPeerDown(2);
  f.run(2000);
  expect(f.brain.fleetClients.control.advertises(), "and_takes_them_when_the_peer_is_gone");

  // Another master starts over from what the machines announce.
  ++f.brain.masterAuthorityEpoch;
  f.links.tried = false;
  f.run(3000);
  ProdigyFleetRouting routing = {};
  f.brain.fleetClients.control.fillRouting(routing);
  expect(!routing.sharedDecided, "a_new_master_first_leaves_the_machines_as_they_are");
  f.links.tried = true;
  f.run(20000);
  f.brain.fleetClients.control.fillRouting(routing);
  expect(routing.sharedDecided && !routing.sharedPrefixes.empty(), "and_then_decides");
}

static void records(void)
{
  Fixture f;
  f.links.tag = 1;
  f.links.setRoster(2);
  f.links.connected[2] = true;
  f.deploy();
  f.run(2000, {{2, peerReport(true, true, true)}});
  f.brain.routableResourceLeaseRuntimeState.push_back(f.record(false));
  f.brain.reconcileAuthoritativeDNSState();
  expect(f.dns.upserts == 1, "a_shared_record_is_written");

  f.brain.routableResourceLeaseRuntimeState[0] = f.record(true);
  f.run(6000, {{2, peerReport(true, true, true)}});
  expect(f.dns.removes == 0 && f.records() == 0, "a_record_another_cluster_serves_is_only_let_go");

  f.brain.routableResourceLeaseRuntimeState.push_back(f.record(true));
  f.links.user->fleetPeerDown(2);
  f.run(60000);
  expect(f.dns.removes == 0 && f.records() == 1, "a_record_waits_for_a_cluster_out_of_reach");
  f.links.user->fleetPeerUp(2);
  f.run(6000, {{2, peerReport(true, true, false)}});
  expect(f.dns.removes == 1 && f.records() == 0, "the_last_cluster_to_have_it_removes_it");

  // The application moved to another address.
  f.brain.routableResourceLeaseRuntimeState.push_back(f.record(true));
  RoutableResourceLease moved = f.record(false);
  moved.address = IPAddress("2600:100::77", true);
  f.brain.routableResourceLeaseRuntimeState.push_back(moved);
  f.run(6000, {{2, peerReport(true, true, true)}});
  expect(f.dns.removes == 2 && f.records() == 1, "an_address_that_moved_is_removed_although_a_peer_has_the_name");

  // A peer stops, and may take the record along.
  const uint32_t before = f.dns.upserts;
  f.run(5000, {{2, peerReport(true, true, false)}});
  expect(f.dns.upserts == before, "a_peers_retirement_is_given_time");
  f.run(ProdigyFleetClientControl::reassertMs, {{2, peerReport(true, true, false)}});
  expect(f.dns.upserts == before + 1, "then_the_record_is_written_again");
}

static void leaving(void)
{
  Fixture f;
  f.links.tag = 1;
  f.links.setRoster(2);
  f.deploy();
  f.run(2000);
  f.brain.routableResourceLeaseRuntimeState.push_back(f.record(false));
  f.links.tag = 0;
  f.run(3000);
  expect(!f.brain.fleetClients.control.advertises() && f.shared() != nullptr, "leaving_ends_the_announcement_and_keeps_addresses_in_use");
  f.brain.routableResourceLeaseRuntimeState[0] = f.record(true);
  f.run(6000);
  expect(f.dns.removes == 0 && f.records() == 0 && f.shared() == nullptr, "what_is_left_goes_without_touching_the_fleets_records");
}

static void certificates(void)
{
  PublicTlsCertificateState certificate = {};
  certificate.spec.applicationID = 5;
  certificate.spec.wormholeName = "api"_ctv;
  const uint64_t alone = Brain::publicTlsCertificateJitterSeed(certificate);
  expect(alone != Brain::publicTlsCertificateJitterSeed(certificate, 1) &&
             Brain::publicTlsCertificateJitterSeed(certificate, 1) != Brain::publicTlsCertificateJitterSeed(certificate, 2),
         "clusters_renew_the_same_names_at_different_times");
}

// A cluster whose application also speaks QUIC, at a shared address of each
// family and one container port. `tag` is its own.
struct QuicCluster {
  Fixture f;
  uint8_t tag;

  explicit QuicCluster(uint8_t tag, uint8_t clusters = 2) : tag(tag)
  {
    f.links.tag = tag;
    f.links.setRoster(clusters);
    f.deployment.plan.wormholes.clear();
    for (const bool is6 : {true, false}) f.deployment.plan.wormholes.push_back(quic(is6));
    f.run(1000);
  }

  static Wormhole quic(bool is6)
  {
    Wormhole wormhole = {};
    wormhole.name.assign(is6 ? "quic6" : "quic4");
    wormhole.source = ExternalAddressSource::registeredRoutablePrefix;
    wormhole.routablePrefixUUID = is6 ? prodigyFleetSharedIPv6UUID : prodigyFleetSharedIPv4UUID;
    wormhole.externalAddress = is6 ? IPAddress("2600:100::5", true) : IPAddress("203.0.113.5", false);
    wormhole.externalPort = 443;
    wormhole.containerPort = 8443;
    wormhole.layer4 = IPPROTO_UDP;
    wormhole.isQuic = true;
    return wormhole;
  }

  // As a Brain admits and starts it.
  void deploy(int64_t wallMs)
  {
    thisBrain = &f.brain;
    (void)f.brain.prepareDeploymentPlanWormholeQuicCidState(f.deployment.plan, wallMs);
    f.brain.deployments.insert_or_assign(f.deployment.plan.config.deploymentID(), &f.deployment);
    f.deploy();
  }

  ~QuicCluster()
  {
    f.brain.deployments.clear();
  }

  const Wormhole::QuicCidKeyState& keys(uint32_t index = 0) const { return f.deployment.plan.wormholes[index].quicCidKeyState; }

  void second(void)
  {
    thisBrain = &f.brain;
    f.run(1000);
  }

  void rotate(int64_t wallMs)
  {
    thisBrain = &f.brain;
    (void)f.brain.refreshDeploymentWormholeQuicCidState(&f.deployment, wallMs, true);
  }
};

static void linkUp(QuicCluster& a, QuicCluster& b)
{
  for (auto *pair : {&a, &b})
  {
    QuicCluster& peer = pair == &a ? b : a;
    thisBrain = &pair->f.brain;
    pair->f.links.connected[peer.tag] = true;
    pair->f.links.last = {};
    pair->f.links.user->fleetPeerUp(peer.tag);
  }
}

static void linkDown(QuicCluster& a, QuicCluster& b)
{
  for (auto *pair : {&a, &b})
  {
    pair->f.links.connected.clear();
    pair->f.links.user->fleetPeerDown(pair == &a ? b.tag : a.tag);
  }
}

// Both run for a while and hear each other's reports.
static void talk(QuicCluster& a, QuicCluster& b, uint32_t seconds = 12)
{
  for (; seconds > 0; --seconds)
  {
    a.second();
    b.second();
    (void)b.f.links.receive(a.tag, a.f.links.last);
    (void)a.f.links.receive(b.tag, b.f.links.last);
  }
}

static void quicKeys(void)
{
  constexpr int64_t hourMs = 3'600'000;
  const int64_t nowMs = Time::now<TimeResolution::ms>();
  auto same = [](const QuicCluster& a, const QuicCluster& b) { return prodigyQuicKeysEqual(a.keys(), b.keys()); };
  // The clocks of the clusters may differ.
  auto sameKeys = [](const QuicCluster& a, const QuicCluster& b) {
    return a.keys().chain.same(b.keys().chain) && a.keys().keyMaterialByIndex[0] == b.keys().keyMaterialByIndex[0] &&
           a.keys().keyMaterialByIndex[1] == b.keys().keyMaterialByIndex[1];
  };
  {
    QuicCluster one(1), two(2);
    one.deploy(nowMs - 3000);
    two.deploy(nowMs - 2000);
    const Wormhole::QuicCidKeyState first = one.keys();
    expect(!first.chain.absent() && prodigyQuicKeysEqual(one.keys(0), one.keys(1)) && !same(one, two), "clusters_out_of_reach_start_with_keys_of_their_own");
    one.second();
    two.second();
    linkUp(one, two);
    talk(one, two);
    expect(same(one, two) && prodigyQuicKeysEqual(one.keys(), first) && prodigyQuicKeysEqual(two.keys(0), two.keys(1)),
           "clusters_that_meet_keep_the_chain_that_started_first");
    expect(two.f.container.wormholes.size() == 2 && prodigyQuicKeysEqual(two.f.container.wormholes[0].quicCidKeyState, first), "and_give_it_to_the_containers");

    // Cut off from each other, each rotates alone, one of them late.
    linkDown(one, two);
    for (int64_t hour = 1; hour <= 73; ++hour) one.rotate(nowMs + hour * hourMs);
    two.rotate(nowMs + 73 * hourMs);
    expect(same(one, two) && one.keys().chain.counter == first.chain.counter + 3 && !prodigyQuicKeysEqual(one.keys(), first),
           "clusters_that_are_cut_off_rotate_to_the_same_keys");

    // One rotates before the other, which follows at once.
    one.rotate(nowMs + 97 * hourMs);
    expect(!same(one, two), "one_is_ahead");
    linkUp(one, two);
    talk(one, two);
    expect(sameKeys(two, one), "the_newest_keys_of_a_chain_win");
  }
  {
    // A cluster that ran alone before there was a fleet.
    QuicCluster old(1);
    for (Wormhole& wormhole : old.f.deployment.plan.wormholes)
      (void)old.f.brain.ensureWormholeQuicCidKeyState(wormhole, nowMs - 5 * hourMs, false);
    const Wormhole::QuicCidKeyState before = old.keys();
    old.deploy(nowMs);
    expect(!old.keys().chain.absent() && old.keys().keyMaterialByIndex[0] == before.keyMaterialByIndex[0] &&
               old.keys().keyMaterialByIndex[1] == before.keyMaterialByIndex[1],
           "keys_in_use_become_the_chain");
    // The joining cluster hears of it before it has the application, and its
    // clock is so far behind that keys of its own would look older.
    QuicCluster joining(2);
    linkUp(old, joining);
    talk(old, joining);
    expect(joining.f.links.last.quicKeys.empty() && old.f.links.last.quicKeys.size() == 2, "a_cluster_reports_the_keys_it_has");
    joining.deploy(nowMs - 6 * hourMs);
    expect(joining.keys().chain.same(old.keys().chain) && joining.keys().keyMaterialByIndex[0] == before.keyMaterialByIndex[0],
           "a_cluster_that_joins_starts_with_the_keys_of_the_others");
    talk(old, joining);
    expect(sameKeys(old, joining) && old.keys().keyMaterialByIndex[1] == before.keyMaterialByIndex[1], "and_replaces_nothing");

    // The next master has only what was stored.
    String stored = {};
    BitseryEngine::serialize(stored, joining.f.deployment.plan);
    QuicCluster next(2);
    DeploymentPlan plan = {};
    expect(BitseryEngine::deserializeSafe(stored, plan), "the_plan_is_stored");
    next.f.deployment.plan = plan;
    next.deploy(nowMs + 1000);
    next.second();
    expect(same(next, joining), "a_new_master_goes_on_with_the_chain");
    linkUp(old, next);
    talk(old, next);
    expect(sameKeys(next, old), "and_agrees_with_the_other_cluster");
  }
  {
    // A cluster that may not hold the secrets of the application.
    QuicCluster one(1, 3);
    one.deploy(nowMs);
    one.f.links.connected[2] = true;
    one.f.links.user->fleetPeerUp(2);
    one.second();
    const bool told = one.f.links.last.quicKeys.size() == 2;
    one.f.deployment.plan.fleet.scope = DeploymentFleetScope::named;
    one.f.deployment.plan.fleet.tags.push_back(1);
    one.f.deployment.plan.fleet.tags.push_back(3);
    for (uint32_t second = 0; second < 6; ++second) one.second();
    expect(told && one.f.links.last.applications.size() == 1 && one.f.links.last.quicKeys.empty(), "only_clusters_that_share_the_application_get_its_keys");
  }
  {
    // A wormhole at an address of this cluster alone.
    QuicCluster one(1);
    one.f.deployment.plan.wormholes.resize(1);
    Wormhole& own = one.f.deployment.plan.wormholes[0];
    own.source = ExternalAddressSource::hostPublicAddress;
    own.routablePrefixUUID = 0;
    own.externalAddress = IPAddress("198.18.0.1", false);
    one.deploy(nowMs - 25 * hourMs);
    const Wormhole::QuicCidKeyState before = one.keys();
    one.rotate(nowMs);
    expect(before.chain.absent() && one.keys().chain.absent() && one.keys().rotatedAtMs == nowMs && one.keys().activeKeyIndex == 1,
           "an_address_of_one_cluster_keeps_random_keys");
  }
}

// What the Brain is to the real fleet state, with one machine.
class Host final : public ProdigyFleetHost {
public:

  FleetBrain& brain;
  ProdigyFleetControl control {*this};
  uint16_t deadPort;
  ProdigyFleetRouting routing;
  uint32_t routings = 0;

  Host(FleetBrain& brain, uint16_t deadPort) : brain(brain), deadPort(deadPort) {}

  int64_t fleetNowMs(void) const override { return Time::msSinceBoot(); }
  int64_t fleetWallMs(void) const override { return Time::now<TimeResolution::ms>(); }
  bool fleetMaster(void) const override { return brain.fleet.fleetMaster(); }
  uint128_t fleetClusterUUID(void) const override { return 101; }
  uint8_t fleetDatacenterTag(void) const override { return 1; }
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

  ProdigyFleetLinkRuntime::Config fleetLinkConfig(const ProdigyFleetRoster&, uint8_t localTag) const override
  {
    ProdigyFleetLinkRuntime::Config config = {};
    config.localTag = localTag;
    config.address = [this, localTag](uint8_t tag, ProdigyFleetLinkRuntime::Endpoint& endpoint) {
      endpoint = ProdigyFleetLinkRuntime::Endpoint::of(IPAddress("127.0.0.1", false), tag == localTag ? 0 : deadPort);
      return true;
    };
    config.admits = [](const ProdigyFleetLinkRuntime::Endpoint&) { return true; };
    return config;
  }

  bool until(const std::function<bool()>& done, int64_t limitMs)
  {
    for (const int64_t endMs = fleetNowMs() + limitMs; fleetNowMs() < endMs; std::this_thread::sleep_for(std::chrono::milliseconds(20)))
    {
      control.drain();
      control.reconcile();
      brain.fleetClients.fleetTick(fleetNowMs());
      if (done()) return true;
    }
    return false;
  }
};

static void realLinks(void)
{
  Fixture f;
  // Nothing listens at a port that is bound and never listened on.
  const int dead = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  sockaddr_in address = {.sin_family = AF_INET, .sin_addr = {htonl(INADDR_LOOPBACK)}};
  socklen_t length = sizeof(address);
  if (::bind(dead, reinterpret_cast<sockaddr *>(&address), length) != 0 || ::getsockname(dead, reinterpret_cast<sockaddr *>(&address), &length) != 0)
    return expect(false, "a_port_for_the_missing_cluster");

  Host host(f.brain, ntohs(address.sin_port));
  f.brain.fleetClients.attach(host.control, [&] { host.control.reconcile(); });
  f.deploy();

  ProdigyFleetConfigure join = {}, reply = {};
  std::array<uint8_t, 32> signingKey = {};
  ProdigyManagementStaticKey keys[2];
  prodigyFleetGenerateSigningKey(signingKey, join.fleetPublicKey);
  ProdigyFleetRoster roster = {};
  roster.fleetUUID = 9;
  roster.generation = 1;
  roster.aggregate = IPPrefix("2600:100::", true, 40);
  for (uint8_t tag = 1; tag <= 2; ++tag)
  {
    prodigyManagementGenerateStaticKey(keys[tag - 1]);
    ProdigyFleetCluster& cluster = roster.clusters.emplace_back();
    cluster.tag = tag;
    cluster.clusterUUID = 100 + tag;
    cluster.name.assign(tag == 1 ? "one" : "two");
    cluster.publicKey = keys[tag - 1].publicKey;
    cluster.state = ProdigyFleetClusterState::serving;
  }
  join.clusterPrivateKey = keys[0].privateKey;
  prodigySignFleetRoster(roster, signingKey, join.roster);
  host.control.configure(join, [&](ProdigyFleetConfigure& answer) { reply = answer; });
  expect(reply.success, "the_cluster_joins_a_fleet_whose_other_cluster_is_gone");
  expect(host.routings > 0 && !host.routing.sharedDecided && host.routing.sharedPrefixes.empty(), "its_machines_first_hear_that_nothing_is_decided");
  bool decided = false;
  Vector<IPPrefix> prefixes;
  expect(host.until([&] { return host.routing.sharedPrefixes.size() == 1; }, 15'000) && host.routing.sharedDecided,
         "and_soon_to_serve_without_the_other_cluster_or_anyone_s_help");

  f.brain.fleet.fleetSharedPrefixes(decided, prefixes);
  expect(decided && prefixes.size() == 1 && prefixes[0].equals(host.routing.sharedPrefixes[0]), "the_brain_itself_gives_the_machines_the_same");

  // A Brain that is about to lead has no roster yet.
  f.brain.promotionPending = true;
  f.brain.fleetClients.fleetTick(host.fleetNowMs());
  expect(f.shared() != nullptr, "a_master_that_does_not_lead_yet_drops_nothing");
  f.brain.promotionPending = false;

  f.brain.routableResourceLeaseRuntimeState.push_back(f.record(false));
  ProdigyFleetConfigure leave = {};
  host.control.configure(leave, [&](ProdigyFleetConfigure& answer) { reply = answer; });
  expect(reply.success && host.routing.tag == 0 && host.routing.sharedDecided && host.routing.sharedPrefixes.empty(),
         "leaving_tells_the_machines_to_stop_at_once");
  (void)host.until([] { return false; }, 200);
  expect(f.shared() != nullptr, "a_prefix_stays_while_an_address_in_it_is_in_use");
  f.brain.routableResourceLeaseRuntimeState.clear();
  expect(host.until([&] { return f.shared() == nullptr; }, 2'000), "and_goes_with_the_last_one");
  f.brain.fleetClients.attach(f.links, {});
  ::close(dead);
}

int main(void)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  Ring::createRing(64, 128, 64, 16, -1, -1, 0);
  aloneNothingChanges();
  brainTicks();
  joiningServes();
  machinesReport();
  peersCount();
  records();
  leaving();
  certificates();
  quicKeys();
  realLinks();
  std::printf("prodigy_fleet_client_brain_unit: %s\n", failed == 0 ? "all passed" : "FAILED");
  std::fflush(stdout);
  Ring::shutdownForExec();
  return failed == 0 ? 0 : 1;
}
