#include <prodigy/prodigy.h>
#include <services/debug.h>
#include <prodigy/brain/brain.h>
#include <prodigy/neuron/containers.h>
#include <prodigy/dev/tests/container_store_test_root.h>

#include <cstdio>
#include <deque>
#include <thread>

// Two clusters pair a store with real container views and deployments
// (prodigy/brain/fleet.stores.h): what reaches the containers of each, in
// which order, and that the rest of the Brain leaves these pairings alone.

static int failures = 0;
static void expect(bool ok, const char *name)
{
  if (ok) std::printf("PASS: %s\n", name);
  else std::fprintf(stderr, "FAIL: %s\n", name);
  if (!ok) ++failures;
}

static constexpr uint16_t storeID = 0x2BC1;
static constexpr uint64_t deploymentID = (uint64_t(storeID) << 48) | 1;

class StoreBrain final : public BrainBase {
public:

  Mesh meshStorage = {};
  bool master = true;
  bool collecting = false;

  StoreBrain() { this->mesh = &meshStorage; }

  bool canControlNeurons(void) const override { return master; }
  bool collectingRecoveredPairingHalves(void) const override { return collecting; }
  void respinApplication(ApplicationDeployment *) override {}
  void pushSpinApplicationProgressToMothership(ApplicationDeployment *, const String&) override {}
  void spinApplicationFailed(ApplicationDeployment *, const String&) override {}
  void spinApplicationFin(ApplicationDeployment *) override {}
  void requestMachines(MachineTicket *, ApplicationDeployment *, ApplicationLifetime, uint32_t) override {}
};

struct Fleet;

// One cluster with a store of `groups` shard groups on three machines.
struct Side final : ProdigyFleetLinks {
  Fleet& fleet;
  uint8_t tag;
  StoreBrain brain;
  std::unique_ptr<FleetStores> stores;
  Machine machines[3];
  ApplicationDeployment deployment = {};
  std::vector<std::unique_ptr<ContainerView>> views;
  ProdigyFleetRoster roster;
  std::map<ProdigyFleetTopic, ProdigyFleetLinkUser *> users;

  Side(Fleet& _fleet, uint8_t _tag, uint32_t groups);
  ~Side();

  void own(void) { thisBrain = &brain; }

  ContainerView& at(uint32_t group, uint32_t index) { return *views[group * 3 + index]; }

  uint32_t held(uint32_t group, bool advertisements)
  {
    uint32_t count = 0;
    for (uint32_t index = 0; index < 3; ++index)
    {
      ContainerView& view = at(group, index);
      if (advertisements) for (const auto& [address, pairings] : view.heldAdvertisementPairings) count += pairings.size();
      else for (const auto& [address, pairings] : view.heldSubscriptionPairings) count += pairings.size();
    }
    return count;
  }

  ContainerView *holder(uint32_t group, bool advertisement)
  {
    for (uint32_t index = 0; index < 3; ++index)
      if (ContainerView& view = at(group, index);
          advertisement ? !view.heldAdvertisementPairings.empty() : !view.heldSubscriptionPairings.empty()) return &view;
    return nullptr;
  }

  // The pairing controls queued for one container since this was last asked.
  std::vector<ProdigyWire::NeuronPairingControl> controls(NeuronTopic wanted)
  {
    std::vector<ProdigyWire::NeuronPairingControl> found = {};
    for (Machine& machine : machines)
      for (uint8_t *cursor = machine.neuron.wBuffer.data(), *end = cursor + machine.neuron.wBuffer.size(); cursor < end;)
      {
        Message *message = reinterpret_cast<Message *>(cursor);
        if (message->size == 0) break;
        uint8_t *args = message->args;
        uint128_t uuid = 0;
        ProdigyWire::NeuronPairingControl control = {};
        if (NeuronTopic(message->topic) == wanted)
        {
          Message::extractArg<ArgumentNature::fixed>(args, uuid);
          if (ProdigyWire::deserializeNeuronPairingControlPayload(args, uint64_t(message->terminal() - args), control)) found.push_back(control);
        }
        cursor += message->size;
      }
    return found;
  }

  void clearControls(void)
  {
    for (Machine& machine : machines) machine.neuron.wBuffer.clear();
  }

  const ProdigyFleetRoster *fleetRoster(void) const override { return &roster; }
  uint8_t fleetTag(void) const override { return tag; }
  bool fleetPeerConnected(uint8_t) const override;
  bool fleetPeersTried(void) const override { return true; }
  bool sendFleetBody(uint8_t, ProdigyFleetTopic topic, const String& body) override;
  bool fleetMachineReaches(uint128_t, uint8_t) const override { return true; }
  const ProdigyFleetReportedProgress *fleetProgress(uint16_t, uint32_t, uint8_t, uint8_t) const override { return nullptr; }
  void useFleetTopic(ProdigyFleetTopic topic, ProdigyFleetLinkUser *user) override
  {
    if (user) users[topic] = user;
    else users.erase(topic);
  }

  std::set<ProdigyFleetLinkUser *> each(void)
  {
    std::set<ProdigyFleetLinkUser *> found = {};
    for (auto& [topic, user] : users) found.insert(user);
    return found;
  }
};

struct Fleet {
  bool up = false;
  std::deque<std::tuple<uint8_t, ProdigyFleetTopic, String>> frames; // to that cluster
  Side a, b;
  uint32_t errors = 0;

  Fleet(uint32_t groupsA, uint32_t groupsB) : a(*this, 1, groupsA), b(*this, 2, groupsB) {}

  Side& side(uint8_t tag) { return tag == 1 ? a : b; }

  void link(bool now)
  {
    up = now;
    if (!now) frames.clear();
    for (Side *side : {&a, &b})
    {
      side->own();
      for (ProdigyFleetLinkUser *user : side->each()) now ? user->fleetPeerUp(uint8_t(3 - side->tag)) : user->fleetPeerDown(uint8_t(3 - side->tag));
    }
    settle();
  }

  void settle(void)
  {
    for (int round = 0; round < 6; ++round)
    {
      for (Side *side : {&a, &b})
      {
        side->own();
        for (ProdigyFleetLinkUser *user : side->each()) user->fleetTick(Time::msSinceBoot());
      }
      while (!frames.empty())
      {
        auto [to, topic, body] = std::move(frames.front());
        frames.pop_front();
        Side& side = this->side(to);
        side.own();
        errors += !side.users.contains(topic) || !side.users[topic]->fleetMessage(uint8_t(3 - to), topic, body);
      }
    }
  }
};

Side::Side(Fleet& _fleet, uint8_t _tag, uint32_t groups) : fleet(_fleet), tag(_tag)
{
  own();
  brain.brainConfig.datacenterFragment = tag;
  brain.reservedApplicationNamesByID.insert_or_assign(storeID, "Inventory"_ctv);
  for (uint32_t index = 0; index < 3; ++index)
  {
    Machine& machine = machines[index];
    machine.uuid = 0x100 * tag + index;
    machine.fragment = 10 + index;
    machine.neuron.machine = &machine;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = int(index);
    machine.neuron.connected = machine.neuron.pendingSend = true;
    machine.neuron.ioGeneration = 1;
    machine.pairingOverlayStreamGeneration = 1;
    machine.runtimeReady = true;
    machine.state = MachineState::healthy;
    brain.machines.insert(&machine);
  }
  DeploymentPlan& plan = deployment.plan;
  plan.config.type = ApplicationType::stateful;
  plan.config.applicationID = storeID;
  plan.config.versionID = 1;
  plan.isStateful = true;
  prodigyDeriveStatefulServicePrefixes(plan.stateful, storeID);
  plan.fleet.scope = DeploymentFleetScope::every;
  plan.fleet.replicate = true;
  deployment.state = DeploymentState::running;
  deployment.nShardGroups = groups;
  for (uint32_t group = 0; group < groups; ++group)
    for (uint32_t index = 0; index < 3; ++index)
    {
      auto view = std::make_unique<ContainerView>();
      view->uuid = (uint128_t(tag) << 64) | (group * 3 + index + 1);
      view->deploymentID = deploymentID;
      view->applicationID = storeID;
      view->isStateful = true;
      view->shardGroup = group;
      view->machine = &machines[index];
      view->fragment = uint8_t(group + 1);
      view->state = ContainerState::healthy;
      view->runtimeReady = true;
      view->setMeshAddress(container_network_subnet6, tag, machines[index].fragment, view->fragment);
      const StatefulMeshRoles roles = StatefulMeshRoles::forShardGroup(plan.stateful, storeID, group);
      view->explicitStatefulMeshRoles = roles;
      view->advertisements.emplace(roles.cousin, Advertisement(roles.cousin, ContainerState::scheduled, ContainerState::destroying,
                                                               uint16_t(4000 + 100 * tag + group * 3 + index)));
      deployment.containers.insert(view.get());
      deployment.containersByShardGroup.insert(group, view.get());
      brain.containers.insert_or_assign(view->uuid, view.get());
      views.push_back(std::move(view));
    }
  brain.deployments.insert_or_assign(deploymentID, &deployment);
  brain.deploymentsByApp.insert_or_assign(storeID, &deployment);
  for (uint8_t other : {1, 2})
  {
    ProdigyFleetCluster cluster = {};
    cluster.tag = other;
    cluster.name.assign(std::string_view(other == 1 ? "home" : "denver"));
    roster.clusters.push_back(cluster);
  }
  stores = std::make_unique<FleetStores>(brain, this);
}

Side::~Side()
{
  own();
  stores.reset();
  brain.deployments.clear();
  brain.deploymentsByApp.clear();
  brain.containers.clear();
  brain.machines.clear();
  deployment.containers.clear();
  deployment.containersByShardGroup.clear();
  thisBrain = nullptr;
}

bool Side::fleetPeerConnected(uint8_t) const { return fleet.up; }

bool Side::sendFleetBody(uint8_t to, ProdigyFleetTopic topic, const String& body)
{
  if (!fleet.up) return false;
  String copy = {};
  copy.assign(body);
  fleet.frames.emplace_back(to, topic, std::move(copy));
  return true;
}

static bool paired(Fleet& fleet, uint32_t groups)
{
  bool ok = fleet.errors == 0;
  for (Side *side : {&fleet.a, &fleet.b})
  {
    Side& other = fleet.side(uint8_t(3 - side->tag));
    for (uint32_t group = 0; group < groups; ++group)
    {
      ok &= side->held(group, false) == 1 && side->held(group, true) == 1;
      ContainerView *subscriber = side->holder(group, false), *advertiser = other.holder(group, true);
      if (!subscriber || !advertiser) return false;
      const uint64_t service = MeshServices::constrainPrefixToGroup(side->deployment.plan.stateful.cousinPrefix, group);
      const auto *told = ContainerView::findHeldPairing(subscriber->heldSubscriptionPairings, advertiser->pairingAddress(), service);
      const auto *half = ContainerView::findHeldPairing(advertiser->heldAdvertisementPairings, subscriber->pairingAddress(), service);
      ok &= told && half && told->secret == half->secret && told->port == advertiser->advertisedPort(service) && told->peerShardGroup == group &&
            half->peerShardGroup == group && told->peerApplicationName.equals("Inventory"_ctv) && half->peerApplicationName.equals("Inventory"_ctv);
    }
  }
  return ok;
}

static void pairs(void)
{
  Fleet fleet(2, 2);
  fleet.settle();
  expect(!fleet.a.holder(0, false) && fleet.a.controls(NeuronTopic::subscriptionPairing).empty(), "nothing_is_told_without_a_link");
  fleet.link(true);
  const bool whole = paired(fleet, 2);
  expect(whole, "both_ends_hold_one_pairing_for_each_group_and_direction");
  if (!whole) return;
  const auto subscriptions = fleet.b.controls(NeuronTopic::subscriptionPairing);
  expect(subscriptions.size() == 2 && subscriptions[0].activate && prodigyFleetAddressTag(subscriptions[0].address) == 1,
         "the_Neuron_is_told_the_address_in_the_other_cluster");
  expect(fleet.a.brain.meshStorage.pairingSecretFor(fleet.a.holder(0, true), fleet.b.holder(0, false),
             MeshServices::constrainPrefixToGroup(fleet.a.deployment.plan.stateful.cousinPrefix, 0)) == 0, "the_mesh_knows_nothing_of_them");

  // The inventory check of the mesh, with and without what is held.
  const uint128_t secret = fleet.a.holder(0, false)->heldSubscriptionPairings.begin()->second[0].secret;
  for (Side *side : {&fleet.a, &fleet.b})
  {
    side->own();
    side->clearControls();
    for (auto& view : side->views)
    {
      ContainerView::PriorPairings prior = {};
      view->reconcileHeldPairingsWithMesh(prior);
    }
  }
  fleet.settle();
  expect(paired(fleet, 2) && fleet.a.controls(NeuronTopic::subscriptionPairing).empty() && fleet.a.controls(NeuronTopic::advertisementPairing).empty(),
         "an_inventory_check_leaves_them_alone");
  // An inventory from before the activation: the same pairing is told again.
  ContainerView *subscriber = fleet.a.holder(0, false);
  subscriber->releaseHeldPairings();
  fleet.settle();
  expect(paired(fleet, 2) && ContainerView::findHeldPairing(subscriber->heldSubscriptionPairings, fleet.b.holder(0, true)->pairingAddress(),
             MeshServices::constrainPrefixToGroup(fleet.a.deployment.plan.stateful.cousinPrefix, 0))->secret == secret,
         "a_process_that_lost_its_pairing_is_told_the_same_one");

  // A new master here adopts what the processes hold.
  fleet.link(false);
  fleet.a.own();
  fleet.a.stores.reset();
  fleet.a.stores = std::make_unique<FleetStores>(fleet.a.brain, &fleet.a);
  fleet.a.brain.collecting = true;
  fleet.a.clearControls();
  fleet.b.clearControls();
  fleet.link(true);
  expect(paired(fleet, 2), "a_master_that_still_collects_changes_nothing");
  fleet.a.brain.collecting = false;
  fleet.settle();
  bool withdrawn = false;
  for (Side *side : {&fleet.a, &fleet.b})
    for (NeuronTopic topic : {NeuronTopic::subscriptionPairing, NeuronTopic::advertisementPairing})
      for (const auto& control : side->controls(topic)) withdrawn |= !control.activate;
  expect(paired(fleet, 2) && !withdrawn, "a_new_master_keeps_every_pairing");
}

static void failover(void)
{
  Fleet fleet(1, 1);
  fleet.link(true);
  ContainerView *advertiser = fleet.a.holder(0, true);
  const uint128_t lost = advertiser->pairingAddress();
  advertiser->processLost = true;
  const int slot = std::exchange(advertiser->machine->neuron.fslot, -1);
  advertiser->machine->neuron.connected = false;
  fleet.settle();
  ContainerView *now = nullptr;
  for (auto& view : fleet.a.views)
    if (view.get() != advertiser && !view->heldAdvertisementPairings.empty()) now = view.get();
  ContainerView *subscriber = fleet.b.holder(0, false);
  expect(now && subscriber && subscriber->heldSubscriptionPairings.size() == 1 && !subscriber->heldSubscriptionPairings.contains(lost) &&
             subscriber->heldSubscriptionPairings.contains(now->pairingAddress()), "another_member_takes_over_from_one_whose_machine_is_lost");
  expect(!advertiser->heldAdvertisementPairings.empty(), "the_lost_process_is_remembered_to_hold_its_half");
  advertiser->processLost = false;
  advertiser->machine->neuron.fslot = slot;
  advertiser->machine->neuron.connected = true;
  fleet.settle();
  expect(advertiser->heldAdvertisementPairings.empty(), "which_is_taken_back_when_its_machine_returns");

  subscriber = fleet.b.holder(0, false);
  const uint64_t service = fleet.b.holder(0, false)->heldSubscriptionPairings.begin()->second[0].service;
  fleet.b.own();
  fleet.b.stores->refused(subscriber->uuid, service, false);
  fleet.settle();
  expect(fleet.b.holder(0, false) != nullptr && fleet.b.held(0, false) == 1 && fleet.b.holder(0, false) != subscriber && fleet.errors == 0,
         "a_refused_pairing_goes_to_another_member");

  fleet.a.deployment.plan.fleet = {};
  fleet.b.deployment.plan.fleet = {};
  fleet.settle();
  expect(!fleet.a.holder(0, true) && !fleet.a.holder(0, false) && !fleet.b.holder(0, true) && !fleet.b.holder(0, false),
         "a_plan_that_stops_copying_is_unpaired");
}

static void growing(void)
{
  Fleet fleet(2, 2);
  fleet.link(true);
  ApplicationDeployment& deployment = fleet.a.deployment;
  // While group 1 of A fills, group 0 there still serves its keys. Both take
  // the writes of group 1 in B, and B takes those keys from group 0.
  deployment.deployingNewShardGroup = true;
  fleet.settle();
  expect(fleet.a.held(0, false) == 2 && fleet.a.held(1, false) == 1 && fleet.b.held(0, false) == 1 && fleet.b.held(1, false) == 2,
         "a_group_that_fills_is_paired_beside_the_one_it_comes_from");
  deployment.deployingNewShardGroup = false;

  // Restoring a member of the newest group from its inventory must not take
  // a pairing with an earlier group of B for growth that never ended.
  const uint64_t prior = MeshServices::constrainPrefixToGroup(deployment.plan.stateful.cousinPrefix, 0);
  const auto restarts = [&](ContainerView& peer) {
    ContainerPlan recorded = {};
    recorded.subscriptionPairings.insert(prior, SubscriptionPairing(7, peer.pairingAddress(), prior, 4000, 0, "Inventory"_ctv));
    fleet.a.own();
    deployment.restoreShardGrowthSubscriptions(&fleet.a.at(1, 0), recorded, ContainerState::healthy, true);
    return std::exchange(deployment.deployingNewShardGroup, false);
  };
  expect(!restarts(fleet.b.at(0, 0)), "a_pairing_with_another_cluster_does_not_restart_growth");
  expect(restarts(fleet.a.at(0, 0)), "one_with_an_earlier_group_here_still_does");
}

static void definitions(void)
{
  DeploymentPlan plan = {};
  plan.config.applicationID = storeID;
  plan.config.type = ApplicationType::stateful;
  plan.isStateful = true;
  prodigyDeriveStatefulServicePrefixes(plan.stateful, storeID);
  plan.stateful.neverShard = true;
  ProdigyContainerServiceDefinitionContext context = {};
  context.isStateful = true;
  context.roles = StatefulMeshRoles::forShardGroup(plan.stateful, storeID, 0);
  context.nShardGroups = 1;
  prodigyPopulateDefaultStatefulTopology(context.topology, 0, plan.config);
  const auto cousins = [&] {
    ProdigyContainerServiceDefinitions definitions = {};
    if (!prodigyBuildContainerServiceDefinitions(plan, context, definitions)) return -1;
    return int(std::count_if(definitions.advertisements.begin(), definitions.advertisements.end(),
                             [&](const Advertisement& advertisement) { return advertisement.service == context.roles.cousin; }));
  };
  const int single = cousins();
  plan.fleet.scope = DeploymentFleetScope::every;
  const int uncopied = cousins();
  plan.fleet.replicate = true;
  const int copied = cousins();
  plan.advertisements.emplace_back(context.roles.cousin, ContainerState::scheduled, ContainerState::destroying, 0);
  const int declared = cousins();
  plan.advertisements.clear();
  plan.stateful.neverShard = false;
  expect(single == 0 && uncopied == 0 && copied == 1 && declared == 1 && cousins() == 1, "a_copied_store_advertises_to_its_cousins_once_also_when_it_never_shards");

  ContainerPlan container = {};
  container.isStateful = true;
  container.config = plan.config;
  container.statefulMeshRoles = StatefulMeshRoles::forShardGroup(plan.stateful, storeID, 0);
  const auto valid = [&](uint64_t service) {
    container.subscriptionPairings.clear();
    container.subscriptionPairings.insert(service, SubscriptionPairing(1, 2, service, 4000, 0, "Inventory"_ctv));
    return declaredNetworkPairingsValid(container);
  };
  const uint64_t remote = MeshServices::constrainPrefixToGroup(plan.stateful.cousinPrefix, 3);
  expect(valid(remote) && !valid(MeshServices::constrainPrefixToGroup(plan.stateful.clientPrefix, 3)) && !valid(remote ^ (uint64_t(1) << 48)),
         "only_a_stores_own_cousin_role_needs_no_declaration");
}

// The Brain of one cluster as its fleet owner sees it: a single Brain, whose
// machines confirm their routing at once when told to.
struct Linked final : ProdigyFleetHost {
  Side& side;
  ProdigyManagementStaticKey key;
  uint16_t *ports; // by cluster
  bool confirms = false;
  std::vector<std::pair<uint128_t, uint64_t>> routed;
  ProdigyFleetControl control {*this};

  Linked(Side& _side, uint16_t *_ports) : side(_side), ports(_ports)
  {
    prodigyManagementGenerateStaticKey(key);
    side.own();
    side.stores.reset();
    side.stores = std::make_unique<FleetStores>(side.brain, &control);
  }

  ~Linked()
  {
    side.own();
    side.stores.reset();
  }

  static ProdigyFleetLinkRuntime::Endpoint loopback(uint16_t port)
  {
    return ProdigyFleetLinkRuntime::Endpoint::of(IPAddress("127.0.0.1", false), port);
  }

  static uint16_t freePort(void)
  {
    auto address = loopback(0);
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    (void)::bind(fd, address.raw(), address.length);
    (void)::getsockname(fd, address.raw(), &address.length);
    ::close(fd);
    return address.port();
  }

  void pump(void)
  {
    side.own();
    control.drain();
    control.reconcile();
    if (confirms)
      for (auto [machine, generation] : std::exchange(routed, {})) control.machineConfirmed(machine, generation);
    side.stores->tick();
  }

  bool configure(const ProdigyFleetConfigure& asked)
  {
    ProdigyFleetConfigure request = asked;
    auto applied = std::make_shared<bool>(false);
    side.own();
    control.configure(request, [applied](ProdigyFleetConfigure& reply) { *applied = reply.success; });
    for (int round = 0; round < 1000 && !*applied; ++round)
    {
      pump();
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return *applied;
  }

  int64_t fleetNowMs(void) const override { return prodigyManagementSteadyMs(); }
  int64_t fleetWallMs(void) const override { return int64_t(prodigyManagementWallMs()); }
  bool fleetMaster(void) const override { return true; }
  uint128_t fleetClusterUUID(void) const override { return 100 + side.tag; }
  uint8_t fleetDatacenterTag(void) const override { return side.tag; }
  uint128_t fleetBrainUUID(void) const override { return 1000 * side.tag; }
  void fleetBrainPeers(std::vector<BrainPeer>&) const override {}
  void persistFleetState(const ProdigyFleetState&, std::function<void(bool)> done) override { done(true); }
  void sendFleetState(uint128_t, const String&) override {}
  void fleetMachines(std::vector<uint128_t>& machines) const override
  {
    for (const Machine& machine : side.machines) machines.push_back(machine.uuid);
  }
  void sendFleetRouting(uint128_t machine, ProdigyFleetRouting& routing) override { routed.emplace_back(machine, routing.generation); }
  void fleetContainersOutdated(void) override {}
  void startFleetWake(int) override {}
  void stopFleetWake(void) override {}
  ProdigyFleetLinkRuntime::Config fleetLinkConfig(const ProdigyFleetRoster&, uint8_t localTag) const override
  {
    ProdigyFleetLinkRuntime::Config config = {};
    config.localTag = localTag;
    config.address = [ports = ports](uint8_t tag, ProdigyFleetLinkRuntime::Endpoint& endpoint) {
      if (tag != 1 && tag != 2) return false;
      endpoint = loopback(ports[tag]);
      return true;
    };
    config.admits = [](const ProdigyFleetLinkRuntime::Endpoint& source) { return source.host() == loopback(0).host(); };
    config.minimumRetryMs = 20;
    config.maximumRetryMs = 100;
    return config;
  }
};

// The same over the real, encrypted link between two masters.
static void linked(void)
{
  Fleet fleet(2, 2);
  uint16_t ports[3] = {0, Linked::freePort(), Linked::freePort()};
  Linked a(fleet.a, ports), b(fleet.b, ports);
  const auto until = [&](const std::function<bool()>& done, int64_t limitMs) {
    const int64_t deadlineMs = prodigyManagementSteadyMs() + limitMs;
    for (;;)
    {
      a.pump();
      b.pump();
      if (done()) return true;
      if (prodigyManagementSteadyMs() >= deadlineMs) return false;
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  };
  std::array<uint8_t, 32> signingKey = {}, fleetKey = {};
  prodigyFleetGenerateSigningKey(signingKey, fleetKey);
  ProdigyFleetRoster roster = {};
  roster.fleetUUID = 9;
  roster.generation = 1;
  roster.aggregate.network = IPAddress("2600:1:2::", true);
  roster.aggregate.cidr = 40;
  roster.aggregate = roster.aggregate.canonicalized();
  for (Linked *each : {&a, &b})
  {
    ProdigyFleetCluster cluster = {};
    cluster.tag = each->side.tag;
    cluster.clusterUUID = each->fleetClusterUUID();
    cluster.name.assign(std::string_view(each == &a ? "home" : "denver"));
    cluster.publicKey = each->key.publicKey;
    roster.clusters.push_back(cluster);
  }
  bool joined = true;
  for (Linked *each : {&a, &b})
  {
    ProdigyFleetConfigure request = {};
    request.fleetPublicKey = fleetKey;
    request.clusterPrivateKey = each->key.privateKey;
    prodigySignFleetRoster(roster, signingKey, request.roster);
    joined &= each->configure(request);
  }
  expect(joined && until([&] { return a.control.fleetPeerConnected(2) && b.control.fleetPeerConnected(1); }, 5'000), "two_masters_link_up");
  expect(!until([&] { return fleet.a.held(0, false) + fleet.a.held(0, true) + fleet.b.held(0, false) + fleet.b.held(0, true) != 0; }, 300),
         "nothing_is_paired_before_the_machines_reach_the_other_cluster");
  a.confirms = b.confirms = true;
  expect(until([&] { return paired(fleet, 2); }, 5'000), "they_pair_the_store_over_the_link");
  ProdigyFleetPeerStatus status = {};
  status.tag = 2;
  fleet.a.brain.fleetPairing->fleetPeerStatus(status);
  expect(status.pairings == 4 && status.pairingsWaiting == 0, "and_count_their_pairings");

  // A leaves while one of its machines is away.
  Machine& away = *fleet.a.holder(0, false)->machine;
  const int slot = std::exchange(away.neuron.fslot, -1);
  ProdigyFleetConfigure leave = {};
  const auto heldBy = [&](bool counts) {
    uint32_t count = 0;
    for (auto& view : fleet.a.views)
      if ((view->machine == &away) == counts) count += view->heldSubscriptionPairings.size() + view->heldAdvertisementPairings.size();
    return count;
  };
  expect(a.configure(leave) && until([&] { return heldBy(false) == 0; }, 3'000) && heldBy(true) != 0, "a_cluster_that_leaves_takes_its_pairings_back");
  away.neuron.fslot = slot;
  expect(until([&] { return heldBy(true) == 0; }, 3'000), "also_from_a_machine_that_returns_later");
}

int main(void)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  // Control streams count as active only while a ring exists.
  Ring::createRing(8, 8, 32, 32, -1, -1, 0);
  definitions();
  pairs();
  failover();
  growing();
  linked();
  std::printf("%s\n", failures == 0 ? "all passed" : "FAILED");
  return failures == 0 ? 0 : 1;
}
