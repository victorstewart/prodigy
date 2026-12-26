#pragma once

// Gives the pairing and the growth of stores across clusters
// (prodigy/brain/fleet.pairing.h, prodigy/brain/fleet.growth.h) what they need
// from the Brain: its containers and its stateful deployments.

#include <prodigy/brain/fleet.growth.h>
#include <prodigy/brain/fleet.pairing.h>

class FleetStores final : private FleetPairingHost, private FleetGrowthHost {
public:

  // The links to the other clusters drive everything from here on. Growth
  // comes first: it says whether a store adds shard groups before it pairs.
  FleetStores(BrainBase& _brain, ProdigyFleetLinks *_links) : brain(_brain), links(_links), pairing(*this), growth(*this)
  {
    brain.fleetPairing = &pairing;
    brain.fleetGrowth = &growth;
    growth.use(links);
    pairing.use(links);
  }

  ~FleetStores()
  {
    brain.fleetPairing = nullptr;
    brain.fleetGrowth = nullptr;
  }

  FleetStores(const FleetStores&) = delete;
  FleetStores& operator=(const FleetStores&) = delete;

  // A cluster that left its fleet has no links to drive this. It still takes
  // back what its containers hold, also from a machine that returns later.
  void tick(void)
  {
    if (links->fleetRoster() != nullptr || nowMs() - lastTickMs < tickMs) return;
    lastTickMs = nowMs();
    pairing.fleetTick(lastTickMs);
  }

  // A Neuron refused to hand a pairing to a container.
  void refused(uint128_t containerUUID, uint64_t service, bool advertisement)
  {
    (void)pairing.refused(containerUUID, service, advertisement, nowMs());
  }

private:

  static constexpr int64_t tickMs = 1'000;

  BrainBase& brain;
  ProdigyFleetLinks *links;
  int64_t lastTickMs = 0;
  // Whom each application shares with, as last read. The engines point into it.
  std::map<uint64_t, DeploymentFleet> pairingFleets;
  std::map<uint64_t, DeploymentFleet> growthFleets;
  FleetPairing pairing;
  FleetGrowth growth;

  int64_t nowMs(void) const override { return Time::msSinceBoot(); }
  uint8_t localTag(void) const override { return brain.brainConfig.datacenterFragment; }

  // ---- pairing

  FleetPairingStanding standing(void) const override
  {
    if (!brain.canControlNeurons()) return FleetPairingStanding::none;
    return brain.collectingRecoveredPairingHalves() ? FleetPairingStanding::recovering : FleetPairingStanding::settled;
  }

  bool addsMissingGroups(uint16_t applicationID) const override
  {
    return growth.addsMissingGroups(applicationID, nowMs());
  }

  void members(Vector<FleetPairingMember>& members) override
  {
    pairingFleets.clear();
    for (const auto& [deploymentID, deployment] : brain.deployments)
    {
      if (deployment == nullptr || !deployment->plan.isStateful) continue;
      const DeploymentFleet& fleet = pairingFleets.emplace(deploymentID, brain.currentFleet(deployment->plan)).first->second;
      for (ContainerView *container : deployment->containers)
      {
        if (container == nullptr || container->state == ContainerState::planned || container->state == ContainerState::none) continue;
        FleetPairingMember member = {};
        held(container->heldSubscriptionPairings, member.subscriptions);
        held(container->heldAdvertisementPairings, member.advertisements);
        // One that does not copy to other clusters matters only for what it
        // still holds from when it did.
        if (!fleet.replicate && member.subscriptions.empty() && member.advertisements.empty()) continue;
        describe(*deployment, *container, member);
        member.fleet = &fleet;
        members.push_back(member);
      }
    }
  }

  void describe(const ApplicationDeployment& deployment, const ContainerView& container, FleetPairingMember& member) const
  {
    member.uuid = container.uuid;
    member.address = container.pairingAddress();
    member.machineUUID = container.machine != nullptr ? container.machine->uuid : uint128_t(0);
    member.applicationID = container.applicationID;
    member.deploymentID = container.deploymentID;
    member.shardGroup = container.shardGroup;
    member.settledShardGroups = deployment.nShardGroups - (deployment.deployingNewShardGroup && deployment.nShardGroups > 1 ? 1 : 0);
    member.cousinPrefix = container.effectiveStatefulMeshRoles(deployment.plan).cousin == 0 ? 0 : deployment.plan.stateful.cousinPrefix;
    member.cousinPort = container.advertisedPort(member.cousin());
    member.alive = container.state != ContainerState::destroying && container.state != ContainerState::destroyed && !container.processLost &&
                   !container.singleHolderStreamDemoted && container.machine != nullptr;
    member.healthy = container.state == ContainerState::healthy;
    member.crashed = container.state == ContainerState::crashedRestarting;
    member.leaving = container.state == ContainerState::aboutToDestroy || container.leavingService();
    member.subscribes = member.alive && !member.leaving && container.readyForSubscriptionPairingNotifications();
    member.advertises = member.alive && container.runtimeReady;
  }

  template <typename Pairing>
  void held(const bytell_hash_map<uint128_t, Vector<Pairing>>& pairings, Vector<FleetHeldPairing>& found) const
  {
    for (const auto& [address, entries] : pairings)
    {
      if (!prodigyFleetRemoteAddress(address, localTag())) continue;
      for (const Pairing& pairing : entries)
      {
        FleetHeldPairing entry = {pairing.secret, pairing.address, pairing.service, 0, pairing.peerShardGroup};
        if constexpr (std::is_same_v<Pairing, SubscriptionPairing>) entry.port = pairing.port;
        found.push_back(entry);
      }
    }
  }

  bool subscription(const FleetPairingMember& member, const FleetHeldPairing& pairing, bool activate) override
  {
    ContainerView *container = brain.pairingContainer(member.uuid);
    if (container == nullptr) return !activate;
    const auto now = [&] { return ContainerView::findHeldPairing(container->heldSubscriptionPairings, pairing.address, pairing.service); };
    // A withdrawal takes back whatever is held for the address, so it must
    // not reach a newer pairing.
    if (!activate && (now() == nullptr || now()->secret != pairing.secret)) return true;
    container->deliverSubscriptionPairing(pairing.secret, pairing.address, pairing.service, pairing.port, container->applicationID, activate, false);
    return activate ? now() != nullptr && now()->secret == pairing.secret && now()->port == pairing.port : now() == nullptr;
  }

  bool advertisement(const FleetPairingMember& member, const FleetHeldPairing& pairing, bool activate) override
  {
    ContainerView *container = brain.pairingContainer(member.uuid);
    if (container == nullptr) return !activate;
    const auto now = [&] { return ContainerView::findHeldPairing(container->heldAdvertisementPairings, pairing.address, pairing.service); };
    if (!activate && (now() == nullptr || now()->secret != pairing.secret)) return true;
    container->deliverAdvertisementPairing(pairing.secret, pairing.address, pairing.service, container->applicationID, &pairing.peerShardGroup,
                                           activate, false);
    return activate ? now() != nullptr && now()->secret == pairing.secret : now() == nullptr;
  }

  // ---- growth

  bool growthSettled(void) const override
  {
    return brain.canControlNeurons() && !brain.deploymentLifecycleRecoveryPending();
  }

  ApplicationDeployment *growing(uint16_t applicationID) const
  {
    auto head = brain.deploymentsByApp.find(applicationID);
    ApplicationDeployment *deployment = head == brain.deploymentsByApp.end() ? nullptr : head->second;
    // A version that failed leaves the store to the one before.
    while (deployment != nullptr && deployment->state == DeploymentState::failed && deployment->previous != nullptr) deployment = deployment->previous;
    return deployment;
  }

  void growthStores(Vector<FleetGrowthStore>& stores) override
  {
    growthFleets.clear();
    for (const auto& [applicationID, head] : brain.deploymentsByApp)
    {
      const ApplicationDeployment *deployment = growing(applicationID);
      if (deployment == nullptr || !deployment->plan.isStateful || deployment->plan.stateful.neverShard ||
          deployment->nShardGroups == 0 || deployment->state == DeploymentState::failed ||
          deployment->state == DeploymentState::decommissioning) continue;
      const DeploymentFleet& fleet = growthFleets.emplace(applicationID, brain.currentFleet(deployment->plan)).first->second;
      if (!fleet.replicate) continue;
      stores.push_back({applicationID, &fleet, deployment->nShardGroups, deployment->deployingNewShardGroup,
                        deployment->wantsShardGroupWithFleet()});
    }
  }

  FleetGrowthPlacement placeShardGroup(uint16_t applicationID) override
  {
    ApplicationDeployment *deployment = growing(applicationID);
    return deployment == nullptr ? FleetGrowthPlacement {} : deployment->placeShardGroupWithFleet();
  }

  void forgetShardGroup(uint16_t applicationID) override
  {
    if (ApplicationDeployment *deployment = growing(applicationID)) deployment->forgetShardGroupWithFleet();
  }

  bool addShardGroup(uint16_t applicationID) override
  {
    ApplicationDeployment *deployment = growing(applicationID);
    return deployment != nullptr && deployment->addShardGroupWithFleet();
  }
};
