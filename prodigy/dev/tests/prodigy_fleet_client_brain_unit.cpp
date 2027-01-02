#include <prodigy/prodigy.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/dev/tests/prodigy_fleet_brain_fixture.h>

#include <cstdio>
#include <filesystem>

// The Brain's side of the client addresses a fleet shares
// (prodigy/brain/fleet.client.control.h), on a stand-in for the fleet links and,
// at the end, on the real ones.

static int failed = 0;

static void expect(bool condition, const char *name)
{
  std::printf("%s: %s\n", condition ? "PASS" : "FAIL", name);
  failed += condition ? 0 : 1;
}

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
  expect(f.shared() != nullptr && f.brain.brainConfig.distributableExternalSubnets.size() == 3 &&
             findRegisteredRoutablePrefix(f.brain.brainConfig.distributableExternalSubnets, prodigyFleetOwnIPv6UUID) &&
             f.brain.fleetClients.problem().empty(),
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

static void addressAdmission(void)
{
  Fixture f;
  const auto entry = prodigyFleetOwnSubnetEntry(IPPrefix("2001:db8:7:ffff:0:1::", true, 96));
  f.brain.brainConfig.distributableExternalSubnets.push_back(entry);
  Wormhole direct = {};
  direct.source = ExternalAddressSource::distributableSubnet;
  direct.externalAddress = IPAddress("2001:db8:7:ffff:0:1:0:2a", true);
  expect(distributableExternalSubnetContainsAddress(entry, direct.externalAddress) &&
             distributableExternalSubnetAllowsWormholes(entry) && !f.brain.admitsUnprefixedWormhole(direct),
         "an_address_named_without_a_prefix_is_refused");

  DeploymentPlan& plan = f.deployment.plan;
  Wormhole shared = plan.wormholes[0];
  shared.externalAddress = IPAddress("2001:db8::2a", true);
  shared.hasDNSConfig = true;
  shared.dns.name = "api.example.com"_ctv;
  Wormhole own = shared;
  own.name = "direct"_ctv;
  own.containerPort = 8446;
  own.routablePrefixUUID = prodigyFleetOwnIPv6UUID;
  own.externalAddress = direct.externalAddress;
  own.dns.name = "API.example.com."_ctv;
  String failure;
  auto refused = [&] {
    failure.clear();
    return !f.brain.fleetClients.admits(plan, failure) &&
           failure.equal("the DNS name moves between fleetAddress \"cluster\" and another address; use a new name"_ctv);
  };
  plan.wormholes[0] = shared;
  plan.wormholes.push_back(own);
  expect(refused(), "one_name_for_shared_and_own_is_refused");
  plan.wormholes[0].dns.name = "other.example.com"_ctv;
  expect(f.brain.fleetClients.admits(plan, failure), "different_names_for_shared_and_own_are_allowed");

  plan.wormholes.resize(1);
  plan.wormholes[0] = own;
  auto& leases = f.brain.routableResourceLeaseRuntimeState;
  leases.push_back(f.record(true));
  leases.back().address = shared.externalAddress;
  const bool toOwn = refused();
  leases.back().dnsType = "A"_ctv;
  expect(f.brain.fleetClients.admits(plan, failure), "an_a_record_does_not_block_an_own_aaaa_record");
  leases.back().dnsType = "AAAA"_ctv;
  leases.back().registeredPrefixUUID = prodigyFleetOwnIPv6UUID;
  leases.back().address = own.externalAddress;
  leases.back().dnsDeletePending = false;
  expect(f.brain.fleetClients.admits(plan, failure), "an_own_name_can_stay_own");
  plan.wormholes[0] = shared;
  expect(toOwn && refused(), "a_name_cannot_move_between_shared_and_own");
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

// A new master whose predecessor's machine is still away.
static void recovers(void)
{
  Fixture f;
  f.links.tag = 1;
  f.links.setRoster(2);
  f.links.connected[2] = true;
  f.deploy();
  BrainView holder = {};
  holder.uuid = 13;
  Machine gone = {};
  gone.uuid = 12;
  gone.fragment = 12;
  gone.hardware.inventoryComplete = true;
  ContainerView lost = {};
  lost.uuid = 22;
  lost.machine = &gone;
  lost.state = ContainerState::healthy;
  lost.runtimeReady = true;
  f.machine.neuron.connected = f.machine.neuron.isFixedFile = true;
  f.machine.neuron.fslot = 1;
  f.machine.fragment = 11;
  f.brain.machines.insert(&f.machine);
  f.brain.machines.insert(&gone);
  ProdigyFleetClientControl& control = f.brain.fleetClients.control;
  auto takeover = [&](bool heardFrom) {
    ++f.brain.masterAuthorityEpoch;
    f.brain.recoveringPersistedNeuronInventory = true;
    f.brain.persistedMachineInventoryUploaded.clear();
    if (heardFrom) f.brain.persistedMachineInventoryUploaded.insert(f.machine.uuid);
    f.links.sent = 0;
    f.links.user->fleetPeerUp(2);
    (void)control.peerReport(2, peerReport(true, true, true), f.nowMs);
    f.run(1000);
    ProdigyFleetAnnouncing announcing = {};
    announcing.sharedPrefixes.push_back(f.shared()->subnet);
    f.brain.fleetClients.machineAnnounces(f.machine.uuid, std::move(announcing));
  };
  const Vector<std::pair<uint8_t, ProdigyFleetClientReport>> peer = {{2, peerReport(true, true, true)}};

  takeover(true);
  f.run(3000, peer);
  expect(control.advertises() && control.reason() == ProdigyFleetClientReason::ready && f.links.last.applications.size() == 1 &&
         f.links.last.ready, "a_master_whose_machines_serve_everything_need_not_wait_for_the_last_one");
  expect(f.brain.recoveringPersistedNeuronInventory, "while_it_still_recovers");

  // The new master publishes the routes again, to the crashed machine too.
  f.deployment.containers.insert(&lost);
  f.container.runtimeReady = false;
  f.container.wormholeRuntimeFailureSuppressedReady = true;
  f.container.wormholeRuntimePendingMachines.insert(gone.fragment);
  takeover(true);
  f.run(20000, peer);
  expect(control.advertises() && control.reason() == ProdigyFleetClientReason::ready, "a_route_that_an_absent_machine_owes_does_not_count_against_a_copy");
  f.container.wormholeRuntimePendingMachines.clear();
  f.container.wormholeRuntimeFailedMachines.insert(gone.fragment);
  f.run(20000, peer);
  expect(control.advertises() && control.reason() == ProdigyFleetClientReason::ready, "nor_once_its_acknowledgement_is_overdue");
  f.container.wormholeRuntimeFailedMachines.insert(f.machine.fragment);
  f.run(20000, peer);
  expect(!control.advertises() && control.reason() == ProdigyFleetClientReason::nothingHealthy, "one_that_a_connected_machine_refuses_does");
  f.container.wormholeRuntimeFailedMachines.clear();
  f.container.wormholeRuntimeFailureSuppressedReady = false;
  f.run(120000, peer);
  expect(!control.advertises(), "and_a_process_that_is_not_ready_never_counts");
  f.container.runtimeReady = true;
  f.run(120000, peer);
  expect(control.advertises(), "until_it_is_ready");
  f.deployment.containers.erase(&lost);

  // Only the crashed machine ran it, as far as anybody told.
  f.deployment.containers.erase(&f.container);
  f.deployment.containers.insert(&lost);
  takeover(true);
  f.run(3000, peer);
  expect(control.advertises() && !control.decided() && f.links.sent == 0, "a_master_that_does_not_know_leaves_all_as_it_is_and_reports_nothing");
  f.run(3000, peer);
  expect(!control.advertises() && control.reason() == ProdigyFleetClientReason::nothingHealthy && f.links.sent > 0,
         "a_site_where_nothing_answers_does_not_keep_its_clients");
  takeover(false);
  f.run(20000, peer);
  expect(control.advertises() && !control.decided(), "a_connected_machine_has_longer_to_say_what_it_runs");
  f.run(15000, peer);
  expect(!control.advertises() && control.reason() == ProdigyFleetClientReason::nothingHealthy, "but_not_for_ever");

  // A machine that said it no longer runs it, and a plan that is still fetched.
  f.deployment.containers.erase(&lost);
  f.deployment.containers.insert(&f.container);
  f.brain.persistedInventoryConfirmedAbsentContainers.insert(f.container.uuid);
  takeover(true);
  f.run(10000, peer);
  expect(!control.advertises() && control.reason() == ProdigyFleetClientReason::nothingHealthy, "a_container_that_its_machine_lacks_does_not_count");
  f.brain.persistedInventoryConfirmedAbsentContainers.clear();
  takeover(false);
  f.run(10000, peer);
  expect(!control.decided(), "nor_one_whose_machine_said_nothing_yet");
  // Another Brain has it and is sending it.
  f.brain.copiesLackedAtPromotion.insert(77);
  f.brain.copyFetches[77].holders.push_back(holder.uuid);
  f.brain.brains.insert(&holder);
  f.brain.copyFetchProgressAtMs = Time::msSinceBoot();
  takeover(true);
  f.run(60000, peer);
  expect(!control.decided() && f.links.sent == 0, "an_incomplete_list_is_no_basis");
  f.brain.copiesLackedAtPromotion.clear();
  f.brain.copyFetches.clear();
  f.run(1000, peer);
  expect(control.decided() && control.advertises(), "until_it_is_complete");
  f.brain.brains.erase(&holder);
  f.brain.copiesLackedAtPromotion.insert(77);
  takeover(true);
  f.run(3000, peer);
  expect(!control.decided(), "a_plan_that_nobody_has_is_given_some_time");
  f.run(3000, peer);
  expect(control.decided() && control.advertises(), "but_does_not_hold_up_the_rest");
  f.brain.copiesLackedAtPromotion.clear();

  // The former master restarts for an update.
  f.deployment.containers.erase(&f.container);
  f.deployment.containers.insert(&lost);
  ProdigyPersistentUpdateSelfMachineRecoveryWitness restarting = {};
  restarting.machineUUID = gone.uuid;
  f.brain.updateSelfMachineRecoveryWitnesses.push_back(restarting);
  takeover(true);
  f.run(20000, peer);
  expect(control.advertises() && !control.decided(), "a_machine_that_restarts_for_an_update_is_waited_for");
  f.brain.updateSelfMachineRecoveryWitnesses.clear();
  f.run(1000, peer);
  expect(!control.advertises() && control.reason() == ProdigyFleetClientReason::nothingHealthy, "one_that_crashed_is_not");

  // A second application that is well does not hide the loss of the first.
  ApplicationDeployment second;
  second.plan = f.deployment.plan;
  second.plan.config.applicationID = Fixture::applicationID + 1;
  second.containers.insert(&f.container);
  f.brain.deploymentsByApp[Fixture::applicationID + 1] = &second;
  takeover(true);
  f.run(3000, peer);
  expect(control.advertises() && !control.decided(), "a_site_that_lost_one_of_two_applications_waits_for_it");
  f.run(3000, peer);
  expect(!control.advertises() && control.reason() == ProdigyFleetClientReason::applicationUnhealthy, "and_then_sends_its_clients_to_where_both_run");
  f.brain.deploymentsByApp.erase(Fixture::applicationID + 1);
  second.containers.clear();
  f.deployment.containers.erase(&lost);
  f.deployment.containers.insert(&f.container);

  // A master that knew everything collects the inventory again before it
  // updates itself, which may take longer than any patience here.
  f.brain.recoveringPersistedNeuronInventory = false;
  f.run(120000, peer);
  expect(control.advertises() && control.reason() == ProdigyFleetClientReason::ready, "a_settled_master_serves");
  f.brain.recollectPersistedNeuronInventory();
  expect(f.brain.recoveringPersistedNeuronInventory && f.brain.persistedMachineInventoryUploaded.empty(), "it_collects_the_inventory_again");
  f.run(60000, peer);
  expect(control.advertises() && control.reason() == ProdigyFleetClientReason::ready, "and_serves_on_meanwhile");

  f.brain.recoveringPersistedNeuronInventory = false;
  f.deployment.containers.clear();
  f.brain.machines.erase(&f.machine);
  f.brain.machines.erase(&gone);
  f.machine.neuron.connected = false;
  f.machine.neuron.fslot = -1;
}

// The application uses a store that has a member on each of three machines. The
// store is deploying and not with the Brain yet.
struct StoreFixture : Fixture {
  static constexpr uint16_t storeID = applicationID + 1;
  ApplicationDeployment store;
  Machine machines[3] = {};
  ContainerView members[3] = {};
  ProdigyFleetClientControl& control = brain.fleetClients.control;
  const Vector<std::pair<uint8_t, ProdigyFleetClientReport>> peer = {{2, peerReport(true, true, true)}};
  std::string directory;

  StoreFixture()
  {
    links.tag = 1;
    links.setRoster(2);
    links.connected[2] = true;
    deploy();
    brain.nBrains = 3;
    deployment.plan.subscriptions.emplace_back(MeshServices::generateStatefulService(storeID, MeshStatefulRole::clients),
        ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all);
    store.plan.config.applicationID = storeID;
    store.plan.config.versionID = 1;
    store.plan.isStateful = true;
    store.state = DeploymentState::deploying;
    store.nShardGroups = 1;
    connect(machine, 1);
    for (uint16_t i = 0; i < 3; ++i)
    {
      machines[i].uuid = 12 + i;
      connect(machines[i], 2 + i);
      ContainerView& member = members[i];
      member.uuid = 22 + i;
      member.deploymentID = store.plan.config.deploymentID();
      member.shardGroup = 0;
      member.isStateful = true;
      member.machine = &machines[i];
      member.state = ContainerState::scheduled;
      store.containers.insert(&member);
    }
  }

  // The fleet's catalogue, as this Brain holds it, releases the store to `tag`.
  void release(uint8_t tag, bool withdrawn = false)
  {
    char pattern[] = "/tmp/prodigy-fleet-store-XXXXXX";
    directory = ::mkdtemp(pattern);
    brain.startFleetReleases(String((directory + "/entries").c_str()), String((directory + "/images").c_str()));
    auto released = std::make_shared<ProdigyFleetRelease>();
    released->plan = store.plan;
    released->plan.fleet.scope = DeploymentFleetScope::named;
    released->plan.fleet.tags.push_back(tag);
    released->withdrawn = withdrawn;
    auto held = std::make_shared<ProdigyFleetCatalogue::Held>();
    held->entry.kind = ProdigyFleetEntryKind::release;
    held->entry.applicationID = storeID;
    held->release = std::move(released);
    brain.fleetReleases->releases.catalogue.entries[held->entry.key()] = std::move(held);
  }

  ~StoreFixture()
  {
    brain.fleetReleases.reset();
    brain.stopArtifactIO();
    if (!directory.empty()) std::filesystem::remove_all(directory);
    brain.recoveringPersistedNeuronInventory = false;
    brain.deploymentsByApp.erase(storeID);
    store.containers.clear();
    for (Machine *each : brain.machines)
    {
      each->neuron.connected = false;
      each->neuron.fslot = -1;
    }
    brain.machines.clear();
  }

  void connect(Machine& each, uint16_t slot)
  {
    each.fragment = slot;
    each.state = MachineState::healthy;
    each.runtimeReady = true;
    each.neuron.connected = each.neuron.isFixedFile = true;
    each.neuron.fslot = slot;
    brain.machines.insert(&each);
  }

  bool serving(void) const { return control.advertises() && control.reason() == ProdigyFleetClientReason::ready; }

  bool withdrew(void) const
  {
    ProdigyFleetStatus status = {};
    brain.fleetClients.fillStatus(status);
    return !control.advertises() && status.sharedReason.equals(
        "a store that an application at a shared address uses has lost the majority of a shard group"_ctv);
  }
};

static void stores(void)
{
  StoreFixture f;
  constexpr uint16_t storeID = StoreFixture::storeID;
  ApplicationDeployment& store = f.store;
  auto& machines = f.machines;
  auto& members = f.members;
  const auto& peer = f.peer;
  ProdigyFleetClientControl& control = f.control;
  auto serving = [&] { return f.serving(); };
  auto withdrew = [&] { return f.withdrew(); };

  f.run(16000); // Settle before the other cluster announces.
  f.brain.deploymentsByApp[storeID] = &store;
  f.run(20000, peer);
  expect(serving(), "a_first_rollout_has_no_store_data_to_lose");
  auto& authorities = f.brain.masterAuthorityRuntimeState.statefulServingAuthorities;
  authorities.emplace_back().deploymentID = store.plan.config.deploymentID();
  f.run(20000, peer);
  expect(serving(), "nor_once_its_first_members_are_recorded");
  authorities.clear();
  store.state = DeploymentState::running;
  for (ContainerView& member : members)
  {
    member.state = ContainerState::healthy;
    member.runtimeReady = true;
  }
  members[0].processLost = true;
  f.run(20000, peer);
  expect(serving(), "a_store_with_two_of_three_members_keeps_serving");
  machines[1].state = MachineState::updatingOS;
  f.run(20000, peer);
  expect(serving(), "a_store_machine_draining_for_an_os_update_still_serves");
  machines[1].state = MachineState::healthy;

  // No other machine can be heard. The lone Brain cannot distinguish
  // their loss from a break in its own network.
  f.brain.nBrains = 1;
  for (Machine& machine : machines)
  {
    machine.neuron.connected = false;
    machine.state = MachineState::hardwareFailure;
  }
  f.machine.neuron.connected = false;
  f.run(20000, peer);
  expect(serving(), "a_lone_brain_cut_off_from_its_machines_does_not_give_up_the_store");
  f.brain.nBrains = 3;
  f.machine.neuron.connected = true;
  for (Machine& machine : machines)
  {
    machine.neuron.connected = true;
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
  }
  machines[1].runtimeReady = false;
  f.run(20000, peer);
  expect(withdrew() && f.links.last.applications.size() == 1 && f.links.last.applications[0].healthy,
         "losing_a_second_store_machine_withdraws_without_changing_frontend_health");

  machines[1].runtimeReady = true;
  members[0].processLost = false;
  f.run(120000, peer);
  expect(serving(), "a_restored_store_serves_again_before_the_master_changes");

  // A third version waits for a rollout whose first member has just moved.
  ApplicationDeployment second, third;
  second.plan = third.plan = store.plan;
  second.plan.config.versionID = 2;
  third.plan.config.versionID = 3;
  second.nShardGroups = 1;
  store.state = DeploymentState::decommissioning;
  second.state = DeploymentState::deploying;
  third.state = DeploymentState::waitingToDeploy;
  store.next = &second;
  second.previous = &store;
  second.next = &third;
  third.previous = &second;
  store.containers.erase(&members[0]);
  second.containers.insert(&members[0]);
  f.brain.servedDeploymentIDs.insert(store.plan.config.deploymentID());
  f.brain.deploymentsByApp[storeID] = &third;
  f.run(20000, peer);
  expect(serving(), "a_store_keeps_serving_while_a_third_version_waits_behind_a_rollout");
  f.brain.deploymentsByApp[storeID] = &store;
  f.brain.servedDeploymentIDs.clear();
  second.containers.clear();
  store.containers.insert(&members[0]);
  store.next = nullptr;
  store.state = DeploymentState::running;

  // Before recounting, the recovered members prove group zero exists.
  // Only the durable growth record tells the new master about group one.
  store.nShardGroups = 0;
  f.brain.shardGrowthRuntimeState.push_back(ProdigyShardGrowth {store.plan.config.deploymentID(), 1});
  auto takeover = [&] {
    ++f.brain.masterAuthorityEpoch;
    f.brain.recoveringPersistedNeuronInventory = true;
    f.brain.persistedMachineInventoryUploaded.clear();
    f.brain.persistedMachineInventoryUploaded.insert(f.machine.uuid);
    f.brain.persistedMachineInventoryUploaded.insert(machines[0].uuid);
    f.run(1000);
    ProdigyFleetAnnouncing announcing = {};
    announcing.sharedPrefixes.push_back(f.shared()->subnet);
    f.brain.fleetClients.machineAnnounces(f.machine.uuid, std::move(announcing));
  };
  takeover();
  f.run(19000, peer);
  expect(control.advertises() && !control.decided(), "a_new_master_waits_for_the_store_despite_a_healthy_frontend");
  f.brain.persistedMachineInventoryUploaded.insert(machines[1].uuid);
  f.run(1000, peer);
  expect(serving(), "a_store_reporting_after_twenty_seconds_keeps_the_clients_here");
  f.run(30000, peer);
  expect(serving(), "a_group_still_being_added_needs_no_majority_before_the_recount");

  f.brain.shardGrowthRuntimeState.clear();
  takeover();
  f.run(44000, peer);
  expect(serving(), "the_store_grace_starts_after_the_new_masters_inventory_wait");
  f.run(1000, peer);
  expect(withdrew(), "the_former_masters_healthy_store_members_do_not_count_until_they_report");
}

// A cluster whose application is healthy before its new store is.
static void newStore(void)
{
  StoreFixture f;
  auto waits = [&] {
    return !f.control.advertises() && f.control.reason() == ProdigyFleetClientReason::storeStarting && !f.links.last.ready;
  };
  // The application is here before the store that the fleet releases to this
  // cluster too.
  f.release(1);
  f.run(60000, f.peer);
  const bool awaited = waits();
  f.brain.deploymentsByApp[StoreFixture::storeID] = &f.store;
  f.run(60000, f.peer);
  expect(awaited && waits(), "a_cluster_waits_for_a_store_that_the_fleet_has_yet_to_bring");
  auto start = [&](ContainerView& member) {
    member.state = ContainerState::healthy;
    member.runtimeReady = true;
    member.reportedHealthy = true;
  };
  f.run(60000, f.peer);
  const bool launching = waits();
  f.brain.masterAuthorityRuntimeState.statefulServingAuthorities.emplace_back().deploymentID = f.store.plan.config.deploymentID();
  f.run(60000, f.peer);
  const bool recorded = waits();
  start(f.members[0]);
  f.run(60000, f.peer);
  expect(launching && recorded && waits(), "a_cluster_does_not_start_before_its_new_store_has_a_majority");
  start(f.members[1]);
  f.run(20000, f.peer);
  const bool resuming = !f.control.advertises() && f.control.reason() == ProdigyFleetClientReason::resuming;
  f.run(15000, f.peer);
  expect(resuming && f.serving(), "it_starts_with_two_of_three_members");

  // The rollout still waits for the third member.
  f.machines[1].state = MachineState::missing;
  f.run(14000, f.peer);
  const bool grace = f.serving();
  f.run(6000, f.peer);
  expect(grace && f.withdrew(), "a_majority_can_be_lost_before_the_first_rollout_ends");
  f.brain.masterAuthorityRuntimeState.statefulServingAuthorities.clear();
}

// A store that the fleet doesn't bring to this cluster holds nothing back.
static void storeElsewhere(void)
{
  for (const bool withdrawn : {false, true})
  {
    StoreFixture f;
    f.release(withdrawn ? 1 : 2, withdrawn);
    f.run(60000, f.peer);
    expect(f.serving(), withdrawn ? "a_withdrawn_store_is_not_waited_for" : "a_store_of_another_cluster_is_not_waited_for");
  }
}

// Whose members count for a store, and which of its versions have data to lose.
static void storeVersions(void)
{
  Fixture f;
  ApplicationDeployment first, second, third, fourth;
  ApplicationDeployment *const versions[] = {&first, &second, &third, &fourth};
  for (uint16_t i = 0; i < 4; ++i)
  {
    versions[i]->plan.config.applicationID = Fixture::applicationID + 1;
    versions[i]->plan.config.versionID = 1 + i;
    versions[i]->plan.isStateful = true;
    versions[i]->nShardGroups = 1;
  }
  ContainerView members[4] = {};
  // Gives a healthy member to each version named.
  auto hold = [&](std::initializer_list<ApplicationDeployment *> holders) {
    for (ApplicationDeployment *version : versions) version->containers.clear();
    ContainerView *member = members;
    for (ApplicationDeployment *holder : holders)
    {
      member->uuid = 22 + (member - members);
      member->deploymentID = holder->plan.config.deploymentID();
      member->shardGroup = 0;
      member->isStateful = true;
      member->state = ContainerState::healthy;
      member->reportedHealthy = true;
      holder->containers.insert(member++);
    }
  };
  auto follows = [](ApplicationDeployment& version, ApplicationDeployment& successor) {
    version.next = &successor;
    successor.previous = &version;
  };
  auto state = [](const ApplicationDeployment& head) {
    return head.statefulStoreState([](const ContainerView *member) { return member->state == ContainerState::healthy; });
  };
  auto serves = [&](const ApplicationDeployment& head) { return state(head) == StatefulStoreState::serves; };
  auto starts = [&](const ApplicationDeployment& head) { return state(head) == StatefulStoreState::starting; };
  auto lost = [&](const ApplicationDeployment& head) { return state(head) == StatefulStoreState::lost; };

  auto& authorities = f.brain.masterAuthorityRuntimeState.statefulServingAuthorities;
  authorities.emplace_back().deploymentID = first.plan.config.deploymentID();
  first.state = DeploymentState::deploying;
  const bool none = starts(first);
  hold({&first});
  expect(none && starts(first), "a_recorded_first_rollout_needs_no_majority_yet");
  first.lostMemberThatServed = true;
  expect(lost(first), "unless_it_lost_a_member_that_served");
  first.lostMemberThatServed = false;
  hold({&first, &first});
  const bool majority = serves(first);
  members[1].state = ContainerState::crashedRestarting;
  expect(majority && lost(first), "a_first_rollout_can_lose_the_majority_that_it_had");
  hold({&first});
  first.state = DeploymentState::running;
  expect(lost(first), "a_completed_rollout_needs_one");
  hold({&first, &first});
  expect(serves(first), "and_two_of_three_members_are_one");
  first.state = DeploymentState::none;
  hold({&first});
  const bool interrupted = starts(first);
  f.brain.servedDeploymentIDs.insert(first.plan.config.deploymentID());
  expect(interrupted && lost(first), "a_new_master_tells_a_first_rollout_from_a_store_that_served");
  authorities.clear();
  first.nShardGroups = 0;
  hold({});
  const bool gone = lost(first);
  f.brain.servedDeploymentIDs.clear();
  expect(gone && starts(first), "and_needs_no_count_of_its_groups_for_that");
  first.state = DeploymentState::decommissioning;
  expect(serves(first), "a_removed_application_needs_no_store");
  first.nShardGroups = 1;
  f.brain.servedDeploymentIDs.insert(first.plan.config.deploymentID());

  first.state = DeploymentState::decommissioning;
  second.state = DeploymentState::deploying;
  third.state = DeploymentState::waitingToDeploy;
  follows(first, second);
  follows(second, third);
  hold({&second, &first, &first});
  expect(serves(third), "a_queued_version_counts_the_members_before_the_rollout");
  hold({&first});
  expect(lost(third), "and_still_needs_a_majority_of_them");
  first.nShardGroups = second.nShardGroups = 2;
  hold({&first, &first, &second, &first});
  members[2].shardGroup = members[3].shardGroup = 1;
  const bool both = serves(third);
  members[3].shardGroup = 0;
  expect(both && lost(third), "each_shard_group_needs_its_own");
  first.nShardGroups = second.nShardGroups = 1;
  second.state = DeploymentState::failed;
  hold({&second, &first});
  expect(serves(third), "a_version_queued_before_the_failure_counts_both_others");
  hold({&second});
  expect(lost(third), "a_member_of_a_failed_version_counts_once");

  // The third takes the failed second over, and a fourth waits behind it.
  second.previous = second.next = nullptr;
  third.failedRemnant = &second;
  third.state = DeploymentState::deploying;
  fourth.state = DeploymentState::waitingToDeploy;
  follows(first, third);
  follows(third, fourth);
  hold({&second, &first});
  expect(serves(fourth), "a_queued_version_counts_the_failed_one_being_taken_over");

  // No version has completed a rollout. The first failed with one member.
  f.brain.servedDeploymentIDs.clear();
  first.state = DeploymentState::failed;
  hold({&first});
  const bool beside = starts(fourth);
  second.lostMemberThatServed = true;
  expect(beside && lost(fourth), "a_member_that_served_is_missed_whichever_version_had_it");
  second.lostMemberThatServed = false;

  second.state = DeploymentState::deploying;
  follows(first, second);
  second.next = nullptr;
  first.nShardGroups = second.nShardGroups = 2;
  expect(starts(second), "a_version_that_corrects_a_first_rollout_needs_no_majority_yet");
  first.nShardGroups = second.nShardGroups = 1;
  for (ApplicationDeployment *version : {&first, &second})
  {
    version->plan.config.type = ApplicationType::stateful;
    version->plan.stateful.clientPrefix = MeshServices::generateStatefulService(Fixture::applicationID + 1, MeshStatefulRole::clients);
  }
  ProdigySingleHolderRecord holder = {};
  holder.service = StatefulMeshRoles::forShardGroup(second.plan.stateful, 0).client;
  holder.generation = 1;
  f.brain.singleHolderRuntimeState.push_back(holder);
  const bool corrects = starts(second);
  first.state = DeploymentState::deploying;
  second.state = DeploymentState::waitingToDeploy;
  expect(corrects && starts(second), "nor_when_a_single_writer_had_the_client_role");
  f.brain.singleHolderRuntimeState.clear();
  hold({});
}

// The peer is serving too, but its fleet link never comes up. DNS for an
// individual slice does not depend on the shared application being healthy.
struct OwnRecords : Fixture {
  using State = ProdigyFleetClusterState;
  RoutableResourceLease lease;
  std::string local, peer;

  explicit OwnRecords(State state = State::serving)
  {
    links.tag = 1;
    links.setRoster(2);
    links.roster.aggregate = IPPrefix("2001:db8::", true, 40);
    links.roster.clusters[0].state = state;
    lease = record(false);
    lease.registeredPrefixUUID = prodigyFleetOwnIPv6UUID;
    lease.address = address(links.tag);
    local = value(links.tag);
    peer = value(2);
    dns.values.insert(peer);
    brain.routableResourceLeaseRuntimeState.push_back(lease);
  }

  IPAddress address(uint8_t tag) const
  {
    IPPrefix subnet = {};
    IPAddress result = {};
    if (!prodigyFleetOwnSubnet(links.roster.aggregate, tag, subnet) ||
        !prodigyFleetSharedAddress(subnet, applicationID, result, 3)) return {};
    return result;
  }

  std::string value(uint8_t tag) const
  {
    String text;
    if (!ClusterMachine::renderIPAddressLiteral(address(tag), text)) return {};
    return SharedDNS::text(text);
  }

  bool applied() const
  {
    return records() == 1 && brain.dnsRecordLeaseApplied(lease) && brain.deploymentDNSReady(lease.owner.deploymentID) &&
           !brain.dnsReconciliationPending();
  }

  void change(State state)
  {
    links.roster.clusters[0].state = state;
    ++links.roster.generation;
    run(6000);
  }
};

static void ownRecords(void)
{
  using Values = std::set<std::string>;
  using State = ProdigyFleetClusterState;
  constexpr int64_t hour = 3'600'000;
  {
    OwnRecords f;
    f.brain.reconcileAuthoritativeDNSState();
    expect(f.dns.values == Values{f.peer} && !f.dns.upserts && !f.dns.removes && !f.dns.additions &&
               f.dns.withdrawals.empty() && !f.brain.deploymentDNSReady(f.lease.owner.deploymentID),
           "unknown_roster_changes_nothing");
    f.run(6000);
    expect(f.applied() && !f.brain.fleetClients.control.advertises() && f.dns.additions && f.dns.values == Values{f.local, f.peer} &&
               f.dns.withdrawals.empty() && !f.dns.upserts && !f.dns.removes, "serving_adds_only_its_value");

    f.dns.values.erase(f.local);
    f.run(hour + 5000);
    expect(f.applied() && f.dns.values == Values{f.local, f.peer}, "a_lost_value_returns_within_the_hour");

    f.iaas.bgp = false;
    f.run(6000);
    expect(f.applied() && f.dns.values == Values{f.peer} && !f.dns.withdrawals.empty() &&
               f.dns.withdrawals.back() == Values{f.local}, "serving_without_bgp_removes_it_without_blocking_a_deployment");
    f.iaas.bgp = true;
    f.run(6000);
    const bool restored = f.dns.values.contains(f.local);
    if (f.records() == 1)
    {
      auto& lease = f.brain.routableResourceLeaseRuntimeState[0];
      lease.dnsDeletePending = true;
      ++lease.dnsIntentRevision;
      f.brain.reconcileAuthoritativeDNSState();
    }
    expect(restored && f.records() == 0 && f.dns.values == Values{f.peer} && !f.dns.removes,
           "deleting_an_own_lease_releases_it_and_only_its_value");
  }
  {
    OwnRecords f(State::joining);
    f.dns.values.insert(f.local);
    f.run(6000);
    const bool joined = f.applied() && f.dns.values == Values{f.peer};
    f.change(State::serving);
    const bool served = f.applied() && f.dns.values == Values{f.local, f.peer};
    f.change(State::draining);
    expect(joined && served && f.applied() && f.dns.values == Values{f.peer} && !f.dns.removes,
           "joining_and_draining_remove_it_without_blocking_a_deployment");
  }
  auto completes = [](bool serveAgain) {
    OwnRecords f;
    f.dns.holdAddition = true;
    f.run(6000);
    const bool adding = f.dns.pending && !f.brain.dnsReconciliationPending() && !f.brain.dnsRecordLeaseApplied(f.lease);
    f.change(State::draining);
    if (serveAgain) f.change(State::serving);
    if (f.dns.pending) f.dns.pending->co_consume();
    return adding && !f.dns.pending && f.applied() && f.dns.values.contains(f.peer) && f.dns.values.contains(f.local) == serveAgain;
  };
  expect(completes(false) && completes(true), "a_change_while_an_operation_runs_ends_right");
  {
    OwnRecords f;
    f.dns.holdAddition = true;
    f.run(6000);
    // The first operation is still running. Other leases have already
    // been applied, but the retirement sweep needs a slot for each.
    constexpr uint32_t count = ProdigyBrainDNSOperationCoordinator::maximumQueuedOperations + 4;
    for (uint32_t i = 1; i < count; ++i)
    {
      RoutableResourceLease lease = f.lease;
      String name;
      name.snprintf<"record{itoa}.example.com"_ctv>(i);
      lease.dnsName = std::move(name);
      f.brain.routableResourceLeaseRuntimeState.push_back(lease);
      f.brain.appliedDNSRecordLeases.push_back(lease);
    }
    f.links.roster.retire(3);
    ++f.links.roster.generation;
    f.run(6000);
    const bool full = f.dns.pending && !f.brain.dnsOperations.canEnqueue();
    if (f.dns.pending) f.dns.pending->co_consume();
    f.run(6000);
    expect(full && f.dns.withdrawals.size() == count && f.brain.pendingDNSOperations.empty(),
           "retired_cleanup_resumes_after_the_dns_queue_fills");
  }
  {
    OwnRecords f;
    f.run(6000);
    const Values retired = {f.value(3), f.value(201)};
    f.dns.values.insert(retired.begin(), retired.end());
    f.links.roster.retire(3);
    f.links.roster.retire(201);
    ++f.links.roster.generation;
    f.run(6000);
    expect(f.dns.withdrawals.size() == 1 && f.dns.withdrawals[0] == retired && f.dns.values == Values{f.local, f.peer},
           "values_of_retired_tags_are_removed_by_the_others");
    expect(f.dns.values.contains(f.peer) && !f.links.fleetPeerConnected(2), "a_cluster_out_of_reach_keeps_its_value");

    f.dns.values = retired;
    f.dns.values.insert(f.peer);
    ++f.brain.masterAuthorityEpoch;
    f.run(6000);
    expect(f.applied() && f.dns.values == Values{f.local, f.peer} && f.dns.withdrawals.size() == 2,
           "a_new_master_starts_these_values_anew");

    f.dns.values.insert(retired.begin(), retired.end());
    f.dns.failWithdrawal = true;
    f.nowMs += 24 * hour;
    f.run(6000);
    const bool failedOnce = f.dns.withdrawals.size() == 3 && f.dns.values.contains(f.value(3));
    f.run(hour - 12000);
    const bool waited = f.dns.withdrawals.size() == 3;
    f.run(15000);
    expect(failedOnce && waited && f.dns.withdrawals.size() == 4 && f.dns.values == Values{f.local, f.peer},
           "daily_retired_cleanup_retries_a_failure_after_an_hour");
  }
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
    for (const IPAddress& address : {IPAddress("2600:100::5", true), IPAddress("203.0.113.5", false)})
      f.deployment.plan.wormholes.push_back(sharedQuicWormhole(address));
    f.run(1000);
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

// A cluster whose fleet has only one other, which never answers.
class LonelyHost final : public Host {
public:

  uint16_t deadPort;

  LonelyHost(FleetBrain& brain, uint16_t deadPort) : Host(brain, 1), deadPort(deadPort) {}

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

  LonelyHost host(f.brain, ntohs(address.sin_port));
  f.brain.fleetClients.attach(host.control, [&] { host.control.reconcile(); });
  f.deploy();

  const SignedFleet fleet(IPPrefix("2600:100::", true, 40), 2);
  expect(fleet.configure(host), "the_cluster_joins_a_fleet_whose_other_cluster_is_gone");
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
  ProdigyFleetConfigure leave = {}, reply = {};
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
  addressAdmission();
  machinesReport();
  peersCount();
  recovers();
  stores();
  newStore();
  storeElsewhere();
  storeVersions();
  ownRecords();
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
