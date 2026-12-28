#pragma once

// A shard group that loses every member while it is being added starts again
// by itself. Included by prodigy_deployments_unit.cpp.

class GrowthBrain : public TestBrain {
public:
  // Lost members whose machine may bring them back.
  bytell_hash_set<uint128_t> mayReturn;
  bool lostStatefulMemberGone(const ContainerView *container) const override { return !mayReturn.contains(container->uuid); }
  bool inventoriesComplete = true;
  bool everyMachineReportedItsContainers(void) const override { return inventoriesComplete; }
  bytell_hash_set<const Machine *> silent;
  bool machineReportedItsContainers(const Machine *machine) const override { return !silent.contains(machine); }
  bool supersessionHeld = true;
  std::vector<uint128_t> superseded;
  bool supersedeStatefulMembers(const Vector<ContainerView *>& members) override
  {
    for (const ContainerView *container : members)
      if (std::find(superseded.begin(), superseded.end(), container->uuid) == superseded.end()) superseded.push_back(container->uuid);
    return supersessionHeld;
  }
  uint64_t revision = 0;
  uint64_t heldRevision = UINT64_MAX;
  uint64_t term = 0;
  bool exhausted = false; // the term has no revision left
  uint64_t authorityTerm(void) const override { return term; }
  uint64_t commitShardGrowths(void) override { return exhausted ? UINT64_MAX : ++revision; }
  bool authorityRevisionHeld(uint64_t wanted) const override { return wanted != UINT64_MAX && heldRevision >= wanted; }
};

// Shard group 0 fills machines 0 to 2, group 1 grows on 3 to 5, and 6 to 8
// join later.
struct GrowthFixture {
  static constexpr uint32_t machineCount = 9;
  ScopedFreshRing ring;
  GrowthBrain brain;
  BrainBase *savedBrain = nullptr;
  Rack racks[machineCount];
  Machine machines[machineCount];
  ScopedSocketPair sockets[machineCount];
  ApplicationDeployment *deployment = nullptr;
  ContainerView *earlier[3] = {};
  bool ready = true;

  GrowthFixture(TestSuite& suite, StatefulWriterMode writerMode)
  {
    savedBrain = thisBrain;
    thisBrain = &brain;
    brain.brainConfig.architecture = prodigyCurrentBuildMachineArchitecture();
    brain.brainConfig.datacenterFragment = 1;
    brain.refusesMachines = true;
    for (uint32_t index = 0; index < machineCount; ++index)
    {
      racks[index].uuid = 0x19701000 + index;
      brain.racks.insert_or_assign(racks[index].uuid, &racks[index]);
      ready = ready && sockets[index].create(suite, "growth_recovery_socket") &&
          seedSchedulableMachine(brain, racks[index], machines[index], 0x19701100 + index, 0x0a000501 + index, "growth-recovery"_ctv,
                                 sockets[index]);
      machines[index].fragment = 0x197000 + index;
      machines[index].reportedDatacenterFragment = brain.brainConfig.datacenterFragment;
      machines[index].reportedFragment = machines[index].fragment;
      if (index < 3) machines[index].memoryMB_available = 0;
      if (index > 5) machines[index].state = MachineState::missing;
    }
    deployment = newDeployment(writerMode);
    deployment->nShardGroups = 1;
    deployment->recomputeStatefulBaseTargetFromShardGroups();
    deployment->nDeployedBase = deployment->nHealthyBase = 3;
    deployment->state = DeploymentState::running;
    brain.servedDeploymentIDs.insert(deployment->plan.config.deploymentID());
    addEarlierGroup();
  }

  ApplicationDeployment *newDeployment(StatefulWriterMode writerMode)
  {
    auto *created = new ApplicationDeployment();
    seedCommonPlan(*created, true);
    created->plan.config.type = ApplicationType::stateful;
    created->plan.config.architecture = prodigyCurrentBuildMachineArchitecture();
    prodigyDeriveStatefulServicePrefixes(created->plan.stateful, 999);
    created->plan.stateful.writerMode = writerMode;
    created->plan.canaryCount = 0;
    brain.deployments.insert_or_assign(created->plan.config.deploymentID(), created);
    brain.deploymentsByApp.insert_or_assign(created->plan.config.applicationID, created);
    return created;
  }

  void addEarlierGroup(void)
  {
    for (uint32_t index = 0; index < 3; ++index)
    {
      auto *member = earlier[index] = new ContainerView();
      member->uuid = 0x19701200 + index;
      member->deploymentID = deployment->plan.config.deploymentID();
      member->applicationID = deployment->plan.config.applicationID;
      member->machine = &machines[index];
      member->isStateful = true;
      member->lifetime = ApplicationLifetime::base;
      member->state = ContainerState::healthy;
      member->runtimeReady = true;
      member->fragment = uint8_t(20 + index);
      member->explicitStatefulMeshRoles = StatefulMeshRoles::forShardGroup(deployment->plan.stateful, member->applicationID, 0);
      deployment->containers.insert(member);
      deployment->containersByShardGroup.insert(0, member);
      deployment->countPerMachine[&machines[index]] += 1;
      deployment->countPerRack[&racks[index]] += 1;
      deployment->racksByShardGroup[0].insert(&racks[index]);
      brain.containers.insert_or_assign(member->uuid, member);
      machines[index].upsertContainerIndexEntry(member->deploymentID, member);
    }
  }

  // Another Brain leads: it has the authority's records and what the
  // connected Neurons report: the earlier group, and these members of the new one.
  void changeMaster(StatefulWriterMode writerMode, const std::vector<ContainerView *>& reported = {},
                    ContainerState state = ContainerState::scheduled)
  {
    for (Machine& machine : machines) machine.containersByDeploymentID.clear();
    brain.containers.clear();
    // The views and the plan of the former master stay allocated.
    deployment = newDeployment(writerMode);
    addEarlierGroup();
    if (!reported.empty()) deployment->nShardGroups = 2;
    for (const ContainerView *former : reported)
    {
      auto *member = new ContainerView();
      member->uuid = former->uuid;
      member->deploymentID = former->deploymentID;
      member->applicationID = former->applicationID;
      member->machine = former->machine;
      member->isStateful = true;
      member->shardGroup = 1;
      member->lifetime = ApplicationLifetime::base;
      member->state = state;
      member->runtimeReady = true;
      member->fragment = former->fragment;
      member->explicitStatefulMeshRoles = StatefulMeshRoles::forShardGroup(deployment->plan.stateful, member->applicationID, 1);
      member->subscriptions = former->subscriptions;
      deployment->containers.insert(member);
      deployment->containersByShardGroup.insert(1, member);
      brain.containers.insert_or_assign(member->uuid, member);
      member->machine->upsertContainerIndexEntry(member->deploymentID, member);
      deployment->restoreShardGrowthSubscriptions(member, ContainerPlan{}, state, true);
    }
    deployment->recoverAfterReboot();
  }

  std::vector<ContainerView *> newest(void)
  {
    std::vector<ContainerView *> members;
    deployment->containersByShardGroup.forEntries(1, [&](ContainerView *member) { members.push_back(member); });
    return members;
  }

  bool grow(void)
  {
    return ready && deployment->admitNextStatefulShardGroup() && deployment->nShardGroups == 2 && newest().size() == 3;
  }

  void launched(void)
  {
    for (ContainerView *member : newest()) member->state = ContainerState::scheduled;
    deployment->shardGroupCountAnnouncementPending = false;
  }

  void healthy(ContainerView *member)
  {
    member->runtimeReady = true;
    deployment->containerIsHealthy(member);
  }

  void lose(ContainerView *member, bool returns)
  {
    if (returns) brain.mayReturn.insert(member->uuid);
    member->machine->state = returns ? MachineState::missing : MachineState::hardwareFailure;
    deployment->drainMachine(member->machine, true);
  }

  uint32_t killsQueued(void)
  {
    uint32_t kills = 0;
    for (Machine& machine : machines) kills += countQueuedNeuronTopic(machine, NeuronTopic::killContainer);
    return kills;
  }

  // The only healthy member seeds the replacements of the two others, and is
  // lost before either is healthy. Returns it.
  ContainerView *loseTheOnlySource(bool returns)
  {
    launched();
    const auto first = newest();
    healthy(first[0]);
    moreMachines();
    lose(first[1], false);
    lose(first[2], false);
    for (ContainerView *member : newest())
      if (member != first[0]) member->state = ContainerState::scheduled, member->runtimeReady = true;
    lose(first[0], returns);
    return first[0];
  }

  std::vector<ContainerView *> unfinished(void)
  {
    std::vector<ContainerView *> members;
    for (ContainerView *member : newest())
      if (!member->processLost) members.push_back(member);
    return members;
  }

  std::vector<ContainerView *> stopping(void)
  {
    std::vector<ContainerView *> members;
    for (const auto& [container, awaited] : deployment->waitingOnContainers)
      if (awaited == ContainerState::destroyed) members.push_back(container);
    return members;
  }

  void loseAll(bool returns)
  {
    for (ContainerView *member : newest()) lose(member, returns);
  }

  void moreMachines(void)
  {
    for (uint32_t index = 6; index < machineCount; ++index) machines[index].state = MachineState::healthy;
  }

  bool reports(const char *text) { return stringContains(deployment->generateReport().rolloutHold, text); }

  // Three new members that copy from the earlier group, as the first ones did.
  bool startedAgain(const std::vector<uint128_t>& lost)
  {
    const uint64_t source = StatefulMeshRoles::forShardGroup(deployment->plan.stateful, deployment->plan.config.applicationID, 0).sharding;
    const auto members = newest();
    return deployment->nShardGroups == 2 && deployment->deployingNewShardGroup && members.size() == 3 && deployment->nDeployed() == 6 &&
        std::all_of(members.begin(), members.end(), [&](ContainerView *member) {
          return !member->processLost && !member->initialEmptyStoreAuthorized && member->subscriptions.contains(source) &&
              std::find(lost.begin(), lost.end(), member->uuid) == lost.end();
        });
  }

  std::vector<uint128_t> uuids(void)
  {
    std::vector<uint128_t> list;
    for (ContainerView *member : newest()) list.push_back(member->uuid);
    return list;
  }

  void graceExpires(void)
  {
    TimeoutPacket expiry = {};
    expiry.flags = uint64_t(DeploymentTimeoutFlags::shardGroupReady);
    deployment->dispatchTimeout(&expiry);
  }

  ~GrowthFixture() { thisBrain = savedBrain; } // each case ends its process or leaks its views
};

static void testLostShardGrowthStartsAgain(TestSuite& suite)
{
  for (const StatefulWriterMode mode : {StatefulWriterMode::allMasters, StatefulWriterMode::localSingleWriter})
  {
    const std::string writer = mode == StatefulWriterMode::allMasters ? "all_masters_" : "single_writer_";
    const auto expect = [&](bool condition, const char *name) { suite.expect(condition, ("lost_growth_" + writer + name).c_str()); };
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      expect(fx.brain.shardGrowthRuntimeState.size() == 1 && fx.brain.shardGrowthRuntimeState[0].shardGroup == 1, "records_the_growth");
      fx.launched();
      const auto lost = fx.uuids();
      fx.brain.supersessionHeld = false;
      fx.loseAll(true);
      expect(fx.newest().size() == 3 && fx.reports("before one was healthy: it starts again"), "is_reported");
      expect(!fx.reports("operator action"), "asks_no_operator");
      fx.moreMachines();
      fx.deployment->restartLostShardGrowth();
      expect(fx.brain.superseded.size() == 3 && fx.uuids() == lost, "waits_until_its_members_can_never_join_again");
      fx.brain.supersessionHeld = true;
      fx.deployment->restartLostShardGrowth();
      expect(fx.startedAgain(lost), "starts_again_at_once_when_none_was_healthy");
      expect(fx.brain.progressContaining("no client had used it") == 1 && !fx.reports("are gone"), "says_that_nothing_was_written");
      expect(fx.brain.emptyStarts.empty(), "loses_nothing_that_only_an_old_copy_has");
      fx.deployment->restartLostShardGrowth();
      expect(fx.brain.progressContaining("no client had used it") == 1 && fx.newest().size() == 3, "starts_again_once");
      fx.launched();
      for (ContainerView *member : fx.newest()) fx.healthy(member);
      fx.graceExpires();
      expect(!fx.deployment->deployingNewShardGroup && fx.brain.shardGrowthRuntimeState.empty(), "finishes_the_growth");
    }
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      fx.launched();
      fx.healthy(fx.newest()[0]);
      const auto lost = fx.uuids();
      fx.loseAll(true);
      fx.moreMachines();
      fx.deployment->restartLostShardGrowth();
      expect(fx.uuids() == lost && fx.brain.superseded.empty() && fx.reports("once the machines of 3 of them"),
             "that_was_healthy_waits_for_its_machines");
      fx.brain.mayReturn.erase(lost[0]);
      fx.brain.mayReturn.erase(lost[1]);
      fx.deployment->restartLostShardGrowth();
      expect(fx.uuids() == lost && fx.reports("once the machines of 1 of them"), "waits_for_the_last_machine");
      fx.brain.mayReturn.clear();
      fx.deployment->restartLostShardGrowth();
      expect(fx.startedAgain(lost) && fx.brain.progressContaining("any writes that only the lost members had accepted are gone") == 1,
             "starts_again_once_every_member_is_gone");
      expect(fx.brain.emptyStarts == std::vector<uint32_t> {1}, "records_that_an_old_copy_may_have_the_lost_writes");
      expect(fx.reports("any writes that only the lost members had accepted are gone"), "reports_the_lost_writes");
    }
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      fx.launched();
      fx.healthy(fx.newest()[0]);
      const auto before = fx.uuids();
      fx.loseAll(true);
      // The machine of one is back, and its Neuron reports the member.
      ContainerView *returned = fx.newest()[0];
      returned->machine->state = MachineState::healthy;
      fx.deployment->lostReplicaReturned(returned);
      returned->state = ContainerState::scheduled;
      fx.brain.mayReturn.clear();
      fx.moreMachines();
      fx.deployment->restartLostShardGrowth();
      expect(!returned->processLost && fx.uuids() == before && fx.deployment->nDeployed() == 4, "keeps_a_member_that_returned");
      fx.healthy(returned);
      expect(fx.newest().size() == 3 && !returned->processLost && fx.deployment->nDeployed() == 6, "replaces_the_others_from_it");
    }
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      fx.launched();
      const auto before = fx.uuids();
      fx.lose(fx.newest()[0], false);
      fx.lose(fx.newest()[0]->processLost ? fx.newest()[1] : fx.newest()[0], false);
      fx.moreMachines();
      fx.deployment->restartLostShardGrowth();
      expect(fx.uuids() == before && fx.reports("replaces 2 lost members once one of its 1 starting members is healthy"),
             "partial_loss_is_held_for_a_sibling");
    }
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      fx.launched();
      for (ContainerView *member : fx.newest()) fx.healthy(member);
      fx.brain.heldRevision = 0;
      fx.graceExpires();
      expect(fx.deployment->deployingNewShardGroup && fx.brain.shardGrowthRuntimeState.empty(),
             "tells_nobody_to_delete_before_every_brain_knows");
      const auto lost = fx.uuids();
      fx.loseAll(false);
      fx.moreMachines();
      fx.deployment->restartLostShardGrowth();
      const auto left = fx.uuids();
      expect(std::all_of(left.begin(), left.end(), [&](uint128_t uuid) { return std::find(lost.begin(), lost.end(), uuid) != lost.end(); }) &&
                 fx.reports("not known whether the earlier groups still have their copy"),
             "never_restarts_without_the_record");
      fx.graceExpires();
      expect(fx.brain.shardGrowthRuntimeState.size() == 1, "restores_the_record_when_nothing_was_deleted");
      fx.deployment->restartLostShardGrowth();
      expect(fx.startedAgain(lost), "then_starts_again");
    }
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      fx.launched();
      for (ContainerView *member : fx.newest()) fx.healthy(member);
      fx.graceExpires();
      expect(!fx.deployment->deployingNewShardGroup, "finishes_the_growth");
      const auto lost = fx.uuids();
      fx.loseAll(false);
      fx.moreMachines();
      fx.deployment->restartLostShardGrowth();
      const auto now = fx.newest();
      const uint64_t source = StatefulMeshRoles::forShardGroup(fx.deployment->plan.stateful, 999, 0).sharding;
      expect(std::none_of(now.begin(), now.end(), [&](ContainerView *member) { return member->subscriptions.contains(source); }) &&
                 fx.brain.progressContaining("starts again") == 0, "never_restarts_an_established_group");
    }
  }
}

static void testLostShardGrowthAfterAMasterChange(TestSuite& suite)
{
  for (const StatefulWriterMode mode : {StatefulWriterMode::allMasters, StatefulWriterMode::localSingleWriter})
  {
    const std::string writer = mode == StatefulWriterMode::allMasters ? "all_masters_" : "single_writer_";
    const auto expect = [&](bool condition, const char *name) { suite.expect(condition, ("lost_growth_takeover_" + writer + name).c_str()); };
    for (const bool recorded : {true, false})
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      fx.launched();
      fx.loseAll(false);
      if (!recorded)
      {
        fx.brain.shardGrowthRuntimeState.clear();
        fx.brain.desiredGroups = 2; // a serving record names the group
      }
      fx.brain.inventoriesComplete = false;
      fx.moreMachines();
      fx.changeMaster(mode);
      fx.deployment->restartLostShardGrowth();
      expect(fx.deployment->nShardGroups == 2 && fx.newest().empty(), "keeps_the_count_and_waits");
      if (!recorded)
      {
        fx.brain.inventoriesComplete = true;
        fx.deployment->restartLostShardGrowth();
        expect(fx.newest().empty(), "never_restarts_without_the_record");
        continue;
      }
      expect(fx.reports("once every machine has reported what it runs"), "says_what_it_waits_for");
      fx.brain.inventoriesComplete = true;
      fx.deployment->restartLostShardGrowth();
      expect(fx.startedAgain({}) && fx.reports("are gone"), "starts_again_once_no_member_can_be_left");
    }
  }
}

// The first losses still have a sibling to copy from and ask for machines. By
// the time that these arrive the sibling is lost as well.
static void testLostShardGrowthWhileMachinesAreRequested(TestSuite& suite)
{
  for (const bool arrive : {true, false})
  {
    GrowthFixture fx(suite, StatefulWriterMode::allMasters);
    suite.expect(fx.grow(), "lost_growth_ticket_admits_a_group");
    fx.launched();
    const auto lost = fx.uuids();
    const auto members = fx.newest();
    fx.healthy(members[0]);
    fx.brain.refusesMachines = false;
    fx.lose(members[1], false);
    fx.lose(members[0], false);
    fx.lose(members[2], false);
    MachineTicket *ticket = fx.brain.lastMachineTicket;
    suite.expect(ticket != nullptr && ticket->coro != nullptr, "lost_growth_ticket_requests_a_machine");
    fx.deployment->restartLostShardGrowth();
    suite.expect(fx.brain.progressContaining("starts again") == 0, "lost_growth_ticket_is_settled_first");
    fx.moreMachines();
    fx.brain.refusesMachines = true;
    if (ticket != nullptr && ticket->coro != nullptr)
    {
      ticket->nNow = arrive ? 1 : 0;
      ticket->machineNow = arrive ? &fx.machines[6] : nullptr;
      if (!arrive) ticket->nMore = 0;
      ticket->coro->co_consume();
    }
    fx.deployment->restartLostShardGrowth();
    suite.expect(fx.startedAgain(lost), arrive ? "lost_growth_ticket_never_seeds_from_a_lost_sibling" : "lost_growth_ticket_failure_starts_again");
  }
}

static void testLostShardGrowthWithoutCapacityAndRollout(TestSuite& suite)
{
  GrowthFixture fx(suite, StatefulWriterMode::allMasters);
  suite.expect(fx.grow(), "lost_growth_capacity_admits_a_group");
  fx.launched();
  const auto lost = fx.uuids();
  fx.loseAll(false);

  auto *successor = new ApplicationDeployment();
  successor->plan = fx.deployment->plan;
  successor->plan.config.versionID = 2;
  successor->previous = fx.deployment;
  successor->state = DeploymentState::waitingToDeploy;
  fx.deployment->next = successor;
  fx.deployment->rollForward();
  suite.expect(successor->state == DeploymentState::waitingToDeploy && fx.deployment->rolloutHeldByMove,
               "lost_growth_holds_the_next_version");
  fx.deployment->next = nullptr;
  fx.deployment->rolloutHeldByMove = false;

  fx.deployment->restartLostShardGrowth();
  fx.deployment->restartLostShardGrowth();
  suite.expect(fx.newest().empty() && fx.brain.progressContaining("no client had used it") == 1 &&
                   std::count(fx.deployment->pendingReplacementGroups.begin(), fx.deployment->pendingReplacementGroups.end(), 1u) == 3,
               "lost_growth_without_a_machine_waits_quietly");
  fx.moreMachines();
  fx.deployment->placePendingReplacements();
  fx.deployment->restartLostShardGrowth();
  suite.expect(fx.startedAgain(lost) && fx.deployment->pendingReplacementGroups.empty(), "lost_growth_starts_again_when_capacity_arrives");
}


// Replacements copy from a member of their own group. Without one they never
// finish, and the group is as lost as if they were not there.
static void testLostShardGrowthWithUnfinishedReplacements(TestSuite& suite)
{
  for (const StatefulWriterMode mode : {StatefulWriterMode::allMasters, StatefulWriterMode::localSingleWriter})
  {
    const std::string writer = mode == StatefulWriterMode::allMasters ? "all_masters_" : "single_writer_";
    const auto expect = [&](bool condition, const char *name) { suite.expect(condition, ("lost_growth_seeding_" + writer + name).c_str()); };
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      ContainerView *source = fx.loseTheOnlySource(true);
      const auto members = fx.uuids();
      const uint32_t kills = fx.killsQueued();
      expect(fx.unfinished().size() == 2 && members.size() == 3, "leaves_two_unfinished_members");
      fx.deployment->restartLostShardGrowth();
      expect(fx.uuids() == members && fx.killsQueued() == kills && fx.reports("once the machines of 1 of them"),
             "waits_for_the_lost_source");
      expect(fx.reports("has 2 members that are still being filled") && !fx.reports("starting members"), "says_why");
      // The machine of the source is back with it.
      source->machine->state = MachineState::healthy;
      fx.deployment->lostReplicaReturned(source);
      fx.healthy(source);
      fx.brain.mayReturn.clear();
      fx.deployment->restartLostShardGrowth();
      expect(fx.uuids().size() == 3 && fx.killsQueued() == kills && fx.brain.progressContaining("starts again") == 0,
             "goes_on_when_the_source_returns");
    }
    for (const bool crashed : {false, true})
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      fx.loseTheOnlySource(false);
      const auto before = fx.uuids();
      const auto unfinished = fx.unfinished();
      if (crashed) // out of time, and still running
        for (ContainerView *member : unfinished)
          fx.deployment->containerFailed(member, 0, prodigyContainerHealthDeadlineSignal, "not healthy in time"_ctv, false);
      expect(fx.unfinished().size() == 2, "keeps_members_that_wait_for_a_source");
      const uint32_t kills = fx.killsQueued();
      fx.brain.silent.insert(unfinished[0]->machine);
      fx.deployment->restartLostShardGrowth();
      expect(fx.uuids() == before && fx.killsQueued() == kills, "stops_none_while_one_can_be_healthy_unheard");
      fx.brain.silent.clear();
      fx.deployment->restartLostShardGrowth();
      expect(fx.killsQueued() == kills + 2 && fx.stopping().size() == 2, "stops_them_once_the_source_is_gone");
      expect(fx.unfinished().empty() && fx.brain.progressContaining("starts again") == 0, "starts_none_beside_a_stopping_member");
      // A report that crossed the order.
      const uint32_t healthy = fx.deployment->nHealthy();
      fx.healthy(unfinished[0]);
      expect(fx.deployment->nHealthy() == healthy, "ignores_a_late_health_report");
      fx.deployment->containerDestroyed(unfinished[0]);
      fx.deployment->restartLostShardGrowth();
      expect(fx.unfinished().empty() && fx.killsQueued() == kills + 2, "waits_for_every_stop");
      fx.deployment->containerDestroyed(unfinished[1]);
      fx.deployment->restartLostShardGrowth();
      expect(fx.startedAgain(before) && fx.reports("are gone") && fx.stopping().empty(), "starts_again_from_the_earlier_groups");
    }
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      fx.loseTheOnlySource(false);
      const auto unfinished = fx.unfinished();
      const uint32_t kills = fx.killsQueued();
      fx.machines[3].state = MachineState::healthy; // room for the third
      fx.healthy(unfinished[0]);
      fx.deployment->restartLostShardGrowth();
      const auto now = fx.newest();
      expect(fx.killsQueued() == kills && fx.stopping().empty() && fx.brain.progressContaining("starts again") == 0,
             "stops_nothing_once_one_is_healthy");
      expect(now.size() == 3 && std::none_of(now.begin(), now.end(), [](ContainerView *member) { return member->processLost; }) &&
                 fx.deployment->nDeployed() == 6, "replaces_the_source_from_it");
    }
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      fx.loseTheOnlySource(false);
      const auto before = fx.uuids();
      const auto unfinished = fx.unfinished();
      fx.deployment->restartLostShardGrowth();
      fx.deployment->containerDestroyed(unfinished[0]);
      // The other machine goes away before it answers.
      fx.brain.silent.insert(unfinished[1]->machine);
      unfinished[1]->machine->state = MachineState::missing;
      fx.machines[3].state = MachineState::healthy;
      fx.brain.supersessionHeld = false;
      fx.deployment->restartLostShardGrowth();
      expect(fx.unfinished().empty() && fx.brain.superseded.size() == 1, "records_a_member_that_may_still_run");
      fx.brain.supersessionHeld = true;
      fx.deployment->restartLostShardGrowth();
      expect(fx.startedAgain(before), "then_starts_again_without_that_machine");
    }
    for (const int stage : {0, 1, 2}) // seeding, first launch, once healthy
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      std::vector<ContainerView *> reported;
      if (stage == 1)
      {
        fx.launched();
        const auto first = fx.newest();
        reported = {first[0]};
        fx.moreMachines();
      }
      else
      {
        fx.loseTheOnlySource(false);
        reported = fx.unfinished();
      }
      fx.brain.inventoriesComplete = false;
      const uint32_t kills = fx.killsQueued();
      fx.changeMaster(mode, reported, stage == 2 ? ContainerState::crashedRestarting : ContainerState::scheduled);
      fx.deployment->restartLostShardGrowth();
      expect(fx.unfinished().size() == reported.size() && fx.killsQueued() == kills, "a_new_master_waits_for_every_machine");
      fx.brain.inventoriesComplete = true;
      fx.deployment->restartLostShardGrowth();
      if (stage != 0)
      {
        expect(fx.killsQueued() == kills && fx.unfinished().size() == reported.size() && fx.brain.progressContaining("starts again") == 0,
               stage == 1 ? "a_new_master_keeps_a_first_launch" : "a_new_master_keeps_a_member_that_may_have_served");
        continue;
      }
      const auto stopping = fx.stopping();
      expect(fx.killsQueued() == kills + 2 && stopping.size() == 2 && fx.newest().empty(), "a_new_master_stops_them");
      for (ContainerView *member : stopping) fx.deployment->containerDestroyed(member);
      fx.deployment->restartLostShardGrowth();
      expect(fx.startedAgain({}) && fx.reports("are gone"), "a_new_master_starts_again");
    }
  }
}

// A starting member that fails for good leaves a slot. It is filled from a
// healthy sibling, or with the whole group, and never with an empty member.
static void testGrowthSlotIsNeverFilledEmpty(TestSuite& suite)
{
  for (const StatefulWriterMode mode : {StatefulWriterMode::allMasters, StatefulWriterMode::localSingleWriter})
  {
    const std::string writer = mode == StatefulWriterMode::allMasters ? "all_masters_" : "single_writer_";
    const auto expect = [&](bool condition, const char *name) { suite.expect(condition, ("growth_slot_" + writer + name).c_str()); };
    const auto fail = [](GrowthFixture& fx, ContainerView *member) {
      fx.deployment->state = DeploymentState::deploying;
      fx.deployment->waitingOnContainers.insert_or_assign(member, ContainerState::healthy);
      fx.deployment->containerFailed(member, 0, SIGABRT, "failed"_ctv, false);
    };
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      fx.launched();
      fx.moreMachines();
      const auto first = fx.newest();
      fail(fx, first[0]);
      expect(fx.newest().size() == 2 && fx.deployment->pendingReplacementGroups.size() == 1 && fx.deployment->state != DeploymentState::failed,
             "waits_for_a_sibling");
      fx.healthy(first[1]);
      const auto now = fx.newest();
      expect(now.size() == 3 && fx.deployment->pendingReplacementGroups.empty() &&
                 std::none_of(now.begin(), now.end(), [](ContainerView *member) { return member->initialEmptyStoreAuthorized; }),
             "is_filled_from_it");
    }
    {
      GrowthFixture fx(suite, mode);
      expect(fx.grow(), "admits_a_group");
      fx.launched();
      fx.moreMachines();
      const auto lost = fx.uuids();
      for (ContainerView *member : fx.newest()) fail(fx, member);
      expect(fx.newest().empty(), "waits_when_all_failed");
      fx.deployment->restartLostShardGrowth();
      expect(fx.startedAgain(lost), "starts_the_whole_group_again");
    }
  }
}

// An older plan may name no sharding role. Its first launches then subscribe to
// no earlier group, which does not make them replacements that nobody can fill.
static void testShardGrowthWithoutAShardingRole(TestSuite& suite)
{
  for (const StatefulWriterMode mode : {StatefulWriterMode::allMasters, StatefulWriterMode::localSingleWriter})
  {
    const std::string writer = mode == StatefulWriterMode::allMasters ? "all_masters_" : "single_writer_";
    const auto expect = [&](bool condition, const char *name) { suite.expect(condition, ("growth_without_sharding_role_" + writer + name).c_str()); };
    GrowthFixture fx(suite, mode);
    fx.deployment->plan.stateful.shardingPrefix = fx.deployment->plan.stateful.cousinPrefix = 0;
    expect(fx.grow(), "admits_a_group");
    fx.launched();
    const auto members = fx.uuids();
    fx.moreMachines();
    fx.deployment->restartLostShardGrowth();
    expect(fx.uuids() == members && fx.killsQueued() == 0 && fx.stopping().empty() && fx.deployment->nDeployed() == 6,
           "leaves_its_starting_members_alone");
    expect(!fx.reports("still being filled") && !fx.reports("lost all"), "reports_no_loss");
    for (ContainerView *member : fx.newest()) fx.healthy(member);
    fx.graceExpires();
    expect(!fx.deployment->deployingNewShardGroup, "finishes_the_growth");
  }
}

// A member of a running deployment that can't start again leaves a slot, which
// a healthy member of its group fills.
static void testFailedStatefulMemberIsReplaced(TestSuite& suite)
{
  for (const StatefulWriterMode mode : {StatefulWriterMode::allMasters, StatefulWriterMode::localSingleWriter})
  {
    const std::string writer = mode == StatefulWriterMode::allMasters ? "all_masters_" : "single_writer_";
    const auto expect = [&](bool condition, const char *name) { suite.expect(condition, ("failed_member_" + writer + name).c_str()); };
    GrowthFixture fx(suite, mode);
    auto& deployment = *fx.deployment;
    int64_t failures = 0;
    const auto fail = [&](ContainerView *member) { deployment.containerFailed(member, ++failures, SIGABRT, "failed"_ctv, false); };
    const auto members = [&] {
      std::vector<ContainerView *> found;
      deployment.containersByShardGroup.forEntries(0, [&](ContainerView *member) { found.push_back(member); });
      return found;
    };
    const auto starting = [&]() -> ContainerView * {
      for (ContainerView *member : members())
        if (member->state != ContainerState::healthy) return member;
      return nullptr;
    };
    const uint64_t seeding = StatefulMeshRoles::forShardGroup(deployment.plan.stateful, deployment.plan.config.applicationID, 0).seeding;
    fail(fx.earlier[0]);
    expect(members().size() == 2 && deployment.nDeployed() == 2 && fx.brain.machineCapacityFreed, "leaves_an_open_slot");
    deployment.placePendingReplacements();
    ContainerView *next = starting();
    expect(members().size() == 3 && deployment.nDeployed() == 3 && next != nullptr && !next->initialEmptyStoreAuthorized &&
               next->subscriptions.contains(seeding) && deployment.pendingReplacementGroups.empty(), "is_replaced_from_its_group");

    // The next ones fail as well: at first at once, then with a pause.
    uint32_t tries = 1;
    while (next != nullptr && tries < 20)
    {
      fail(next);
      deployment.placePendingReplacements();
      next = starting();
      if (next != nullptr) ++tries;
    }
    expect(tries == deployment.nTarget() * 2 && members().size() == 2 && deployment.pendingReplacementGroups.size() == 1 &&
               fx.brain.progressContaining("the next replacement attempt is in") == 1, "pauses_after_repeated_failures");
    TimeoutPacket expiry = {};
    expiry.flags = uint64_t(DeploymentTimeoutFlags::servedReplacementBackoff);
    fx.brain.machineCapacityFreed = false;
    deployment.dispatchTimeout(&expiry);
    expect(fx.brain.machineCapacityFreed, "asks_for_room_again_after_the_pause");
    deployment.placePendingReplacements();
    next = starting();
    expect(next != nullptr && members().size() == 3, "is_tried_again_after_the_pause");
    if (next == nullptr) continue;

    // Nobody is left to seed one.
    for (ContainerView *member : members()) fail(member);
    deployment.dispatchTimeout(&expiry);
    deployment.placePendingReplacements();
    expect(members().empty() && deployment.pendingReplacementGroups.size() == 3 && fx.reports("none is created empty"),
           "is_never_replaced_by_an_empty_one");
  }
}

// The same in a rollout that no longer awaits the member, and before a new
// master has resumed the deployment. Neither ever starts an empty one, also
// if this version never completed a rollout.
static void testFailedStatefulMemberIsReplacedInEveryState(TestSuite& suite)
{
  for (const DeploymentState state : {DeploymentState::deploying, DeploymentState::none})
    for (const StatefulWriterMode mode : {StatefulWriterMode::allMasters, StatefulWriterMode::localSingleWriter})
      for (const bool completed : {true, false})
      {
        const std::string prefix = std::string("failed_member_") + (state == DeploymentState::none ? "after_a_master_change_" : "in_a_rollout_") +
            (mode == StatefulWriterMode::allMasters ? "all_masters_" : "single_writer_") + (completed ? "" : "first_version_");
        const auto expect = [&](bool condition, const char *name) { suite.expect(condition, (prefix + name).c_str()); };
        GrowthFixture fx(suite, mode);
        auto& deployment = *fx.deployment;
        if (!completed) fx.brain.servedDeploymentIDs.clear();
        deployment.state = state;
        const auto members = [&] {
          std::vector<ContainerView *> found;
          deployment.containersByShardGroup.forEntries(0, [&](ContainerView *member) { found.push_back(member); });
          return found;
        };
        // The two others restart, so nobody can seed the next one yet.
        for (uint32_t index : {1u, 2u}) deployment.containerFailed(fx.earlier[index], int64_t(index), SIGABRT, "crashed"_ctv, true);
        deployment.containerFailed(fx.earlier[0], 3, SIGABRT, "failed"_ctv, false);
        expect(deployment.state == state && members().size() == 2 && fx.brain.failureCount == 0 &&
                   (state == DeploymentState::none ? fx.brain.recoveryRechecks == 1 : fx.brain.machineCapacityFreed), "leaves_an_open_slot");
        if (state == DeploymentState::none) deployment.recoverAfterReboot();
        deployment.placePendingReplacements();
        if (state == DeploymentState::deploying) deployment.architect(nullptr, false, false, false);
        expect(members().size() == 2 && deployment.pendingReplacementGroups.size() == 1 && fx.reports("none is created empty"),
               "waits_for_a_healthy_member");

        const uint64_t seeding = StatefulMeshRoles::forShardGroup(deployment.plan.stateful, deployment.plan.config.applicationID, 0).seeding;
        fx.healthy(fx.earlier[1]);
        deployment.placePendingReplacements();
        ContainerView *next = nullptr;
        for (ContainerView *member : members())
          if (member != fx.earlier[1] && member != fx.earlier[2]) next = member;
        expect(members().size() == 3 && deployment.nDeployed() == 3 && next != nullptr && !next->initialEmptyStoreAuthorized &&
                   next->subscriptions.contains(seeding), "is_replaced_from_its_group");
        if (next == nullptr) continue;
        if (completed)
        {
          // The next ones fail as well: at first at once, then with a pause.
          uint32_t tries = 0;
          for (; next != nullptr && tries < 20; ++tries)
          {
            deployment.containerFailed(next, 10 + tries, SIGABRT, "failed"_ctv, false);
            deployment.placePendingReplacements();
            next = nullptr;
            for (ContainerView *member : members())
              if (member != fx.earlier[1] && member != fx.earlier[2]) next = member;
          }
          expect(tries <= deployment.nTarget() * 2 + 1 && members().size() == 2 && deployment.state == DeploymentState::deploying &&
                     fx.brain.progressContaining("the next replacement attempt is in") == 1, "pauses_after_repeated_failures");
          TimeoutPacket expiry = {};
          expiry.flags = uint64_t(DeploymentTimeoutFlags::servedReplacementBackoff);
          deployment.dispatchTimeout(&expiry);
          deployment.placePendingReplacements();
          for (ContainerView *member : members())
            if (member != fx.earlier[1] && member != fx.earlier[2]) next = member;
          expect(next != nullptr && members().size() == 3 && !next->initialEmptyStoreAuthorized, "is_tried_again_after_the_pause");
          if (next == nullptr) continue;
        }
        fx.healthy(fx.earlier[2]);
        fx.healthy(next);
        expect(deployment.state == DeploymentState::running && deployment.nHealthy() == 3 && deployment.pendingReplacementGroups.empty(),
               "completes_the_deployment");
      }
}

// The end of a growth is recorded in the term of the master that tells the
// earlier groups to delete their copy.
static void testShardGrowthClosesInTheCurrentTerm(TestSuite& suite)
{
  GrowthFixture fx(suite, StatefulWriterMode::allMasters);
  suite.expect(fx.grow(), "growth_close_admits_a_group");
  fx.launched();
  for (ContainerView *member : fx.newest()) fx.healthy(member);
  fx.brain.term = 1;
  fx.brain.exhausted = true;
  fx.graceExpires();
  fx.graceExpires();
  suite.expect(fx.deployment->deployingNewShardGroup, "growth_close_waits_in_a_term_without_revisions");
  fx.brain.term = 2;
  fx.brain.exhausted = false;
  fx.brain.heldRevision = fx.brain.revision;
  fx.graceExpires();
  suite.expect(fx.deployment->deployingNewShardGroup && fx.brain.revision > fx.brain.heldRevision, "growth_close_is_recorded_again_in_the_next_term");
  fx.graceExpires();
  suite.expect(fx.deployment->deployingNewShardGroup && fx.brain.revision == fx.brain.heldRevision + 1, "growth_close_is_recorded_once_a_term");
  fx.brain.heldRevision = fx.brain.revision;
  fx.graceExpires();
  suite.expect(!fx.deployment->deployingNewShardGroup, "growth_close_finishes");
}
