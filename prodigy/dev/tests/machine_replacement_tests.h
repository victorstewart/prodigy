#pragma once

// The replacement of a machine whose drives are worn out
// (prodigy/brain/machine.replace.h).

// A master, optionally two more Brains, and workers, all rented from one
// provider. Peers answer and closed streams report as soon as `turn` runs.
struct WornMachineFixture {
  using Step = ProdigyMachineReplacement::Step;
  using Row = ProdigyMachineReplacementRow;

  static constexpr uint32_t masterUUID = 0x6101, secondUUID = 0x6102, thirdUUID = 0x6103, workerUUID = 0x6104;

  ScopedRing ring = {};
  TestNeuron self = {};
  NeuronBase *savedNeuron = thisNeuron;
  BrainBase *savedBrain = thisBrain;
  AsyncQueuedAddMachinesBrain brain = {};
  AutoProvisionBrainIaaS iaas = {};
  std::vector<std::unique_ptr<Machine>> closedMachines;
  int nextSlot = 4;
  uint32_t offered = 0, offeredFrom = 0x6180;

  explicit WornMachineFixture(uint32_t workers = 1, uint32_t brainCount = 3)
  {
    lead(masterUUID);
    brain.brainConfig.clusterUUID = 0x6100;
    brain.brainConfig.requiredBrainCount = brainCount;
    brain.brainConfig.architecture = prodigyCurrentBuildMachineArchitecture();
    brain.brainConfig.runtimeEnvironment.kind = ProdigyEnvironmentKind::aws;
    brain.brainConfig.runtimeEnvironment.providerScope = "test/us-east-1"_ctv;
    addSchema("brain-vm"_ctv, 3);
    addSchema("worker-vm"_ctv, 2);

    brain.authoritativeTopology.version = 40;
    for (uint32_t index = 0; index < 3 + workers; ++index)
    {
      if (index >= brainCount && index < 3) continue;
      String cloudID = {}, address = {};
      cloudID.snprintf<"i-{itoa}"_ctv>(index + 1);
      address.snprintf<"10.6.1.{itoa}"_ctv>(index + 11);
      ClusterMachine member = LostManagedBrainFixture::member(masterUUID + index, cloudID, address);
      member.isBrain = index < 3;
      if (!member.isBrain) member.cloud.schema.assign("worker-vm"_ctv), member.cloud.providerMachineType.assign("worker-vm"_ctv);
      brain.authoritativeTopology.machines.push_back(member);
    }
    meet();
    for (const ClusterMachine& member : Vector<ClusterMachine>(brain.authoritativeTopology.machines)) wear(member.uuid, 20);
    brain.commitMasterAuthorityStateChangeAsync({});
    turn();
  }

  // Another Brain that was elected after `previous`, which is gone. It has the
  // durable state and every Neuron's report, and nothing else.
  WornMachineFixture(const WornMachineFixture& previous, uint32_t uuid) : nextSlot(previous.nextSlot), offered(previous.offered)
  {
    lead(uuid);
    brain.brainConfig = previous.brain.brainConfig;
    brain.authoritativeTopology = previous.brain.authoritativeTopology;
    String serialized = {};
    auto state = previous.brain.lastPersistedMasterAuthorityState;
    BitseryEngine::serialize(serialized, state);
    (void)BitseryEngine::deserializeSafe(serialized, brain.masterAuthorityRuntimeState);
    brain.masterAuthorityEpoch = previous.brain.masterAuthorityEpoch;
    brain.advanceMasterAuthorityEpoch();
    brain.providerConfiguredForElection = true;
    (void)brain.restoreRetiredMachineIdentitiesFromRuntimeState();
    meet();
    for (Machine *machine : previous.brain.machines)
      if (Machine *known = at(machine->uuid); known != nullptr && known->state == MachineState::healthy && machine->hardware.disks.size() > 0)
        brain.applyMachineHardwareProfile(known, machine->hardware);
    brain.commitMasterAuthorityStateChangeAsync({});
    turn();
  }

  ~WornMachineFixture()
  {
    for (Machine *machine : brain.machines)
    {
      brain.cancelMachineHardRebootWatchdog(machine);
      brain.cancelOSUpdateCommandWatchdog(machine);
    }
    thisNeuron = savedNeuron;
    thisBrain = savedBrain;
  }

  // The ring never hears that the streams of machines that are gone have ended,
  // so no new machine may get the address of one.
  void keepClosedApart(void)
  {
    std::vector<std::unique_ptr<Machine>> free(256);
    for (auto& next : free)
      if (next = std::make_unique<Machine>(); Ring::socketIsClosing(&next->neuron)) closedMachines.push_back(std::move(next));
  }

  void lead(uint32_t uuid)
  {
    keepClosedApart();
    self.uuid = uuid;
    thisNeuron = &self;
    thisBrain = &brain;
    brain.iaas = &iaas;
    iaas.inventoryBinding = {1, true};
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.ignited = true;
    brain.providerConfiguredForElection = true;
    brain.hasCompletedInitialMasterElection = true;
    brain.masterAuthorityEpoch = 1;
  }

  void meet(void)
  {
    brain.nBrains = clusterTopologyBrainCount(brain.authoritativeTopology);
    brain.restoreBrainsFromClusterTopology(brain.authoritativeTopology);
    brain.restoreMachinesFromClusterTopology(brain.authoritativeTopology);
    for (const ClusterMachine& member : Vector<ClusterMachine>(brain.authoritativeTopology.machines)) serve(member.uuid);
  }

  void addSchema(const String& name, uint32_t budget)
  {
    auto& schema = brain.masterAuthorityRuntimeState.machineSchemas.emplace_back();
    schema.schema.assign(name);
    schema.kind = MachineConfig::MachineKind::vm;
    schema.lifetime = MachineLifetime::ondemand;
    schema.providerMachineType.assign(name);
    schema.region.assign("us-east-1"_ctv);
    schema.cpu.architecture = brain.brainConfig.architecture;
    schema.deployable = {2, 4096, 4096, 4096};
    schema.budget = budget;
    brain.upsertManagedMachineSchemaConfig(schema);
  }

  Machine *at(uint128_t uuid) { return brain.findMachineByUUIDForTest(uuid); }

  // Room for this many small containers. `wear` and `serve` take it away again.
  void equip(uint128_t uuid, uint32_t cores)
  {
    Machine *machine = at(uuid);
    machine->lifetime = MachineLifetime::ondemand;
    machine->hardware.cpu.architecture = prodigyCurrentBuildMachineArchitecture();
    machine->ownedLogicalCores = machine->totalLogicalCores = machine->nLogicalCores_available = cores;
    machine->ownedMemoryMB = machine->totalMemoryMB = machine->memoryMB_available = 8192;
    machine->ownedStorageMB = machine->totalStorageMB = machine->storageMB_available = 4096;
    machine->sharedCPUMillis_available = 0;
    seedPlacementInventory(*machine, 2048, 2048);
  }

  void wear(uint128_t uuid, uint32_t usedPercent, bool MachineDiskWear::*warning = nullptr)
  {
    if (at(uuid) == nullptr) return;
    MachineHardwareProfile hardware = diskWearHardwareForTest();
    hardware.collectedAtMs = 111'222'336;
    MachineDiskWear reading = {};
    reading.usedPercent = usedPercent;
    reading.readAtMs = 1'800'000'000'000;
    if (warning != nullptr) reading.*warning = true;
    prodigySetDiskWear(hardware.disks[0], reading);
    brain.applyMachineHardwareProfile(at(uuid), hardware);
  }

  // Its Neuron, its containers and its Brain have all reported.
  void serve(uint128_t uuid)
  {
    Machine *machine = at(uuid);
    if (machine == nullptr) return;
    machine->neuron.connected = machine->neuron.isFixedFile = true;
    machine->neuron.fslot = nextSlot++;
    machine->neuron.ioGeneration = 1;
    machine->isThisMachine = uuid == self.uuid;
    // Its first report has not read the drives yet.
    MachineHardwareProfile hardware = diskWearHardwareForTest();
    hardware.collectedAtMs = 111'222'336;
    brain.applyMachineHardwareProfile(machine, hardware);
    machine->runtimeReady = true;
    machine->inventoryAcceptedEpoch = brain.masterAuthorityEpoch;
    if (BrainView *peer = machine->brain; peer != nullptr)
    {
      peer->boottimens = 7;
      peer->version = ProdigyBinaryVersion;
      peer->connected = peer->isFixedFile = peer->registrationFresh = true;
      peer->provisioningFreezeCapabilityAcknowledged = true;
      peer->fslot = nextSlot++;
      peer->ioGeneration = peer->transportEpoch = 1;
    }
    brain.promoteMachineToHealthyIfReady(machine);
  }

  void acknowledge(void)
  {
    String serialized = {}, digest = {};
    brain.refreshMasterAuthorityRuntimeStateFromLiveFields();
    if (!brain.serializeCurrentMasterAuthorityTransition(serialized, digest)) return;
    for (BrainView *peer : Vector<BrainView *>(brain.brains.begin(), brain.brains.end()))
    {
      if (!peer->connected || peer->quarantined) continue;
      brain.noteMasterAuthorityTransitionSentToPeer(peer, brain.masterAuthorityRuntimeState, digest);
      ProdigyMasterAuthorityStateTransitionAck ack = {};
      ack.generation = brain.masterAuthorityRuntimeState.generation;
      ack.peerUUID = peer->uuid;
      ack.peerBootNs = peer->boottimens;
      ack.transitionDigest.assign(digest);
      brain.acknowledgeMasterAuthorityTransition(peer, ack);
    }
  }

  void turn(void)
  {
    for (int round = 0; round < 4; ++round)
    {
      acknowledge();
      brain.flushProvisioningAcknowledgements();
      Vector<NeuronView *> closing;
      for (auto& [neuron, retirement] : brain.retiringMachinesByNeuron)
        if (!retirement.ringCloseObserved) closing.push_back(neuron);
      for (NeuronView *neuron : closing) brain.closeHandler(neuron);
      acknowledge();
      brain.reapRetiringMachines();
    }
    keepClosedApart();
  }

  // One look of the master, and everything that follows from it.
  void look(void)
  {
    if (brain.machineReplacementWatch.nextMs != 0) brain.machineReplacementWatch.nextMs = 1;
    brain.driveMachineReplacement();
    turn();
  }

  uint32_t offer(bool isBrain)
  {
    const uint32_t uuid = offeredFrom + ++offered;
    String cloudID = {}, address = {};
    cloudID.snprintf<"i-new-{itoa}"_ctv>(offered);
    address.snprintf<"10.6.1.{itoa}"_ctv>(offered + 100);
    const String schema(std::string_view(isBrain ? "brain-vm" : "worker-vm"));
    iaas.snapshotsToReturn.push_back(makeMachineSnapshot(schema, address, cloudID, uuid));
    iaas.snapshotsToReturn.back()->isBrain = isBrain;
    return uuid;
  }

  ProdigyMachineReplacement record(void)
  {
    ProdigyMachineReplacement found = {};
    (void)prodigyReadMachineReplacement(brain.masterAuthorityRuntimeState, found);
    return found;
  }

  bool idle(void)
  {
    ProdigyMachineReplacement found = {};
    return prodigyReadMachineReplacement(brain.masterAuthorityRuntimeState, found) == Row::none;
  }

  bool member(uint128_t uuid) const
  {
    return std::ranges::any_of(brain.authoritativeTopology.machines, [&](const ClusterMachine& machine) { return machine.uuid == uuid; });
  }

  // The first install attempt of the open order ends.
  bool install(bool succeeds = true)
  {
    ProdigyRemoteBootstrapCoordinator *coordinator = std::exchange(brain.pendingBootstrap, nullptr);
    if (coordinator == nullptr || coordinator->tasks.empty()) return false;
    auto *task = coordinator->tasks[0];
    task->complete(succeeds, succeeds ? String() : "SSH timed out"_ctv, false);
    coordinator->closeHandler(task);
    turn();
    return true;
  }

  // The record as it will read after this time, with no commit of its own.
  void pass(int64_t ms)
  {
    ProdigyMachineReplacement found = record();
    found.startedAtMs -= ms;
    found.stepSinceMs -= ms;
    if (found.notBeforeMs != 0) found.notBeforeMs -= ms;
    (void)prodigyWriteMachineReplacement(brain.masterAuthorityRuntimeState, found, Time::now<TimeResolution::ms>());
    if (auto& since = brain.machineReplacementWatch.servesSinceMs; since != 0) since -= ms;
    if (auto& since = brain.machineReplacementWatch.missedSinceMs; since != 0) since -= ms;
    if (auto& since = brain.machineReplacementWatch.waitsSinceMs; since != 0) since -= ms;
    if (auto& since = brain.machineReplacementWatch.progressMs; since != 0) since -= ms;
    acknowledge();
  }

  // A replacement up to where the new machine has joined and serves.
  uint32_t reach(uint32_t worn, Step step, uint32_t newWear = 1)
  {
    const bool isBrain = at(worn) != nullptr && at(worn)->isBrain;
    wear(worn, 90);
    const uint32_t fresh = offer(isBrain);
    look(); // recorded
    look(); // ordered
    if (step == Step::order) return fresh;
    (void)install();
    look();
    serve(fresh);
    look();
    if (step == Step::check) return fresh;
    wear(fresh, newWear);
    look();
    return fresh;
  }

  // Looks until nothing is left to do, or until it is clear that more is.
  uint32_t finish(uint32_t most = 12)
  {
    uint32_t looks = 0;
    for (; looks < most && !idle(); ++looks) look();
    return looks;
  }

  // The master declares it failed, and nothing of it answers anymore.
  void lose(uint128_t uuid)
  {
    Machine *machine = at(uuid);
    if (BrainView *peer = machine->brain; peer != nullptr) peer->connected = peer->registrationFresh = false;
    machine->neuron.connected = machine->runtimeReady = false;
    machine->state = MachineState::hardwareFailure;
    brain.decommissionMachine(machine);
    turn();
  }

  uint32_t brains(void) const { return clusterTopologyBrainCount(brain.authoritativeTopology); }

  // The maintenance clock looks for Brains that the cluster lacks.
  void restore(void)
  {
    brain.managedBrainRestoreDueMs = 0;
    (void)brain.restoreMissingManagedBrains();
    turn();
  }

  // The provider is asked again to delete what it could not delete before.
  void destroyAgain(void)
  {
    for (auto& [id, retired] : brain.retiredMachineIdentities) retired.nextDestroyAttemptMs = 0;
    turn();
  }

  bool waits(const char *why) const { return textContains(brain.machineReplacementWatch.waits, why); }

  String wornIssue(uint128_t uuid, const char *about = "disk wear")
  {
    Vector<OperatorIssueTracker::Condition> conditions = {};
    brain.collectOperatorIssueConditions(conditions);
    String subject = {};
    subject.snprintf<"{} {}"_ctv>(at(uuid) != nullptr ? at(uuid)->privateAddress : String(), String(std::string_view(about)));
    for (const auto& condition : conditions)
      if (condition.subject.equals(subject)) return condition.detail;
    return {};
  }

  String stuckIssue(void)
  {
    String subject = {}, detail = {}, text = {};
    if (brain.machineReplacementIssue(subject, detail)) text.snprintf<"{}: {}"_ctv>(subject, detail);
    return text;
  }

  uint64_t used(const char *schema)
  {
    uint64_t machines = 0, reserved = 0;
    for (const auto& known : brain.masterAuthorityRuntimeState.machineSchemas)
      if (known.schema.equals(String(std::string_view(schema))))
        return brain.managedMachineSchemaUsage(brain.authoritativeTopology, known, machines, reserved) ? machines : UINT64_MAX;
    return UINT64_MAX;
  }

  bool destroyed(std::initializer_list<const char *> cloudIDs) const
  {
    if (iaas.destroyedCloudIDs.size() != cloudIDs.size()) return false;
    uint32_t index = 0;
    for (const char *cloudID : cloudIDs)
      if (!iaas.destroyedCloudIDs[index++].equals(String(std::string_view(cloudID)))) return false;
    return true;
  }

  bool print(const char *where)
  {
    const auto found = record();
    std::fprintf(stderr, "%s: idle=%d step=%u order=%llu new=%s setbacks=%u why=%s waits=%s machines=%zu brains=%u spins=%u destroyed=%zu retired=%zu master=%d\n", where,
                 int(idle()), unsigned(found.step), (unsigned long long)found.orderID, String(found.newCloudID).c_str(), found.setbacks,
                 String(found.setback).c_str(), String(brain.machineReplacementWatch.waits).c_str(), size_t(brain.authoritativeTopology.machines.size()),
                 brain.nBrains, iaas.spinCalls, size_t(iaas.destroyedCloudIDs.size()), size_t(brain.retiredMachineIdentities.size()), int(brain.weAreMaster));
    return false;
  }
};

// From the first worn drive until the machine is gone. The cluster has all
// that its budget allows, and never rents or loses more than one machine.
static void testWornMachineIsReplaced(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  for (const bool isBrain : {true, false})
  {
    WornMachineFixture f(2);
    const uint32_t worn = isBrain ? f.thirdUUID : f.workerUUID;
    const char *schema = isBrain ? "brain-vm" : "worker-vm";
    const String wornCloudID = f.at(worn)->cloudID;
    const uint64_t budget = f.used(schema);
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };

    f.wear(worn, 89);
    f.look();
    expect(f.idle() && textContains(f.wornIssue(worn), "89% of its rated writes used. Prodigy replaces the machine at 90 percent"),
           "machine_is_not_replaced_before_90_percent");
    f.wear(worn, 90);
    const uint32_t fresh = f.offer(isBrain);
    f.look();
    expect(f.record().wornUUID == worn && f.record().orderID == 0 && f.iaas.spinCalls == 0 && f.record().isBrain == isBrain,
           "replacement_is_recorded_before_anything_is_rented");
    if (isBrain)
    {
      auto replacement = f.record();
      replacement.orderID = 17;
      Vector<CreateMachinesInstruction> order;
      auto& instruction = order.emplace_back();
      instruction.isBrain = true;
      instruction.count = 1;
      instruction.cloud.schema = replacement.schema;
      String failure = {};
      expect(Brain::validateAddMachinesBrainCount(f.brain.authoritativeTopology, replacement, false, 3, failure, order, 0, 17),
             "the_recorded_brain_order_replaces_a_staying_voter");
      failure.clear();
      expect(!Brain::validateAddMachinesBrainCount(f.brain.authoritativeTopology, replacement, false, 3, failure, order, 0, 18) &&
                 textContains(failure, "got 4"),
             "another_order_cannot_spend_the_brain_replacement");
    }
    f.look();
    expect(f.iaas.spinCalls == 1 && f.iaas.spinCounts.front() == 1 && f.record().orderID != 0 && f.record().newCloudID.equals("i-new-1"_ctv) &&
               f.brain.authoritativeTopology.machines.size() == 5,
           "worn_machine_orders_one_machine_like_it");
    expect(f.used(schema) == budget && f.brain.machineReplacementUnderWay() && textContains(f.wornIssue(worn), "Prodigy is replacing the machine: it ordered a new one"),
           "machine_and_its_replacement_count_as_one");
    f.look();
    expect(f.waits("Prodigy is being installed on the new machine") && f.stuckIssue().empty(), "replacement_waits_for_the_install");

    (void)f.install();
    f.look();
    expect(f.record().step == Step::check && f.member(fresh) && f.member(worn) && f.brains() == (isBrain ? 4 : 3) && f.used(schema) == budget,
           "new_machine_joins_beside_the_worn_one");
    f.at(fresh)->leavingUntilMs = 0;
    f.serve(fresh);
    expect(f.at(fresh)->state == MachineState::healthy && f.at(fresh)->leavingUntilMs != 0, "new_machine_is_held_as_soon_as_it_serves");
    f.look();
    expect(f.at(fresh)->state == MachineState::healthy && !prodigyMachineReadyForScheduling(f.at(fresh)) && f.at(fresh)->leavingUntilMs != 0 &&
               prodigyMachineReadyForScheduling(f.at(worn)) && f.waits("have not been read yet"),
           "new_machine_takes_nothing_before_its_drives_were_read");
    f.wear(fresh, 1);
    f.look();
    expect(f.record().step == Step::move && f.at(worn)->leavingUntilMs == 0 && f.iaas.destroyCalls == 0, "new_machine_with_good_drives_stays");
    f.look();
    expect(!f.member(worn) && f.member(fresh) && prodigyMachineReadyForScheduling(f.at(fresh)), "worn_machine_leaves_the_cluster");
    f.finish();
    expect(f.idle() && f.iaas.destroyedCloudIDs.size() == 1 && f.iaas.destroyedCloudIDs[0].equals(wornCloudID) && f.brain.retiredMachineIdentities.empty() &&
               f.brains() == 3 && f.brain.nBrains == 3 && f.used(schema) == budget && !f.brain.machineReplacementUnderWay(),
           "worn_machine_is_given_back_and_the_replacement_ends");
    for (int again = 0; again < 5; ++again)
    {
      f.look();
      f.brain.managedBrainRestoreDueMs = 0;
      (void)f.brain.restoreMissingManagedBrains();
    }
    expect(f.idle() && f.iaas.spinCalls == 1 && f.iaas.destroyCalls == 1 && f.stuckIssue().empty(), "replaced_machine_stays_replaced");
  }
}

// The maintenance clock drives it, and a new machine that has not started yet
// is promised to nobody.
static void testReplacementRunsByItself(TestSuite& suite)
{
  WornMachineFixture f;
  const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
  f.wear(f.workerUUID, 90);
  const uint32_t fresh = f.offer(false);
  (void)f.brain.runBrainMaintenanceTick();
  f.turn();
  expect(f.record().wornUUID == f.workerUUID, "maintenance_starts_the_replacement");
  (void)f.brain.runBrainMaintenanceTick();
  f.turn();
  expect(f.iaas.spinCalls == 0, "replacement_looks_every_few_seconds");
  f.look();
  (void)f.install();
  f.look();
  Machine *machine = f.at(fresh);
  machine->state = MachineState::deploying;
  f.equip(fresh, 8);
  ApplicationDeployment deployment = {};
  deployment.plan = makeDeploymentPlan(62'179, 1);
  deployment.nTargetBase = 2;
  const auto asked = [&] {
    MachineTicket ticket = {};
    f.brain.requestMachines(&ticket, &deployment, ApplicationLifetime::base, 1);
    const bool promised = !machine->claims.empty();
    machine->claims.clear();
    return promised;
  };
  const bool held = !asked();
  f.brain.masterAuthorityRuntimeState.taskExecutions.erase(prodigyMachineReplacementExecutionID);
  expect(held && asked(), "new_machine_is_promised_to_nobody_before_its_drives_were_read");
}

static void testReplacementOrdersThatFail(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  constexpr int64_t hourMs = 60 * 60 * 1000;
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    f.iaas.explicitPurchaseRejection = true;
    f.wear(f.thirdUUID, 95);
    f.look();
    f.look();
    f.look();
    expect(f.iaas.spinCalls == 1 && f.record().step == Step::order && f.record().orderID == 0 && f.record().setbacks == 0 &&
               textContains(f.record().setback, "injected purchase rejection") && f.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty() &&
               !f.brain.machineReplacementUnderWay(),
           "refused_order_is_withdrawn");
    const int64_t pause = f.record().notBeforeMs - Time::now<TimeResolution::ms>();
    expect(pause > hourMs - 60'000 && pause <= hourMs, "refused_order_is_repeated_after_an_hour");
    for (int again = 0; again < 4; ++again) f.look();
    expect(f.iaas.spinCalls == 1 && f.brains() == 3, "refused_order_is_not_repeated_at_once");
    f.iaas.explicitPurchaseRejection = false;
    (void)f.offer(true);
    f.pass(hourMs);
    f.look();
    expect(f.iaas.spinCalls == 2 && f.record().newCloudID.equals("i-new-1"_ctv), "refused_order_is_repeated");
  }
  // Each try ends quickly, and none brings a machine: that is an issue too.
  {
    WornMachineFixture f;
    const auto expect = [&](WornMachineFixture& at, bool ok, const char *name) { suite.expect(ok || at.print(name), name); };
    f.iaas.explicitPurchaseRejection = true;
    f.wear(f.thirdUUID, 95);
    f.look();
    for (int hour = 0; hour < 13; ++hour)
    {
      f.look();
      f.look();
      expect(f, f.iaas.spinCalls == uint32_t(hour + 1) && f.stuckIssue().empty() == (hour < 12), "refused_orders_are_an_issue_after_twelve_hours");
      if (hour < 12) f.pass(hourMs);
    }
    const char *told = "10.6.1.13 replacement: Replacement waits: no new machine yet, Prodigy keeps trying. The last try failed: ";
    expect(f, textContains(f.stuckIssue(), told) && textContains(f.stuckIssue(), "injected purchase rejection"), "refused_orders_say_why");
    WornMachineFixture next(f, f.secondUUID);
    next.look();
    expect(next, textContains(next.stuckIssue(), told), "next_master_knows_that_orders_are_refused");
    next.pass(hourMs);
    (void)next.offer(true);
    next.look();
    expect(next, next.iaas.spinCalls == 1 && next.record().newCloudID.size() > 0 && next.stuckIssue().empty(), "issue_ends_once_a_machine_was_bought");
  }
  // Nobody knows whether the provider took it, so nobody orders another one.
  for (const bool adopt : {false, true})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    f.iaas.explicitPurchaseFailure = true;
    f.wear(f.thirdUUID, 95);
    for (int again = 0; again < 6; ++again) f.look();
    expect(f.iaas.spinCalls == 1 && f.record().orderID != 0 && textContains(f.stuckIssue(), "10.6.1.13 replacement: Replacement waits: it is not known whether order") &&
               f.member(f.thirdUUID),
           "order_with_an_unknown_outcome_waits_for_the_operator");
    f.pass(1000 * hourMs);
    for (int again = 0; again < 3; ++again) f.look();
    expect(f.iaas.spinCalls == 1, "order_with_an_unknown_outcome_is_never_repeated");
    ResolveMachinePurchase resolution = {};
    resolution.clusterUUID = f.brain.brainConfig.clusterUUID;
    resolution.operationID = f.record().orderID;
    resolution.action = adopt ? ResolveMachinePurchase::adopt : ResolveMachinePurchase::release;
    if (adopt)
    {
      resolution.cloudIDs.push_back("i-new-1"_ctv);
      (void)f.offer(true);
      f.iaas.inventorySnapshots = std::move(f.iaas.snapshotsToReturn);
      f.iaas.snapshotsToReturn.clear();
    }
    String failure = {};
    bool resume = false;
    const bool applied = f.brain.applyMachinePurchaseResolution(resolution, failure, resume);
    f.brain.commitMasterAuthorityStateChangeAsync({});
    f.turn();
    if (resume) f.brain.resumePendingAddMachinesOperationAsync(resolution.operationID);
    f.look();
    if (!applied) std::fprintf(stderr, "resolution: %s\n", failure.c_str());
    if (!adopt)
    {
      expect(applied && f.record().orderID == 0 && f.record().notBeforeMs > Time::now<TimeResolution::ms>() &&
                 textContains(f.stuckIssue(), "no new machine yet, Prodigy keeps trying. The last try failed: the order was withdrawn"),
             "released_order_is_repeated_later");
      continue;
    }
    expect(applied && f.record().orderID == resolution.operationID && f.record().newCloudID.equals("i-new-1"_ctv) && f.stuckIssue().empty(),
           "adopted_order_goes_on");
    (void)f.install();
    f.look();
    expect(f.record().step == Step::check && f.iaas.spinCalls == 1 && f.brains() == 4, "adopted_machine_joins");
  }
}

// Another rented machine leaves the cluster while the order is open. The order
// still names it, and only what the provider delivers is the new machine.
static void testReplacementOrderAndALostMachine(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  for (const bool sameType : {true, false})
    for (const bool adopt : {false, true})
    {
      WornMachineFixture f;
      const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
      const uint32_t lost = sameType ? f.secondUUID : f.workerUUID;
      f.wear(f.thirdUUID, 90);
      f.look();
      f.iaas.destroyFailure.assign("busy"_ctv);
      const uint32_t fresh = f.offer(true);
      if (adopt) f.iaas.explicitPurchaseFailure = true;
      else f.iaas.suspendSpinForResult = true;
      f.look();
      const uint64_t orderID = f.record().orderID;
      expect(orderID != 0 && f.record().newCloudID.empty() && f.iaas.spinCalls == 1, "machine_is_lost_while_the_order_is_open");
      f.lose(lost);
      f.look();
      expect(f.record().newCloudID.empty() && f.record().step == Step::order, "lost_machine_is_not_taken_for_the_new_one");
      if (adopt)
      {
        ResolveMachinePurchase resolution = {};
        resolution.clusterUUID = f.brain.brainConfig.clusterUUID;
        resolution.operationID = orderID;
        resolution.action = ResolveMachinePurchase::adopt;
        resolution.cloudIDs.push_back("i-new-1"_ctv);
        f.iaas.inventorySnapshots = std::move(f.iaas.snapshotsToReturn);
        f.iaas.snapshotsToReturn.clear();
        String failure = {};
        bool resume = false;
        if (!f.brain.applyMachinePurchaseResolution(resolution, failure, resume)) std::fprintf(stderr, "resolution: %s\n", failure.c_str());
        f.brain.commitMasterAuthorityStateChangeAsync({});
        f.turn();
        if (resume) f.brain.resumePendingAddMachinesOperationAsync(orderID);
      }
      else
      {
        f.iaas.suspendSpinForResult = false;
        if (f.iaas.suspendedSpinStack != nullptr) f.iaas.suspendedSpinStack->co_consume();
      }
      f.turn();
      f.look();
      expect(f.record().newCloudID.equals("i-new-1"_ctv) && f.stuckIssue().empty(), "delivered_machine_is_the_new_one");
      (void)f.install();
      f.look();
      expect(f.record().step == Step::check && f.record().newCloudID.equals("i-new-1"_ctv) && f.member(fresh) && f.member(f.thirdUUID) && f.iaas.spinCalls == 1,
             "delivered_machine_joins_after_another_was_lost");
    }
  // The new machine is given back all the same when Prodigy can't be installed
  // on it, whichever machine the cluster lost meanwhile.
  for (const uint32_t lost : {WornMachineFixture::secondUUID, WornMachineFixture::workerUUID, WornMachineFixture::thirdUUID})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    (void)f.reach(f.thirdUUID, Step::order);
    f.iaas.destroyFailure.assign("busy"_ctv);
    f.lose(lost);
    (void)f.install(false);
    f.look();
    f.pass(6 * 60 * 60 * 1000);
    f.look();
    expect(f.record().step == Step::giveBack && f.record().orderID == 0 && f.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
           "new_machine_is_given_up_after_another_was_lost");
    f.iaas.destroyFailure.clear();
    f.destroyAgain();
    for (int again = 0; again < 4; ++again) f.look();
    expect(f.iaas.destroyedCloudIDs.size() == 2 && f.brain.retiredMachineIdentities.empty() && !f.member(lost) &&
               (lost == f.thirdUUID ? f.idle() : f.record().step == Step::order && f.record().setbacks == 1),
           "new_machine_is_given_back_after_another_was_lost");
  }
}

static void testReplacementThatIsNoUse(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  constexpr int64_t hourMs = 60 * 60 * 1000, dayMs = 24 * hourMs;
  for (const bool isBrain : {true, false})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    const uint32_t worn = isBrain ? f.thirdUUID : f.workerUUID;
    uint32_t fresh = f.reach(worn, Step::giveBack, 80);
    expect(f.record().step == Step::giveBack && textContains(f.record().setback, "its drive sda has 80% of its rated writes used") &&
               textContains(f.wornIssue(fresh), "Prodigy gives this new machine back and rents another"),
           "new_machine_with_worn_drives_is_not_kept");
    for (int again = 0; again < 5; ++again) f.look();
    const int64_t pause = f.record().notBeforeMs - Time::now<TimeResolution::ms>();
    expect(f.destroyed({"i-new-1"}) && !f.member(fresh) && f.member(worn) && f.at(worn)->leavingUntilMs == 0 && f.record().step == Step::order &&
               f.record().setbacks == 1 && f.record().newCloudID.empty() && pause > dayMs - 60'000 && pause <= dayMs && f.brains() == 3,
           "new_machine_with_worn_drives_is_given_back");
    expect(f.iaas.spinCalls == 1 && !f.brain.machineReplacementUnderWay(), "another_machine_is_not_rented_at_once");
    f.pass(dayMs);
    fresh = f.offer(isBrain);
    f.look();
    (void)f.install();
    f.look();
    f.serve(fresh);
    f.wear(fresh, 3);
    f.finish();
    expect(f.idle() && f.iaas.spinCalls == 2 && f.member(fresh) && !f.member(worn) && f.destroyed({"i-new-1", isBrain ? "i-3" : "i-4"}),
           "another_machine_is_rented_a_day_later");
  }
  // Each further one takes twice as long, up to eight days.
  {
    WornMachineFixture f;
    f.wear(f.thirdUUID, 90);
    f.look();
    String pauses = {};
    for (int attempt = 0; attempt < 5; ++attempt)
    {
      const uint32_t fresh = f.offer(true);
      f.look();
      (void)f.install();
      f.look();
      f.serve(fresh);
      f.wear(fresh, 85);
      for (int again = 0; again < 5; ++again) f.look();
      const int64_t pause = f.record().notBeforeMs - Time::now<TimeResolution::ms>();
      pauses.snprintf_add<"{itoa} "_ctv>(uint64_t((pause + hourMs) / dayMs));
      suite.expect(textContains(f.stuckIssue(), "The last try failed: its drive sda has 85%") == (attempt > 0) || f.print("bad"), "bad_machines_are_an_issue");
      f.pass(8 * dayMs);
    }
    suite.expect(pauses.equals("1 2 4 8 8 "_ctv) || f.print(pauses.c_str()), "bad_machines_are_not_rented_one_after_the_other");
  }
  // Its drives are hardly worn, and warn all the same.
  for (const auto warning : {&MachineDiskWear::spareLow, &MachineDiskWear::unreliable, &MachineDiskWear::readOnly})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    const uint32_t fresh = f.reach(f.thirdUUID, Step::check);
    f.wear(fresh, 10, warning);
    f.look();
    expect(f.record().step == Step::giveBack && textContains(f.record().setback, "its drive sda has 10% of its rated writes used, the drive "),
           "new_machine_with_failing_drives_is_not_kept");
    f.finish(5);
    expect(f.destroyed({"i-new-1"}) && f.record().setbacks == 1 && f.member(f.thirdUUID), "new_machine_with_failing_drives_is_given_back");
  }
  // It can't store anything. It is retired like any other, and until then
  // nothing goes there.
  for (const Step when : {Step::check, Step::move})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    const uint32_t fresh = f.reach(f.thirdUUID, when);
    f.wear(fresh, 1);
    f.at(f.thirdUUID)->leavingUntilMs = 0;
    f.at(fresh)->hardwareFailureReport.assign("container storage failed: Input/output error"_ctv);
    f.look();
    expect(f.record().step == when && f.waits("the new machine reported failed hardware") && f.at(f.thirdUUID)->leavingUntilMs == 0,
           "nothing_moves_to_a_new_machine_with_failed_storage");
    f.lose(fresh);
    for (int again = 0; again < 3; ++again) f.look();
    expect(f.record().step == Step::order && f.record().setbacks == 1 && f.member(f.thirdUUID) && f.destroyed({"i-new-1"}),
           "new_machine_with_failed_storage_is_replaced");
  }
  // The install could not add one of its disks.
  for (const bool enough : {true, false})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    const uint32_t fresh = f.reach(f.thirdUUID, Step::check);
    f.wear(fresh, 1);
    f.equip(fresh, 4);
    // What a former member left on the worn machine takes room only there.
    f.at(f.thirdUUID)->statefulCopyStorageMB.push_back(512);
    f.at(f.thirdUUID)->storageReserved.dataMB = f.at(fresh)->storageCapacity.dataMB + 512 + (enough ? 0 : 1);
    f.look();
    expect(f.at(fresh)->storageCapacity.dataMB > 0 && f.record().step == (enough ? Step::move : Step::giveBack) &&
               textContains(f.record().setback, "too little storage") == !enough,
           "new_machine_with_too_little_storage_is_not_kept");
    f.at(f.thirdUUID)->storageReserved.dataMB = 0;
    f.finish(5);
    expect(f.member(fresh) == enough && f.member(f.thirdUUID) == !enough, "new_machine_with_too_little_storage_is_given_back");
  }
  // Prodigy can't be installed on it.
  for (const bool writes : {true, false})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    (void)f.reach(f.thirdUUID, Step::order);
    (void)f.install(false);
    f.look();
    expect(f.waits("Prodigy could not be installed on the new machine yet: ") && f.record().orderID != 0 && f.stuckIssue().empty(), "failed_install_is_tried_again");
    f.pass(6 * hourMs);
    f.brain.persistSucceeds = writes;
    if (!writes)
    {
      f.brain.machineReplacementWatch.nextMs = 1;
      f.brain.driveMachineReplacement();
      expect(f.record().step == Step::order && f.record().orderID != 0 && f.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.size() == 1 &&
                 f.brain.retiredMachineIdentities.empty(),
             "machine_that_cannot_be_recorded_as_given_up_keeps_its_order");
      f.brain.persistSucceeds = true;
      f.brain.commitMasterAuthorityStateChangeAsync({});
      f.turn();
    }
    f.look();
    expect(f.record().step == Step::giveBack && f.record().orderID == 0 && f.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty() &&
               f.brain.stoppedMachines.size() == 1 && textContains(f.record().setback, "Prodigy could not be installed on it"),
           "machine_that_cannot_be_installed_is_given_up");
    for (int again = 0; again < 4; ++again) f.look();
    expect(f.destroyed({"i-new-1"}) && f.record().step == Step::order && f.record().setbacks == 1 && f.brains() == 3 && f.member(f.thirdUUID) &&
               f.brain.retiredMachineIdentities.empty(),
           "machine_that_cannot_be_installed_is_given_back");
  }
  // It joined and never served.
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    (void)f.reach(f.workerUUID, Step::order);
    (void)f.install();
    f.look();
    f.look();
    expect(f.record().step == Step::check && f.waits("not in service yet"), "new_machine_may_take_its_time");
    // No Brain could reach it for a day, and the cluster has a master again.
    f.pass(24 * hourMs);
    f.brain.machineReplacementWatch = {};
    f.look();
    expect(f.record().step == Step::check, "new_machine_gets_time_from_a_new_master");
    // The only Brain of a cluster hears nobody, so it can be cut off itself.
    const uint32_t brains = std::exchange(f.brain.nBrains, 1);
    f.pass(24 * hourMs);
    f.look();
    expect(f.brain.loneBrainMayBeCutOff() && f.record().step == Step::check, "new_machine_is_not_missed_by_a_brain_that_is_cut_off");
    f.brain.nBrains = brains;
    f.pass(hourMs - 60 * 1000);
    f.look();
    expect(f.record().step == Step::check, "new_machine_gets_time_after_the_network_returned");
    f.pass(60 * 1000);
    for (int again = 0; again < 6; ++again) f.look();
    expect(f.destroyed({"i-new-1"}) && f.record().setbacks == 1 && f.member(f.workerUUID), "new_machine_that_never_serves_is_given_back");
  }
  // Its drives do not say how worn they are. No other machine's would.
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    const uint32_t fresh = f.reach(f.thirdUUID, Step::check);
    f.look();
    expect(f.record().step == Step::check, "new_machine_waits_for_its_drives");
    f.pass(10 * 60 * 1000);
    f.finish();
    expect(f.idle() && f.member(fresh) && !f.member(f.thirdUUID), "new_machine_whose_drives_say_nothing_stays");
  }
}

// Another Brain takes over at every point. It goes on, and never rents a
// second machine for the same purpose.
static void testReplacementOutlivesItsMaster(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  const auto expect = [&](WornMachineFixture& f, bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
  const auto ends = [&](WornMachineFixture& next, uint32_t worn, uint32_t fresh, uint32_t spins, const char *name) {
    next.finish();
    expect(next, next.idle() && next.iaas.spinCalls == spins && next.member(fresh) && !next.member(worn) && next.iaas.destroyCalls == 1 &&
                     next.brains() == 3 && next.brain.nBrains == 3 && next.brain.retiredMachineIdentities.empty() && next.brain.weAreMaster, name);
  };
  // The first master is on the worn machine, or on another one.
  for (const bool ownMachine : {false, true})
  {
    WornMachineFixture f;
    const uint32_t worn = ownMachine ? f.masterUUID : f.thirdUUID;
    f.wear(worn, 90);
    f.look();
    expect(f, f.record().wornUUID == worn && f.iaas.spinCalls == 0, "master_records_the_replacement_first");
    if (ownMachine)
    {
      f.at(f.secondUUID)->brain->wBuffer.clear();
      f.look();
      uint128_t designated = 0;
      BrainView *target = f.at(f.secondUUID)->brain;
      expect(f, !f.brain.weAreMaster && f.iaas.spinCalls == 0 && target->isMasterBrain && extractQueuedRelinquishTarget(*target, designated) &&
                    designated == f.secondUUID,
             "master_on_the_worn_machine_hands_its_role_over_before_it_orders");
      f.look();
      expect(f, f.iaas.spinCalls == 0 && f.brain.machineReplacementWatch.epoch == 0, "former_master_replaces_nothing");
    }
    WornMachineFixture next(f, f.secondUUID);
    const uint32_t fresh = next.offer(true);
    next.look();
    expect(next, next.iaas.spinCalls == 1 && next.record().newCloudID.equals("i-new-1"_ctv), "next_master_orders_what_was_only_recorded");
    (void)next.install();
    next.look();
    next.serve(fresh);
    next.wear(fresh, 1);
    ends(next, worn, fresh, 1, "next_master_finishes_what_was_only_recorded");
  }
  // The order was recorded, and whether it was sent is known.
  for (const bool sent : {false, true})
  {
    WornMachineFixture f;
    f.wear(f.thirdUUID, 90);
    f.look();
    f.iaas.suspendSpinForResult = true;
    f.brain.machineReplacementWatch.nextMs = 1;
    f.brain.driveMachineReplacement();
    if (sent) f.turn();
    const uint64_t orderID = f.record().orderID;
    expect(f, orderID != 0 && f.iaas.spinCalls == uint32_t(sent), "master_is_lost_with_an_open_order");
    WornMachineFixture next(f, f.secondUUID);
    next.brain.resumePendingAddMachinesOperations();
    for (int again = 0; again < 4; ++again) next.look();
    if (sent)
      expect(next, next.iaas.spinCalls == 0 && next.record().orderID == orderID && textContains(next.stuckIssue(), "it is not known whether order") &&
                       next.member(f.thirdUUID),
             "next_master_never_repeats_an_order_that_was_sent");
    else
    {
      expect(next, next.iaas.spinCalls == 0 && next.record().orderID == 0 && next.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty() &&
                       next.record().notBeforeMs != 0 && next.stuckIssue().empty(),
             "next_master_withdraws_an_order_that_was_not_sent");
      next.pass(60 * 60 * 1000);
      const uint32_t fresh = next.offer(true);
      next.look();
      (void)next.install();
      next.look();
      next.serve(fresh);
      next.wear(fresh, 1);
      ends(next, f.thirdUUID, fresh, 1, "next_master_orders_again");
    }
    f.iaas.finishSuspendedSpinFailure();
  }
  // While Prodigy is installed on the new machine.
  {
    WornMachineFixture f;
    const uint32_t fresh = f.reach(f.thirdUUID, Step::order);
    WornMachineFixture next(f, f.secondUUID);
    next.brain.resumePendingAddMachinesOperations();
    next.turn();
    next.look();
    expect(next, next.record().newCloudID.equals("i-new-1"_ctv) && next.waits("Prodigy is being installed"), "next_master_installs_the_machine_that_was_bought");
    (void)next.install();
    next.look();
    next.serve(fresh);
    next.wear(fresh, 1);
    ends(next, f.thirdUUID, fresh, 0, "next_master_keeps_the_machine_that_was_bought");
  }
  // The new machine serves, and its drives were not judged yet.
  {
    WornMachineFixture f;
    const uint32_t fresh = f.reach(f.thirdUUID, Step::check);
    WornMachineFixture next(f, f.secondUUID);
    expect(next, next.brain.machineHeldForReplacement(next.at(fresh)) && next.record().step == Step::check && !prodigyMachineReadyForScheduling(next.at(fresh)),
           "next_master_holds_the_new_machine_free");
    next.wear(fresh, 1);
    ends(next, f.thirdUUID, fresh, 0, "next_master_judges_the_new_machine");
  }
  // It was found worn.
  {
    WornMachineFixture f;
    const uint32_t fresh = f.reach(f.thirdUUID, Step::giveBack, 99);
    WornMachineFixture next(f, f.secondUUID);
    for (int again = 0; again < 5; ++again) next.look();
    expect(next, next.destroyed({"i-new-1"}) && next.record().step == Step::order && next.record().setbacks == 1 && !next.member(fresh) && next.member(f.thirdUUID),
           "next_master_gives_the_new_machine_back");
  }
  // The worn machine is being emptied, or is already being removed.
  for (const bool leaving : {false, true})
  {
    WornMachineFixture f;
    const uint32_t fresh = f.reach(f.thirdUUID, Step::move);
    if (leaving)
    {
      f.brain.machineReplacementWatch.nextMs = 1;
      f.brain.driveMachineReplacement();
      f.acknowledge();
      expect(f, f.brain.retiredMachineIdentities.size() == 1 && f.iaas.destroyCalls == 0, "master_is_lost_while_the_worn_machine_leaves");
    }
    WornMachineFixture next(f, f.secondUUID);
    ends(next, f.thirdUUID, fresh, 0, "next_master_gives_the_worn_machine_back");
  }
}

// A control connection to a worn worker timed out before its order was
// sent. A lone Brain cannot tell which side lost connectivity.
static void testSilentWornWorker(TestSuite& suite)
{
  for (const uint32_t brains : {1u, 3u})
  {
    WornMachineFixture f(1, brains);
    if (brains == 1)
    {
      f.wear(f.masterUUID, 95);
      f.look();
      suite.expect(f.idle() && textContains(f.wornIssue(f.masterUUID), "too few Brains"), "a_lone_brain_cannot_replace_itself");
    }
    f.wear(f.workerUUID, 90);
    f.look();
    suite.require(f.record().wornUUID == f.workerUUID, "worn_worker_is_selected_before_it_goes_silent");
    Machine *worker = f.at(f.workerUUID);
    worker->sshRestartAttempts = 2; // Leave escalation to the watchdog.
    NeuronView& neuron = worker->neuron;
    neuron.machine = worker;
    f.brain.neurons.insert(&neuron);
    neuron.connected = neuron.isFixedFile = false;
    neuron.fd = neuron.fslot = -1;
    neuron.nConnectionAttempts = 0;
    neuron.nAttemptsBudget = 1;
    neuron.attemptDeadlineMs = 0;
    f.brain.connectHandler(&neuron, -ETIME);
    f.brain.cancelNeuronReconnectWaiter(&neuron, "test");
    if (brains == 1)
      suite.expect(worker->state == MachineState::healthy && !worker->softWatchdog, "a_cut_off_master_keeps_the_worn_worker");
    else
      suite.expect(worker->state == MachineState::unresponsive && worker->softWatchdog, "a_silent_worn_worker_still_gets_remediation");
    f.look();
    suite.expect(f.waits("is not in service") && f.iaas.spinCalls == 0 && f.iaas.destroyCalls == 0,
                 "the_replacement_order_waits_for_the_silent_worker");
    f.brain.cancelMachineSoftWatchdog(worker);
  }
}

// Machines fail while one is being replaced.
static void testReplacementBesideFailures(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  // The worn one. The cluster ends up with one new machine, whoever rents it.
  for (const Step when : {Step::order, Step::check, Step::move})
    for (const bool ordered : {false, true})
    {
      if (when != Step::order && !ordered) continue;
      WornMachineFixture f;
      const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
      uint32_t fresh = 0;
      if (ordered) fresh = f.reach(f.thirdUUID, when);
      else
      {
        f.wear(f.thirdUUID, 90);
        f.look();
        fresh = f.offer(true);
      }
      // The provider takes its time to delete it.
      if (ordered && when == Step::order) f.iaas.destroyFailure.assign("busy"_ctv);
      f.lose(f.thirdUUID);
      f.look();
      if (when == Step::order)
      {
        expect(f.iaas.spinCalls == 1, "lost_worn_machine_is_replaced_once");
        (void)f.install();
        f.look();
        f.serve(fresh);
        f.look();
        f.iaas.destroyFailure.clear();
        f.destroyAgain();
      }
      f.finish();
      for (int again = 0; again < 3; ++again)
      {
        f.brain.managedBrainRestoreDueMs = 0;
        (void)f.brain.restoreMissingManagedBrains();
        f.look();
      }
      expect(f.idle() && f.iaas.spinCalls == 1 && f.brains() == 3 && f.member(fresh) && f.destroyed({"i-3"}) && prodigyMachineReadyForScheduling(f.at(fresh)) &&
                 f.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
             "machine_that_fails_before_it_is_replaced_leaves_nothing_behind");
    }
  // The new one.
  for (const Step when : {Step::check, Step::move})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    const uint32_t fresh = f.reach(f.thirdUUID, when);
    expect(f.record().step == when, "new_machine_is_about_to_fail");
    f.lose(fresh);
    for (int again = 0; again < 4; ++again) f.look();
    expect(f.record().step == Step::order && f.record().setbacks == 1 && f.record().notBeforeMs > Time::now<TimeResolution::ms>() && f.member(f.thirdUUID) &&
               f.at(f.thirdUUID)->leavingUntilMs == 0 && f.brains() == 3 && f.iaas.spinCalls == 1 && f.destroyed({"i-new-1"}),
           "worn_machine_stays_when_the_new_one_fails");
  }
  // Another Brain. It is replaced like any other, and the worn one and its
  // successor stay a pair. The provider takes its time to delete it.
  for (const Step when : {Step::order, Step::check, Step::giveBack, Step::move})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    const uint32_t fresh = f.reach(f.thirdUUID, when, when == Step::giveBack ? 99 : 1);
    const uint32_t other = f.offer(true);
    expect(f.record().step == when, "brain_is_lost_during_a_replacement");
    f.iaas.destroyFailure.assign("busy"_ctv);
    f.lose(f.secondUUID);
    f.restore();
    f.look();
    expect(f.iaas.spinCalls == 1 && f.used("brain-vm") == 3 && f.member(f.thirdUUID) && f.at(f.thirdUUID)->state == MachineState::healthy,
           "lost_brain_holds_its_place_until_it_is_deleted");
    // A change of the machine types buys nothing for it before that either.
    if (when != Step::order)
    {
      AddMachines request = {};
      Brain::ManagedAddMachinesWork work = {};
      String failure = {};
      expect(f.brain.buildManagedMachineSchemaRequest(f.brain.authoritativeTopology, request, work, &failure, nullptr, true) && work.createdMachines.empty(),
             "machine_types_can_change_while_a_lost_brain_is_deleted");
      expect(!f.brain.buildManagedMachineSchemaRequest(f.brain.authoritativeTopology, request, work, &failure), "an_order_waits_until_a_lost_brain_is_deleted");
      // Unless the budget has room for both of them.
      ProdigyManagedMachineSchema& schema =
          *std::find_if(f.brain.masterAuthorityRuntimeState.machineSchemas.begin(), f.brain.masterAuthorityRuntimeState.machineSchemas.end(),
                        [](const ProdigyManagedMachineSchema& entry) { return entry.schema.equal("brain-vm"_ctv); });
      ++schema.budget;
      expect(f.brain.buildManagedMachineSchemaRequest(f.brain.authoritativeTopology, request, work, &failure, nullptr, true) && work.createdMachines.size() == 1 &&
                 work.createdMachines[0].count == 1 && work.createdMachines[0].isBrain,
             "more_budget_replaces_a_lost_brain_before_it_is_deleted");
      // The budget for one of two missing ones buys neither yet.
      ++f.brain.brainConfig.requiredBrainCount;
      expect(f.brain.buildManagedMachineSchemaRequest(f.brain.authoritativeTopology, request, work, &failure, nullptr, true) && work.createdMachines.empty(),
             "missing_brains_are_bought_together");
      --f.brain.brainConfig.requiredBrainCount;
      --schema.budget;
    }
    if (when == Step::order)
    {
      (void)f.install();
      f.look();
      f.serve(fresh);
    }
    if (when == Step::order || when == Step::check) f.wear(fresh, 1);
    f.iaas.destroyFailure.clear();
    f.destroyAgain();
    f.restore();
    expect(f.iaas.spinCalls == 2 && f.used("brain-vm") == 3 && f.brain.machineReplacementUnderWay(), "lost_brain_gets_a_successor_during_a_replacement");
    for (int again = 0; again < 2; ++again) f.look();
    expect(f.member(f.thirdUUID) && f.member(fresh), "worn_brain_stays_while_the_cluster_needs_it");
    (void)f.install();
    f.serve(other);
    f.wear(other, 1);
    if (when == Step::giveBack)
    {
      for (int again = 0; again < 4; ++again) f.look();
      expect(f.record().step == Step::order && f.record().setbacks == 1 && f.member(f.thirdUUID) && f.member(other) && !f.member(fresh) && f.brains() == 3 &&
                 f.destroyed({"i-2", "i-new-1"}) && f.used("brain-vm") == 3,
             "new_brain_that_is_no_use_is_given_back_after_another_was_lost");
      continue;
    }
    f.finish();
    f.restore();
    expect(f.idle() && f.iaas.spinCalls == 2 && f.member(fresh) && f.member(other) && !f.member(f.thirdUUID) && f.brains() == 3 && f.brain.nBrains == 3 &&
               f.destroyed({"i-2", "i-3"}) && f.used("brain-vm") == 3,
           "replacement_goes_on_after_another_brain_was_lost");
  }
  // The worn one or the new one is lost as well, during that order.
  for (const bool worn : {true, false})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    const uint32_t fresh = f.reach(f.thirdUUID, Step::move), other = f.offer(true);
    f.iaas.suspendSpinForResult = true;
    f.lose(f.secondUUID);
    f.restore();
    f.turn();
    expect(f.iaas.suspendedSpinStack != nullptr && f.brains() == 3 && f.brain.machineReplacementUnderWay(), "brain_is_ordered_during_a_replacement");
    f.iaas.destroyFailure.assign("busy"_ctv);
    f.lose(worn ? f.thirdUUID : fresh);
    for (int again = 0; again < 2; ++again) f.look();
    // The replacement ends once the provider has deleted that machine. An open
    // order can't tell that here, where no transport credentials are issued.
    ProdigyMachineReplacement ended = f.record();
    ended.step = Step::order;
    ended.newCloudID.clear();
    if (worn) f.brain.masterAuthorityRuntimeState.taskExecutions.erase(prodigyMachineReplacementExecutionID);
    else (void)prodigyWriteMachineReplacement(f.brain.masterAuthorityRuntimeState, ended, Time::now<TimeResolution::ms>());
    expect(f.iaas.suspendedSpinStack != nullptr && (worn ? f.idle() : f.record().newCloudID.empty()), "replacement_ends_during_the_order_of_another_brain");
    f.iaas.suspendSpinForResult = false;
    if (f.iaas.suspendedSpinStack != nullptr) f.iaas.suspendedSpinStack->co_consume();
    f.turn();
    (void)f.install();
    f.serve(other);
    f.wear(other, 1);
    f.iaas.destroyFailure.clear();
    f.destroyAgain();
    f.restore();
    expect(f.iaas.spinCalls == 2 && f.member(other) && f.member(worn ? fresh : f.thirdUUID) && f.brains() == 3 && f.used("brain-vm") == 3 &&
               f.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.empty(),
           "order_of_a_brain_outlives_the_replacement_beside_it");
  }
}

// Whatever else happens in the cluster comes first.
static void testReplacementWaitsForTheCluster(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  using Fixture = WornMachineFixture;
  struct Hold { const char *name, *why; std::function<void(Fixture&, bool)> apply; };
  const Hold holds[] = {
      {"replacement_waits_for_a_freeze", "stopped all orders", [](Fixture& f, bool held) {
         auto& freeze = f.brain.masterAuthorityRuntimeState.provisioningFreeze;
         freeze = {};
         if (held) freeze = {5, 1};
         f.acknowledge();
       }},
      {"replacement_waits_for_a_prodigy_update", "a Prodigy update is running", [](Fixture& f, bool held) {
         f.brain.updateSelfState = held ? Brain::UpdateSelfState::waitingForFollowerReboots : Brain::UpdateSelfState::idle;
       }},
      {"replacement_waits_for_an_os_update", "updates its operating system", [](Fixture& f, bool held) {
         f.at(f.workerUUID)->state = held ? MachineState::updatingOS : MachineState::healthy;
       }},
      {"replacement_waits_for_an_order", "another change of the cluster's machines", [](Fixture& f, bool held) {
         auto& pending = f.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations;
         std::erase_if(pending, [](const auto& operation) { return operation.operationID == 900; });
         if (held)
         {
           ProdigyPendingAddMachinesOperation operation = {};
           operation.operationID = 900;
           operation.lastFailure.assign("unresolved purchase"_ctv);
           pending.push_back(operation);
         }
         f.acknowledge();
       }},
      {"replacement_waits_for_every_machine", "machine 10.6.1.14 is not in service", [](Fixture& f, bool held) { f.at(f.workerUUID)->runtimeReady = !held; }},
      {"replacement_waits_for_every_report", "machine 10.6.1.14 is not in service", [](Fixture& f, bool held) {
         f.at(f.workerUUID)->inventoryAcceptedEpoch = held ? 0 : f.brain.masterAuthorityEpoch;
       }},
      {"replacement_waits_for_every_brain", "the Brain on machine 10.6.1.12 is not connected", [](Fixture& f, bool held) {
         f.at(f.secondUUID)->brain->registrationFresh = !held;
       }},
      {"replacement_waits_for_the_operators_removal", "machine 10.6.1.14 is about to leave", [](Fixture& f, bool held) {
         f.at(f.workerUUID)->leavingUntilMs = held ? Time::msSinceBoot() + 60'000 : 0;
       }},
      {"replacement_waits_for_a_machine_with_failed_storage", "machine 10.6.1.14 reported failed hardware", [](Fixture& f, bool held) {
         String& report = f.at(f.workerUUID)->hardwareFailureReport;
         report.clear();
         if (held) report.assign("container storage failed: Input/output error"_ctv);
       }},
      {"replacement_waits_for_the_recovery", "still recovers from a change of its master", [](Fixture& f, bool held) { f.brain.recoveringPersistedNeuronInventory = held; }},
  };
  for (const Hold& hold : holds)
  {
    // Before anything is recorded, before the order, and before the worn
    // machine is given back.
    {
      WornMachineFixture f;
      const auto expect = [&](bool ok) { suite.expect(ok || f.print(hold.name), hold.name); };
      f.wear(f.thirdUUID, 90);
      hold.apply(f, true);
      f.look();
      expect(f.idle() && f.waits(hold.why) && f.stuckIssue().empty());
      f.pass(0);
      f.brain.machineReplacementWatch.waitsSinceMs -= 12 * 60 * 60 * 1000;
      expect(textContains(f.stuckIssue(), "10.6.1.13 replacement: Replacement waits: ") && textContains(f.stuckIssue(), hold.why));
      hold.apply(f, false);
      f.look();
      expect(!f.idle() && f.stuckIssue().empty() && f.iaas.spinCalls == 0);
      hold.apply(f, true);
      f.look();
      expect(f.waits(hold.why) && f.iaas.spinCalls == 0 && f.record().orderID == 0);
      hold.apply(f, false);
      (void)f.offer(true);
      f.look();
      expect(f.iaas.spinCalls == 1);
    }
    {
      WornMachineFixture f;
      const auto expect = [&](bool ok) { suite.expect(ok || f.print(hold.name), hold.name); };
      const uint32_t fresh = f.reach(f.thirdUUID, Step::move);
      hold.apply(f, true);
      for (int again = 0; again < 3; ++again) f.look();
      expect(f.record().step == Step::move && f.waits(hold.why) && f.member(f.thirdUUID) && f.iaas.destroyCalls == 0);
      hold.apply(f, false);
      f.finish();
      expect(f.idle() && f.member(fresh) && f.destroyed({"i-3"}));
    }
  }
  // No machine updates its system while the cluster has an open replacement.
  {
    WornMachineFixture f;
    (void)f.reach(f.thirdUUID, Step::check);
    f.brain.brainConfig.osUpdatesEnabled = true;
    f.brain.brainConfig.osUpdatePolicies.push_back(makeOSUpdatePolicy("ubuntu"_ctv, "24.04"_ctv, "true"_ctv, true));
    f.brain.brainConfig.maxOSDrains = 1;
    for (Machine *machine : f.brain.machines) machine->osID.assign("ubuntu"_ctv), machine->osVersionID.assign("24.04"_ctv);
    f.at(f.workerUUID)->osVersionID.assign("22.04"_ctv);
    const bool held = !f.brain.runMachineUpdateCadenceTick() && f.at(f.workerUUID)->state == MachineState::healthy;
    f.brain.masterAuthorityRuntimeState.taskExecutions.erase(prodigyMachineReplacementExecutionID);
    const bool goesOn = f.brain.runMachineUpdateCadenceTick() && f.at(f.workerUUID)->state == MachineState::updatingOS;
    suite.expect((held && goesOn) || f.print("os"), "no_os_update_starts_during_a_replacement");
  }
}

// What the worn machine runs moves to the new one, which keeps room for it.
// Anything else gets only what is left beside that.
static void testReplacementKeepsRoom(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  WornMachineFixture f;
  const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
  const uint32_t fresh = f.reach(f.workerUUID, Step::check);
  Machine *worn = f.at(f.workerUUID), *target = f.at(fresh);
  f.wear(fresh, 1);
  for (const uint32_t uuid : {f.masterUUID, f.secondUUID, f.thirdUUID, f.workerUUID}) f.equip(uuid, 0);
  // Just enough for all that the worn one runs. Its task never moves.
  f.equip(fresh, 4);

  ApplicationDeployment app = {}, other = {}, task = {};
  app.plan = makeDeploymentPlan(62'180, 1);
  other.plan = makeDeploymentPlan(62'181, 1);
  task.plan = makeDeploymentPlan(62'182, 1);
  task.plan.config.type = ApplicationType::task;
  for (ApplicationDeployment *deployment : {&app, &other, &task})
  {
    deployment->plan.config.architecture = prodigyCurrentBuildMachineArchitecture();
    deployment->plan.stateless.maxPerRackRatio = deployment->plan.stateless.maxPerMachineRatio = 1.0f;
    deployment->plan.canaryCount = 0;
    deployment->state = DeploymentState::running;
    f.brain.deployments.insert_or_assign(deployment->plan.config.deploymentID(), deployment);
    f.brain.deploymentsByApp.insert_or_assign(deployment->plan.config.applicationID, deployment);
  }
  app.plan.stateless.nBase = app.nTargetBase = app.nDeployedBase = app.nHealthyBase = 3;
  std::vector<std::unique_ptr<ContainerView>> before;
  for (uint32_t index = 0; index < 3; ++index)
  {
    ContainerView *container = before.emplace_back(std::make_unique<ContainerView>()).get();
    container->uuid = 0x618000 + index;
    container->deploymentID = app.plan.config.deploymentID();
    container->applicationID = app.plan.config.applicationID;
    container->machine = worn;
    container->lifetime = ApplicationLifetime::base;
    container->state = ContainerState::healthy;
    container->runtimeReady = true;
    app.containers.insert(container);
    app.countPerMachine[worn] += 1;
    app.countPerRack[worn->rack] += 1;
    worn->upsertContainerIndexEntry(container->deploymentID, container);
    f.brain.containers.insert_or_assign(container->uuid, container);
  }
  // It runs once and never moves.
  ContainerView attempt = {};
  attempt.uuid = 0x618010;
  attempt.deploymentID = task.plan.config.deploymentID();
  attempt.applicationID = task.plan.config.applicationID;
  attempt.machine = worn;
  attempt.lifetime = ApplicationLifetime::base;
  attempt.state = ContainerState::healthy;
  attempt.runtimeReady = true;
  task.containers.insert(&attempt);
  worn->upsertContainerIndexEntry(attempt.deploymentID, &attempt);
  f.brain.containers.insert_or_assign(attempt.uuid, &attempt);
  const auto fits = [&](ApplicationDeployment& deployment) { return ApplicationDeployment::nFitOnMachine(&deployment, target, 100); };
  const auto running = [&](const Machine *machine) {
    uint32_t count = 0;
    for (const ContainerView *container : app.containers) count += container->machine == machine && container->state != ContainerState::destroying;
    return count;
  };
  expect(fits(other) == 4 && !prodigyMachineReadyForScheduling(target), "new_machine_that_is_checked_takes_nothing");
  f.look();
  expect(f.record().step == Step::move && target->keepsRoomForUUID == 0, "new_machine_is_checked_first");
  f.equip(f.workerUUID, 100);

  // Nothing that the two of them run may grow into the room.
  ApplicationConfig cores = app.plan.config, memory = app.plan.config;
  cores.nLogicalCores += 1;
  memory.memoryMB += 8192 - 3 * app.plan.config.totalMemoryMB() + 1;
  const auto grow = [&] {
    return uint32_t(ProdigyDeploymentTargetTestAccess::canGrowInPlace(app, cores)) + app.memberGrowthFits(worn, memory, 1) + app.memberGrowthFits(target, memory, 1);
  };
  const uint32_t alone = grow();
  target->keepsRoomForUUID = f.workerUUID;
  const uint32_t beside = grow();
  expect(alone == 3 && beside == 0, "nothing_grows_into_the_room_for_the_worn_machine");
  // Members that are being copied hold their place on the new one already.
  ProdigyStatefulServingAuthority copies = {};
  copies.deploymentID = app.plan.config.deploymentID();
  copies.phase = StatefulWorkerTopologyUpgradePhase::relocatingMember;
  copies.relocationSourceUUID = before[0]->uuid;
  copies.relocationMachineUUID = fresh;
  auto& authorities = f.brain.masterAuthorityRuntimeState.statefulServingAuthorities;
  const uint32_t uncopied = fits(other);
  authorities.push_back(copies);
  const uint32_t one = fits(other);
  authorities.back().pendingRelocations.push_back({before[1]->uuid, fresh});
  expect(uncopied == 1 && one == 2 && fits(other) == 3, "new_machine_keeps_no_room_twice");
  authorities.pop_back();
  // A newer version takes the place of the one before.
  ApplicationDeployment newer = {};
  newer.plan = app.plan;
  newer.plan.config.versionID += 1;
  newer.state = DeploymentState::deploying;
  const bool both = fits(newer) == 1;
  app.next = &newer;
  expect(both && fits(newer) == 4 && fits(other) == 1, "newer_version_needs_no_room_for_what_it_replaces");
  app.next = nullptr;
  target->keepsRoomForUUID = 0;

  // What fits moves, also when there is no room for the rest. One of them has
  // only just been launched and stays for now.
  const auto resize = [&](uint32_t cores) {
    target->nLogicalCores_available += int32_t(cores) - int32_t(target->ownedLogicalCores);
    target->ownedLogicalCores = target->totalLogicalCores = cores;
  };
  resize(2);
  before[2]->state = ContainerState::scheduled;
  f.look();
  before[2]->state = ContainerState::healthy;
  expect(running(target) == 2 && worn->indexedContainerCount() == 2 && target->keepsRoomForUUID == f.workerUUID, "containers_move_as_far_as_there_is_room");
  resize(4);

  bool keeps = true;
  for (int round = 0; round < 12 && running(worn) > 0; ++round)
  {
    f.look();
    const uint32_t left = worn->indexedContainerCount(), taken = running(target);
    keeps = keeps && target->keepsRoomForUUID == f.workerUUID && left > 0 && fits(other) == 5 - taken - left;
    {
      const ApplicationDeployment::MovesOff moving(worn);
      keeps = keeps && fits(app) == 4 - taken;
    }
    // The Neurons start the replacements and stop what they replace.
    for (ContainerView *container : Vector<ContainerView *>(app.containers.begin(), app.containers.end()))
      if (container->state == ContainerState::scheduled) app.containerIsRuntimeReady(container), app.containerIsHealthy(container);
    Vector<ContainerView *> killed = {};
    for (const auto& [container, state] : app.waitingOnContainers)
      if (state == ContainerState::destroyed) killed.push_back(container);
    for (ContainerView *container : killed) (void)before[uint32_t(container->uuid - 0x618000)].release(), container->destructionWaiterDeploymentID = 0, app.containerDestroyed(container);
  }
  expect(keeps && fits(other) == 1, "new_machine_keeps_room_for_what_the_worn_one_runs");
  expect(running(worn) == 0 && running(target) == 3 && app.containers.size() == 3 && f.member(f.workerUUID), "containers_move_to_the_new_machine");
  f.look();
  expect(f.member(f.workerUUID) && f.waits("a task that runs on it has to end first"), "worn_machine_waits_for_its_task");
  task.containers.erase(&attempt);
  worn->removeContainerIndexEntry(attempt.deploymentID, &attempt);
  f.brain.containers.erase(attempt.uuid);
  f.finish();
  expect(f.idle() && !f.member(f.workerUUID) && target->keepsRoomForUUID == 0 && fits(other) == 1, "new_machine_is_like_any_other_in_the_end");

  for (ContainerView *container : Vector<ContainerView *>(app.containers.begin(), app.containers.end()))
  {
    target->removeContainerIndexEntry(container->deploymentID, container);
    f.brain.containers.erase(container->uuid);
    app.containers.erase(container);
    delete container;
  }
  for (ApplicationDeployment *deployment : {&app, &other, &task})
  {
    f.brain.deployments.erase(deployment->plan.config.deploymentID());
    f.brain.deploymentsByApp.erase(deployment->plan.config.applicationID);
  }
}

// The master runs on the machine that leaves. The next one is on neither of
// the two, or it would have to hand the cluster over again.
static void testMasterOnALeavingMachine(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  const auto handsOver = [&](WornMachineFixture& f, uint32_t leaving, uint32_t expected, const char *name) {
    for (BrainView *peer : f.brain.brains) peer->wBuffer.clear();
    f.look();
    uint128_t designated = 0;
    suite.expect((!f.brain.weAreMaster && f.member(leaving) && extractQueuedRelinquishTarget(*f.at(expected)->brain, designated) && designated == expected) ||
                     f.print(name), name);
  };
  {
    WornMachineFixture f;
    f.offeredFrom = 0x6080; // the lowest is chosen where any would do
    const uint32_t fresh = f.reach(f.thirdUUID, Step::move);
    WornMachineFixture next(f, f.thirdUUID);
    suite.expect(next.at(fresh)->keepsRoomForUUID == f.thirdUUID && prodigyMachineReadyForScheduling(next.at(fresh)), "next_master_keeps_room_on_the_new_machine");
    handsOver(next, f.thirdUUID, f.masterUUID, "master_on_the_worn_machine_hands_over_to_neither_of_the_two");
    next.brain.endMachineRecoveriesWithoutRole();
    suite.expect(next.at(fresh)->keepsRoomForUUID == 0, "former_master_keeps_no_room");
  }
  {
    WornMachineFixture f;
    f.wear(f.masterUUID, 90);
    f.look();
    WornMachineFixture next(f, f.secondUUID);
    const uint32_t fresh = next.offer(true);
    next.look();
    (void)next.install();
    next.look();
    next.serve(fresh);
    next.wear(fresh, 99);
    next.look();
    suite.expect(next.record().step == Step::giveBack || next.print("giveBack"), "new_machine_is_no_use");
    WornMachineFixture last(next, fresh);
    handsOver(last, fresh, f.secondUUID, "master_on_the_new_machine_hands_over_to_neither_of_the_two");
  }
}

// An address that the operator gives to a machine during its replacement.
static void testPublicAddressDuringAReplacement(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  for (const bool worn : {true, false})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    const uint32_t fresh = f.reach(f.thirdUUID, worn ? Step::move : Step::giveBack, worn ? 1 : 99);
    auto& subnets = f.brain.brainConfig.distributableExternalSubnets;
    subnets.emplace_back().machineUUID = worn ? f.thirdUUID : fresh;
    for (int again = 0; again < 3; ++again) f.look();
    expect(f.member(f.thirdUUID) && f.member(fresh) && f.iaas.destroyCalls == 0 && f.brain.retiredMachineIdentities.empty() &&
               textContains(f.stuckIssue(), worn ? "10.6.1.13 replacement: Replacement waits: a public address belongs to the worn machine now. Register it for another machine"
                                                 : "10.6.1.13 replacement: Replacement waits: a public address belongs to the new machine now. Register it for another machine"),
           "machine_with_a_public_address_is_not_given_back");
    subnets.back().machineUUID = f.secondUUID;
    for (int again = 0; again < 5; ++again) f.look();
    expect(f.stuckIssue().empty() && f.destroyed({worn ? "i-3" : "i-new-1"}), "machine_is_given_back_once_its_public_address_moved");
  }
  // Before the order, the worn machine only warns.
  {
    WornMachineFixture f;
    f.wear(f.thirdUUID, 90);
    f.look();
    f.brain.brainConfig.distributableExternalSubnets.emplace_back().machineUUID = f.thirdUUID;
    f.look();
    suite.expect((f.iaas.spinCalls == 0 && textContains(f.wornIssue(f.thirdUUID), "Replace the machine. Prodigy can't: a public address belongs to this machine")) ||
                     f.print("address"), "machine_with_a_public_address_is_not_replaced");
  }
}

// A drive that fails, and one that is worn, are told about together.
static void testFailingDrivesAndTheReplacement(TestSuite& suite)
{
  struct Case { uint32_t usedPercent; bool replaces; };
  for (const Case each : {Case {95, true}, Case {85, false}, Case {10, false}})
  {
    WornMachineFixture f;
    f.wear(f.thirdUUID, each.usedPercent, &MachineDiskWear::unreliable);
    const auto expect = [&](const char *closing, const char *name) {
      String failing = f.wornIssue(f.thirdUUID, "disks"), worn = f.wornIssue(f.thirdUUID);
      suite.expect((textContains(failing, "Failing: ") && textContains(failing, closing) &&
                    (each.usedPercent < MachineDiskWear::wornPercent ? worn.empty() : textContains(worn, closing))) || f.print(failing.c_str()), name);
    };
    expect(each.replaces ? ". Prodigy replaces the machine as soon as it can" : ". Replace the machine", "both_issues_of_a_failing_drive_agree");
    (void)f.offer(true);
    f.look();
    f.look();
    if (each.replaces) expect(". Prodigy is replacing the machine: it ordered a new one", "both_issues_of_a_failing_drive_follow_the_replacement");
    suite.expect(f.iaas.spinCalls == uint32_t(each.replaces) || f.print("failing"), "failing_drive_alone_orders_nothing");
  }
}

// What a machine runs moves first, and every copy of its data is elsewhere.
static void testWornMachineIsEmptiedFirst(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  WornMachineFixture f;
  const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
  const uint32_t fresh = f.reach(f.thirdUUID, Step::move);
  ApplicationDeployment database = {};
  database.plan = makeDeploymentPlan(62'178, 1);
  database.plan.isStateful = true;
  database.nShardGroups = 1;
  database.state = DeploymentState::running;
  const uint64_t deploymentID = database.plan.config.deploymentID();
  f.brain.deployments.insert_or_assign(deploymentID, &database);
  f.brain.deploymentsByApp.insert_or_assign(62'178, &database);
  ContainerView copies[4] = {};
  Machine *hosts[4] = {f.at(f.masterUUID), f.at(f.secondUUID), f.at(f.thirdUUID), f.at(fresh)};
  const auto place = [&](uint32_t index) {
    ContainerView& copy = copies[index];
    copy.uuid = 0x617800 + index;
    copy.deploymentID = deploymentID;
    copy.applicationID = 62'178;
    copy.isStateful = true;
    copy.machine = hosts[index];
    copy.state = ContainerState::healthy;
    copy.runtimeReady = true;
    database.containers.insert(&copy);
    database.containersByShardGroup.insert(0, &copy);
    hosts[index]->upsertContainerIndexEntry(deploymentID, &copy);
    f.brain.containers.insert_or_assign(copy.uuid, &copy);
  };
  const auto remove = [&](uint32_t index) {
    ContainerView& copy = copies[index];
    database.containers.erase(&copy);
    database.containersByShardGroup.eraseEntry(0, &copy);
    hosts[index]->removeContainerIndexEntry(deploymentID, &copy);
    f.brain.containers.erase(copy.uuid);
  };
  for (uint32_t index = 0; index < 3; ++index) place(index);
  ContainerView extra = {};
  extra.uuid = 0x617810;
  extra.machine = hosts[2];
  extra.state = ContainerState::healthy;
  f.brain.containers.insert_or_assign(extra.uuid, &extra);
  constexpr int64_t hourMs = 60 * 60 * 1000;
  f.look();
  f.pass(13 * hourMs);
  f.look();
  expect(f.waits("the worn machine still runs 2 containers") && textContains(f.stuckIssue(), "10.6.1.13 replacement: Replacement waits: the worn machine still runs 2"),
         "machine_that_does_not_get_empty_is_an_issue");
  f.brain.containers.erase(extra.uuid);
  f.look();
  expect(f.waits("the worn machine still runs 1 containers") && f.stuckIssue().empty(), "machine_that_gets_emptier_is_no_issue");
  f.pass(11 * hourMs);
  f.look();
  expect(f.stuckIssue().empty(), "machine_that_gets_emptier_has_time");
  f.pass(hourMs);
  f.look();
  expect(!f.stuckIssue().empty(), "machine_that_no_longer_gets_emptier_is_an_issue");
  expect(f.record().step == Step::move && f.waits("the worn machine still runs 1 containers") && f.member(f.thirdUUID) && !prodigyMachineReadyForScheduling(hosts[2]) &&
             prodigyMachineServes(hosts[2]) && prodigyMachineReadyForScheduling(hosts[3]),
         "worn_machine_stays_until_it_runs_nothing");
  remove(2);
  f.look();
  expect(f.waits("shard group 0 has only 2 of 3 healthy copies elsewhere") && f.member(f.thirdUUID), "worn_machine_stays_until_its_data_is_elsewhere");
  copies[1].recoveryHeld = true;
  f.look();
  expect(f.waits("shard group 0 has only 1 of 3 healthy copies elsewhere") && f.member(f.thirdUUID) && f.iaas.destroyCalls == 0,
         "a_group_without_a_majority_still_keeps_the_worn_machine");
  copies[1].recoveryHeld = false;
  place(3);
  const auto weak = [&](auto&& change, auto&& undo) {
    change();
    f.look();
    expect(f.waits("has only 2 of 3 healthy copies elsewhere") && f.member(f.thirdUUID), "a_copy_that_is_not_whole_does_not_count");
    undo();
  };
  weak([&] { copies[3].runtimeReady = false; }, [&] { copies[3].runtimeReady = true; });
  weak([&] { copies[3].state = ContainerState::crashedRestarting; }, [&] { copies[3].state = ContainerState::healthy; });
  weak([&] { copies[3].processLost = true; }, [&] { copies[3].processLost = false; });
  weak([&] { copies[3].recoveryHeld = true; }, [&] { copies[3].recoveryHeld = false; });
  // A new master does not know its groups until it has resumed it.
  database.nShardGroups = 0;
  f.look();
  expect(f.waits("the shard groups of ") && f.waits(" are not known yet") && f.member(f.thirdUUID), "worn_machine_stays_until_the_shard_groups_are_known");
  database.nShardGroups = 1;
  // A version that takes over has none of the copies yet.
  ApplicationDeployment newer = {};
  newer.plan = makeDeploymentPlan(62'178, 2);
  newer.plan.isStateful = true;
  newer.state = DeploymentState::waitingToDeploy;
  newer.previous = &database;
  database.next = &newer;
  f.brain.deploymentsByApp.insert_or_assign(62'178, &newer);
  weak([&] { copies[0].runtimeReady = false; }, [&] { copies[0].runtimeReady = true; });
  f.brain.deploymentsByApp.insert_or_assign(62'178, &database);
  database.next = nullptr;
  database.brainBlobEchoPeerKeys.insert(f.secondUUID);
  f.look();
  expect(f.waits("the Brain on machine 10.6.1.101 has no copy of") && f.member(f.thirdUUID), "worn_brain_stays_until_every_other_brain_has_the_images");
  database.brainBlobEchoPeerKeys.insert(fresh);
  f.look();
  f.finish();
  expect(f.idle() && !f.member(f.thirdUUID) && f.destroyed({"i-3"}), "worn_machine_leaves_when_nothing_needs_it");
  remove(0);
  remove(1);
  remove(3);
  f.brain.deployments.erase(deploymentID);
  f.brain.deploymentsByApp.erase(62'178);
}

// Data that a former member left on a machine and that Prodigy keeps, because
// it may be nowhere else, goes with the machine only if the operator says so.
static void testWornMachineKeepsTheLastCopy(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  constexpr uint64_t deploymentID = (uint64_t(62'190) << 48) | 1;
  const auto leave = [&](WornMachineFixture& f, uint128_t machineUUID, int64_t ageMs) {
    ProdigyStatefulCopyRecord& record = f.brain.statefulCopyRecords.emplace_back();
    record.containerUUID = 0x619000;
    record.machineUUID = machineUUID;
    record.deploymentID = record.servingDeploymentID = deploymentID;
    record.shardGroup = 2;
    record.nShardGroups = 3;
    record.storageMB = 64;
    record.endedAtMs = Time::now<TimeResolution::ms>() - ageMs;
    record.doubt = ProdigyStatefulCopyDoubt::majorityLost;
  };
  constexpr int64_t hourMs = 60 * 60 * 1000;
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    f.wear(f.workerUUID, 95);
    leave(f, f.workerUUID, hourMs - 60 * 1000);
    f.look();
    expect(f.idle() && f.iaas.spinCalls == 0 && f.waits("the worn machine still has data of ") && f.waits(" shard group 2: its shard group lost a majority") &&
               f.stuckIssue().empty(),
           "worn_machine_with_the_last_copy_orders_nothing");
    f.brain.statefulCopyRecords[0].endedAtMs -= 2 * 60 * 1000;
    f.look();
    expect(f.idle() && textContains(f.stuckIssue(), "10.6.1.14 replacement: Replacement waits: the worn machine still has data of ") &&
               textContains(f.stuckIssue(), " shard group 2, delete it with deleteStatefulCopy (extractStatefulCopy saves it first): its shard group lost a majority"),
           "last_copy_is_an_issue_for_the_operator");
    f.wear(f.thirdUUID, 91);
    f.look();
    expect(f.record().wornUUID == f.thirdUUID, "last_copy_holds_up_no_other_machine");
    // A copy that was not there when it began.
    f.brain.statefulCopyRecords[0].machineUUID = f.thirdUUID;
    (void)f.offer(true);
    f.look();
    expect(f.record().step == Step::order && f.record().orderID == 0 && f.iaas.spinCalls == 0 && f.waits("delete it with deleteStatefulCopy"), "last_copy_holds_the_order_back");
    f.brain.statefulCopyRecords.clear();
    f.look();
    expect(f.iaas.spinCalls == 1, "machine_without_a_last_copy_is_ordered_for");
  }
  // Its shard group is not whole yet. That ends without the operator, and only
  // a copy that nothing else ends may be deleted.
  {
    WornMachineFixture f;
    ApplicationDeployment store = {};
    store.plan = makeDeploymentPlan(uint16_t(deploymentID >> 48), 1);
    store.plan.isStateful = true;
    store.nShardGroups = 3;
    store.state = DeploymentState::running;
    f.brain.deployments.insert_or_assign(deploymentID, &store);
    f.brain.deploymentsByApp.insert_or_assign(uint16_t(deploymentID >> 48), &store);
    f.wear(f.workerUUID, 95);
    leave(f, f.workerUUID, 5 * hourMs);
    f.brain.statefulCopyRecords[0].doubt = ProdigyStatefulCopyDoubt::none;
    f.look();
    suite.expect((f.idle() && f.waits(" shard group 2: shard group 2 has 0 healthy members") && f.stuckIssue().empty()) || f.print("copy_that_is_still_needed_is_not_for_the_operator"),
                 "copy_that_is_still_needed_is_not_for_the_operator");
    f.brain.deploymentsByApp.erase(uint16_t(deploymentID >> 48));
    f.brain.deployments.erase(deploymentID);
  }
  // One is left there while it is emptied. The machine lists more than the
  // Brains know of.
  WornMachineFixture f;
  const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
  const auto stays = [&](const char *why, const char *name) {
    f.look();
    expect(f.record().step == Step::move && f.member(f.thirdUUID) && f.waits(why), name);
  };
  (void)f.reach(f.thirdUUID, Step::move);
  leave(f, f.thirdUUID, 2 * hourMs);
  stays("saves it first): its shard group lost a majority", "worn_machine_stays_while_it_has_the_last_copy");
  expect(!f.stuckIssue().empty(), "last_copy_on_an_empty_machine_is_an_issue");
  f.brain.statefulCopyRecords.clear();
  Machine *worn = f.at(f.thirdUUID);
  worn->neuron.reportedBinaryVersion = ProdigyBinaryVersion;
  worn->neuron.reportedBinaryVersionIOGeneration = worn->neuron.ioGeneration;
  stays("the worn machine has not told yet what data former containers left there", "worn_machine_stays_until_it_listed_its_data");
  auto& listing = f.brain.statefulCopiesByMachine[f.thirdUUID];
  listing.authorityEpoch = f.brain.masterAuthorityEpoch;
  listing.ioGeneration = worn->neuron.ioGeneration;
  listing.complete = listing.answered = true;
  ProdigyStatefulCopy& copy = listing.list.copies.emplace_back();
  copy.containerUUID = 0x619001;
  copy.deploymentID = deploymentID;
  copy.storageMB = 64;
  copy.sinceMs = Time::now<TimeResolution::ms>() - 2 * hourMs;
  stays("saves it first): no Brain has a record", "worn_machine_stays_while_it_has_data_that_no_brain_knows");
  copy.deleting = true;
  f.finish();
  expect(f.idle() && !f.member(f.thirdUUID) && f.destroyed({"i-3"}), "worn_machine_leaves_once_its_last_copy_is_deleted");
}

// Volumes only fit on the data drives, and never shrink. A member that refused
// its last resize keeps less than its replacement takes.
static void testReplacementKeepsRoomForVolumes(TestSuite& suite)
{
  WornMachineFixture f;
  const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
  const uint32_t fresh = f.reach(f.workerUUID, ProdigyMachineReplacement::Step::check);
  Machine *worn = f.at(f.workerUUID), *target = f.at(fresh);
  f.equip(f.workerUUID, 8);
  f.equip(fresh, 8);
  target->leavingUntilMs = 0;
  ApplicationDeployment grows = {}, stays = {};
  ContainerView members[2] = {};
  uint32_t index = 0;
  for (ApplicationDeployment *deployment : {&grows, &stays})
  {
    Machine *machine = deployment == &grows ? target : worn;
    deployment->plan = makeDeploymentPlan(uint16_t(62'191 + index), 1);
    deployment->plan.isStateful = true;
    deployment->plan.config.storageMB = 900;
    deployment->state = DeploymentState::running;
    f.brain.deployments.insert_or_assign(deployment->plan.config.deploymentID(), deployment);
    ContainerView& member = members[index];
    member.uuid = 0x619100 + index++;
    member.deploymentID = deployment->plan.config.deploymentID();
    member.applicationID = deployment->plan.config.applicationID;
    member.isStateful = true;
    member.machine = machine;
    member.state = ContainerState::healthy;
    member.runtimeReady = true;
    deployment->containers.insert(&member);
    machine->upsertContainerIndexEntry(member.deploymentID, &member);
    f.brain.containers.insert_or_assign(member.uuid, &member);
    prodigyDebitMachineScalarResources(machine, deployment->plan.config, 1);
  }
  target->keepsRoomForUUID = f.workerUUID;
  const auto step = [&](uint32_t storageMB) {
    ApplicationConfig next = grows.plan.config;
    next.storageMB = storageMB;
    const bool inPlace = ProdigyDeploymentTargetTestAccess::canGrowInPlace(grows, next), moves = grows.memberGrowthFits(target, next, 1);
    expect(inPlace == moves, "both_ways_to_grow_keep_the_same_room");
    return inPlace;
  };
  // Both volumes fill 1,800 of 2,048 MB, and the images have as much again.
  expect(target->storageCapacity.dataMB == 2048 && step(1148) && !step(1149) && target->storageMB_available > 2 * 249,
         "volume_does_not_grow_into_the_room_on_the_data_drives");
  target->keepsRoomForUUID = 0;
  expect(step(1149), "volume_grows_into_room_that_nobody_needs");
  target->keepsRoomForUUID = f.workerUUID;
  // A volume that has the next size already needs nothing more.
  target->storageReserved.dataMB += 249;
  target->storageMB_available -= 249;
  members[0].keptStorageMB = 1149;
  ApplicationConfig next = grows.plan.config;
  next.storageMB = 1149;
  stays.plan.config.storageMB = 899;
  expect(ProdigyDeploymentTargetTestAccess::canGrowInPlace(grows, next), "volume_with_the_next_size_needs_no_room");
  members[0].keptStorageMB = 0;

  ApplicationDeployment other = {};
  other.plan = makeDeploymentPlan(62'193, 1);
  other.plan.config.architecture = prodigyCurrentBuildMachineArchitecture();
  other.plan.config.storageMB = 0;
  other.plan.config.memoryMB = target->memoryMB_available - stays.plan.config.totalMemoryMB() - (other.plan.config.totalMemoryMB() - other.plan.config.memoryMB);
  const auto fits = [&] { return ApplicationDeployment::nFitOnMachine(&other, target, 1); };
  expect(fits() == 1, "fixture_has_room_beside_the_worn_machine");
  // Its Neuron could not apply twice the memory.
  auto& refusal = stays.statefulResizeRefusals.emplace_back();
  refusal.containerUUID = members[1].uuid;
  refusal.memoryMB = stays.plan.config.memoryMB;
  refusal.storageMB = stays.plan.config.storageMB;
  refusal.cores = uint16_t(applicationSharedCPUCoreHint(stays.plan.config));
  refusal.releasedCapacity = true;
  stays.plan.config.memoryMB *= 2;
  refusal.grantLogicalCores = stays.plan.config.nLogicalCores;
  refusal.grantMemoryMB = stays.plan.config.memoryMB;
  refusal.grantStorageMB = stays.plan.config.storageMB;
  expect(stays.reservedConfigForContainer(&members[1]).memoryMB * 2 == stays.plan.config.memoryMB && fits() == 0, "replacement_gets_the_grant_that_its_member_refused");

  target->keepsRoomForUUID = 0;
  for (ContainerView& member : members)
  {
    member.machine->removeContainerIndexEntry(member.deploymentID, &member);
    f.brain.containers.erase(member.uuid);
    f.brain.deployments.erase(member.deploymentID);
  }
  grows.containers.clear();
  stays.containers.clear();
}

// A store whose serving record lets no member leave. A new version has none.
static void testStoreThatCannotLeaveIsNamed(TestSuite& suite, bool before, bool deployedAgain)
{
  WornMachineFixture f;
  const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
  if (before) f.wear(f.workerUUID, 95);
  else (void)f.reach(f.workerUUID, ProdigyMachineReplacement::Step::move);
  ApplicationDeployment store = {};
  store.plan = makeDeploymentPlan(62'194, 1);
  store.plan.isStateful = true;
  store.plan.stateful.writerMode = StatefulWriterMode::localSingleWriter;
  store.state = DeploymentState::running;
  uint64_t deploymentID = store.plan.config.deploymentID();
  ContainerView member = {};
  member.uuid = 0x619400;
  member.deploymentID = deploymentID;
  member.applicationID = store.plan.config.applicationID;
  member.isStateful = true;
  member.machine = f.at(f.workerUUID);
  member.state = ContainerState::healthy;
  member.runtimeReady = true;
  f.brain.deployments.insert_or_assign(deploymentID, &store);
  f.brain.containers.insert_or_assign(member.uuid, &member);
  f.brain.masterAuthorityRuntimeState.statefulServingAuthorities.emplace_back().deploymentID = deploymentID;
  f.look();
  expect(f.waits(" has a single writer or GPUs, ") && textContains(f.stuckIssue(), "Deploy a new version of it") &&
             (before ? f.idle() && f.iaas.spinCalls == 0 : f.waits("the worn machine still runs 1 containers: ")),
         before ? "no_machine_is_rented_for_a_store_that_cannot_leave" : "store_that_cannot_leave_is_named");
  if (deployedAgain)
  {
    f.brain.deployments.erase(deploymentID);
    store.plan.config.versionID = 2;
    member.deploymentID = deploymentID = store.plan.config.deploymentID();
    f.brain.deployments.insert_or_assign(deploymentID, &store);
  }
  else store.plan.stateful.writerMode = StatefulWriterMode::allMasters;
  f.look();
  expect(before ? !f.idle() : f.waits("the worn machine still runs 1 containers") && !f.waits("single writer") && f.stuckIssue().empty(),
         before ? "machine_is_rented_for_a_store_that_can_leave" : "store_that_can_leave_is_not_named");
  f.brain.containers.erase(member.uuid);
  f.brain.deployments.erase(deploymentID);
}

// Machines that Prodigy cannot replace get the warning they always had.
static void testMachinesThatOnlyWarn(TestSuite& suite)
{
  using Fixture = WornMachineFixture;
  struct Case { const char *name, *why; std::function<void(Fixture&)> apply; };
  const auto each = [](Fixture& f, auto&& change) {
    for (ClusterMachine& machine : f.brain.authoritativeTopology.machines)
      if (machine.uuid == f.thirdUUID) change(machine);
  };
  const Case cases[] = {
      {"adopted_machine_only_warns", nullptr, [&](Fixture& f) { each(f, [](ClusterMachine& machine) { machine.source = ClusterMachineSource::adopted; }); }},
      {"machine_of_an_unknown_type_only_warns", "the cluster has no machine type for it", [&](Fixture& f) {
         each(f, [](ClusterMachine& machine) { machine.cloud.schema.assign("gone"_ctv); });
       }},
      {"machine_of_a_provider_that_repeats_orders_only_warns", "it cannot rent machines from this provider", [](Fixture& f) { f.iaas.durableRetryIdentity = false; }},
      {"one_of_two_brains_only_warns", "the cluster has too few Brains to spare this one", [&](Fixture& f) {
         f.brain.brainConfig.requiredBrainCount = 2;
         for (ClusterMachine& machine : f.brain.authoritativeTopology.machines)
           if (machine.uuid == f.secondUUID) machine.isBrain = false;
       }},
      {"machine_with_a_public_address_of_its_own_only_warns", "a public address belongs to this machine", [](Fixture& f) {
         f.brain.brainConfig.distributableExternalSubnets.emplace_back().machineUUID = f.thirdUUID;
       }},
  };
  for (const Case& each : cases)
  {
    WornMachineFixture f;
    each.apply(f);
    f.wear(f.thirdUUID, 97);
    for (int again = 0; again < 3; ++again) f.look();
    String told = f.wornIssue(f.thirdUUID);
    String why = {};
    if (each.why != nullptr) why.snprintf<"Replace the machine. Prodigy can't: {}"_ctv>(String(std::string_view(each.why)));
    suite.expect((f.idle() && f.iaas.spinCalls == 0 && f.stuckIssue().empty() && textContains(told, "97% of its rated writes used. Replace the machine") &&
                  (each.why == nullptr ? !textContains(told, "Prodigy can't") : textContains(told, why.c_str()))) || f.print(told.c_str()),
                 each.name);
  }
}

// The machine beyond the budget is only ever the one for the worn machine.
static void testReplacementAndTheBudget(TestSuite& suite)
{
  using Step = ProdigyMachineReplacement::Step;
  for (const Step when : {Step::order, Step::check, Step::move})
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    (void)f.reach(f.workerUUID, when);
    if (when == Step::move)
    {
      f.brain.machineReplacementWatch.nextMs = 1;
      f.brain.driveMachineReplacement();
      f.acknowledge();
      expect(f.brain.retiredMachineIdentities.size() == 1, "worn_worker_is_leaving");
    }
    const auto grow = [&](uint32_t count, bool& commit, String& failure) {
      GrowMachines growth = {};
      growth.clusterUUID = f.brain.brainConfig.clusterUUID;
      growth.schema.assign("worker-vm"_ctv);
      growth.count = count;
      const bool answered = f.brain.applyMachineGrowth(growth, commit, failure);
      return answered ? growth.owned : UINT32_MAX;
    };
    bool commit = false;
    String failure = {};
    expect(f.used("worker-vm") == 1 && f.used("brain-vm") == 3 && grow(1, commit, failure) == 1 && !commit, "worn_machine_and_its_replacement_are_one_for_the_operator");
    expect(grow(3, commit, failure) == UINT32_MAX && !commit && textContains(failure, "2 more machines are needed, but the budget of 2 leaves room for 1"),
           "replacement_leaves_the_budget_as_it_is");
  }
  // Two worn machines are replaced one after the other, the worst one first.
  {
    WornMachineFixture f;
    const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
    f.wear(f.secondUUID, 91);
    const uint32_t first = f.reach(f.thirdUUID, Step::order);
    expect(f.record().wornUUID == f.secondUUID && f.iaas.spinCalls == 1, "most_worn_machine_is_replaced_first");
    (void)f.install();
    f.look();
    f.serve(first);
    f.wear(first, 1);
    f.finish();
    expect(f.idle() && f.iaas.spinCalls == 1 && f.destroyed({"i-2"}) && f.member(f.thirdUUID), "other_worn_machine_waits");
    const uint32_t second = f.offer(true);
    f.look();
    f.look();
    expect(f.record().wornUUID == f.thirdUUID && f.iaas.spinCalls == 2, "other_worn_machine_follows");
    (void)f.install();
    f.look();
    f.serve(second);
    f.wear(second, 1);
    f.finish();
    expect(f.idle() && f.destroyed({"i-2", "i-3"}) && f.brains() == 3, "both_worn_machines_are_replaced");
  }
}

// Mothership asks for a machine to leave until it sends the removal. That can
// wait for hours for the machines that join in the same request, and nothing
// may be placed on the one that leaves meanwhile.
static void testMachineStaysFreeUntilItIsRemoved(TestSuite& suite)
{
  WornMachineFixture f;
  const auto expect = [&](bool ok, const char *name) { suite.expect(ok || f.print(name), name); };
  Machine *leaving = f.at(f.workerUUID);
  const auto staysFree = [&] {
    leaving->leavingUntilMs = 1;
    (void)f.brain.recheckLeavingMachines();
    return leaving->leavingUntilMs > Time::msSinceBoot();
  };
  expect(!staysFree() && leaving->leavingUntilMs == 0, "machine_that_nobody_removes_returns_to_work");
  AddMachines request = {};
  Brain::ManagedAddMachinesWork work = {};
  suite.require(f.brain.buildManagedMachineSchemaRequest(f.brain.authoritativeTopology, request, work), "machine_removal_with_an_order_is_built");
  for (const ClusterMachine& member : f.brain.authoritativeTopology.machines)
    if (member.uuid == f.workerUUID) request.removedMachines.push_back(member);
  work.createdMachines.push_back(
      Brain::managedMachineInstruction(*prodigyFindManagedMachineSchema(f.brain.masterAuthorityRuntimeState.machineSchemas, "worker-vm"_ctv), 1, false));
  (void)f.offer(false);
  f.iaas.suspendSpinForResult = true;
  leaving->leavingUntilMs = 1;
  f.brain.addMachines(nullptr, request, work);
  const bool atOnce = f.brain.machineBeingRemoved(f.workerUUID) && leaving->leavingUntilMs > Time::msSinceBoot();
  f.turn();
  expect(atOnce && f.iaas.suspendedSpinStack != nullptr && staysFree() && !f.brain.machineBeingRemoved(f.secondUUID), "machine_stays_free_while_its_removal_waits_for_an_order");
  f.iaas.suspendSpinForResult = false;
  if (f.iaas.suspendedSpinStack != nullptr) f.iaas.suspendedSpinStack->co_consume();
  f.turn();
  expect(f.iaas.spinCalls == 1 && f.member(f.workerUUID) && staysFree(), "machine_stays_free_while_its_removal_waits_for_an_install");
  // The next master was never asked to empty it.
  WornMachineFixture next(f, f.secondUUID);
  leaving = next.at(f.workerUUID);
  const bool asked = leaving->leavingUntilMs != 0;
  next.brain.resumePendingAddMachinesOperations();
  suite.expect((!asked && leaving->leavingUntilMs > Time::msSinceBoot() && next.brain.leavingMachinesRecheckArmed && next.at(f.secondUUID)->leavingUntilMs == 0) ||
                   next.print("removal"),
               "machine_stays_free_under_the_next_master");
}

static void testReplacementRecord(TestSuite& suite)
{
  WornMachineFixture f;
  ProdigyMachineReplacement record = {}, read = {};
  record.wornUUID = 0x42;
  record.wornCloudID.assign("i-42"_ctv);
  record.wornName.assign("10.0.0.42"_ctv);
  record.schema.assign("brain-vm"_ctv);
  record.isBrain = true;
  record.orderID = 7;
  record.setbacks = 2;
  record.setback.assign("worn"_ctv);
  record.startedAtMs = 5;
  record.stepSinceMs = 6;
  record.notBeforeMs = 7;
  auto& state = f.brain.masterAuthorityRuntimeState;
  suite.expect(prodigyWriteMachineReplacement(state, record, 9) && prodigyReadMachineReplacement(state, read) == ProdigyMachineReplacementRow::known && read == record,
               "replacement_record_reads_as_written");
  const TaskExecutionRecord row = state.taskExecutions.at(prodigyMachineReplacementExecutionID);
  suite.expect(row.terminal() && row.applicationID == 0 && row.expiresAtMs == 0, "replacement_record_is_a_finished_row");
  auto invalid = record;
  invalid.schema.clear();
  suite.expect(!prodigyWriteMachineReplacement(state, invalid, 9) && state.taskExecutions.at(prodigyMachineReplacementExecutionID) == row, "invalid_record_is_not_written");
  // A later version of Prodigy wrote it, and then an older one leads again.
  state.taskExecutions[prodigyMachineReplacementExecutionID].fingerprint.append("later"_ctv);
  f.wear(f.thirdUUID, 95);
  f.look();
  suite.expect(prodigyReadMachineReplacement(state, read) == ProdigyMachineReplacementRow::unreadable && f.iaas.spinCalls == 0 &&
                   f.waits("a later version of Prodigy began it") && f.brain.machineReplacementUnderWay(),
               "record_of_a_later_version_orders_nothing");
  f.brain.machineReplacementWatch.waitsSinceMs -= 12 * 60 * 60 * 1000;
  suite.expect(textContains(f.stuckIssue(), "a machine replacement: Replacement waits: a later version of Prodigy began it"), "record_of_a_later_version_is_an_issue");
}

static void testMachineReplacement(TestSuite& suite)
{
  testWornMachineIsReplaced(suite);
  testReplacementRunsByItself(suite);
  testReplacementOrdersThatFail(suite);
  testReplacementOrderAndALostMachine(suite);
  testReplacementThatIsNoUse(suite);
  testReplacementOutlivesItsMaster(suite);
  testSilentWornWorker(suite);
  testReplacementBesideFailures(suite);
  testReplacementWaitsForTheCluster(suite);
  testReplacementKeepsRoom(suite);
  testMasterOnALeavingMachine(suite);
  testPublicAddressDuringAReplacement(suite);
  testFailingDrivesAndTheReplacement(suite);
  testWornMachineIsEmptiedFirst(suite);
  testWornMachineKeepsTheLastCopy(suite);
  testReplacementKeepsRoomForVolumes(suite);
  for (bool before : {true, false})
    for (bool deployedAgain : {true, false}) testStoreThatCannotLeaveIsNamed(suite, before, deployedAgain);
  testMachinesThatOnlyWarn(suite);
  testReplacementAndTheBudget(suite);
  testMachineStaysFreeUntilItIsRemoved(suite);
  testReplacementRecord(suite);
}
