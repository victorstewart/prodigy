// Included by prodigy_brain_replication_credentials_unit.cpp after its shared fixtures.
//
// Pairing authority across Brain roles: only a master pairs, a promoted master
// rebuilds its pairings from Neuron inventories, and the recovered halves are
// gathered only while it does.

static constexpr uint64_t meshPairingTestService = (uint64_t(62'401) << 48) | (uint64_t(1) << 40);
static constexpr uint16_t meshPairingTestPort = 7111;

struct MeshPairingTestCluster {
  StreamingTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  Rack rack = {};
  Machine machine = {};
  ApplicationDeployment deployment = {};
  BrainBase *previousBrain = nullptr;

  explicit MeshPairingTestCluster(bool master)
  {
    brain.iaas = &iaas;
    brain.weAreMaster = master;
    brain.ignited = true;
    brain.brainConfig.datacenterFragment = 1;
    previousBrain = thisBrain;
    thisBrain = &brain;

    rack.uuid = 62'401;
    machine.uuid = uint128_t(0x62401);
    machine.private4 = 0x0A000061;
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
    machine.fragment = 0x1261;
    machine.rack = &rack;
    machine.neuron.machine = &machine;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = 61;
    machine.neuron.connected = true;
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.neurons.insert(&machine.neuron);

    deployment.plan = makeDeploymentPlan(62'401, 1);
    deployment.plan.minimumSubscriberCapacity = 4;
    deployment.state = DeploymentState::none;
    brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
    brain.deploymentsByApp.insert_or_assign(deployment.plan.config.applicationID, &deployment);
  }

  // A member that advertises the service and subscribes to it (`any`).
  void seed(ContainerView& container, uint128_t uuid, uint8_t fragment, Machine *owner = nullptr)
  {
    container.uuid = uuid;
    container.deploymentID = deployment.plan.config.deploymentID();
    container.applicationID = deployment.plan.config.applicationID;
    container.machine = owner ? owner : &machine;
    container.lifetime = ApplicationLifetime::base;
    container.state = ContainerState::healthy;
    container.runtimeReady = true;
    container.fragment = fragment;
    container.setMeshAddress(container_network_subnet6, brain.brainConfig.datacenterFragment, container.machine->fragment, fragment);
    container.addresses.emplace_back(container.meshAddress, uint8_t(128));
    container.createdAtMs = 123'401;
    container.advertisements.insert_or_assign(meshPairingTestService,
        Advertisement(meshPairingTestService, ContainerState::scheduled, ContainerState::destroying, meshPairingTestPort));
    container.subscriptions.insert_or_assign(meshPairingTestService,
        Subscription(meshPairingTestService, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::any));
  }

  BrainReplicatedContainerRuntimeState replicated(ContainerView& seedView)
  {
    BrainReplicatedContainerRuntimeState state = {};
    state.machineUUID = machine.uuid;
    state.machinePrivate4 = machine.private4;
    state.plan = seedView.generatePlan(deployment.plan);
    state.runtimeLogicalCores = 1;
    state.runtimeMemoryMB = 256;
    state.runtimeStorageMB = 128;
    return state;
  }

  ContainerView *restored(uint128_t uuid)
  {
    auto it = brain.containers.find(uuid);
    return it == brain.containers.end() ? nullptr : it->second;
  }

  void upload(const ContainerPlan& plan)
  {
    upload(Vector<ContainerPlan> {plan});
  }

  // One inventory frame: every container the machine runs.
  void upload(const Vector<ContainerPlan>& plans)
  {
    uploadFrom(machine, plans);
  }

  void uploadFrom(Machine& source, const Vector<ContainerPlan>& plans)
  {
    String frame = {};
    uint32_t headerOffset = Message::appendHeader(frame, NeuronTopic::stateUpload);
    local_container_subnet6 subnet = {};
    subnet.dpfx = 1;
    subnet.mpfx[0] = uint8_t(source.fragment >> 16);
    subnet.mpfx[1] = uint8_t(source.fragment >> 8);
    subnet.mpfx[2] = uint8_t(source.fragment);
    Message::appendAlignedBuffer<Alignment::one>(frame, reinterpret_cast<const uint8_t *>(&subnet), sizeof(subnet));
    for (const ContainerPlan& plan : plans)
    {
      String serialized = {};
      BitseryEngine::serialize(serialized, plan);
      Message::appendValue(frame, serialized);
    }
    Message::finish(frame, headerOffset);
    brain.neuronHandler(&source.neuron, reinterpret_cast<Message *>(frame.data()));
  }

  Vector<ProdigyWire::NeuronPairingControl> queuedPairings(NeuronTopic topic, uint128_t container, Machine *owner = nullptr)
  {
    Vector<ProdigyWire::NeuronPairingControl> controls = {};
    forEachMessageInBuffer((owner ? *owner : machine).neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != topic) return;
      uint8_t *args = message->args;
      uint8_t *end = message->terminal();
      uint128_t uuid = 0;
      Message::extractArg<ArgumentNature::fixed>(args, uuid);
      ProdigyWire::NeuronPairingControl control = {};
      if (uuid == container &&
          ProdigyWire::deserializeNeuronPairingControlPayload(args, uint64_t(end - args), control))
        controls.push_back(control);
    });
    return controls;
  }

  Vector<uint128_t> queuedWithdrawals(NeuronTopic topic, uint128_t container, Machine *owner = nullptr)
  {
    Vector<uint128_t> secrets = {};
    for (const auto& control : queuedPairings(topic, container, owner))
      if (!control.activate) secrets.push_back(control.secret);
    return secrets;
  }

  void forget(ContainerView *container, bool owned)
  {
    if (container == nullptr) return;
    if (brain.mesh != nullptr)
    {
      brain.mesh->stopAllSubscriptions(container);
      brain.mesh->stopAllAdvertisments(container);
    }
    deployment.containers.erase(container);
    container->machine->removeContainerIndexEntry(container->deploymentID, container);
    brain.containers.erase(container->uuid);
    if (owned) delete container;
  }

  ~MeshPairingTestCluster()
  {
    brain.deploymentsByApp.erase(deployment.plan.config.applicationID);
    brain.deployments.erase(deployment.plan.config.deploymentID());
    brain.neurons.erase(&machine.neuron);
    brain.machinesByUUID.erase(machine.uuid);
    brain.machines.erase(&machine);
    thisBrain = previousBrain;
  }
};

// Recovered pairing halves have one reader, unifyPairingHalves, which a master
// runs once per recovery. A half logged at any other time is never unified:
// it only accumulates (and charges its advertiser's capacity) until a later
// recovery unifies it as if a process still held it.
static void testMeshPairingHalvesAreGatheredOnlyDuringRecovery(TestSuite& suite)
{
  for (bool master : {false, true})
  {
    ScopedRing scopedRing = {};
    MeshPairingTestCluster cluster(master);
    cluster.brain.ignited = false;
    cluster.brain.recoveringPersistedNeuronInventory = master;
    ContainerView seedView = {};
    cluster.seed(seedView, uint128_t(0x62411), 11);
    BrainReplicatedContainerRuntimeState state = cluster.replicated(seedView);
    state.plan.advertisementPairings.map[meshPairingTestService].push_back(
        AdvertisementPairing(uint128_t(0x6241'0001), uint128_t(0x99), meshPairingTestService));
    state.plan.subscriptionPairings.map[meshPairingTestService].push_back(
        SubscriptionPairing(uint128_t(0x6241'0002), uint128_t(0x98), meshPairingTestService, meshPairingTestPort));
    cluster.brain.applyReplicatedContainerRuntimeState(state);
    ContainerView *restored = cluster.restored(seedView.uuid);
    if (!suite.require(restored != nullptr, "mesh_replicated_member_restored")) continue;
    suite.expect(cluster.brain.mesh->bootingPairingCount() == 0 && restored->remainingSubscriberCapacity == 4 &&
                     restored->heldAdvertisementPairings.empty() && restored->heldSubscriptionPairings.empty(),
                 master ? "mesh_recovering_master_ignores_replicated_pairings" :
                          "mesh_follower_replicated_plan_pairings_are_not_recovered_halves");

    // A late Neuron upload can reach a former master while its recovery flag
    // is still set. Only the current master may collect these same tuples.
    cluster.brain.recoveringPersistedNeuronInventory = true;
    cluster.upload(state.plan);
    cluster.upload(state.plan);
    suite.expect(restored->heldAdvertisementPairings.contains(0x99) &&
                     restored->heldSubscriptionPairings.contains(0x98) &&
                     cluster.brain.mesh->bootingPairingCount() == (master ? 2u : 0u) &&
                     restored->remainingSubscriberCapacity == (master ? 3 : 4),
                 master ? "mesh_recovery_collects_only_neuron_halves_and_charges_once" :
                          "mesh_follower_with_recovery_pending_only_records_held_pairings");
    cluster.forget(restored, true);
  }

  {
    ScopedRing scopedRing = {};
    MeshPairingTestCluster cluster(true);
    ContainerView member = {};
    cluster.seed(member, uint128_t(0x62412), 12);
    member.subscriptions.clear();
    cluster.deployment.containers.insert(&member);
    cluster.brain.containers.insert_or_assign(member.uuid, &member);
    ContainerPlan uploaded = member.generatePlan(cluster.deployment.plan);
    uploaded.advertisementPairings.map[meshPairingTestService].push_back(
        AdvertisementPairing(uint128_t(0x6241'0003), uint128_t(0x97), meshPairingTestService));
    uploaded.subscriptionPairings.map[meshPairingTestService].push_back(
        SubscriptionPairing(uint128_t(0x6241'0004), uint128_t(0x96), meshPairingTestService, meshPairingTestPort));
    cluster.upload(uploaded);
    suite.expect(cluster.brain.recoveringPersistedNeuronInventory == false &&
                     cluster.brain.persistedMachineInventoryUploaded.contains(cluster.machine.uuid) &&
                     cluster.brain.mesh->bootingPairingCount() == 0 && member.remainingSubscriberCapacity == 4,
                 "mesh_master_inventory_pairings_outside_recovery_are_not_recovered_halves");
    cluster.forget(&member, false);
  }
}

// Only a master pairs. A follower that paired the replicated members itself
// minted secrets no process was ever given; promoted, it kept them, and every
// `any` subscriber it had paired so counted as paired and was never repaired.
static void testFollowerPairingsDoNotSurvivePromotion(TestSuite& suite)
{
  {
    ScopedRing scopedRing = {};
    MeshPairingTestCluster cluster(false);
    ContainerView firstSeed = {};
    ContainerView secondSeed = {};
    cluster.seed(firstSeed, uint128_t(0x62421), 21);
    cluster.seed(secondSeed, uint128_t(0x62422), 22);
    cluster.brain.applyReplicatedContainerRuntimeState(cluster.replicated(firstSeed));
    cluster.brain.applyReplicatedContainerRuntimeState(cluster.replicated(secondSeed));
    ContainerView *first = cluster.restored(firstSeed.uuid);
    ContainerView *second = cluster.restored(secondSeed.uuid);
    suite.expect(first != nullptr && second != nullptr &&
                     cluster.brain.mesh->pairingSecretFor(first, second, meshPairingTestService) == 0 &&
                     cluster.brain.mesh->pairingSecretFor(second, first, meshPairingTestService) == 0 &&
                     first->subscribedTo.countEntriesFor(meshPairingTestService) == 0 &&
                     second->subscribedTo.countEntriesFor(meshPairingTestService) == 0,
                 "mesh_follower_replicated_members_are_not_paired");
    suite.expect(first != nullptr && second != nullptr &&
                     cluster.brain.mesh->isAdvertising(meshPairingTestService, first) &&
                     cluster.brain.mesh->isAdvertising(meshPairingTestService, second),
                 "mesh_follower_replicated_members_keep_their_declarations");
    cluster.forget(first, true);
    cluster.forget(second, true);
  }

  {
    ScopedRing scopedRing = {};
    TestBrain brain = {};
    NoopBrainIaaS iaas = {};
    TestNeuron self = {};
    self.uuid = 0x6242'3000;
    NeuronBase *savedNeuron = thisNeuron;
    BrainBase *savedBrain = thisBrain;
    thisNeuron = &self;
    thisBrain = &brain;
    brain.iaas = &iaas;

    char socketPath[108] = {};
    std::snprintf(socketPath, sizeof(socketPath), "/tmp/prodigy-mesh-promotion-%d.sock", int(getpid()));
    const char *oldSocketPath = std::getenv("PRODIGY_MOTHERSHIP_SOCKET");
    const bool hadSocketPath = oldSocketPath != nullptr;
    std::string savedSocketPath = oldSocketPath ? oldSocketPath : "";
    ::setenv("PRODIGY_MOTHERSHIP_SOCKET", socketPath, 1);

    DeploymentPlan plan = {};
    seedDeployRequestPlan(plan, 62'423);
    brain.deploymentPlans.insert_or_assign(plan.config.deploymentID(), plan);

    // Pairings this Brain holds from before its promotion.
    ContainerView advertiser = {};
    ContainerView subscriber = {};
    advertiser.remainingSubscriberCapacity = 4;
    subscriber.remainingSubscriberCapacity = 4;
    subscriber.subscriptions.insert_or_assign(meshPairingTestService,
        Subscription(meshPairingTestService, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::any));
    brain.mesh->advertise(meshPairingTestService, &advertiser, meshPairingTestPort, false);
    brain.mesh->subscribe(meshPairingTestService, &subscriber, SubscriptionNature::any, false);
    suite.require(brain.mesh->pairingSecretFor(&advertiser, &subscriber, meshPairingTestService) != 0,
                  "mesh_promotion_fixture_holds_a_pairing");

    suite.require(brain.selfElectAsMasterForTest("mesh-promotion"), "mesh_promotion_fixture_promotes");
    suite.expect(brain.recoveringPersistedNeuronInventory &&
                     brain.mesh->pairingSecretFor(&advertiser, &subscriber, meshPairingTestService) == 0 &&
                     advertiser.advertisingTo.countEntriesFor(meshPairingTestService) == 0 &&
                     subscriber.subscribedTo.countEntriesFor(meshPairingTestService) == 0 &&
                     advertiser.remainingSubscriberCapacity == 4,
                 "mesh_promotion_discards_pairings_held_before_it");
    suite.expect(brain.mesh->isAdvertising(meshPairingTestService, &advertiser),
                 "mesh_promotion_keeps_registered_advertisements");

    brain.mesh->stopAllSubscriptions(&subscriber);
    brain.mesh->stopAllAdvertisments(&advertiser);
    brain.forfeitMasterStatus();
    deleteDeploymentsForTest(brain);
    thisBrain = savedBrain;
    thisNeuron = savedNeuron;
    ::unlink(socketPath);
    if (hadSocketPath) ::setenv("PRODIGY_MOTHERSHIP_SOCKET", savedSocketPath.c_str(), 1);
    else ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
  }
}

// A withdrawal sent while a machine's Neuron stream is down never leaves the
// Brain, so the process keeps a pairing the mesh has retired and its peer
// stays dialable. The Neuron's next inventory reports the tuple; the master
// must withdraw it then.
static void testMissedPairingWithdrawalIsRetriedOnTheNextInventory(TestSuite& suite)
{
  ScopedRing scopedRing = {};
  MeshPairingTestCluster cluster(true);
  ContainerView advertiser = {};
  ContainerView subscriber = {};
  cluster.seed(advertiser, uint128_t(0x62431), 31);
  cluster.seed(subscriber, uint128_t(0x62432), 32);
  advertiser.subscriptions.clear();
  subscriber.advertisements.clear();
  for (ContainerView *member : {&advertiser, &subscriber})
  {
    cluster.deployment.containers.insert(member);
    cluster.brain.containers.insert_or_assign(member->uuid, member);
  }

  // Both processes were started holding the pairing.
  const uint128_t secret = uint128_t(0x6243'0001);
  ContainerPlan advertiserPlan = advertiser.generatePlan(cluster.deployment.plan);
  ContainerPlan subscriberPlan = subscriber.generatePlan(cluster.deployment.plan);
  advertiserPlan.advertisementPairings.map[meshPairingTestService].push_back(
      AdvertisementPairing(secret, subscriber.meshAddress, meshPairingTestService));
  subscriberPlan.subscriptionPairings.map[meshPairingTestService].push_back(
      SubscriptionPairing(secret, advertiser.meshAddress, meshPairingTestService, meshPairingTestPort));
  advertiser.holdPlanPairings(advertiserPlan);
  subscriber.holdPlanPairings(subscriberPlan);

  // The mesh retires it while the machine's stream is down.
  cluster.machine.neuron.fslot = -1;
  advertiser.advertisementPairing(secret, subscriber.meshAddress, meshPairingTestService, subscriber.applicationID, false);
  subscriber.subscriptionPairing(secret, advertiser.meshAddress, meshPairingTestService, meshPairingTestPort,
                                 advertiser.applicationID, false);
  suite.require(cluster.machine.neuron.wBuffer.empty() && advertiser.heldAdvertisementPairings.size() == 1 &&
                    subscriber.heldSubscriptionPairings.size() == 1,
                "mesh_missed_withdrawal_fixture_keeps_the_tuples_held");

  // The stream returns and the Neuron reports both processes; the advertiser
  // no longer advertises the service.
  cluster.machine.neuron.fslot = 61;
  advertiserPlan.advertisements.clear();
  for (bool follower : {true, false})
  {
    cluster.brain.weAreMaster = !follower;
    cluster.brain.authorityWriterFence = follower ? Brain::AuthorityWriterFence::clear : Brain::AuthorityWriterFence::draining;
    advertiser.singleHolderStreamDemoted = follower;
    cluster.upload(Vector<ContainerPlan> {advertiserPlan, subscriberPlan});
    suite.expect(!cluster.brain.isActiveMaster() &&
                     cluster.queuedWithdrawals(NeuronTopic::subscriptionPairing, subscriber.uuid).empty() &&
                     cluster.queuedWithdrawals(NeuronTopic::advertisementPairing, advertiser.uuid).empty() &&
                     advertiser.heldAdvertisementPairings.size() == 1 && subscriber.heldSubscriptionPairings.size() == 1,
                 follower ? "mesh_follower_does_not_retry_even_for_stream_demoted_member" :
                            "mesh_fenced_master_does_not_retry_missed_withdrawal");
    cluster.machine.neuron.wBuffer.clear();
  }
  cluster.brain.authorityWriterFence = Brain::AuthorityWriterFence::clear;
  cluster.upload(Vector<ContainerPlan> {advertiserPlan, subscriberPlan});
  const Vector<uint128_t> subscriptionWithdrawals =
      cluster.queuedWithdrawals(NeuronTopic::subscriptionPairing, subscriber.uuid);
  const Vector<uint128_t> advertisementWithdrawals =
      cluster.queuedWithdrawals(NeuronTopic::advertisementPairing, advertiser.uuid);
  suite.expect(subscriptionWithdrawals.size() == 1 && subscriptionWithdrawals[0] == secret &&
                   subscriber.heldSubscriptionPairings.empty(),
               "mesh_missed_subscription_withdrawal_is_retried_on_the_next_inventory");
  suite.expect(advertisementWithdrawals.size() == 1 && advertisementWithdrawals[0] == secret &&
                   advertiser.heldAdvertisementPairings.empty(),
               "mesh_missed_advertisement_withdrawal_is_retried_on_the_next_inventory");
  advertiserPlan.advertisementPairings.clear();
  subscriberPlan.subscriptionPairings.clear();
  cluster.upload(Vector<ContainerPlan> {advertiserPlan, subscriberPlan});
  suite.expect(cluster.queuedWithdrawals(NeuronTopic::subscriptionPairing, subscriber.uuid).size() == 1 &&
                   cluster.queuedWithdrawals(NeuronTopic::advertisementPairing, advertiser.uuid).size() == 1,
               "mesh_clean_inventory_does_not_repeat_a_completed_withdrawal");

  cluster.forget(&advertiser, false);
  cluster.forget(&subscriber, false);
}

// The mesh can pair a member while its machine's stream is down. The edge then
// exists, so nothing repeats the notice; the next inventory must deliver it to
// whichever end missed it, whatever its deployment is doing meanwhile.
static void testMissedPairingActivationIsDeliveredWithTheNextInventory(TestSuite& suite)
{
  const auto service = meshPairingTestService;
  for (bool advertiserAway : {false, true})
  {
    ScopedRing scopedRing = {};
    MeshPairingTestCluster cluster(true);
    cluster.deployment.state = DeploymentState::deploying;
    cluster.machine.neuron.ioGeneration = 1;
    Machine peerMachine = {};
    peerMachine.uuid = uint128_t(0x62441);
    peerMachine.state = MachineState::healthy;
    peerMachine.runtimeReady = true;
    peerMachine.fragment = 0x1262;
    peerMachine.rack = &cluster.rack;
    peerMachine.neuron.machine = &peerMachine;
    peerMachine.neuron.isFixedFile = true;
    peerMachine.neuron.fslot = 62;
    peerMachine.neuron.ioGeneration = 1;
    ContainerView advertiser = {}, subscriber = {};
    cluster.seed(advertiser, uint128_t(0x62442), 41, advertiserAway ? nullptr : &peerMachine);
    cluster.seed(subscriber, uint128_t(0x62443), 42, advertiserAway ? &peerMachine : nullptr);
    advertiser.subscriptions.clear();
    subscriber.advertisements.clear();
    advertiser.remainingSubscriberCapacity = 4;
    for (ContainerView *member : {&advertiser, &subscriber})
    {
      cluster.deployment.containers.insert(member);
      cluster.brain.containers.insert_or_assign(member->uuid, member);
    }
    ContainerView& away = advertiserAway ? advertiser : subscriber;
    const NeuronTopic topic = advertiserAway ? NeuronTopic::advertisementPairing : NeuronTopic::subscriptionPairing;
    ContainerPlan report = away.generatePlan(cluster.deployment.plan);

    cluster.machine.neuron.fslot = -1;
    cluster.brain.mesh->logAdvertisement(&advertiser, service);
    cluster.brain.mesh->logSubscription(&subscriber, service, SubscriptionNature::any);
    const uint128_t secret = cluster.brain.mesh->pairingSecretFor(&advertiser, &subscriber, service);
    suite.require(secret != 0 && cluster.machine.neuron.wBuffer.empty(), "mesh_missed_activation_fixture_pairs_unheard");

    cluster.machine.neuron.fslot = 61;
    cluster.machine.neuron.ioGeneration = 2;
    cluster.upload(report);
    auto told = cluster.queuedPairings(topic, away.uuid);
    suite.expect(told.size() == 1 && told[0].activate && told[0].secret == secret && told[0].service == service,
                 advertiserAway ? "mesh_missed_advertisement_activation_is_delivered" :
                                  "mesh_missed_subscription_activation_is_delivered");
    if (advertiserAway)
      report.advertisementPairings.emplace(service, secret, subscriber.pairingAddress(), service);
    else
      report.subscriptionPairings.emplace(service, secret, advertiser.pairingAddress(), service, meshPairingTestPort);
    cluster.upload(report);
    suite.expect(cluster.queuedPairings(topic, away.uuid).size() == 1,
                 "mesh_delivered_activation_is_not_repeated_once_reported");
    cluster.forget(&advertiser, false);
    cluster.forget(&subscriber, false);
  }
}

static void testLatePairingInventories(TestSuite& suite, ContainerState subscriberState)
{
  ScopedRing scopedRing = {};
  MeshPairingTestCluster cluster(true);
  Mesh& mesh = *cluster.brain.mesh;
  cluster.machine.neuron.ioGeneration = 1;
  cluster.machine.pairingOverlayStreamGeneration = 1;
  ContainerView advertiser = {}, subscriber = {};
  cluster.seed(advertiser, 0x62461, 61);
  cluster.seed(subscriber, 0x62462, 62);
  subscriber.state = subscriberState;
  advertiser.subscriptions.clear();
  subscriber.advertisements.clear();
  subscriber.subscriptions.at(meshPairingTestService).nature = SubscriptionNature::all;
  for (ContainerView *member : {&advertiser, &subscriber})
  {
    cluster.deployment.containers.insert(member);
    cluster.brain.containers.insert_or_assign(member->uuid, member);
  }
  const auto service = meshPairingTestService;
  const auto sub = NeuronTopic::subscriptionPairing;
  const auto ad = NeuronTopic::advertisementPairing;
  // These snapshots precede both activations. The second advertiser has the
  // same machine and member fragments at another site.
  ContainerPlan offer = advertiser.generatePlan(cluster.deployment.plan);
  ContainerPlan request = subscriber.generatePlan(cluster.deployment.plan);
  Machine otherSite = {};
  otherSite.fragment = cluster.machine.fragment;
  otherSite.neuron.isFixedFile = true;
  otherSite.neuron.fslot = -1;
  ContainerView remote = {};
  cluster.seed(remote, 0x62463, advertiser.fragment, &otherSite);
  remote.subscriptions.clear();
  remote.addresses.clear();
  remote.setMeshAddress(container_network_subnet6, 2, otherSite.fragment, remote.fragment);
  advertiser.remainingSubscriberCapacity = remote.remainingSubscriberCapacity = 4;
  mesh.logAdvertisement(&advertiser, service);
  mesh.logAdvertisement(&remote, service);
  mesh.logSubscription(&subscriber, service, SubscriptionNature::all);
  const auto localSecret = mesh.pairingSecretFor(&advertiser, &subscriber, service);
  const auto remoteSecret = mesh.pairingSecretFor(&remote, &subscriber, service);
  auto holdsBoth = [&] {
    const auto *local = subscriber.findHeldPairing(subscriber.heldSubscriptionPairings, advertiser.pairingAddress(), service);
    const auto *distant = subscriber.findHeldPairing(subscriber.heldSubscriptionPairings, remote.pairingAddress(), service);
    const auto *held = advertiser.findHeldPairing(advertiser.heldAdvertisementPairings, subscriber.pairingAddress(), service);
    return local && local->secret == localSecret && distant && distant->secret == remoteSecret && held && held->secret == localSecret;
  };
  suite.expect(localSecret && remoteSecret && localSecret != remoteSecret && holdsBoth(),
               "mesh_fanout_fixture_sends_two_distinct_site_pairings");
  cluster.machine.neuron.wBuffer.clear();
  cluster.upload(Vector<ContainerPlan> {offer, request});
  suite.expect(holdsBoth() && cluster.queuedWithdrawals(sub, subscriber.uuid).empty() &&
                   cluster.queuedWithdrawals(ad, advertiser.uuid).empty(),
               "mesh_older_inventory_cannot_forget_newly_sent_pairings");
  // A partial report acknowledges only the distant peer and still lists
  // an unrelated, retired tuple for this service.
  request.subscriptionPairings.emplace(service, remoteSecret, remote.pairingAddress(), service, meshPairingTestPort);
  request.subscriptionPairings.emplace(service, 0x624601, uint128_t(0x96), service, meshPairingTestPort);
  cluster.upload(Vector<ContainerPlan> {request, offer});
  auto withdrawn = cluster.queuedWithdrawals(sub, subscriber.uuid);
  suite.expect(holdsBoth() && withdrawn.size() == 1 && withdrawn[0] == 0x624601 &&
                   advertiser.remainingSubscriberCapacity == 3 && remote.remainingSubscriberCapacity == 3,
               "mesh_fanout_retries_only_retired_tuple_across_sites");
  cluster.machine.neuron.wBuffer.clear();
  // A report from before a rekey arrives after the new activation. The
  // remote advertiser cannot be replayed while it is temporarily unready.
  remote.runtimeReady = false;
  request.subscriptionPairings.clear();
  request.subscriptionPairings.emplace(service, remoteSecret ^ 1, remote.pairingAddress(), service, meshPairingTestPort);
  cluster.upload(Vector<ContainerPlan> {offer, request});
  auto stale = cluster.queuedWithdrawals(sub, subscriber.uuid);
  suite.expect(holdsBoth() && stale.size() == 1 && stale[0] == (remoteSecret ^ 1),
               "mesh_out_of_order_rekey_withdraws_only_old_remote_secret_while_unready");
  cluster.machine.neuron.wBuffer.clear();
  mesh.stopAdvertisement(service, &advertiser, true);
  auto local = cluster.queuedWithdrawals(sub, subscriber.uuid);
  auto counterpart = cluster.queuedWithdrawals(ad, advertiser.uuid);
  suite.expect(local.size() == 1 && local[0] == localSecret && counterpart.size() == 1 &&
                   counterpart[0] == localSecret && mesh.pairingSecretFor(&remote, &subscriber, service) == remoteSecret,
               "mesh_late_inventory_preserves_both_local_withdrawals_without_touching_remote");
  mesh.stopAdvertisement(service, &remote, true);
  auto all = cluster.queuedWithdrawals(sub, subscriber.uuid);
  suite.expect(all.size() == 2 && all[1] == remoteSecret && subscriber.heldSubscriptionPairings.empty(),
               "mesh_remote_pairing_retires_on_its_own_teardown");
  cluster.forget(&advertiser, false);
  cluster.forget(&subscriber, false);
}

// A member's launch is still pending on its Neuron when the control stream is
// replaced, and by then the mesh has paired it. The Brain resends the plan
// with that pairing; the Neuron must launch it so, not refuse it for good.
static void testPendingLaunchReplayCarriesNewPairings(TestSuite& suite)
{
  ScopedRing scopedRing = {};
  MeshPairingTestCluster cluster(true);
  Machine other = {};
  other.uuid = uint128_t(0x62470);
  other.fragment = 0x1262;
  other.state = MachineState::healthy;
  other.neuron.isFixedFile = true;
  other.neuron.fslot = -1;
  ContainerView advertiser = {}, starting = {};
  cluster.seed(advertiser, 0x62471, 71, &other);
  cluster.seed(starting, 0x62472, 72);
  advertiser.subscriptions.clear();
  starting.advertisements.clear();
  starting.state = ContainerState::scheduled;
  starting.runtimeReady = false;
  advertiser.remainingSubscriberCapacity = 4;
  cluster.deployment.containers.insert(&starting);
  cluster.brain.containers.insert_or_assign(starting.uuid, &starting);
  cluster.machine.upsertContainerIndexEntry(starting.deploymentID, &starting);

  auto sentPlan = [&](NeuronContainerBootstrap& bootstrap) {
    Vector<String> bootstraps = {};
    return cluster.brain.collectNeuronStateUploadBootstraps(&cluster.machine, bootstraps) && bootstraps.size() == 1 &&
        BitseryEngine::deserializeSafe(bootstraps[0], bootstrap) && bootstrap.plan.uuid == starting.uuid;
  };
  NeuronContainerBootstrap spun = {};
  suite.require(sentPlan(spun) && spun.plan.subscriptionPairings.map.empty(),
                "mesh_pending_launch_fixture_spins_without_pairings");

  TestNeuron neuron = {};
  neuron.interceptContainerLaunchForTest = true;
  neuron.seedBrainStreamForTest(false);
  neuron.seedLocalContainerSubnetForTest(1, cluster.machine.fragment);
  const uint64_t admission = neuron.beginPendingContainerLaunch(spun.plan);
  neuron.replaceBrainControlForPendingLaunchTest();

  cluster.brain.mesh->advertise(meshPairingTestService, &advertiser, meshPairingTestPort, false);
  cluster.brain.mesh->subscribe(meshPairingTestService, &starting, SubscriptionNature::any, false);
  const uint128_t secret = cluster.brain.mesh->pairingSecretFor(&advertiser, &starting, meshPairingTestService);
  suite.require(secret != 0, "mesh_pending_launch_fixture_pairs_while_pending");
  // An in-place vertical resize commits to the plan every member is generated
  // from, the pending one included.
  ApplicationConfig& grant = cluster.deployment.plan.config;
  applicationApplyCPUCoreTarget(grant, grant.nLogicalCores + 1);
  grant.memoryMB += 64;
  grant.storageMB += 32;

  cluster.machine.neuron.wBuffer.clear();
  cluster.brain.queueNeuronStateUploadForMachine(&cluster.machine);
  uint32_t uploads = 0;
  forEachMessageInBuffer(cluster.machine.neuron.wBuffer, [&](Message *frame) {
    if (NeuronTopic(frame->topic) != NeuronTopic::stateUpload) return;
    uploads += 1;
    neuron.dispatchBrainMessageForTest(frame);
  });
  const ContainerPlan *reported = neuron.pendingLaunchPlanForTest(starting.uuid);
  suite.expect(uploads == 1 && !neuron.brainCommandsRejectedForTest() && neuron.launchedContainerPlansForTest == 0 &&
                   reported != nullptr && reported->subscriptionPairings.map.contains(meshPairingTestService),
               "mesh_pending_launch_replay_with_new_pairing_is_admitted_and_reported");
  const bool drained = neuron.finishPendingContainerLaunch(starting.uuid, admission);
  const auto launched = neuron.lastLaunchedContainerPlanForTest.subscriptionPairings.map.find(meshPairingTestService);
  suite.expect(drained && neuron.launchedContainerPlansForTest == 1 &&
                   launched != neuron.lastLaunchedContainerPlanForTest.subscriptionPairings.map.end() &&
                   launched->second.size() == 1 && launched->second[0].secret == secret,
               "mesh_pending_launch_starts_with_the_pairing_made_while_it_waited");
  const ApplicationConfig& started = neuron.lastLaunchedContainerPlanForTest.config;
  suite.expect(started.nLogicalCores == spun.plan.config.nLogicalCores + 1 &&
                   started.sharedCPUMillis == grant.sharedCPUMillis &&
                   started.memoryMB == spun.plan.config.memoryMB + 64 &&
                   started.storageMB == spun.plan.config.storageMB + 32,
               "mesh_pending_launch_starts_at_the_size_resized_to_while_it_waited");

  cluster.brain.mesh->stopAllAdvertisments(&advertiser);
  cluster.forget(&starting, false);
}

static void testRepeatedMeshInventories(TestSuite& suite)
{
  ScopedRing scopedRing = {};
  MeshPairingTestCluster cluster(false);
  ContainerView advertiser = {};
  ContainerView subscriber = {};
  cluster.seed(advertiser, uint128_t(0x62441), 41);
  cluster.seed(subscriber, uint128_t(0x62442), 42);
  advertiser.subscriptions.clear();
  subscriber.advertisements.clear();
  for (ContainerView *member : {&advertiser, &subscriber})
  {
    cluster.deployment.containers.insert(member);
    cluster.brain.containers.insert_or_assign(member->uuid, member);
  }
  ContainerPlan advertiserPlan = advertiser.generatePlan(cluster.deployment.plan);
  ContainerPlan subscriberPlan = subscriber.generatePlan(cluster.deployment.plan);
  auto upload = [&] { cluster.upload(Vector<ContainerPlan> {advertiserPlan, subscriberPlan}); };
  auto *mesh = cluster.brain.mesh;
  upload();
  suite.expect(mesh->pairingSecretFor(&advertiser, &subscriber, meshPairingTestService) == 0,
               "mesh_follower_inventory_defers_pairing");

  cluster.brain.weAreMaster = true;
  cluster.machine.neuron.ioGeneration = 1;
  cluster.machine.pairingOverlayStreamGeneration = 1;
  advertiser.wormholeRuntimePendingMachines.clear();
  advertiser.runtimeReady = true;
  const uint128_t retired = 0x62440001;
  advertiserPlan.advertisementPairings.emplace(meshPairingTestService, retired, subscriber.meshAddress, meshPairingTestService);
  subscriberPlan.subscriptionPairings.emplace(meshPairingTestService, retired, advertiser.meshAddress, meshPairingTestService, meshPairingTestPort);
  upload();
  const uint128_t secret = mesh->pairingSecretFor(&advertiser, &subscriber, meshPairingTestService);
  suite.require(secret != 0 && advertiser.remainingSubscriberCapacity == 3,
                "mesh_master_inventory_charges_one_pairing");
  auto replacedInOrder = [&](NeuronTopic topic, uint128_t uuid) {
    const auto controls = cluster.queuedPairings(topic, uuid);
    return controls.size() == 2 && !controls[0].activate && controls[0].secret == retired &&
           controls[1].activate && controls[1].secret == secret;
  };
  suite.expect(replacedInOrder(NeuronTopic::advertisementPairing, advertiser.uuid) &&
                   replacedInOrder(NeuronTopic::subscriptionPairing, subscriber.uuid),
               "mesh_inventory_retires_the_reported_secret_before_sending_the_new_one");
  cluster.machine.neuron.wBuffer.clear();
  advertiserPlan.advertisementPairings.clear();
  subscriberPlan.subscriptionPairings.clear();
  advertiserPlan.advertisementPairings.map[meshPairingTestService].push_back(
      AdvertisementPairing(secret, subscriber.meshAddress, meshPairingTestService));
  subscriberPlan.subscriptionPairings.map[meshPairingTestService].push_back(
      SubscriptionPairing(secret, advertiser.meshAddress, meshPairingTestService, meshPairingTestPort));
  upload();
  suite.expect(advertiser.remainingSubscriberCapacity == 3 &&
                   mesh->pairingSecretFor(&advertiser, &subscriber, meshPairingTestService) == secret &&
                   cluster.queuedWithdrawals(NeuronTopic::subscriptionPairing, subscriber.uuid).empty() &&
                   cluster.queuedWithdrawals(NeuronTopic::advertisementPairing, advertiser.uuid).empty(),
               "mesh_repeat_inventory_keeps_live_pairing_and_capacity");
  // An advertiser can report a new port before a subscriber's older
  // inventory arrives. Replay and reconciliation must agree on the port.
  const uint16_t newPort = meshPairingTestPort + 1;
  advertiserPlan.advertisements.at(meshPairingTestService).port = newPort;
  auto& reported = subscriberPlan.subscriptionPairings.map.at(meshPairingTestService).front();
  reported.port = newPort;
  cluster.machine.neuron.wBuffer.clear();
  cluster.upload(Vector<ContainerPlan> {subscriberPlan, advertiserPlan});
  const auto first = cluster.queuedPairings(NeuronTopic::subscriptionPairing, subscriber.uuid);
  suite.expect(std::none_of(first.begin(), first.end(), [&](const auto& control) {
                 return !control.activate && control.port == newPort;
               }),
               "mesh_subscriber_first_inventory_keeps_the_newly_reported_port");
  cluster.machine.neuron.wBuffer.clear();
  upload();
  suite.expect(cluster.queuedPairings(NeuronTopic::subscriptionPairing, subscriber.uuid).empty(),
               "mesh_current_port_inventory_never_withdraws_the_replayed_endpoint");
  cluster.machine.neuron.wBuffer.clear();
  reported.port = meshPairingTestPort;
  // Model the completed route sync so the replacement can be activated.
  advertiser.wormholeRuntimePendingMachines.clear();
  advertiser.runtimeReady = true;
  upload();
  auto controls = cluster.queuedPairings(NeuronTopic::subscriptionPairing, subscriber.uuid);
  suite.expect(controls.size() == 2 && !controls[0].activate && controls[0].port == meshPairingTestPort &&
                   controls[0].secret == secret && controls[1].activate && controls[1].port == newPort &&
                   controls[1].secret == secret,
               "mesh_late_port_report_replaces_only_the_old_endpoint");
  // A master that steps down keeps the pairings its processes hold. It can
  // then receive replicated runtime state, which resets capacity: the reset
  // counts the pairings still held, so a later promotion returns each once.
  cluster.machine.neuron.fslot = -1;
  cluster.brain.forfeitMasterStatus();
  suite.expect(advertiser.remainingSubscriberCapacity == 3 &&
                   mesh->pairingSecretFor(&advertiser, &subscriber, meshPairingTestService) == secret,
               "mesh_step_down_keeps_the_pairings_processes_hold");
  cluster.brain.applyReplicatedContainerRuntimeState(cluster.replicated(advertiser));
  suite.expect(advertiser.remainingSubscriberCapacity == 3,
               "mesh_replicated_state_after_step_down_counts_held_pairings");
  mesh->discardPairings();
  mesh->discardPairings();
  suite.expect(advertiser.remainingSubscriberCapacity == 4,
               "mesh_repeat_inventory_discard_returns_capacity_once");
  cluster.forget(&advertiser, false);
  cluster.forget(&subscriber, false);
}

static void testPromotionInventoryBarrier(TestSuite& suite)
{
  for (bool advertiserFirst : {false, true})
  for (MachineState outcome : {MachineState::healthy, MachineState::hardwareFailure, MachineState::decommissioning})
  {
    ScopedRing scopedRing = {};
    MeshPairingTestCluster cluster(true);
    TestBrain& brain = cluster.brain;
    Mesh& mesh = *brain.mesh;
    Machine peer = {};
    peer.uuid = 0x62402;
    peer.private4 = 0x0A000062;
    peer.fragment = 0x1262;
    peer.state = MachineState::healthy;
    peer.runtimeReady = true;
    peer.rack = &cluster.rack;
    peer.neuron.machine = &peer;
    peer.neuron.isFixedFile = true;
    peer.neuron.fslot = 62;
    peer.neuron.connected = true;
    brain.machines.insert(&peer);
    brain.machinesByUUID.insert_or_assign(peer.uuid, &peer);
    brain.neurons.insert(&peer.neuron);

    ContainerView advertiser = {}, subscriber = {};
    cluster.seed(advertiser, 0x62451, 51, advertiserFirst ? nullptr : &peer);
    cluster.seed(subscriber, 0x62452, 52, advertiserFirst ? &peer : nullptr);
    advertiser.subscriptions.clear();
    subscriber.advertisements.clear();
    for (ContainerView *member : {&advertiser, &subscriber})
    {
      cluster.deployment.containers.insert(member);
      brain.containers.insert_or_assign(member->uuid, member);
      member->machine->upsertContainerIndexEntry(member->deploymentID, member);
    }
    advertiser.remainingSubscriberCapacity = 4;
    mesh.logAdvertisement(&advertiser, meshPairingTestService, true);
    mesh.logSubscription(&subscriber, meshPairingTestService, SubscriptionNature::any, true);
    const uint128_t secret = 0x62450001;
    ContainerPlan offer = advertiser.generatePlan(cluster.deployment.plan);
    ContainerPlan request = subscriber.generatePlan(cluster.deployment.plan);
    offer.advertisementPairings.map[meshPairingTestService].push_back(
        AdvertisementPairing(secret, subscriber.meshAddress, meshPairingTestService));
    request.subscriptionPairings.map[meshPairingTestService].push_back(
        SubscriptionPairing(secret, advertiser.meshAddress, meshPairingTestService, meshPairingTestPort));
    // Drive the inventory finalizer directly, without resuming deployment scheduling.
    brain.ignited = false;
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
    brain.persistedMachineInventoryEnumerated = true;
    brain.recoveringPersistedNeuronInventory = true;
    const NeuronTopic topic = advertiserFirst ? NeuronTopic::advertisementPairing : NeuronTopic::subscriptionPairing;
    const uint128_t localUUID = advertiserFirst ? advertiser.uuid : subscriber.uuid;
    // Neither stale readiness nor a temporary loss proves absence.
    for (MachineState pending : {MachineState::healthy, MachineState::missing})
    {
      peer.state = pending;
      cluster.upload(advertiserFirst ? offer : request);
      String blocker;
      suite.expect(!brain.finalizePersistedNeuronInventoryRecovery(&blocker) &&
                       blocker == "live machine inventory is not authoritative"_ctv &&
                       !brain.recoveredNeuronPairingsUnified && mesh.bootingPairingCount() == 1 &&
                       advertiser.remainingSubscriberCapacity == (advertiserFirst ? 3 : 4) &&
                       cluster.queuedWithdrawals(topic, localUUID).empty(),
                   "mesh_promotion_waits_for_live_peer_without_withdrawal_or_double_charge");
    }
    peer.state = outcome;
    if (outcome == MachineState::healthy)
    {
      cluster.uploadFrom(peer, {advertiserFirst ? request : offer});
      // Keep the recovery barrier open after the mesh has been rebuilt.
      advertiser.wormholeRuntimePendingMachines.insert(cluster.machine.fragment);
    }
    String blocker;
    (void)brain.finalizePersistedNeuronInventoryRecovery(&blocker);
    const auto withdrawals = cluster.queuedWithdrawals(topic, localUUID);
    const uint128_t paired = mesh.pairingSecretFor(&advertiser, &subscriber, meshPairingTestService);
    suite.expect(brain.recoveredNeuronPairingsUnified && mesh.bootingPairingCount() == 0,
                 "mesh_promotion_unifies_after_peer_reports_or_retires");
    if (outcome != MachineState::healthy)
      suite.expect(paired == 0 && advertiser.remainingSubscriberCapacity == 4 &&
                       withdrawals.size() == 1 && withdrawals[0] == secret,
                   "mesh_promotion_does_not_pair_again_with_a_terminal_nonreporter");
    else
    {
      suite.expect(paired == secret && advertiser.remainingSubscriberCapacity == 3 && withdrawals.empty() &&
                       cluster.queuedWithdrawals(advertiserFirst ? NeuronTopic::subscriptionPairing : NeuronTopic::advertisementPairing,
                                                 advertiserFirst ? subscriber.uuid : advertiser.uuid, &peer).empty(),
                   "mesh_promotion_preserves_late_live_pair_and_one_charge");
      suite.expect(brain.recoveringPersistedNeuronInventory &&
                       blocker == "recovered wormhole runtime acknowledgement is pending or failed"_ctv,
                   "mesh_recovery_waits_for_route_ack_after_unification");
      brain.discardPersistedMachineStateUploadInventory(&cluster.machine);
      cluster.upload(advertiserFirst ? offer : request);
      suite.expect(brain.persistedMachineInventoryUploaded.contains(cluster.machine.uuid) &&
                       mesh.bootingPairingCount() == 0 && advertiser.remainingSubscriberCapacity == 3 &&
                       mesh.pairingSecretFor(&advertiser, &subscriber, meshPairingTestService) == secret &&
                       cluster.queuedWithdrawals(topic, localUUID).empty(),
                   advertiserFirst ? "mesh_post_unification_offer_does_not_recharge" :
                                     "mesh_post_unification_request_does_not_reopen_collection");
    }
    mesh.discardPairings();
    mesh.discardPairings();
    suite.expect(advertiser.remainingSubscriberCapacity == 4 &&
                     cluster.queuedWithdrawals(topic, localUUID).size() == withdrawals.size(),
                 "mesh_promotion_discard_is_silent_and_idempotent");
    cluster.forget(&advertiser, false);
    cluster.forget(&subscriber, false);
    brain.neurons.erase(&peer.neuron);
    brain.machinesByUUID.erase(peer.uuid);
    brain.machines.erase(&peer);
  }
}

// A master can lose authority and win it back with no other master in between.
// Its plans became deployments at its first promotion, so no plan is left to
// start an inventory recovery: the pairings its processes hold must survive.
// Without them every inventory looked stale, and each live pairing was
// withdrawn and made again under a new secret.
enum class MeshReelection { nonDurableSingleBrain, quorumLoss, recoveryBeforeUnification, recoveryAfterUnification };

static void testReelectedMasterKeepsLivePairings(TestSuite& suite, MeshReelection cause)
{
  const bool recovering = cause == MeshReelection::recoveryBeforeUnification ||
      cause == MeshReelection::recoveryAfterUnification;
  ScopedRing scopedRing = {};
  TestNeuron self = {};
  self.uuid = 0x100;
  NeuronBase *savedNeuron = thisNeuron;
  thisNeuron = &self;
  char socketPath[108] = {};
  std::snprintf(socketPath, sizeof(socketPath), "/tmp/prodigy-mesh-reelection-%d.sock", int(getpid()));
  const char *oldSocketPath = std::getenv("PRODIGY_MOTHERSHIP_SOCKET");
  const bool hadSocketPath = oldSocketPath != nullptr;
  std::string savedSocketPath = oldSocketPath ? oldSocketPath : "";
  ::setenv("PRODIGY_MOTHERSHIP_SOCKET", socketPath, 1);
  {
    MeshPairingTestCluster cluster(true);
    TestBrain& brain = cluster.brain;
    Mesh& mesh = *brain.mesh;
    Machine& machine = cluster.machine;
    brain.noMasterYet = false;
    brain.hasCompletedInitialMasterElection = true;
    brain.brainConfig.clusterUUID = 0x62470;
    brain.boottimens = 10;
    // Drive the inventory finalizer directly, without scheduling.
    brain.ignited = !recovering;
    brain.persistedMachineInventoryEnumerated = true;
    machine.neuron.ioGeneration = 1;
    machine.pairingOverlayStreamGeneration = 1;

    // An interrupted recovery holds a half from each of two machines.
    Machine peer = {};
    Machine *subscriberMachine = &machine;
    if (recovering)
    {
      subscriberMachine = &peer;
      peer.uuid = 0x62403;
      peer.private4 = 0x0A000063;
      peer.fragment = 0x1263;
      peer.state = MachineState::healthy;
      peer.runtimeReady = true;
      peer.rack = &cluster.rack;
      peer.neuron.machine = &peer;
      peer.neuron.isFixedFile = true;
      peer.neuron.fslot = 62;
      peer.neuron.connected = true;
      peer.neuron.ioGeneration = 1;
      peer.pairingOverlayStreamGeneration = 1;
      brain.machines.insert(&peer);
      brain.machinesByUUID.insert_or_assign(peer.uuid, &peer);
      brain.neurons.insert(&peer.neuron);
    }
    ContainerView advertiser = {}, subscriber = {};
    cluster.seed(advertiser, 0x62471, 71);
    cluster.seed(subscriber, 0x62472, 72, subscriberMachine);
    advertiser.subscriptions.clear();
    subscriber.advertisements.clear();
    for (ContainerView *member : {&advertiser, &subscriber})
    {
      cluster.deployment.containers.insert(member);
      brain.containers.insert_or_assign(member->uuid, member);
      member->machine->upsertContainerIndexEntry(member->deploymentID, member);
    }
    advertiser.remainingSubscriberCapacity = 4;
    mesh.logAdvertisement(&advertiser, meshPairingTestService, recovering);
    mesh.logSubscription(&subscriber, meshPairingTestService, SubscriptionNature::any, recovering);
    const uint128_t secret = recovering ? uint128_t(0x62470001)
                                        : mesh.pairingSecretFor(&advertiser, &subscriber, meshPairingTestService);
    ContainerPlan offer = advertiser.generatePlan(cluster.deployment.plan);
    ContainerPlan request = subscriber.generatePlan(cluster.deployment.plan);
    offer.advertisementPairings.clear();
    request.subscriptionPairings.clear();
    offer.advertisementPairings.map[meshPairingTestService].push_back(
        AdvertisementPairing(secret, subscriber.meshAddress, meshPairingTestService));
    request.subscriptionPairings.map[meshPairingTestService].push_back(
        SubscriptionPairing(secret, advertiser.meshAddress, meshPairingTestService, meshPairingTestPort));
    auto durable = [&] {
      brain.masterAuthorityRuntimeStateDurable = true;
      brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
    };
    if (recovering)
    {
      brain.recoveringPersistedNeuronInventory = true;
      cluster.upload(offer);
      cluster.uploadFrom(peer, {request});
      if (cause == MeshReelection::recoveryAfterUnification)
      {
        // The recovery stays open after the mesh has been rebuilt.
        durable();
        advertiser.wormholeRuntimePendingMachines.insert(machine.fragment);
        (void)brain.finalizePersistedNeuronInventoryRecovery();
        advertiser.wormholeRuntimePendingMachines.clear();
      }
      suite.require(brain.recoveringPersistedNeuronInventory &&
                        brain.recoveredNeuronPairingsUnified == (cause == MeshReelection::recoveryAfterUnification) &&
                        advertiser.remainingSubscriberCapacity == 3,
                    "mesh_reelection_fixture_interrupts_recovery");
    }
    else
      suite.require(secret != 0 && brain.deploymentPlans.empty(), "mesh_reelection_fixture_serves_a_pairing");

    // The forfeit closes the Neuron streams. The second machine's close is
    // still in flight at the election, so its earlier report is not yet gone.
    machine.neuron.fslot = -1;
    machine.neuron.connected = false;
    BrainView peers[2] = {};
    if (cause == MeshReelection::quorumLoss)
    {
      brain.nBrains = 3;
      for (uint32_t index = 0; index < 2; ++index)
      {
        peers[index].uuid = 0x200 + index;
        peers[index].boottimens = 20 + index;
        peers[index].version = ProdigyBinaryVersion;
        peers[index].registrationFresh = true;
        peers[index].connected = true;
        peers[index].isFixedFile = true;
        peers[index].fslot = 50 + index;
        brain.brains.insert(&peers[index]);
      }
      for (BrainView& brainPeer : peers) brain.brainMissing(&brainPeer);
    }
    else if (cause == MeshReelection::nonDurableSingleBrain)
    {
      brain.masterAuthorityRuntimeStateDurable = false;
      (void)brain.stepDownForNonDurableLegacyAuthority(1'000);
      (void)brain.stepDownForNonDurableLegacyAuthority(1'000 + Brain::legacyAuthorityDurabilityLimitMs);
    }
    else
      brain.forfeitMasterStatus();
    suite.require(!brain.weAreMaster && brain.noMasterYet, "mesh_reelection_fixture_steps_down");
    suite.expect(mesh.bootingPairingCount() == 0 &&
                     advertiser.remainingSubscriberCapacity == (cause == MeshReelection::recoveryBeforeUnification ? 4 : 3),
                 "mesh_step_down_releases_only_collected_halves");

    suite.require(Ring::socketIsClosing(&peer.neuron) == recovering, "mesh_reelection_fixture_leaves_a_close_in_flight");

    // The stream returns with the election, before any inventory.
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = 61;
    machine.neuron.connected = true;
    machine.neuron.ioGeneration = 2;
    machine.pairingOverlayStreamGeneration = 2;
    if (cause == MeshReelection::quorumLoss)
    {
      for (uint32_t index = 0; index < 2; ++index)
      {
        peers[index].quarantined = false;
        peers[index].registrationFresh = true;
        peers[index].connected = true;
        peers[index].isFixedFile = true;
        peers[index].fslot = 50 + index;
      }
      brain.deriveMasterBrain(false);
    }
    else if (cause == MeshReelection::nonDurableSingleBrain)
    {
      durable();
      brain.driveNonDurableStepDownRecovery(200'000);
    }
    else
      (void)brain.selfElectAsMasterForTest("mesh-reelection");
    suite.require(brain.weAreMaster, "mesh_reelection_fixture_wins_authority_back");
    suite.expect(brain.recoveringPersistedNeuronInventory == recovering &&
                     (!recovering || (!brain.recoveredNeuronPairingsUnified && brain.persistedMachineInventoryUploaded.empty())),
                 recovering ? "mesh_reelection_restarts_the_interrupted_inventory_collection"
                            : "mesh_reelection_without_plans_needs_no_inventory_barrier");
    machine.neuron.wBuffer.clear();
    peer.neuron.wBuffer.clear();
    if (recovering)
    {
      // Nothing is unified until the second machine reports again: its half
      // is gone, and the first half alone would be withdrawn.
      cluster.upload(offer);
      durable();
      suite.expect(!brain.finalizePersistedNeuronInventoryRecovery() && !brain.recoveredNeuronPairingsUnified &&
                       mesh.bootingPairingCount() == 1 &&
                       cluster.queuedWithdrawals(NeuronTopic::advertisementPairing, advertiser.uuid).empty(),
                   std::string("mesh_reelection_waits_for_every_machine_again_") + std::to_string(int(cause)));
      // Its close completes, and it reports on a new stream.
      brain.closeHandler(&peer.neuron);
      peer.neuron.isFixedFile = true;
      peer.neuron.fslot = 63;
      peer.neuron.connected = true;
      peer.runtimeReady = true;
      peer.pairingOverlayStreamGeneration = peer.neuron.ioGeneration;
      cluster.uploadFrom(peer, {request});
    }
    else
      cluster.upload(Vector<ContainerPlan> {offer, request});
    if (recovering)
    {
      (void)brain.finalizePersistedNeuronInventoryRecovery();
      suite.expect(brain.recoveredNeuronPairingsUnified, "mesh_reelection_unifies_the_fresh_inventories");
    }
    bool rekeyed = false;
    for (const auto& control : cluster.queuedPairings(NeuronTopic::advertisementPairing, advertiser.uuid))
      rekeyed |= !control.activate || control.secret != secret;
    for (const auto& control : cluster.queuedPairings(NeuronTopic::subscriptionPairing, subscriber.uuid, subscriberMachine))
      rekeyed |= !control.activate || control.secret != secret;
    suite.expect(!rekeyed && mesh.pairingSecretFor(&advertiser, &subscriber, meshPairingTestService) == secret &&
                     advertiser.remainingSubscriberCapacity == 3 && mesh.bootingPairingCount() == 0 &&
                     brain.containers.contains(advertiser.uuid) && brain.containers.contains(subscriber.uuid) &&
                     cluster.deployment.containers.size() == 2,
                 std::string("mesh_reelected_master_keeps_live_pairings_") + std::to_string(int(cause)));

    machine.neuron.fslot = peer.neuron.fslot = -1;
    machine.neuron.connected = peer.neuron.connected = false;
    brain.forfeitMasterStatus();
    for (BrainView& brainPeer : peers) brain.brains.erase(&brainPeer);
    cluster.forget(&advertiser, false);
    cluster.forget(&subscriber, false);
    brain.neurons.erase(&peer.neuron);
    brain.machinesByUUID.erase(peer.uuid);
    brain.machines.erase(&peer);
  }
  thisNeuron = savedNeuron;
  ::unlink(socketPath);
  if (hadSocketPath) ::setenv("PRODIGY_MOTHERSHIP_SOCKET", savedSocketPath.c_str(), 1);
  else ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
}

// Clients are given a new advertiser before they leave the old one: a member
// that appears takes its share, and one about to stop hands its clients over.
struct PairingHandoverFixture {
  MeshPairingTestCluster cluster;
  ContainerView first = {}, second = {};
  ContainerView clients[4] = {};

  explicit PairingHandoverFixture(bool neuronRunsOurBundle = true) : cluster(true)
  {
    cluster.deployment.state = DeploymentState::running;
    cluster.machine.neuron.answersMonitoring = neuronRunsOurBundle;
    add(first, uint128_t(0x62511), 31, true);
    add(second, uint128_t(0x62512), 32, true);
    for (uint8_t index = 0; index < 4; ++index) add(clients[index], uint128_t(0x62521 + index), uint8_t(41 + index), false);
    mesh().advertise(meshPairingTestService, &first, meshPairingTestPort, true);
    for (ContainerView& client : clients) mesh().subscribe(meshPairingTestService, &client, SubscriptionNature::any, true);
  }

  ~PairingHandoverFixture()
  {
    for (ContainerView& client : clients) cluster.forget(&client, false);
    cluster.forget(&first, false);
    cluster.forget(&second, false);
  }

  void add(ContainerView& member, uint128_t uuid, uint8_t fragment, bool advertiser)
  {
    cluster.seed(member, uuid, fragment);
    member.remainingSubscriberCapacity = 16;
    if (advertiser) member.subscriptions.clear();
    else member.advertisements.clear();
    // The clients belong to another application, whose state holds nothing up.
    if (advertiser) cluster.deployment.containers.insert(&member);
    cluster.brain.containers.insert_or_assign(uuid, &member);
  }

  Mesh& mesh(void) { return *cluster.brain.mesh; }
  uint32_t load(ContainerView& advertiser) { return advertiser.advertisingTo.countEntriesFor(meshPairingTestService); }
  uint32_t pairings(ContainerView& client) { return client.subscribedTo.countEntriesFor(meshPairingTestService); }

  // Every client always holds a pairing.
  bool served(void)
  {
    for (ContainerView& client : clients)
      if (pairings(client) == 0) return false;
    return true;
  }

  uint32_t notices(void)
  {
    uint32_t count = 0;
    forEachMessageInBuffer(cluster.machine.neuron.wBuffer, [&](Message *message) {
      count += NeuronTopic(message->topic) == NeuronTopic::pairingHandover &&
          ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal());
    });
    return count;
  }

  void answer(const BrainBase::PairingSwap& swap, bool confirmed)
  {
    String frame = {};
    const uint128_t subscriber = swap.subscriber, retiring = swap.retiring;
    cluster.brain.neuronHandler(&cluster.machine.neuron, buildNeuronMessage(frame, NeuronTopic::pairingHandover, subscriber,
                                                                         retiring, uint8_t(confirmed)));
  }
};

static void testPairingHandover(TestSuite& suite)
{
  constexpr int64_t start = 1'000;
  constexpr int64_t settled = start + prodigyPairingRebalanceSettleMs;
  {
    ScopedRing ring = {};
    PairingHandoverFixture fixture;
    TestBrain& brain = fixture.cluster.brain;
    suite.require(fixture.load(fixture.first) == 4 && brain.isActiveMaster(), "handover_fixture_pairs_every_client_with_the_first_member");
    brain.drivePairingHandovers(start);
    suite.expect(fixture.mesh().unevenServices.empty() && brain.pairingSwaps.empty(), "handover_ignores_a_service_with_one_advertiser");

    fixture.mesh().advertise(meshPairingTestService, &fixture.second, meshPairingTestPort, true);
    fixture.second.state = ContainerState::scheduled;
    brain.drivePairingHandovers(start - 500);
    fixture.second.state = ContainerState::healthy;
    brain.drivePairingHandovers(start);
    brain.drivePairingHandovers(settled - 1);
    suite.expect(brain.pairingSwaps.empty() && fixture.load(fixture.second) == 0, "handover_rebalances_only_once_every_member_has_served_for_a_while");
    for (ContainerView& client : fixture.clients) client.state = ContainerState::crashedRestarting;
    brain.drivePairingHandovers(settled);
    suite.expect(brain.pairingSwaps.empty() && fixture.mesh().unevenServices.contains(meshPairingTestService),
                 "handover_waits_for_a_client_that_is_restarting");
    for (ContainerView& client : fixture.clients) client.state = ContainerState::healthy;
    brain.drivePairingHandovers(settled);
    brain.drivePairingHandovers(settled + 1);
    if (!suite.require(brain.pairingSwaps.size() == 1, "handover_moves_a_small_batch_at_a_time")) return;
    suite.expect(fixture.load(fixture.first) == 4 && fixture.load(fixture.second) == 1 && fixture.notices() == 1 && fixture.served(),
                 "handover_pairs_the_new_member_before_the_old_pairing_goes");
    fixture.answer(brain.pairingSwaps[0], true);
    suite.expect(brain.pairingSwaps.empty() && fixture.load(fixture.first) == 3 && fixture.load(fixture.second) == 1 && fixture.served(),
                 "handover_withdraws_the_old_pairing_once_the_client_confirms");

    // The next client takes no part: it keeps both for the fixed overlap.
    brain.drivePairingHandovers(settled + 2);
    if (!suite.require(brain.pairingSwaps.size() == 1, "handover_moves_the_next_client")) return;
    const int64_t overlapEnds = settled + 2 + prodigyPairingHandoverOverlapMs;
    brain.notePairingHandoverAnswer(&fixture.cluster.machine, brain.pairingSwaps[0].subscriber, brain.pairingSwaps[0].retiring, false, settled + 3);
    brain.drivePairingHandovers(overlapEnds - 1);
    suite.expect(brain.pairingSwaps.size() == 1 && fixture.load(fixture.first) == 3, "handover_keeps_both_pairings_during_the_overlap");
    brain.drivePairingHandovers(overlapEnds);
    suite.expect(brain.pairingSwaps.empty() && fixture.load(fixture.first) == 2 && fixture.load(fixture.second) == 2 && fixture.served() &&
                     fixture.mesh().unevenServices.empty() && fixture.first.remainingSubscriberCapacity == 14 &&
                     fixture.second.remainingSubscriberCapacity == 14,
                 "handover_stops_when_no_move_narrows_the_difference");
  }
  {
    ScopedRing ring = {};
    PairingHandoverFixture fixture;
    TestBrain& brain = fixture.cluster.brain;
    fixture.mesh().advertise(meshPairingTestService, &fixture.second, meshPairingTestPort, true);
    brain.drivePairingHandovers(start);
    brain.drivePairingHandovers(settled);
    if (!suite.require(brain.pairingSwaps.size() == 1, "handover_cancel_fixture_moves_a_client")) return;
    const auto swap = brain.pairingSwaps[0];
    ContainerView *client = brain.pairingContainer(swap.subscriber);
    fixture.mesh().stopAllAdvertisments(&fixture.second);
    brain.drivePairingHandovers(settled + prodigyPairingHandoverDeadlineMs);
    suite.expect(brain.pairingSwaps.empty() && fixture.served() && fixture.pairings(*client) == 1 &&
                     fixture.mesh().pairingSecretFor(&fixture.first, client, meshPairingTestService) == swap.retiring,
                 "handover_leaves_the_client_where_it_was_when_the_new_member_goes");

    // A member that stops serving mid-move does not get the client either.
    fixture.mesh().advertise(meshPairingTestService, &fixture.second, meshPairingTestPort, true);
    suite.require(brain.startPairingSwap(&fixture.first, &fixture.second, client, meshPairingTestService, settled), "handover_starts_again");
    fixture.second.state = ContainerState::crashedRestarting;
    brain.drivePairingHandovers(settled + prodigyPairingHandoverDeadlineMs);
    suite.expect(brain.pairingSwaps.empty() && fixture.mesh().pairingSecretFor(&fixture.first, client, meshPairingTestService) == swap.retiring &&
                     fixture.mesh().pairingSecretFor(&fixture.second, client, meshPairingTestService) == 0,
                 "handover_is_cancelled_when_the_new_member_is_not_serving");
  }
  {
    ScopedRing ring = {};
    PairingHandoverFixture fixture(false);
    TestBrain& brain = fixture.cluster.brain;
    uint32_t resumed = 0;
    brain.drainPairings(&fixture.first, start, [&] { resumed += 1; });
    suite.expect(resumed == 1 && fixture.load(fixture.first) == 4, "handover_drain_does_not_wait_without_another_member");

    fixture.mesh().advertise(meshPairingTestService, &fixture.second, meshPairingTestPort, true);
    fixture.first.inPlaceUpdateReceiptPending = true;
    brain.drainPairings(&fixture.first, start, [&] { resumed += 1; });
    suite.expect(resumed == 1 && fixture.load(fixture.first) == 4 && fixture.load(fixture.second) == 4 && fixture.notices() == 0,
                 "handover_drain_pairs_every_client_elsewhere_first");
    ContainerView late = {};
    fixture.add(late, uint128_t(0x62531), 51, false);
    fixture.second.remainingSubscriberCapacity = -4;
    fixture.mesh().subscribe(meshPairingTestService, &late, SubscriptionNature::any, true);
    suite.expect(fixture.mesh().pairingSecretFor(&fixture.second, &late, meshPairingTestService) != 0,
                 "handover_gives_a_draining_member_no_new_client");
    brain.drivePairingHandovers(start + prodigyPairingHandoverOverlapMs - 1);
    suite.expect(resumed == 1 && fixture.load(fixture.first) == 4, "handover_drain_waits_for_its_clients");
    brain.drivePairingHandovers(start + prodigyPairingHandoverOverlapMs);
    suite.expect(resumed == 2 && fixture.load(fixture.first) == 0 && fixture.load(fixture.second) == 5 && fixture.served() &&
                     brain.pairingDrains.empty(),
                 "handover_drain_resumes_once_every_client_left");
    fixture.cluster.forget(&late, false);
  }
}

// The Neuron streams close with the role, but a frame can already be read. A
// kill receipt, for one, would resume the rollout that waits for it.
static void testNeuronFramesAreDroppedWithoutTheRole(TestSuite& suite)
{
  ScopedRing scopedRing = {};
  MeshPairingTestCluster cluster(true);
  TestBrain& brain = cluster.brain;
  const uint128_t uuid = 0x62481;
  auto *stopping = new ContainerView();
  cluster.seed(*stopping, uuid, 81);
  stopping->subscriptions.clear();
  stopping->advertisements.clear();
  stopping->state = ContainerState::destroying;
  brain.containers.insert_or_assign(uuid, stopping);
  cluster.machine.upsertContainerIndexEntry(stopping->deploymentID, stopping);
  cluster.deployment.waitingOnContainers.insert_or_assign(stopping, ContainerState::destroyed);

  NeuronView& neuron = cluster.machine.neuron;
  neuron.rBuffer.reserve(8_KB);
  auto receive = [&] {
    String frame = {};
    Message::construct(frame, NeuronTopic::killContainer, uuid);
    std::memcpy(neuron.rBuffer.pTail(), frame.data(), frame.size());
    neuron.pendingRecv = true;
    brain.recvHandler(&neuron, int(frame.size()));
  };
  brain.weAreMaster = false;
  receive();
  suite.expect(brain.containers.contains(uuid) && cluster.deployment.waitingOnContainers.size() == 1 &&
                   neuron.rBuffer.outstandingBytes() == 0,
               "neuron_frame_after_the_role_is_dropped");
  brain.weAreMaster = true;
  receive();
  suite.expect(!brain.containers.contains(uuid) && cluster.deployment.waitingOnContainers.empty(),
               "neuron_frame_with_the_role_is_handled");
}

// A serving master can also restart its own inventory recovery. The pairings it
// holds are charged already, so they go before the inventories restore them,
// and the barrier waits for those inventories, not for earlier ones.
static void testRestartedInventoryRecoveryChargesPairingsOnce(TestSuite& suite)
{
  ScopedRing scopedRing = {};
  MeshPairingTestCluster cluster(true);
  TestBrain& brain = cluster.brain;
  Mesh& mesh = *brain.mesh;
  brain.ignited = false;
  brain.persistedMachineInventoryEnumerated = true;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
  cluster.machine.neuron.ioGeneration = 1;
  cluster.machine.pairingOverlayStreamGeneration = 1;
  ContainerView advertiser = {}, subscriber = {};
  cluster.seed(advertiser, 0x62481, 81);
  cluster.seed(subscriber, 0x62482, 82);
  advertiser.subscriptions.clear();
  subscriber.advertisements.clear();
  for (ContainerView *member : {&advertiser, &subscriber})
  {
    cluster.deployment.containers.insert(member);
    brain.containers.insert_or_assign(member->uuid, member);
    cluster.machine.upsertContainerIndexEntry(member->deploymentID, member);
  }
  advertiser.remainingSubscriberCapacity = 4;
  mesh.logAdvertisement(&advertiser, meshPairingTestService, false);
  mesh.logSubscription(&subscriber, meshPairingTestService, SubscriptionNature::any, false);
  const uint128_t secret = mesh.pairingSecretFor(&advertiser, &subscriber, meshPairingTestService);
  ContainerPlan offer = advertiser.generatePlan(cluster.deployment.plan);
  ContainerPlan request = subscriber.generatePlan(cluster.deployment.plan);
  offer.advertisementPairings.clear();
  request.subscriptionPairings.clear();
  offer.advertisementPairings.map[meshPairingTestService].push_back(
      AdvertisementPairing(secret, subscriber.meshAddress, meshPairingTestService));
  request.subscriptionPairings.map[meshPairingTestService].push_back(
      SubscriptionPairing(secret, advertiser.meshAddress, meshPairingTestService, meshPairingTestPort));
  cluster.upload(Vector<ContainerPlan> {offer, request});
  suite.require(secret != 0 && advertiser.remainingSubscriberCapacity == 3 &&
                    brain.persistedMachineInventoryUploaded.contains(cluster.machine.uuid),
                "mesh_restarted_recovery_fixture_serves_a_pairing");

  brain.recollectPersistedNeuronInventory();
  cluster.machine.neuron.wBuffer.clear();
  suite.expect(advertiser.remainingSubscriberCapacity == 4 && !brain.finalizePersistedNeuronInventoryRecovery() &&
                   !brain.recoveredNeuronPairingsUnified,
               "mesh_restarted_recovery_waits_for_fresh_inventories");
  cluster.upload(Vector<ContainerPlan> {offer, request});
  (void)brain.finalizePersistedNeuronInventoryRecovery();
  suite.expect(brain.recoveredNeuronPairingsUnified && advertiser.remainingSubscriberCapacity == 3 &&
                   mesh.pairingSecretFor(&advertiser, &subscriber, meshPairingTestService) == secret &&
                   cluster.queuedWithdrawals(NeuronTopic::advertisementPairing, advertiser.uuid).empty() &&
                   cluster.queuedWithdrawals(NeuronTopic::subscriptionPairing, subscriber.uuid).empty(),
               "mesh_restarted_recovery_charges_a_pairing_once");
  cluster.forget(&advertiser, false);
  cluster.forget(&subscriber, false);
}

// A Brain can come back as master with views of members that another master
// retired since: work it planned itself, or the last state replicated to it.
// The inventories prove them gone, and recovery must be able to forget them.
struct RetiredElsewhereFixture {
  ScopedRing ring = {};
  MeshPairingTestCluster cluster;
  ScopedSoleBrainTopology topology;
  ApplicationDeployment& deployment = cluster.deployment;

  RetiredElsewhereFixture() : cluster(true), topology(cluster.brain, cluster.machine.uuid)
  {
    deployment.state = DeploymentState::running;
  }

  ContainerView *add(ApplicationDeployment& owner, uint128_t uuid, uint8_t fragment)
  {
    auto *member = new ContainerView();
    cluster.seed(*member, uuid, fragment);
    member->subscriptions.clear();
    member->advertisements.clear();
    member->deploymentID = owner.plan.config.deploymentID();
    owner.containers.insert(member);
    cluster.brain.containers.insert_or_assign(uuid, member);
    cluster.machine.upsertContainerIndexEntry(member->deploymentID, member);
    owner.nTargetBase += 1;
    owner.nDeployedBase += 1;
    owner.nHealthyBase += 1;
    owner.countPerMachine[&cluster.machine] += 1;
    owner.countPerRack[&cluster.rack] += 1;
    return member;
  }

  // Leaves the scheduler of owner waiting for retiring to drain.
  void suspendOnDrain(ApplicationDeployment& owner, ContainerView *retiring, ContainerView *staying)
  {
    Wormhole endpoint = {};
    endpoint.layer4 = IPPROTO_TCP;
    endpoint.externalPort = 443;
    endpoint.externalAddress = IPAddress("198.18.0.2", false);
    for (ContainerView *member : {retiring, staying})
    {
      member->wormholes.push_back(endpoint);
      member->wormholeRuntimeRevision.assign("5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b"_ctv);
    }
    owner.toSchedule.push_back(owner.planStatelessDestruction(retiring, "test"));
    owner.schedule(nullptr);
  }

  // Every inventory of this machine from here on lists only these members.
  bool recover(const Vector<ContainerPlan>& present)
  {
    TestBrain& brain = cluster.brain;
    brain.ignited = false; // drive the finalizer directly
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.persistedMachineInventoryEnumerated = true;
    brain.recoveringPersistedNeuronInventory = true;
    bool recovered = false;
    for (uint32_t round = 0; round < 4 && recovered == false; ++round)
    {
      brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
      cluster.upload(present);
      recovered = brain.finalizePersistedNeuronInventoryRecovery();
    }
    return recovered;
  }

  static uint32_t frames(NeuronView& neuron, NeuronTopic topic)
  {
    uint32_t count = 0;
    forEachMessageInBuffer(neuron.wBuffer, [&](Message *message) { count += NeuronTopic(message->topic) == topic; });
    return count;
  }

  uint32_t kills(void)
  {
    return frames(cluster.machine.neuron, NeuronTopic::killContainer);
  }

  ~RetiredElsewhereFixture()
  {
    Vector<ContainerView *> left = {};
    for (ContainerView *member : deployment.containers) left.push_back(member);
    for (ContainerView *member : left) cluster.forget(member, true);
  }
};

static void testRecoveryForgetsMembersRetiredElsewhere(TestSuite& suite)
{
  enum class Last { planned, retiring, destroying };
  for (Last last : {Last::planned, Last::retiring, Last::destroying})
  {
    RetiredElsewhereFixture fixture;
    ApplicationDeployment& deployment = fixture.deployment;
    const uint128_t uuid = 0x62611;
    ContainerView *member = fixture.add(deployment, uuid, 111);
    if (last == Last::destroying)
    {
      // The state of a replicated view: still charged, no longer counted.
      member->state = ContainerState::destroying;
      deployment.nDeployedBase = deployment.nHealthyBase = 0;
      deployment.countPerMachine.clear();
      deployment.countPerRack.clear();
    }
    else if (last == Last::retiring)
    {
      member->stateBeforeRetirement = ContainerState::healthy;
      member->state = ContainerState::aboutToDestroy;
    }
    else deployment.toSchedule.push_back(deployment.planStatelessDestruction(member, "test"));
    const uint32_t memoryMB = fixture.cluster.machine.memoryMB_available;
    const std::string name = std::to_string(int(last));
    suite.expect(fixture.recover({}), "recovery_completes_without_a_member_retired_elsewhere_" + name);
    suite.expect(!fixture.cluster.brain.containers.contains(uuid) && deployment.containers.empty() &&
                     deployment.toSchedule.empty() && deployment.nDeployedBase == 0 && deployment.nHealthyBase == 0 &&
                     deployment.countPerMachine[&fixture.cluster.machine] == 0 &&
                     fixture.cluster.machine.memoryMB_available == memoryMB + deployment.plan.config.totalMemoryMB(),
                 "recovery_forgets_a_member_retired_elsewhere_" + name);
  }
}

// The scheduler that waited for such a member gets no report about it.
static void testRecoveryResumesASchedulerWithNothingLeftToAwait(TestSuite& suite)
{
  RetiredElsewhereFixture fixture;
  ApplicationDeployment& deployment = fixture.deployment;
  ContainerView *retiring = fixture.add(deployment, 0x62621, 121);
  ContainerView *staying = fixture.add(deployment, 0x62622, 122);
  fixture.suspendOnDrain(deployment, retiring, staying);
  suite.require(deployment.schedulingStack.execution != nullptr && deployment.nSuspended == 1 &&
                    deployment.waitingOnContainers.size() == 1,
                "recovery_resume_fixture_waits_for_a_drain");
  // Another master ended the drain and stopped the member at once.
  retiring->replacementTCPDrain = 0;
  suite.expect(fixture.recover({staying->generatePlan(deployment.plan)}) && deployment.containers.size() == 1 &&
                   deployment.waitingOnContainers.empty() && deployment.nSuspended == 1,
               "recovery_forgets_the_awaited_member");
  deployment.recoverAfterReboot();
  suite.require(deployment.compactionsReleasedTimerArmed, "recovery_resumes_the_idle_scheduler_from_the_ring");
  deployment.dispatchTimeout(&deployment.compactionsReleasedTimer);
  suite.expect(deployment.schedulingStack.execution == nullptr && deployment.nSuspended == 0 && fixture.kills() == 0,
               "recovery_ends_the_idle_scheduler");
}

// A former master keeps its versions as live objects. The master names the
// ones it no longer has, and they go with their plans. A planner suspended in
// one of them is never resumed.
static void testCullDropsAFormerMastersDeployment(TestSuite& suite)
{
  enum class Held { idle, draining, machineRequest, canaryLaunch, canaryStage, compaction };
  for (Held held : {Held::idle, Held::draining, Held::machineRequest, Held::canaryLaunch, Held::canaryStage, Held::compaction})
  {
    RetiredElsewhereFixture fixture;
    TestBrain& brain = fixture.cluster.brain;
    const std::string name = std::to_string(int(held));
    const bool canaries = held == Held::machineRequest || held == Held::canaryLaunch || held == Held::canaryStage;
    const bool planning = canaries || held == Held::compaction;
    // The only machine with room for a canary.
    Rack rack = {};
    rack.uuid = 62'402;
    Machine roomy = {};
    roomy.uuid = uint128_t(0x62635);
    roomy.private4 = 0x0A000062;
    roomy.fragment = roomy.reportedFragment = 0x1262;
    roomy.reportedDatacenterFragment = brain.brainConfig.datacenterFragment;
    roomy.rack = &rack;
    roomy.rackUUID = rack.uuid;
    roomy.lifetime = MachineLifetime::owned;
    roomy.state = held == Held::machineRequest ? MachineState::deploying : MachineState::healthy;
    roomy.runtimeReady = true;
    roomy.hardware.cpu.architecture = prodigyCurrentBuildMachineArchitecture();
    roomy.ownedLogicalCores = roomy.totalLogicalCores = roomy.nLogicalCores_available = 4;
    roomy.ownedMemoryMB = roomy.totalMemoryMB = roomy.memoryMB_available = 8192;
    roomy.ownedStorageMB = roomy.totalStorageMB = roomy.storageMB_available = 8192;
    seedPlacementInventory(roomy, 4096, 4096);
    roomy.neuron.machine = &roomy;
    roomy.neuron.isFixedFile = true;
    roomy.neuron.fslot = 62;
    roomy.neuron.connected = true;
    if (canaries)
    {
      rack.machines.insert(&roomy);
      brain.machines.insert(&roomy);
      brain.machinesByUUID.insert_or_assign(roomy.uuid, &roomy);
      brain.neurons.insert(&roomy.neuron);
      brain.racks.insert_or_assign(rack.uuid, &rack);
    }
    const uint32_t roomyMemoryMB = roomy.memoryMB_available;
    const uint32_t roomyStorageMB = roomy.storageMB_available;
    auto *stale = new ApplicationDeployment();
    stale->plan = makeDeploymentPlan(62'401, 2);
    stale->state = DeploymentState::running;
    stale->previous = &fixture.deployment;
    fixture.deployment.next = stale;
    const uint64_t staleID = stale->plan.config.deploymentID();
    const uint64_t keptID = fixture.deployment.plan.config.deploymentID();
    brain.deployments.insert_or_assign(staleID, stale);
    brain.deploymentsByApp.insert_or_assign(stale->plan.config.applicationID, stale);
    ContainerView *kept = fixture.add(fixture.deployment, 0x62631, 131);
    ContainerView *retiring = fixture.add(*stale, 0x62632, 132);
    ContainerView *staying = fixture.add(*stale, 0x62633, 133);
    DeploymentWork *donation = nullptr;
    if (held == Held::draining) fixture.suspendOnDrain(*stale, retiring, staying);
    if (held == Held::idle) stale->toSchedule.push_back(stale->planStatelessDestruction(retiring, "test"));
    if (held == Held::compaction)
    {
      // The kept version makes room for this one.
      auto *compaction = new CompactionTicket();
      compaction->orchestrator = stale;
      compaction->pendingCompactions[&fixture.deployment] = 1;
      donation = fixture.deployment.planStatelessDestruction(kept, "test");
      std::get<StatelessWork>(*donation).ticket = compaction;
      fixture.deployment.toSchedule.push_back(donation);
      stale->scheduleCompactionWait(compaction);
      stale->schedule(nullptr);
      suite.require(stale->waitingOnCompactions && stale->nSuspended == 1, "cull_fixture_waits_for_a_compaction");
    }
    if (canaries)
    {
      stale->state = DeploymentState::none;
      stale->plan.config.architecture = prodigyCurrentBuildMachineArchitecture();
      stale->plan.canaryCount = 1;
      stale->plan.canariesMustLiveForMinutes = 5;
      stale->plan.stateless.maxPerRackRatio = stale->plan.stateless.maxPerMachineRatio = 1.0f;
      stale->deploy();
      ContainerView *canary = nullptr;
      for (ContainerView *container : stale->containers)
        if (container->machine == &roomy) canary = container;
      suite.require(stale->state == DeploymentState::canaries && stale->nSuspended > 0 &&
                        roomy.claims.size() == (held == Held::machineRequest ? 1u : 0u) &&
                        (canary != nullptr) == (held != Held::machineRequest),
                    "cull_fixture_suspends_the_canary_stage_" + name);
      if (held == Held::canaryStage && canary != nullptr)
      {
        String ready = {}, healthy = {};
        brain.neuronHandler(&roomy.neuron, buildNeuronMessage(ready, NeuronTopic::containerRuntimeReady, canary->uuid));
        brain.neuronHandler(&roomy.neuron, buildNeuronMessage(healthy, NeuronTopic::containerHealthy, canary->uuid));
        suite.require(stale->canaryStack != nullptr, "cull_fixture_watches_a_healthy_canary");
      }
    }

    BrainView master = {};
    brain.weAreMaster = false;
    authorizeMasterPeerForTest(brain, master, 45, uint128_t(0x62634), 62'634);
    brain.brains.insert(&master);
    // Its plan of the kept version is here already.
    brain.deploymentPlans.insert_or_assign(keptID, fixture.deployment.plan);
    suite.require(brain.queueSelectedMasterStateReconciliation(&master), "cull_fixture_reconciles");
    Vector<Vector<uint64_t>> requests = {};
    forEachMessageInBuffer(master.wBuffer, [&](Message *frame) {
      if (BrainTopic(frame->topic) != BrainTopic::reconcileState) return;
      uint8_t *args = frame->args;
      String serialized = {};
      Message::extractToStringView(args, serialized);
      BrainReconcileStateRequest request = {};
      if (BitseryEngine::deserializeSafe(serialized, request)) requests.push_back(request.deploymentIDs);
    });
    // First the plans, so that the master sends the others, then every ID.
    suite.expect(requests.size() == 2 && requests[0].size() == 1 && requests[0][0] == keptID && requests[1].size() == 2 &&
                     std::find(requests[1].begin(), requests[1].end(), staleID) != requests[1].end(),
                 "former_master_names_its_live_deployments_" + name);

    String frame = {};
    fixture.cluster.machine.neuron.wBuffer.clear();
    roomy.neuron.wBuffer.clear();
    const uint32_t suspended = stale->nSuspended;
    brain.brainHandler(&master, buildBrainMessage(frame, BrainTopic::cullDeployment, staleID));
    suite.expect(!brain.deployments.contains(staleID) && fixture.deployment.next == nullptr &&
                     brain.deploymentsByApp[fixture.deployment.plan.config.applicationID] == &fixture.deployment &&
                     brain.containers.size() == 1 && brain.containers.contains(uint128_t(0x62631)) &&
                     fixture.cluster.machine.neuron.wBuffer.empty() && roomy.neuron.wBuffer.empty(),
                 "cull_drops_a_former_masters_deployment_silently_" + name);
    suite.expect(brain.deploymentsCulledWhilePlanning.size() == (planning ? 1u : 0u) && roomy.claims.empty() &&
                     roomy.memoryMB_available == int32_t(roomyMemoryMB) && roomy.storageMB_available == int32_t(roomyStorageMB) &&
                     roomy.indexedContainerCount() == 0,
                 "cull_returns_what_the_deployment_held_" + name);
    brain.brains.erase(&master);
    brain.weAreMaster = true;
    if (held == Held::machineRequest) brain.handleMachineStateChange(&roomy, MachineState::healthy);
    // The donor finishes after the version it made room for is gone.
    if (donation != nullptr) fixture.deployment.cancelDeploymentWork(donation);
    if (planning)
    {
      ApplicationDeployment *parked = brain.deploymentsCulledWhilePlanning.empty() ? stale : brain.deploymentsCulledWhilePlanning[0];
      suite.expect(parked->nSuspended == suspended && parked->containers.empty() && parked->toSchedule.empty() &&
                       !brain.deployments.contains(staleID) &&
                       std::none_of(brain.containers.begin(), brain.containers.end(),
                                    [&](const auto& entry) { return entry.second->deploymentID == staleID; }) &&
                       fixture.frames(roomy.neuron, NeuronTopic::spinContainer) == 0,
                   "cull_never_resumes_the_planner_" + name);
    }
    if (canaries)
    {
      brain.neurons.erase(&roomy.neuron);
      brain.machinesByUUID.erase(roomy.uuid);
      brain.machines.erase(&roomy);
      brain.racks.erase(rack.uuid);
    }
  }
}

static Vector<uint128_t> retainedContainersNamed(String& frames, uint32_t& lists)
{
  Vector<uint128_t> named = {};
  lists = 0;
  forEachMessageInBuffer(frames, [&](Message *frame) {
    if (BrainTopic(frame->topic) != BrainTopic::retainContainerRuntimeStates) return;
    uint8_t *args = frame->args;
    String serialized = {};
    Message::extractToStringView(args, serialized);
    lists += 1;
    for (uint64_t offset = 0; offset < serialized.size(); offset += sizeof(uint128_t))
    {
      uint128_t uuid = 0;
      std::memcpy(&uuid, serialized.data() + offset, sizeof(uuid));
      named.push_back(uuid);
    }
  });
  return named;
}

// A launch that this Brain still holds as scheduled is replayed after its
// promotion, and a Neuron that restarted meanwhile starts it again. The master
// names the containers that exist, so one retired since is not replayed.
static void testFollowerForgetsContainersItsMasterNoLongerHas(TestSuite& suite)
{
  RetiredElsewhereFixture fixture;
  TestBrain& brain = fixture.cluster.brain;
  Machine& machine = fixture.cluster.machine;
  const uint128_t retired = 0x62641, alive = 0x62642, retiredRow = 0x62643, aliveRow = 0x62644, reserved = 0x62645;
  ContainerView *launched = fixture.add(fixture.deployment, retired, 141);
  launched->state = ContainerState::scheduled;
  launched->runtimeReady = false;
  fixture.deployment.nHealthyBase -= 1;
  fixture.add(fixture.deployment, alive, 142);
  ContainerView *unsent = fixture.add(fixture.deployment, reserved, 145);
  unsent->state = ContainerState::planned;
  fixture.deployment.nHealthyBase -= 1;
  for (uint128_t uuid : {retiredRow, aliveRow})
  {
    ContainerView view = {};
    fixture.cluster.seed(view, uuid, uint8_t(uuid));
    BrainReplicatedContainerRuntimeState row = fixture.cluster.replicated(view);
    row.plan.config.applicationID = 62'402; // its plan has not arrived yet
    brain.deferContainerRuntimeState(row);
  }
  const auto rowHeld = [&](uint128_t uuid) {
    for (const auto& [deploymentID, rows] : brain.pendingReplicatedContainerRuntimeStates)
      for (const auto& row : rows)
        if (row.plan.uuid == uuid) return true;
    return false;
  };

  BrainView master = {}, other = {};
  brain.weAreMaster = false;
  authorizeMasterPeerForTest(brain, master, 45, uint128_t(0x62646), 62'646);
  authorizeMasterPeerForTest(brain, other, 46, uint128_t(0x62647), 62'647);
  other.isMasterBrain = false;
  other.existingMasterUUID = master.uuid;
  brain.brains.insert(&master);
  brain.brains.insert(&other);
  String named = {}, frame = {};
  for (uint128_t uuid : {alive, aliveRow}) named.append(reinterpret_cast<const uint8_t *>(&uuid), sizeof(uuid));
  const uint32_t memoryMB = machine.memoryMB_available;
  machine.neuron.wBuffer.clear();

  brain.brainHandler(&other, buildBrainMessage(frame, BrainTopic::retainContainerRuntimeStates, named));
  suite.expect(brain.containers.size() == 3 && rowHeld(retiredRow), "retained_containers_only_the_master_names_them");
  frame.clear();
  brain.brainHandler(&master, buildBrainMessage(frame, BrainTopic::retainContainerRuntimeStates, named));
  suite.expect(!brain.containers.contains(retired) && brain.containers.contains(alive) &&
                   fixture.deployment.containers.size() == 2 && !rowHeld(retiredRow) && rowHeld(aliveRow),
               "retained_containers_drop_the_ones_retired_since");
  suite.expect(brain.containers.contains(reserved), "retained_containers_leave_a_reservation_to_its_planner");
  suite.expect(machine.memoryMB_available == memoryMB + fixture.deployment.plan.config.totalMemoryMB() &&
                   machine.neuron.wBuffer.empty(),
               "retained_containers_return_the_resources_silently");

  brain.weAreMaster = true;
  Vector<String> bootstraps = {};
  const bool collected = brain.collectNeuronStateUploadBootstraps(&machine, bootstraps);
  suite.expect(collected && bootstraps.size() == 1, "retained_containers_keep_a_retired_launch_out_of_the_replay");

  brain.brains.erase(&master);
  brain.brains.erase(&other);
}

static void testMasterNamesItsContainersToAReconciledPeer(TestSuite& suite)
{
  RetiredElsewhereFixture fixture;
  TestBrain& brain = fixture.cluster.brain;
  fixture.add(fixture.deployment, 0x62651, 151);
  fixture.add(fixture.deployment, 0x62652, 152);
  BrainView peer = {};
  authorizeMasterPeerForTest(brain, peer, 45, uint128_t(0x62653), 62'653);
  peer.isMasterBrain = false;
  peer.existingMasterUUID = 0;
  brain.brains.insert(&peer);
  const auto listed = [&]() {
    uint32_t lists = 0;
    peer.wBuffer.clear();
    brain.sendRetainedContainersWhereDue();
    const Vector<uint128_t> named = retainedContainersNamed(peer.wBuffer, lists);
    return lists == 0 ? -1 : int(named.size());
  };
  const auto reconcile = [&]() {
    BrainReconcileStateRequest request = {};
    request.deploymentIDs.push_back(fixture.deployment.plan.config.deploymentID());
    String serialized = {}, frame = {};
    BitseryEngine::serialize(serialized, request);
    brain.brainHandler(&peer, buildBrainMessage(frame, BrainTopic::reconcileState, serialized));
  };
  peer.retainedContainersCapabilityAcknowledged = true;
  suite.expect(listed() == -1, "retained_containers_wait_for_a_reconciliation");
  reconcile();
  peer.retainedContainersCapabilityAcknowledged = false;
  suite.expect(listed() == -1, "retained_containers_need_a_peer_that_reads_them");
  peer.retainedContainersCapabilityAcknowledged = true;
  brain.recoveringPersistedNeuronInventory = true;
  suite.expect(listed() == -1, "retained_containers_wait_for_a_complete_inventory");
  brain.recoveringPersistedNeuronInventory = false;
  suite.expect(listed() == 2, "retained_containers_name_every_container");
  suite.expect(listed() == -1, "retained_containers_are_named_once");
  suite.expect((brain.prodigyBrainSupportedCapabilities(&peer) & ProdigyRetainedContainersCapability) != 0,
               "retained_containers_capability_is_offered");
  brain.brains.erase(&peer);
}

// The Brain that takes over counts on the members its records call healthy, so
// a loss of health must reach the followers and this master's own store as
// promptly as a gain, wherever it happens and also when no metric arrives.
static void testMasterRecordsLostHealthOfItsContainers(TestSuite& suite)
{
  RetiredElsewhereFixture fixture;
  TestBrain& brain = fixture.cluster.brain;
  Machine& machine = fixture.cluster.machine;
  ContainerView *crashing = fixture.add(fixture.deployment, 0x62661, 161);
  ContainerView *unready = fixture.add(fixture.deployment, 0x62662, 162);
  ContainerView *leaving = fixture.add(fixture.deployment, 0x62663, 163);
  BrainView peer = {};
  authorizeMasterPeerForTest(brain, peer, 45, uint128_t(0x62664), 62'664);
  peer.isMasterBrain = false;
  peer.existingMasterUUID = 0;
  peer.retainedContainersCapabilityAcknowledged = true;
  brain.brains.insert(&peer);
  const auto sent = [&]() {
    Vector<BrainReplicatedContainerRuntimeState> records = {};
    forEachMessageInBuffer(peer.wBuffer, [&](Message *frame) {
      if (BrainTopic(frame->topic) != BrainTopic::replicateContainerRuntimeState) return;
      uint8_t *args = frame->args;
      String serialized = {};
      Message::extractToStringView(args, serialized);
      BrainReplicatedContainerRuntimeState record = {};
      if (BitseryEngine::deserializeSafe(serialized, record)) records.push_back(std::move(record));
    });
    peer.wBuffer.clear();
    return records;
  };
  // Returns the number of snapshots that this heartbeat requested.
  const auto beat = [&]() {
    const uint32_t before = brain.persistCalls;
    brain.runBrainMaintenanceTick();
    return brain.persistCalls - before;
  };
  suite.expect(beat() == 1 && sent().size() == 3, "container_records_carry_members_no_follower_knows");
  suite.expect(beat() == 0 && sent().empty(), "container_records_go_out_once");

  const uint32_t beforeCrash = brain.persistCalls;
  String frame = {};
  brain.neuronHandler(&machine.neuron, buildNeuronMessage(frame, NeuronTopic::containerFailed, crashing->uuid,
      Time::now<TimeResolution::ms>(), int(11), ""_ctv, true));
  Vector<BrainReplicatedContainerRuntimeState> records = sent();
  suite.expect(records.size() == 1 && records[0].plan.uuid == crashing->uuid &&
                   records[0].plan.state == ContainerState::crashedRestarting && records[0].plan.runtimeReady == false,
               "container_records_tell_followers_of_a_crash_at_once");
  suite.expect(beat() >= 1 && brain.persistCalls > beforeCrash && sent().empty(), "container_records_save_a_crash_on_the_next_beat");
  suite.expect(beat() == 0, "container_records_save_a_crash_once");
  if (records.size() == 1)
  {
    // The follower that takes over holds the member as lost.
    TestBrain follower = {};
    follower.iaas = &fixture.cluster.iaas;
    follower.weAreMaster = false;
    follower.brainConfig.datacenterFragment = 1;
    ApplicationDeployment owner = {};
    owner.plan = fixture.deployment.plan;
    Machine same = {};
    same.uuid = machine.uuid;
    same.private4 = machine.private4;
    same.fragment = machine.fragment;
    same.state = MachineState::healthy;
    same.rack = &fixture.cluster.rack;
    follower.machines.insert(&same);
    follower.machinesByUUID.insert_or_assign(same.uuid, &same);
    follower.deployments.insert_or_assign(owner.plan.config.deploymentID(), &owner);
    BrainReplicatedContainerRuntimeState served = records[0];
    served.plan.state = ContainerState::healthy;
    served.plan.runtimeReady = true;
    follower.applyReplicatedContainerRuntimeState(served);
    auto held = follower.containers.find(crashing->uuid);
    const bool wasHealthy = held != follower.containers.end() && held->second->state == ContainerState::healthy;
    follower.applyReplicatedContainerRuntimeState(records[0]);
    held = follower.containers.find(crashing->uuid);
    suite.expect(wasHealthy && held != follower.containers.end() && held->second->state == ContainerState::crashedRestarting &&
                     held->second->runtimeReady == false && follower.persistCalls == 2,
                 "container_records_make_a_follower_drop_lost_health");
    if (held != follower.containers.end())
    {
      ContainerView *view = held->second;
      owner.containers.erase(view);
      follower.containers.erase(view->uuid);
      same.removeContainerIndexEntry(view->deploymentID, view);
      delete view;
    }
    follower.deployments.clear();
    follower.machinesByUUID.clear();
    follower.machines.clear();
  }

  // As an inventory or a lost machine leaves it: no record of its own.
  unready->runtimeReady = false;
  suite.expect(beat() == 1, "container_records_save_lost_readiness");
  records = sent();
  suite.expect(records.size() == 1 && records[0].plan.uuid == unready->uuid && records[0].plan.runtimeReady == false,
               "container_records_tell_followers_of_lost_readiness");

  // A refused or failed snapshot leaves the change due.
  brain.persistSucceeds = false;
  unready->runtimeReady = true;
  const bool retried = beat() == 1 && beat() == 1;
  brain.persistSucceeds = true;
  suite.expect(retried && beat() == 1 && beat() == 0, "container_records_retry_a_failed_save");

  // Changes during a save share the one that follows it.
  brain.holdRuntimePersistence = true;
  unready->runtimeReady = false;
  const uint32_t first = beat();
  unready->runtimeReady = true;
  const uint32_t during = beat();
  unready->runtimeReady = false;
  const uint32_t stillDuring = beat();
  brain.finishRuntimePersistence(true);
  brain.holdRuntimePersistence = false;
  suite.expect(first == 1 && during == 0 && stillDuring == 0 && beat() == 1 && beat() == 0,
               "container_records_keep_one_save_in_flight");
  (void)sent();

  // An update in place has its own record, which names both versions.
  ProdigyStatefulInPlaceUpdateOperation update = {};
  update.containerUUID = crashing->uuid;
  brain.statefulInPlaceUpdateRuntimeState.push_back(update);
  crashing->state = ContainerState::healthy;
  suite.expect(beat() == 1 && sent().empty(), "container_records_leave_an_update_in_place_to_its_own_record");
  suite.expect(beat() == 0 && sent().empty(), "container_records_do_not_repeat_an_intermediate_version");
  brain.statefulInPlaceUpdateRuntimeState.clear();
  const uint32_t finalSave = beat();
  records = sent();
  suite.expect(finalSave == 1 && records.size() == 1 && records[0].plan.uuid == crashing->uuid &&
                   records[0].plan.state == ContainerState::healthy && beat() == 0,
               "container_records_publish_the_final_version_after_an_update");

  // A member that is gone has no record; the list of the others says so.
  uint32_t lists = 0;
  peer.retainedContainersDue = false;
  const uint128_t gone = leaving->uuid;
  fixture.deployment.containers.erase(leaving);
  machine.removeContainerIndexEntry(leaving->deploymentID, leaving);
  brain.containers.erase(gone);
  delete leaving;
  ContainerView *arrival = fixture.add(fixture.deployment, 0x62665, 164);
  suite.expect(beat() == 1, "container_records_save_a_removal");
  brain.sendRetainedContainersWhereDue();
  const Vector<uint128_t> named = retainedContainersNamed(peer.wBuffer, lists);
  suite.expect(lists == 1 && named.size() == 3 && std::find(named.begin(), named.end(), gone) == named.end() &&
                   std::find(named.begin(), named.end(), arrival->uuid) != named.end(),
               "container_records_tell_followers_of_a_removal_despite_a_simultaneous_arrival");
  brain.brains.erase(&peer);

  // An old receipt must neither ask a follower to retry nor clear the next
  // master's pending write. Hold an actual completion across both transitions.
  brain.holdRuntimePersistence = true;
  arrival->runtimeReady = false;
  const uint32_t started = beat();
  arrival->runtimeReady = true;
  brain.recordContainerRuntimeStateChanges();
  brain.advanceMasterAuthorityEpoch();
  brain.weAreMaster = false;
  const uint32_t before = brain.persistCalls;
  brain.saveContainerRuntimeStatesWhereDue();
  suite.expect(started == 1 && brain.persistCalls == before && !brain.containerRuntimeStateSaveDue &&
                   !brain.containerRuntimeStateSavePending, "container_records_drop_deferred_work_on_step_down");
  brain.advanceMasterAuthorityEpoch();
  brain.weAreMaster = true;
  arrival->runtimeReady = false;
  const uint32_t promoted = beat();
  brain.finishRuntimePersistence(false);
  suite.expect(promoted == 1 && brain.containerRuntimeStateSavePending && !brain.containerRuntimeStateSaveDue,
               "container_records_ignore_a_failed_receipt_from_a_previous_epoch");
  brain.finishRuntimePersistence(true);
  brain.holdRuntimePersistence = false;
  suite.expect(!brain.containerRuntimeStateSavePending && beat() == 0, "container_records_settle_under_the_new_master");
}

// An advertiser and a subscriber on two machines that can confirm forwarding.
struct ForwardingConfirmationFixture {
  MeshPairingTestCluster cluster;
  Machine far = {};
  ContainerView advertiser = {}, subscriber = {};

  explicit ForwardingConfirmationFixture(bool sameMachine = false) : cluster(true)
  {
    // A rollout under way plans nothing of its own for these members.
    cluster.deployment.state = DeploymentState::deploying;
    far.uuid = uint128_t(0x62601);
    far.state = MachineState::healthy;
    far.runtimeReady = true;
    far.fragment = 0x1263;
    far.rack = &cluster.rack;
    far.neuron.machine = &far;
    far.neuron.isFixedFile = true;
    far.neuron.fslot = 63;
    far.neuron.connected = true;
    for (Machine *machine : {&cluster.machine, &far})
    {
      machine->neuron.ioGeneration = 1;
      machine->neuron.reportedBinaryVersion = ProdigyPairingForwardingMinimumVersion;
      machine->neuron.reportedBinaryVersionIOGeneration = 1;
      machine->pairingOverlayStreamGeneration = 1;
    }
    brain().machines.insert(&far);
    brain().machinesByUUID.insert_or_assign(far.uuid, &far);
    brain().neurons.insert(&far.neuron);
    cluster.seed(advertiser, uint128_t(0x62602), 91, sameMachine ? nullptr : &far);
    cluster.seed(subscriber, uint128_t(0x62603), 92);
    advertiser.subscriptions.clear();
    subscriber.advertisements.clear();
    advertiser.remainingSubscriberCapacity = 4;
    for (ContainerView *member : {&advertiser, &subscriber})
    {
      cluster.deployment.containers.insert(member);
      brain().containers.insert_or_assign(member->uuid, member);
      member->machine->upsertContainerIndexEntry(member->deploymentID, member);
    }
  }

  ~ForwardingConfirmationFixture()
  {
    cluster.forget(&advertiser, false);
    cluster.forget(&subscriber, false);
    brain().neurons.erase(&far.neuron);
    brain().machinesByUUID.erase(far.uuid);
    brain().machines.erase(&far);
  }

  TestBrain& brain(void) { return cluster.brain; }

  uint128_t pair(void)
  {
    brain().mesh->logAdvertisement(&advertiser, meshPairingTestService);
    brain().mesh->logSubscription(&subscriber, meshPairingTestService, SubscriptionNature::any);
    return secret();
  }

  uint128_t secret(void) { return brain().mesh->pairingSecretFor(&advertiser, &subscriber, meshPairingTestService); }

  uint32_t questions(void)
  {
    uint32_t count = 0;
    forEachMessageInBuffer(far.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != NeuronTopic::pairingForwarding ||
          !ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, message->args, message->terminal())) return;
      uint8_t *args = message->args;
      uint128_t uuid = 0, address = 0;
      Message::extractArg<ArgumentNature::fixed>(args, uuid);
      Message::extractArg<ArgumentNature::fixed>(args, address);
      count += uuid == advertiser.uuid && address == subscriber.pairingAddress();
    });
    return count;
  }

  bool questionFollowsTheAdvertisement(void)
  {
    bool told = false, ordered = false;
    forEachMessageInBuffer(far.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) == NeuronTopic::advertisementPairing) told = true;
      if (NeuronTopic(message->topic) == NeuronTopic::pairingForwarding) ordered = told;
    });
    return ordered;
  }

  void answer(Machine& from)
  {
    String frame = {};
    brain().neuronHandler(&from.neuron, buildNeuronMessage(frame, NeuronTopic::pairingForwarding, advertiser.uuid, subscriber.pairingAddress()));
  }

  Vector<ProdigyWire::NeuronPairingControl> told(void)
  {
    return cluster.queuedPairings(NeuronTopic::subscriptionPairing, subscriber.uuid);
  }

  bool toldOnce(void)
  {
    const auto controls = told();
    return controls.size() == 1 && controls[0].activate && controls[0].secret == secret() && controls[0].port == meshPairingTestPort;
  }

  void clearFrames(void)
  {
    cluster.machine.neuron.wBuffer.clear();
    far.neuron.wBuffer.clear();
  }

  // The stream of the machine closes and a new one takes its place.
  void reconnect(Machine& machine, int slot)
  {
    brain().closeHandler(&machine.neuron);
    machine.neuron.wBuffer.clear();
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = slot;
    machine.neuron.connected = true;
    machine.runtimeReady = true;
    machine.neuron.reportedBinaryVersion = ProdigyPairingForwardingMinimumVersion;
    machine.neuron.reportedBinaryVersionIOGeneration = machine.neuron.ioGeneration;
    machine.pairingOverlayStreamGeneration = machine.neuron.ioGeneration;
  }
};

// A subscriber dials as soon as it is told of its pairing, so the advertiser's
// machine must be able to send back by then.
static void testSubscriberIsToldOnceTheAdvertiserCanAnswer(TestSuite& suite)
{
  {
    ScopedRing ring = {};
    ForwardingConfirmationFixture fixture;
    suite.require(fixture.pair() != 0, "forwarding_fixture_pairs");
    suite.expect(fixture.questions() == 1 && fixture.questionFollowsTheAdvertisement() && fixture.told().empty(),
                 "forwarding_is_asked_for_before_the_subscriber_is_told");
    fixture.subscriber.replayRuntimeReadyPairings();
    suite.expect(fixture.questions() == 1 && fixture.told().empty(), "forwarding_is_asked_for_once_on_one_stream");
    fixture.answer(fixture.cluster.machine);
    suite.expect(fixture.told().empty(), "forwarding_answer_of_another_machine_is_ignored");
    fixture.answer(fixture.far);
    suite.expect(fixture.toldOnce(), "forwarding_answer_tells_the_subscriber");
    fixture.answer(fixture.far);
    suite.expect(fixture.toldOnce(), "forwarding_answer_counts_once");
    fixture.clearFrames();
    fixture.subscriber.replayRuntimeReadyPairings();
    suite.expect(fixture.questions() == 0 && fixture.toldOnce(), "forwarding_of_a_pairing_in_use_is_not_asked_again");
  }
  for (bool subscriberIsOlder : {false, true})
  {
    ScopedRing ring = {};
    ForwardingConfirmationFixture fixture;
    (subscriberIsOlder ? fixture.cluster.machine : fixture.far).neuron.reportedBinaryVersion = ProdigyPairingForwardingMinimumVersion - 1;
    (void)fixture.pair();
    suite.expect(fixture.questions() == 0 && fixture.toldOnce(),
                 subscriberIsOlder ? "forwarding_older_subscriber_neuron_is_told_at_once" : "forwarding_older_advertiser_neuron_is_not_asked");
  }
  {
    ScopedRing ring = {};
    ForwardingConfirmationFixture fixture(true);
    (void)fixture.pair();
    suite.expect(fixture.questions() == 0 && fixture.toldOnce(), "forwarding_on_one_machine_needs_no_question");
  }
  {
    // The answer is lost with the advertiser's stream.
    ScopedRing ring = {};
    ForwardingConfirmationFixture fixture;
    (void)fixture.pair();
    fixture.reconnect(fixture.far, 63);
    suite.expect(fixture.toldOnce() && fixture.subscriber.awaitedSubscriptions.empty(),
                 "forwarding_question_lost_with_its_stream_releases_the_subscriber");
    fixture.answer(fixture.far);
    suite.expect(fixture.toldOnce(), "forwarding_late_answer_changes_nothing");
  }
  {
    // The answer finds the subscriber's own stream down.
    ScopedRing ring = {};
    ForwardingConfirmationFixture fixture;
    (void)fixture.pair();
    ContainerPlan report = fixture.subscriber.generatePlan(fixture.cluster.deployment.plan);
    report.subscriptionPairings.clear();
    fixture.cluster.machine.neuron.fslot = -1;
    fixture.answer(fixture.far);
    suite.expect(fixture.told().empty() && fixture.subscriber.heldSubscriptionPairings.empty(), "forwarding_answer_waits_for_no_dead_stream");
    fixture.reconnect(fixture.cluster.machine, 61);
    fixture.clearFrames();
    fixture.cluster.upload(report);
    suite.expect(fixture.questions() == 1 && fixture.told().empty(), "forwarding_is_asked_for_again_after_a_reconnect");
    fixture.answer(fixture.far);
    suite.expect(fixture.toldOnce(), "forwarding_answer_after_a_reconnect_tells_the_subscriber");
  }
  {
    ScopedRing ring = {};
    ForwardingConfirmationFixture fixture;
    (void)fixture.pair();
    fixture.brain().mesh->stopAllAdvertisments(&fixture.advertiser);
    fixture.answer(fixture.far);
    suite.expect(fixture.told().empty() && fixture.subscriber.awaitedSubscriptions.empty(), "forwarding_answer_for_a_withdrawn_pairing_tells_nothing");
  }
  {
    // A client in a handover hears of it only with its new pairing.
    ScopedRing ring = {};
    ForwardingConfirmationFixture fixture;
    ContainerView old = {};
    fixture.cluster.seed(old, uint128_t(0x62604), 93);
    old.subscriptions.clear();
    old.remainingSubscriberCapacity = 4;
    fixture.brain().containers.insert_or_assign(old.uuid, &old);
    fixture.cluster.machine.neuron.answersMonitoring = true;
    Mesh& mesh = *fixture.brain().mesh;
    mesh.logAdvertisement(&old, meshPairingTestService);
    mesh.logSubscription(&fixture.subscriber, meshPairingTestService, SubscriptionNature::any);
    mesh.logAdvertisement(&fixture.advertiser, meshPairingTestService);
    const auto notices = [&] {
      uint32_t count = 0;
      forEachMessageInBuffer(fixture.cluster.machine.neuron.wBuffer, [&](Message *message) {
        count += NeuronTopic(message->topic) == NeuronTopic::pairingHandover;
      });
      return count;
    };
    const auto start = [&] {
      return fixture.brain().startPairingSwap(&old, &fixture.advertiser, &fixture.subscriber, meshPairingTestService, Time::msSinceBoot());
    };
    suite.require(start() && fixture.secret() != 0, "forwarding_handover_fixture_starts");
    suite.expect(notices() == 0, "forwarding_handover_is_not_announced_before_its_pairing");
    fixture.brain().drivePairingHandovers(Time::msSinceBoot() + prodigyPairingHandoverDeadlineMs + 1);
    suite.expect(fixture.secret() == 0 && mesh.pairingSecretFor(&old, &fixture.subscriber, meshPairingTestService) != 0,
                 "forwarding_unconfirmed_handover_leaves_the_client_where_it_was");
    suite.require(start(), "forwarding_handover_fixture_starts_again");
    fixture.answer(fixture.far);
    suite.expect(notices() == 1 && fixture.brain().pairingSwaps.size() == 1 && fixture.brain().pairingSwaps[0].announced,
                 "forwarding_answer_announces_the_handover");
    fixture.brain().pairingSwaps.clear();
    fixture.cluster.forget(&old, false);
  }
  for (bool subscriberWasTold : {false, true})
  {
    // A new master knows only what the Neurons report.
    ScopedRing ring = {};
    ForwardingConfirmationFixture fixture;
    TestBrain& brain = fixture.brain();
    ScopedSoleBrainTopology topology(fixture.cluster.brain, fixture.cluster.machine.uuid);
    const uint128_t old = uint128_t(0x6260'0001);
    ContainerPlan offer = fixture.advertiser.generatePlan(fixture.cluster.deployment.plan);
    ContainerPlan request = fixture.subscriber.generatePlan(fixture.cluster.deployment.plan);
    offer.advertisementPairings.map[meshPairingTestService].push_back(
        AdvertisementPairing(old, fixture.subscriber.meshAddress, meshPairingTestService));
    if (subscriberWasTold)
      request.subscriptionPairings.map[meshPairingTestService].push_back(
          SubscriptionPairing(old, fixture.advertiser.meshAddress, meshPairingTestService, meshPairingTestPort));
    brain.ignited = false;
    brain.persistedMachineInventoryEnumerated = true;
    brain.recoveringPersistedNeuronInventory = true;
    brain.masterAuthorityRuntimeStateDurable = true;
    fixture.cluster.uploadFrom(fixture.far, {offer});
    // A machine out of reach has reported nothing: its containers may run.
    brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
    fixture.cluster.machine.state = MachineState::missing;
    suite.expect(!brain.finalizePersistedNeuronInventoryRecovery() && !brain.knowsEveryWormholeContainer(),
                 "recovery_does_not_name_containers_while_a_machine_is_out_of_reach");
    fixture.cluster.machine.state = MachineState::healthy;
    fixture.cluster.upload(request);
    for (uint32_t round = 0; round < 4 && brain.recoveringPersistedNeuronInventory; ++round)
    {
      brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
      (void)brain.finalizePersistedNeuronInventoryRecovery();
    }
    // The last router acknowledges the public routes of both.
    for (ContainerView *member : {&fixture.advertiser, &fixture.subscriber})
    {
      member->wormholeRuntimePendingMachines.clear();
      brain.restoreWormholeRuntimeReadiness(member);
    }
    suite.expect(brain.knowsEveryWormholeContainer() && fixture.secret() != 0, "forwarding_new_master_recovers_the_pairing");
    if (subscriberWasTold)
    {
      suite.expect(fixture.secret() == old && fixture.questions() == 0 &&
                       fixture.cluster.queuedWithdrawals(NeuronTopic::subscriptionPairing, fixture.subscriber.uuid).empty(),
                   "forwarding_new_master_keeps_a_pairing_in_use");
      continue;
    }
    suite.expect(fixture.told().empty() && fixture.questions() == 1, "forwarding_new_master_asks_again");
    fixture.answer(fixture.far);
    suite.expect(fixture.toldOnce(), "forwarding_new_master_tells_the_subscriber");
  }
}

// A planned retirement can wait for a whole rollout, or for a successor that
// never comes. Until it runs the member serves, so its pairings stay current.
static void testPlannedRetirementKeepsPairingsCurrent(TestSuite& suite)
{
  for (bool subscriberRetires : {false, true})
  {
    ScopedRing ring = {};
    ForwardingConfirmationFixture fixture(true);
    ApplicationDeployment::planRetirement(subscriberRetires ? &fixture.subscriber : &fixture.advertiser);
    (void)fixture.pair();
    suite.expect(fixture.toldOnce(), subscriberRetires ? "planned_retirement_subscriber_is_told_of_a_new_pairing"
                                                       : "planned_retirement_sole_advertiser_is_announced");
    (subscriberRetires ? fixture.subscriber : fixture.advertiser).state = ContainerState::destroying;
    suite.expect(!fixture.brain().mesh->ensureExactPairing(&fixture.advertiser, &fixture.subscriber, meshPairingTestService),
                 subscriberRetires ? "running_retirement_subscriber_is_not_paired" : "running_retirement_advertiser_is_not_paired");
  }
  {
    ScopedRing ring = {};
    ForwardingConfirmationFixture fixture(true);
    ContainerView retiring = {};
    fixture.cluster.seed(retiring, uint128_t(0x62605), 94);
    retiring.subscriptions.clear();
    retiring.remainingSubscriberCapacity = 40;
    fixture.brain().containers.insert_or_assign(retiring.uuid, &retiring);
    ApplicationDeployment::planRetirement(&retiring);
    fixture.brain().mesh->logAdvertisement(&retiring, meshPairingTestService);
    suite.expect(fixture.pair() != 0, "planned_retirement_client_goes_to_an_advertiser_that_stays");
    fixture.cluster.forget(&retiring, false);
  }
}

static void runMeshPairingAuthorityTests(TestSuite& suite)
{
  testPlannedRetirementKeepsPairingsCurrent(suite);
  testSubscriberIsToldOnceTheAdvertiserCanAnswer(suite);
  testRestartedInventoryRecoveryChargesPairingsOnce(suite);
  testNeuronFramesAreDroppedWithoutTheRole(suite);
  testPairingHandover(suite);
  for (MeshReelection cause : {MeshReelection::nonDurableSingleBrain, MeshReelection::quorumLoss,
                               MeshReelection::recoveryBeforeUnification, MeshReelection::recoveryAfterUnification})
    testReelectedMasterKeepsLivePairings(suite, cause);
  testLatePairingInventories(suite, ContainerState::scheduled);
  testLatePairingInventories(suite, ContainerState::healthy);
  testPromotionInventoryBarrier(suite);
  testPendingLaunchReplayCarriesNewPairings(suite);
  testRepeatedMeshInventories(suite);
  testMeshPairingHalvesAreGatheredOnlyDuringRecovery(suite);
  testFollowerPairingsDoNotSurvivePromotion(suite);
  testMissedPairingWithdrawalIsRetriedOnTheNextInventory(suite);
  testMissedPairingActivationIsDeliveredWithTheNextInventory(suite);
  testRecoveryForgetsMembersRetiredElsewhere(suite);
  testRecoveryResumesASchedulerWithNothingLeftToAwait(suite);
  testCullDropsAFormerMastersDeployment(suite);
  testFollowerForgetsContainersItsMasterNoLongerHas(suite);
  testMasterNamesItsContainersToAReconciledPeer(suite);
  testMasterRecordsLostHealthOfItsContainers(suite);
}
