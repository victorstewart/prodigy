#pragma once

// Included after the credential unit's Brain, Ring and stream fixtures.

// Opens an authenticated Brain stream with the peer's current credential.
static bool authenticateTransportCredentialPeer(TestBrain& brain, BrainView& peer, uint128_t peerUUID)
{
  peer.uuid = peerUUID;
  peer.connected = true;
  peer.isFixedFile = true;
  peer.registrationFresh = true;
  peer.fslot = int(peerUUID & 0x7fff);
  peer.boottimens = int64_t(peerUUID);
  peer.ioGeneration = 1;
  peer.transportEpoch = 1;
  brain.brains.insert(&peer);
  const auto& ledger = brain.masterAuthorityRuntimeState.transportCredentialEnrollments;
  const auto& authority = brain.masterAuthorityRuntimeState.transportCredentialAuthorityRoot;
  const auto currentRemote = std::find_if(ledger.begin(), ledger.end(), [&](const auto& entry) {
    return entry.nodeUUID == peerUUID && entry.role == ProdigyTransportCredentialNodeRole::brain &&
        entry.state == ProdigyTransportCredentialEnrollmentState::active;
  });
  if (currentRemote == ledger.end()) return false;
  const ProdigyTransportCredentialEnrollment& remoteEnrollment = *currentRemote;
  ProdigyTransportCredentialPrelude remoteClaim = {};
  remoteClaim.operationUUID = remoteEnrollment.operationUUID;
  remoteClaim.nodeUUID = remoteEnrollment.nodeUUID;
  remoteClaim.authorityEpoch = remoteEnrollment.authorityEpoch;
  remoteClaim.keyEpoch = remoteEnrollment.keyEpoch;
  remoteClaim.authorityGeneration = remoteEnrollment.authorityGeneration;
  remoteClaim.role = remoteEnrollment.role;
  String remotePrelude = {};
  if (!prodigyRenderTransportCredentialPrelude(remoteClaim, remotePrelude)) return false;
  ProdigyTransportTLSStream remoteStream = {};
  reserveTransportStream(peer);
  reserveTransportStream(remoteStream);
  if (!brain.beginInternalControlTransport(&peer, false, ProdigyTransportCredentialNodeRole::brain, peerUUID) ||
      !remoteStream.beginTransportAEGISWithPrelude(true, peerUUID, remotePrelude,
      [&authority, &ledger, peerUUID](const String& claimed, std::array<uint8_t, 32>& psk,
                                      String& context, uint128_t& authenticatedUUID) {
        return prodigyResolveBrainTransportCredentialPeer(authority, ledger, peerUUID,
            ProdigyTransportCredentialNodeRole::brain, claimed, "brain-brain"_ctv,
            psk.data(), context, authenticatedUUID);
      }) || !completeTransportHandshake(peer, remoteStream)) return false;
  return peer.transportAEGISEnabled() && peer.isTransportNegotiated() && peer.tlsPeerVerified &&
      peer.tlsPeerUUID == peerUUID;
}

// Records the peer's durable receipt of the exact current authority state.
static bool acknowledgeTransportCredentialAuthority(TestBrain& brain, BrainView& peer)
{
  String serialized = {}, digest = {};
  if (!brain.serializeCurrentMasterAuthorityTransition(serialized, digest)) return false;
  Brain::MasterAuthorityReplicationPeerState tracking = {};
  tracking.uuid = peer.uuid;
  tracking.bootNs = peer.boottimens;
  tracking.ioGeneration = peer.ioGeneration;
  tracking.transportEpoch = peer.transportEpoch;
  tracking.fileSlot = peer.fslot;
  tracking.acknowledgedGeneration = brain.masterAuthorityRuntimeState.generation;
  tracking.acknowledgedTransitionDigest = digest;
  brain.masterAuthorityReplicationByPeer.insert_or_assign(&peer, std::move(tracking));
  return true;
}

// One master over real Brain, retirement and credential owners. Peers are
// authenticated streams whose receipts the test records.
class CredentialRetirementCluster {
public:
  using Role = ProdigyTransportCredentialNodeRole;
  using State = ProdigyTransportCredentialEnrollmentState;
  static constexpr uint64_t rootGeneration = 100;
  static inline const uint128_t clusterUUID = 0x9d99;
  static constexpr uint128_t A = 0x9d01, B = 0x9d02, C = 0x9d03, D = 0x9d04, E = 0x9d05, F = 0x9d06, G = 0x9d07,
                             W = 0x9d11, X = 0x9d12;

  ScopedRing ring;
  TrackingBrainIaaS iaas;
  Rack rack;
  ResumableAddMachinesBrain brain;
  TestNeuron self;
  NeuronBase *previousNeuron = thisNeuron;
  std::map<uint128_t, std::unique_ptr<BrainView>> peers;
  std::set<uint128_t> silent;
  std::vector<std::unique_ptr<Machine>> closing;
  ProdigyMasterAuthorityRuntimeState followed;
  uint128_t nextCredential = 0x9e00;
  bool followersAccept = true;
  uint64_t capabilities = uint64_t(2 | 2048 | 4096) | ProdigyTransportCredentialCompactionCapability;

  explicit CredentialRetirementCluster(std::initializer_list<uint128_t> seedBrains,
                                       std::initializer_list<uint128_t> seedWorkers = {})
  {
    self.uuid = *seedBrains.begin();
    thisNeuron = &self;
    rack.uuid = 0x9d80;
    brain.racks.insert_or_assign(rack.uuid, &rack);
    brain.iaas = &iaas;
    brain.weAreMaster = true;
    brain.noMasterYet = false;
    brain.nBrains = 0;
    brain.masterAuthorityEpoch = 51;
    brain.brainConfig.clusterUUID = clusterUUID;
    auto& state = brain.masterAuthorityRuntimeState;
    state.generation = rootGeneration;
    auto& root = state.transportCredentialAuthorityRoot;
    root.authorityEpoch = 71;
    root.keyEpoch = 72;
    root.authorityGeneration = rootGeneration;
    for (uint32_t byte = 0; byte < sizeof(root.root); ++byte) root.root[byte] = uint8_t(byte + 1);
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = rootGeneration;
    brain.authoritativeTopology.version = 1;
    for (uint128_t node : seedBrains) { enroll(node, true, rootGeneration); join(node, true); }
    for (uint128_t node : seedWorkers) { enroll(node, false, rootGeneration); join(node, false); }
    for (uint128_t node : seedBrains) if (node != self.uuid) connect(node);
    followed = state;
    acknowledge();
  }

  ~CredentialRetirementCluster()
  {
    for (auto& [node, peer] : peers) brain.brains.erase(peer.get());
    Vector<Machine *> left = {};
    for (Machine *machine : brain.machines) left.push_back(machine);
    for (Machine *machine : left)
    {
      brain.machines.erase(machine);
      brain.machinesByUUID.erase(machine->uuid);
      brain.neurons.erase(&machine->neuron);
      machine->rack = nullptr;
      delete machine;
    }
    brain.racks.clear();
    thisNeuron = previousNeuron;
  }

  Vector<ProdigyTransportCredentialEnrollment>& ledger() { return brain.masterAuthorityRuntimeState.transportCredentialEnrollments; }
  Vector<ProdigyTransportCredentialEnrollmentOperation>& operations() { return brain.masterAuthorityRuntimeState.transportCredentialEnrollmentOperations; }

  ProdigyTransportCredentialEnrollment record(uint128_t node, Role role, State state, uint64_t generation)
  {
    ProdigyTransportCredentialEnrollment value = {};
    value.operationUUID = ++nextCredential;
    value.nodeUUID = node;
    value.clusterUUID = clusterUUID;
    value.authorityEpoch = 71;
    value.keyEpoch = 72;
    value.authorityGeneration = generation;
    value.role = role;
    value.state = state;
    return value;
  }

  void enroll(uint128_t node, bool isBrain, uint64_t generation)
  {
    ledger().push_back(record(node, Role::neuron, State::active, generation));
    if (isBrain) ledger().push_back(record(node, Role::brain, State::active, generation));
  }

  static ClusterMachine member(uint128_t node, bool isBrain)
  {
    ClusterMachine machine = {};
    machine.uuid = node;
    machine.isBrain = isBrain;
    machine.source = ClusterMachineSource::created;
    machine.backing = ClusterMachineBacking::cloud;
    machine.hasCloud = true;
    machine.cloud.cloudID.snprintf<"vm-{itoa}"_ctv>(uint64_t(node));
    return machine;
  }

  void join(uint128_t node, bool isBrain)
  {
    brain.authoritativeTopology.machines.push_back(member(node, isBrain));
    ++brain.authoritativeTopology.version;
    if (isBrain) ++brain.nBrains;
    Machine *machine = new Machine();
    // This ring never completes a close, so the address of a lost machine stays closing.
    while (Ring::socketIsClosing(&machine->neuron)) { closing.emplace_back(machine); machine = new Machine(); }
    machine->uuid = node;
    machine->isBrain = isBrain;
    machine->cloudID.assign(brain.authoritativeTopology.machines.back().cloud.cloudID);
    machine->topologySource = uint8_t(ClusterMachineSource::created);
    machine->state = MachineState::healthy;
    machine->runtimeReady = isBrain;
    machine->rack = &rack;
    machine->neuron.machine = machine;
    rack.machines.insert(machine);
    brain.machines.insert(machine);
    brain.machinesByUUID.insert_or_assign(node, machine);
    brain.neurons.insert(&machine->neuron);
  }

  bool connect(uint128_t node)
  {
    auto& peer = peers[node];
    if (peer) brain.brains.erase(peer.get());
    peer = std::make_unique<BrainView>();
    if (!authenticateTransportCredentialPeer(brain, *peer, node)) return false;
    peer->version = ProdigyBinaryVersion;
    peer->machine = brain.findMachineByUUIDForTest(node);
    if (peer->machine) peer->machine->brain = peer.get();
    String frame = {};
    brain.brainHandler(peer.get(), buildBrainMessage(frame, BrainTopic::acknowledgeCapabilities, capabilities));
    return true;
  }

  // The Neuron control stream over which the machine takes new Brain rosters.
  bool connectNeuron(uint128_t node)
  {
    Machine *machine = brain.findMachineByUUIDForTest(node);
    const auto entry = std::find_if(ledger().begin(), ledger().end(), [&](const auto& candidate) {
      return candidate.nodeUUID == node && candidate.role == Role::neuron && candidate.state == State::active;
    });
    if (machine == nullptr || entry == ledger().end()) return false;
    auto& stream = machine->neuron;
    stream.connected = true;
    stream.isFixedFile = true;
    stream.fslot = int(node & 0x7fff);
    ++stream.ioGeneration;
    ProdigyTransportCredentialBootstrap local = {};
    ProdigyTransportTLSStream remote = {};
    String prelude = {};
    reserveTransportStream(stream);
    reserveTransportStream(remote);
    if (!prodigyBuildTransportCredentialBootstrap(brain.masterAuthorityRuntimeState.transportCredentialAuthorityRoot, *entry,
            ledger(), true, local, brain.masterAuthorityRuntimeState.generation) ||
        !prodigyRenderLocalTransportCredentialPrelude(local, prelude) ||
        !brain.beginInternalControlTransport(&stream, false, Role::neuron, node) ||
        !remote.beginTransportAEGISWithPrelude(true, node, prelude,
            [local](const String& claimed, std::array<uint8_t, 32>& psk, String& context, uint128_t& uuid) {
              return prodigyResolveTransportCredentialBootstrapPeer(local, claimed, "brain-neuron"_ctv, psk.data(), context, uuid);
            }) || !completeTransportHandshake(stream, remote)) return false;
    stream.transportPeerProjectionCapable = stream.transportCredentialLifecycleCapable = true;
    stream.transportPeerProjectionIOGeneration = stream.ioGeneration;
    stream.transportPeerProjectionAuthorityEpoch = brain.masterAuthorityEpoch;
    return true;
  }

  // Every connected Neuron saves the roster that it was sent, and connects
  // again when its credential was replaced.
  void acknowledgeRosters()
  {
    Vector<uint128_t> replaced = {};
    for (Machine *machine : brain.machines)
      if (machine->neuron.connected && !brain.internalControlStreamCredentialCurrent(&machine->neuron, Role::neuron))
        replaced.push_back(machine->uuid);
    for (uint128_t node : replaced) connectNeuron(node);
    Vector<NeuronView *> streams = {};
    for (Machine *machine : brain.machines) if (machine->neuron.transportPeerProjectionNonce != 0) streams.push_back(&machine->neuron);
    for (NeuronView *stream : streams)
      if (brain.unfinishedTransportCredentialLifecycle(stream->machine->uuid) != nullptr)
        brain.acknowledgeTransportCredentialLifecycleProjection(stream, stream->transportPeerProjectionNonce,
                                                                stream->transportPeerProjectionGeneration, true);
      else
        brain.acknowledgeTransportCredentialPeerProjection(stream, stream->transportPeerProjectionNonce,
                                                           stream->transportPeerProjectionGeneration, true);
  }

  // This Brain becomes the next master of `previous`, from the state `held` by a majority.
  void succeed(CredentialRetirementCluster& previous, const ProdigyMasterAuthorityRuntimeState& held)
  {
    auto& state = brain.masterAuthorityRuntimeState;
    state = held;
    state.generation = ((prodigyMasterAuthorityTerm(held.generation) + 1) << prodigyMasterAuthorityTermShift) + 1;
    brain.durableMasterAuthorityRuntimeStateGeneration = state.generation;
    brain.masterAuthorityEpoch = previous.brain.masterAuthorityEpoch + 1;
    Vector<uint128_t> gone = {};
    for (const auto& known : brain.authoritativeTopology.machines)
      if (std::none_of(previous.brain.authoritativeTopology.machines.begin(), previous.brain.authoritativeTopology.machines.end(),
                       [&](const auto& member) { return member.uuid == known.uuid; })) gone.push_back(known.uuid);
    for (uint128_t node : gone) forget(node);
    brain.authoritativeTopology.version = previous.brain.authoritativeTopology.version;
    (void)brain.restoreRetiredMachineIdentitiesFromRuntimeState();
    Vector<uint128_t> others = {};
    for (const auto& [node, peer] : peers) others.push_back(node);
    for (uint128_t node : others) connect(node);
    followed = held;
    (void)brain.reDriveTransportCredentialEnrollmentOperationsAfterPromotion();
    acknowledge();
  }

  // A credential was once revoked through a scoped lifecycle, so every later
  // revocation needs its own receipt.
  void addLifecycleHistory()
  {
    auto retired = record(0x9d70, Role::neuron, State::revoked, rootGeneration);
    ProdigyTransportCredentialEnrollmentOperation history = {};
    history.protocolVersion = 2;
    history.lifecycleOperationUUID = ++nextCredential;
    history.lifecycleKind = ProdigyTransportCredentialLifecycleKind::revoke;
    history.lifecyclePhase = ProdigyTransportCredentialLifecyclePhase::complete;
    history.predecessor = retired;
    history.electorate = brain.transportCredentialCurrentElectorate();
    history.pinnedMasterAuthorityEpoch = 1;
    history.frozenAuthorityGeneration = rootGeneration;
    history.transitionGeneration = history.activationGeneration = rootGeneration + 1;
    ledger().push_back(retired);
    operations().push_back(history);
    brain.masterAuthorityRuntimeState.generation = brain.durableMasterAuthorityRuntimeStateGeneration = rootGeneration + 1;
    followed = brain.masterAuthorityRuntimeState;
    acknowledge();
  }

  // Another Brain accepts the state only by its own rules, from the last one it took.
  static bool accepts(const ProdigyMasterAuthorityRuntimeState& before, const ProdigyMasterAuthorityRuntimeState& after)
  {
    TestBrain follower;
    follower.brainConfig.clusterUUID = clusterUUID;
    follower.masterAuthorityRuntimeState = before;
    follower.hasCompletedInitialMasterElection = true;
    follower.nBrains = 3;
    return follower.transportCredentialLifecycleHistoryMatches(after) &&
        prodigyValidatePersistentTransportCredentialEnrollments(after.transportCredentialEnrollments,
            &after.transportCredentialAuthorityRoot, clusterUUID, after.generation) &&
        prodigyValidatePersistentTransportCredentialEnrollmentOperations(
            after.transportCredentialEnrollmentOperations, after.transportCredentialEnrollments, after.generation, nullptr,
            after.transportCredentialsCompactedThrough);
  }

  void acknowledge()
  {
    followersAccept &= accepts(followed, brain.masterAuthorityRuntimeState);
    followed = brain.masterAuthorityRuntimeState;
    for (BrainView *peer : brain.brains)
      if (peer != nullptr && !peer->quarantined && !silent.contains(peer->uuid))
        acknowledgeTransportCredentialAuthority(brain, *peer);
  }

  // Every receipt arrives and every owner takes its next step.
  void settle(uint32_t rounds = 12)
  {
    for (uint32_t round = 0; round < rounds; ++round)
    {
      Vector<NeuronView *> closed = {};
      for (auto& [neuron, retirement] : brain.retiringMachinesByNeuron)
        if (!retirement.ringCloseObserved) closed.push_back(neuron);
      for (NeuronView *neuron : closed) brain.closeHandler(neuron);
      acknowledge();
      brain.reapRetiringMachines();
      acknowledge();
      brain.driveTransportCredentialEnrollmentOperations();
    }
  }

  bool active(uint128_t node)
  {
    return std::any_of(ledger().begin(), ledger().end(), [&](const auto& entry) {
      return entry.nodeUUID == node && entry.state != State::revoked;
    });
  }

  bool active(uint128_t node, Role role)
  {
    return std::any_of(ledger().begin(), ledger().end(), [&](const auto& entry) {
      return entry.nodeUUID == node && entry.role == role && entry.state != State::revoked;
    });
  }

  bool brainActive(uint128_t node) { return active(node, Role::brain); }

  void commit() { brain.commitMasterAuthorityStateChangeAsync([](bool) {}); }

  // The provider lost the machine: the ordinary retirement owner takes it.
  void lose(uint128_t node)
  {
    silent.insert(node);
    Machine *machine = brain.findMachineByUUIDForTest(node);
    if (machine == nullptr) return;
    machine->neuron.connected = false;
    machine->neuron.isFixedFile = false;
    machine->neuron.fslot = -1;
    brain.decommissionMachine(machine);
  }

  // An older version settled this retirement, so no journal names the machine.
  void forget(uint128_t node)
  {
    auto& topology = brain.authoritativeTopology;
    for (auto entry = topology.machines.begin(); entry != topology.machines.end(); ++entry)
      if (entry->uuid == node)
      {
        if (entry->isBrain) --brain.nBrains;
        topology.machines.erase(entry);
        ++topology.version;
        break;
      }
    if (auto peer = peers.find(node); peer != peers.end())
    {
      brain.brains.erase(peer->second.get());
      peers.erase(peer);
    }
    if (Machine *machine = brain.findMachineByUUIDForTest(node); machine != nullptr)
    {
      brain.machines.erase(machine);
      brain.machinesByUUID.erase(node);
      brain.neurons.erase(&machine->neuron);
      rack.machines.erase(machine);
      delete machine;
    }
  }

  uint64_t beginAdd(uint128_t node, bool isBrain)
  {
    ProdigyPendingAddMachinesOperation operation = {};
    operation.operationID = brain.masterAuthorityRuntimeState.nextPendingAddMachinesOperationID++;
    operation.plannedTopology = brain.authoritativeTopology;
    operation.plannedTopology.machines.push_back(member(node, isBrain));
    operation.machinesToBootstrap.push_back(member(node, isBrain));
    const uint64_t operationID = operation.operationID;
    brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.push_back(std::move(operation));
    commit();
    acknowledge();
    (void)brain.ensurePendingAddMachinesTransportCohort(operationID);
    return operationID;
  }

  // The members with which the operation would end now, or none if it cannot.
  std::set<uint128_t> mergedMembers(uint64_t operationID)
  {
    std::set<uint128_t> members;
    const auto *operation = brain.findPendingAddMachinesOperation(operationID);
    ClusterTopology merged = {};
    String failure = {};
    if (operation == nullptr || !brain.mergePendingAddMachinesTopology(*operation, merged, failure)) return members;
    for (const auto& machine : merged.machines) members.insert(machine.uuid);
    return members;
  }

  // An operator ends an operation whose machines never joined.
  bool abandonAdd(uint64_t operationID)
  {
    const auto *operation = brain.findPendingAddMachinesOperation(operationID);
    if (operation == nullptr) return false;
    // The machines that were removed since are not left running.
    Vector<String> every = {}, bought = {};
    for (const auto& machine : operation->plannedTopology.machines)
      if (!brain.clusterTopologyContainsMachineIdentity(brain.authoritativeTopology, machine)) every.push_back(machine.cloud.cloudID);
    for (const auto& machine : operation->machinesToBootstrap) bought.push_back(machine.cloud.cloudID);
    String failure = {};
    if (every.size() > bought.size() && brain.applyAddMachinesAbandon(*operation, every, failure, nullptr)) return false;
    if (!brain.applyAddMachinesAbandon(*operation, bought, failure, nullptr)) return false;
    commit();
    acknowledge();
    return true;
  }

  bool rotate(uint128_t node, uint128_t operationUUID, Role role = Role::neuron)
  {
    ProdigyTransportCredentialLifecycleRequest request = {};
    request.clusterUUID = clusterUUID;
    request.operationUUID = operationUUID;
    request.nodeUUID = node;
    request.role = role;
    request.kind = ProdigyTransportCredentialLifecycleKind::rotate;
    request.expectedAuthorityGeneration = brain.masterAuthorityRuntimeState.generation;
    ProdigyTransportCredentialLifecycleResponse response = {};
    return brain.requestTransportCredentialLifecycle(request, response);
  }

  bool unfinished()
  {
    return std::any_of(operations().begin(), operations().end(), Brain::transportCredentialOperationUnfinished);
  }

  // The machine booted with its credential: record that and end the operation.
  bool finishAdd(uint64_t operationID, uint128_t node, bool isBrain)
  {
    settle(4);
    if (!brain.addMachinesTransportCohortQualified(operationID)) return false;
    brain.markAddMachinesTransportCredentialDeliveredAsync(operationID, node);
    settle(2);
    // The operation still checks its credentials before it admits the machine.
    if (!brain.addMachinesTransportCohortQualified(operationID)) return false;
    join(node, isBrain);
    auto& pending = brain.masterAuthorityRuntimeState.pendingAddMachinesOperations;
    for (auto entry = pending.begin(); entry != pending.end(); ++entry)
      if (entry->operationID == operationID) { pending.erase(entry); break; }
    commit();
    const bool connected = !isBrain || connect(node);
    settle(4);
    return connected;
  }
};

static void testRetiredMachineCredentialsAreRevoked(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, W = Cluster::W;

  for (const bool isBrain : {false, true})
  {
    const uint128_t lost = isBrain ? B : W;
    Cluster cluster({A, B, C}, {W});
    Machine *machine = cluster.brain.findMachineByUUIDForTest(lost);
    // Only a machine that left for good loses its credential.
    bool kept = true;
    for (const MachineState state : {MachineState::missing, MachineState::unresponsive, MachineState::updatingOS,
                                     MachineState::neuronRebooting, MachineState::hardRebooting})
    {
      machine->state = state;
      cluster.settle(2);
      kept &= cluster.active(lost);
    }
    // A new master can know the member before it has the Machine.
    cluster.brain.machinesByUUID.erase(lost);
    cluster.settle(2);
    kept &= cluster.active(lost);
    cluster.brain.machinesByUUID.insert_or_assign(lost, machine);
    suite.expect(kept && cluster.brain.masterAuthorityRuntimeState.generation == Cluster::rootGeneration,
                 isBrain ? "transport_retirement_keeps_an_absent_brain" : "transport_retirement_keeps_an_absent_worker");

    // Each receipt can be the last one before a crash. The revocation never
    // comes before the durable topology removal that proves it.
    machine->state = MachineState::hardwareFailure;
    cluster.brain.holdRuntimePersistence = true;
    cluster.lose(lost);
    bool ordered = true, revoked = false;
    for (uint32_t step = 0; step < 64 && !(revoked && cluster.brain.retiredMachineIdentities.empty()); ++step)
    {
      const bool active = cluster.active(lost);
      ProdigyMachineRetirementJournal journal = {};
      ordered &= cluster.brain.decodeMachineRetirementJournal(cluster.brain.masterAuthorityRuntimeState, journal);
      const bool proven = journal.retirements.size() == 1 && journal.retirements.front().topologyVersion != 0;
      if (!active && !revoked) ordered &= proven;
      if (active) ordered &= !cluster.brain.retiredMachineIdentities.empty();
      revoked = !active;
      if (!cluster.brain.pendingRuntimePersistence.empty()) cluster.brain.finishRuntimePersistence(true);
      else cluster.settle(1);
    }
    cluster.brain.holdRuntimePersistence = false;
    while (!cluster.brain.pendingRuntimePersistence.empty()) cluster.brain.finishRuntimePersistence(true);
    cluster.settle();
    suite.expect(ordered && revoked && !cluster.active(lost),
                 isBrain ? "transport_retirement_revokes_a_brain_after_its_durable_removal"
                         : "transport_retirement_revokes_a_worker_after_its_durable_removal");
    suite.expect(cluster.brainActive(A) && cluster.brainActive(C) && cluster.active(isBrain ? W : B) &&
                     cluster.brain.retiredMachineIdentities.empty() && cluster.followersAccept,
                 isBrain ? "transport_retirement_of_a_brain_leaves_the_others_and_settles"
                         : "transport_retirement_of_a_worker_leaves_the_others_and_settles");
    const Vector<uint128_t> voters = isBrain ? Vector<uint128_t> {A, C} : Vector<uint128_t> {A, B, C};
    suite.expect(cluster.brain.transportCredentialCurrentElectorate() == voters,
                 isBrain ? "transport_retirement_of_a_brain_shrinks_the_electorate"
                         : "transport_retirement_of_a_worker_keeps_the_electorate");
  }
}

static void testRetiredCredentialProofNeedsTheTopologyMajority(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, W = Cluster::W;
  for (const bool isBrain : {false, true})
  {
    const uint128_t lost = isBrain ? B : W;
    Cluster cluster({A, B, C}, {W});
    auto& records = cluster.brain.retiredMachineIdentities;
    cluster.brain.holdRuntimePersistence = true;
    cluster.lose(lost);
    for (uint32_t step = 0; step < 32 && (records.empty() || records.begin()->second.topologyVersion == 0); ++step)
      if (!cluster.brain.pendingRuntimePersistence.empty()) cluster.brain.finishRuntimePersistence(true);
      else
      {
        cluster.acknowledge();
        cluster.brain.reapRetiringMachines();
      }
    // Only this Brain holds the recorded removal. The others stop answering.
    cluster.silent = {B, C};
    cluster.brain.holdRuntimePersistence = false;
    while (!cluster.brain.pendingRuntimePersistence.empty()) cluster.brain.finishRuntimePersistence(true);
    cluster.settle();
    const bool minority = !records.empty() && records.begin()->second.topologyVersion != 0 && cluster.active(lost);
    cluster.silent = {B};
    cluster.settle();
    suite.expect(minority && !cluster.active(lost) && cluster.followersAccept,
                 isBrain ? "transport_retirement_of_a_brain_waits_for_a_topology_majority"
                         : "transport_retirement_of_a_worker_waits_for_a_topology_majority");
  }

  // The record proves the removal only together with a topology that has it.
  Cluster cluster({A, B, C}, {W});
  cluster.forget(W);
  auto& record = cluster.brain.retiredMachineIdentities[7];
  record.id = 7;
  record.machine = Cluster::member(W, false);
  const auto proven = [&](uint64_t topologyVersion) {
    record.topologyVersion = topologyVersion;
    if (!cluster.brain.writeMachineRetirementJournalCarrier()) return false;
    cluster.commit();
    cluster.acknowledge();
    return cluster.brain.retiredTransportCredentialNodes({W, A, B, 0}) == Vector<uint128_t> {W};
  };
  const uint64_t version = cluster.brain.authoritativeTopology.version;
  suite.expect(!proven(0) && !proven(version + 1) && proven(version), "transport_retirement_proof_needs_the_recorded_topology");
  cluster.silent = {B, C};
  const bool minority = proven(version);
  cluster.silent = {B};
  suite.expect(!minority && proven(version), "transport_retirement_proof_needs_a_topology_majority");
  cluster.brain.weAreMaster = false;
  suite.expect(!proven(version), "transport_retirement_proof_needs_the_master");
}

static void testRepeatedBrainReplacementKeepsTheCredentialQuorum(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, D = Cluster::D, E = Cluster::E, F = Cluster::F,
                 G = Cluster::G, W = Cluster::W;
  {
    Cluster cluster({A, B, C});
    uint32_t joined = 0;
    for (const auto& [lost, replacement] : {std::pair {B, D}, std::pair {C, E}, std::pair {D, F}, std::pair {E, G}})
    {
      cluster.lose(lost);
      cluster.settle();
      const uint64_t operationID = cluster.beginAdd(replacement, true);
      if (!cluster.finishAdd(operationID, replacement, true)) break;
      cluster.settle();
      ++joined;
    }
    suite.expect(joined == 4, "transport_repeated_brain_replacement_never_loses_the_credential_quorum");
    suite.expect(cluster.brain.transportCredentialCurrentElectorate() == Vector<uint128_t> {A, F, G} &&
                     cluster.brain.retiredMachineIdentities.empty() && cluster.followersAccept,
                 "transport_repeated_brain_replacement_leaves_only_the_live_electorate");
  }
  for (const auto& [enrollment, abandoned] : {std::pair {false, false}, std::pair {true, false}, std::pair {true, true}})
  {
    // Three of the five frozen voters are lost while an operation is unfinished.
    Cluster cluster({A, B, C, D, E}, {W});
    for (uint128_t node : {A, E, W}) suite.require(cluster.connectNeuron(node), "transport_unfinished_operation_fixture_authenticates_each_neuron");
    uint64_t operationID = 0;
    if (enrollment) operationID = cluster.beginAdd(F, true);
    else suite.require(cluster.rotate(W, 0x9dc4), "transport_unfinished_operation_fixture_starts_a_rotation");
    for (uint128_t lost : {B, C, D}) { cluster.lose(lost); cluster.settle(); }
    suite.expect(cluster.unfinished() && cluster.brainActive(B) && cluster.brainActive(C) && cluster.brainActive(D) &&
                     cluster.brain.retiredMachineIdentities.size() == 3 &&
                     std::all_of(cluster.operations().begin(), cluster.operations().end(), [](const auto& operation) {
                       return operation.electorate.size() == 5;
                     }),
                 enrollment ? "transport_unfinished_enrollment_keeps_its_frozen_electorate"
                            : "transport_unfinished_rotation_keeps_its_frozen_electorate");
    // Both finish without them, though the plan of the enrollment still names
    // them. Its operator can also end it.
    if (abandoned) suite.expect(cluster.abandonAdd(operationID), "transport_unfinished_enrollment_can_be_abandoned_without_its_voters");
    else if (enrollment)
      suite.expect(cluster.mergedMembers(operationID) == std::set<uint128_t> {A, E, F, W} && cluster.finishAdd(operationID, F, true),
                   "transport_unfinished_enrollment_completes_without_its_retired_voters");
    for (uint32_t round = 0; round < 16; ++round) { cluster.acknowledgeRosters(); cluster.settle(2); }
    suite.expect(!cluster.unfinished() && cluster.active(W) && cluster.brain.retiredMachineIdentities.empty() &&
                     cluster.brain.transportCredentialCurrentElectorate() ==
                         (enrollment && !abandoned ? Vector<uint128_t> {A, E, F} : Vector<uint128_t> {A, E}) && cluster.followersAccept,
                 abandoned    ? "transport_abandoned_enrollment_releases_its_retired_voters"
                 : enrollment ? "transport_completed_enrollment_releases_its_retired_voters"
                              : "transport_unfinished_rotation_completes_and_releases_its_retired_voters");
  }
}

static void testForgottenRetirementsHealOnlyFromProof(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, D = Cluster::D, E = Cluster::E, W = Cluster::W, X = Cluster::X;
  const auto lateMember = [](Cluster& cluster, uint128_t node, bool isBrain) {
    auto& state = cluster.brain.masterAuthorityRuntimeState;
    cluster.enroll(node, isBrain, ++state.generation);
    cluster.brain.durableMasterAuthorityRuntimeStateGeneration = state.generation;
    cluster.join(node, isBrain);
    if (isBrain) cluster.connect(node);
    cluster.followed = state;
    cluster.acknowledge();
  };
  {
    // Two of four voters are gone, and an enrollment already waits for them.
    Cluster cluster({A, B, C}, {W});
    lateMember(cluster, D, true);
    for (uint128_t node : {B, C, W}) cluster.forget(node);
    const uint64_t operationID = cluster.beginAdd(E, true);
    suite.expect(cluster.finishAdd(operationID, E, true), "transport_stuck_ledger_can_enroll_again");
    cluster.settle();
    suite.expect(cluster.brain.transportCredentialCurrentElectorate() == Vector<uint128_t> {A, D, E} &&
                     !cluster.active(W) && cluster.followersAccept,
                 "transport_stuck_ledger_revokes_its_forgotten_machines");
  }
  {
    // The first machines can join after the first Brain. An absent one proves nothing.
    Cluster cluster({A, B, C});
    cluster.forget(C);
    cluster.settle();
    suite.expect(cluster.brainActive(C), "transport_forgotten_seed_without_a_later_member_keeps_its_credential");
    // A member that has not reported its UUID may be the absent machine.
    auto& members = cluster.brain.authoritativeTopology.machines;
    members.push_back(Cluster::member(X, false));
    members.back().uuid = 0;
    lateMember(cluster, W, false);
    cluster.settle();
    suite.expect(cluster.brainActive(C), "transport_forgotten_seed_waits_for_an_unidentified_member");
    std::erase_if(members, [](const auto& member) { return member.uuid == 0; });
    cluster.settle();
    suite.expect(!cluster.active(C) && cluster.brainActive(B) && cluster.followersAccept,
                 "transport_forgotten_seed_is_revoked_once_a_later_member_proves_its_removal");
  }
  {
    // The topology can be older than the newest enrollment.
    Cluster cluster({A, B, C});
    lateMember(cluster, X, false);
    lateMember(cluster, D, true);
    cluster.forget(D);
    cluster.settle();
    suite.expect(cluster.brainActive(D), "transport_forgotten_newest_member_keeps_its_credential");
  }
  {
    // A machine that an unfinished operation still names is not gone.
    Cluster cluster({A, B, C});
    lateMember(cluster, D, true);
    cluster.forget(C);
    ProdigyPendingAddMachinesOperation pending = {};
    pending.operationID = 77;
    pending.plannedTopology = cluster.brain.authoritativeTopology;
    pending.plannedTopology.machines.push_back(Cluster::member(C, true));
    cluster.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.push_back(pending);
    cluster.settle();
    const bool named = cluster.active(C, Cluster::Role::brain) && cluster.active(C, Cluster::Role::neuron);
    cluster.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.clear();
    cluster.commit();
    // Neither is a Brain that still holds a live registered stream.
    const bool connected = cluster.connect(C);
    cluster.silent.insert(C);
    cluster.settle();
    const bool live = cluster.brainActive(C);
    BrainView *stream = cluster.peers[C].get();
    cluster.brain.brains.erase(stream);
    cluster.settle();
    suite.expect(named && connected && live && !cluster.brainActive(C) && cluster.followersAccept,
                 "transport_forgotten_brain_waits_for_its_operation_and_its_stream");
  }
}

static void testRetiredCredentialRevocationSurvivesACrash(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, W = Cluster::W;
  for (const bool history : {false, true})
  {
    Cluster cluster({A, B, C}, {W});
    if (history) cluster.addLifecycleHistory();
    // The last state that a majority held before the revocation.
    cluster.brain.holdRuntimePersistence = true;
    cluster.lose(W);
    ProdigyMasterAuthorityRuntimeState held = {};
    bool recorded = false;
    for (uint32_t step = 0; step < 32 && cluster.active(W); ++step)
    {
      ProdigyMachineRetirementJournal journal = {};
      (void)cluster.brain.decodeMachineRetirementJournal(cluster.brain.masterAuthorityRuntimeState, journal);
      if (journal.retirements.size() == 1 && journal.retirements.front().topologyVersion != 0)
      { held = cluster.brain.masterAuthorityRuntimeState; recorded = true; }
      if (!cluster.brain.pendingRuntimePersistence.empty()) cluster.brain.finishRuntimePersistence(true);
      else cluster.settle(1);
    }
    suite.expect(recorded && !cluster.active(W), "transport_retirement_crash_window_exists");
    const auto alone = cluster.brain.masterAuthorityRuntimeState;
    cluster.brain.holdRuntimePersistence = false;
    while (!cluster.brain.pendingRuntimePersistence.empty()) cluster.brain.finishRuntimePersistence(true);

    Cluster successor({C, A, B}, {W});
    successor.succeed(cluster, held);
    const bool pending = successor.active(W);
    successor.settle();
    suite.expect(pending && !successor.active(W) && successor.brainActive(A) && successor.brainActive(B) &&
                     successor.followersAccept,
                 history ? "transport_retirement_with_history_is_finished_by_the_next_master"
                         : "transport_retirement_is_finished_by_the_next_master");
    // The first master saved its revocation but nobody else did. It returns and follows.
    suite.expect(Cluster::accepts(alone, successor.brain.masterAuthorityRuntimeState),
                 history ? "transport_retirement_with_history_lets_the_former_master_follow"
                         : "transport_retirement_lets_the_former_master_follow");
    // An older version can win that election. It keeps the credential, so the
    // former master must take the state without its own revocation.
    TestBrain former;
    former.brainConfig.clusterUUID = Cluster::clusterUUID;
    former.masterAuthorityRuntimeState = alone;
    former.hasCompletedInitialMasterElection = true;
    former.nBrains = 3;
    auto older = held;
    older.generation = ((prodigyMasterAuthorityTerm(alone.generation) + 1) << prodigyMasterAuthorityTermShift) + 1;
    const bool elected = former.transportCredentialLifecycleHistoryMatches(older);
    older.generation = alone.generation + 1;
    suite.expect(elected && (!history || !former.transportCredentialLifecycleHistoryMatches(older)),
                 history ? "transport_retirement_with_history_follows_an_older_master" : "transport_retirement_follows_an_older_master");
  }
}

static void testRetirementRecordYieldsToAReturningMachine(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C;
  Cluster cluster({A, B, C});
  // An operation admits the same machine again before its credentials are revoked.
  cluster.brain.holdRuntimePersistence = true;
  cluster.lose(B);
  auto& records = cluster.brain.retiredMachineIdentities;
  for (uint32_t step = 0; step < 32 && (records.empty() || records.begin()->second.topologyVersion == 0); ++step)
    if (!cluster.brain.pendingRuntimePersistence.empty()) cluster.brain.finishRuntimePersistence(true);
    else cluster.settle(1);
  suite.require(!records.empty() && records.begin()->second.topologyVersion != 0 && cluster.brainActive(B),
                "transport_returning_machine_fixture_records_the_removal");
  ProdigyPendingAddMachinesOperation returning = {};
  returning.operationID = 78;
  returning.plannedTopology = cluster.brain.authoritativeTopology;
  returning.plannedTopology.machines.push_back(Cluster::member(B, true));
  returning.machinesToBootstrap.push_back(Cluster::member(B, true));
  cluster.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.push_back(returning);
  cluster.commit();
  cluster.brain.holdRuntimePersistence = false;
  while (!cluster.brain.pendingRuntimePersistence.empty()) cluster.brain.finishRuntimePersistence(true);
  cluster.settle();
  suite.expect(cluster.brainActive(B) && records.empty(), "transport_retirement_record_does_not_wait_for_a_machine_that_joins_again");
  cluster.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.clear();
  cluster.join(B, true);
  cluster.commit();
  suite.require(cluster.connect(B), "transport_returning_machine_authenticates");
  cluster.silent.erase(B);
  cluster.settle();
  suite.expect(cluster.brainActive(B) && cluster.brain.authoritativeTopology.machines.size() == 3 && cluster.followersAccept,
               "transport_returning_machine_stays_a_member");
}

static void testRotationOfARetiredBrainFinishes(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, D = Cluster::D;
  Cluster cluster({A, B, C, D});
  for (uint128_t node : {A, C, D}) suite.require(cluster.connectNeuron(node), "transport_brain_rotation_authenticates_each_neuron");
  suite.require(cluster.rotate(B, 0x9dc5, Cluster::Role::brain), "transport_brain_rotation_starts");
  cluster.lose(B);
  for (uint32_t round = 0; round < 16; ++round) { cluster.acknowledgeRosters(); cluster.settle(2); }
  suite.expect(!cluster.unfinished() && !cluster.active(B) && cluster.brain.retiredMachineIdentities.empty() &&
                   cluster.brain.transportCredentialCurrentElectorate() == Vector<uint128_t> {A, C, D} && cluster.followersAccept,
               "transport_rotation_of_a_retired_brain_finishes_and_is_revoked");
}

static void testRetiredCredentialsWithLifecycleHistory(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  using Phase = ProdigyTransportCredentialLifecyclePhase;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, D = Cluster::D, W = Cluster::W;
  {
    Cluster cluster({A, B, C}, {W});
    cluster.addLifecycleHistory();
    for (uint128_t node : {A, C}) suite.require(cluster.connectNeuron(node), "transport_history_authenticates_each_neuron");
    cluster.lose(B);
    cluster.settle();
    // One machine cannot take the new roster, so new machines are not held back for it.
    suite.expect(cluster.brainActive(B) && cluster.brain.retiredMachineIdentities.size() == 1 &&
                     !cluster.unfinished(),
                 "transport_history_waits_for_every_neuron_before_a_brain_revocation");
    cluster.lose(C);
    cluster.silent.erase(C);
    cluster.settle(1);
    suite.require(cluster.connectNeuron(W), "transport_history_authenticates_the_last_neuron");
    for (uint32_t round = 0; round < 16; ++round) { cluster.settle(1); cluster.acknowledgeRosters(); }
    suite.expect(!cluster.active(B) && !cluster.active(C) && cluster.brainActive(A) && cluster.active(W) &&
                     cluster.brain.retiredMachineIdentities.empty(),
                 "transport_history_revokes_each_retired_brain_through_its_lifecycle");
    suite.expect(cluster.followersAccept, "transport_history_states_are_accepted_by_other_brains");
  }
  {
    // A rotation cannot wait for a machine that never returns.
    Cluster cluster({A, B, C}, {W});
    for (uint128_t node : {A, W}) suite.require(cluster.connectNeuron(node), "transport_rotation_authenticates_each_neuron");
    suite.require(cluster.rotate(W, 0x9dc1), "transport_rotation_starts");
    cluster.settle(3);
    const bool waits = cluster.operations().size() == 1 && cluster.operations().front().lifecyclePhase == Phase::prepared;
    cluster.lose(W);
    cluster.settle();
    suite.expect(waits && !cluster.active(W) && cluster.followersAccept && cluster.brain.retiredMachineIdentities.empty() &&
                     !cluster.unfinished(),
                 "transport_rotation_of_a_retired_machine_finishes_and_is_revoked");
  }
  {
    // A bare revocation must reach every Brain before the first receipt exists.
    Cluster cluster({A, B, C, D}, {W});
    suite.require(cluster.connectNeuron(A), "transport_first_lifecycle_authenticates_the_neuron");
    cluster.silent.insert(C);
    cluster.lose(W);
    cluster.settle();
    const bool refused = !cluster.rotate(A, 0x9dc2);
    cluster.silent.clear();
    cluster.acknowledge();
    suite.expect(!cluster.active(W) && refused && cluster.rotate(A, 0x9dc2),
                 "transport_first_lifecycle_waits_until_every_brain_holds_earlier_revocations");
  }
  {
    // One Brain alone saved an operation before it lost its mastership.
    Cluster cluster({A, B, C}, {W});
    suite.require(cluster.connectNeuron(W), "transport_uncommitted_lifecycle_authenticates_the_neuron");
    const auto held = cluster.brain.masterAuthorityRuntimeState;
    suite.require(cluster.rotate(W, 0x9dc3), "transport_uncommitted_lifecycle_starts");
    const auto alone = cluster.brain.masterAuthorityRuntimeState;
    auto next = held;
    next.generation = (uint64_t(1) << prodigyMasterAuthorityTermShift) + 1;
    auto sameTerm = held;
    sameTerm.generation = alone.generation + 1;
    auto released = alone;
    released.transportCredentialEnrollmentOperations.front().lifecyclePhase = Phase::staged;
    suite.expect(Cluster::accepts(alone, next) && !Cluster::accepts(alone, sameTerm) && !Cluster::accepts(released, next),
                 "transport_uncommitted_lifecycle_yields_only_to_a_later_term");
  }
  {
    // One Brain alone enrolled a machine before it lost its mastership.
    Cluster cluster({A, B, C}, {W});
    cluster.addLifecycleHistory();
    const auto held = cluster.brain.masterAuthorityRuntimeState;
    auto alone = held;
    ++alone.generation;
    alone.transportCredentialEnrollments.push_back(cluster.record(0x9dc4, Cluster::Role::neuron, Cluster::State::active, held.generation));
    auto next = held;
    next.generation = (uint64_t(1) << prodigyMasterAuthorityTermShift) + 1;
    auto sameTerm = held;
    sameTerm.generation = alone.generation + 1;
    suite.expect(Cluster::accepts(held, alone) && Cluster::accepts(alone, next) && !Cluster::accepts(alone, sameTerm),
                 "transport_uncommitted_enrollment_yields_only_to_a_later_term");
  }
}

static void testRetiredBrainCannotReturn(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, W = Cluster::W;
  Cluster cluster({A, B, C}, {W});
  suite.require(cluster.connectNeuron(W), "transport_returning_brain_fixture_authenticates_the_worker");
  const auto names = [&](uint128_t node) {
    ProdigyTransportCredentialBootstrap roster = {};
    String fingerprint = {};
    return cluster.brain.buildPublicNeuronTransportProjection(W, roster, fingerprint) &&
        std::any_of(roster.authorizedPeers.begin(), roster.authorizedPeers.end(),
                    [&](const auto& peer) { return peer.nodeUUID == node; });
  };
  const bool before = names(B);
  const auto old = cluster.brain.masterAuthorityRuntimeState;
  ProdigyPersistentLocalBrainState survivor = {};
  suite.require(prodigyBuildLocalTransportCredentialState(old.transportCredentialAuthorityRoot, old.transportCredentialEnrollments,
                    C, ProdigyTransportCredentialNodeRole::brain, survivor, old.generation),
                "transport_returning_brain_fixture_saves_the_survivor");
  cluster.lose(B);
  cluster.settle();
  BrainView& live = *cluster.peers[B];
  suite.expect(!cluster.active(B) && live.tlsPeerVerified &&
                   !cluster.brain.internalControlStreamCredentialCurrent(&live, ProdigyTransportCredentialNodeRole::brain) &&
                   !cluster.brain.internalBrainLifecycleStreamAuthorized(&live),
               "transport_retired_brain_stream_loses_its_authority");
  suite.expect(before && !names(B) && names(C), "transport_retired_brain_leaves_the_neuron_rosters");
  suite.expect(prodigyRestoreLocalTransportCredentialsFromAuthority(cluster.brain.masterAuthorityRuntimeState,
                   ProdigyTransportCredentialNodeRole::brain, survivor),
               "transport_retired_brain_does_not_stop_a_survivor_from_restarting");

  // It comes back with the state and the credential that it had.
  BrainView returned = {};
  const auto current = cluster.brain.masterAuthorityRuntimeState;
  auto presented = std::find_if(old.transportCredentialEnrollments.begin(), old.transportCredentialEnrollments.end(),
      [&](const auto& entry) { return entry.nodeUUID == B && entry.role == ProdigyTransportCredentialNodeRole::brain; });
  ProdigyTransportCredentialPrelude claim = {};
  claim.operationUUID = presented->operationUUID;
  claim.nodeUUID = B;
  claim.authorityEpoch = presented->authorityEpoch;
  claim.keyEpoch = presented->keyEpoch;
  claim.authorityGeneration = presented->authorityGeneration;
  claim.role = presented->role;
  String prelude = {};
  ProdigyTransportTLSStream remote = {};
  reserveTransportStream(returned);
  reserveTransportStream(remote);
  const bool opened = prodigyRenderTransportCredentialPrelude(claim, prelude) &&
      cluster.brain.beginInternalControlTransport(&returned, false, ProdigyTransportCredentialNodeRole::brain, B) &&
      remote.beginTransportAEGISWithPrelude(true, B, prelude,
          [&](const String& claimed, std::array<uint8_t, 32>& psk, String& context, uint128_t& uuid) {
            return prodigyResolveBrainTransportCredentialPeer(old.transportCredentialAuthorityRoot, old.transportCredentialEnrollments, B,
                ProdigyTransportCredentialNodeRole::brain, claimed, "brain-brain"_ctv, psk.data(), context, uuid);
          }) && completeTransportHandshake(returned, remote);
  suite.expect(!opened && current == cluster.brain.masterAuthorityRuntimeState, "transport_returned_retired_brain_is_refused");

  // The same machine identity can join again, with new credentials only.
  const uint64_t operationID = cluster.beginAdd(B, true);
  suite.expect(cluster.finishAdd(operationID, B, true) && cluster.brainActive(B) && cluster.followersAccept &&
                   std::count_if(cluster.ledger().begin(), cluster.ledger().end(),
                                 [&](const auto& entry) { return entry.nodeUUID == B; }) == 4,
               "transport_retired_identity_joins_again_with_new_credentials");
}

// The stream to a Brain that no longer answers is closed.
static void closeBrainStream(CredentialRetirementCluster& cluster, uint128_t node)
{
  BrainView& peer = *cluster.peers[node];
  peer.isFixedFile = false;
  peer.fslot = -1;
  peer.connected = peer.registrationFresh = false;
  peer.quarantined = true;
}

static bool bundleExecWaitsForAuthority(TestBrain& brain)
{
  brain.updateSelfWorkerFailure.clear();
  brain.prepareLocalBundleExecRecoveryAsync([](bool) {});
  return textContains(brain.updateSelfWorkerFailure, "acknowledged by every registered peer");
}

static bool concurrentUpdateSupported(TestBrain& brain)
{
  ProdigyAdmittedUpdateRequest request = {};
  request.version = 2;
  request.brainConcurrency = ProdigyUpdateSelfMinimumConcurrency;
  return brain.admittedUpdateConcurrencySupported(request);
}

// A retired Brain never answers again, so nothing may wait for it, count it or
// dial it. A Brain that is only absent keeps its seat, and blocks.
static void testRetiredBrainLeavesThePeerSet(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C;
  ScopedFreshRing ring = {};
  Cluster cluster({A, B, C});
  ResumableAddMachinesBrain& brain = cluster.brain;
  BrainView *lost = cluster.peers[B].get();
  suite.expect(brain.masterAuthorityRuntimeStateAcknowledgedByRegisteredPeers() && !bundleExecWaitsForAuthority(brain) &&
                   concurrentUpdateSupported(brain),
               "retired_brain_fixture_upgrades_with_every_peer");

  lost->version = ProdigyLargeContainerSnapshotMinimumVersion - 1;
  closeBrainStream(cluster, B);
  cluster.silent.insert(B);
  cluster.settle(2);
  brain.runBrainPeerHeartbeatTick();
  suite.expect(brain.brains.contains(lost) && !brain.masterAuthorityRuntimeStateAcknowledgedByRegisteredPeers() &&
                   bundleExecWaitsForAuthority(brain) && !concurrentUpdateSupported(brain) &&
                   brain.containerRecordLimit() == prodigyContainerRecordsLegacyMaximum,
               "absent_brain_still_blocks_an_upgrade");

  // Its machine failed. The retirement is journaled first, while the topology
  // still names the Brain.
  brain.findMachineByUUIDForTest(B)->state = MachineState::hardwareFailure;
  brain.holdRuntimePersistence = true;
  cluster.lose(B);
  bool named = true, blocked = true;
  for (uint32_t step = 0; step < 32 && lost->retired == false; ++step)
  {
    brain.runBrainPeerHeartbeatTick();
    blocked &= brain.brains.contains(lost) && !brain.masterAuthorityRuntimeStateAcknowledgedByRegisteredPeers();
    named &= std::any_of(brain.authoritativeTopology.machines.begin(), brain.authoritativeTopology.machines.end(),
                         [&](const auto& member) { return member.uuid == B; });
    if (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
    else cluster.settle(1);
  }
  suite.expect(named && blocked && lost->retired && lost->quarantined, "retiring_brain_blocks_until_the_topology_drops_it");
  brain.holdRuntimePersistence = false;
  while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
  cluster.settle();
  suite.expect(brain.retiredMachineIdentities.empty() && brain.nBrains == 2, "retired_brain_fixture_settles");

  // A worker phase that is done waits for receipts, and no more will arrive.
  brain.updateSelfWorkerMachineUUIDs.insert(Cluster::W);
  brain.updateSelfWorkerStateUploadedMachineUUIDs.insert(Cluster::W);
  brain.updateSelfWorkerClientGoneEpoch = brain.masterAuthorityEpoch;
  brain.completeWorkerBundleUpgradeIfReady();
  const bool waited = brain.updateSelfWorkerAwaitingAuthorityAck;
  brain.runBrainPeerHeartbeatTick();
  suite.expect(waited && !brain.updateSelfWorkerAwaitingAuthorityAck, "retired_brain_releases_a_finished_worker_phase");
  brain.updateSelfWorkerMachineUUIDs.clear();
  brain.updateSelfWorkerStateUploadedMachineUUIDs.clear();
  brain.updateSelfWorkerClientGoneEpoch.reset();
  cluster.acknowledge();
  suite.expect(!brain.brains.contains(lost) && brain.brains.size() == 1 && !brain.masterAuthorityReplicationByPeer.contains(lost),
               "retired_brain_leaves_the_peer_set");
  suite.expect(brain.masterAuthorityRuntimeStateAcknowledgedByRegisteredPeers() && !bundleExecWaitsForAuthority(brain) &&
                   concurrentUpdateSupported(brain),
               "retired_brain_does_not_block_an_upgrade");
  suite.expect(brain.containerRecordLimit() != prodigyContainerRecordsLegacyMaximum, "retired_brain_does_not_limit_the_snapshot");
  MothershipUpgradeAdmissionReport report = {};
  brain.collectUpgradeAdmissionReport(report);
  suite.expect(report.commissionedBrainCount == 2 && brain.upgradeAdmissionObservation.requiredPeerCount == 1,
               "retired_brain_is_not_observed_for_an_upgrade");
  // The survivor is still needed.
  closeBrainStream(cluster, C);
  brain.runBrainPeerHeartbeatTick();
  suite.expect(brain.brains.size() == 1 && !brain.masterAuthorityRuntimeStateAcknowledgedByRegisteredPeers() &&
                   bundleExecWaitsForAuthority(brain),
               "absent_survivor_still_blocks_an_upgrade");
}

// A stream that is still open closes first. Whatever arrives late for the view
// finds it in no set.
static void testRetiredBrainViewOutlivesItsPendingWork(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C;
  const auto retire = [&](Cluster& cluster) {
    BrainView& lost = *cluster.peers[B];
    lost.peerAddressText.assign("10.6.0.12"_ctv);
    (void)ClusterMachine::parseIPAddressLiteral(lost.peerAddressText, lost.peerAddress);
    cluster.brain.findMachineByUUIDForTest(B)->state = MachineState::hardwareFailure;
    cluster.lose(B);
    cluster.settle();
    return lost.retired && cluster.brain.retiredMachineIdentities.empty() && cluster.brain.brains.contains(&lost);
  };
  {
    ScopedFreshRing ring = {};
    Cluster cluster({A, B, C});
    BrainView& lost = *cluster.peers[B];
    lost.isFixedFile = true;
    lost.fslot = 9;
    lost.weConnectToIt = true;
    const bool retired = retire(cluster);
    for (uint32_t tick = 0; tick < 2; ++tick) cluster.brain.dropRetiredBrainPeers();
    suite.expect(retired && Ring::socketIsClosing(&lost) && cluster.brain.brains.contains(&lost) &&
                     !cluster.brain.masterAuthorityRuntimeStateAcknowledgedByRegisteredPeers(),
                 "retired_brain_stream_closes_before_its_view_leaves");
  }
  ScopedFreshRing ring = {};
  Cluster cluster({A, B, C});
  ResumableAddMachinesBrain& brain = cluster.brain;
  BrainView& lost = *cluster.peers[B];
  closeBrainStream(cluster, B);
  lost.weConnectToIt = true;
  lost.connectTimeoutMs = 1000;
  brain.armBrainReconnectWaiterIfAbsent(&lost, 1000, true, "test");
  const bool retired = retire(cluster);
  brain.brainFound(&lost);
  if (lost.fd >= 0) ::close(lost.fd);
  lost.fd = lost.fslot = -1;
  suite.expect(retired && lost.quarantined, "retired_brain_is_never_found_again");

  auto *caller = reinterpret_cast<struct sockaddr_in *>(&brain.brain_saddr);
  memset(&brain.brain_saddr, 0, sizeof(brain.brain_saddr));
  caller->sin_family = AF_INET;
  (void)::inet_pton(AF_INET, "10.6.0.12", &caller->sin_addr);
  brain.brain_saddrlen = sizeof(struct sockaddr_in);
  const uint32_t epoch = lost.transportEpoch;
  brain.brainSocket.isFixedFile = true;
  brain.brainSocket.fslot = 12;
  brain.acceptHandler(&brain.brainSocket, 11);
  brain.brainSocket.isFixedFile = false;
  brain.brainSocket.fslot = -1;
  suite.expect(!lost.connected && lost.fslot < 0 && lost.transportEpoch == epoch && brain.unlistedBrainSeenMs != 0,
               "retired_brain_cannot_connect");
  brain.attemptBrainPeerReconnectNow(&lost, true, "test");
  suite.expect(!lost.connectAttemptPending() && lost.fslot < 0, "retired_brain_is_not_dialed");

  for (bool *pending : {&lost.pendingSend, &lost.pendingRecv, &lost.pendingConnect})
  {
    *pending = true;
    brain.dropRetiredBrainPeers();
    suite.expect(brain.brains.contains(&lost), "retired_brain_view_waits_for_its_operations");
    *pending = false;
  }
  brain.armBrainMissingWaiterIfAbsent(&lost, 1000, "test");
  Vector<TimeoutPacket *> timers = {};
  timers.push_back(brain.brainReconnectWaiters[&lost]);
  timers.push_back(brain.brainWaiters[&lost]);
  brain.dropRetiredBrainPeers();
  suite.expect(!brain.brains.contains(&lost) && brain.brainReconnectWaiters.empty() && brain.brainWaiters.empty() &&
                   brain.findBrainViewByUUID(B) == nullptr && lost.machine == nullptr,
               "retired_brain_view_leaves_with_its_timers");
  for (TimeoutPacket *timer : timers) brain.dispatchTimeout(timer);
  lost.pendingSend = lost.pendingRecv = true;
  brain.sendHandler(&lost, 8);
  brain.recvHandler(&lost, 8);
  brain.connectHandler(&lost, 0);
  brain.closeHandler(&lost);
  brain.attemptBrainPeerReconnectNow(&lost, true, "test");
  suite.expect(brain.brains.size() == 1 && brain.brainReconnectWaiters.empty() && brain.brainWaiters.empty() &&
                   brain.brainHandshakeWaiters.empty() && !lost.connected && lost.transportEpoch == epoch,
               "late_work_for_a_retired_brain_does_nothing");
}

// A follower keeps the view until it has the removal itself, and drops it
// whether it hears of the removal or completes the retirement as next master.
static void testNextMasterDropsARetiredBrain(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C;
  ProdigyMasterAuthorityRuntimeState journaled = {}, removed = {};
  {
    ScopedFreshRing ring = {};
    Cluster cluster({A, B, C});
    closeBrainStream(cluster, B);
    cluster.brain.findMachineByUUIDForTest(B)->state = MachineState::hardwareFailure;
    cluster.brain.holdRuntimePersistence = true;
    cluster.lose(B);
    for (uint32_t step = 0; step < 32 && removed.generation == 0; ++step)
    {
      if (!cluster.brain.pendingRuntimePersistence.empty()) cluster.brain.finishRuntimePersistence(true);
      else cluster.settle(1);
      ProdigyMachineRetirementJournal journal = {};
      (void)cluster.brain.decodeMachineRetirementJournal(cluster.brain.masterAuthorityRuntimeState, journal);
      if (journal.retirements.size() != 1) continue;
      (journal.retirements.front().topologyVersion == 0 ? journaled : removed) = cluster.brain.masterAuthorityRuntimeState;
    }
    cluster.brain.holdRuntimePersistence = false;
    while (!cluster.brain.pendingRuntimePersistence.empty()) cluster.brain.finishRuntimePersistence(true);
  }
  suite.expect(journaled.generation != 0 && removed.generation > journaled.generation, "next_master_fixture_records_each_phase");

  for (const bool heardOfRemoval : {false, true})
  {
    ScopedFreshRing ring = {};
    Cluster next({C, A, B});
    ResumableAddMachinesBrain& brain = next.brain;
    BrainView& lost = *next.peers[B];
    closeBrainStream(next, B);
    next.silent.insert(B);
    brain.findMachineByUUIDForTest(B)->state = MachineState::hardwareFailure;
    brain.weAreMaster = false;
    next.peers[A]->isMasterBrain = true;
    brain.masterAuthorityRuntimeState = heardOfRemoval ? removed : journaled;
    brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
    const bool restored = brain.restoreRetiredMachineIdentitiesFromRuntimeState();
    // Without its topology this Brain cannot tell who left.
    brain.topologyUnreadable = true;
    const bool refused = !brain.applyReplicatedMachineRetirementTopology(brain.masterAuthorityRuntimeState) || !heardOfRemoval;
    brain.dropRetiredBrainPeers();
    suite.expect(restored && refused && !lost.retired && brain.brains.contains(&lost), "follower_without_its_topology_keeps_the_view");
    brain.topologyUnreadable = false;
    const bool applied = brain.applyReplicatedMachineRetirementTopology(brain.masterAuthorityRuntimeState);
    brain.dropRetiredBrainPeers();
    suite.expect(applied && brain.brains.contains(&lost) != heardOfRemoval && brain.nBrains == (heardOfRemoval ? 2 : 3),
                 heardOfRemoval ? "follower_drops_a_retired_brain" : "follower_keeps_a_brain_that_the_topology_names");

    next.peers[A]->isMasterBrain = false;
    brain.weAreMaster = true;
    ++brain.masterAuthorityEpoch;
    next.acknowledge();
    suite.expect(brain.masterAuthorityRuntimeStateAcknowledgedByRegisteredPeers() == heardOfRemoval,
                 heardOfRemoval ? "next_master_is_not_blocked_by_a_dropped_brain" : "next_master_is_blocked_by_a_retiring_brain");
    next.settle();
    brain.dropRetiredBrainPeers();
    next.acknowledge();
    suite.expect(brain.retiredMachineIdentities.empty() && !brain.brains.contains(&lost) && brain.nBrains == 2 &&
                     brain.masterAuthorityRuntimeStateAcknowledgedByRegisteredPeers(),
                 heardOfRemoval ? "next_master_settles_a_dropped_brain" : "next_master_finishes_and_drops_a_retiring_brain");
  }
}

// The same Brain can also be admitted again before its retirement record is
// settled. The topology names it, so it keeps its view and blocks.
static void testReadmittedBrainIsNotRetired(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C;
  ScopedFreshRing ring = {};
  Cluster cluster({A, B, C});
  ResumableAddMachinesBrain& brain = cluster.brain;
  BrainView& lost = *cluster.peers[B];
  closeBrainStream(cluster, B);
  brain.findMachineByUUIDForTest(B)->state = MachineState::hardwareFailure;
  brain.holdRuntimePersistence = true;
  cluster.lose(B);
  for (uint32_t step = 0; step < 32 && lost.retired == false; ++step)
    if (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
    else cluster.settle(1);
  const bool open = lost.retired && brain.retiredMachineIdentities.size() == 1 &&
      !brain.retiredMachineIdentities.begin()->second.authoritySettled;
  brain.authoritativeTopology.machines.push_back(Cluster::member(B, true));
  ++brain.authoritativeTopology.version;
  const bool applied = brain.applyPostRetirementBrainMembership(brain.authoritativeTopology);
  brain.dropRetiredBrainPeers();
  suite.expect(open && applied && !lost.retired && brain.brains.contains(&lost) && brain.nBrains == 3 &&
                   !brain.masterAuthorityRuntimeStateAcknowledgedByRegisteredPeers(),
               "readmitted_brain_keeps_its_view_and_blocks");
}

// The same machine can join again under a new UUID, before or after the old
// view left. The new member blocks like any other Brain.
static void testRetiredBrainMachineJoinsAgain(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, D = Cluster::D;
  for (const bool dropped : {false, true})
  {
    ScopedFreshRing ring = {};
    Cluster cluster({A, B, C});
    ResumableAddMachinesBrain& brain = cluster.brain;
    BrainView& lost = *cluster.peers[B];
    closeBrainStream(cluster, B);
    lost.peerAddressText.assign("10.6.0.12"_ctv);
    (void)ClusterMachine::parseIPAddressLiteral(lost.peerAddressText, lost.peerAddress);
    brain.findMachineByUUIDForTest(B)->state = MachineState::hardwareFailure;
    cluster.lose(B);
    cluster.settle();
    const bool retired = lost.retired && brain.retiredMachineIdentities.empty();
    // The view also leaves where peer heartbeats are off.
    brain.brainPeerHeartbeatIntervalMs = 0;
    if (dropped) brain.runBrainPeerHeartbeatTick();
    suite.expect(brain.brains.contains(&lost) == !dropped, "retired_brain_leaves_without_peer_heartbeats");
    ClusterMachine again = Cluster::member(D, true);
    prodigyAppendUniqueClusterMachineAddress(again.addresses.privateAddresses, "10.6.0.12"_ctv, 24, "10.6.0.1"_ctv);
    brain.authoritativeTopology.machines.push_back(again);
    ++brain.authoritativeTopology.version;
    brain.restoreBrainsFromClusterTopology(brain.authoritativeTopology);
    brain.nBrains = clusterTopologyBrainCount(brain.authoritativeTopology);
    brain.dropRetiredBrainPeers();
    BrainView *joined = brain.findBrainViewByUUID(D);
    cluster.acknowledge();
    cluster.settle(2);
    suite.expect(retired && joined != nullptr && !joined->retired && brain.brains.contains(joined) && brain.brains.size() == 2 &&
                     (joined == &lost) == !dropped && brain.findBrainViewByUUID(B) == nullptr && brain.nBrains == 3,
                 dropped ? "readopted_brain_gets_a_new_view" : "readopted_brain_takes_the_old_view");
    suite.expect(!brain.masterAuthorityRuntimeStateAcknowledgedByRegisteredPeers() && bundleExecWaitsForAuthority(brain),
                 dropped ? "readopted_brain_blocks_until_it_answers" : "readopted_brain_on_the_old_view_blocks_until_it_answers");
    if (joined != nullptr) brain.brains.erase(joined);
    if (joined != &lost) delete joined;
  }
}

static void testAbandonedBrainDoesNotStopASurvivorFromRestarting(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, D = Cluster::D;
  const auto saved = [](Cluster& cluster, uint128_t node, ProdigyPersistentLocalBrainState& local) {
    const auto& state = cluster.brain.masterAuthorityRuntimeState;
    local = {};
    return prodigyBuildLocalTransportCredentialState(state.transportCredentialAuthorityRoot, state.transportCredentialEnrollments,
                                                     node, Cluster::Role::brain, local, state.generation);
  };
  const auto restarts = [](Cluster& cluster, ProdigyPersistentLocalBrainState local) {
    const auto& state = cluster.brain.masterAuthorityRuntimeState;
    return prodigyRestoreLocalTransportCredentialsFromAuthority(state, Cluster::Role::brain, local) &&
        local.transportCredentials.committedAuthorityGeneration == state.generation &&
        std::all_of(local.transportCredentials.authorizedPeers.begin(), local.transportCredentials.authorizedPeers.end(),
                    [&](const auto& peer) {
                      return std::find(state.transportCredentialEnrollments.begin(), state.transportCredentialEnrollments.end(), peer) !=
                          state.transportCredentialEnrollments.end();
                    }) &&
        std::none_of(local.transportCredentials.authorizedPeers.begin(), local.transportCredentials.authorizedPeers.end(),
                     [](const auto& peer) { return peer.nodeUUID == D; });
  };
  for (const bool history : {false, true})
  {
    Cluster cluster({A, B, C});
    if (history) cluster.addLifecycleHistory();
    for (uint128_t node : {A, B, C}) suite.require(cluster.connectNeuron(node), "transport_abandoned_brain_authenticates_each_neuron");
    const uint64_t operationID = cluster.beginAdd(D, true);
    cluster.settle(4);
    // The survivor saved the roster that names the new Brain.
    ProdigyPersistentLocalBrainState survivor = {}, candidate = {};
    suite.require(cluster.brainActive(D) && saved(cluster, C, survivor) && saved(cluster, D, candidate) &&
                      survivor.transportCredentials.currentlyAuthorizes(D, Cluster::Role::brain),
                  "transport_abandoned_brain_reached_the_survivors_roster");
    suite.expect(cluster.abandonAdd(operationID) && !cluster.active(D) && cluster.followersAccept,
                 "transport_abandoned_brain_loses_its_credentials");
    suite.expect(restarts(cluster, survivor),
                 history ? "transport_abandoned_brain_with_history_does_not_stop_a_survivor_from_restarting"
                         : "transport_abandoned_brain_does_not_stop_a_survivor_from_restarting");
    suite.expect(!prodigyRestoreLocalTransportCredentialsFromAuthority(cluster.brain.masterAuthorityRuntimeState,
                     Cluster::Role::brain, candidate),
                 "transport_abandoned_brain_itself_does_not_start_again");
  }
  {
    // The survivor also took a staged revocation, before or after the abandoned one.
    Cluster cluster({A, B, C});
    for (uint128_t node : {A, B, C}) suite.require(cluster.connectNeuron(node), "transport_abandoned_brain_authenticates_each_neuron");
    ProdigyPersistentLocalBrainState survivor = {};
    suite.require(cluster.rotate(B, 0x9dc6, Cluster::Role::brain), "transport_abandoned_brain_fixture_rotates_a_brain");
    const auto stage = [&] {
      ProdigyTransportCredentialLifecycleProjection projection = {};
      projection.protocolVersion = 1;
      projection.operation = cluster.operations().front();
      projection.committedAuthorityGeneration = cluster.brain.masterAuthorityRuntimeState.generation;
      const auto local = std::find_if(cluster.ledger().begin(), cluster.ledger().end(), [](const auto& entry) {
        return entry.nodeUUID == C && entry.role == Cluster::Role::neuron;
      });
      auto roster = cluster.ledger();
      for (auto& entry : roster)
        if (entry.operationUUID == projection.operation.predecessor.operationUUID) entry = projection.operation.successor;
      for (auto& entry : roster)
        if (entry.operationUUID == projection.operation.successor.operationUUID) entry.state = Cluster::State::active;
      ProdigyTransportCredentialBootstrap neuron = {};
      bool revoked = false;
      return prodigyBuildTransportCredentialBootstrap(cluster.brain.masterAuthorityRuntimeState.transportCredentialAuthorityRoot,
                 *local, roster, true, projection.target, projection.committedAuthorityGeneration) &&
          prodigyApplyLocalTransportCredentialLifecycleProjection(survivor, projection, neuron, revoked);
    };
    suite.require(saved(cluster, C, survivor) && stage(), "transport_abandoned_brain_fixture_stages_the_rotation");
    for (uint32_t round = 0; round < 8; ++round)
    {
      cluster.acknowledgeRosters();
      cluster.settle(1);
      if (!cluster.brain.internalControlStreamCredentialCurrent(cluster.peers[B].get(), Cluster::Role::brain)) cluster.connect(B);
    }
    suite.require(!cluster.unfinished() && restarts(cluster, survivor), "transport_abandoned_brain_fixture_finishes_the_rotation");
    const auto staged = survivor;
    const uint64_t operationID = cluster.beginAdd(D, true);
    cluster.settle(4);
    suite.require(prodigyRestoreLocalTransportCredentialsFromAuthority(cluster.brain.masterAuthorityRuntimeState,
                      Cluster::Role::brain, survivor) && survivor.transportCredentials.currentlyAuthorizes(D, Cluster::Role::brain),
                  "transport_abandoned_brain_joins_a_roster_with_an_earlier_lifecycle");
    suite.require(cluster.abandonAdd(operationID), "transport_abandoned_brain_ends_with_an_earlier_lifecycle");
    suite.expect(restarts(cluster, survivor) && restarts(cluster, staged),
                 "transport_abandoned_brain_after_a_staged_rotation_does_not_stop_a_survivor");
  }
}

// Fills the ledger with the finished history of machines that came and left.
// Each one got its two credentials in an operation and lost them again.
static void addFinishedTransportHistory(CredentialRetirementCluster& cluster, uint32_t machines, bool receipts)
{
  using Cluster = CredentialRetirementCluster;
  auto& state = cluster.brain.masterAuthorityRuntimeState;
  Vector<uint128_t> voters = cluster.brain.transportCredentialCurrentElectorate();
  cluster.brain.transportCredentialLedgerLimit = 512;
  for (uint32_t index = 0; index < machines; ++index)
  {
    const uint64_t enrolled = ++state.generation, revoked = ++state.generation;
    for (const auto role : {Cluster::Role::neuron, Cluster::Role::brain})
    {
      const auto record = cluster.record(0xa0000 + index, role, Cluster::State::revoked, enrolled);
      cluster.ledger().push_back(record);
      ProdigyTransportCredentialEnrollmentOperation operation = {};
      operation.enrollment = record;
      operation.electorate = voters;
      operation.pinnedMasterAuthorityEpoch = 1;
      operation.transitionGeneration = revoked;
      operation.phase = ProdigyTransportCredentialEnrollmentOperationPhase::revoked;
      if (!receipts) { cluster.operations().push_back(operation); continue; }
      ProdigyTransportCredentialEnrollmentOperation receipt = {};
      if (prodigyBuildTransportCredentialRevocationReceipt(record, cluster.ledger(), 1, revoked, receipt)) cluster.operations().push_back(receipt);
    }
  }
  cluster.brain.durableMasterAuthorityRuntimeStateGeneration = state.generation;
  cluster.followed = state;
  cluster.acknowledge();
}

static void testTransportCredentialLedgerCompaction(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  using State = Cluster::State;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, D = Cluster::D, W = Cluster::W, X = Cluster::X;
  const auto stateOf = [](Cluster& cluster) -> ProdigyMasterAuthorityRuntimeState& { return cluster.brain.masterAuthorityRuntimeState; };
  const auto fresh = [](ProdigyMasterAuthorityRuntimeState state, uint64_t terms = 0) {
    state.generation = ((prodigyMasterAuthorityTerm(state.generation) + terms) << prodigyMasterAuthorityTermShift) +
        (terms ? 1 : (state.generation & ((uint64_t(1) << prodigyMasterAuthorityTermShift) - 1)) + 1);
    return state;
  };
  for (const bool history : {false, true})
  {
    Cluster cluster({A, B, C}, {W});
    if (history) cluster.addLifecycleHistory();
    const auto original = stateOf(cluster);
    addFinishedTransportHistory(cluster, 120, history);
    cluster.settle(2);
    suite.expect(cluster.ledger().size() > 240 && stateOf(cluster).transportCredentialsCompactedThrough == 0,
                 "transport_compaction_leaves_a_half_empty_ledger");
    addFinishedTransportHistory(cluster, 30, history);
    const auto full = stateOf(cluster);

    // One Brain does not hold the last revocation yet.
    auto& unread = *cluster.peers[C];
    cluster.silent.insert(C);
    cluster.brain.masterAuthorityReplicationByPeer.erase(&unread);
    cluster.settle(2);
    const bool waitsForAll = stateOf(cluster).transportCredentialsCompactedThrough == 0;
    cluster.silent.erase(C);
    // Another one cannot read a compacted state.
    unread.transportCredentialCompactionCapabilityAcknowledged = false;
    cluster.settle(2);
    const bool waitsForReaders = stateOf(cluster).transportCredentialsCompactedThrough == 0;
    unread.transportCredentialCompactionCapabilityAcknowledged = true;
    // An operation can still name what a compaction would drop.
    auto& pending = stateOf(cluster).pendingAddMachinesOperations;
    ProdigyPendingAddMachinesOperation waiting = {};
    waiting.operationID = 77;
    waiting.plannedTopology = cluster.brain.authoritativeTopology;
    pending.push_back(waiting);
    cluster.settle(2);
    const bool waitsForOperations = stateOf(cluster).transportCredentialsCompactedThrough == 0;
    pending.clear();
    // The release of a running update was checked against the state as it is.
    cluster.brain.pendingMothershipUpdateArtifact = std::make_shared<Brain::PendingMothershipUpdateArtifact>();
    cluster.settle(2);
    const bool waitsForUpdate = stateOf(cluster).transportCredentialsCompactedThrough == 0;
    cluster.brain.pendingMothershipUpdateArtifact.reset();
    suite.expect(waitsForAll && waitsForReaders && waitsForOperations && waitsForUpdate,
                 "transport_compaction_waits_for_every_brain_and_for_pending_operations");
    cluster.settle(4);
    const auto compacted = stateOf(cluster);
    suite.expect(compacted.transportCredentialsCompactedThrough == full.generation && cluster.followersAccept &&
                     compacted.transportCredentialEnrollments.size() < 80 && compacted.transportCredentialEnrollmentOperations.size() <= 65 &&
                     std::all_of(full.transportCredentialEnrollments.begin(), full.transportCredentialEnrollments.end(), [&](const auto& entry) {
                       return entry.state == State::revoked || compacted.transportCredentialEnrollments.contains(entry);
                     }),
                 history ? "transport_compaction_with_history_keeps_every_live_credential" : "transport_compaction_keeps_every_live_credential");
    unread.transportCredentialCompactionCapabilityAcknowledged = false;
    suite.expect(!cluster.brain.peerCanReceiveMasterAuthorityState(&unread), "transport_compacted_state_is_not_sent_to_an_old_reader");
    unread.transportCredentialCompactionCapabilityAcknowledged = true;

    // A Brain returns with the ledger from before, in which dropped credentials were usable.
    auto usable = full;
    for (auto& entry : usable.transportCredentialEnrollments) entry.state = State::active;
    usable.transportCredentialEnrollmentOperations.clear();
    suite.expect(Cluster::accepts(original, compacted) && Cluster::accepts(full, compacted) && Cluster::accepts(usable, compacted),
                 "transport_compacted_state_is_accepted_by_a_returning_brain");
    // Its old ledger never replaces the compacted one, not even with a new term.
    const auto dropped = std::find_if(full.transportCredentialEnrollments.begin(), full.transportCredentialEnrollments.end(),
        [&](const auto& entry) { return !compacted.transportCredentialEnrollments.contains(entry); });
    suite.require(dropped != full.transportCredentialEnrollments.end(), "transport_compaction_drops_a_credential");
    auto resurrected = fresh(compacted);
    resurrected.transportCredentialEnrollments.push_back(*dropped);
    resurrected.transportCredentialEnrollments.back().state = State::active;
    suite.expect(!Cluster::accepts(compacted, fresh(full)) && !Cluster::accepts(compacted, fresh(usable, 1)) &&
                     !Cluster::accepts(compacted, resurrected),
                 "transport_compaction_never_lets_a_dropped_credential_return");
    // Only this Brain saved the compaction. The next master does not have it.
    suite.expect(Cluster::accepts(compacted, fresh(full, 1)), "transport_uncommitted_compaction_lets_the_former_master_follow");
    // Only this Brain saved an enrollment, and the next master has compacted.
    // A row below its floor may be one that it dropped, one above may not.
    const auto withLocalRow = [&](ProdigyMasterAuthorityRuntimeState state) {
      ++state.generation;
      state.transportCredentialEnrollments.push_back(cluster.record(0x9dc5, Cluster::Role::neuron, State::active, state.generation - 1));
      return state;
    };
    const auto below = withLocalRow(original), above = withLocalRow(compacted);
    suite.expect(Cluster::accepts(original, below) && Cluster::accepts(compacted, above) &&
                     Cluster::accepts(below, fresh(compacted, 1)) && Cluster::accepts(above, fresh(compacted, 1)) &&
                     Cluster::accepts(above, fresh(full, 1)) &&
                     (!history || !Cluster::accepts(above, fresh(fresh(compacted)))) &&
                     !Cluster::accepts(above, fresh(usable, 1)),
                 "transport_uncommitted_enrollment_yields_to_a_later_term_that_has_compacted");

    // The persisted form of a compacted state, and of one that never was.
    String bytes = {}, before = {};
    ProdigyMasterAuthorityRuntimeState restored = {}, cleared = compacted;
    BitseryEngine::serialize(bytes, compacted);
    BitseryEngine::serialize(before, original);
    suite.expect(BitseryEngine::deserializeSafe(bytes, restored) &&
                     restored.transportCredentialsCompactedThrough == compacted.transportCredentialsCompactedThrough &&
                     restored.transportCredentialEnrollments == compacted.transportCredentialEnrollments &&
                     BitseryEngine::deserializeSafe(before, cleared) && cleared.transportCredentialsCompactedThrough == 0,
                 "transport_compaction_generation_is_persisted");

    // Machines still join, leave and return, and their credentials end as before.
    cluster.lose(W);
    cluster.settle();
    suite.expect(!cluster.active(W) && cluster.brain.retiredMachineIdentities.empty(), "transport_compacted_ledger_revokes_a_retired_machine");
    const uint64_t operationID = cluster.beginAdd(D, true);
    suite.expect(cluster.finishAdd(operationID, D, true) && cluster.followersAccept && cluster.brainActive(D),
                 "transport_compacted_ledger_enrolls_a_new_brain");
    if (!history) { cluster.lose(B); cluster.settle(); }
    suite.expect(cluster.followersAccept && (history || (!cluster.active(B) && cluster.brain.retiredMachineIdentities.empty())) &&
                     Cluster::accepts(full, stateOf(cluster)) && Cluster::accepts(compacted, stateOf(cluster)),
                 "transport_compacted_ledger_keeps_working_after_a_replacement");
  }
  {
    // The generations no longer show who joined first, so an absent machine
    // is judged only by its retirement record. One that is held blocks it.
    Cluster cluster({A, B, C}, {W, X});
    cluster.forget(W);
    addFinishedTransportHistory(cluster, 150, false);
    cluster.settle(3);
    const bool held = stateOf(cluster).transportCredentialsCompactedThrough == 0 && cluster.active(W);
    stateOf(cluster).transportCredentialsCompactedThrough = stateOf(cluster).generation;
    cluster.commit();
    cluster.acknowledge();
    const uint64_t operationID = cluster.beginAdd(D, true);
    const bool joined = cluster.finishAdd(operationID, D, true);
    cluster.settle();
    suite.expect(held && joined && cluster.active(W), "transport_compaction_waits_for_an_unproven_machine");
  }
}

static void testTransportCredentialCompactionKeepsWhatNeuronsHold(TestSuite& suite)
{
  using Kind = ProdigyTransportCredentialLifecycleKind;
  using Role = ProdigyTransportCredentialNodeRole;
  using State = ProdigyTransportCredentialEnrollmentState;
  Vector<ProdigyTransportCredentialEnrollment> ledger = {};
  Vector<ProdigyTransportCredentialEnrollmentOperation> operations = {};
  const auto enroll = [&](uint128_t node, Role role, uint64_t generation, State state) {
    ProdigyTransportCredentialEnrollment entry = {};
    entry.operationUUID = 0x1000 + ledger.size();
    entry.nodeUUID = node;
    entry.clusterUUID = 9;
    entry.authorityEpoch = entry.keyEpoch = 1;
    entry.authorityGeneration = generation;
    entry.role = role;
    entry.state = state;
    ledger.push_back(entry);
    return entry;
  };
  const auto finished = [&](const auto& predecessor, Kind kind, uint64_t frozen, uint64_t transition) {
    ProdigyTransportCredentialEnrollmentOperation operation = {};
    operation.protocolVersion = 2;
    operation.lifecycleOperationUUID = 0x9000 + operations.size();
    operation.lifecycleKind = kind;
    operation.lifecyclePhase = ProdigyTransportCredentialLifecyclePhase::complete;
    operation.predecessor = predecessor;
    operation.predecessor.state = State::revoked;
    for (auto& entry : ledger) if (entry.operationUUID == predecessor.operationUUID) entry.state = State::revoked;
    operation.electorate = {1, 2, 3};
    operation.pinnedMasterAuthorityEpoch = 1;
    operation.frozenAuthorityGeneration = frozen;
    operation.activationGeneration = operation.transitionGeneration = transition;
    if (kind == Kind::rotate) operation.successor = enroll(predecessor.nodeUUID, predecessor.role, frozen + 1, State::active);
    operations.push_back(operation);
    return operation;
  };
  for (uint128_t node : {1, 2, 3, 4, 5})
    for (Role role : {Role::neuron, Role::brain}) enroll(node, role, 10, State::active);
  const auto brainOf = [&](uint128_t node) {
    return *std::find_if(ledger.begin(), ledger.end(), [&](const auto& entry) {
      return entry.nodeUUID == node && entry.role == Role::brain && entry.state == State::active; });
  };
  // Node 4 lost only its Brain role. Node 5 was revoked before the last staged change.
  const auto lostRole = finished(brainOf(4), Kind::revoke, 11, 12);
  const auto replaced = finished(brainOf(5), Kind::revoke, 13, 14);
  for (auto& entry : ledger) if (entry.nodeUUID == 5) entry.state = State::revoked;
  const auto held = finished(brainOf(1), Kind::rotate, 15, 17);
  uint64_t generation = 20;
  for (uint32_t index = 0; index < 100; ++index, generation += 4)
  {
    const auto neuron = *std::find_if(ledger.begin(), ledger.end(), [&](const auto& entry) {
      return entry.nodeUUID == 2 && entry.role == Role::neuron && entry.state == State::active; });
    finished(neuron, Kind::rotate, generation, generation + 3);
  }
  const auto names = [&](const auto& operation) { return operations.contains(operation); };
  suite.require(prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, generation),
                "transport_compaction_fixture_is_valid");
  const uint64_t live = std::count_if(ledger.begin(), ledger.end(), [](const auto& entry) { return entry.state == State::active; });
  prodigyCompactTransportCredentialLedger(ledger, operations);
  suite.expect(names(held) && names(lostRole) && !names(replaced),
               "transport_compaction_keeps_the_brain_change_that_neurons_hold");
  suite.expect(operations.size() == ProdigyTransportCredentialCompactionKeptReceipts + 2 &&
                   uint64_t(std::count_if(ledger.begin(), ledger.end(), [](const auto& entry) { return entry.state == State::active; })) == live &&
                   std::none_of(ledger.begin(), ledger.end(), [](const auto& entry) { return entry.nodeUUID == 5; }),
               "transport_compaction_keeps_recent_receipts_and_live_credentials");
  suite.expect(prodigyValidatePersistentTransportCredentialEnrollmentOperations(operations, ledger, generation + 1, nullptr, generation),
               "transport_compacted_ledger_is_valid");
}

static void testCompactedAuthorityRestartsEveryBrain(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, D = Cluster::D;
  // The local record of C keeps a finished rotation of B, whose receipt the
  // authority drops. The Brains changed after C saved it.
  Cluster cluster({A, B, C});
  auto& state = cluster.brain.masterAuthorityRuntimeState;
  ProdigyPersistentLocalBrainState local = {};
  suite.require(prodigyBuildLocalTransportCredentialState(state.transportCredentialAuthorityRoot, cluster.ledger(), C,
                    Cluster::Role::brain, local, state.generation), "transport_compacted_restart_fixture_saves_the_brain");
  const auto brainB = std::find_if(cluster.ledger().begin(), cluster.ledger().end(), [](const auto& entry) {
    return entry.nodeUUID == B && entry.role == Cluster::Role::brain; });
  ProdigyTransportCredentialLifecycleProjection projection = {};
  projection.protocolVersion = 1;
  auto& operation = projection.operation;
  operation.protocolVersion = 2;
  operation.lifecycleOperationUUID = 0x9dd1;
  operation.lifecycleKind = ProdigyTransportCredentialLifecycleKind::rotate;
  operation.predecessor = *brainB;
  operation.successor = cluster.record(B, Cluster::Role::brain, Cluster::State::pending, state.generation + 1);
  operation.electorate = {A, B, C};
  operation.pinnedMasterAuthorityEpoch = 51;
  operation.frozenAuthorityGeneration = state.generation;
  for (const auto phase : {ProdigyTransportCredentialLifecyclePhase::prepared, ProdigyTransportCredentialLifecyclePhase::active})
  {
    ++state.generation;
    if (phase == ProdigyTransportCredentialLifecyclePhase::active)
    {
      brainB->state = operation.predecessor.state = Cluster::State::revoked;
      operation.successor.state = Cluster::State::active;
      operation.activationGeneration = state.generation;
      cluster.ledger().push_back(operation.successor);
    }
    operation.lifecyclePhase = phase;
    operation.transitionGeneration = projection.committedAuthorityGeneration = state.generation;
    auto roster = cluster.ledger();
    if (phase == ProdigyTransportCredentialLifecyclePhase::prepared)
      for (auto& entry : roster)
        if (entry.operationUUID == operation.predecessor.operationUUID)
        { entry = operation.successor; entry.state = Cluster::State::active; }
    const auto neuronC = std::find_if(roster.begin(), roster.end(), [](const auto& entry) {
      return entry.nodeUUID == C && entry.role == Cluster::Role::neuron; });
    ProdigyTransportCredentialBootstrap neuron = {};
    bool revoked = false;
    suite.require(prodigyBuildTransportCredentialBootstrap(state.transportCredentialAuthorityRoot, *neuronC, roster, true,
                      projection.target, state.generation) &&
                      prodigyApplyLocalTransportCredentialLifecycleProjection(local, projection, neuron, revoked),
                  "transport_compacted_restart_fixture_stages_the_rotation");
  }
  cluster.enroll(D, true, ++state.generation);
  auto compacted = state;
  compacted.transportCredentialsCompactedThrough = compacted.generation++;
  compacted.transportCredentialEnrollments.erase(std::find_if(compacted.transportCredentialEnrollments.begin(),
      compacted.transportCredentialEnrollments.end(), [](const auto& entry) { return entry.state == Cluster::State::revoked; }));
  auto survivor = local;
  suite.expect(prodigyRestoreLocalTransportCredentialsFromAuthority(compacted, Cluster::Role::brain, survivor) &&
                   survivor.transportCredentials.currentlyAuthorizes(D, Cluster::Role::brain) &&
                   survivor.transportCredentials.currentlyAuthorizes(B, Cluster::Role::brain) &&
                   survivor.transportCredentialLifecycleProjection.protocolVersion == 0,
               "transport_compacted_authority_restarts_a_brain_that_kept_an_old_receipt");
  // A Brain that was revoked and dropped does not start with its old record.
  std::erase_if(compacted.transportCredentialEnrollments, [](const auto& entry) { return entry.nodeUUID == C; });
  suite.expect(!prodigyRestoreLocalTransportCredentialsFromAuthority(compacted, Cluster::Role::brain, local),
               "transport_compacted_authority_does_not_restart_a_dropped_brain");
}

// The gates of a stopped OS update and of a compacted ledger do not imply each
// other, and a release that cannot read the state is refused before a machine changes.
static void testCompactedAuthorityNeedsItsReaders(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C;
  Cluster cluster({A, B, C}, {});
  auto& brain = cluster.brain;
  auto& state = brain.masterAuthorityRuntimeState;
  auto& peer = *cluster.peers[C];
  const uint64_t through = state.generation;
  bool gates = true;
  for (const bool stopped : {false, true})
    for (const bool compacted : {false, true})
      for (const bool readsStop : {false, true})
        for (const bool readsCompaction : {false, true})
        {
          state.osUpdateStop.machineUUID = stopped ? B : 0;
          state.transportCredentialsCompactedThrough = compacted ? through : 0;
          peer.osUpdateStopCapabilityAcknowledged = readsStop;
          peer.transportCredentialCompactionCapabilityAcknowledged = readsCompaction;
          gates = gates && brain.peerCanReceiveMasterAuthorityState(&peer) == ((!stopped || readsStop) && (!compacted || readsCompaction));
        }
  suite.expect(gates, "transport_compaction_and_os_update_stop_gates_are_independent");
  peer.osUpdateStopCapabilityAcknowledged = peer.transportCredentialCompactionCapabilityAcknowledged = true;

  const auto update = [&](uint32_t reads, String& failure) {
    Mothership stream;
    stream.fslot = 31;
    stream.isFixedFile = true;
    brain.activeMotherships.insert(&stream);
    String frame = {};
    Message *message = buildMothershipMessage(frame, MothershipTopic::updateProdigy, "older-release"_ctv);
    auto pending = std::make_shared<Brain::PendingMothershipUpdateArtifact>();
    pending->stream = &stream;
    pending->streamIncarnation = stream.connectionIncarnation;
    pending->authorityEpoch = brain.masterAuthorityEpoch;
    pending->requestFrame = String(reinterpret_cast<uint8_t *>(message), message->size, Copy::yes, message->size);
    pending->phase = Brain::PendingMothershipUpdateArtifact::Phase::prepared;
    pending->targetMasterAuthorityStateVersion = reads;
    brain.pendingMothershipUpdateArtifact = pending;
    brain.admittedUpdateDispatch = true;
    brain.mothershipHandler(&stream, message);
    brain.admittedUpdateDispatch = false;
    failure.clear();
    forEachMessageInBuffer(stream.wBuffer, [&](Message *reply) {
      String bytes = {};
      uint8_t *args = reply->args;
      Message::extractToStringView(args, bytes);
      MothershipResponse response = {};
      if (BitseryEngine::deserializeSafe(bytes, response)) failure.assign(response.failure);
    });
    brain.activeMotherships.erase(&stream);
    return brain.pendingMothershipUpdateArtifact == nullptr && brain.updateSelfState == Brain::UpdateSelfState::idle;
  };
  // The fixture has no bundle to publish, so an accepted release ends there.
  const auto says = [](const String& failure, std::string_view text) {
    return std::string_view(reinterpret_cast<const char *>(failure.data()), failure.size()).contains(text);
  };
  String failure = {};
  state.osUpdateStop = {};
  state.transportCredentialsCompactedThrough = through;
  suite.expect(update(0, failure) && says(failure, "cannot go back to an older release") && update(50, failure) &&
                   says(failure, "cannot go back to an older release"), "transport_compacted_cluster_refuses_an_older_release");
  suite.expect(update(51, failure) && says(failure, "publication failed"), "transport_compacted_cluster_accepts_a_release_that_reads_it");
  state.shardGrowths.push_back({0x51, 1, false});
  suite.expect(update(50, failure) && says(failure, "cannot go back to an older release") && update(51, failure) &&
                   says(failure, "once no shard group is being added") && update(52, failure) && says(failure, "publication failed"),
               "growing_shard_group_ends_before_an_older_release");
  state.shardGrowths.clear();
  state.osUpdateStop.machineUUID = B;
  state.transportCredentialsCompactedThrough = 0;
  suite.expect(update(0, failure) && says(failure, "resumeOSUpdates") && update(50, failure) && says(failure, "publication failed"),
               "stopped_os_update_is_resumed_before_an_older_release");
  state.osUpdateStop = {};
  suite.expect(update(0, failure) && says(failure, "publication failed"), "authority_state_reader_is_not_needed_before_a_compaction");

  // An earlier release cannot read the mark of a type that is being retired.
  state.machineSchemas.emplace_back().schema.assign("small"_ctv);
  suite.expect(brain.requiredMasterAuthorityStateReaderVersion() == 0 && update(54, failure) && says(failure, "publication failed"),
               "machine_type_in_service_accepts_an_older_release");
  state.machineSchemas.back().retiring = true;
  suite.expect(brain.requiredMasterAuthorityStateReaderVersion() == 55 && update(54, failure) &&
                   says(failure, "finish or cancel the retirement of machine type small first") && update(55, failure) &&
                   says(failure, "publication failed"), "retiring_machine_type_is_finished_before_an_older_release");
  peer.version = ProdigyRetireMachineTypeMinimumVersion - 1;
  suite.expect(!brain.peerCanReceiveMasterAuthorityState(&peer), "retiring_machine_type_is_not_sent_to_an_older_brain");
  peer.version = ProdigyRetireMachineTypeMinimumVersion;
  suite.expect(brain.peerCanReceiveMasterAuthorityState(&peer), "retiring_machine_type_is_sent_to_a_brain_that_reads_it");
  state.machineSchemas.clear();

  // Nor a stored plan with machine type lists, whether its version runs or not.
  ApplicationDeployment running;
  seedDeployRequestPlan(running.plan, 0x3817);
  const uint64_t deploymentID = running.plan.config.deploymentID();
  auto restricted = running.plan;
  restricted.machineTypes.preferred.emplace_back("small"_ctv);
  brain.reservedApplicationNamesByID.insert_or_assign(restricted.config.applicationID, "Placed"_ctv);
  for (const bool live : {false, true})
  {
    auto& plan = live ? running.plan : brain.deploymentPlans[deploymentID];
    plan = restricted;
    if (live) brain.deployments.insert_or_assign(deploymentID, &running);
    suite.expect(brain.requiredMasterAuthorityStateReaderVersion() == 55 && update(54, failure) &&
                     says(failure, "deploy Placed without machineTypes first") && update(55, failure) && says(failure, "publication failed"),
                 live ? "live_plan_with_machine_types_refuses_an_older_release" : "stored_plan_with_machine_types_refuses_an_older_release");
    peer.version = ProdigyMachineTypesMinimumVersion - 1;
    const bool withheld = !brain.peerCanReceiveMasterAuthorityState(&peer);
    peer.version = ProdigyMachineTypesMinimumVersion;
    suite.expect(withheld && brain.peerCanReceiveMasterAuthorityState(&peer), "plan_with_machine_types_needs_a_brain_that_reads_it");
    plan.machineTypes = {};
    suite.expect(brain.requiredMasterAuthorityStateReaderVersion() == 0 && update(54, failure) && says(failure, "publication failed") &&
                     [&] { peer.version = ProdigyMachineTypesMinimumVersion - 1; return brain.peerCanReceiveMasterAuthorityState(&peer); }(),
                 "plan_without_machine_types_accepts_an_older_release");
  }
  peer.version = ProdigyBinaryVersion;
  brain.deployments.clear();
  brain.deploymentPlans.clear();

  // A key rotation or a resize in place stores the plan of a running version
  // on the master. Once a version without the lists has replaced it, nothing
  // is left that an earlier release cannot read.
  BrainBase *previousBrain = std::exchange(thisBrain, &brain);
  for (const bool resized : {false, true})
  {
    auto *replaced = new ApplicationDeployment();
    replaced->plan = restricted;
    ApplicationDeployment successor;
    successor.plan = running.plan;
    ++successor.plan.config.versionID;
    successor.previous = replaced;
    replaced->next = &successor;
    brain.deployments.insert_or_assign(deploymentID, replaced);
    brain.deployments.insert_or_assign(successor.plan.config.deploymentID(), &successor);
    brain.deploymentsByApp.insert_or_assign(successor.plan.config.applicationID, &successor);
    auto larger = replaced->plan.config;
    larger.memoryMB *= 2;
    if (resized) ProdigyDeploymentTargetTestAccess::resizeInPlace(*replaced, larger);
    else (void)brain.publishDeploymentWormholeState(replaced);
    suite.expect(brain.deploymentPlans.contains(deploymentID) && brain.requiredMasterAuthorityStateReaderVersion() == 55 &&
                     update(54, failure) && says(failure, "deploy Placed without machineTypes first"),
                 "running_version_keeps_its_stored_machine_types");
    brain.servedDeploymentIDs.insert(successor.plan.config.deploymentID());
    const auto persisted = brain.persistCalls;
    const bool finished = ProdigyDeploymentTargetTestAccess::finishRollout(successor) && !brain.deployments.contains(deploymentID);
    ProdigyPersistentMasterAuthorityPackage package = {};
    brain.capturePersistentMasterAuthorityPackage(package);
    suite.expect(finished && !package.deploymentPlans.contains(deploymentID) && package.deploymentPlans.size() == 1 &&
                     brain.persistCalls == persisted + 1,
                 resized ? "replaced_version_drops_the_plan_of_its_resize" : "replaced_version_drops_the_plan_of_its_key_rotation");
    suite.expect(brain.requiredMasterAuthorityStateReaderVersion() == 0 && update(54, failure) && says(failure, "publication failed"),
                 "replaced_machine_types_accept_an_older_release");
    brain.deploymentsByApp.clear();
    brain.deployments.clear();
    brain.deploymentPlans.clear();
  }
  thisBrain = previousBrain;
}

// Sends the operator's statement through the cluster's own command handler.
static bool confirmMachineGone(CredentialRetirementCluster& cluster, uint128_t node, uint32_t remaining,
                               ConfirmMachineGone& reply, uint128_t clusterUUID = CredentialRetirementCluster::clusterUUID)
{
  Mothership stream;
  stream.fslot = 31;
  stream.isFixedFile = true;
  cluster.brain.activeMotherships.insert(&stream);
  ConfirmMachineGone request = {};
  request.clusterUUID = clusterUUID;
  request.machineUUID = node;
  request.remainingBrains = remaining;
  String body = {}, frame = {};
  BitseryEngine::serialize(body, request);
  cluster.brain.mothershipHandler(&stream, buildMothershipMessage(frame, MothershipTopic::confirmMachineGone, body));
  cluster.acknowledge();
  cluster.brain.flushCommittedAuthorityReplies();
  bool replied = false;
  forEachMessageInBuffer(stream.wBuffer, [&](Message *message) {
    String bytes = {};
    uint8_t *args = message->args;
    Message::extractToStringView(args, bytes);
    replied = MothershipTopic(message->topic) == MothershipTopic::confirmMachineGone &&
        BitseryEngine::deserializeSafe(bytes, reply) && prodigyConfirmMachineGoneResponseValid(request, reply);
  });
  cluster.brain.activeMotherships.erase(&stream);
  cluster.brain.pendingMachineGoneReplies.clear();
  return replied;
}

// A member can leave while machines are being added. The plan still names it.
static void testAddMachinesGoesOnWithoutARetiredMember(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  using Members = std::set<uint128_t>;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, D = Cluster::D, E = Cluster::E, W = Cluster::W, X = Cluster::X;
  for (const bool history : {false, true})
    for (const uint128_t lost : {C, W})
    {
      Cluster cluster({A, B, C}, {W, X});
      if (history) cluster.addLifecycleHistory();
      for (uint128_t node : {A, B, C, W, X}) cluster.connectNeuron(node);
      const uint64_t operationID = cluster.beginAdd(D, true);
      suite.expect(cluster.mergedMembers(operationID) == Members {A, B, C, D, W, X}, "transport_add_machines_plan_names_every_member");
      cluster.lose(lost);
      cluster.settle();
      Members expected {A, B, C, D, W, X};
      expected.erase(lost);
      suite.expect(cluster.mergedMembers(operationID) == expected && cluster.finishAdd(operationID, D, true),
                   "transport_add_machines_goes_on_without_a_retired_member");
      cluster.connectNeuron(D);
      for (uint32_t round = 0; round < 8; ++round) { cluster.acknowledgeRosters(); cluster.settle(2); }
      suite.expect(!cluster.active(lost) && cluster.brainActive(D) && cluster.brain.retiredMachineIdentities.empty() &&
                       cluster.followersAccept, "transport_add_machines_releases_the_retired_member");
    }
  {
    // The retirement settles, so only the revoked credentials still show it.
    Cluster cluster({A, B, C}, {W, X});
    const uint64_t operationID = cluster.beginAdd(D, true);
    cluster.lose(W);
    cluster.settle();
    const auto saved = cluster.brain.masterAuthorityRuntimeState;
    std::erase_if(cluster.ledger(), [](const auto& entry) { return entry.nodeUUID == W; });
    const bool unproven = cluster.mergedMembers(operationID).empty();
    cluster.brain.masterAuthorityRuntimeState = saved;
    suite.expect(!cluster.active(W) && cluster.brain.retiredMachineIdentities.empty() && unproven &&
                     cluster.mergedMembers(operationID) == Members {A, B, C, D, X},
                 "transport_add_machines_goes_on_after_the_retirement_settled");
    // Not even a plan from the current topology brings the machine back.
    auto& plan = cluster.brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.front().plannedTopology;
    const uint64_t planned = plan.version;
    plan.version = cluster.brain.authoritativeTopology.version;
    suite.expect(planned != plan.version && cluster.mergedMembers(operationID) == Members {A, B, C, D, X},
                 "transport_add_machines_never_adds_a_retired_member_again");
    plan.version = planned;
    // A missing machine without proof can be one that was bought.
    plan.machines.push_back(Cluster::member(E, true));
    suite.expect(cluster.mergedMembers(operationID).empty() && !cluster.brain.addMachinesTransportCohortQualified(operationID),
                 "transport_add_machines_keeps_an_unknown_missing_machine");
  }
  {
    // Without a record the operator's statement settles it.
    Cluster cluster({A, B, C}, {W, X});
    const uint64_t operationID = cluster.beginAdd(D, true);
    cluster.forget(X);
    cluster.settle();
    const bool held = cluster.active(X) && cluster.mergedMembers(operationID).empty();
    ConfirmMachineGone reply = {};
    suite.expect(held && confirmMachineGone(cluster, X, 3, reply) && reply.success &&
                     cluster.mergedMembers(operationID) == Members {A, B, C, D, W} && cluster.finishAdd(operationID, D, true) &&
                     !cluster.active(X) && cluster.followersAccept,
                 "transport_add_machines_goes_on_after_the_operators_statement");
  }
}

static void testOperatorConfirmsGoneMachine(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  constexpr auto A = Cluster::A, B = Cluster::B, C = Cluster::C, D = Cluster::D, W = Cluster::W, X = Cluster::X;
  const auto says = [](const ConfirmMachineGone& reply, std::string_view text) {
    return !reply.success && std::string_view(reinterpret_cast<const char *>(reply.failure.data()), reply.failure.size()).contains(text);
  };
  for (const bool history : {false, true})
  {
    // Two of four seeds are gone, and nothing shows which machine came first.
    Cluster cluster({A, B, C, D}, {W, X});
    if (history) cluster.addLifecycleHistory();
    for (uint128_t node : {C, D, X}) cluster.forget(node);
    if (history) for (uint128_t node : {A, B, W}) suite.require(cluster.connectNeuron(node), "transport_gone_fixture_authenticates_each_neuron");
    const auto settle = [&]() { for (uint32_t round = 0; round < 12; ++round) { cluster.settle(1); cluster.acknowledgeRosters(); } };
    settle();
    suite.expect(cluster.brainActive(C) && cluster.brainActive(D) && cluster.active(X) &&
                     cluster.brain.transportCredentialCurrentElectorate().size() == 4, "transport_gone_seeds_are_held");

    ConfirmMachineGone reply = {};
    const auto before = cluster.brain.masterAuthorityRuntimeState.generation;
    suite.expect(confirmMachineGone(cluster, C, 0, reply) && says(reply, "leaves 3 of 4 voting Brains, and 2 instead of 3 must agree"),
                 "transport_gone_statement_first_reports_the_majority");
    suite.expect(confirmMachineGone(cluster, C, 2, reply) && says(reply, "repeat the command with 3") &&
                     cluster.brain.masterAuthorityRuntimeState.generation == before && cluster.brain.retiredMachineIdentities.empty(),
                 "transport_gone_statement_needs_the_exact_majority");
    suite.expect(confirmMachineGone(cluster, C, 3, reply) && reply.success, "transport_gone_statement_is_recorded");
    settle();
    // With history every machine must save the smaller roster first. The gone
    // ones cannot, so C stays on record until each is stated. It has no vote.
    suite.expect(cluster.brainActive(C) == history && cluster.brain.retiredMachineIdentities.size() == size_t(history) &&
                     cluster.brainActive(D) && cluster.active(X), "transport_gone_statement_ends_only_that_machine");
    suite.expect(confirmMachineGone(cluster, D, 3, reply) && says(reply, "leaves 2 of 3") &&
                     confirmMachineGone(cluster, D, 2, reply) && reply.success, "transport_second_gone_statement_counts_again");
    // A worker has no vote.
    suite.expect(confirmMachineGone(cluster, X, 2, reply) && reply.success, "transport_gone_statement_ends_a_worker");
    settle();
    suite.expect(!cluster.active(D) && !cluster.active(X) && cluster.active(W) && cluster.brain.retiredMachineIdentities.empty() &&
                     cluster.brain.transportCredentialCurrentElectorate() == Vector<uint128_t> {A, B} && cluster.followersAccept,
                 history ? "transport_gone_statements_with_history_restore_the_majority" : "transport_gone_statements_restore_the_majority");
    const auto after = cluster.brain.masterAuthorityRuntimeState.generation;
    suite.expect(confirmMachineGone(cluster, C, 3, reply) && reply.success && confirmMachineGone(cluster, D, 0, reply) && reply.success &&
                     cluster.brain.masterAuthorityRuntimeState.generation == after,
                 "transport_repeated_gone_statement_changes_nothing");
    if (history) continue;
    const uint64_t operationID = cluster.beginAdd(Cluster::E, true);
    suite.expect(cluster.finishAdd(operationID, Cluster::E, true) && cluster.brainActive(Cluster::E),
                 "transport_gone_statements_let_a_new_brain_join");
    // The newest machine of the cluster is gone.
    cluster.forget(Cluster::E);
    cluster.settle();
    suite.expect(cluster.brainActive(Cluster::E) && confirmMachineGone(cluster, Cluster::E, 2, reply) && reply.success,
                 "transport_newest_gone_brain_is_held_until_the_statement");
    cluster.settle();
    suite.expect(!cluster.active(Cluster::E) && cluster.followersAccept, "transport_newest_gone_brain_is_revoked");
  }
  {
    // The next master finishes a statement that its predecessor only recorded.
    Cluster cluster({A, B, C, D});
    cluster.forget(C);
    cluster.forget(D);
    cluster.settle();
    ConfirmMachineGone request = {};
    request.clusterUUID = Cluster::clusterUUID;
    request.machineUUID = C;
    request.remainingBrains = 3;
    bool commit = false;
    String failure = {};
    suite.require(cluster.brain.applyMachineGone(request, commit, failure) && commit && cluster.active(C) &&
                      cluster.brain.retiredMachineIdentities.size() == 1, "transport_gone_fixture_records_the_statement");
    suite.expect(cluster.brain.applyMachineGone(request, commit, failure) && !commit, "transport_recorded_gone_statement_is_idempotent");
    Cluster next({B, A, C, D});
    next.succeed(cluster, cluster.brain.masterAuthorityRuntimeState);
    next.settle();
    suite.expect(!next.active(C) && next.brainActive(D) && next.brain.retiredMachineIdentities.empty() && next.followersAccept,
                 "transport_gone_statement_survives_its_master");
  }
  {
    Cluster cluster({A, B, C, D}, {W, X});
    cluster.forget(D);
    cluster.forget(X);
    cluster.settle();
    ConfirmMachineGone reply = {};
    suite.expect(confirmMachineGone(cluster, C, 3, reply) && says(reply, "still in the cluster") &&
                     confirmMachineGone(cluster, A, 3, reply) && says(reply, "still in the cluster"),
                 "transport_gone_statement_refuses_a_member");
    suite.expect(confirmMachineGone(cluster, 0x9dff, 3, reply) && says(reply, "no credential of this cluster names"),
                 "transport_gone_statement_refuses_an_unknown_machine");
    suite.expect(confirmMachineGone(cluster, D, 3, reply, 0x7777) && says(reply, "authority unavailable"),
                 "transport_gone_statement_refuses_another_cluster");
    cluster.brain.masterAuthorityReplicationByPeer.erase(cluster.peers[C].get());
    cluster.silent.insert(C);
    suite.expect(confirmMachineGone(cluster, D, 3, reply) && says(reply, "every Brain of the cluster must be connected") &&
                     says(reply, ". Missing: Brain "),
                 "transport_gone_statement_waits_for_every_brain");
    cluster.silent.erase(C);
    cluster.acknowledge();
    BrainView alive = {};
    suite.require(authenticateTransportCredentialPeer(cluster.brain, alive, D), "transport_gone_fixture_connects_the_machine");
    suite.expect(confirmMachineGone(cluster, D, 3, reply) && says(reply, "still answers"), "transport_gone_statement_refuses_a_live_machine");
    cluster.brain.brains.erase(&alive);
    cluster.brain.unlistedBrainAddress.assign("192.0.2.7"_ctv);
    cluster.brain.unlistedBrainSeenMs = Time::msSinceBoot();
    suite.expect(confirmMachineGone(cluster, D, 3, reply) && says(reply, "192.0.2.7"), "transport_gone_statement_refuses_while_a_stranger_calls");
    cluster.brain.unlistedBrainSeenMs = Time::msSinceBoot() - 61'000;
    const uint64_t operationID = cluster.beginAdd(D, true);
    suite.expect(confirmMachineGone(cluster, D, 3, reply) && says(reply, "pending addMachines"),
                 "transport_gone_statement_refuses_a_machine_that_joins");
    suite.require(cluster.abandonAdd(operationID), "transport_gone_fixture_ends_the_operation");
    cluster.settle();
    suite.expect(cluster.active(X) && cluster.brain.retiredMachineIdentities.empty(), "transport_gone_refusals_change_nothing");
  }
  {
    Cluster cluster({A, B, C}, {X});
    const uint64_t operationID = cluster.beginAdd(Cluster::E, false);
    suite.require(cluster.finishAdd(operationID, Cluster::E, false), "transport_gone_fixture_adds_a_newer_machine");
    // The cluster proves this one itself; only its sweep has not run yet.
    cluster.forget(X);
    ConfirmMachineGone request = {};
    request.clusterUUID = Cluster::clusterUUID;
    request.machineUUID = X;
    request.remainingBrains = 3;
    bool commit = false;
    String failure = {};
    suite.expect(!cluster.brain.applyMachineGone(request, commit, failure) && !commit &&
                     failure.equals("the cluster already knows that this machine is gone and ends its credentials by itself"_ctv),
                 "transport_gone_statement_refuses_what_the_cluster_settles");
    cluster.settle();
    suite.expect(!cluster.active(X), "transport_gone_machine_with_proof_needs_no_statement");
  }
}

// Three Brains of which one is gone. What only a master uses goes on once the
// other peer holds it. What a former master or every Brain acts on waits for
// all three, and its answer names the one that is missing.
static void testOperationsWhileABrainIsGone(TestSuite& suite, bool bounded)
{
  using Cluster = CredentialRetirementCluster;
  Cluster cluster({Cluster::A, Cluster::B, Cluster::C});
  auto& brain = cluster.brain;
  auto& state = brain.masterAuthorityRuntimeState;
  brain.ignited = true;
  brain.hasCompletedInitialMasterElection = state.hasCompletedInitialMasterElection = true;
  brain.recoveringPersistedNeuronInventory = false;
  brain.authorityCommitTimeoutMs = bounded ? 30'000 : 0;
  BrainView& other = *cluster.peers[Cluster::B];
  BrainView& gone = *cluster.peers[Cluster::C];
  gone.connected = gone.registrationFresh = false;
  cluster.silent.insert(gone.uuid);
  brain.masterAuthorityReplicationByPeer.erase(&gone);
  String otherName = {}, goneName = {};
  Cluster::member(other.uuid, true).renderIdentityLabel(otherName);
  Cluster::member(gone.uuid, true).renderIdentityLabel(goneName);
  Mothership mothership;
  mothership.isFixedFile = mothership.pendingSend = true;
  mothership.fslot = 12;
  auto expect = [&](bool condition, const char *name) { suite.expect(condition, std::string(name) + (bounded ? "_bounded" : "_unbounded")); };
  if (!suite.require(brain.activateMothershipConnection(&mothership) && brain.isActiveMaster() && brain.authorityElectionRequired() &&
                     brain.boundedAuthorityEffects() == bounded, "absent_brain_fixture_mode")) return;
  auto acknowledge = [&] {
    cluster.acknowledge();
    brain.observeAuthorityCommits();
    brain.flushCommittedAuthorityReplies();
  };
  auto says = [](const String& text, const String& name, const char *why) {
    return textContains(text, ("Brain " + std::string(reinterpret_cast<const char *>(name.data()), name.size()) + why).c_str());
  };
  auto send = [&](MothershipTopic topic, auto request) {
    String body, frame;
    BitseryEngine::serialize(body, request);
    mothership.wBuffer.clear();
    brain.mothershipHandler(&mothership, buildMothershipMessage(frame, topic, body));
  };
  auto reply = [&](MothershipTopic topic, auto& response) {
    bool found = false;
    forEachMessageInBuffer(mothership.wBuffer, [&](Message *message) {
      if (MothershipTopic(message->topic) != topic) return;
      String bytes;
      uint8_t *args = message->args;
      Message::extractToStringView(args, bytes);
      response = {};
      found = BitseryEngine::deserializeSafe(bytes, response);
    });
    mothership.wBuffer.clear();
    return found;
  };
  auto expire = [&](auto& replies) {
    if (bounded) return brain.observeAuthorityCommits(Time::msSinceBoot() + brain.authorityCommitTimeoutMs);
    if (!suite.require(replies.size() == 1 && replies.front().deadlineMs > Time::msSinceBoot(), "absent_brain_reply_has_a_deadline")) return;
    replies.front().deadlineMs = 1;
    brain.runBrainMaintenanceTick();
  };
  auto namesTheAbsentBrain = [&](const String& failure) {
    return says(failure, goneName, " (not connected)") && !says(failure, otherName, "");
  };

  brain.commitMasterAuthorityStateChangeAsync({});
  acknowledge();
  if (bounded)
  {
    ApplicationIDReserveRequest request = {};
    request.applicationName.assign("LateApp"_ctv);
    request.createIfMissing = true;
    ApplicationIDReserveResponse response = {};
    send(MothershipTopic::reserveApplicationID, request);
    expect(!reply(MothershipTopic::reserveApplicationID, response), "application_id_waits_for_a_majority");
    acknowledge();
    expect(reply(MothershipTopic::reserveApplicationID, response) && response.success && response.created && response.applicationID != 0,
           "application_id_is_confirmed_by_a_majority");
    other.registrationFresh = false;
    request.applicationName.assign("LaterApp"_ctv);
    const uint64_t generation = state.generation;
    send(MothershipTopic::reserveApplicationID, request);
    expect(reply(MothershipTopic::reserveApplicationID, response) && !response.success && state.generation == generation &&
               textContains(response.failure, "a majority of the Brains") && says(response.failure, otherName, "") &&
               says(response.failure, goneName, " (not connected)"),
           "application_id_without_a_majority_names_the_missing_brains");
    other.registrationFresh = true;
  }

  // A purchase and its settlement.
  auto& operation = state.pendingAddMachinesOperations.emplace_back();
  operation.operationID = 1;
  operation.request.clusterUUID = brain.brainConfig.clusterUUID;
  auto& intent = state.pendingAddMachinesProvisioningIntents.emplace_back();
  intent.operationID = 1;
  auto& instruction = intent.instructions.emplace_back();
  instruction.backing = ClusterMachineBacking::cloud;
  instruction.lifetime = MachineLifetime::ondemand;
  instruction.cloud.schema.assign("small"_ctv);
  instruction.count = 1;
  auto& legacy = state.pendingAutonomousProvisioningOperations.emplace_back();
  legacy.operationID = 2;
  legacy.deploymentID = 71;
  legacy.machineSchema.assign("small"_ctv);
  legacy.count = 1;
  state.nextPendingAddMachinesOperationID = 3;
  brain.commitMasterAuthorityStateChangeAsync({});
  expect(!brain.provisioningReservationReady(1, state.generation), "purchase_waits_for_a_majority");
  acknowledge();
  expect(brain.provisioningReservationReady(1, state.generation), "purchase_goes_out_once_a_majority_holds_it");
  ListMachinePurchases report = {};
  report.clusterUUID = brain.brainConfig.clusterUUID;
  expect(brain.describeMachinePurchases(report) && report.rows.size() == 2, "purchases_are_listed_from_a_majority");

  ResolveMachinePurchase resolve = {}, resolved = {};
  resolve.clusterUUID = brain.brainConfig.clusterUUID;
  resolve.operationID = 2;
  resolve.action = ResolveMachinePurchase::release;
  send(MothershipTopic::resolveMachinePurchase, resolve);
  expect(!reply(MothershipTopic::resolveMachinePurchase, resolved), "purchase_resolution_waits_for_a_majority");
  acknowledge();
  expect(reply(MothershipTopic::resolveMachinePurchase, resolved) && resolved.success, "purchase_resolution_is_confirmed_by_a_majority");

  // A freeze must stop a former master too.
  FreezeProvisioning freeze = {}, frozen = {};
  freeze.clusterUUID = freeze.removalID = brain.brainConfig.clusterUUID;
  freeze.action = FreezeProvisioning::freeze;
  send(MothershipTopic::freezeProvisioning, freeze);
  expect(reply(MothershipTopic::freezeProvisioning, frozen) && !frozen.success && !brain.provisioningFrozen() && namesTheAbsentBrain(frozen.failure),
         "freeze_refusal_names_the_absent_brain");
  state.provisioningFreeze.removalID = freeze.removalID;
  state.provisioningFreeze.frozenAtMs = 1;
  freeze.action = FreezeProvisioning::unfreeze;
  send(MothershipTopic::freezeProvisioning, freeze);
  expect(!reply(MothershipTopic::freezeProvisioning, frozen), "unfreeze_waits_for_a_majority");
  acknowledge();
  expect(reply(MothershipTopic::freezeProvisioning, frozen) && frozen.success && !brain.provisioningFrozen(), "unfreeze_is_confirmed_by_a_majority");

  // Every Brain admits devices by itself.
  auto& device = state.operatorDevices.emplace_back();
  device.deviceID = 0x36D0;
  device.publicKey.fill(7);
  device.role = OperatorRole::viewer;
  device.name.assign("phone"_ctv);
  device.enrolledAtMs = 1;
  OperatorDeviceAccess revoke = {}, revoked = {};
  revoke.action = OperatorDeviceAccess::Action::revoke;
  revoke.id = device.deviceID;
  send(MothershipTopic::deviceAccess, revoke);
  acknowledge();
  expect(state.operatorDevices.empty() && !reply(MothershipTopic::deviceAccess, revoked), "device_change_waits_for_every_brain");
  expire(brain.pendingOperatorDeviceReplies);
  expect(reply(MothershipTopic::deviceAccess, revoked) && !revoked.success && namesTheAbsentBrain(revoked.failure),
         "device_change_answer_names_the_absent_brain");

  // Without a majority a settlement still gets its answer.
  auto& last = state.pendingAutonomousProvisioningOperations.emplace_back();
  last.operationID = resolve.operationID = 4;
  last.deploymentID = 71;
  last.machineSchema.assign("small"_ctv);
  last.count = 1;
  state.nextPendingAddMachinesOperationID = 5;
  send(MothershipTopic::resolveMachinePurchase, resolve);
  expect(!reply(MothershipTopic::resolveMachinePurchase, resolved), "purchase_resolution_waits_again");
  expire(brain.pendingMachinePurchaseResolutionReplies);
  expect(reply(MothershipTopic::resolveMachinePurchase, resolved) && !resolved.success &&
             says(resolved.failure, otherName, " (connected, has not confirmed yet)") && says(resolved.failure, goneName, " (not connected)"),
         "purchase_resolution_answer_names_the_missing_brains");

  brain.activeMotherships.erase(&mothership);
}

static void testTransportCredentialRetirement(TestSuite& suite)
{
  testRetiredMachineCredentialsAreRevoked(suite);
  testRetiredCredentialProofNeedsTheTopologyMajority(suite);
  testRepeatedBrainReplacementKeepsTheCredentialQuorum(suite);
  testForgottenRetirementsHealOnlyFromProof(suite);
  testRetiredCredentialRevocationSurvivesACrash(suite);
  testRetirementRecordYieldsToAReturningMachine(suite);
  testRotationOfARetiredBrainFinishes(suite);
  testRetiredCredentialsWithLifecycleHistory(suite);
  testRetiredBrainCannotReturn(suite);
  testRetiredBrainLeavesThePeerSet(suite);
  testRetiredBrainViewOutlivesItsPendingWork(suite);
  testNextMasterDropsARetiredBrain(suite);
  testReadmittedBrainIsNotRetired(suite);
  testRetiredBrainMachineJoinsAgain(suite);
  testAbandonedBrainDoesNotStopASurvivorFromRestarting(suite);
  testTransportCredentialLedgerCompaction(suite);
  testTransportCredentialCompactionKeepsWhatNeuronsHold(suite);
  testCompactedAuthorityRestartsEveryBrain(suite);
  testCompactedAuthorityNeedsItsReaders(suite);
  testOperatorConfirmsGoneMachine(suite);
  testAddMachinesGoesOnWithoutARetiredMember(suite);
  testOperationsWhileABrainIsGone(suite, false);
  testOperationsWhileABrainIsGone(suite, true);
}
