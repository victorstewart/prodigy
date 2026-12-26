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
  ProdigyMasterAuthorityRuntimeState followed;
  uint128_t nextCredential = 0x9e00;
  bool followersAccept = true;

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
    machine->uuid = node;
    machine->isBrain = isBrain;
    machine->cloudID.assign(brain.authoritativeTopology.machines.back().cloud.cloudID);
    machine->topologySource = uint8_t(ClusterMachineSource::created);
    machine->state = MachineState::healthy;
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
    brain.brainHandler(peer.get(), buildBrainMessage(frame, BrainTopic::acknowledgeCapabilities, uint64_t(2 | 2048 | 4096)));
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
    return follower.transportCredentialLifecycleHistoryMatches(after) &&
        prodigyValidatePersistentTransportCredentialEnrollments(after.transportCredentialEnrollments,
            &after.transportCredentialAuthorityRoot, clusterUUID, after.generation) &&
        prodigyValidatePersistentTransportCredentialEnrollmentOperations(
            after.transportCredentialEnrollmentOperations, after.transportCredentialEnrollments, after.generation);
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
    ++operation.plannedTopology.version;
    operation.plannedTopology.machines.push_back(member(node, isBrain));
    operation.machinesToBootstrap.push_back(member(node, isBrain));
    const uint64_t operationID = operation.operationID;
    brain.masterAuthorityRuntimeState.pendingAddMachinesOperations.push_back(std::move(operation));
    commit();
    acknowledge();
    (void)brain.ensurePendingAddMachinesTransportCohort(operationID);
    return operationID;
  }

  // An operator ends an operation whose machines never joined.
  bool abandonAdd(uint64_t operationID)
  {
    const auto *operation = brain.findPendingAddMachinesOperation(operationID);
    if (operation == nullptr) return false;
    Vector<String> confirmed = {};
    for (const auto& machine : operation->plannedTopology.machines)
      if (!brain.clusterTopologyContainsMachineIdentity(brain.authoritativeTopology, machine))
        confirmed.push_back(machine.cloud.cloudID);
    String failure = {};
    if (!brain.applyAddMachinesAbandon(*operation, confirmed, failure, nullptr)) return false;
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
  for (const bool enrollment : {false, true})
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
    // The rotation finishes without them. An enrollment whose plan still names
    // a lost member never finishes, but its operator can end it.
    if (enrollment) suite.expect(cluster.abandonAdd(operationID), "transport_unfinished_enrollment_can_be_abandoned_without_its_voters");
    for (uint32_t round = 0; round < 16; ++round) { cluster.acknowledgeRosters(); cluster.settle(2); }
    suite.expect(!cluster.unfinished() && cluster.active(W) && cluster.brain.retiredMachineIdentities.empty() &&
                     cluster.brain.transportCredentialCurrentElectorate() == Vector<uint128_t> {A, E} && cluster.followersAccept,
                 enrollment ? "transport_abandoned_enrollment_releases_its_retired_voters"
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
}
