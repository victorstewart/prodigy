#pragma once

// Included after transport_credential_retirement_tests.h. A cluster topology
// belongs to the authority revision that a master sends after it.

static Vector<BrainTopic> replicatedTopologyFrames(BrainView& peer)
{
  Vector<BrainTopic> topics = {};
  forEachMessageInBuffer(peer.wBuffer, [&](Message *frame) {
    const BrainTopic topic = BrainTopic(frame->topic);
    if (topic == BrainTopic::replicateClusterTopology || topic == BrainTopic::replicateMasterAuthorityState) topics.push_back(topic);
  });
  peer.wBuffer.clear();
  return topics;
}

// A was the master and alone saved its last topology, with a new Brain in it.
// B, which has removed a machine since, is the master of the next term.
class FormerMasterTopology : public CredentialRetirementCluster {
public:
  ClusterTopology shared, alone, elected;
  ProdigyMasterAuthorityRuntimeState held;

  explicit FormerMasterTopology(uint64_t electedVersions) : CredentialRetirementCluster({A, B, C}, {W})
  {
    shared = brain.authoritativeTopology;
    alone = elected = shared;
    alone.machines.push_back(member(D, true));
    ++alone.version;
    elected.machines.pop_back();
    elected.version += electedVersions;
    brain.authoritativeTopology = alone;
    brain.nBrains = 4;
    brain.weAreMaster = false;
    brain.boottimens = 1;
    brain.hasCompletedInitialMasterElection = brain.masterAuthorityRuntimeState.hasCompletedInitialMasterElection = true;
    for (auto& [node, peer] : peers)
    {
      peer->existingMasterUUID = B;
      peer->isMasterBrain = node == B;
      (void)replicatedTopologyFrames(*peer);
    }
    held = brain.masterAuthorityRuntimeState;
  }

  void sendTopology(uint128_t from)
  {
    String payload = {}, frame = {};
    BitseryEngine::serialize(payload, elected);
    brain.brainHandler(peers[from].get(), buildBrainMessage(frame, BrainTopic::replicateClusterTopology, payload));
  }

  // Whether the Brain acknowledges the revision.
  bool sendRevision(uint128_t from, uint64_t generation)
  {
    ProdigyMasterAuthorityStateTransition revision = {};
    revision.version = 5;
    revision.brainConfig = brain.brainConfig;
    revision.runtimeState = held;
    revision.runtimeState.generation = generation;
    String payload = {}, frame = {};
    BitseryEngine::serialize(payload, revision);
    brain.brainHandler(peers[from].get(), buildBrainMessage(frame, BrainTopic::replicateMasterAuthorityState, payload));
    return !replicatedTopologyFrames(*peers[from]).empty();
  }

  bool holds(const ClusterTopology& topology, uint8_t brains) const
  {
    return brain.authoritativeTopology == topology && brain.nBrains == brains;
  }
};

static void testReplicatedTopologyBelongsToItsRevision(TestSuite& suite)
{
  using Former = FormerMasterTopology;
  constexpr auto B = Former::B, C = Former::C;
  constexpr uint64_t nextTerm = (uint64_t(1) << prodigyMasterAuthorityTermShift) + 1;
  for (const uint64_t versions : {0, 1})
  {
    {
      Former former(versions);
      former.sendTopology(B);
      suite.expect(former.holds(former.alone, 4), "former_master_keeps_its_topology_until_it_accepts_a_revision");
      const bool stale = former.sendRevision(B, former.held.generation - 1);
      suite.expect(!stale && former.holds(former.alone, 4), "former_master_keeps_its_topology_from_a_stale_master");
      suite.expect(former.sendRevision(B, nextTerm) && former.holds(former.elected, 3),
                   "former_master_takes_the_topology_of_the_elected_master");
      suite.expect(former.sendRevision(B, nextTerm + 1) && former.holds(former.elected, 3) && !former.brain.offeredClusterTopology,
                   "former_master_follows_after_it_took_the_topology");
    }
    {
      Former former(versions);
      former.brain.topologyStoreOpen = false;
      former.sendTopology(B);
      const bool refused = !former.sendRevision(B, nextTerm) &&
          former.brain.masterAuthorityRuntimeState.generation == former.held.generation && former.holds(former.alone, 4);
      former.brain.topologyStoreOpen = true;
      suite.expect(refused && former.sendRevision(B, nextTerm) && former.holds(former.elected, 3),
                   "revision_waits_until_its_topology_is_stored");
    }
    {
      // B is lost before its revision arrives. What it sent does not belong
      // to a revision of the next master.
      Former former(versions);
      former.sendTopology(B);
      former.peers[B]->isMasterBrain = false;
      former.peers[C]->isMasterBrain = true;
      for (auto& [node, peer] : former.peers) peer->existingMasterUUID = C;
      suite.expect(former.sendRevision(C, nextTerm) && former.holds(former.alone, 4),
                   "revision_of_another_master_does_not_vouch_for_the_topology");
    }
    {
      // Without a majority election, nothing shows that the sender has the
      // newer membership.
      Former former(versions);
      former.brain.hasCompletedInitialMasterElection = false;
      former.sendTopology(B);
      suite.expect(former.holds(former.alone, 4) && !former.brain.offeredClusterTopology,
                   "conflicting_topology_needs_a_majority_election");
    }
  }
  {
    // A newer one is stored at once, as before. A store that refuses it once
    // gets it again with the next revision.
    Former former(2);
    former.brain.topologyStoreOpen = false;
    former.sendTopology(B);
    const bool refused = former.holds(former.alone, 4);
    former.brain.topologyStoreOpen = true;
    suite.expect(refused && former.sendRevision(B, nextTerm) && former.holds(former.elected, 3),
                 "refused_newer_topology_is_stored_before_the_next_revision");
    Former direct(2);
    direct.sendTopology(B);
    suite.expect(direct.holds(direct.elected, 3), "newer_topology_is_stored_without_a_revision");
  }
  {
    using Topics = Vector<BrainTopic>;
    const Topics both = {BrainTopic::replicateClusterTopology, BrainTopic::replicateMasterAuthorityState};
    const Topics revision = {BrainTopic::replicateMasterAuthorityState};
    CredentialRetirementCluster cluster({CredentialRetirementCluster::A, B, C}, {CredentialRetirementCluster::W});
    auto& brain = cluster.brain;
    auto& peer = *cluster.peers[B];
    const auto send = [&] {
      (void)replicatedTopologyFrames(peer);
      brain.queueMasterAuthorityRuntimeStateReplication();
      return replicatedTopologyFrames(peer);
    };
    const auto receipt = [&] {
      auto& tracking = brain.masterAuthorityReplicationByPeer[&peer];
      tracking.acknowledgedGeneration = brain.masterAuthorityRuntimeState.generation;
      tracking.acknowledgedTransitionDigest = tracking.sentTransitionDigestsByGeneration[tracking.acknowledgedGeneration];
    };
    brain.masterAuthorityReplicationByPeer.erase(&peer);
    // A peer that does not follow this master yet drops both frames.
    const bool first = send() == both, unacknowledged = send() == both;
    receipt();
    suite.expect(first && unacknowledged && send() == revision, "topology_precedes_each_revision_until_a_receipt_covers_it");
    ++brain.authoritativeTopology.version;
    suite.expect(send() == both, "changed_topology_precedes_the_next_revision");
    brain.masterAuthorityReplicationByPeer.erase(&peer);
    suite.expect(send() == both, "topology_precedes_the_first_revision_on_a_new_transport");
  }
}

// A control socket binds this machine's address before it connects. When the
// machine has lost that address, no connect follows that could report failure.
static void testControlLinksRetryAfterAFailedSetup(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  Cluster cluster({Cluster::A, Cluster::B}, {Cluster::W});
  auto& brain = cluster.brain;
  const String lost = "203.0.113.9"_ctv, remote = "203.0.113.20"_ctv;
  brain.localBrainPeerAddresses.push_back(ClusterMachinePeerAddress {lost, 24});
  cluster.self.private4 = IPAddress("203.0.113.9", false);

  BrainView& peer = *cluster.peers[Cluster::B];
  peer.connected = false;
  if (peer.fd >= 0 && !peer.isFixedFile) ::close(peer.fd);
  peer.isFixedFile = false;
  peer.fd = peer.fslot = -1;
  peer.weConnectToIt = true;
  peer.connectTimeoutMs = 1000;
  peer.peerAddresses.push_back(ClusterMachinePeerAddress {remote, 24});
  brain.attemptBrainPeerReconnectNow(&peer, true, "test");
  suite.expect(!peer.connectAttemptPending() && brain.brainReconnectWaiters.contains(&peer), "brain_link_retries_after_a_failed_setup");

  Machine *worker = brain.findMachineByUUIDForTest(Cluster::W);
  NeuronView& neuron = worker->neuron;
  worker->peerAddresses.push_back(ClusterMachinePeerAddress {remote, 24});
  neuron.machine = worker;
  neuron.connected = false;
  neuron.isFixedFile = false;
  neuron.fd = neuron.fslot = -1;
  neuron.connectTimeoutMs = 1000;
  neuron.reconnectAfterClose = true;
  brain.neurons.insert(&neuron);
  brain.attemptNeuronControlReconnectNow(&neuron, "test");
  suite.expect(!neuron.connectAttemptPending() && brain.neuronReconnectWaiters.contains(&neuron), "neuron_control_retries_after_a_failed_setup");
  brain.cancelNeuronReconnectWaiter(&neuron, "test");
  brain.armMachineNeuronReconnect(worker, 1000);
  suite.expect(!neuron.connectAttemptPending() && brain.neuronReconnectWaiters.contains(&neuron), "armed_neuron_control_retries_after_a_failed_setup");
  brain.cancelNeuronReconnectWaiter(&neuron, "test");

  // A Brain that lost its role and won it again dials with the view of the
  // stream that it had before. The address can stay lost for many retries.
  bool retried = true;
  for (uint32_t retry = 0; retry < 3; ++retry)
  {
    brain.cancelNeuronReconnectWaiter(&neuron, "test");
    if (neuron.fd < 0) neuron.fd = ::socket(AF_INET, SOCK_STREAM, 0);
    neuron.tlsPeerVerified = true;
    brain.attemptNeuronControlReconnectNow(&neuron, "test");
    retried = retried && !neuron.connectAttemptPending() && brain.neuronReconnectWaiters.contains(&neuron);
  }
  suite.expect(retried, "neuron_control_keeps_retrying_with_the_proof_of_an_earlier_stream");
  if (neuron.fd >= 0) ::close(neuron.fd);
  neuron.fd = -1;
  neuron.tlsPeerVerified = true;
  const bool wasMaster = brain.weAreMaster;
  brain.weAreMaster = false;
  brain.closeHandler(&neuron);
  suite.expect(!neuron.tlsPeerVerified && !brain.neuronReconnectWaiters.contains(&neuron), "closed_neuron_stream_leaves_no_proof_behind_on_a_follower");
  brain.weAreMaster = wasMaster;
  brain.cancelBrainReconnectWaiter(&peer, "test");
}

// The only Brain of a cluster hears a machine no more. Either that machine is
// gone, or this one is cut off, and then it must not give up the others.
static void testLoneBrainDoubtsTheSilenceOfAll(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  Cluster cluster({Cluster::A}, {Cluster::W, Cluster::X});
  auto& brain = cluster.brain;
  Machine *silent = brain.findMachineByUUIDForTest(Cluster::W), *other = brain.findMachineByUUIDForTest(Cluster::X);
  Machine *self = brain.findMachineByUUIDForTest(Cluster::A);
  self->isThisMachine = true;
  suite.expect(brain.nBrains == 1, "lone_brain_fixture_has_one_brain");
  const int64_t nowMs = Time::msSinceBoot();
  const int64_t silenceMs = int64_t(prodigyBrainNeuronSilenceSeconds) * 1000, aloneMs = int64_t(prodigyBrainLoneSilenceSeconds) * 1000;
  // How long ago each was heard, and since when it had been heard without a
  // gap. Zero means never.
  struct Case { int64_t otherAgoMs, machinesForMs, gatewayAgoMs, gatewayForMs; bool cutOff; const char *name; };
  const auto set = [&](const Case& test) {
    const auto ago = [&](int64_t ms) { return ms == 0 ? 0 : nowMs - ms; };
    silent->neuron.heardMs = nowMs - 2 * aloneMs;
    other->neuron.heardMs = ago(test.otherAgoMs);
    self->neuron.heardMs = nowMs;
    cluster.self.gatewayAnsweredMs = ago(test.gatewayAgoMs);
    brain.loneBrainHeardMachineMs = 0;
    brain.loneBrainHearsMachinesSinceMs = ago(test.machinesForMs);
    brain.loneBrainHearsGatewaySinceMs = ago(test.gatewayForMs);
    brain.watchLoneBrainsNetwork();
  };
  for (const Case& test : {
           Case {1'000, 10 * aloneMs, 0, 0, false, "lone_brain_gives_up_a_machine_while_it_hears_another"},
           Case {1'000, 0, 0, 0, true, "lone_brain_that_just_started_gives_up_nobody"},
           Case {1'000, silenceMs - 2'000, 1'000, silenceMs, true, "lone_brain_waits_for_the_rest_after_the_network_returned"},
           Case {1'000, silenceMs + 2'000, 0, 0, false, "lone_brain_gives_up_what_does_not_return_with_the_network"},
           Case {20'000, 10 * aloneMs, 0, 0, true, "lone_brain_that_hears_nobody_any_more_gives_up_nobody"},
           Case {aloneMs - 5'000, 0, 1'000, 10 * aloneMs, true, "lone_brain_does_not_take_its_gateway_alone_for_a_proof"},
           Case {aloneMs + 5'000, 0, 1'000, aloneMs - 5'000, true, "lone_brain_waits_after_its_gateway_returned"},
           Case {aloneMs + 5'000, 0, 1'000, 10 * aloneMs, false, "lone_brain_gives_the_silent_ones_up_when_its_gateway_kept_answering"},
           Case {10 * aloneMs, 0, 80'000, 10 * aloneMs, true, "lone_brain_whose_gateway_fell_silent_gives_up_nobody"},
           Case {10 * aloneMs, 0, 0, 0, true, "lone_brain_without_a_gateway_gives_up_nobody"},
       })
  {
    set(test);
    suite.expect(brain.loneBrainMayBeCutOff() == test.cutOff, test.name);
  }
  // It does not matter whether the machine that answers may serve.
  other->state = MachineState::updatingOS;
  set({1'000, 10 * aloneMs, 0, 0, false, ""});
  suite.expect(!brain.loneBrainMayBeCutOff(), "lone_brain_is_heard_by_a_machine_that_is_updating");
  other->state = MachineState::healthy;
  set({0, 0, 0, 0, true, ""});
  brain.nBrains = 3;
  suite.expect(!brain.loneBrainMayBeCutOff(), "one_of_several_brains_gives_up_its_role_instead");
  brain.nBrains = 1;

  // Quiet machines are asked, whatever bundle they run.
  other->neuron.connected = other->neuron.isFixedFile = true;
  other->neuron.fslot = 61;
  const auto asks = [&](uint64_t version, uint64_t registered) {
    other->neuron.reportedBinaryVersion = version;
    other->neuron.bootstrapRegistrationGeneration = registered;
    other->neuron.wBuffer.clear();
    brain.loneBrainAskedMs = 0;
    set({6'000, 0, 0, 0, true, ""});
    const bool asked = other->neuron.wBuffer.size() > 0;
    other->neuron.wBuffer.clear();
    return asked;
  };
  const uint64_t present = other->neuron.ioGeneration;
  suite.expect(asks(ProdigyMachineLoadMinimumVersion, present), "lone_brain_asks_a_quiet_machine");
  suite.expect(!asks(ProdigyMachineLoadMinimumVersion - 1, present), "lone_brain_does_not_ask_an_old_neuron");
  suite.expect(!asks(ProdigyMachineLoadMinimumVersion, 0), "lone_brain_does_not_ask_a_neuron_that_has_not_registered");
  other->neuron.connected = other->neuron.isFixedFile = false;
  other->neuron.fslot = -1;
  // What an earlier term heard proves nothing.
  brain.weAreMaster = false;
  set({1'000, 10 * aloneMs, 1'000, 10 * aloneMs, true, ""});
  brain.weAreMaster = true;
  suite.expect(brain.loneBrainMayBeCutOff(), "lone_brain_starts_a_new_term_in_doubt");

  // Every step that ends with the loss of the machine asks.
  NeuronView& neuron = silent->neuron;
  neuron.machine = silent;
  brain.neurons.insert(&neuron);
  const auto dialFails = [&](int result) {
    neuron.connected = neuron.isFixedFile = false;
    neuron.fd = neuron.fslot = -1;
    neuron.nConnectionAttempts = 0;
    neuron.nAttemptsBudget = 1;
    neuron.attemptDeadlineMs = 0;
    brain.connectHandler(&neuron, result);
    brain.cancelNeuronReconnectWaiter(&neuron, "test");
  };
  const auto expires = [&](BrainTimeoutFlags kind, TimeoutPacket *packet) {
    packet->flags = uint64_t(kind);
    brain.timeoutHandler(packet, -ETIME);
  };
  silent->state = MachineState::healthy;
  dialFails(-ETIME);
  suite.expect(silent->state == MachineState::healthy, "lone_brain_keeps_a_machine_that_it_cannot_dial");
  const int64_t before = Time::msSinceBoot();
  dialFails(-ECONNREFUSED);
  suite.expect(neuron.heardMs >= before, "lone_brain_heard_the_machine_that_refused_it");

  // A setup that failed dialed nobody, so the usual dials still fit.
  const auto usual = std::pair(neuron.connectTimeoutMs, neuron.nDefaultAttemptsBudget);
  neuron.connectTimeoutMs = 1'000;
  neuron.nDefaultAttemptsBudget = 3;
  neuron.attemptDeadlineMs = Time::now<TimeResolution::ms>() + 1;
  brain.retryNeuronControlSetup(&neuron);
  suite.expect(neuron.attemptDeadlineMs >= Time::now<TimeResolution::ms>() + 3'000, "failed_control_setup_leaves_time_for_the_usual_dials");
  std::tie(neuron.connectTimeoutMs, neuron.nDefaultAttemptsBudget) = usual;
  brain.cancelNeuronReconnectWaiter(&neuron, "test");
  neuron.attemptDeadlineMs = 0;

  silent->state = MachineState::hardRebooting;
  brain.armMachineHardRebootWatchdog(silent, 60'000);
  TimeoutPacket *hard = silent->hardRebootWatchdog;
  expires(BrainTimeoutFlags::hardRebootedMachine, hard);
  suite.expect(silent->state == MachineState::hardRebooting && silent->hardRebootWatchdog != nullptr && brain.machines.contains(silent),
               "lone_brain_keeps_a_machine_that_did_not_return_from_its_reboot");

  silent->state = MachineState::missing;
  brain.armMachineSoftWatchdog(silent, 60'000);
  TimeoutPacket *soft = silent->softWatchdog;
  expires(BrainTimeoutFlags::softEscalationCheck, soft);
  suite.expect(silent->state == MachineState::missing && silent->softWatchdog != nullptr, "lone_brain_does_not_escalate_a_missing_machine");
  brain.cancelMachineSoftWatchdog(silent);

  silent->state = MachineState::updatingOS;
  silent->osUpdateCommandIssued = true;
  brain.armOSUpdateCommandWatchdog(silent, 60'000);
  TimeoutPacket *command = silent->osUpdateCommandWatchdog;
  expires(BrainTimeoutFlags::osUpdateCommandDeadline, command);
  suite.expect(silent->state == MachineState::updatingOS && silent->osUpdateCommandWatchdog != nullptr, "lone_brain_keeps_a_machine_whose_update_does_not_answer");
  brain.cancelOSUpdateCommandWatchdog(silent);
  silent->osUpdateCommandIssued = false;

  // Once its own network is proven, the same machine is given up.
  silent->state = MachineState::healthy;
  set({1'000, 10 * aloneMs, 0, 0, false, ""});
  dialFails(-ETIME);
  suite.expect(silent->state != MachineState::healthy, "lone_brain_gives_up_a_machine_that_it_cannot_dial");
}

// The topology still records the address that this machine had before.
static void testMasterReachesItsOwnNeuronAtItsNewAddress(TestSuite& suite)
{
  using Cluster = CredentialRetirementCluster;
  Cluster cluster({Cluster::A, Cluster::B});
  auto& self = cluster.self;
  self.private4 = IPAddress("192.168.9.20", false);
  const Vector<ClusterMachinePeerAddress> held = {ClusterMachinePeerAddress {"192.168.9.20"_ctv, 24}, ClusterMachinePeerAddress {"192.168.9.21"_ctv, 24}};
  const auto destination = [&](uint128_t uuid, const String& recorded) {
    Machine machine = {};
    machine.uuid = uuid;
    machine.peerAddresses.push_back(ClusterMachinePeerAddress {recorded, 24});
    prodigyConfigureMachineNeuronEndpoint(machine, &self, &held);
    IPAddress address = {};
    String text = {};
    (void)prodigySockaddrToIPAddress(machine.neuron.daddr<struct sockaddr>(), address, &text);
    machine.neuron.close();
    return text;
  };
  suite.expect(destination(Cluster::A, "192.168.9.10"_ctv) == "192.168.9.20"_ctv, "own_neuron_is_dialed_at_the_present_address");
  suite.expect(destination(Cluster::A, "192.168.9.21"_ctv) == "192.168.9.21"_ctv, "own_neuron_is_dialed_at_a_recorded_address_it_still_holds");
  suite.expect(destination(Cluster::B, "192.168.9.10"_ctv) == "192.168.9.10"_ctv, "other_neuron_is_dialed_at_its_recorded_address");

  BrainView& peer = *cluster.peers[Cluster::B];
  BrainView named = {};
  peer.gatewayPrivate4 = 1;
  named.gatewayPrivate4 = 3;
  cluster.brain.brains.insert(&named);
  cluster.brain.noteLocalGatewayChange(1, 2);
  cluster.brain.brains.erase(&named);
  suite.expect(peer.gatewayPrivate4 == 2 && named.gatewayPrivate4 == 3, "shared_gateway_follows_this_machines");
}
