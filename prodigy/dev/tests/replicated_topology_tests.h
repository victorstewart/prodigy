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
  brain.cancelBrainReconnectWaiter(&peer, "test");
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
