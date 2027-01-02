// Included by prodigy_brain_replication_credentials_unit.cpp after its shared fixtures.
//
// Missing-master votes in a cluster that elects on the durable authority
// frontier: a past vote elects nobody, a real loss costs one frontier answer,
// and a restarted Brain waits for the master a peer still follows.

// This Brain has the lowest UUID, so it wins every election it may take part in.
struct ElectionVoteCluster {
  const uint128_t selfUUID = uint128_t(0x9b01), followerUUID = uint128_t(0x9b02), masterUUID = uint128_t(0x9b03);
  TestNeuron neuron = {};
  TestBrain brain = {};
  NoopBrainIaaS iaas = {};
  BrainView follower = {}, master = {};
  std::deque<ProdigyTransportTLSStream> remotes;
  NeuronBase *previousNeuron = thisNeuron;

  explicit ElectionVoteCluster(bool restarted)
  {
    neuron.uuid = selfUUID;
    thisNeuron = &neuron;
    brain.iaas = &iaas;
    brain.nBrains = 3;
    brain.boottimens = 10;
    brain.noMasterYet = restarted;
    brain.hasCompletedInitialMasterElection = true;
    brain.masterAuthorityEpoch = 191;
    brain.brainConfig.clusterUUID = uint128_t(0x9b99);
    ProdigyMasterAuthorityRuntimeState& state = brain.masterAuthorityRuntimeState;
    state.generation = 97;
    state.hasCompletedInitialMasterElection = true;
    state.transportCredentialAuthorityRoot.authorityEpoch = 71;
    state.transportCredentialAuthorityRoot.keyEpoch = 72;
    state.transportCredentialAuthorityRoot.authorityGeneration = 97;
    for (uint32_t byte = 0; byte < sizeof(state.transportCredentialAuthorityRoot.root); ++byte)
      state.transportCredentialAuthorityRoot.root[byte] = uint8_t(byte + 1);
    uint128_t operation = 0x9b11;
    for (const uint128_t node : {selfUUID, followerUUID, masterUUID})
    {
      ProdigyTransportCredentialEnrollment enrollment = {};
      enrollment.operationUUID = operation++;
      enrollment.nodeUUID = node;
      enrollment.clusterUUID = brain.brainConfig.clusterUUID;
      enrollment.authorityEpoch = 71;
      enrollment.keyEpoch = 72;
      enrollment.authorityGeneration = 97;
      enrollment.role = ProdigyTransportCredentialNodeRole::brain;
      enrollment.state = ProdigyTransportCredentialEnrollmentState::active;
      state.transportCredentialEnrollments.push_back(enrollment);
    }
    brain.masterAuthorityRuntimeStateDurable = true;
    brain.durableMasterAuthorityRuntimeStateGeneration = 97;
    master.uuid = masterUUID;
    brain.brains.insert(&master);
  }

  ~ElectionVoteCluster()
  {
    if (brain.weAreMaster) brain.forfeitMasterStatus();
    brain.brains.clear();
    thisNeuron = previousNeuron;
  }

  bool connect(BrainView& peer, uint128_t uuid)
  {
    peer.uuid = uuid;
    peer.connected = true;
    peer.isFixedFile = true;
    peer.fslot = int(uuid & 0x7fff);
    peer.registrationFresh = false;
    peer.ioGeneration += 1;
    peer.transportEpoch += 1;
    brain.brains.insert(&peer);
    const auto& authority = brain.masterAuthorityRuntimeState.transportCredentialAuthorityRoot;
    const auto& ledger = brain.masterAuthorityRuntimeState.transportCredentialEnrollments;
    const auto enrollment = std::find_if(ledger.begin(), ledger.end(), [&](const auto& entry) { return entry.nodeUUID == uuid; });
    if (enrollment == ledger.end()) return false;
    ProdigyTransportCredentialPrelude claim = {};
    claim.operationUUID = enrollment->operationUUID;
    claim.nodeUUID = uuid;
    claim.authorityEpoch = enrollment->authorityEpoch;
    claim.keyEpoch = enrollment->keyEpoch;
    claim.authorityGeneration = enrollment->authorityGeneration;
    claim.role = enrollment->role;
    String prelude = {};
    if (prodigyRenderTransportCredentialPrelude(claim, prelude) == false) return false;
    ProdigyTransportTLSStream& remote = remotes.emplace_back();
    reserveTransportStream(peer);
    reserveTransportStream(remote);
    return brain.beginInternalControlTransport(&peer, false, ProdigyTransportCredentialNodeRole::brain, uuid) &&
        remote.beginTransportAEGISWithPrelude(true, uuid, prelude,
            [&authority, &ledger, uuid](const String& claimed, std::array<uint8_t, 32>& psk, String& context, uint128_t& authenticatedUUID) {
              return prodigyResolveBrainTransportCredentialPeer(authority, ledger, uuid,
                  ProdigyTransportCredentialNodeRole::brain, claimed, "brain-brain"_ctv, psk.data(), context, authenticatedUUID);
            }) &&
        completeTransportHandshake(peer, remote) && peer.tlsPeerVerified && peer.tlsPeerUUID == uuid;
  }

  void registers(BrainView& peer, uint128_t followedMaster)
  {
    String frame = {}, capability = {};
    brain.brainHandler(&peer, buildBrainMessage(frame, BrainTopic::registration, peer.uuid, int64_t(peer.uuid),
        uint64_t(ProdigyBinaryVersion), followedMaster, "test-kernel"_ctv, "test-os"_ctv, "test-version"_ctv));
    brain.brainHandler(&peer, buildBrainMessage(capability, BrainTopic::acknowledgeCapabilities, uint64_t(2 | 4096)));
  }

  void misses(bool missing)
  {
    String frame = {};
    if (missing) Message::appendEcho(frame, BrainTopic::masterMissing);
    else Message::construct(frame, BrainTopic::masterMissing, false);
    brain.brainHandler(&follower, reinterpret_cast<Message *>(frame.data()));
  }

  // The peer holds the same durable revision as this Brain.
  bool answersFrontier(BrainView& peer)
  {
    uint64_t generation = 0;
    String digest = {}, frame = {};
    if (peer.authorityElectionRequestNonce == 0 || brain.localAuthorityElectionFrontier(generation, digest) == false) return false;
    brain.brainHandler(&peer, buildBrainMessage(frame, BrainTopic::observeAuthorityElection, uint8_t(1),
        peer.authorityElectionRequestNonce, generation, digest));
    return true;
  }

  void loseMaster(void)
  {
    master.connected = false;
    master.isFixedFile = false;
    master.fslot = -1;
    master.registrationFresh = false;
    master.weConnectToIt = false;
    brain.brainMissing(&master);
  }
};

static void testFrontierElectionVotes(TestSuite& suite)
{
  char socketPath[108] = {};
  std::snprintf(socketPath, sizeof(socketPath), "/tmp/prodigy-election-vote-%d.sock", int(getpid()));
  const char *oldSocketPath = std::getenv("PRODIGY_MOTHERSHIP_SOCKET");
  const bool hadSocketPath = oldSocketPath != nullptr;
  const std::string savedSocketPath = oldSocketPath ? oldSocketPath : "";
  ::setenv("PRODIGY_MOTHERSHIP_SOCKET", socketPath, 1);

  for (const bool voteStands : {false, true})
  {
    ScopedRing ring = {};
    ElectionVoteCluster cluster(false);
    TestBrain& brain = cluster.brain;
    suite.require(cluster.connect(cluster.follower, cluster.followerUUID) && cluster.connect(cluster.master, cluster.masterUUID),
                  "frontier_vote_authenticates_peers");
    cluster.master.isMasterBrain = true;
    cluster.registers(cluster.master, cluster.masterUUID);
    cluster.registers(cluster.follower, cluster.masterUUID);
    cluster.misses(true);
    if (voteStands == false) cluster.misses(false);
    cluster.loseMaster();
    if (voteStands)
    {
      // The follower's claim, made before it voted, must not hold the election.
      suite.expect(brain.noMasterYet && cluster.answersFrontier(cluster.follower) && brain.weAreMaster,
                   "frontier_vote_real_loss_elects_after_one_frontier_answer");
    }
    else
    {
      (void)cluster.answersFrontier(cluster.follower);
      suite.expect(brain.weAreMaster == false && brain.noMasterYet == false && brain.isMasterMissing,
                   "frontier_vote_taken_back_elects_nobody");
    }
  }

  for (const bool masterDied : {false, true})
  {
    ScopedRing ring = {};
    ElectionVoteCluster cluster(true);
    TestBrain& brain = cluster.brain;
    suite.require(cluster.connect(cluster.follower, cluster.followerUUID), "frontier_vote_restart_authenticates_follower");
    cluster.registers(cluster.follower, cluster.masterUUID);
    cluster.misses(false);
    auto beat = [&] {
      cluster.follower.authorityElectionRequestMs = 0;
      brain.runBrainPeerHeartbeatTick();
      (void)cluster.answersFrontier(cluster.follower);
    };
    beat();
    suite.expect(brain.weAreMaster == false && brain.noMasterYet && brain.isMasterMissing,
                 "frontier_vote_restarted_brain_waits_for_the_master_a_peer_follows");
    if (masterDied)
    {
      cluster.misses(true);
      beat();
      suite.expect(brain.weAreMaster, "frontier_vote_restarted_brain_is_elected_once_that_peer_misses_the_master");
      continue;
    }
    suite.require(cluster.connect(cluster.master, cluster.masterUUID), "frontier_vote_restart_authenticates_master");
    cluster.registers(cluster.master, cluster.masterUUID);
    beat();
    (void)cluster.answersFrontier(cluster.master);
    suite.expect(cluster.master.isMasterBrain && brain.noMasterYet == false && brain.weAreMaster == false && brain.isMasterMissing == false,
                 "frontier_vote_restarted_brain_adopts_the_master_once_it_registers");
  }

  // With one of three Brains gone, the other two elect only while they hold the
  // same content. What a Brain keeps in its record also depends on the peers it
  // has heard from, and a restarted one has heard from none.
  for (const bool peerIsMaster : {false, true})
  {
    ScopedRing ring = {};
    ElectionVoteCluster cluster(true);
    TestBrain& brain = cluster.brain;
    brain.servedDeploymentHistoryKnown = true;
    brain.masterAuthorityRuntimeState.servedDeploymentHistoryKnown = true;
    uint64_t generation = 0, keptGeneration = 0;
    String saved = {}, kept = {}, frame = {};
    suite.require(brain.localAuthorityElectionFrontier(generation, saved) && brain.lateLaunchHealthGracePeersCapable() == false,
                  "frontier_restart_saves_a_revision_before_it_hears_from_a_peer");
    // As at the end of a start.
    brain.refreshMasterAuthorityRuntimeStateWithinRevision();
    suite.require(cluster.connect(cluster.follower, cluster.followerUUID), "frontier_restart_authenticates_survivor");
    cluster.registers(cluster.follower, peerIsMaster ? cluster.followerUUID : uint128_t(0));
    cluster.follower.authorityElectionRequestMs = 0;
    brain.runBrainPeerHeartbeatTick();
    brain.brainHandler(&cluster.follower, buildBrainMessage(frame, BrainTopic::observeAuthorityElection, uint8_t(1),
        cluster.follower.authorityElectionRequestNonce, generation, saved));
    if (peerIsMaster)
    {
      suite.expect(cluster.follower.isMasterBrain && brain.localAuthorityElectionFrontier(keptGeneration, kept) &&
                       keptGeneration == generation && kept.equals(saved),
                   "frontier_restarted_brain_keeps_the_revision_when_it_follows_a_master");
    }
    else
    {
      suite.expect(brain.weAreMaster, "frontier_restarted_brain_is_elected_with_the_only_other_survivor");
    }
  }

  if (hadSocketPath) ::setenv("PRODIGY_MOTHERSHIP_SOCKET", savedSocketPath.c_str(), 1);
  else ::unsetenv("PRODIGY_MOTHERSHIP_SOCKET");
  ::unlink(socketPath);
}

// A Brain that returns takes the current revision before the plans and images
// that it names. It has the lowest UUID here, and yields until it has them:
// as master it would have a running version culled everywhere.
static void testElectionYieldsToABrainWithItsCopies(TestSuite& suite)
{
  ScopedRing ring = {};
  ElectionVoteCluster cluster(false);
  TestBrain& brain = cluster.brain;
  BrainView& follower = cluster.follower;
  suite.require(cluster.connect(follower, cluster.followerUUID), "election_yield_authenticates_peer");
  cluster.registers(follower, cluster.masterUUID);
  constexpr uint64_t deploymentID = 0x9b'0001;

  auto preferred = [&](bool selfLacks, bool peerLacks, bool peerReadsYields, BrainView *candidate) {
    brain.servedDeploymentIDs.clear();
    if (selfLacks) brain.servedDeploymentIDs.insert(deploymentID);
    follower.authorityElectionYieldAcknowledged = peerReadsYields;
    follower.clearAuthorityElectionObservation();
    brain.requestAuthorityElectionFrontier(&follower);
    uint64_t generation = 0;
    String digest = {};
    bool result = false;
    suite.require(brain.localAuthorityElectionFrontier(generation, digest) &&
                      brain.acceptAuthorityElectionFrontier(&follower, follower.authorityElectionRequestNonce, generation, digest, peerLacks) &&
                      brain.resolveAuthorityElectionFrontier(result, true, candidate),
                  "election_yield_resolves");
    return result;
  };
  for (const bool selfLacks : {false, true})
    for (const bool peerLacks : {false, true})
      for (const bool peerReadsYields : {false, true})
      {
        const bool yields = peerReadsYields && selfLacks && !peerLacks;
        suite.expect(preferred(selfLacks, peerLacks, peerReadsYields, nullptr) == !yields &&
                         preferred(selfLacks, peerLacks, peerReadsYields, &follower) == yields,
                     yields ? "election_yields_to_a_brain_with_its_copies" : "election_keeps_the_uuid_order");
      }

  auto answer = [&](bool lacks, bool peerReadsYields) {
    brain.servedDeploymentIDs.clear();
    if (lacks) brain.servedDeploymentIDs.insert(deploymentID);
    follower.authorityElectionYieldAcknowledged = peerReadsYields;
    follower.wBuffer.clear();
    String frame = {};
    brain.brainHandler(&follower, buildBrainMessage(frame, BrainTopic::observeAuthorityElection, uint8_t(0), uint64_t(5), uint64_t(0), String{}));
    const Message *reply = reinterpret_cast<const Message *>(follower.wBuffer.data());
    const uint8_t response = follower.wBuffer.size() ? reply->args[0] : 0;
    follower.wBuffer.clear();
    return response;
  };
  suite.expect(answer(false, true) == 1 && answer(true, true) == 3 && answer(true, false) == 1,
               "election_answer_names_missing_copies_only_to_a_brain_that_reads_it");
  DeploymentPlan plan = {};
  brain.deploymentPlans.insert_or_assign(deploymentID, plan);
  suite.expect(answer(true, true) == 1, "election_answer_is_whole_once_the_copy_arrived");
  brain.deploymentPlans.clear();
  brain.servedDeploymentIDs.clear();
}
