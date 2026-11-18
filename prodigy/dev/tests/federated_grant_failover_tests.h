// Runtime115 LAN2 regression: an active derived grant from the final former-
// master authority may disappear only through the independently witnessed
// three-Brain recovery path.  All permission fields below are public values
// captured from LAN2; only the local authority transport envelope is synthetic.
static void testLan115FederatedGrantWitnessedFailover(TestSuite& suite)
{
  const uint128_t localCluster = (uint128_t(0xa102ce364318cadbULL) << 64) | uint128_t(0xfabcb6e6f3225c08ULL);
  const uint128_t peerCluster = (uint128_t(0x4bd8165c0a7f1c07ULL) << 64) | uint128_t(0x1ccc4db3f7435b69ULL);
  const uint128_t pairUUID = (uint128_t(0x4560fdfe06e3d916ULL) << 64) | uint128_t(0x4a3f309b067368bdULL);
  const uint128_t grantUUID = (uint128_t(0x2afd89b1f7ee4368ULL) << 64) | uint128_t(0xb2339b4b593ebb3cULL);
  const uint128_t workloadUUID = (uint128_t(0x4d5bee5b3af65782ULL) << 64) | uint128_t(0x8ed75dd8be09ced9ULL);
  const uint128_t serviceUUID = (uint128_t(0x572e53ad3ee70bb8ULL) << 64) | uint128_t(0x94c9dde6923c292eULL);
  const Vector<uint128_t> electorate = {uint128_t(0x7101), uint128_t(0x7102), uint128_t(0x7103)};

  TestBrain follower = {};
  follower.weAreMaster = false;
  follower.brainConfig.clusterUUID = localCluster;
  follower.masterAuthorityRuntimeStateDurable = true;
  follower.durableMasterAuthorityRuntimeStateGeneration = 76;

  auto enrollment = [&](uint128_t node) {
    ProdigyTransportCredentialEnrollment result = {};
    result.operationUUID = node + 0x100; result.nodeUUID = node; result.clusterUUID = localCluster;
    result.authorityEpoch = 1; result.keyEpoch = 1; result.authorityGeneration = 76;
    result.role = ProdigyTransportCredentialNodeRole::brain;
    result.state = ProdigyTransportCredentialEnrollmentState::active;
    return result;
  };
  ProdigyMasterAuthorityRuntimeState at76 = {};
  at76.generation = 76;
  at76.transportCredentialAuthorityRoot.authorityEpoch = 1;
  at76.transportCredentialAuthorityRoot.keyEpoch = 1;
  at76.transportCredentialAuthorityRoot.authorityGeneration = 76;
  for (uint32_t index = 0; index < sizeof(at76.transportCredentialAuthorityRoot.root); ++index)
    at76.transportCredentialAuthorityRoot.root[index] = uint8_t(index + 1);
  for (uint128_t voter : electorate) at76.transportCredentialEnrollments.push_back(enrollment(voter));

  ProdigyClusterPairEnrollment pair = {};
  pair.pairUUID = pairUUID; pair.localClusterUUID = localCluster; pair.peerClusterUUID = peerCluster;
  pair.operationUUID = uint128_t(0x7110); pair.rootGeneration = 1; pair.agreedKeyEpoch = 1;
  pair.localAuthorityGeneration = 76; pair.state = ProdigyClusterPairEnrollmentState::active;
  for (uint32_t index = 0; index < sizeof(pair.root); ++index) pair.root[index] = uint8_t(index + 3);
  at76.clusterPairEnrollments.push_back(pair);
  ProdigyClusterPairEnrollmentOperation operation = {};
  operation.protocolVersion = ProdigyClusterPairEnrollmentOperation::legacyVersion;
  operation.pairUUID = pair.pairUUID; operation.operationUUID = pair.operationUUID;
  operation.localAuthorityGeneration = 76; operation.transitionGeneration = 76;
  operation.pinnedMasterAuthorityEpoch = 1; operation.initialProjectionDelivered = true;
  operation.frozenElectorate = electorate;
  ClusterPairControlEndpoint localEndpoint = {}, peerEndpoint = {};
  localEndpoint.clusterUUID = localCluster; localEndpoint.nodeUUID = electorate[0];
  peerEndpoint.clusterUUID = peerCluster; peerEndpoint.nodeUUID = uint128_t(0x7120);
  localEndpoint.port = peerEndpoint.port = uint16_t(ReservedPorts::clusterPairControl);
  suite.require(ClusterMachine::parseIPAddressLiteral("fd00:115::1", localEndpoint.address) &&
                    ClusterMachine::parseIPAddressLiteral("fd00:115::2", peerEndpoint.address),
                "lan115_grant_failover_constructs_valid_pair_endpoints");
  operation.localEndpoints.push_back(localEndpoint); operation.peerEndpoints.push_back(peerEndpoint);
  at76.clusterPairEnrollmentOperations.push_back(operation);

  ProdigyLocalCousinServicePermission cold = {};
  cold.protocolVersion = ProdigyLocalCousinServicePermission::purposeVersion;
  cold.permissionUUID = grantUUID; cold.pairUUID = pairUUID;
  cold.logicalWorkloadUUID = workloadUUID; cold.logicalServiceUUID = serviceUUID;
  cold.localClusterUUID = localCluster; cold.peerClusterUUID = peerCluster;
  cold.localHalf = CousinRouteHalf::destination; cold.localApplicationID = cold.peerApplicationID = 4;
  cold.localCousinServicePrefix = cold.peerCousinServicePrefix = UINT64_C(1130297953354751);
  cold.slots.insert(0); cold.localDeploymentID = UINT64_C(1125901932954727); cold.peerDeploymentID = UINT64_C(1125901932954725);
  cold.canonicalPlanSHA256.assign("8b9c1b0d9d42256c1dbdb51f4d08cf8406e65e6ab9768fffd7855197f1c42f26"_ctv);
  cold.artifactSHA256.assign("af2c6a459c33d5851c2f5811168ec68c3488f939759a175cba810a4b4e7b1f30"_ctv);
  cold.peerCanonicalPlanSHA256.assign("aa9769e44fcfc564114b7a588d8607bf87bad575486582e1d7a9bdd54f8f09f8"_ctv);
  cold.peerArtifactSHA256.assign("d88a9559007caa40a7d5da6ca40a393f32ecbef08cc79f00fbdc07874cf36546"_ctv);
  cold.artifactBytes = UINT64_C(8623028); cold.peerArtifactBytes = UINT64_C(8623071);
  cold.generation = 1; cold.acceptedAuthorityGeneration = 76;
  cold.state = ProdigyLocalCousinServicePermissionState::active;
  cold.baselineLogicalCores = 1; cold.baselineMemoryMB = 768; cold.baselineStorageMB = 512;
  cold.purpose = ProdigyCousinServicePurpose::seeding; cold.authorizedService = UINT64_C(1130297953353729);
  cold.destinationShardGroup = 0; cold.destinationShardGroups = 3;
  at76.localCousinServicePermissions.push_back(cold);
  suite.require(prodigyFederatedPermissionIsDerived(cold) &&
                    prodigyLocalCousinServicePermissionsValid(at76.localCousinServicePermissions, localCluster, 76),
                "lan115_grant_failover_accepts_full_live_cold_grant_shape");
  follower.masterAuthorityRuntimeState = at76;

  auto omitted218 = at76;
  omitted218.generation = 218;
  omitted218.localCousinServicePermissions.clear();
  suite.expect(follower.inFlightFederatedGrantMayBeSuperseded(cold, omitted218),
               "lan115_grant_failover_full_live_grant_is_narrow_failover_eligible");
  Brain::PreparedMasterAuthorityRuntimeState prepared = {};
  suite.expect(!follower.prepareReplicatedMasterAuthorityRuntimeState(omitted218, prepared) && prepared.needsGrantWitness,
               "lan115_grant_failover_rejects_unwitnessed_omission");
  prepared = {};
  suite.expect(follower.prepareReplicatedMasterAuthorityRuntimeState(omitted218, prepared, nullptr, true),
               "lan115_grant_failover_accepts_exact_witnessed_omission");

  auto older = omitted218; older.generation = 76; prepared = {};
  suite.expect(!follower.prepareReplicatedMasterAuthorityRuntimeState(older, prepared, nullptr, true),
               "lan115_grant_failover_rejects_nonnewer_snapshot");
  auto changed = at76; changed.generation = 218; ++changed.localCousinServicePermissions.front().generation; prepared = {};
  suite.expect(!follower.prepareReplicatedMasterAuthorityRuntimeState(changed, prepared, nullptr, true),
               "lan115_grant_failover_rejects_changed_grant_scope_or_generation");
  auto revoked = at76; revoked.localCousinServicePermissions.front().state = ProdigyLocalCousinServicePermissionState::revoked;
  revoked.localCousinServicePermissions.front().generation = 2; follower.masterAuthorityRuntimeState = revoked; prepared = {};
  suite.expect(!follower.prepareReplicatedMasterAuthorityRuntimeState(omitted218, prepared, nullptr, true),
               "lan115_grant_failover_rejects_revoked_grant_resurrection_or_omission");
  follower.masterAuthorityRuntimeState = at76;
  CousinRouteRecord referenced = {}; referenced.sourcePermissionUUID = grantUUID;
  follower.masterAuthorityRuntimeState.cousinRoutes.push_back(referenced); prepared = {};
  suite.expect(!follower.prepareReplicatedMasterAuthorityRuntimeState(omitted218, prepared, nullptr, true),
               "lan115_grant_failover_rejects_even_terminal_or_unvalidated_route_reference");
  follower.masterAuthorityRuntimeState = at76;
  auto wrongElectorate = omitted218;
  wrongElectorate.clusterPairEnrollmentOperations.front().frozenElectorate[2] = uint128_t(0x71ff); prepared = {};
  suite.expect(!follower.prepareReplicatedMasterAuthorityRuntimeState(wrongElectorate, prepared, nullptr, true),
               "lan115_grant_failover_rejects_wrong_frozen_electorate");

  TestNeuron local = {};
  struct RestoreNeuron {
    NeuronBase *previous = thisNeuron;
    ~RestoreNeuron() { thisNeuron = previous; }
  } restore;
  thisNeuron = &local;
  const uint128_t requesterID = electorate[0], witnessID = electorate[1], masterID = electorate[2];
  TestBrain witness = {};
  BrainView requesterMaster, witnessPeer, witnessMaster, requesterPeer;
  auto prepareFollower = [&](TestBrain& brain, uint128_t self, BrainView& leader, BrainView& other, uint128_t otherID) {
    local.uuid = self;
    brain.weAreMaster = false;
    brain.noMasterYet = false;
    brain.hasCompletedInitialMasterElection = true;
    brain.nBrains = 3;
    brain.boottimens = int64_t(self);
    brain.brainConfig.clusterUUID = localCluster;
    if (!authenticatePeer(brain, leader, masterID) || !authenticatePeer(brain, other, otherID)) return false;
    leader.isMasterBrain = true;
    leader.version = 115;
    other.version = 116;
    // Hold the normal send queue so the test can deliver each encoded frame.
    leader.pendingSend = other.pendingSend = true;
    leader.wBuffer.clear();
    other.wBuffer.clear();
    return true;
  };
  follower.masterAuthorityRuntimeState = at76;
  witness.masterAuthorityRuntimeState = omitted218;
  witness.masterAuthorityRuntimeStateDurable = true;
  witness.durableMasterAuthorityRuntimeStateGeneration = 218;
  if (!suite.require(prepareFollower(witness, witnessID, witnessMaster, requesterPeer, requesterID) &&
                     prepareFollower(follower, requesterID, requesterMaster, witnessPeer, witnessID),
                     "lan115_witness_authenticates_both_followers_and_predecessor_master")) return;

  ProdigyMasterAuthorityStateTransition transition = {};
  transition.runtimeState = omitted218;
  transition.brainConfig = follower.brainConfig;
  transition.version = 6;
  String snapshot;
  BitseryEngine::serialize(snapshot, transition);
  suite.expect(!follower.peerWitnessedAuthorityTransition(&requesterMaster, 218, snapshot) &&
               !witnessPeer.wBuffer.empty(), "lan115_requests_exact_image_from_third_brain");
  if (witnessPeer.wBuffer.empty()) return;
  Message *inquiry = reinterpret_cast<Message *>(witnessPeer.wBuffer.data());
  local.uuid = witnessID;
  witness.brainHandler(&requesterPeer, inquiry);
  suite.expect(requesterPeer.wBuffer.empty(), "lan115_no_witness_before_durable_ack");
  witness.acknowledgeAppliedMasterAuthorityTransition(&witnessMaster, omitted218, snapshot);
  ++witness.masterAuthorityPersistencePending;
  witness.brainHandler(&requesterPeer, inquiry);
  suite.expect(requesterPeer.wBuffer.empty(), "lan115_no_witness_during_pending_write");
  --witness.masterAuthorityPersistencePending;
  witness.brainHandler(&requesterPeer, inquiry);
  if (!suite.require(!requesterPeer.wBuffer.empty(), "lan115_durable_third_brain_replies")) return;

  Message *reply = reinterpret_cast<Message *>(requesterPeer.wBuffer.data());
  uint8_t *cursor = reply->args;
  String encoded;
  Message::extractToStringView(cursor, encoded);
  ProdigyMasterAuthorityTransitionWitness receipt;
  if (!suite.require(BitseryEngine::deserializeSafe(encoded, receipt) && receipt.response &&
                     receipt.witnessUUID == witnessID, "lan115_decodes_authenticated_wire_reply")) return;
  local.uuid = requesterID;
  auto inject = [&](const ProdigyMasterAuthorityTransitionWitness& value) {
    String bytes, frame;
    BitseryEngine::serialize(bytes, value);
    follower.brainHandler(&witnessPeer, buildBrainMessage(frame, BrainTopic::observeAuthorityTransitionWitness, bytes));
  };
  auto wrong = receipt;
  ++wrong.requestNonce;
  inject(wrong);
  wrong = receipt;
  wrong.transitionDigest[0] = wrong.transitionDigest[0] == 'a' ? 'b' : 'a';
  inject(wrong);
  follower.brainHandler(&requesterMaster, reply);
  ++witnessPeer.ioGeneration;
  follower.brainHandler(&witnessPeer, reply);
  --witnessPeer.ioGeneration;
  ++follower.masterAuthorityEpoch;
  follower.brainHandler(&witnessPeer, reply);
  --follower.masterAuthorityEpoch;
  ++witnessPeer.boottimens;
  follower.brainHandler(&witnessPeer, reply);
  --witnessPeer.boottimens;
  suite.expect(!follower.confirmedAuthorityTransitionWitness.requestNonce,
               "lan115_rejects_wrong_nonce_digest_sender_session_election_and_boot");
  follower.brainHandler(&witnessPeer, reply);
  const bool earned = follower.peerWitnessedAuthorityTransition(&requesterMaster, 218, snapshot);
  prepared = {};
  suite.expect(earned && follower.prepareReplicatedMasterAuthorityRuntimeState(omitted218, prepared, nullptr, earned),
               "lan115_independent_live_receipt_reconciles_full_cold_grant");
  ++requesterMaster.ioGeneration;
  suite.expect(!follower.peerWitnessedAuthorityTransition(&requesterMaster, 218, snapshot),
               "lan115_master_reconnect_invalidates_confirmed_receipt");
}
