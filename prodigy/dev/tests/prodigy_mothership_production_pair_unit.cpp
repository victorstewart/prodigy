#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>

#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.nametag.all.masters.h>

static String digest(char value)
{
  String result = {};
  for (uint32_t index = 0; index < 64; ++index) result.append(value);
  return result;
}

static DeploymentIdentityStatefulMember allMastersMember(DeploymentIdentityStoreKind kind,
    uint128_t clusterUUID, uint32_t shardGroup, uint128_t containerUUID)
{
  DeploymentIdentityStatefulMember member = {};
  member.storeKind = kind; member.shardGroup = shardGroup;
  member.replicaUUID = member.containerUUID = containerUUID; member.clusterUUID = clusterUUID;
  member.machineUUID = containerUUID + 100; member.writable = member.clientServing = member.allMasters = true;
  member.siblingSessionUUID = containerUUID + 200; member.siblingSessionGeneration = 1; member.siblingSessionHealthy = true;
  member.seededFromClusterUUID = clusterUUID + 1; member.seededFromContainerUUID = containerUUID + 300;
  member.seedCatchupSHA256 = digest('a'); member.seedCatchupGeneration = 1;
  member.replayWatermarkSHA256 = digest('b'); member.catchupWatermarkSHA256 = digest('c');
  member.sourceContentWatermarkSHA256 = digest('d'); member.sourceCatchupWatermarkSHA256 = digest('e');
  return member;
}

static DeploymentIdentityReport allMastersReport(uint128_t clusterUUID, uint64_t deploymentID,
    uint16_t applicationID, uint32_t groups, DeploymentIdentityStoreKind kind)
{
  DeploymentIdentityReport report = {};
  report.version = 4; report.found = report.live = report.isStateful = true;
  report.clusterUUID = clusterUUID; report.deploymentID = deploymentID; report.applicationID = applicationID;
  report.nShardGroups = groups; report.nTarget = report.nDeployed = report.nHealthy = groups * 3;
  report.statefulRuntimeCohortConverged = true;
  for (uint32_t group = 0; group < groups; ++group)
    for (uint32_t replica = 0; replica < 3; ++replica)
      report.statefulRuntimeCohort.push_back(allMastersMember(kind, clusterUUID, group,
          clusterUUID * 1000 + group * 3 + replica));
  return report;
}

static CousinRouteRecord route()
{
  CousinRouteRecord value = {};
  value.routeUUID = 0x101; value.operationUUID = 0x102; value.pairUUID = 0x103;
  value.logicalWorkloadUUID = 0x104; value.logicalServiceUUID = 0x105;
  value.sourceClusterUUID = 0x201; value.destinationClusterUUID = 0x202;
  value.sourceApplicationID = 7; value.destinationApplicationID = 19;
  value.sourceCousinServicePrefix = MeshServices::generateStatefulService(7, 3);
  value.destinationCousinServicePrefix = MeshServices::generateStatefulService(19, 3);
  value.slots.insert(3); value.destinationRoutablePrefixUUID = 0x106;
  value.destinationPublicAddress = IPAddress("2001:db8::1", true); value.destinationTCPPort = 443;
  value.sourcePermissionUUID = 0x301; value.destinationPermissionUUID = 0x302;
  value.transportProtocol = IPPROTO_TCP; value.destinationCIDR = 64; value.pathMTU = 1500;
  value.generation = 1; value.issuedAtMs = 100; value.expiresAtMs = 200;
  value.keyEpoch = 1; value.rootGeneration = 1;
  return value;
}

static ProdigyLocalCousinServicePermission permission(const CousinRouteRecord& route, bool source)
{
  ProdigyLocalCousinServicePermission value = {};
  value.protocolVersion = ProdigyLocalCousinServicePermission::baselineVersion;
  value.permissionUUID = source ? route.sourcePermissionUUID : route.destinationPermissionUUID;
  value.pairUUID = route.pairUUID; value.logicalWorkloadUUID = route.logicalWorkloadUUID;
  value.logicalServiceUUID = route.logicalServiceUUID;
  value.localClusterUUID = source ? route.sourceClusterUUID : route.destinationClusterUUID;
  value.peerClusterUUID = source ? route.destinationClusterUUID : route.sourceClusterUUID;
  value.localHalf = source ? CousinRouteHalf::source : CousinRouteHalf::destination;
  value.localApplicationID = source ? route.sourceApplicationID : route.destinationApplicationID;
  value.peerApplicationID = source ? route.destinationApplicationID : route.sourceApplicationID;
  value.localCousinServicePrefix = source ? route.sourceCousinServicePrefix : route.destinationCousinServicePrefix;
  value.peerCousinServicePrefix = source ? route.destinationCousinServicePrefix : route.sourceCousinServicePrefix;
  value.slots = route.slots;
  value.localDeploymentID = (uint64_t(value.localApplicationID) << 48) | (source ? 1 : 2);
  value.canonicalPlanSHA256 = digest(source ? 'a' : 'b'); value.artifactSHA256 = digest(source ? 'c' : 'd');
  value.artifactBytes = 8192; value.generation = 1; value.acceptedAuthorityGeneration = 7;
  value.baselineLogicalCores = 2; value.baselineMemoryMB = 1024; value.baselineStorageMB = 1024;
  return value;
}

static CousinRouteApplyReceipt receipt(const CousinRouteRecord& route, CousinRouteHalf half)
{
  CousinRouteApplyReceipt value = {};
  value.routeUUID = route.routeUUID; value.generation = route.generation;
  assert(cousinRouteAuthorizationDigest(route, value.authorizationSHA256));
  value.localClusterUUID = half == CousinRouteHalf::source ? route.sourceClusterUUID : route.destinationClusterUUID;
  value.localHalf = half; value.keyEpoch = route.keyEpoch; value.localRuntimeRevision = half == CousinRouteHalf::source ? 7 : 8;
  value.installedState = route.state;
  return value;
}

static MothershipProductionPairIntent intent()
{
  MothershipProductionPairIntent value = {};
  value.operationUUID = 0x401; value.route = route();
  value.sourcePermission = permission(value.route, true);
  value.destinationPermission = permission(value.route, false);
  value.sourceRouteReceipt = receipt(value.route, CousinRouteHalf::source);
  value.destinationRouteReceipt = receipt(value.route, CousinRouteHalf::destination);
  value.sourceWorkload.clusterUUID = value.route.sourceClusterUUID;
  value.sourceWorkload.applicationID = 31;
  value.sourceWorkload.deploymentID = (uint64_t(31) << 48) | 11;
  value.sourceWorkload.canonicalPlanSHA256 = digest('e');
  value.sourceWorkload.artifactSHA256 = digest('f'); value.sourceWorkload.artifactBytes = 4096;
  value.sourceWorkload.replicas = 1; value.sourceWorkload.endpointMachineUUID = 0x501;
  value.sourceWorkload.endpointIPv4 = "192.0.2.11"_ctv; value.sourceWorkload.endpointTCPPort = 8080;
  value.targetWorkload.clusterUUID = value.route.destinationClusterUUID;
  value.targetWorkload.applicationID = 31;
  value.targetWorkload.deploymentID = (uint64_t(31) << 48) | 12;
  value.targetWorkload.canonicalPlanSHA256 = value.sourceWorkload.canonicalPlanSHA256;
  value.targetWorkload.artifactSHA256 = digest('f'); value.targetWorkload.artifactBytes = 4096;
  value.targetWorkload.replicas = 1; value.targetWorkload.endpointMachineUUID = 0x502;
  value.targetWorkload.endpointIPv4 = "198.51.100.12"_ctv; value.targetWorkload.endpointTCPPort = 8080;
  value.physicalBoundaryUUID = 0x601;
  value.selectorMachineUUID = 0x504;
  value.selectorExecutorKind = MothershipPhysicalFaultExecutorKind::providerCloudVM;
  value.selectorCloudID = "provider-machine-501"_ctv;
  value.selectorAddress = "192.0.2.13"_ctv;
  value.selectorTCPPort = 18080;
  value.ingressWitnessMachineUUID = 0x503;
  value.ingressWitnessExecutorKind = MothershipPhysicalFaultExecutorKind::providerCloudVM;
  value.ingressWitnessCloudID = "provider-machine-503"_ctv;
  return value;
}

static MothershipProductionPairIntent statefulIntent()
{
  auto value = intent();
  value.protocolVersion = MothershipProductionPairIntent::statefulVersion;
  value.sourceWorkload.applicationID = value.targetWorkload.applicationID = 3;
  value.sourceWorkload.deploymentID = (uint64_t(3) << 48) | 11;
  value.targetWorkload.deploymentID = (uint64_t(3) << 48) | 12;
  value.sourceWorkload.replicas = value.targetWorkload.replicas = 3;
  value.sourceWorkload.endpointMachineUUID = value.targetWorkload.endpointMachineUUID = 0;
  value.sourceWorkload.endpointTCPPort = value.targetWorkload.endpointTCPPort = 0;
  value.sourceWorkload.endpointIPv4.clear(); value.targetWorkload.endpointIPv4.clear();
  value.physicalBoundaryUUID = value.selectorMachineUUID = value.selectorLocalVMBoundaryUUID = 0;
  value.selectorCloudID.clear(); value.selectorAddress.clear(); value.selectorTCPPort = 0;
  value.ingressWitnessMachineUUID = value.ingressWitnessLocalVMBoundaryUUID = 0; value.ingressWitnessCloudID.clear();
  auto& data = value.stateful;
  data.contractSHA256 = digest('a'); data.shardManifestSHA256 = digest('b');
  data.datasetUUID = 0x701; data.snapshotUUID = 0x702; data.shardGroup = 2; data.nShardGroups = 3;
  data.snapshotPreparingEpoch = 1; data.initialCatchupEpoch = 2; data.sourceFenceEpoch = 3;
  data.fencedCatchupEpoch = 4; data.targetOwnershipEpoch = 5; data.sourceRetainedEpoch = 6;
  String credentialBytes; auto credentials = data.credentials;
  BitseryEngine::serialize(credentialBytes, credentials);
  assert(prodigyComputeSHA256Hex(credentialBytes, data.credentialManifestSHA256));
  DeploymentPlan targetPlan = {};
  targetPlan.config.applicationID = 3; targetPlan.config.versionID = 12;
  targetPlan.config.type = ApplicationType::stateful;
  targetPlan.config.containerBlobSHA256 = value.targetWorkload.artifactSHA256;
  targetPlan.config.containerBlobBytes = value.targetWorkload.artifactBytes;
  targetPlan.isStateful = true;
  targetPlan.stateful.cousinPrefix = MeshServices::generateStatefulService(3, 3);
  targetPlan.whiteholes.emplace_back();
  BitseryEngine::serialize(data.targetDeploymentPlan, targetPlan);
  assert(prodigyComputeSHA256Hex(data.targetDeploymentPlan, value.targetWorkload.canonicalPlanSHA256));
  value.route.sourceClusterUUID = value.targetWorkload.clusterUUID;
  value.route.destinationClusterUUID = value.sourceWorkload.clusterUUID;
  value.route.sourceApplicationID = value.route.destinationApplicationID = 3;
  value.route.sourceCousinServicePrefix = value.route.destinationCousinServicePrefix =
      MeshServices::generateStatefulService(3, 3);
  value.route.slots = {};
  for (uint16_t slot = 0; slot < nStatefulServiceGroupSlots; ++slot)
    if (statefulServiceGroupOwnerForSlot(slot, uint16_t(data.nShardGroups)) == data.shardGroup) {
      value.route.slots.insert(slot); break;
    }
  auto bindPermission = [&](bool routeSource, const MothershipProductionWorkloadIdentity& local,
                            const MothershipProductionWorkloadIdentity& peer) {
    auto result = permission(value.route, routeSource);
    result.protocolVersion = ProdigyLocalCousinServicePermission::purposeVersion;
    result.localDeploymentID = local.deploymentID; result.canonicalPlanSHA256 = local.canonicalPlanSHA256;
    result.artifactSHA256 = local.artifactSHA256; result.artifactBytes = local.artifactBytes;
    result.purpose = ProdigyCousinServicePurpose::statefulCousin;
    result.peerDeploymentID = peer.deploymentID; result.peerCanonicalPlanSHA256 = peer.canonicalPlanSHA256;
    result.peerArtifactSHA256 = peer.artifactSHA256; result.peerArtifactBytes = peer.artifactBytes;
    result.authorizedService = MeshServices::constrainPrefixToGroup(result.peerCousinServicePrefix, data.shardGroup);
    result.transportSourcePolicy = ProdigyCousinTransportSourcePolicy::authenticatedNAT;
    return result;
  };
  value.sourcePermission = bindPermission(true, value.targetWorkload, value.sourceWorkload);
  value.destinationPermission = bindPermission(false, value.sourceWorkload, value.targetWorkload);
  value.sourceRouteReceipt = receipt(value.route, CousinRouteHalf::source);
  value.destinationRouteReceipt = receipt(value.route, CousinRouteHalf::destination);
  for (unsigned index = 0; index < 3; ++index) {
    ProdigyStatefulServingAuthorityMember member;
    member.containerUUID = 0x801 + index; member.machineUUID = 0x901 + index;
    member.shardGroup = data.shardGroup; member.isSource = true; member.advertiseClient = index == 0;
    member.planSHA256 = digest('d'); data.cohort.push_back(member);
    data.targetMachineUUIDs.push_back(0xa01 + index);
  }
  return value;
}

static void hotRetainedDiscovery()
{
  const auto fixture = statefulIntent();
  MothershipHotRetainedPreparationRequest request;
  request.operationUUID = 0xfeed;
  request.clusterUUID = fixture.sourceWorkload.clusterUUID;
  request.sourceDeploymentID = fixture.sourceWorkload.deploymentID;
  request.successorDeploymentPlan = fixture.stateful.targetDeploymentPlan;
  request.successorPlanSHA256 = fixture.targetWorkload.canonicalPlanSHA256;
  request.successorArtifactSHA256 = fixture.targetWorkload.artifactSHA256;
  request.successorArtifactBytes = fixture.targetWorkload.artifactBytes;
  assert(mothershipHotRetainedPreparationRequestValid(request));

  DeploymentIdentityReport source;
  source.version = 7;
  source.found = source.live = source.isStateful = source.statefulCohortReady = true;
  source.clusterUUID = request.clusterUUID;
  source.deploymentID = request.sourceDeploymentID;
  source.applicationID = 3;
  source.containerBlobSHA256 = fixture.sourceWorkload.artifactSHA256;
  source.containerBlobBytes = fixture.sourceWorkload.artifactBytes;
  source.masterUUID = 0x1234;
  source.masterBootNs = 2000;
  source.authorityGeneration = 10;
  source.selectedShardGroup = 0;
  source.nShardGroups = 1;
  DeploymentPlan sourcePlan = {};
  sourcePlan.isStateful = true;
  sourcePlan.config.applicationID = 3;
  sourcePlan.config.versionID = 11;
  sourcePlan.config.type = ApplicationType::stateful;
  sourcePlan.config.containerBlobSHA256 = source.containerBlobSHA256;
  sourcePlan.config.containerBlobBytes = source.containerBlobBytes;
  assert(BitseryEngine::serialize(source.normalizedDeploymentPlan, sourcePlan) &&
      prodigyComputeSHA256Hex(source.normalizedDeploymentPlan, source.canonicalPlanSHA256));
  for (uint32_t i = 0; i < 3; ++i) {
    BrainReplicatedContainerRuntimeState runtime = {};
    runtime.machineUUID = 10 + i;
    runtime.plan.uuid = 20 + i;
    runtime.plan.config = sourcePlan.config;
    runtime.plan.isStateful = true;
    runtime.plan.shardGroup = 0;
    runtime.plan.nShardGroups = 1;
    if (i == 0) {
      runtime.plan.statefulMeshRoles.client = 88;
      runtime.plan.advertisements.insert_or_assign(88, Advertisement{});
    }
    ProdigyStatefulServingAuthorityMember member;
    member.containerUUID = runtime.plan.uuid;
    member.machineUUID = runtime.machineUUID;
    member.shardGroup = 0;
    member.isSource = true;
    member.advertiseClient = i == 0;
    assert(prodigyStatefulServingRuntimeDigest(runtime, member.planSHA256));
    source.statefulCohort.push_back(member);
    source.statefulCohortRuntimeStates.emplace_back();
    assert(BitseryEngine::serialize(source.statefulCohortRuntimeStates.back(), runtime));
  }

  ProdigyHotRetainedHandoffOperation query, rejected;
  assert(mothershipProjectHotRetainedDiscovery(request, source, 99, query));
  auto wrong = source;
  wrong.selectedShardGroup = 1;
  assert(!mothershipProjectHotRetainedDiscovery(request, wrong, 99, rejected));
  wrong = source;
  wrong.statefulCohortRuntimeStates.pop_back();
  assert(!mothershipProjectHotRetainedDiscovery(request, wrong, 99, rejected));
  wrong = source;
  wrong.statefulCohort[1].advertiseClient = true;
  assert(!mothershipProjectHotRetainedDiscovery(request, wrong, 99, rejected));
  wrong = source;
  wrong.statefulCohort[1].planSHA256 = digest('e');
  assert(!mothershipProjectHotRetainedDiscovery(request, wrong, 99, rejected));
  wrong = source;
  wrong.masterBootNs = 0;
  assert(!mothershipProjectHotRetainedDiscovery(request, wrong, 99, rejected));

  auto reply = query;
  reply.response = true;
  reply.successorDeploymentPlan.clear();
  assert(prodigyHotRetainedDiscoveryReplyMatches(query, reply));
  auto scope = query.handoff;
  for (uint32_t i = 0; i < scope.members.size(); ++i) scope.members[i].runtimeIncarnation = i + 1;
  for (uint32_t i = 0; i < scope.members.size(); ++i) {
    ProdigyHotRetainedMemberControl neuron;
    neuron.action = ProdigyHotRetainedMemberAction::discover;
    neuron.response = neuron.ready = true;
    neuron.challenge = 7;
    neuron.memberIndex = i;
    neuron.handoff = scope;
    auto& observation = neuron.handoff.members[i];
    observation.sourcePID = i + 100;
    observation.sourceStartTicks = i + 1000;
    observation.sourceDevice = i + 4;
    observation.sourceInode = i + 500;
    observation.sourceUID = observation.sourceGID = 65'535;
    observation.sourceBootID.assign("dfdffcd7-0198-4ce2-854f-68b5345af0ce"_ctv);
    String failure;
    ProdigyHotRetainedHandoffMember measured;
    auto altered = neuron;
    altered.handoff.successorArtifactBytes++;
    assert(!prodigyHotRetainedRecordSourceObservation(scope, altered, measured, failure));
    altered = neuron;
    altered.handoff.members[i].sourceInode = 0;
    assert(!prodigyHotRetainedRecordSourceObservation(scope, altered, measured, failure));
    failure.clear();
    String frame;
    assert(BitseryEngine::serialize(frame, neuron) && BitseryEngine::deserializeSafe(frame, altered));
    assert(prodigyHotRetainedRecordSourceObservation(scope, altered, measured, failure));
    assert(measured.sameIdentity(observation));
    assert(!prodigyHotRetainedRecordSourceObservation(scope, altered, measured, failure));
    reply.handoff.members[i] = measured;
    reply.sourceStreamGenerations[i] = i + 100;
  }
  reply.accepted = true;
  assert(prodigyHotRetainedDiscoveryReplyMatches(query, reply));
  using HotOperation = ProdigyHotRetainedHandoffOperation;
  auto reserved = reply.handoff;
  for (uint32_t i = 0; i < reserved.members.size(); ++i) {
    reserved.members[i].successorContainerUUID = 1000 + i;
    reserved.members[i].successorFragment = uint8_t(100 + i);
  }
  assert(prodigyHotRetainedHandoffSetPhase(reserved, ProdigyHotRetainedHandoffPhase::prepared, 11) &&
      prodigyHotRetainedReservationMatchesDiscovery(reserved, reply.handoff));
  auto fenced = reserved;
  assert(prodigyHotRetainedHandoffSetPhase(fenced, ProdigyHotRetainedHandoffPhase::writerFenced, 12) &&
      !prodigyHotRetainedReservationMatchesDiscovery(fenced, reply.handoff) &&
      prodigyHotRetainedAllocatedScopeMatchesDiscovery(fenced, reply.handoff));
  auto changedFenced = fenced;
  changedFenced.members[1].sourcePID++;
  assert(!prodigyHotRetainedAllocatedScopeMatchesDiscovery(changedFenced, reply.handoff));
  changedFenced = fenced;
  changedFenced.successorArtifactBytes++;
  assert(!prodigyHotRetainedAllocatedScopeMatchesDiscovery(changedFenced, reply.handoff));
  HotOperation reservation = reply;
  reservation.protocolVersion = HotOperation::reservationVersion;
  String operationBytes;
  HotOperation operationCopy;
  assert(BitseryEngine::serialize(operationBytes, reservation) && BitseryEngine::deserializeSafe(operationBytes, operationCopy) &&
      operationCopy.handoff.sameIdentity(reply.handoff) && operationCopy.sourceStreamGenerations == reply.sourceStreamGenerations &&
      !operationCopy.cancel && !operationCopy.cancellation.operationUUID);
  HotOperation cancellation;
  cancellation.protocolVersion = HotOperation::cancellationVersion;
  cancellation.operationUUID = request.operationUUID;
  cancellation.query = false;
  cancellation.cancel = cancellation.response = true;
  cancellation.handoff = reserved;
  assert(prodigyMakeHotRetainedCancellation(reserved, 12, cancellation.cancellation) &&
      BitseryEngine::serialize(operationBytes, cancellation) && BitseryEngine::deserializeSafe(operationBytes, operationCopy) &&
      operationCopy.cancel && operationCopy.response &&
      prodigyHotRetainedCancellationMatches(operationCopy.handoff, operationCopy.cancellation));
  operationCopy.cancellation.preparedGeneration++;
  assert(!prodigyHotRetainedCancellationMatches(operationCopy.handoff, operationCopy.cancellation));
  HotOperation artifactStage;
  artifactStage.protocolVersion = HotOperation::artifactStageVersion;
  artifactStage.query = false;
  artifactStage.operationUUID = reserved.operationUUID;
  artifactStage.expectedAuthorityGeneration = reserved.receipt.generation;
  artifactStage.expectedMasterUUID = 0xabc;
  artifactStage.expectedMasterBootNs = 123;
  artifactStage.handoff = reserved;
  assert(prodigyHotRetainedArtifactStageMatches(artifactStage, reserved) &&
      prodigyHotRetainedArtifactStageMatches(artifactStage, fenced));
  HotOperation recoveryQuery;
  assert(prodigyMakeHotRetainedArtifactStageRecoveryQuery(
      reserved, 91, 0xabc, 123, recoveryQuery));
  assert(recoveryQuery.protocolVersion == HotOperation::artifactStageVersion && recoveryQuery.query &&
      !recoveryQuery.response && !recoveryQuery.accepted && !recoveryQuery.cancel &&
      recoveryQuery.handoff.sameIdentity(reserved) && recoveryQuery.handoff.receipt.sameValue(reserved.receipt) &&
      recoveryQuery.successorDeploymentPlan.empty() && recoveryQuery.discoveryAttempt == 0 &&
      (recoveryQuery.sourceStreamGenerations == std::array<uint64_t, 3>{}) &&
      recoveryQuery.cancellation.sameValue({}) && recoveryQuery.failure.empty() &&
      prodigyHotRetainedArtifactStageMatches(recoveryQuery, reserved));
  auto recoveryReply = recoveryQuery;
  recoveryReply.response = true;
  assert(prodigyHotRetainedArtifactStageRecoveryReplyMatches(recoveryQuery, recoveryReply));
  auto changedRecovery = recoveryReply;
  changedRecovery.expectedMasterBootNs++;
  assert(!prodigyHotRetainedArtifactStageRecoveryReplyMatches(recoveryQuery, changedRecovery));
  changedRecovery = recoveryReply;
  changedRecovery.handoff.receipt.generation++;
  assert(!prodigyHotRetainedArtifactStageRecoveryReplyMatches(recoveryQuery, changedRecovery));
  artifactStage.successorDeploymentPlan.assign("must-not-cross-v8-wire"_ctv);
  operationCopy = {};
  assert(BitseryEngine::serialize(operationBytes, artifactStage) &&
      BitseryEngine::deserializeSafe(operationBytes, operationCopy) &&
      operationCopy.protocolVersion == HotOperation::artifactStageVersion &&
      operationCopy.successorDeploymentPlan.empty() &&
      prodigyHotRetainedArtifactStageMatches(operationCopy, fenced));
  auto changedStage = operationCopy;
  changedStage.handoff.successorArtifactBytes++;
  assert(!prodigyHotRetainedArtifactStageMatches(changedStage, fenced));
  changedStage = operationCopy;
  changedStage.cancel = true;
  assert(!prodigyHotRetainedArtifactStageMatches(changedStage, fenced));
  auto admitted = fenced;
  String admittedScope;
  assert(prodigyHotRetainedHandoffSetPhase(
      admitted, ProdigyHotRetainedHandoffPhase::sourceStopped, 13) &&
      prodigyComputeHotRetainedHandoffScopeSHA256(admitted, admittedScope));
  for (const auto& member : admitted.members) {
    ProdigyHotRetainedHandoffMemberProof proof;
    proof.sourceContainerUUID = member.sourceContainerUUID;
    proof.sourceDataSHA256 = proof.successorDataSHA256 = digest('7');
    proof.sourceReplaySHA256 = proof.successorReplaySHA256 = digest('8');
    proof.successorDevice = 10; proof.successorInode = 20;
    proof.successorUID = proof.successorGID = 1000;
    assert(prodigyComputeHotRetainedHandoffMemberProofSHA256(admittedScope, proof, proof.proofSHA256));
    admitted.memberProofs.push_back(std::move(proof));
  }
  assert(
      prodigyHotRetainedHandoffSetPhase(
          admitted, ProdigyHotRetainedHandoffPhase::readbacksVerified, 14) &&
      prodigyHotRetainedHandoffSetPhase(
          admitted, ProdigyHotRetainedHandoffPhase::successorAdmitted, 15) &&
      !prodigyHotRetainedArtifactStageMatches(operationCopy, admitted));
  assert(prodigyHotRetainedArtifactStageDurablyComplete(reserved, admitted));
  auto incompleteArtifactStage = fenced;
  assert(prodigyHotRetainedHandoffSetPhase(
      incompleteArtifactStage, ProdigyHotRetainedHandoffPhase::sourceStopped, 13));
  assert(!prodigyHotRetainedArtifactStageDurablyComplete(reserved, incompleteArtifactStage));
  auto changedDurableArtifactStage = admitted;
  changedDurableArtifactStage.successorArtifactBytes++;
  assert(!prodigyHotRetainedArtifactStageDurablyComplete(reserved, changedDurableArtifactStage));
  std::puts("PASS: Hot v4 reservation, v5 cancellation, fenced admission, and v8 artifact scope evidence");

  auto changed = reply;
  changed.expectedAuthorityGeneration++;
  assert(!prodigyHotRetainedDiscoveryReplyMatches(query, changed));
  changed = reply;
  changed.discoveryAttempt++;
  assert(!prodigyHotRetainedDiscoveryReplyMatches(query, changed));
  changed = reply;
  changed.handoff.members[1].sourcePID = 0;
  assert(!prodigyHotRetainedDiscoveryReplyMatches(query, changed));
  changed = reply;
  changed.handoff.members[1].successorFragment = 1;
  assert(!prodigyHotRetainedDiscoveryReplyMatches(query, changed));
  changed = reply;
  changed.sourceStreamGenerations[1] = 0;
  assert(!prodigyHotRetainedDiscoveryReplyMatches(query, changed));
  auto unreserved = reply.handoff;
  assert(!prodigyHotRetainedHandoffSetPhase(unreserved, ProdigyHotRetainedHandoffPhase::prepared, 11));

  auto legacyStatus = query;
  legacyStatus.protocolVersion = ProdigyHotRetainedHandoffOperation::statusVersion;
  changed = {};
  String bytes;
  assert(BitseryEngine::serialize(bytes, legacyStatus) && BitseryEngine::deserializeSafe(bytes, changed));
  assert(changed.protocolVersion == legacyStatus.protocolVersion && !changed.discoveryAttempt &&
      changed.successorDeploymentPlan.empty() && changed.handoff.sameIdentity(legacyStatus.handoff));

  MothershipHotRetainedPreparationRecord record, persisted;
  record.request = request;
  assert(BitseryEngine::serialize(bytes, request) && prodigyComputeSHA256Hex(bytes, record.requestSHA256));
  record.sourceDeploymentPlan = source.normalizedDeploymentPlan;
  record.discovery = reply;
  assert(mothershipHotRetainedPreparationDigest(record, record.discoverySHA256));
  assert(mothershipHotRetainedPreparationRecordValid(record));
  assert(BitseryEngine::serialize(bytes, record) && BitseryEngine::deserializeSafe(bytes, persisted) &&
      mothershipHotRetainedPreparationRecordValid(persisted) && persisted.discoverySHA256 == record.discoverySHA256);
  char scratch[] = "/tmp/prodigy-hot-discovery-XXXXXX";
  const char* directory = ::mkdtemp(scratch);
  assert(directory);
  String registryPath;
  registryPath.assign(directory);
  registryPath.append("/registry"_ctv);
  {
    MothershipClusterRegistry registry(registryPath);
    MothershipHotRetainedPreparationRecord stored;
    bool found = true;
    assert(registry.findHotRetainedPreparation(request.operationUUID, record.requestSHA256, stored, found) && !found);
    assert(registry.persistHotRetainedPreparation(record, stored, found) && !found);
  }
  {
    MothershipClusterRegistry registry(registryPath);
    MothershipHotRetainedPreparationRecord stored;
    bool found = false;
    assert(registry.findHotRetainedPreparation(request.operationUUID, record.requestSHA256, stored, found) &&
        found && stored.discoverySHA256 == record.discoverySHA256);
    auto conflict = record;
    conflict.discovery.handoff.members[0].sourceStartTicks++;
    assert(mothershipHotRetainedPreparationDigest(conflict, conflict.discoverySHA256) &&
        mothershipHotRetainedPreparationRecordValid(conflict));
    assert(!registry.persistHotRetainedPreparation(conflict, stored, found));
    assert(!registry.findHotRetainedPreparation(request.operationUUID, digest('f'), stored, found));
    assert(registry.persistHotRetainedPreparation(record, stored, found) && found);
  }
  assert(std::filesystem::remove_all(directory) > 0);
  persisted.discovery.handoff.members[2].sourceInode++;
  assert(!mothershipHotRetainedPreparationRecordValid(persisted));
  persisted = record;
  persisted.requestSHA256 = digest('f');
  assert(!mothershipHotRetainedPreparationRecordValid(persisted));
  persisted = record;
  persisted.protocolVersion = MothershipHotRetainedPreparationRecord::requestOnlyVersion;
  record = {};
  assert(BitseryEngine::serialize(bytes, persisted) && BitseryEngine::deserializeSafe(bytes, record));
  assert(mothershipHotRetainedPreparationRecordValid(record, true));
  assert(!mothershipHotRetainedPreparationRecordValid(record));
}

static MothershipProductionStatefulReceipt statefulProof(const MothershipProductionPairIntent& intent,
                                                        MothershipProductionPairPhase phase)
{
  MothershipProductionStatefulReceipt proof;
  proof.phase = phase; proof.operationUUID = intent.operationUUID;
  auto copy = intent; String encoded;
  BitseryEngine::serialize(encoded, copy); assert(prodigyComputeSHA256Hex(encoded, proof.intentSHA256));
  proof.observedMasterUUID = 0xb01; proof.observedMasterBootNs = 100; proof.observedAuthorityGeneration = 10;
  const bool preparing = phase == MothershipProductionPairPhase::snapshotVerified;
  const bool postCleanup = phase == MothershipProductionPairPhase::sourceCleanupVerified;
  const bool retained = postCleanup || phase == MothershipProductionPairPhase::statefulAbortedBeforeFence;
  const bool source = preparing || retained || phase == MothershipProductionPairPhase::sourceWriterFenced;
  const bool active = phase == MothershipProductionPairPhase::targetOwnershipActive;
  for (unsigned index = 0; index < 3; ++index) {
    MothershipProductionStatefulMemberReceipt member;
    member.containerUUID = source ? 0x801 + index : 0xc01 + index;
    member.machineUUID = source ? 0x901 + index : 0xa01 + index;
    auto& receipt = member.receipt;
    auto& authority = receipt.authority;
    authority.operationUUID = intent.operationUUID;
    authority.sourceClusterUUID = intent.sourceWorkload.clusterUUID; authority.targetClusterUUID = intent.targetWorkload.clusterUUID;
    authority.localClusterUUID = source ? authority.sourceClusterUUID : authority.targetClusterUUID;
    authority.writeOwnerClusterUUID = active || postCleanup ? authority.targetClusterUUID : authority.sourceClusterUUID;
    authority.datasetUUID = intent.stateful.datasetUUID; authority.snapshotUUID = intent.stateful.snapshotUUID;
    authority.shardGroup = intent.stateful.shardGroup; authority.nShardGroups = intent.stateful.nShardGroups;
    authority.contractSHA256 = intent.stateful.contractSHA256; authority.shardManifestSHA256 = intent.stateful.shardManifestSHA256;
    authority.mode = retained ? StatefulDataAuthorityMode::retainedSource : (preparing ? StatefulDataAuthorityMode::snapshotPreparing :
        (source ? StatefulDataAuthorityMode::fenced : (active ? StatefulDataAuthorityMode::writeOwner : StatefulDataAuthorityMode::catchupOnly)));
    authority.authorityEpoch = retained ? 6 : (preparing ? 1 : (phase == MothershipProductionPairPhase::catchupVerified ? 2 :
        (source ? 3 : (active ? 5 : 4))));
    if (!preparing) authority.snapshotBoundarySHA256 = digest('e');
    if (!preparing && (!source || postCleanup)) authority.requiredAppliedWatermarkSHA256 = phase == MothershipProductionPairPhase::catchupVerified ? digest('e') : digest('f');
    receipt.ready = phase != MothershipProductionPairPhase::catchupVerified; receipt.snapshotReceiptSHA256 = digest('e');
    if (!preparing && phase != MothershipProductionPairPhase::catchupVerified) receipt.appliedWatermarkSHA256 = digest('f');
    if (postCleanup || (source && !preparing && !retained)) receipt.fenceReceiptSHA256 = digest('1');
    if (retained) receipt.cleanupReceiptSHA256 = digest('2');
    proof.members.push_back(member);
    ProdigyStatefulServingAuthorityMember identity;
    identity.containerUUID = member.containerUUID; identity.machineUUID = member.machineUUID;
    identity.shardGroup = intent.stateful.shardGroup; identity.isSource = source; identity.advertiseClient = (preparing || (retained && !postCleanup) || active) && index == 0;
    identity.planSHA256 = digest('3'); proof.cohort.push_back(identity);
  }
  return proof;
}

static StatefulDataAuthorityPreparation preparationRequest()
{
  StatefulDataAuthorityPreparation value = {};
  value.requestUUID = 0xd001; value.clusterUUID = 0x201;
  value.applicationID = 3; value.deploymentID = (uint64_t(3) << 48) | 11;
  value.shardGroup = 2; value.nShardGroups = 3;
  return value;
}

static void testStatefulPreparationEvidence()
{
  const auto request = preparationRequest();
  Vector<ProdigyStatefulServingAuthorityMember> cohort;
  Vector<StatefulDataAuthorityPreparationMember> observations;
  for (uint32_t index = 0; index < 3; ++index) {
    StatefulDataAuthorityPreparationMember observed = {};
    observed.member.containerUUID = 0xe001 + index; observed.member.machineUUID = 0xf001 + index;
    observed.member.shardGroup = request.shardGroup; observed.member.isSource = true;
    observed.member.advertiseClient = index == 0; observed.member.planSHA256 = digest('a');
    observed.preparation = request; observed.preparation.response = true;
    observed.preparation.memberRequestUUID = 0x1001 + index; observed.preparation.supported = true;
    observed.preparation.contractSHA256 = digest('b'); observed.preparation.shardManifestSHA256 = digest('c');
    observed.preparation.datasetUUID = 0x1101; observed.preparation.hasAuthority = true;
    observed.preparation.currentAuthority.operationUUID = 0x1201;
    observed.preparation.currentAuthority.sourceClusterUUID = 0x201;
    observed.preparation.currentAuthority.targetClusterUUID = 0x202;
    observed.preparation.currentAuthority.localClusterUUID = request.clusterUUID;
    observed.preparation.currentAuthority.writeOwnerClusterUUID = request.clusterUUID;
    observed.preparation.currentAuthority.datasetUUID = observed.preparation.datasetUUID;
    observed.preparation.currentAuthority.snapshotUUID = 0x1301;
    observed.preparation.currentAuthority.shardGroup = request.shardGroup;
    observed.preparation.currentAuthority.nShardGroups = request.nShardGroups;
    observed.preparation.currentAuthority.contractSHA256 = observed.preparation.contractSHA256;
    observed.preparation.currentAuthority.shardManifestSHA256 = observed.preparation.shardManifestSHA256;
    observed.preparation.currentAuthority.snapshotBoundarySHA256 = digest('e');
    observed.preparation.currentAuthority.requiredAppliedWatermarkSHA256 = digest('f');
    observed.preparation.currentAuthority.mode = StatefulDataAuthorityMode::writeOwner;
    observed.preparation.currentAuthority.authorityEpoch = 1;
    observed.preparation.mode = StatefulDataAuthorityMode::writeOwner;
    observed.preparation.writeOwnerClusterUUID = request.clusterUUID;
    observed.preparation.hasDurableWatermark = true; observed.preparation.durableWatermark = 9;
    observed.preparation.durableWatermarkSHA256 = digest('d');
    cohort.push_back(observed.member); observations.push_back(observed);
  }
  assert(prodigyStatefulDataAuthorityPreparationMembersAgree(request, cohort, observations));
  auto disagreement = observations; disagreement[1].preparation.durableWatermark++;
  assert(!prodigyStatefulDataAuthorityPreparationMembersAgree(request, cohort, disagreement));
  auto replay = observations; replay[1].preparation.requestUUID++;
  assert(!prodigyStatefulDataAuthorityPreparationMembersAgree(request, cohort, replay));
  auto missing = observations; missing.pop_back();
  assert(!prodigyStatefulDataAuthorityPreparationMembersAgree(request, cohort, missing));
  auto identity = observations; identity[1].member.machineUUID++;
  assert(!prodigyStatefulDataAuthorityPreparationMembersAgree(request, cohort, identity));
  auto unsupported = observations; unsupported[2].preparation.supported = false;
  assert(!prodigyStatefulDataAuthorityPreparationMembersAgree(request, cohort, unsupported));
  auto virgin = observations;
  for (auto& observed : virgin) {
    observed.preparation.hasAuthority = false; observed.preparation.currentAuthority = {};
    observed.preparation.datasetUUID = 0;
  }
  assert(prodigyStatefulDataAuthorityPreparationMembersAgree(request, cohort, virgin));
  auto virginLineage = virgin; virginLineage[1].preparation.datasetUUID = 0x1401;
  assert(!prodigyStatefulDataAuthorityPreparationMembersAgree(request, cohort, virginLineage));
  auto source = statefulIntent();
  MothershipNametagStatefulPreparationRequest operatorRequest = {};
  operatorRequest.operationUUID = source.operationUUID; operatorRequest.routeUUID = source.route.routeUUID;
  operatorRequest.sourceClusterUUID = source.sourceWorkload.clusterUUID;
  operatorRequest.targetClusterUUID = source.targetWorkload.clusterUUID;
  operatorRequest.sourceDeploymentID = source.sourceWorkload.deploymentID;
  operatorRequest.shardGroup = request.shardGroup;
  operatorRequest.targetDeploymentPlan = source.stateful.targetDeploymentPlan;
  assert(operatorRequest.protocolVersion == 3 && mothershipNametagStatefulPreparationRequestValid(operatorRequest));
  String operatorBytes = {}; auto operatorCopy = operatorRequest;
  MothershipNametagStatefulPreparationRequest decodedOperatorRequest = {};
  assert(BitseryEngine::serialize(operatorBytes, operatorCopy) &&
      BitseryEngine::deserializeSafe(operatorBytes, decodedOperatorRequest) &&
      decodedOperatorRequest.shardGroup == request.shardGroup &&
      decodedOperatorRequest.protocolVersion == MothershipNametagStatefulPreparationRequest::version);
  MothershipProductionPairIntent prepared = {};
  assert(mothershipSynthesizeNametagStatefulPreparation(operatorRequest, source.route, source.sourcePermission,
      source.destinationPermission, source.sourceRouteReceipt, source.destinationRouteReceipt, source.sourceWorkload,
      source.targetWorkload, request, cohort, virgin, source.stateful.targetMachineUUIDs, 0x1501, 0x1502, prepared));
  assert(prepared.stateful.datasetUUID == 0x1501 && prepared.stateful.snapshotUUID == 0x1502 &&
      prepared.stateful.previousOperationUUID == 0 && prepared.stateful.snapshotBoundarySHA256.empty() &&
      prepared.stateful.sourceDurableWatermark == 9 && prepared.stateful.shardGroup == request.shardGroup &&
      prepared.stateful.nShardGroups == request.nShardGroups);
  assert(mothershipSynthesizeNametagStatefulPreparation(operatorRequest, source.route, source.sourcePermission,
      source.destinationPermission, source.sourceRouteReceipt, source.destinationRouteReceipt, source.sourceWorkload,
      source.targetWorkload, request, cohort, observations, source.stateful.targetMachineUUIDs, 0, 0x1502, prepared));
  assert(prepared.stateful.datasetUUID == 0x1101 && prepared.stateful.previousOperationUUID == 0x1201 &&
      prepared.stateful.previousAuthorityEpoch == 1 && prepared.stateful.snapshotPreparingEpoch == 2);
  for (uint32_t rejected : {1u, 2u, 4u}) {
    auto wrongCardinality = request;
    wrongCardinality.nShardGroups = rejected;
    wrongCardinality.shardGroup = 0;
    auto wrongRequest = operatorRequest;
    wrongRequest.shardGroup = 0;
    assert(!mothershipSynthesizeNametagStatefulPreparation(wrongRequest, source.route, source.sourcePermission,
        source.destinationPermission, source.sourceRouteReceipt, source.destinationRouteReceipt, source.sourceWorkload,
        source.targetWorkload, wrongCardinality, cohort, observations, source.stateful.targetMachineUUIDs, 0, 0x1502, prepared));
  }
  auto wrongSelectedShard = operatorRequest;
  wrongSelectedShard.shardGroup = request.shardGroup - 1;
  assert(!mothershipSynthesizeNametagStatefulPreparation(wrongSelectedShard, source.route, source.sourcePermission,
      source.destinationPermission, source.sourceRouteReceipt, source.destinationRouteReceipt, source.sourceWorkload,
      source.targetWorkload, request, cohort, observations, source.stateful.targetMachineUUIDs, 0, 0x1502, prepared));
  auto outOfRangeShard = operatorRequest;
  outOfRangeShard.shardGroup = request.nShardGroups;
  assert(mothershipNametagStatefulPreparationRequestValid(outOfRangeShard));
  assert(!mothershipSynthesizeNametagStatefulPreparation(outOfRangeShard, source.route, source.sourcePermission,
      source.destinationPermission, source.sourceRouteReceipt, source.destinationRouteReceipt, source.sourceWorkload,
      source.targetWorkload, request, cohort, observations, source.stateful.targetMachineUUIDs, 0, 0x1502, prepared));
  auto unrepresentableShard = operatorRequest;
  unrepresentableShard.shardGroup = UINT16_MAX + 1u;
  assert(!mothershipNametagStatefulPreparationRequestValid(unrepresentableShard));
}

static void testHistoricalStatefulPairEntry()
{
  using Phase = MothershipProductionPairPhase;
  enum class Authority { absent, exact, conflicting, unavailable };
  const auto intent = statefulIntent();
  char scratch[] = "/tmp/prodigy-stateful-resume-XXXXXX";
  const char *directory = ::mkdtemp(scratch);
  assert(directory);
  String path(directory); path.append("/registry"_ctv);
  { MothershipClusterRegistry initialize(path); }
  String key; key.assignItoh(intent.operationUUID);

  for (bool pendingCatchup : {false, true}) {
    MothershipProductionPairRecord stored;
    assert(mothershipProductionPairBegin(intent, 100, stored));
    assert(mothershipProductionPairAdvance(stored, Phase::targetAdmitted, digest('4'), 101));
    assert(mothershipProductionPairApplyStatefulReceipt(stored, statefulProof(intent, Phase::snapshotVerified), 102));
    stored.hasPendingStatefulCommand = pendingCatchup;
    if (pendingCatchup) stored.pendingStatefulPhase = Phase::catchupVerified;
    String bytes;
    assert(mothershipProductionPairRecordValid(stored) && BitseryEngine::serialize(bytes, stored));
    {
      TidesDB raw(path, TidesDB::Durability::full);
      String failure;
      assert(raw.write("production_pairs"_ctv, key, bytes, &failure));
    }
    StatefulDataAuthorityOperation source, target;
    assert(mothershipProductionPairStatefulCommand(stored, Phase::snapshotVerified, source));
    assert(mothershipProductionPairStatefulCommand(stored, Phase::catchupVerified, target));
    const auto run = [&](bool abort, Authority sourceStatus, Authority targetStatus) {
      MothershipProductionPairRecord admitted;
      String failure;
      {
        MothershipClusterRegistry registry(path);
        assert(registry.loadProductionPair(intent.operationUUID, admitted, &failure));
      }
      unsigned queries = 0, advanceCalls = 0, abortCalls = 0;
      const bool allowed = mothershipResumeHistoricalNametagStatefulPair(admitted,
          [&](const StatefulDataAuthorityOperation& query, bool& accepted, String& reason) {
            const bool atSource = ++queries == 1;
            const auto& owner = atSource ? source : target;
            const auto status = atSource ? sourceStatus : targetStatus;
            assert(query.version == query.historicalScopeQueryVersion && query.query && !query.launchTarget &&
                query.deploymentID == owner.deploymentID && query.pairIntentSHA256 == owner.pairIntentSHA256 &&
                query.authority.localClusterUUID == owner.authority.localClusterUUID &&
                query.authority.operationUUID == owner.authority.operationUUID &&
                query.authority.shardGroup == owner.authority.shardGroup);
            if (status == Authority::unavailable) {
              reason.assign("Brain unavailable"_ctv);
              return false;
            }
            const String observedDigest = status == Authority::conflicting ? digest('9') : owner.pairIntentSHA256;
            accepted = status != Authority::absent && observedDigest == query.pairIntentSHA256;
            return true;
          },
          [&] { if (abort) ++abortCalls; else ++advanceCalls; return true; }, failure);
      const bool bothExact = sourceStatus == Authority::exact && targetStatus == Authority::exact;
      assert(allowed == bothExact && (allowed || !failure.empty()));
      assert(queries == (sourceStatus == Authority::exact ? 2u : 1u));
      assert(advanceCalls == (bothExact && !abort ? 1u : 0u) && abortCalls == (bothExact && abort ? 1u : 0u));
      String unchanged;
      assert(BitseryEngine::serialize(unchanged, admitted) && unchanged == bytes);
      TidesDB raw(path, TidesDB::Durability::full);
      assert(raw.read("production_pairs"_ctv, key, unchanged, &failure) && unchanged == bytes);
    };
    for (bool abort : {false, true}) {
      run(abort, Authority::absent, Authority::absent);
      run(abort, Authority::exact, Authority::absent);
      run(abort, Authority::conflicting, Authority::exact);
      run(abort, Authority::exact, Authority::conflicting);
      run(abort, Authority::unavailable, Authority::exact);
      run(abort, Authority::exact, Authority::unavailable);
      run(abort, Authority::exact, Authority::exact);
    }
  }
  assert(std::filesystem::remove_all(directory) > 0);
}

static void testStatefulPair()
{
  String failure;
  auto request = statefulIntent();
  assert(mothershipProductionPairIntentValid(request, &failure));
  assert(request.route.sourceClusterUUID == request.targetWorkload.clusterUUID &&
      request.route.destinationClusterUUID == request.sourceWorkload.clusterUUID);
  auto forwardTransport = request;
  std::swap(forwardTransport.route.sourceClusterUUID, forwardTransport.route.destinationClusterUUID);
  auto routeSourcePermission = forwardTransport.destinationPermission;
  auto routeDestinationPermission = forwardTransport.sourcePermission;
  routeSourcePermission.localHalf = CousinRouteHalf::source;
  routeSourcePermission.permissionUUID = forwardTransport.route.sourcePermissionUUID;
  routeSourcePermission.localClusterUUID = forwardTransport.route.sourceClusterUUID;
  routeSourcePermission.peerClusterUUID = forwardTransport.route.destinationClusterUUID;
  routeDestinationPermission.localHalf = CousinRouteHalf::destination;
  routeDestinationPermission.permissionUUID = forwardTransport.route.destinationPermissionUUID;
  routeDestinationPermission.localClusterUUID = forwardTransport.route.destinationClusterUUID;
  routeDestinationPermission.peerClusterUUID = forwardTransport.route.sourceClusterUUID;
  forwardTransport.sourcePermission = routeSourcePermission;
  forwardTransport.destinationPermission = routeDestinationPermission;
  forwardTransport.sourceRouteReceipt = receipt(forwardTransport.route, CousinRouteHalf::source);
  forwardTransport.destinationRouteReceipt = receipt(forwardTransport.route, CousinRouteHalf::destination);
  assert(!mothershipProductionPairIntentValid(forwardTransport));

  auto mutateTargetPlan = [](MothershipProductionPairIntent& candidate, DeploymentPlan plan) {
    candidate.stateful.targetDeploymentPlan.clear();
    assert(BitseryEngine::serialize(candidate.stateful.targetDeploymentPlan, plan));
    assert(prodigyComputeSHA256Hex(candidate.stateful.targetDeploymentPlan,
        candidate.targetWorkload.canonicalPlanSHA256));
    candidate.sourcePermission.canonicalPlanSHA256 = candidate.targetWorkload.canonicalPlanSHA256;
    candidate.destinationPermission.peerCanonicalPlanSHA256 = candidate.targetWorkload.canonicalPlanSHA256;
  };
  DeploymentPlan targetPlan;
  assert(BitseryEngine::deserializeSafe(request.stateful.targetDeploymentPlan, targetPlan));
  auto noWhitehole = request; auto noWhiteholePlan = targetPlan; noWhiteholePlan.whiteholes.clear();
  mutateTargetPlan(noWhitehole, noWhiteholePlan);
  assert(!mothershipProductionPairIntentValid(noWhitehole));
  auto duplicateWhitehole = request; auto duplicateWhiteholePlan = targetPlan;
  duplicateWhiteholePlan.whiteholes.push_back(duplicateWhiteholePlan.whiteholes.front());
  mutateTargetPlan(duplicateWhitehole, duplicateWhiteholePlan);
  assert(!mothershipProductionPairIntentValid(duplicateWhitehole));
  auto ipv4Whitehole = request; auto ipv4WhiteholePlan = targetPlan;
  ipv4WhiteholePlan.whiteholes.front().family = ExternalAddressFamily::ipv4;
  mutateTargetPlan(ipv4Whitehole, ipv4WhiteholePlan);
  assert(!mothershipProductionPairIntentValid(ipv4Whitehole));
  auto wrongSlot = request; wrongSlot.route.slots = {};
  for (uint16_t slot = 0; slot < nStatefulServiceGroupSlots; ++slot)
    if (statefulServiceGroupOwnerForSlot(slot, uint16_t(wrongSlot.stateful.nShardGroups)) != wrongSlot.stateful.shardGroup) {
      wrongSlot.route.slots.insert(slot); break;
    }
  wrongSlot.sourcePermission.slots = wrongSlot.destinationPermission.slots = wrongSlot.route.slots;
  wrongSlot.sourceRouteReceipt = receipt(wrongSlot.route, CousinRouteHalf::source);
  wrongSlot.destinationRouteReceipt = receipt(wrongSlot.route, CousinRouteHalf::destination);
  assert(!mothershipProductionPairIntentValid(wrongSlot));
  for (uint16_t retained : {2, 5, 10}) {
    auto forbidden = request;
    forbidden.sourceWorkload.applicationID = forbidden.targetWorkload.applicationID = retained;
    forbidden.sourceWorkload.deploymentID = (uint64_t(retained) << 48) | 11;
    forbidden.targetWorkload.deploymentID = (uint64_t(retained) << 48) | 12;
    assert(!mothershipProductionPairIntentValid(forbidden));
  }
  auto physical = request; physical.selectorAddress = "192.0.2.1"_ctv;
  assert(!mothershipProductionPairIntentValid(physical));
  auto foreignShard = request; foreignShard.stateful.shardGroup = 4;
  assert(!mothershipProductionPairIntentValid(foreignShard));
  auto predictedTarget = request; predictedTarget.stateful.cohort[0].isSource = false;
  assert(!mothershipProductionPairIntentValid(predictedTarget));
  MothershipProductionPairRecord record;
  assert(mothershipProductionPairBegin(request, 100, record));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::targetAdmitted, digest('4'), 101));
  assert(!mothershipProductionPairMarkTransitApplied(record, digest('5'), 102));
  assert(!mothershipProductionPairApplyStatefulReceipt(record,
      statefulProof(request, MothershipProductionPairPhase::targetOwnershipActive), 102));
  const MothershipProductionPairPhase phases[] = {
    MothershipProductionPairPhase::snapshotVerified, MothershipProductionPairPhase::catchupVerified,
    MothershipProductionPairPhase::sourceWriterFenced, MothershipProductionPairPhase::fencedCatchupVerified,
    MothershipProductionPairPhase::targetOwnershipActive};
  for (unsigned index = 0; index < 5; ++index) {
    StatefulDataAuthorityOperation command;
    assert(mothershipProductionPairStatefulCommand(record, phases[index], command));
    assert(command.authority.shardGroup == request.stateful.shardGroup &&
        command.authority.nShardGroups == request.stateful.nShardGroups &&
        command.authority.operationUUID == request.operationUUID);
    if (index == 0) assert(command.authority.snapshotBoundarySHA256.empty());
    if (index == 2) assert(command.authority.requiredAppliedWatermarkSHA256.empty());
    if (index >= 3) assert(command.authority.requiredAppliedWatermarkSHA256 == digest('f'));
    record.hasPendingStatefulCommand = true; record.pendingStatefulPhase = phases[index];
    assert(mothershipProductionPairRecordValid(record));
    const auto proof = statefulProof(request, phases[index]);
    if (index == 1) {
      assert(!proof.members[0].receipt.ready && prodigyStatefulDataAuthorityReceiptStaged(proof.members[0].receipt));
      auto ambiguous = proof.members[0].receipt; ambiguous.appliedWatermarkSHA256 = digest('f');
      assert(!prodigyStatefulDataAuthorityReceiptValid(ambiguous));
    }
    auto wrong = proof; wrong.members[0].receipt.authority.authorityEpoch = 1;
    if (index != 0) assert(!mothershipProductionPairApplyStatefulReceipt(record, wrong, 102 + index));
    wrong = proof; wrong.members[0].receipt.authority.shardGroup = 4;
    assert(!mothershipProductionPairApplyStatefulReceipt(record, wrong, 102 + index));
    wrong = proof; ++wrong.members[0].receipt.authority.nShardGroups;
    assert(!mothershipProductionPairApplyStatefulReceipt(record, wrong, 102 + index));
    wrong = proof; wrong.members[0].receipt.authority.operationUUID++;
    assert(!mothershipProductionPairApplyStatefulReceipt(record, wrong, 102 + index));
    assert(mothershipProductionPairApplyStatefulReceipt(record, proof, 102 + index, &failure));
    assert(mothershipProductionPairApplyStatefulReceipt(record, proof, 102 + index));
    String encoded; auto copy = record;
    BitseryEngine::serialize(encoded, copy);
    MothershipProductionPairRecord restored;
    assert(BitseryEngine::deserializeSafe(encoded, restored) && mothershipProductionPairRecordValid(restored));
    record = restored; // Coordinator cold/master recovery preserves each exact gate.
    if (index != 0) assert(!mothershipProductionPairApplyStatefulReceipt(record, statefulProof(request, phases[index - 1]), 110));
  }
  assert(!mothershipProductionPairMarkTransitApplied(record, digest('5'), 111));

  for (uint32_t selected = 0; selected < 3; ++selected) {
    auto cardinality = statefulIntent();
    cardinality.stateful.shardGroup = selected; cardinality.stateful.nShardGroups = 3;
    cardinality.route.slots = {};
    for (uint16_t slot = 0; slot < nStatefulServiceGroupSlots; ++slot)
      if (statefulServiceGroupOwnerForSlot(slot, 3) == selected) { cardinality.route.slots.insert(slot); break; }
    cardinality.sourcePermission.slots = cardinality.route.slots;
    cardinality.destinationPermission.slots = cardinality.route.slots;
    cardinality.sourceRouteReceipt = receipt(cardinality.route, CousinRouteHalf::source);
    cardinality.destinationRouteReceipt = receipt(cardinality.route, CousinRouteHalf::destination);
    for (auto& member : cardinality.stateful.cohort) member.shardGroup = selected;
    assert(mothershipProductionPairIntentValid(cardinality));
    MothershipProductionPairRecord cardinalityRecord;
    assert(mothershipProductionPairBegin(cardinality, 100, cardinalityRecord));
    assert(mothershipProductionPairAdvance(cardinalityRecord, MothershipProductionPairPhase::targetAdmitted, digest('4'), 101));
    StatefulDataAuthorityOperation snapshotCommand;
    assert(mothershipProductionPairStatefulCommand(cardinalityRecord,
        MothershipProductionPairPhase::snapshotVerified, snapshotCommand));
    cardinalityRecord.hasPendingStatefulCommand = true;
    cardinalityRecord.pendingStatefulPhase = MothershipProductionPairPhase::snapshotVerified;
    assert(mothershipProductionPairApplyStatefulReceipt(cardinalityRecord,
        statefulProof(cardinality, MothershipProductionPairPhase::snapshotVerified), 102));
    StatefulDataAuthorityOperation cardinalityCommand;
    assert(mothershipProductionPairStatefulCommand(cardinalityRecord,
        MothershipProductionPairPhase::catchupVerified, cardinalityCommand));
    assert(cardinalityCommand.authority.shardGroup == selected && cardinalityCommand.authority.nShardGroups == 3);
  }
  auto missingCardinality = request; missingCardinality.stateful.nShardGroups = 0;
  assert(!mothershipProductionPairIntentValid(missingCardinality));
  for (uint32_t rejected : {1u, 2u, 4u}) {
    auto wrongCardinality = request;
    wrongCardinality.stateful.nShardGroups = rejected;
    wrongCardinality.stateful.shardGroup = 0;
    wrongCardinality.route.slots = {};
    for (uint16_t slot = 0; slot < nStatefulServiceGroupSlots; ++slot)
      if (statefulServiceGroupOwnerForSlot(slot, uint16_t(rejected)) == 0) { wrongCardinality.route.slots.insert(slot); break; }
    wrongCardinality.sourcePermission.slots = wrongCardinality.route.slots;
    wrongCardinality.destinationPermission.slots = wrongCardinality.route.slots;
    wrongCardinality.sourcePermission.authorizedService = MeshServices::constrainPrefixToGroup(
        wrongCardinality.sourcePermission.peerCousinServicePrefix, 0);
    wrongCardinality.destinationPermission.authorizedService = MeshServices::constrainPrefixToGroup(
        wrongCardinality.destinationPermission.peerCousinServicePrefix, 0);
    wrongCardinality.sourceRouteReceipt = receipt(wrongCardinality.route, CousinRouteHalf::source);
    wrongCardinality.destinationRouteReceipt = receipt(wrongCardinality.route, CousinRouteHalf::destination);
    for (auto& member : wrongCardinality.stateful.cohort) member.shardGroup = 0;
    assert(!mothershipProductionPairIntentValid(wrongCardinality));
    MothershipNametagStatefulPreparationRecord persisted = {};
    persisted.requestSHA256 = digest('c'); persisted.intent = wrongCardinality;
    assert(!mothershipNametagStatefulPreparationRecordValid(persisted));
    String encoded; auto copy = persisted;
    MothershipNametagStatefulPreparationRecord resumed = {};
    assert(BitseryEngine::serialize(encoded, copy));
    assert(BitseryEngine::deserializeSafe(encoded, resumed));
    assert(!mothershipNametagStatefulPreparationRecordValid(resumed));
  }
  auto outOfRangeCardinality = request; outOfRangeCardinality.stateful.nShardGroups = request.stateful.shardGroup;
  assert(!mothershipProductionPairIntentValid(outOfRangeCardinality));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::targetSelected, digest('5'), 111));
  assert(!mothershipProductionPairAdvance(record, MothershipProductionPairPhase::sourceRetired, digest('6'), 112));
  StatefulDataAuthorityOperation cleanupCommand;
  assert(mothershipProductionPairStatefulCommand(record, MothershipProductionPairPhase::sourceCleanupVerified, cleanupCommand));
  assert(cleanupCommand.authority.mode == StatefulDataAuthorityMode::retainedSource &&
      cleanupCommand.authority.writeOwnerClusterUUID == request.targetWorkload.clusterUUID &&
      cleanupCommand.authority.requiredAppliedWatermarkSHA256 == digest('f'));
  auto sourceCleanup = statefulProof(request, MothershipProductionPairPhase::sourceCleanupVerified);
  auto wrongCleanup = sourceCleanup; wrongCleanup.members[0].receipt.fenceReceiptSHA256 = digest('8');
  assert(!mothershipProductionPairApplyStatefulReceipt(record, wrongCleanup, 112));
  assert(mothershipProductionPairApplyStatefulReceipt(record, sourceCleanup, 112));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::sourceRetired, digest('6'), 113));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::cleanupComplete, digest('7'), 114));
  assert(!mothershipProductionPairAbortStatefulBeforeFence(record, digest('6'), 112, false));
  MothershipProductionPairRecord aborted;
  assert(mothershipProductionPairBegin(request, 100, aborted));
  assert(mothershipProductionPairAdvance(aborted, MothershipProductionPairPhase::targetAdmitted, digest('4'), 101));
  assert(mothershipProductionPairApplyStatefulReceipt(aborted, statefulProof(request, phases[0]), 102));
  assert(mothershipProductionPairAbortStatefulBeforeFence(aborted, digest('6'), 103, false));
  assert(!mothershipProductionPairAbortStatefulBeforeFence(aborted, digest('7'), 104, true));
  auto cleanup = statefulProof(request, MothershipProductionPairPhase::statefulAbortedBeforeFence);
  assert(!mothershipProductionPairObserveStatefulAbort(aborted, cleanup, 104));
  auto targetCompensation = digest('8');
  assert(mothershipProductionPairObserveStatefulTargetCompensation(aborted, targetCompensation, 104));
  assert(mothershipProductionPairObserveStatefulTargetCompensation(aborted, targetCompensation, 104));
  assert(!mothershipProductionPairObserveStatefulTargetCompensation(aborted, digest('9'), 104));
  assert(mothershipProductionPairObserveStatefulAbort(aborted, cleanup, 105));
  assert(mothershipProductionPairAbortStatefulBeforeFence(aborted, digest('7'), 106, true, &failure, &cleanup, &targetCompensation));
  assert(mothershipProductionPairAbortStatefulBeforeFence(aborted, digest('7'), 106, true, &failure, &cleanup, &targetCompensation));
  auto conflictingCleanup = cleanup; conflictingCleanup.members[0].receipt.cleanupReceiptSHA256 = digest('a');
  assert(!mothershipProductionPairAbortStatefulBeforeFence(aborted, digest('7'), 106, true, &failure, &conflictingCleanup, &targetCompensation));
  auto conflictingTarget = digest('a');
  assert(!mothershipProductionPairAbortStatefulBeforeFence(aborted, digest('7'), 106, true, &failure, &cleanup, &conflictingTarget));
  assert(mothershipProductionPairRecordValid(aborted));
  assert(!aborted.statefulAbortTargetAdmissionIssued); // no catchup command was authorized
  MothershipProductionPairRecord pendingTarget;
  assert(mothershipProductionPairBegin(request, 100, pendingTarget));
  assert(mothershipProductionPairAdvance(pendingTarget, MothershipProductionPairPhase::targetAdmitted, digest('4'), 101));
  assert(mothershipProductionPairApplyStatefulReceipt(pendingTarget, statefulProof(request, phases[0]), 102));
  pendingTarget.hasPendingStatefulCommand = true; pendingTarget.pendingStatefulPhase = phases[1];
  assert(mothershipProductionPairRecordValid(pendingTarget));
  assert(mothershipProductionPairAbortStatefulBeforeFence(pendingTarget, digest('6'), 103, false));
  assert(pendingTarget.statefulAbortTargetAdmissionIssued);
  // A partition/partial target keeps abort pending and the source writer live;
  // neither source cleanup nor a terminal record can precede its exact fence.
  assert(!mothershipProductionPairObserveStatefulAbort(pendingTarget, cleanup, 104));
  assert(!mothershipProductionPairAbortStatefulBeforeFence(pendingTarget, digest('7'), 104, true, nullptr, &cleanup, &targetCompensation));
  String abortBytes; BitseryEngine::serialize(abortBytes, pendingTarget);
  MothershipProductionPairRecord recoveredAbort;
  assert(BitseryEngine::deserializeSafe(abortBytes, recoveredAbort) && mothershipProductionPairRecordValid(recoveredAbort));
  assert(recoveredAbort.statefulAbortTargetAdmissionIssued && !recoveredAbort.hasStatefulAbortReceipt);
  assert(mothershipProductionPairObserveStatefulTargetCompensation(recoveredAbort, targetCompensation, 105));
  assert(mothershipProductionPairObserveStatefulAbort(recoveredAbort, cleanup, 106));
  assert(mothershipProductionPairAbortStatefulBeforeFence(recoveredAbort, digest('7'), 107, true, nullptr, &cleanup, &targetCompensation));
  auto fenceInFlight = pendingTarget;
  fenceInFlight.phase = MothershipProductionPairPhase::catchupVerified;
  fenceInFlight.statefulAbortTargetAdmissionIssued = false;
  fenceInFlight.cleanupReceiptSHA256.clear();
  fenceInFlight.statefulReceipts.push_back(statefulProof(request, phases[1]));
  fenceInFlight.hasPendingStatefulCommand = true; fenceInFlight.pendingStatefulPhase = phases[2];
  assert(mothershipProductionPairRecordValid(fenceInFlight));
  assert(!mothershipProductionPairAbortStatefulBeforeFence(fenceInFlight, digest('6'), 110, false));
  auto prior = statefulProof(request, phases[0]).members[0].receipt.authority;
  auto fenced = statefulProof(request, phases[2]).members[0].receipt.authority;
  auto retained = cleanup.members[0].receipt.authority;
  assert(prodigyStatefulDataAuthorityCanAdvance(prior, fenced));
  assert(prodigyStatefulDataAuthorityCanAdvance(prior, retained));
  assert(!prodigyStatefulDataAuthorityCanAdvance(fenced, retained));
  auto postCleanup = sourceCleanup.members[0].receipt.authority;
  assert(prodigyStatefulDataAuthorityCanAdvance(fenced, postCleanup));
  StatefulTopology sourceTopology; sourceTopology.servingMode = StatefulTopologyServingMode::applicationDataAuthority;
  sourceTopology.dataAuthority = postCleanup;
  assert(!prodigyStatefulTopologyServesClients(sourceTopology));
  auto cardinalityMutation = fenced;
  ++cardinalityMutation.nShardGroups;
  assert(!prodigyStatefulDataAuthorityCanAdvance(prior, cardinalityMutation));
  auto target = statefulProof(request, phases[4]).members[0].receipt.authority;
  auto reverse = prior;
  reverse.operationUUID++; reverse.previousOperationUUID = target.operationUUID; reverse.previousAuthorityEpoch = target.authorityEpoch;
  reverse.authorityEpoch = 7; reverse.sourceClusterUUID = target.targetClusterUUID; reverse.targetClusterUUID = target.sourceClusterUUID;
  reverse.localClusterUUID = reverse.writeOwnerClusterUUID = reverse.sourceClusterUUID;
  reverse.snapshotUUID++;
  assert(prodigyStatefulDataAuthorityCanAdvance(target, reverse));
  auto reverseTarget = reverse;
  reverseTarget.localClusterUUID = reverseTarget.targetClusterUUID; reverseTarget.mode = StatefulDataAuthorityMode::catchupOnly;
  reverseTarget.snapshotBoundarySHA256 = reverseTarget.requiredAppliedWatermarkSHA256 = digest('e'); reverseTarget.authorityEpoch = 8;
  assert(prodigyStatefulDataAuthorityCanAdvance(fenced, reverseTarget));
  assert(prodigyStatefulDataAuthorityCanAdvance(postCleanup, reverseTarget));
  reverseTarget.previousOperationUUID++;
  assert(!prodigyStatefulDataAuthorityCanAdvance(fenced, reverseTarget));
}

int main()
{
  hotRetainedDiscovery();
  testStatefulPreparationEvidence();
  testHistoricalStatefulPairEntry();
  testStatefulPair();
  constexpr uint128_t allMastersCluster = 0xA11;
  auto hotObservation = allMastersReport(allMastersCluster, 301, MeshRegistry::Hot::applicationID, 3,
      DeploymentIdentityStoreKind::kv);
  assert(mothershipNametagAllMastersDeploymentObserved(hotObservation, allMastersCluster, 301,
      MeshRegistry::Hot::applicationID, 3, DeploymentIdentityStoreKind::kv));
  auto preSeedHotObservation = hotObservation;
  for (auto& member : preSeedHotObservation.statefulRuntimeCohort) {
    member.writable = member.clientServing = false;
    member.seededFromClusterUUID = member.seededFromContainerUUID = 0;
    member.seedCatchupSHA256 = {}; member.catchupWatermarkSHA256 = {};
  }
  assert(mothershipNametagAllMastersDeploymentReadyForSeedSelection(preSeedHotObservation, allMastersCluster, 301,
      MeshRegistry::Hot::applicationID, 3, DeploymentIdentityStoreKind::kv));
  assert(!mothershipNametagAllMastersDeploymentObserved(preSeedHotObservation, allMastersCluster, 301,
      MeshRegistry::Hot::applicationID, 3, DeploymentIdentityStoreKind::kv));
  hotObservation.statefulRuntimeCohort.pop_back();
  assert(!mothershipNametagAllMastersDeploymentObserved(hotObservation, allMastersCluster, 301,
      MeshRegistry::Hot::applicationID, 3, DeploymentIdentityStoreKind::kv));
  auto truthObservation = allMastersReport(allMastersCluster, 302, MeshRegistry::Truth::applicationID, 1,
      DeploymentIdentityStoreKind::truth);
  // Three normal replicas with one selected client-serving writer. No remote
  // seed receipt exists or is required for Truth's EWR-only placement.
  truthObservation.statefulRuntimeCohortConverged = false;
  for (auto& member : truthObservation.statefulRuntimeCohort) {
    const uint128_t container = member.containerUUID, machine = member.machineUUID;
    member = {};
    member.storeKind = DeploymentIdentityStoreKind::truth; member.shardGroup = 0;
    member.clusterUUID = allMastersCluster; member.containerUUID = member.replicaUUID = container;
    member.machineUUID = machine;
  }
  auto& truthMember = truthObservation.statefulRuntimeCohort[1];
  truthMember.clientServing = true;
  for (uint32_t remote = 0; remote < 3; ++remote) {
    DeploymentIdentityApp6TruthMeshReceipt mesh = {};
    mesh.localClusterUUID = allMastersCluster; mesh.remoteClusterUUID = 0xB11 + remote;
    mesh.truthWriterContainerUUID = truthMember.containerUUID; mesh.sessionUUID = 0xD00 + remote;
    mesh.commandGeneration = remote + 1; mesh.reconnectGeneration = remote + 1;
    mesh.lastSuccessfulRequestWatermarkSHA256 = digest('d'); mesh.reverseCarrierUUID = 0xE00 + remote; mesh.healthy = true;
    truthObservation.app6TruthMeshReceipts.push_back(mesh);
  }
  MothershipNametagAllMastersSite allMastersSite = {};
  allMastersSite.clusterUUID = allMastersCluster; allMastersSite.truthDeploymentID = 302;
  assert(mothershipNametagTruthWriterObserved(truthObservation, allMastersSite));
  assert(mothershipNametagTruthWriterContainerObserved(truthObservation, allMastersSite) == truthMember.containerUUID);
  auto invalidTruth = truthObservation;
  invalidTruth.statefulRuntimeCohort[0].clientServing = true;
  assert(!mothershipNametagTruthWriterObserved(invalidTruth, allMastersSite));
  invalidTruth = truthObservation; invalidTruth.statefulRuntimeCohort[1].clientServing = false;
  assert(!mothershipNametagTruthWriterObserved(invalidTruth, allMastersSite));
  invalidTruth = truthObservation; invalidTruth.statefulRuntimeCohort[2].allMasters = true;
  assert(!mothershipNametagTruthWriterObserved(invalidTruth, allMastersSite));
  invalidTruth = truthObservation; invalidTruth.statefulRuntimeCohort[2].machineUUID = invalidTruth.statefulRuntimeCohort[0].machineUUID;
  assert(!mothershipNametagTruthWriterObserved(invalidTruth, allMastersSite));
  invalidTruth = truthObservation; invalidTruth.statefulRuntimeCohort[2].containerUUID = invalidTruth.statefulRuntimeCohort[2].replicaUUID = invalidTruth.statefulRuntimeCohort[0].containerUUID;
  assert(!mothershipNametagTruthWriterObserved(invalidTruth, allMastersSite));
  invalidTruth = truthObservation; invalidTruth.statefulRuntimeCohort[2].clusterUUID += 1;
  assert(!mothershipNametagTruthWriterObserved(invalidTruth, allMastersSite));
  invalidTruth = truthObservation; invalidTruth.nHealthy = 2;
  assert(!mothershipNametagTruthWriterObserved(invalidTruth, allMastersSite));
  invalidTruth = truthObservation;
  invalidTruth.nTarget = invalidTruth.nDeployed = invalidTruth.nHealthy = 1;
  invalidTruth.statefulRuntimeCohort.resize(1); invalidTruth.statefulRuntimeCohort.front().clientServing = true;
  assert(!mothershipNametagTruthWriterObserved(invalidTruth, allMastersSite));
  allMastersSite.app6DeploymentID = 303;
  auto app6Observation = allMastersReport(allMastersCluster, 303, MeshRegistry::Nametag::applicationID, 1,
      DeploymentIdentityStoreKind::graph);
  app6Observation.isStateful = false; app6Observation.statefulRuntimeCohort.clear();
  app6Observation.app6TruthMeshReceipts.push_back(truthObservation.app6TruthMeshReceipts.front());
  app6Observation.app6TruthMeshReceipts.front().localClusterUUID = allMastersCluster;
  app6Observation.app6TruthMeshReceipts.front().remoteClusterUUID = allMastersCluster;
  app6Observation.app6TruthMeshReceipts.front().truthWriterContainerUUID = truthMember.containerUUID;
  assert(mothershipNametagApp6TruthMeshObserved(app6Observation, allMastersSite, allMastersCluster, truthMember.containerUUID));
  app6Observation.app6TruthMeshReceipts.front().healthy = false;
  assert(!mothershipNametagApp6TruthMeshObserved(app6Observation, allMastersSite, allMastersCluster, truthMember.containerUUID));

  MothershipNametagAllMastersIntent allMastersIntent = {};
  allMastersIntent.operationUUID = 0xA110;
  for (uint32_t site = 0; site < 3; ++site) {
    auto& topologySite = allMastersIntent.sites.emplace_back();
    topologySite.clusterUUID = allMastersCluster + site;
    topologySite.pulseDeploymentID = 100 + site * 10; topologySite.hotDeploymentID = 101 + site * 10;
    topologySite.coldDeploymentID = 102 + site * 10; topologySite.radarDeploymentID = 103 + site * 10;
    topologySite.app6DeploymentID = 104 + site * 10;
    if (site == 0) topologySite.truthDeploymentID = 105;
  }
  for (uint32_t left = 0; left < 3; ++left) for (uint32_t right = left + 1; right < 3; ++right) {
    for (uint32_t path = 0; path < 3; ++path) for (uint32_t direction = 0; direction < 2; ++direction) {
      const uint32_t local = direction == 0 ? left : right;
      const uint32_t peer = direction == 0 ? right : left;
      auto& authority = allMastersIntent.directGatewayAuthorities.emplace_back();
      authority.pairUUID = 0xC000 + left * 3 + right;
      authority.pairOperationUUID = 0xD000 + left * 3 + right;
      authority.localClusterUUID = allMastersIntent.sites[local].clusterUUID;
      authority.peerClusterUUID = allMastersIntent.sites[peer].clusterUUID;
      // Host slot N is reused for both remote site pairs.  The path slot is
      // pair-scoped, while gatewaySlot binds this authority to the durable
      // local host identity.
      authority.localMachineUUID = 0xE000 + local * 10 + path;
      authority.peerMachineUUID = 0xE000 + peer * 10 + path;
      authority.tunnelSlot = uint8_t(path);
      authority.gatewaySlot = uint8_t(path);
    }
  }
  assert(allMastersIntent.directGatewayAuthorities.size() == 18);
  assert(mothershipNametagAllMastersIntentValid(allMastersIntent));
  auto cutRouteIntent = allMastersIntent;
  cutRouteIntent.protocolVersion = MothershipNametagAllMastersIntent::seedRouteVersion;
  cutRouteIntent.sourceBaselineOperationUUID = 0x1234;
  for (uint8_t site = 1; site <= 2; ++site) for (uint16_t application : {uint16_t(2), uint16_t(3), uint16_t(4), uint16_t(5)})
    for (uint32_t group = 0; group < ((application == 3 || application == 4) ? 3u : 1u); ++group) {
      MothershipNametagSeedRouteReference reference = {};
      reference.site = site; reference.applicationID = application; reference.shardGroup = group;
      reference.routeUUID = 0x1000 + cutRouteIntent.seedRoutes.size();
      cutRouteIntent.seedRoutes.push_back(reference);
    }
  assert(mothershipNametagAllMastersIntentValid(cutRouteIntent));
  String routeIntentBytes; assert(BitseryEngine::serialize(routeIntentBytes, cutRouteIntent));
  MothershipNametagAllMastersIntent routeIntentDecoded = {};
  assert(BitseryEngine::deserializeSafe(routeIntentBytes, routeIntentDecoded));
  assert(mothershipNametagAllMastersIntentValid(routeIntentDecoded));
  auto invalidRoutes = cutRouteIntent; invalidRoutes.seedRoutes.pop_back();
  assert(!mothershipNametagAllMastersIntentValid(invalidRoutes));
  invalidRoutes = cutRouteIntent; invalidRoutes.seedRoutes[1].routeUUID = invalidRoutes.seedRoutes[0].routeUUID;
  assert(!mothershipNametagAllMastersIntentValid(invalidRoutes));
  invalidRoutes = cutRouteIntent; invalidRoutes.seedRoutes[1].site = invalidRoutes.seedRoutes[0].site;
  invalidRoutes.seedRoutes[1].applicationID = invalidRoutes.seedRoutes[0].applicationID;
  invalidRoutes.seedRoutes[1].shardGroup = invalidRoutes.seedRoutes[0].shardGroup;
  assert(!mothershipNametagAllMastersIntentValid(invalidRoutes));
  MothershipProdigyCluster siteIdentity = {};
  siteIdentity.clusterUUID = allMastersCluster;
  siteIdentity.name.assign("nametag-ewr-unique-run"_ctv);
  siteIdentity.deploymentMode = MothershipClusterDeploymentMode::remote;
  siteIdentity.provider = MothershipClusterProvider::vultr;
  siteIdentity.providerScope.assign("ewr"_ctv);
  assert(mothershipNametagAllMastersSiteIdentityMatches(0, allMastersCluster, siteIdentity));
  assert(!mothershipNametagAllMastersSiteIdentityMatches(0, allMastersCluster + 1, siteIdentity));
  assert(!mothershipNametagAllMastersSiteIdentityMatches(0, 0, siteIdentity));
  assert(!mothershipNametagAllMastersSiteIdentityMatches(1, allMastersCluster, siteIdentity));
  siteIdentity.name.assign("ord"_ctv); // A cosmetic label cannot change the site.
  assert(!mothershipNametagAllMastersSiteIdentityMatches(1, allMastersCluster, siteIdentity));
  siteIdentity.providerScope.assign("ord"_ctv);
  assert(mothershipNametagAllMastersSiteIdentityMatches(1, allMastersCluster, siteIdentity));
  siteIdentity.deploymentMode = MothershipClusterDeploymentMode::test;
  assert(!mothershipNametagAllMastersSiteIdentityMatches(1, allMastersCluster, siteIdentity));
  siteIdentity.deploymentMode = MothershipClusterDeploymentMode::local;
  assert(!mothershipNametagAllMastersSiteIdentityMatches(1, allMastersCluster, siteIdentity));
  assert(!mothershipNametagAllMastersSiteIdentityMatches(2, allMastersCluster, siteIdentity));
  siteIdentity.name.assign("g6-20261017-lan-r41"_ctv);
  siteIdentity.provider = MothershipClusterProvider::unknown;
  assert(!mothershipNametagAllMastersSiteIdentityMatches(2, allMastersCluster, siteIdentity));
  siteIdentity.providerScope.clear();
  assert(mothershipNametagAllMastersSiteIdentityMatches(2, allMastersCluster, siteIdentity));
  assert(!mothershipNametagAllMastersSiteIdentityMatches(3, allMastersCluster, siteIdentity));
  siteIdentity.deploymentMode = MothershipClusterDeploymentMode::remote;
  assert(!mothershipNametagAllMastersSiteIdentityMatches(2, allMastersCluster, siteIdentity));
  ClusterStatusReport truthStatus = {};
  auto& truthApplication = truthStatus.applicationReports.emplace_back();
  truthApplication.applicationID = MeshRegistry::Truth::applicationID;
  truthApplication.deploymentReports.emplace_back();
  assert(mothershipNametagAllMastersTruthDeploymentCardinalityObserved(truthStatus, true));
  assert(!mothershipNametagAllMastersTruthDeploymentCardinalityObserved(truthStatus, false));
  truthApplication.deploymentReports.emplace_back();
  assert(!mothershipNametagAllMastersTruthDeploymentCardinalityObserved(truthStatus, true));
  auto missingGatewayDirection = allMastersIntent;
  missingGatewayDirection.directGatewayAuthorities.pop_back();
  assert(!mothershipNametagAllMastersIntentValid(missingGatewayDirection));
  // The same EWR slot-zero host appears in both EWR peer pairs, exactly once
  // in each pair direction; that is the intended two-authority reuse.
  assert(allMastersIntent.directGatewayAuthorities[0].localMachineUUID ==
      allMastersIntent.directGatewayAuthorities[6].localMachineUUID);
  auto overusedGatewayMachine = allMastersIntent;
  overusedGatewayMachine.directGatewayAuthorities[8].localMachineUUID =
      overusedGatewayMachine.directGatewayAuthorities[6].localMachineUUID;
  overusedGatewayMachine.directGatewayAuthorities[9].peerMachineUUID =
      overusedGatewayMachine.directGatewayAuthorities[7].peerMachineUUID;
  overusedGatewayMachine.directGatewayAuthorities[8].gatewaySlot = 0;
  overusedGatewayMachine.directGatewayAuthorities[9].gatewaySlot = 0;
  assert(!mothershipNametagAllMastersIntentValid(overusedGatewayMachine));
  auto duplicateGatewaySlot = allMastersIntent;
  duplicateGatewaySlot.directGatewayAuthorities[2].tunnelSlot = 0;
  duplicateGatewaySlot.directGatewayAuthorities[3].tunnelSlot = 0;
  assert(!mothershipNametagAllMastersIntentValid(duplicateGatewaySlot));
  auto mismatchedReverseGatewaySlot = allMastersIntent;
  mismatchedReverseGatewaySlot.directGatewayAuthorities[1].tunnelSlot = 1;
  assert(!mothershipNametagAllMastersIntentValid(mismatchedReverseGatewaySlot));
  auto duplicateDeployment = allMastersIntent;
  duplicateDeployment.sites[1].radarDeploymentID = duplicateDeployment.sites[1].pulseDeploymentID;
  assert(!mothershipNametagAllMastersIntentValid(duplicateDeployment));

  Vector<DeploymentIdentityReport> allPulse, allHot, allCold, allRadar;
  for (uint32_t site = 0; site < 3; ++site) {
    const auto& topologySite = allMastersIntent.sites[site];
    allPulse.push_back(allMastersReport(topologySite.clusterUUID, topologySite.pulseDeploymentID,
        MeshRegistry::Pulse::applicationID, 1, DeploymentIdentityStoreKind::graph));
    allHot.push_back(allMastersReport(topologySite.clusterUUID, topologySite.hotDeploymentID,
        MeshRegistry::Hot::applicationID, 3, DeploymentIdentityStoreKind::kv));
    allCold.push_back(allMastersReport(topologySite.clusterUUID, topologySite.coldDeploymentID,
        MeshRegistry::Cold::applicationID, 3, DeploymentIdentityStoreKind::kv));
    allRadar.push_back(allMastersReport(topologySite.clusterUUID, topologySite.radarDeploymentID,
        MeshRegistry::Radar::applicationID, 1, DeploymentIdentityStoreKind::graph));
  }
  MothershipNametagAllMastersRecord allMastersRecord = {};
  allMastersRecord.requestSHA256 = digest('f'); allMastersRecord.intent = allMastersIntent;
  assert(mothershipNametagAllMastersSeedPlacementsSynthesize(allMastersIntent, allPulse, allHot, allCold,
      allRadar, allMastersRecord.seedPlacements));
  assert(allMastersRecord.seedPlacements.size() == 48 && mothershipNametagAllMastersRecordValid(allMastersRecord));
  uint32_t ewrSourceGroups = 0;
  uint128_t sourceByStoreGroup[4][3] = {};
  for (const auto& row : allMastersRecord.seedPlacements) {
    const uint32_t store = row.applicationID == MeshRegistry::Pulse::applicationID ? 0 :
        (row.applicationID == MeshRegistry::Hot::applicationID ? 1 :
         (row.applicationID == MeshRegistry::Cold::applicationID ? 2 : 3));
    uint128_t& source = sourceByStoreGroup[store][row.shardGroup];
    if (source == 0) { source = row.sourceContainerUUID; ++ewrSourceGroups; }
    else assert(source == row.sourceContainerUUID);
    assert(row.site == 1 || row.site == 2);
    assert(row.targetClusterUUID != row.sourceClusterUUID && row.targetContainerUUID != row.sourceContainerUUID);
    assert(row.sourceClusterUUID == allMastersIntent.sites[0].clusterUUID);
    assert(row.fixtureSHA256 == digest('a'));
    assert(row.expectedCatchupWatermarkSHA256 == digest('c'));
    assert(row.sourceContentWatermarkSHA256 == digest('d'));
    assert(row.sourceCatchupWatermarkSHA256 == digest('e'));
  }
  assert(ewrSourceGroups == 8);
  auto receiptPulse = allPulse, receiptHot = allHot, receiptCold = allCold, receiptRadar = allRadar;
  for (const auto& row : allMastersRecord.seedPlacements) {
    Vector<DeploymentIdentityReport> *reports = row.applicationID == MeshRegistry::Pulse::applicationID ? &receiptPulse :
        (row.applicationID == MeshRegistry::Hot::applicationID ? &receiptHot :
         (row.applicationID == MeshRegistry::Cold::applicationID ? &receiptCold : &receiptRadar));
    bool found = false;
    for (auto& member : (*reports)[row.site].statefulRuntimeCohort) {
      if (member.containerUUID != row.targetContainerUUID || member.shardGroup != row.shardGroup) continue;
      member.seededFromClusterUUID = row.sourceClusterUUID;
      member.seededFromContainerUUID = row.sourceContainerUUID;
      member.seedCatchupSHA256 = row.fixtureSHA256;
      member.catchupWatermarkSHA256 = row.expectedCatchupWatermarkSHA256;
      member.sourceContentWatermarkSHA256 = row.sourceContentWatermarkSHA256;
      member.sourceCatchupWatermarkSHA256 = row.sourceCatchupWatermarkSHA256;
      found = true;
      break;
    }
    assert(found);
  }
  assert(mothershipNametagAllMastersSeedPlacementsObserved(allMastersRecord.seedPlacements,
      receiptPulse, receiptHot, receiptCold, receiptRadar, allMastersIntent.sourceGroupCount()));
  auto mismatchedRemoteBoundary = receiptCold;
  mismatchedRemoteBoundary[2].statefulRuntimeCohort.front().sourceContentWatermarkSHA256 = digest('z');
  assert(!mothershipNametagAllMastersSeedPlacementsObserved(allMastersRecord.seedPlacements,
      receiptPulse, receiptHot, mismatchedRemoteBoundary, receiptRadar, allMastersIntent.sourceGroupCount()));
  auto staleEwr = receiptPulse;
  staleEwr[0].statefulRuntimeCohort.front().sourceCatchupWatermarkSHA256 = digest('z');
  assert(!mothershipNametagAllMastersSeedPlacementsObserved(allMastersRecord.seedPlacements,
      staleEwr, receiptHot, receiptCold, receiptRadar, allMastersIntent.sourceGroupCount()));
  receiptHot[1].statefulRuntimeCohort.front().seedCatchupSHA256 = digest('z');
  assert(!mothershipNametagAllMastersSeedPlacementsObserved(allMastersRecord.seedPlacements,
      receiptPulse, receiptHot, receiptCold, receiptRadar, allMastersIntent.sourceGroupCount()));
  auto splitSource = allMastersRecord;
  splitSource.seedPlacements[1].sourceContainerUUID++;
  assert(!mothershipNametagAllMastersRecordValid(splitSource));
  auto unboundReceipt = allMastersRecord;
  unboundReceipt.seedPlacements[0].sourceContentWatermarkSHA256 = digest('z');
  assert(!mothershipNametagAllMastersRecordValid(unboundReceipt));
  auto selfSeed = allMastersRecord;
  selfSeed.seedPlacements[0].targetContainerUUID = selfSeed.seedPlacements[0].sourceContainerUUID;
  assert(!mothershipNametagAllMastersRecordValid(selfSeed));
  auto remotelyDelivering = allMastersRecord;
  remotelyDelivering.seedPlacements.front().deliveryApplied = true;
  remotelyDelivering.phase = MothershipNametagAllMastersRecord::Phase::remoteSeeding;
  assert(mothershipNametagAllMastersRecordValid(remotelyDelivering));
  auto remoteComplete = remotelyDelivering;
  for (auto& row : remoteComplete.seedPlacements) row.deliveryApplied = row.catchupObserved = true;
  remoteComplete.phase = MothershipNametagAllMastersRecord::Phase::remoteSeeded;
  assert(mothershipNametagAllMastersRecordValid(remoteComplete));
  auto prematureComplete = allMastersRecord;
  prematureComplete.phase = MothershipNametagAllMastersRecord::Phase::remoteSeeded;
  assert(!mothershipNametagAllMastersRecordValid(prematureComplete));
  String allMastersBytes = {}; auto allMastersCopy = allMastersRecord;
  MothershipNametagAllMastersRecord decodedAllMasters = {};
  assert(BitseryEngine::serialize(allMastersBytes, allMastersCopy) &&
      BitseryEngine::deserializeSafe(allMastersBytes, decodedAllMasters) &&
      mothershipNametagAllMastersRecordValid(decodedAllMasters));
  auto unsupportedLegacyRecord = allMastersRecord;
  unsupportedLegacyRecord.protocolVersion = 2;
  String legacyBytes = {}; assert(BitseryEngine::serialize(legacyBytes, unsupportedLegacyRecord));
  MothershipNametagAllMastersRecord decodedLegacyRecord = {};
  assert(BitseryEngine::deserializeSafe(legacyBytes, decodedLegacyRecord) &&
      !mothershipNametagAllMastersRecordValid(decodedLegacyRecord));
  String failure = {};
  MothershipProductionPairIntent request = intent();
  assert(request.protocolVersion == 6);
  assert(mothershipProductionPairIngressAddressValid("192.0.2.13"_ctv));
  assert(!mothershipProductionPairIngressAddressValid("0.0.0.0"_ctv));
  assert(!mothershipProductionPairIngressAddressValid("127.0.0.1"_ctv));
  assert(!mothershipProductionPairIngressAddressValid("169.254.1.1"_ctv));
  assert(!mothershipProductionPairIngressAddressValid("224.0.0.1"_ctv));
  assert(request.selectorMachineUUID != request.sourceWorkload.endpointMachineUUID);
  assert(mothershipProductionPairIntentValid(request, &failure));

  MothershipProductionPairRecord record = {};
  assert(mothershipProductionPairBegin(request, 1000, record, &failure));
  assert(mothershipProductionPairRecordValid(record, &failure));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::targetAdmitted, digest('1'), 1001, &failure));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::targetAdmitted, digest('1'), 1001, &failure));
  assert(!mothershipProductionPairAdvance(record, MothershipProductionPairPhase::targetAdmitted, digest('2'), 1001, &failure));
  assert(mothershipProductionPairMarkTransitApplied(record, digest('2'), 1002, &failure));
  assert(mothershipProductionPairMarkTransitApplied(record, digest('2'), 1002, &failure));
  assert(!mothershipProductionPairMarkTransitApplied(record, digest('z'), 1002, &failure));
  assert(!mothershipProductionPairAdvance(record, MothershipProductionPairPhase::targetSelected, digest('3'), 1003, &failure));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::sourceIngressWitnessed, digest('3'), 1003, &failure));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::targetSelected, digest('4'), 1004, &failure));
  assert(!mothershipProductionPairAdvance(record, MothershipProductionPairPhase::sourceDrained, digest('5'), 1005, &failure));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::targetIngressWitnessed, digest('5'), 1005, &failure));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::sourceDrained, digest('6'), 1006, &failure));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::sourceRetired, digest('7'), 1007, &failure));
  assert(mothershipProductionPairAdvance(record, MothershipProductionPairPhase::cleanupComplete, digest('8'), 1008, &failure));
  assert(mothershipProductionPairRecordValid(record, &failure));

  MothershipProductionPairIntent changed = request;
  changed.destinationPermission.artifactSHA256 = digest('z');
  assert(!mothershipProductionPairIntentValid(changed, &failure) || !mothershipProductionPairIntentExactMatches(request, changed));
  changed = request; changed.destinationPermission.localDeploymentID++;
  assert(!mothershipProductionPairIntentExactMatches(request, changed));
  changed = request; changed.sourceRouteReceipt.localRuntimeRevision++;
  assert(!mothershipProductionPairIntentExactMatches(request, changed));
  changed = request; changed.selectorMachineUUID++;
  assert(mothershipProductionPairIntentValid(changed, &failure));
  assert(!mothershipProductionPairIntentExactMatches(request, changed));
  changed = request; changed.ingressWitnessMachineUUID = request.selectorMachineUUID;
  assert(!mothershipProductionPairIntentValid(changed, &failure));
  changed = request; changed.selectorCloudID = "provider-machine-reassigned"_ctv;
  assert(mothershipProductionPairIntentValid(changed, &failure));
  assert(!mothershipProductionPairIntentExactMatches(request, changed));
  changed = request; changed.selectorExecutorKind = MothershipPhysicalFaultExecutorKind::localVM;
  assert(!mothershipProductionPairIntentValid(changed, &failure));
  changed = request; changed.protocolVersion = 4;
  assert(!mothershipProductionPairIntentValid(changed, &failure));
  changed = request;
  changed.sourceWorkload.endpointIPv4 = "2001:db8:1::11"_ctv;
  changed.targetWorkload.endpointIPv4 = "2001:db8:2::12"_ctv;
  assert(mothershipProductionPairIntentValid(changed, &failure));
  String ipv6Encoded = {}; auto ipv6RoundTripSource = changed;
  BitseryEngine::serialize(ipv6Encoded, ipv6RoundTripSource);
  MothershipProductionPairIntent ipv6RoundTrip = {};
  assert(BitseryEngine::deserializeSafe(ipv6Encoded, ipv6RoundTrip));
  assert(mothershipProductionPairIntentValid(ipv6RoundTrip, &failure));
  assert(ipv6RoundTrip.sourceWorkload.endpointIPv4 == changed.sourceWorkload.endpointIPv4 &&
         ipv6RoundTrip.targetWorkload.endpointIPv4 == changed.targetWorkload.endpointIPv4);
  changed.sourceWorkload.endpointIPv4 = "not-an-address"_ctv;
  assert(!mothershipProductionPairIntentValid(changed, &failure));

  String encoded = {}; auto roundTripSource = request;
  BitseryEngine::serialize(encoded, roundTripSource);
  MothershipProductionPairIntent roundTrip = {};
  assert(BitseryEngine::deserializeSafe(encoded, roundTrip));
  assert(mothershipProductionPairIntentExactMatches(request, roundTrip));

  MothershipProductionPairRecord skipped = {};
  assert(mothershipProductionPairBegin(request, 1000, skipped, &failure));
  assert(mothershipProductionPairRecordMatchesIntent(skipped, request));
  assert(!mothershipProductionPairAdvance(skipped, MothershipProductionPairPhase::sourceDrained, digest('7'), 1001, &failure));

  MothershipProductionPairRecord aborted = {};
  assert(mothershipProductionPairBegin(request, 1000, aborted, &failure));
  assert(mothershipProductionPairAdvance(aborted, MothershipProductionPairPhase::targetAdmitted,
                                         digest('a'), 1001, &failure));
  assert(mothershipProductionPairAbortBeforeTransit(aborted, digest('b'), 1002, &failure));
  assert(aborted.phase == MothershipProductionPairPhase::abortedBeforeTransit);
  assert(mothershipProductionPairRecordValid(aborted, &failure));
  assert(mothershipProductionPairAbortBeforeTransit(aborted, digest('b'), 1002, &failure));
  assert(!mothershipProductionPairAbortBeforeTransit(aborted, digest('c'), 1002, &failure));
  assert(!mothershipProductionPairAdvance(aborted, MothershipProductionPairPhase::targetSelected,
                                          digest('c'), 1003, &failure));
  assert(mothershipProductionPairAbortBeforeTransit(skipped, digest('b'), 1002, &failure));
  assert(skipped.phase == MothershipProductionPairPhase::abortedBeforeTransit);
  assert(skipped.targetAdmissionReceiptSHA256.empty());
  assert(mothershipProductionPairRecordValid(skipped, &failure));
  assert(mothershipProductionPairAbortBeforeTransit(skipped, digest('b'), 1002, &failure));
  assert(!mothershipProductionPairAbortBeforeTransit(skipped, digest('c'), 1002, &failure));
  MothershipProductionPairRecord afterTransit = {};
  assert(mothershipProductionPairBegin(request, 1000, afterTransit, &failure));
  assert(mothershipProductionPairAdvance(afterTransit, MothershipProductionPairPhase::targetAdmitted,
                                         digest('a'), 1001, &failure));
  assert(mothershipProductionPairMarkTransitApplied(afterTransit, digest('b'), 1002, &failure));
  assert(!mothershipProductionPairAbortBeforeTransit(afterTransit, digest('c'), 1003, &failure));
  assert(!mothershipProductionPairAbortBeforeCutover(afterTransit, digest('c'), 1003, &failure));
  // The durable pending state is the coordinator write-ahead record.  A crash
  // after it survives provider removal and lets the same abort resume without
  // requiring a now-deleted live selector to be queried again.
  assert(mothershipProductionPairPrepareAbortBeforeCutover(afterTransit, digest('c'), 1003, &failure));
  assert(afterTransit.phase == MothershipProductionPairPhase::abortBeforeCutoverPending);
  assert(mothershipProductionPairRecordValid(afterTransit, &failure));
  assert(mothershipProductionPairPrepareAbortBeforeCutover(afterTransit, digest('c'), 1003, &failure));
  assert(!mothershipProductionPairPrepareAbortBeforeCutover(afterTransit, digest('d'), 1003, &failure));
  assert(!mothershipProductionPairAdvance(afterTransit, MothershipProductionPairPhase::targetSelected,
                                          digest('d'), 1004, &failure));
  assert(mothershipProductionPairAbortBeforeCutover(afterTransit, digest('d'), 1004, &failure));
  assert(afterTransit.phase == MothershipProductionPairPhase::abortedBeforeCutover);
  assert(mothershipProductionPairRecordValid(afterTransit, &failure));
  assert(mothershipProductionPairAbortBeforeCutover(afterTransit, digest('d'), 1004, &failure));
  assert(!mothershipProductionPairAbortBeforeCutover(afterTransit, digest('e'), 1004, &failure));
  std::puts("PASS: production paired-migration state validation, abort write-ahead, and idempotency");
  return 0;
}
