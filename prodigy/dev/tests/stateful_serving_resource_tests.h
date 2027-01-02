#pragma once

#include <sys/un.h>
#include <prodigy/dev/tests/management_endpoint_fixture.h>
#include <prodigy/dev/tests/machine_inventory_fixture.h>
#include <prodigy/dev/tests/test_scratch.h>

// Container half of the in-place vertical round trip: the resourceDelta
// request Neuron forwards after it resizes the container, and the container's
// adopted answer back to Neuron on the same topic.
class ResourceDeltaRoundTripDispatch final : public NeuronHubDispatch, public ResizeAdopter {
public:
  NeuronHub *hub = nullptr;
  uint32_t deltas = 0;
  uint16_t cores = 0;
  uint32_t memoryMB = 0;
  uint32_t storageMB = 0;
  void beginShutdown(void) override {}
  void resourceDelta(const ProdigyWire::ResourceDelta& request) override
  {
    ++deltas; cores = request.nLogicalCores; memoryMB = request.memoryMB; storageMB = request.storageMB;
    (void)hub->adoptResourceDelta(request.deltaID, request.nLogicalCores, request.cpuMillis, request.memoryMB, request.storageMB);
  }
};

static bool deliverResourceDeltaToContainerHub(uint16_t cores, uint32_t memoryMB, uint32_t storageMB,
    bool isDownscale, uint32_t graceSeconds, bool& acknowledged, uint32_t& appliedMemoryMB,
    int lowCPU = -1, int *appliedHighCPU = nullptr, uint16_t *appliedCores = nullptr)
{
  acknowledged = false;
  appliedMemoryMB = 0;
  std::string pathTemplate = prodigyTestScratchTemplate("prodigy-resource-delta-XXXXXX");
  char *path = pathTemplate.data();
  if (::mkdtemp(path) == nullptr) return false;
  String socketPath = {};
  socketPath.assign(path);
  socketPath.append("/hub.sock"_ctv);
  sockaddr_un address = {};
  address.sun_family = AF_UNIX;
  std::strncpy(address.sun_path, socketPath.c_str(), sizeof(address.sun_path) - 1);
  const int listener = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  bool delivered = listener >= 0 &&
      ::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0 &&
      ::listen(listener, 1) == 0;
  const char *previous = ::getenv("PRODIGY_NEURON_LISTENER_FD");
  const std::string saved = previous ? previous : "";
  if (delivered)
  {
    String listenerText = {};
    listenerText.assignItoa(listener);
    ::setenv("PRODIGY_NEURON_LISTENER_FD", listenerText.c_str(), 1);
    RingDispatcher dispatcher(false);
    RingDispatcher *savedDispatcher = RingDispatcher::dispatcher;
    RingDispatcher::dispatcher = &dispatcher;
    {
      ResourceDeltaRoundTripDispatch dispatch = {};
      NeuronHub container(&dispatch);
      dispatch.hub = &container;
      (void)container.registerResizeAdopter(&dispatch);
      container.parameters.nLogicalCores = 1;
      container.parameters.lowCPU = lowCPU;
      container.parameters.highCPU = lowCPU;
      container.parameters.memoryMB = 1;
      container.parameters.storageMB = storageMB;
      // Exactly the frame Neuron forwards after its in-place resize.
      String payload = {}, frame = {};
      ProdigyWire::ResourceDelta request = {};
      request.deltaID = 1;
      request.nLogicalCores = cores;
      request.cpuMillis = uint32_t(cores) * 1000;
      request.memoryMB = memoryMB;
      request.storageMB = storageMB;
      // A dedicated grant states its CPU range; a shared one has none.
      request.cpuMode = lowCPU >= 0 ? ProdigyWire::ResourceDeltaCPUMode::dedicated : ProdigyWire::ResourceDeltaCPUMode::shared;
      if (lowCPU >= 0)
      {
        request.lowCPU = uint16_t(lowCPU);
        request.highCPU = uint16_t(lowCPU + cores - 1);
      }
      request.isDownscale = isDownscale;
      request.graceSeconds = graceSeconds;
      delivered = ProdigyWire::serializeResourceDelta(payload, request) &&
          ProdigyWire::constructPackedFrame(frame, ContainerTopic::resourceDelta, payload);
      if (delivered) container.neuronHandler(reinterpret_cast<Message *>(frame.data()));
      delivered &= dispatch.deltas == 1 && dispatch.memoryMB == memoryMB && dispatch.cores == cores &&
          dispatch.storageMB == storageMB && container.neuron.wBuffer.size() >= Message::headerBytes;
      if (delivered)
      {
        Message *ack = reinterpret_cast<Message *>(container.neuron.wBuffer.data());
        ProdigyWire::ResourceDelta answer = {};
        acknowledged = ContainerTopic(ack->topic) == ContainerTopic::resourceDelta &&
            ack->size == container.neuron.wBuffer.size() &&
            ProdigyWire::deserializeResourceDelta(ack->args, uint64_t(ack->terminal() - ack->args), answer) &&
            answer.phase == ProdigyWire::ResourceDeltaPhase::adopted && answer.deltaID == 1;
        appliedMemoryMB = container.parameters.memoryMB;
        if (appliedHighCPU) *appliedHighCPU = container.parameters.highCPU;
        if (appliedCores) *appliedCores = container.parameters.nLogicalCores;
      }
      container.neuron.wBuffer.clear();
    }
    RingDispatcher::dispatcher = savedDispatcher;
  }
  if (previous) ::setenv("PRODIGY_NEURON_LISTENER_FD", saved.c_str(), 1);
  else ::unsetenv("PRODIGY_NEURON_LISTENER_FD");
  if (listener >= 0) ::close(listener);
  ::unlink(socketPath.c_str());
  ::rmdir(path);
  return delivered;
}

// The Neuron's version-2 reply to a resize adoption request.
static bool sendResizeAdoptionReply(StreamingTestBrain& brain, Machine& machine, uint128_t uuid, uint16_t cores,
                                    uint32_t memoryMB, uint32_t storageMB, bool granted, uint64_t deltaID,
                                    ProdigyResizeOutcome outcome, const String& reason,
                                    ProdigyWire::ResourceDeltaReasonCode code = ProdigyWire::ResourceDeltaReasonCode::unspecified)
{
  // Exactly the frame the Neuron constructs (replyContainerResize).
  String reply = {};
  Message::construct(reply, NeuronTopic::adjustContainerResources,
                     ProdigyIngressValidation::containerResourceObservationResizeAdoptionVersion, uuid, cores, memoryMB,
                     storageMB, uint8_t(granted), deltaID, uint8_t(outcome), uint8_t(code), reason);
  Message *message = reinterpret_cast<Message *>(reply.data());
  const bool valid = ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal());
  if (valid) brain.neuronHandler(&machine.neuron, message);
  return valid;
}

// A resize request leaves the master only once its deltaID is durable, and
// a recorded answer is observed only once it is durable and acknowledged.
static void durableResizeRequests(StreamingTestBrain& brain)
{
  while ((!brain.pendingResizeGrants.empty() || !brain.deferredResizeObservations.empty()) &&
         !brain.pendingRuntimePersistence.empty())
    brain.finishRuntimePersistence(true);
  brain.applyDeferredResizeObservations();
}

static auto servingResourceReplySender(TestSuite& suite, StreamingTestBrain& brain, Machine *machines)
{
  // This is Neuron's authenticated resource receipt, not an inventory
  // substitute.  Its resource fields are the base config values on the wire.
  return [&suite, &brain, machines](uint32_t machineIndex, uint128_t uuid, uint16_t cores,
                               uint32_t memoryMB, uint32_t storageMB, bool success,
                               uint8_t observationVersion = 1) -> void {
    // A Neuron on this bundle answers the resize adoption request it was
    // sent: adopted (an undeclared member's own step) or failed. With no
    // resize outstanding, the reply is the version-1 observation.
    if (const ProdigyResizeAdoptionRecord *record = brain.resizeAdoptionRecordView(uuid);
        observationVersion == 1 && record != nullptr && record->outstanding())
    {
      sendResizeAdoptionReply(brain, machines[machineIndex], uuid, cores, memoryMB, storageMB, success, record->deltaID,
                              success ? ProdigyResizeOutcome::adopted : ProdigyResizeOutcome::failed, String());
      return;
    }
    String reply = {};
    const uint32_t header = Message::appendHeader(reply, NeuronTopic::adjustContainerResources);
    Message::append(reply, observationVersion);
    Message::append(reply, uuid);
    Message::append(reply, cores);
    Message::append(reply, memoryMB);
    Message::append(reply, storageMB);
    Message::append(reply, success);
    Message::finish(reply, header);
    Message *message = reinterpret_cast<Message *>(reply.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(
                     message->topic, message->args, message->terminal()) == (observationVersion == 1),
                 observationVersion == 1 ? "serving_resource_reply_validator_accepts_v1"
                                         : "serving_resource_reply_validator_rejects_unknown_version");
    brain.neuronHandler(&machines[machineIndex].neuron, message);
  };
}

// What a Brain holds that last heard from this master at this point.
struct FollowedAuthority
{
  ProdigyMasterAuthorityRuntimeState runtime;
  Vector<BrainReplicatedContainerRuntimeState> serving;
};

static FollowedAuthority followedAuthority(StreamingTestBrain& brain)
{
  return {brain.masterAuthorityRuntimeState, brain.statefulServingRuntimeStates.get()};
}

// Whether that Brain takes this master's current revision.
static bool followerTakesCurrentRevision(StreamingTestBrain& brain, const FollowedAuthority& held, bool elected = true)
{
  using Cluster = CredentialRetirementCluster;
  const auto credentials = [] {
    Cluster cluster({Cluster::A, Cluster::B, Cluster::C});
    return cluster.brain.masterAuthorityRuntimeState;
  }();
  // The fixture's master has no transport credentials and is in the first term.
  auto inElectedTerm = [&](const ProdigyMasterAuthorityRuntimeState& state) {
    auto value = state;
    value.generation += credentials.generation + (uint64_t(1) << prodigyMasterAuthorityTermShift);
    value.transportCredentialAuthorityRoot = credentials.transportCredentialAuthorityRoot;
    value.transportCredentialEnrollments = credentials.transportCredentialEnrollments;
    return value;
  };
  TestBrain follower;
  follower.brainConfig = brain.brainConfig;
  follower.brainConfig.clusterUUID = Cluster::clusterUUID;
  follower.masterAuthorityRuntimeState = inElectedTerm(held.runtime);
  follower.statefulServingRuntimeStates = held.serving;
  follower.hasCompletedInitialMasterElection = elected;
  follower.nBrains = 3;
  ProdigyMasterAuthorityStateTransition next = {};
  next.version = 5;
  next.runtimeState = inElectedTerm(brain.masterAuthorityRuntimeState);
  next.servingRuntimeStates = brain.statefulServingRuntimeStates.get();
  next.brainConfig = follower.brainConfig;
  Brain::PreparedMasterAuthorityTransition prepared = {};
  return follower.prepareReplicatedMasterAuthorityTransition(next, prepared);
}

// What a retired member stored stays on its machine, and charged, until the
// machine says that it is gone.
static void machineHoldsNoStatefulCopy(StreamingTestBrain& brain, Machine& machine)
{
  brain.askStatefulCopies(&machine, {}, Time::now<TimeResolution::ms>());
  ProdigyStatefulCopyList list = {};
  list.machineUUID = machine.uuid;
  list.complete = true;
  brain.receiveStatefulCopies(&machine, std::move(list));
  while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
}

static void testSequentialMemberRelocations(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                            Machine *machines, bool secondGivenUp)
{
  const auto id = deployment.plan.config.deploymentID();
  const uint128_t first = 0x7a512000, second = first + 3;
  Machine& host = machines[0];
  Machine& spare = machines[3];
  deployment.state = DeploymentState::running;
  deployment.recomputeStatefulBaseTargetFromShardGroups();
  deployment.nDeployedBase = deployment.nHealthyBase = 6;
  // These six healthy members bypass the normal health transition. Publish
  // their services before the first replacement subscribes to seed donors.
  for (auto *member : deployment.containers) member->reconcileMeshAgainstState(false);
  brain.deploymentPlans.insert_or_assign(id, deployment.plan);
  brain.finishRuntimePersistence(true);
  auto target = deployment.plan.config;
  target.memoryMB = 768;
  Vector<ProdigyMemberRelocationReservation> pending = {{second, spare.uuid}};
  auto advance = [&] { deployment.resumeStatefulTopologyRetirement(); };
  auto frames = [&](unsigned i, NeuronTopic topic) { return countQueuedNeuronFrames(machines[i].neuron, topic); };
  auto charged = [&](int originals, int copies = 0) {
    return brain.refreshStatefulServingMachineCapacity({&host, &spare}) &&
           host.memoryMB_available == 1152 - originals * 512 && host.storageReserved.dataMB == (originals + copies) * 1024 &&
           spare.memoryMB_available == 16'384 - 2 * 768 && spare.storageReserved.dataMB == 2 * 1024 &&
           spare.storageReserved.artifactMB == 2 * int64_t(target.filesystemMB);
  };
  // 1024 MiB spans eight of nine devices. A fresh 1152 MiB grant
  // would span nine, but the retained grant would still span eight.
  auto savedPools = machines[1].storageReserved;
  auto wider = target;
  wider.storageMB = 1152;
  machines[1].storageReserved.mounts.clear();
  for (unsigned i = 0; i < 9; ++i) machines[1].storageReserved.mounts.push_back({4096, 0, 4096});
  machines[1].storageReserved.adjustData(1024, 2);
  suite.expect(!brain.prepareMemberRelocations(&deployment, brain.containers.at(first), &spare, wider, pending) &&
               !brain.memberRelocation(id) && !spare.storageReserved.dataMB,
               "sequential_move_declines_unsealed_retained_width_before_reservation");
  machines[1].storageReserved = std::move(savedPools);
  // The sealed records of every operation share one Brain peer frame.
  const uint64_t frameShare = std::exchange(brain.brainPeerServingRecordBytesMaximum, 1);
  suite.expect(!brain.prepareMemberRelocations(&deployment, brain.containers.at(first), &spare, target, pending) &&
               !brain.memberRelocation(id) && brain.statefulServingRuntimeStates.empty() && !spare.storageReserved.dataMB,
               "sequential_move_declines_records_over_peer_frame_before_reservation");
  brain.brainPeerServingRecordBytesMaximum = frameShare;
  if (!suite.require(brain.prepareMemberRelocations(&deployment, brain.containers.at(first), &spare, target, pending) &&
                     charged(2), "sequential_move_reserves_both_shards_without_releasing_originals")) return;
  const auto initial = *brain.memberRelocation(id);
  auto invalid = initial;
  invalid.pendingRelocations.front().machineUUID = machines[1].uuid;
  suite.expect(!prodigyValidateStatefulServingAuthority(invalid, brain.statefulServingRuntimeStates, initial.revision),
               "sequential_move_rejects_destination_occupied_by_queued_shard");
  auto states = brain.statefulServingRuntimeStates.get();
  invalid = initial;
  for (auto& state : states)
    if (state.plan.uuid == second)
    {
      state.plan.config = target;
      for (auto& member : invalid.members)
        if (member.containerUUID == second)
          suite.expect(prodigyStatefulServingRuntimeDigest(state, member.planSHA256), "sequential_move_changed_grant_digest");
    }
  suite.expect(!prodigyValidateStatefulServingAuthority(invalid, states, initial.revision),
               "sequential_move_rejects_speculative_queued_upsize");
  brain.finishRuntimePersistence(true);
  advance();
  durableResizeRequests(brain);
  auto reply = servingResourceReplySender(suite, brain, machines);
  if (!suite.require(!frames(0, NeuronTopic::adjustContainerResources) && frames(1, NeuronTopic::adjustContainerResources) == 2 &&
                     frames(2, NeuronTopic::adjustContainerResources) == 2 && !frames(3, NeuronTopic::spinContainer),
                     "sequential_move_only_four_local_targets_before_first_spin")) return;
  reply(0, second, 1, 768, 1024, true);
  suite.expect(brain.containers.at(second)->runtime_memoryMB == 512, "sequential_move_queued_source_rejects_resize_reply");
  for (unsigned i : {1u, 2u})
    for (auto source : {first, second}) reply(i, source + i, 1, 768, 1024, true);
  durableResizeRequests(brain);

  FollowedAuthority cutOver;
  for (unsigned step = 0; step < 2; ++step)
  {
    const auto uuid = step ? second : first;
    const auto *move = brain.memberRelocation(id);
    if (!suite.require(move && move->relocationSourceUUID == uuid && move->relocationMachineUUID == spare.uuid &&
        move->phase == StatefulWorkerTopologyUpgradePhase::relocatingMember && move->pendingRelocations.size() == 1 - step &&
        (!step || (move->operationID > initial.operationID && move->replacementContainerUUID != initial.replacementContainerUUID &&
                   move->operationID == move->revision && brain.containers.contains(initial.replacementContainerUUID))) &&
        std::all_of(move->members.begin(), move->members.end(), [](const auto& m) { return m.isSource && m.advertiseClient; }),
        "sequential_move_preserves_serving_roster_and_rotates_operation")) return;
    if (step && secondGivenUp)
    {
      suite.expect(followerTakesCurrentRevision(brain, cutOver), "follower_that_missed_a_receipt_takes_the_next_queued_move");
      spare.state = MachineState::decommissioning;
      for (int i = 0; i < 4; ++i)
      {
        advance();
        while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
      }
      suite.expect(!brain.memberRelocation(id) && brain.containers.contains(second), "sequential_move_gives_up_its_second_step");
      suite.expect(followerTakesCurrentRevision(brain, cutOver), "follower_that_missed_a_queued_move_takes_its_end");
      return;
    }
    const auto operation = move->operationID;
    const auto replacement = move->replacementContainerUUID;
    ProdigyPersistentMasterAuthorityPackage package, restored;
    brain.capturePersistentMasterAuthorityPackage(package);
    String bytes;
    BitseryEngine::serialize(bytes, package);
    if (!suite.require(BitseryEngine::deserializeSafe(bytes, restored) &&
        restored.runtimeState.statefulServingAuthorities.front() == *move &&
        prodigyValidateStatefulServingAuthorities(restored.runtimeState.statefulServingAuthorities,
            restored.servingRuntimeStates, restored.runtimeState.generation), "sequential_move_recoverable_bound_step")) return;
    spare.neuron.wBuffer.clear();
    advance();
    if (!suite.require(deployment.containers.size() == 7 && brain.containers.contains(replacement) &&
                       !frames(3, NeuronTopic::spinContainer) && charged(2 - step), "sequential_move_one_indexed_slot")) return;
    const auto app = deployment.plan.config.applicationID;
    const bool cold = app == TestMesh::ShardedB::applicationID;
    const auto client = MeshServices::constrainPrefixToGroup(cold ? TestMesh::ShardedB::clients : TestMesh::ShardedA::clients, step);
    const auto seed = MeshServices::constrainPrefixToGroup(cold ? TestMesh::ShardedB::seeding : TestMesh::ShardedA::seeding, step);
    auto *staged = brain.containers.at(replacement);
    suite.expect((cold || app == TestMesh::ShardedA::applicationID) &&
                     restored.runtimeState.statefulServingAuthorities.front().applicationID == app &&
                     staged->applicationID == app && staged->deploymentID == id && staged->shardGroup == step &&
                     staged->subscriptions.contains(seed) && brain.containers.contains(uuid) &&
                     staged->subscribedTo.hasEntryFor(seed, brain.containers.at(uuid)) &&
                     staged->advertisements.contains(client) && staged->advertisements.at(client).startAt == ContainerState::none,
                 cold ? "sequential_move_cold_seed_and_held_client" : "sequential_move_hot_seed_and_held_client");
    brain.finishRuntimePersistence(true);
    advance();
    brain.finishRuntimePersistence(true);
    advance();
    auto *candidate = brain.containers.at(replacement);
    if (!suite.require(frames(3, NeuronTopic::spinContainer) == 1 && candidate->shardGroup == step &&
                       !brain.statefulTopologyRetirementStarted(id, operation), "sequential_move_exactly_one_seed")) return;
    deployment.containerIsHealthy(candidate);
    deployment.containerIsRuntimeReady(candidate);
    advance();
    brain.finishRuntimePersistence(true);
    advance();
    if (!suite.require(brain.statefulTopologyRetirementStarted(id, operation) &&
                       !brain.statefulTopologyRetirementSettled(id, operation) &&
                       !frames(0, NeuronTopic::adjustContainerResources) && charged(2 - step),
                       "sequential_move_holds_grants_during_cutover")) return;
    brain.finishRuntimePersistence(true);
    if (!step) cutOver = followedAuthority(brain);
    host.neuron.wBuffer.clear();
    (void)brain.reconcileContainerRetirements();
    if (!suite.require(frames(0, NeuronTopic::killContainer) == 1 &&
                       (step || !brain.noteContainerRetirementTerminal(second, &host.neuron)) &&
                       brain.noteContainerRetirementTerminal(uuid, &host.neuron),
                       "sequential_move_only_active_source_can_complete_retirement")) return;
    advance();
    suite.expect(brain.memberRelocation(id) && brain.memberRelocation(id)->operationID == operation &&
                 brain.containers.contains(uuid) && charged(2 - step), "sequential_move_waits_for_durable_physical_receipt");
    brain.finishRuntimePersistence(true);
    (void)brain.reconcileContainerRetirements();
    brain.finishRuntimePersistence(true);
    if (!suite.require(brain.statefulTopologyRetirementSettled(id, operation) && !brain.containers.contains(uuid) &&
                       charged(1 - step, 1), "sequential_move_releases_only_receipted_source")) return;
    advance();
    suite.expect(deployment.containers.size() == 6 && charged(1 - step, 1),
                 "sequential_move_handoff_keeps_both_destination_debits");
    brain.finishRuntimePersistence(true);
    machineHoldsNoStatefulCopy(brain, host);
    suite.expect(charged(1 - step), "sequential_move_releases_the_store_that_its_machine_deleted");
  }
  advance();
  suite.expect(!brain.memberRelocation(id) && deployment.plan.config.memoryMB == 768 && deployment.nShardGroups == 2 &&
               deployment.containers.size() == 6 && charged(0), "sequential_move_steady_only_after_both_receipts");
}

static VerticalScaler memoryGrowthRule()
{
  VerticalScaler memory = {};
  memory.name.assign(ProdigyMetrics::runtimeContainerMemoryUtilPctName);
  memory.percentile = 90.;
  memory.lookbackSeconds = 60;
  memory.threshold = 80.;
  memory.direction = Scaler::Direction::upscale;
  memory.resource = ScalingDimension::memory;
  memory.increment = 256;
  return memory;
}

static void testSingleMemberRelocation(TestSuite& suite, StreamingTestBrain& previous, ApplicationDeployment& deployment,
                                        Machine *machines, ContainerView *source)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  // The pre-launch slot is absent from both attached claims and the
  // container index. Read its actual debit from the live allocation, never
  // reconstructed from plan totals, including after promotion.
  const auto balance = [](const Brain& owner, const Machine& machine, uint128_t replacement, bool indexed,
                          int memory, int64_t root, int64_t persistent) {
    const auto it = owner.containers.find(replacement);
    const bool present = it != owner.containers.end() && it->second && it->second->machine == &machine;
    return present == indexed && machine.memoryMB_available == memory &&
           machine.storageCapacity.artifactMB - machine.storageReserved.artifactMB == root &&
           machine.storageCapacity.dataMB - machine.storageReserved.dataMB == persistent;
  };
  const auto sourceUUID = source->uuid;
  const auto client = source->explicitStatefulMeshRoles.client;
  const auto seed = source->explicitStatefulMeshRoles.seeding;
  deployment.state = DeploymentState::running;
  deployment.recomputeStatefulBaseTargetFromShardGroups();
  deployment.nDeployedBase = deployment.nHealthyBase = 3;
  deployment.plan.verticalScalers.push_back(memoryGrowthRule());
  previous.deploymentPlans.insert_or_assign(id, deployment.plan);
  previous.finishRuntimePersistence(true);

  const auto tick = [&](int64_t now) {
    previous.metrics.record(id, sourceUUID, ProdigyMetrics::runtimeContainerMemoryUtilPctKey(), now, 95.);
    ProdigyDeploymentTargetTestAccess::evaluateAt(deployment, now);
  };
  const int64_t now = Time::now<TimeResolution::ms>() - 360'003;
  machines[0].totalMemoryMB = machines[0].ownedMemoryMB = 640;
  machines[0].memoryMB_available = 128;
  ApplicationConfig growth = deployment.plan.config;
  growth.memoryMB = 768;
  machines[3].memoryMB_available = 900;
  deployment.countPerMachine[&machines[3]] = 1;
  suite.expect(!deployment.memberRelocationFits(source, &machines[3], growth),
               "relocation_spare_also_reserves_growth_of_other_shards");
  deployment.countPerMachine.erase(&machines[3]);
  machines[3].memoryMB_available = 767;
  tick(now);
  suite.expect(!previous.memberRelocation(id) && deployment.containers.size() == 3 &&
                   deployment.plan.config.memoryMB == 512, "relocation_requires_full_target_on_spare");
  machines[3].memoryMB_available = 16'384;
  machines[1].memoryMB_available = 128;
  tick(now + 120'001);
  suite.expect(!previous.prepareMemberRelocation(&deployment, source, &machines[3], growth),
               "relocation_prepare_rechecks_all_survivors");
  suite.expect(!previous.memberRelocation(id) && deployment.containers.size() == 3,
               "relocation_two_constrained_members_cannot_use_one_spare");
  machines[1].memoryMB_available = 16'384 - 512;
  // Keep aggregate space constant. Neither persistent storage nor the
  // in-place upgrade workspace can cover a short root grant on another host.
  auto& spare = machines[3];
  const auto reportPools = [&](uint32_t root, uint32_t data) {
    spare.hardware.disks.front().model.assign(prodigyContainerQuotaRootModel);
    spare.hardware.disks.front().sizeMB = root;
    spare.hardware.disks.back().sizeMB = data;
    spare.refreshStorageCapacity();
  };
  const auto chargedOnce = [&](const Machine& machine) {
    return machine.storageReserved.artifactMB == growth.filesystemMB &&
           machine.storageReserved.dataMB == growth.storageMB;
  };
  reportPools(growth.filesystemMB - 1, growth.storageMB + 1);
  tick(now + 240'002);
  if (!suite.require(!previous.memberRelocation(id) && deployment.containers.size() == 3 &&
                     spare.quotaRoot && !spare.storageReserved.artifactMB && !spare.storageReserved.dataMB &&
                     deployment.plan.config.memoryMB == 512, "relocation_refuses_short_root_despite_upgrade_pool")) return;
  reportPools(growth.filesystemMB, growth.storageMB);
  tick(now + 360'003);
  const auto *move = previous.memberRelocation(id);
  if (!suite.require(move && move->relocationSourceUUID == sourceUUID &&
      move->relocationMachineUUID == machines[3].uuid && move->targetConfig.memoryMB == 768 &&
      move->members.size() == 3 && move->replacementContainerUUID != 0,
      "relocation_reserves_one_separated_member_for_the_vertical_step")) return;
  const auto replacement = move->replacementContainerUUID;
  const auto operation = move->operationID;
  const auto initialRevision = move->revision;
  suite.expect(balance(previous, spare, replacement, false, 16'384 - 768, 0, 0),
               "relocation_debits_the_unindexed_slot_on_the_spare");
  const auto adjustments = [&](unsigned index) {
    return countQueuedNeuronFrames(machines[index].neuron, NeuronTopic::adjustContainerResources);
  };
  for (const auto& state : previous.statefulServingRuntimeStates)
    suite.expect(state.runtimeMemoryMB == 512 && state.plan.config.memoryMB == (state.plan.uuid == sourceUUID ? 512u : 768u),
                 "relocation_seals_survivor_targets_without_observed_credit");
  auto wrongHost = *move;
  wrongHost.relocationMachineUUID = machines[1].uuid;
  suite.expect(!prodigyValidateStatefulServingAuthority(wrongHost, previous.statefulServingRuntimeStates, move->revision),
               "relocation_replay_rejects_an_existing_member_host");
  (void)previous.restoreStatefulServingDecision(&deployment);
  suite.expect(!previous.containers.contains(replacement) && !adjustments(1) && !adjustments(2) &&
                   machines[3].neuron.wBuffer.empty() &&
                   machines[3].memoryMB_available == 16'384 - 768 && machines[1].memoryMB_available == 16'384 - 768,
               "relocation_reserves_capacity_before_ack_without_launching");

  suite.expect(chargedOnce(machines[0]) && chargedOnce(spare), "relocation_reserves_both_hosts_before_ack");
  previous.finishRuntimePersistence(true);
  // Carry an independent held launch and configured endpoint in the same
  // v38 package as the relocation. A zero cluster UUID keeps this a passive
  // controller test. The election unit exercises the endpoint publisher.
  if (!suite.require(previous.brainConfig.clusterUUID == 0, "relocation_passive_authority_fixture")) return;
  const auto endpoint = managementEndpointFixture();
  previous.masterAuthorityRuntimeState.mothershipManagementEndpoint = endpoint;
  previous.masterAuthorityRuntimeState.lateLaunchHealthGraces.push_back(
      {uint128_t(0x38A1), 0x38A2000000000001, Time::now<TimeResolution::ms>() + 30'000});
  ProdigyPersistentMasterAuthorityPackage saved;
  previous.capturePersistentMasterAuthorityPackage(saved);
  // Replay a valid previous-format intent: the predecessor and both
  // survivors still have their original plans, with matching digests.
  auto& pending = saved.runtimeState.statefulServingAuthorities.front();
  auto legacyStates = saved.servingRuntimeStates.get();
  for (auto& state : legacyStates)
  {
    if (state.plan.uuid == sourceUUID) continue;
    state.plan.config = deployment.plan.config;
    auto member = std::find_if(pending.members.begin(), pending.members.end(), [&](const auto& entry) {
      return entry.containerUUID == state.plan.uuid;
    });
    if (!suite.require(member != pending.members.end() &&
        prodigyStatefulServingRuntimeDigest(state, member->planSHA256), "relocation_legacy_digest")) return;
  }
  saved.servingRuntimeStates = std::move(legacyStates);
  const auto legacy = pending;
  String bytes;
  BitseryEngine::serialize(bytes, saved);
  saved = {};
  // Promote a different controller from the serialized package. Its only
  // additional inputs are the commissioned topology and live inventory.
  StreamingTestBrain brain;
  brain.iaas = previous.iaas;
  brain.brainConfig = previous.brainConfig;
  brain.hasAuthoritativeTopology = true;
  brain.authoritativeTopology = previous.authoritativeTopology;
  brain.masterAuthorityEpoch = previous.masterAuthorityEpoch + 1;
  brain.nBrains = 1;
  brain.weAreMaster = true;
  brain.holdRuntimePersistence = true;
  brain.recoveringPersistedNeuronInventory = true;
  thisBrain = &brain;
  if (!suite.require(BitseryEngine::deserializeSafe(bytes, saved) &&
                     brain.applyPersistentMasterAuthorityPackage(saved) && brain.memberRelocation(id) &&
                     *brain.memberRelocation(id) == legacy && brain.memberRelocation(id)->replacementContainerUUID == replacement,
                     "relocation_promotion_retains_reservation_and_source_identity")) return;
  suite.expect(brain.masterAuthorityRuntimeState.mothershipManagementEndpoint == endpoint &&
                   brain.lateLaunchHealthGraces == previous.masterAuthorityRuntimeState.lateLaunchHealthGraces &&
                   brain.masterAuthorityRuntimeState.lateLaunchHealthGraces == brain.lateLaunchHealthGraces,
               "relocation_promotion_retains_v38_endpoint_and_original_held_deadline");
  brain.deployments = previous.deployments;
  brain.deploymentsByApp = previous.deploymentsByApp;
  brain.containers = previous.containers;
  brain.machines = previous.machines;
  brain.machinesByUUID = previous.machinesByUUID;
  brain.neurons = previous.neurons;
  brain.racks = previous.racks;
  for (auto *machine : brain.machines)
    machine->neuron.verifiedInstalledBundleAuthorityEpoch = brain.masterAuthorityEpoch;
  auto advance = [&] { deployment.resumeStatefulTopologyRetirement(); };
  advance();
  suite.expect(!brain.containers.contains(replacement), "relocation_waits_for_inventory_on_promotion");
  brain.applyPendingReplicatedContainerRuntimeStates(id);
  if (!suite.require(brain.pendingReplicatedContainerRuntimeStates.empty() && brain.containers.size() == 3,
                     "relocation_restores_the_three_original_members")) return;
  for (auto *member : deployment.containers) deployment.containerIsRuntimeReady(member);
  // A newly reported split no longer fits. Recover the same durable move
  // when capacity returns, without spending the reserved slot twice.
  reportPools(growth.filesystemMB + 1, growth.storageMB - 1);
  brain.recoveringPersistedNeuronInventory = false;
  advance();
  auto rebound = *move;
  ++rebound.revision;
  if (!suite.require(brain.memberRelocation(id) && *brain.memberRelocation(id) == rebound &&
                     !adjustments(1) && !adjustments(2) && !brain.containers.contains(replacement),
                     "relocation_legacy_plans_resealed_without_dispatch")) return;
  brain.finishRuntimePersistence(true);
  advance();
  durableResizeRequests(brain);
  if (!suite.require(brain.memberRelocation(id) && brain.memberRelocation(id)->operationID == operation &&
                     brain.memberRelocation(id)->replacementContainerUUID == replacement && chargedOnce(spare) &&
                     !brain.containers.contains(replacement) && !brain.statefulReseedPredecessorExcluded(source) &&
                     countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer) == 0,
                     "relocation_promotion_holds_reserved_move_on_short_data")) return;
  suite.expect(balance(brain, spare, replacement, false, 16'384 - 768, 1, -1),
               "relocation_preserves_negative_data_balance_after_promotion");
  if (!suite.require(!adjustments(0) && adjustments(1) == 1 && adjustments(2) == 1 && !adjustments(3),
                     "relocation_resizes_only_survivors_while_destination_short")) return;
  reportPools(growth.filesystemMB, growth.storageMB);
  auto sendResourceReply = servingResourceReplySender(suite, brain, machines);
  // Its volume is larger than the grant: an update that was taken back grew it.
  sendResourceReply(1, 0x7a512001, 1, 768, 1536, true);
  sendResourceReply(1, 0x7a512002, 1, 768, 1024, true);
  sendResourceReply(2, 0x7a512002, 1, 768, 1023, true);
  sendResourceReply(2, 0x7a512002, 1, 768, 1024, false);
  durableResizeRequests(brain);
  advance();
  durableResizeRequests(brain);
  if (!suite.require(!brain.containers.contains(replacement) && adjustments(1) == 1 && adjustments(2) == 2 &&
                     brain.containers.at(0x7a512001)->runtime_memoryMB == 768 &&
                     brain.containers.at(0x7a512002)->runtime_memoryMB == 512 &&
                     countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer) == 0,
                     "relocation_partial_wrong_and_negative_receipts_only_retry_pending_survivor")) return;
  sendResourceReply(2, 0x7a512002, 1, 768, 1024, true);
  durableResizeRequests(brain);
  machines[1].neuron.wBuffer.clear();
  machines[2].neuron.wBuffer.clear();
  ContainerView observer;
  observer.uuid = 0x7a519000;
  observer.applicationID = 6;
  observer.machine = &machines[3];
  observer.fragment = 100;
  observer.setMeshAddress(container_network_subnet6, brain.brainConfig.datacenterFragment,
                          observer.machine->fragment, observer.fragment);
  observer.addresses.emplace_back(observer.meshAddress, uint8_t(128));
  observer.subscriptions.emplace(client, Subscription(client, ContainerState::scheduled,
                                                     ContainerState::destroying, SubscriptionNature::all));
  brain.mesh->subscribe(client, &observer, SubscriptionNature::all, false);
  advance();
  if (!suite.require(brain.containers.contains(replacement) && deployment.containers.size() == 4,
                     "relocation_stages_exactly_one_candidate")) return;
  auto *target = brain.containers.at(replacement);
  suite.expect(target->machine == &machines[3] && target->shardGroup == source->shardGroup &&
                   target->subscriptions.contains(seed) && target->subscribedTo.hasEntryFor(seed, source) &&
                   target->advertisements.contains(client) &&
                   target->advertisements.at(client).startAt == ContainerState::none &&
                   target->runtime_memoryMB == 768 && source->advertisements.contains(client) &&
                   countQueuedNeuronFrames(machines[3].neuron, NeuronTopic::spinContainer) == 0,
               "relocation_candidate_subscribes_to_seed_but_client_is_held");
  brain.finishRuntimePersistence(true);
  advance();
  // A confirmed allocation can regress while local launch persistence is held.
  sendResourceReply(2, 0x7a512002, 1, 512, 1024, false);
  brain.finishRuntimePersistence(true);
  advance();
  if (!suite.require(!adjustments(1) && adjustments(2) == 1 &&
                     countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer) == 0 &&
                     deployment.containers.size() == 4, "relocation_rechecks_survivors_at_spin_dispatch")) return;
  sendResourceReply(2, 0x7a512002, 1, 768, 1024, true);
  machines[2].neuron.wBuffer.clear();
  advance();
  brain.finishRuntimePersistence(true);
  advance();
  if (!suite.require(countQueuedNeuronFrames(machines[3].neuron, NeuronTopic::spinContainer) == 1 &&
                     deployment.containers.size() == 4,
                     "relocation_dispatches_one_durable_seed_launch")) return;
  suite.expect(brain.refreshStatefulServingMachineCapacity({&spare}) && chargedOnce(spare) &&
                   !spare.storagePoolFit(growth, 1, {}),
               "relocation_indexed_candidate_replaces_intent_debit_once");
  const auto *admitted = brain.memberRelocation(id);
  suite.expect(admitted && admitted->revision > initialRevision &&
                   balance(brain, spare, replacement, true, 16'384 - 768, 0, 0),
               "relocation_indexed_successor_keeps_one_debit");
  deployment.containerIsHealthy(target);
  advance();
  suite.expect(brain.memberRelocation(id) &&
                   brain.memberRelocation(id)->phase == StatefulWorkerTopologyUpgradePhase::relocatingMember &&
                   !brain.statefulReseedPredecessorExcluded(source), "relocation_health_alone_cannot_cut_over");
  deployment.containerIsRuntimeReady(target);
  advance();
  suite.expect(!brain.statefulReseedPredecessorExcluded(source) &&
                   observer.subscribedTo.hasEntryFor(client, source) && !observer.subscribedTo.hasEntryFor(client, target) &&
                   target->advertisements.contains(client) && target->advertisements.at(client).startAt == ContainerState::none,
               "relocation_cutover_waits_for_durable_receipt");
  brain.finishRuntimePersistence(true);
  // Prove post-cutover recovery still requires both current allocations.
  sendResourceReply(1, 0x7a512001, 1, 512, 1024, false);
  sendResourceReply(2, 0x7a512002, 1, 512, 1024, false);
  advance();
  if (!suite.require(brain.statefulReseedPredecessorExcluded(source) && !source->advertisements.contains(client) &&
          !observer.subscribedTo.hasEntryFor(client, source) && observer.subscribedTo.hasEntryFor(client, target) &&
          target->advertisements.contains(client) && target->advertisements.at(client).startAt == ContainerState::healthy &&
          countQueuedNeuronFrames(machines[1].neuron, NeuronTopic::adjustContainerResources) == 1 &&
          countQueuedNeuronFrames(machines[2].neuron, NeuronTopic::adjustContainerResources) == 1 &&
          !brain.statefulTopologyRetirementStarted(id, operation),
          "relocation_cutover_updates_two_survivors_before_retiring_source")) return;
  brain.mesh->stopSubscription(client, &observer, SubscriptionNature::all, false);
  sendResourceReply(0, sourceUUID, 1, 768, 1024, true);
  suite.expect(source->runtime_memoryMB == 512 && machines[0].memoryMB_available == 128,
               "relocation_predecessor_cannot_claim_survivor_allocation");
  sendResourceReply(1, 0x7a512001, 1, 768, 1024, true);
  sendResourceReply(2, 0x7a512002, 1, 512, 1024, false);
  advance();
  suite.expect(!brain.statefulTopologyRetirementStarted(id, operation),
               "relocation_failed_survivor_receipt_blocks_retirement");
  // Rebuild both balances from the allocator at each journal boundary.
  // Match only fresh observations, never a prior sample of the same revision.
  const auto cutover = brain.masterAuthorityRuntimeState.generation;
  auto retirement = [&](uint64_t generation, uint64_t durable, bool acked, bool released) {
    const auto *active = brain.memberRelocation(id);
    ProdigyContainerRetirementJournal journal = {};
    if (!active || active->operationID != operation || active->revision != cutover ||
        active->relocationSourceUUID != sourceUUID || active->replacementContainerUUID != replacement ||
        brain.masterAuthorityEpoch != previous.masterAuthorityEpoch + 1 ||
        brain.masterAuthorityRuntimeState.generation != generation ||
        brain.durableMasterAuthorityRuntimeStateGeneration != durable ||
        brain.masterAuthorityRuntimeStateDurable != (generation == durable) ||
        !brain.decodeContainerRetirementJournal(brain.masterAuthorityRuntimeState, journal)) return false;
    const auto *intent = prodigyFindContainerRetirementIntentInValidatedJournal(journal, sourceUUID);
    if (generation == cutover)
    {
      if (intent) return false;
    }
    else if (!intent || intent->deploymentID != id || intent->topologyOperationID != operation ||
             intent->machineUUID != machines[0].uuid || intent->killAcked != acked) return false;
    if (brain.containers.contains(sourceUUID) == released) return false;
    return brain.refreshStatefulServingMachineCapacity({&machines[0], &spare}) &&
           balance(brain, machines[0], replacement, false, released ? 640 : 128,
                   released ? 8192 : 8128, 56320) && // its store is still there
           balance(brain, spare, replacement, true, 16'384 - 768, 0, 0);
  };
  suite.expect(retirement(cutover, cutover, false, false), "relocation_survivor_failure_keeps_source_charged");
  sendResourceReply(2, 0x7a512002, 1, 768, 1024, true);
  advance();
  suite.expect(brain.statefulTopologyRetirementStarted(id, operation) &&
                   !brain.statefulTopologyRetirementSettled(id, operation) && brain.containers.contains(sourceUUID) &&
                   machines[0].memoryMB_available == 128 && chargedOnce(machines[0]) && chargedOnce(spare),
               "relocation_source_stays_charged_until_retirement_receipt");
  suite.expect(retirement(cutover + 1, cutover, false, false), "relocation_intent_keeps_source_charged");
  brain.finishRuntimePersistence(true);
  machines[0].neuron.wBuffer.clear();
  (void)brain.reconcileContainerRetirements();
  suite.expect(countQueuedNeuronFrames(machines[0].neuron, NeuronTopic::killContainer) == 1 &&
                   brain.containers.contains(sourceUUID), "relocation_dispatches_one_journaled_kill");
  suite.expect(!brain.noteContainerRetirementTerminal(sourceUUID, &machines[1].neuron),
               "relocation_wrong_machine_cannot_acknowledge_source");
  suite.expect(!brain.noteContainerRetirementTerminal(replacement, &machines[0].neuron) &&
                   retirement(cutover + 1, cutover + 1, false, false),
               "relocation_foreign_receipts_cannot_release_source");
  if (!suite.require(brain.noteContainerRetirementTerminal(sourceUUID, &machines[0].neuron),
                     "relocation_source_machine_acknowledges_retirement")) return;
  suite.expect(!brain.reconcileContainerRetirements() && !brain.statefulTopologyRetirementSettled(id, operation) &&
                   retirement(cutover + 2, cutover + 1, true, false),
               "relocation_pending_receipt_keeps_source_charged");
  brain.finishRuntimePersistence(true);
  suite.expect(brain.statefulTopologyRetirementSettled(id, operation) &&
                   retirement(cutover + 2, cutover + 2, true, false),
               "relocation_durable_receipt_permits_reconciliation");
  (void)brain.reconcileContainerRetirements();
  suite.expect(retirement(cutover + 3, cutover + 2, true, true),
               "relocation_reconciliation_returns_exact_source_grant");
  brain.finishRuntimePersistence(true);
  suite.expect(brain.noteContainerRetirementTerminal(sourceUUID, &machines[0].neuron) &&
                   brain.reconcileContainerRetirements() && retirement(cutover + 3, cutover + 3, true, true),
               "relocation_duplicate_receipt_cannot_refund_twice");
  advance();
  brain.finishRuntimePersistence(true);
  advance();
  suite.expect(!brain.containers.contains(sourceUUID) && !brain.memberRelocation(id) &&
                   deployment.containers.size() == 3 && deployment.plan.config.memoryMB == 768 &&
                   deployment.nShardGroups == 1 && deployment.nTargetBase == 3 &&
                   brain.masterAuthorityRuntimeState.statefulServingAuthorities.front().members.size() == 3,
               "relocation_finishes_one_shard_without_a_second_cohort");
  suite.expect(brain.refreshStatefulServingMachineCapacity({&machines[0], &spare}) &&
                   !machines[0].storageReserved.artifactMB && machines[0].storageReserved.dataMB == 1024 && chargedOnce(spare),
               "relocation_retirement_releases_only_predecessor_pools");
  machineHoldsNoStatefulCopy(brain, machines[0]);
  suite.expect(brain.refreshStatefulServingMachineCapacity({&machines[0], &spare}) && !machines[0].storageReserved.dataMB && chargedOnce(spare),
               "relocation_releases_the_store_that_its_machine_deleted");
  suite.expect(deployment.canPlaceReplicaForShardGroupOnRack(0, machines[0].rack) &&
                   !deployment.canPlaceReplicaForShardGroupOnRack(0, spare.rack),
               "relocation_retirement_opens_the_rack_of_the_predecessor");
}

static void seatServingMember(TestBrain& brain, ApplicationDeployment& deployment, Machine& machine, ContainerView& container,
                              uint32_t index, uint32_t shard, bool relocate)
{
  const ApplicationConfig& base = deployment.plan.config;
  container.uuid = 0x7a512000 + index;
  container.deploymentID = deployment.plan.config.deploymentID();
  container.applicationID = deployment.plan.config.applicationID;
  container.machine = &machine;
  container.isStateful = true;
  container.shardGroup = shard;
  container.fragment = index + 1;
  container.state = ContainerState::healthy;
  container.runtimeReady = true;
  container.lifetime = ApplicationLifetime::base;
  container.runtime_nLogicalCores = uint16_t(applicationSharedCPUCoreHint(base));
  container.runtime_memoryMB = base.totalMemoryMB();
  container.runtime_storageMB = base.totalStorageMB();
  container.setMeshAddress(
      container_network_subnet6, brain.brainConfig.datacenterFragment, machine.fragment, container.fragment);
  container.addresses.emplace_back(container.meshAddress, uint8_t(128));
  container.explicitStatefulMeshRoles = StatefulMeshRoles::forShardGroup(deployment.plan.stateful,
                                                                           deployment.plan.config.applicationID, shard);
  container.explicitStatefulTopology.shardGroup = shard;
  container.explicitStatefulTopology.topologyEpoch = 7;
  container.explicitStatefulTopology.sourceEpoch = 7;
  container.explicitStatefulTopology.targetEpoch = 7;
  container.explicitStatefulTopology.servingMode = StatefulTopologyServingMode::serve;
  if (relocate)
  {
    deployment.countPerMachine[&machine]++;
    deployment.countPerRack[machine.rack]++;
    deployment.racksByShardGroup[shard].insert(machine.rack);
    container.advertisements.emplace(container.explicitStatefulMeshRoles.seeding,
        Advertisement(container.explicitStatefulMeshRoles.seeding, ContainerState::healthy,
                      ContainerState::destroying, uint16_t(32000 + index)));
  }
  if (relocate || index % 3 == 0) container.advertisements.emplace(container.explicitStatefulMeshRoles.client,
      Advertisement(container.explicitStatefulMeshRoles.client, ContainerState::healthy,
                    ContainerState::destroying, uint16_t(31000 + index)));
  brain.containers.insert_or_assign(container.uuid, &container);
  machine.upsertContainerIndexEntry(container.deploymentID, &container);
  deployment.containers.insert(&container);
  deployment.containersByShardGroup.insert(shard, &container);
}

// What relocations and price checks ask of the Neuron of a machine.
static void connectServingNeuron(TestBrain& brain, Machine& machine, uint32_t index)
{
  machine.neuron.machine = &machine;
  machine.neuron.isFixedFile = true;
  machine.neuron.fslot = int(100 + index);
  machine.neuron.connected = true;
  machine.neuron.pendingSend = true;
  machine.neuron.ioGeneration = 1;
  machine.neuron.artifactCapabilityPending = false;
  machine.neuron.artifactChunksEnabled = true;
  machine.neuron.verifiedInstalledBundleSHA256.assign(
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv);
  machine.neuron.verifiedInstalledBundleIOGeneration = machine.neuron.ioGeneration;
  machine.neuron.verifiedInstalledBundleAuthorityEpoch = brain.masterAuthorityEpoch;
}

static void runServingStore(StreamingTestBrain& brain, ApplicationDeployment& store, const Vector<Machine *>& machines)
{
  store.state = DeploymentState::running;
  store.recomputeStatefulBaseTargetFromShardGroups();
  store.nDeployedBase = store.nHealthyBase = 3;
  brain.deploymentPlans.insert_or_assign(store.plan.config.deploymentID(), store.plan);
  for (auto *each : store.containers) each->reconcileMeshAgainstState(false); // They offer a seed.
  (void)brain.refreshStatefulServingMachineCapacity(machines);
}

static void settleServingStores(StreamingTestBrain& brain)
{
  for (int i = 0; i < 8; ++i)
  {
    (void)brain.reconcileContainerRetirements();
    for (const auto& [storeID, store] : brain.deployments) store->resumeStatefulTopologyRetirement();
    while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
  }
}

// A second store on machines 1 to 3. Its member on machine 3 moves to machine 0,
// and the replacement never becomes healthy.
struct StuckServingStore {
  StreamingTestBrain& brain;
  ApplicationDeployment store = {};
  uint64_t id = 0;
  bool opened = false;

  StuckServingStore(StreamingTestBrain& brain, const ApplicationDeployment& like, Machine *machines) : brain(brain)
  {
    store.plan = like.plan;
    store.plan.config.applicationID = TestMesh::ReplicatedA::applicationID;
    prodigyDeriveStatefulServicePrefixes(store.plan.stateful, store.plan.config.applicationID);
    store.nShardGroups = 1;
    id = store.plan.config.deploymentID();
    brain.deployments.insert_or_assign(id, &store);
    brain.deploymentsByApp.insert_or_assign(store.plan.config.applicationID, &store);
    ContainerView *stuck = nullptr;
    for (uint32_t i = 1; i < 4; ++i) seatServingMember(brain, store, machines[i], *(stuck = new ContainerView()), 16 + i, 0, true);
    runServingStore(brain, store, {&machines[0], &machines[1], &machines[2], &machines[3]});
    opened = brain.prepareMemberRelocations(&store, stuck, &machines[0], store.plan.config, {});
    settleServingStores(brain);
  }

  bool stays() const
  {
    const auto *move = brain.memberRelocation(id);
    return opened && move && move->phase == StatefulWorkerTopologyUpgradePhase::relocatingMember && store.containers.size() == 4;
  }

  ~StuckServingStore()
  {
    for (auto *member : store.containers)
    {
      member->machine->removeContainerIndexEntry(member->deploymentID, member);
      brain.containers.erase(member->uuid);
      delete member;
    }
    store.containers.clear();
    brain.deployments.erase(id);
    brain.deploymentsByApp.erase(store.plan.config.applicationID);
  }
};

// Included after TestBrain/StreamingTestBrain/TestSuite and the serving
// authority helpers in prodigy_brain_replication_credentials_unit.cpp.
// Every stateful application grows vertically
// through the same in-place path; the plan alone owns the scaler.
// A reserved move whose destination leaves the fleet before cutover aborts
// durably: the original members return at the source epoch and the deployed
// config, and the spare's debit and the survivors' grants are released.
// A constrained member's Neuron refuses an in-place step. On a plan that moves
// constructively, the next evaluation moves that member to a machine where
// the plan's grant fits, once, and decides no further growth meanwhile.
static void testRefusedMemberRelocation(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                        Machine *machines, ContainerView *source, bool anotherStoreMoves)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  const auto sourceUUID = source->uuid;
  std::optional<StuckServingStore> another;
  if (anotherStoreMoves)
  {
    brain.brainConfig.configBySlug.find(machines[0].slug)->second.nMemoryMB = 16'384;
    another.emplace(brain, deployment, machines);
    if (!suite.require(another->stays(), "refused_member_fixture_has_another_store_with_a_stuck_move")) return;
  }
  deployment.state = DeploymentState::running;
  deployment.recomputeStatefulBaseTargetFromShardGroups();
  deployment.nDeployedBase = deployment.nHealthyBase = 3;
  deployment.plan.verticalScalers.push_back(memoryGrowthRule());

  // The step to 768 MB is committed in place; every member but the source
  // applied it.
  const ApplicationConfig before = deployment.plan.config;
  deployment.plan.config.memoryMB = 768;
  brain.deploymentPlans.insert_or_assign(id, deployment.plan);
  brain.finishRuntimePersistence(true);
  ContainerView *grown = nullptr;
  for (auto *member : deployment.containers)
    if (member != source) (grown = member)->runtime_memoryMB = deployment.plan.config.totalMemoryMB();
  // One has a volume that an update grew before it was taken back.
  grown->keptStorageMB = deployment.plan.config.storageMB + 512;
  grown->runtime_storageMB += 512;
  Machine& spare = machines[3];
  if (!another)
  {
    spare.memoryMB_available = 16'384;
    spare.hardware.disks.front().model.assign(prodigyContainerQuotaRootModel);
    spare.hardware.disks.front().sizeMB = deployment.plan.config.filesystemMB;
    spare.hardware.disks.back().sizeMB = deployment.plan.config.storageMB;
    spare.refreshStorageCapacity();
  }
  ProdigyDeploymentTargetTestAccess::expectResize(deployment, sourceUUID);
  const int64_t now = Time::now<TimeResolution::ms>();
  const uint32_t reportsBefore = deployment.statefulResizeRefusalReports;
  deployment.refuseVerticalResize(source, uint16_t(applicationSharedCPUCoreHint(before)), before.memoryMB, before.storageMB,
                                  true, now);
  suite.expect(deployment.statefulResizeRefusalReports == reportsBefore + 1 && source->runtime_memoryMB == before.totalMemoryMB() &&
                   ProdigyDeploymentTargetTestAccess::unobservedResizeMembers(deployment) == 0,
               "refused_member_is_recorded_on_its_old_grant");

  brain.metrics.record(id, sourceUUID, ProdigyMetrics::runtimeContainerMemoryUtilPctKey(), now, 95.);
  ProdigyDeploymentTargetTestAccess::evaluateAt(deployment, now);
  const auto *move = brain.memberRelocation(id);
  suite.expect(move && move->relocationSourceUUID == sourceUUID && move->relocationMachineUUID == spare.uuid &&
                   move->targetConfig.memoryMB == 768 && deployment.plan.config.memoryMB == 768,
               "refused_member_moves_to_a_machine_where_the_grant_fits");
  if (another) suite.expect(move && another->stays(), "refused_member_moves_beside_a_stuck_move_of_another_store");
  const auto operation = move ? move->operationID : 0;
  brain.finishRuntimePersistence(true);
  brain.metrics.record(id, sourceUUID, ProdigyMetrics::runtimeContainerMemoryUtilPctKey(), now + 1, 95.);
  ProdigyDeploymentTargetTestAccess::evaluateAt(deployment, now + 1);
  const auto *still = brain.memberRelocation(id);
  suite.expect(still && still->operationID == operation && deployment.plan.config.memoryMB == 768,
               "refused_member_move_is_one_at_a_time_and_growth_waits");

  // Leave the fixture's teardown a steady deployment.
  brain.masterAuthorityRuntimeState.statefulServingAuthorities.clear();
  deployment.statefulResizeRefusals.clear();
  deployment.plan.config = before;
  for (auto *member : deployment.containers) member->runtime_memoryMB = before.totalMemoryMB();
  grown->keptStorageMB = 0;
  grown->runtime_storageMB -= 512;
}

// A plan that does not move members leaves a refused member on its grant and
// says so once.
static void testRefusedMemberStaysWithoutConstructiveMoves(TestSuite& suite, StreamingTestBrain& brain,
                                                           ApplicationDeployment& deployment, ContainerView *source)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  deployment.plan.moveConstructively = false;
  deployment.state = DeploymentState::running;
  deployment.nDeployedBase = deployment.nHealthyBase = 3;
  const ApplicationConfig before = deployment.plan.config;
  deployment.plan.config.memoryMB = 768;
  ProdigyDeploymentTargetTestAccess::expectResize(deployment, source->uuid);
  const int64_t now = Time::now<TimeResolution::ms>();
  const uint32_t reportsBefore = deployment.statefulResizeRefusalReports;
  deployment.refuseVerticalResize(source, uint16_t(applicationSharedCPUCoreHint(before)), before.memoryMB, before.storageMB,
                                  false, now);
  ProdigyDeploymentTargetTestAccess::evaluateAt(deployment, now);
  suite.expect(deployment.statefulResizeRefusalReports == reportsBefore + 1 && !brain.memberRelocation(id),
               "refused_member_stays_when_the_plan_does_not_move_members");
  deployment.statefulResizeRefusals.clear();
  deployment.plan.config = before;
  deployment.plan.moveConstructively = true;
}

// A member that needs more memory than its machine has reserves a move to the spare.
static const ProdigyStatefulServingAuthority *reserveMemberRelocation(StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                                                      Machine *machines, uint128_t sourceUUID)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  deployment.state = DeploymentState::running;
  deployment.recomputeStatefulBaseTargetFromShardGroups();
  deployment.nDeployedBase = deployment.nHealthyBase = 3;
  deployment.plan.verticalScalers.push_back(memoryGrowthRule());
  brain.deploymentPlans.insert_or_assign(id, deployment.plan);
  brain.finishRuntimePersistence(true);
  machines[0].totalMemoryMB = machines[0].ownedMemoryMB = 640;
  machines[0].memoryMB_available = 128;
  machines[3].memoryMB_available = 16'384;
  ApplicationConfig growth = deployment.plan.config;
  growth.memoryMB = 768;
  Machine& spare = machines[3];
  spare.hardware.disks.front().model.assign(prodigyContainerQuotaRootModel);
  spare.hardware.disks.front().sizeMB = growth.filesystemMB;
  spare.hardware.disks.back().sizeMB = growth.storageMB;
  spare.refreshStorageCapacity();
  const int64_t now = Time::now<TimeResolution::ms>();
  brain.metrics.record(id, sourceUUID, ProdigyMetrics::runtimeContainerMemoryUtilPctKey(), now, 95.);
  ProdigyDeploymentTargetTestAccess::evaluateAt(deployment, now);
  const auto *move = brain.memberRelocation(id);
  return move && move->relocationMachineUUID == spare.uuid && move->members.size() == 3 ? move : nullptr;
}

// The successor has replaced every member. Its predecessor is retired as at the
// end of a rollout, with the move that it had open.
static void testServingRecordsEndWithTheirVersion(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                                  Machine *machines, ContainerView *source)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  Machine& spare = machines[3];
  if (!suite.require(reserveMemberRelocation(brain, deployment, machines, source->uuid) != nullptr,
                     "removed_version_fixture_reserves_a_move")) return;
  while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
  auto freeMemory = [&] { return brain.refreshStatefulServingMachineCapacity({&spare}) ? spare.memoryMB_available : -1; };
  suite.expect(freeMemory() == 16'384 - 768, "removed_version_fixture_holds_room_on_the_spare");

  auto *successor = new ApplicationDeployment();
  successor->plan = deployment.plan;
  ++successor->plan.config.versionID;
  successor->nShardGroups = 1;
  successor->previous = &deployment;
  deployment.next = successor;
  brain.deployments.insert_or_assign(successor->plan.config.deploymentID(), successor);
  brain.deploymentsByApp.insert_or_assign(successor->plan.config.applicationID, successor);
  ProdigyDeploymentTargetTestAccess::beginDecommissioning(deployment);
  Vector<ContainerView *> members;
  for (auto *member : deployment.containers) members.push_back(member);
  ContainerView *last = nullptr;
  for (auto *member : members)
  {
    member->machine->removeContainerIndexEntry(member->deploymentID, member);
    brain.containers.erase(member->uuid);
    if (member == source) last = member;
  }
  deployment.containers.clear();
  deployment.containersByShardGroup.clear();
  auto held = [&] {
    return !brain.masterAuthorityRuntimeState.statefulServingAuthorities.empty() && brain.statefulServingRuntimeStates.size() == 3;
  };
  brain.endServingRecordsOfRemovedVersions();
  suite.expect(held(), "serving_records_stay_while_their_version_is_replaced");
  suite.require(ProdigyDeploymentTargetTestAccess::finishRollout(*successor) && !brain.deployments.contains(id) && successor->previous == nullptr,
                "removed_version_fixture_retires_the_predecessor");
  while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
  suite.expect(held() && freeMemory() == 16'384 - 768, "serving_records_outlive_their_version");

  // Whatever may still run or name a member keeps them.
  auto stays = [&](const char *name) {
    brain.endServingRecordsOfRemovedVersions();
    suite.expect(held() && brain.pendingRuntimePersistence.empty(), name);
  };
  stays("serving_records_stay_in_the_first_term");
  brain.masterAuthorityRuntimeState.generation += uint64_t(1) << prodigyMasterAuthorityTermShift;
  brain.durableMasterAuthorityRuntimeStateGeneration = brain.masterAuthorityRuntimeState.generation;
  brain.containers.insert_or_assign(last->uuid, last);
  stays("serving_records_stay_while_a_member_is_left");
  brain.containers.erase(last->uuid);
  successor->waitingOnContainers.insert_or_assign(last, ContainerState::destroyed);
  stays("serving_records_stay_while_a_member_is_being_stopped");
  successor->waitingOnContainers.clear();
  brain.copiesLackedAtPromotion.insert(id);
  stays("serving_records_stay_while_another_brain_may_hold_the_version");
  brain.copiesLackedAtPromotion.clear();
  brain.recoveringPersistedNeuronInventory = true;
  stays("serving_records_stay_during_recovery");
  brain.recoveringPersistedNeuronInventory = false;
  BrainView follower = {};
  follower.registrationFresh = true;
  follower.version = ProdigyServingRecordEndMinimumVersion - 1;
  brain.brains.insert(&follower);
  stays("serving_records_stay_while_a_connected_brain_would_refuse_it");
  brain.brains.clear();
  brain.nBrains = 3;
  stays("serving_records_stay_when_followers_accept_no_election");
  brain.nBrains = 1;

  const uint64_t generation = brain.masterAuthorityRuntimeState.generation;
  brain.machineCapacityFreed = false;
  brain.retryBrainPeerWork();
  suite.expect(brain.masterAuthorityRuntimeState.statefulServingAuthorities.empty() && brain.statefulServingRuntimeStates.empty(),
               "serving_records_end_with_their_removed_version");
  suite.expect(brain.masterAuthorityRuntimeState.generation == generation + 1 && brain.pendingRuntimePersistence.size() == 1,
               "serving_records_end_in_one_durable_commit");
  suite.expect(spare.memoryMB_available == 16'384 && !spare.storageReserved.dataMB && brain.machineCapacityFreed,
               "serving_records_return_the_room_of_the_open_move");
  brain.finishRuntimePersistence(true);
  brain.endServingRecordsOfRemovedVersions();
  suite.expect(brain.pendingRuntimePersistence.empty(), "serving_records_end_once");
  delete successor;
}

static void testMemberRelocationAbort(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                      Machine *machines, ContainerView *source, FollowedAuthority& open)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  const auto sourceUUID = source->uuid;
  const auto *move = reserveMemberRelocation(brain, deployment, machines, sourceUUID);
  if (!suite.require(move != nullptr, "relocation_abort_fixture_reserves_a_move")) return;
  Machine& spare = machines[3];
  const auto operation = move->operationID;
  const auto sourceEpoch = move->sourceEpoch;
  brain.finishRuntimePersistence(true);
  suite.expect(!brain.restoreStatefulServingDecision(&deployment) && brain.memberRelocation(id),
               "relocation_waits_while_the_destination_remains");
  open = followedAuthority(brain);
  durableResizeRequests(brain);

  // The destination leaves the fleet before any replacement launched.
  brain.machines.erase(&spare);
  brain.machinesByUUID.erase(spare.uuid);
  (void)brain.restoreStatefulServingDecision(&deployment);
  const ProdigyStatefulServingAuthority *aborted = nullptr;
  for (const auto& authority : brain.masterAuthorityRuntimeState.statefulServingAuthorities)
    if (authority.deploymentID == id) aborted = &authority;
  const bool sourceKept = aborted && std::any_of(aborted->members.begin(), aborted->members.end(),
      [&](const auto& member) { return member.containerUUID == sourceUUID && !member.isSource && member.advertiseClient; });
  suite.expect(aborted && !brain.memberRelocation(id) && aborted->operationID == operation &&
                   aborted->phase == StatefulWorkerTopologyUpgradePhase::none && aborted->targetEpoch == sourceEpoch &&
                   aborted->members.size() == 3 && sourceKept && aborted->targetConfig.memoryMB == 512 &&
                   !aborted->relocationMachineUUID && !aborted->replacementContainerUUID,
               "relocation_aborts_durably_when_the_destination_is_lost");
  bool restored = true;
  for (const auto& state : brain.statefulServingRuntimeStates)
    if (state.plan.config.deploymentID() == id) restored &= state.plan.config.memoryMB == 512;
  suite.expect(restored, "relocation_abort_returns_every_member_to_the_deployed_config");
  brain.finishRuntimePersistence(true);
  suite.expect(brain.refreshStatefulServingMachineCapacity({&machines[0], &machines[1]}) &&
                   machines[1].memoryMB_available == 16'384 - 512 && deployment.plan.config.memoryMB == 512,
               "relocation_abort_releases_the_survivor_grants");
  brain.machines.insert(&spare);
  brain.machinesByUUID.insert_or_assign(spare.uuid, &spare);
}

// An OS update drains a machine whose member a serving record names. The
// member moves through a relocation of its own and serves until that is done.
static void testDrainedMemberUnderServingRecord(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                                Machine *machines, uint128_t memberUUID, const FollowedAuthority& open)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  Machine& drained = machines[0], & spare = machines[3];
  auto settle = [&] {
    for (int i = 0; i < 6; ++i)
    {
      (void)brain.reconcileContainerRetirements();
      deployment.resumeStatefulTopologyRetirement();
      while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
    }
  };
  settle();
  if (!suite.require(brain.statefulServingDecisionExists(id) && !brain.memberRelocation(id) &&
                         brain.refreshStatefulServingMachineCapacity({&drained, &machines[1], &machines[2], &spare}),
                     "drained_member_fixture_has_a_settled_record")) return;
  for (int i = 0; i < 4; ++i) machines[i].neuron.wBuffer.clear();
  for (auto *each : deployment.containers) each->reconcileMeshAgainstState(false); // They offer a seed.
  drained.state = MachineState::updatingOS;
  ContainerView *member = brain.containers.find(memberUUID)->second;

  spare.memoryMB_available = 0;
  deployment.drainMachine(&drained, false);
  suite.expect(deployment.state == DeploymentState::running && deployment.containers.size() == 3 && !brain.memberRelocation(id) &&
                   member->state == ContainerState::healthy && member->drainAwaitingCapacity && drained.indexedContainerCount() == 1,
               "drained_member_serves_on_while_no_machine_has_room");
  (void)brain.refreshStatefulServingMachineCapacity({&spare});
  deployment.drainMachine(&drained, false);
  const auto *move = brain.memberRelocation(id);
  if (!suite.require(move && move->relocationSourceUUID == memberUUID && move->relocationMachineUUID == spare.uuid &&
                         prodigyStatefulServingApplicationConfigEqual(move->targetConfig, deployment.plan.config) &&
                         member->state == ContainerState::healthy && !member->drainAwaitingCapacity,
                     "drained_member_moves_through_a_relocation")) return;
  suite.expect(followerTakesCurrentRevision(brain, open), "follower_that_missed_the_end_of_a_move_takes_the_next_move");
  suite.expect(!followerTakesCurrentRevision(brain, open, false), "follower_without_an_elected_master_needs_every_receipt");
  const uint128_t replacementUUID = move->replacementContainerUUID;
  settle();
  auto replacement = brain.containers.find(replacementUUID);
  if (!suite.require(replacement != brain.containers.end() &&
                         countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer) == 1 &&
                         member->state == ContainerState::healthy, "drained_member_serves_while_its_replacement_starts")) return;
  deployment.containerIsHealthy(replacement->second);
  deployment.containerIsRuntimeReady(replacement->second);
  drained.neuron.wBuffer.clear();
  deployment.resumeStatefulTopologyRetirement();
  brain.finishRuntimePersistence(true);
  suite.expect(followerTakesCurrentRevision(brain, open), "follower_that_missed_the_end_of_a_move_takes_the_next_cutover");
  const FollowedAuthority cutOver = followedAuthority(brain);
  drained.neuron.wBuffer.clear(); // The withdrawn pairings were sent.
  settle();
  drained.neuron.wBuffer.clear();
  (void)brain.reconcileContainerRetirements();
  suite.expect(countQueuedNeuronFrames(drained.neuron, NeuronTopic::killContainer) > 0,
               "drained_member_stops_after_its_replacement_has_taken_over");
  const FollowedAuthority unproven = followedAuthority(brain);
  (void)brain.noteContainerRetirementTerminal(memberUUID, &drained.neuron);
  settle();
  suite.expect(!brain.memberRelocation(id) && !brain.containers.contains(memberUUID) && drained.indexedContainerCount() == 0 &&
                   deployment.state == DeploymentState::running && deployment.containers.size() == 3,
               "drained_machine_empties_and_the_group_stays_whole");
  suite.expect(followerTakesCurrentRevision(brain, open) && followerTakesCurrentRevision(brain, cutOver),
               "follower_that_missed_the_end_of_a_move_takes_the_end_of_the_next");
  auto& journal = brain.masterAuthorityRuntimeState.taskExecutions;
  const auto witnessed = journal;
  journal = unproven.runtime.taskExecutions;
  suite.expect(!followerTakesCurrentRevision(brain, cutOver), "follower_refuses_the_end_of_a_cutover_without_its_receipt");
  journal = witnessed;
  drained.state = MachineState::healthy;
}

// A machine is lost while a member of its group moves. The move is given up
// before its cutover, and the lost member is then replaced.
static void testMemberLostDuringRelocation(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                           Machine *machines)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  const uint128_t lostUUID = 0x7a512001;
  Machine& destination = machines[0], & lost = machines[1], & drained = machines[3];
  auto settle = [&] {
    for (int i = 0; i < 6; ++i)
    {
      deployment.resumeStatefulTopologyRetirement();
      while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
    }
  };
  auto& authorities = brain.masterAuthorityRuntimeState.statefulServingAuthorities;
  auto names = [&](uint128_t uuid) {
    return std::any_of(authorities.front().members.begin(), authorities.front().members.end(),
                       [&](const auto& member) { return member.containerUUID == uuid; });
  };
  for (auto *each : deployment.containers) each->reconcileMeshAgainstState(false); // They offer a seed.
  (void)brain.refreshStatefulServingMachineCapacity({&destination, &lost, &machines[2], &drained});
  drained.state = MachineState::updatingOS;
  destination.neuron.wBuffer.clear();
  deployment.drainMachine(&drained, false);
  settle();
  const auto *move = brain.memberRelocation(id);
  if (!suite.require(move && move->relocationMachineUUID == destination.uuid && deployment.containers.size() == 4 &&
                         countQueuedNeuronFrames(destination.neuron, NeuronTopic::spinContainer) == 1,
                     "move_fixture_has_launched_the_replacement")) return;
  const uint128_t replacementUUID = move->replacementContainerUUID;
  const FollowedAuthority open = followedAuthority(brain);
  destination.neuron.wBuffer.clear();

  // Any other new member of the group is refused while its three members live.
  using Admission = BrainBase::StatefulServingLaunchAdmission;
  ContainerView other;
  other.uuid = 0x7a51f001;
  other.deploymentID = id;
  other.machine = &machines[2];
  other.state = ContainerState::scheduled;
  ContainerPlan launch = brain.statefulServingRuntimeStates.begin()->plan;
  launch.uuid = other.uuid;
  auto admission = [&] {
    brain.containers.insert_or_assign(other.uuid, &other);
    const auto result = brain.prepareStatefulServingLaunch(&deployment, &other, launch, machines[2].uuid);
    brain.containers.erase(other.uuid);
    return result;
  };
  suite.expect(admission() == Admission::rejected, "move_refuses_another_new_member");
  brain.machines.erase(&lost);
  brain.machinesByUUID.erase(lost.uuid);
  lost.state = MachineState::missing;
  deployment.drainMachine(&lost, true);
  suite.expect(admission() == Admission::pending, "replacement_of_a_lost_member_waits_for_the_move");
  settle();
  suite.expect(deployment.state == DeploymentState::running && brain.memberRelocation(id) &&
                   countQueuedNeuronFrames(destination.neuron, NeuronTopic::killContainer) == 1,
               "move_stops_its_replacement_after_another_member_is_lost");
  brain.completeContainerDestructionAcknowledgement(replacementUUID);
  settle();
  suite.expect(!brain.memberRelocation(id) && !brain.containers.contains(replacementUUID) && authorities.size() == 1 &&
                   authorities.front().phase == StatefulWorkerTopologyUpgradePhase::none && authorities.front().members.size() == 3 &&
                   !names(replacementUUID) && deployment.state == DeploymentState::running,
               "move_is_given_up_after_another_member_is_lost");
  drained.state = MachineState::healthy;
  destination.neuron.wBuffer.clear();
  (void)brain.refreshStatefulServingMachineCapacity({&destination});
  brain.placePendingReplacements();
  settle();
  ContainerView *member = nullptr;
  for (auto *each : deployment.containers) if (each->machine == &destination) member = each;
  suite.expect(member && names(member->uuid) && !names(lostUUID) && deployment.containers.size() == 3 &&
                   countQueuedNeuronFrames(destination.neuron, NeuronTopic::spinContainer) == 1 &&
                   deployment.state == DeploymentState::running,
               "member_lost_during_a_move_is_replaced_after_it");
  suite.expect(followerTakesCurrentRevision(brain, open), "follower_that_missed_the_end_of_a_move_takes_a_later_replacement");
  if (member == nullptr) return;

  // The machine that a replacement starts on is lost: the group is whole.
  deployment.containerIsHealthy(member);
  deployment.containerIsRuntimeReady(member);
  settle();
  lost.uuid += 0x100; // Another machine takes the lost one's room.
  brain.machines.insert(&lost);
  brain.machinesByUUID.insert_or_assign(lost.uuid, &lost);
  brain.neurons.insert(&lost.neuron);
  lost.state = MachineState::healthy;
  lost.neuron.wBuffer.clear();
  (void)brain.refreshStatefulServingMachineCapacity({&lost});
  for (auto *each : deployment.containers) each->reconcileMeshAgainstState(false);
  drained.state = MachineState::updatingOS;
  deployment.drainMachine(&drained, false);
  settle();
  move = brain.memberRelocation(id);
  if (!suite.require(move && move->relocationMachineUUID == lost.uuid && deployment.containers.size() == 4 &&
                         countQueuedNeuronFrames(lost.neuron, NeuronTopic::spinContainer) == 1,
                     "move_fixture_has_launched_another_replacement")) return;
  // Another machine has room for a further member. None is due.
  Machine free = {};
  Rack freeRack = {};
  freeRack.uuid = 0x7a513004;
  freeRack.machines.insert(&free);
  brain.racks.insert_or_assign(freeRack.uuid, &freeRack);
  free.rack = &freeRack;
  free.rackUUID = freeRack.uuid;
  free.uuid = 0x7a511004;
  free.slug.assign(lost.slug);
  free.lifetime = MachineLifetime::owned;
  free.hardware.cpu.architecture = lost.hardware.cpu.architecture;
  free.private4 = 0x0a7a5104;
  free.state = MachineState::healthy;
  free.runtimeReady = true;
  free.fragment = free.reportedFragment = 104;
  free.reportedDatacenterFragment = lost.reportedDatacenterFragment;
  free.totalLogicalCores = free.ownedLogicalCores = free.nLogicalCores_available = 8;
  free.totalMemoryMB = free.ownedMemoryMB = free.memoryMB_available = 16'384;
  free.totalStorageMB = free.ownedStorageMB = free.storageMB_available = 65'536;
  seedPlacementInventory(free, 8192, 57'344);
  free.neuron.machine = &free;
  free.neuron.isFixedFile = true;
  free.neuron.fslot = 104;
  free.neuron.connected = free.neuron.pendingSend = true;
  brain.machines.insert(&free);
  brain.machinesByUUID.insert_or_assign(free.uuid, &free);
  suite.expect(prodigyMachineReadyForScheduling(&free) && ApplicationDeployment::nFitOnMachine(&deployment, &free, 1) == 1 &&
                   deployment.canPlaceReplicaForShardGroupOnRack(0, &freeRack), "move_fixture_has_a_free_machine");
  brain.machines.erase(&lost);
  brain.machinesByUUID.erase(lost.uuid);
  lost.state = MachineState::missing;
  deployment.drainMachine(&lost, true);
  settle();
  suite.expect(!brain.memberRelocation(id) && deployment.containers.size() == 3 && deployment.nDeployedBase == 3 &&
                   deployment.state == DeploymentState::running && authorities.front().members.size() == 3 &&
                   std::all_of(deployment.containers.begin(), deployment.containers.end(),
                               [](const auto *each) { return each->state == ContainerState::healthy; }),
               "move_is_given_up_after_its_replacement_is_lost");
  brain.machines.erase(&free);
  brain.machinesByUUID.erase(free.uuid);
  brain.racks.erase(freeRack.uuid);
}

// The record that a finished or aborted move leaves names all three members.
// One whose machine is lost is replaced under that record, and only once
// nothing can still run it.
static void testLostMemberUnderServingRecord(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                             Machine *machines, Machine& spare)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  const uint128_t lostUUID = 0x7a512001;
  Machine& lost = machines[1];
  auto settle = [&] {
    for (int i = 0; i < 6; ++i)
    {
      deployment.resumeStatefulTopologyRetirement();
      while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
    }
  };
  auto spins = [&] { return countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer); };
  auto names = [&](uint128_t uuid) {
    const auto& authorities = brain.masterAuthorityRuntimeState.statefulServingAuthorities;
    return authorities.size() == 1 && authorities.front().members.size() == 3 &&
        std::any_of(authorities.front().members.begin(), authorities.front().members.end(),
                    [&](const auto& member) { return member.containerUUID == uuid; });
  };
  settle();
  if (!suite.require(brain.statefulServingDecisionExists(id) && !brain.memberRelocation(id) && names(lostUUID) &&
                         brain.refreshStatefulServingMachineCapacity({&lost, &machines[2], &machines[3], &spare}),
                     "lost_member_fixture_has_a_settled_record")) return;
  for (int i = 0; i < 4; ++i) machines[i].neuron.wBuffer.clear();
  // It reported in this term, before its connection was lost.
  auto& reported = brain.containerRetirementInventoryByMachine[lost.uuid];
  reported.authorityEpoch = brain.masterAuthorityEpoch;
  reported.ioGeneration = lost.neuron.ioGeneration++;
  lost.state = MachineState::missing;
  deployment.drainMachine(&lost, true);
  settle();
  ContainerView *replacement = nullptr;
  for (auto *member : deployment.containers) if (member->machine == &spare) replacement = member;
  suite.expect(deployment.state == DeploymentState::running && deployment.containers.size() == 3 && replacement &&
                   names(lostUUID) && !spins(),
               "lost_member_replacement_waits_while_its_machine_may_still_run_it");
  if (replacement == nullptr) return;

  brain.machines.erase(&lost);
  brain.machinesByUUID.erase(lost.uuid);
  const uint64_t generation = brain.masterAuthorityRuntimeState.generation;
  deployment.resumeStatefulTopologyRetirement();
  suite.expect(!spins() && names(replacement->uuid) && !names(lostUUID) &&
                   brain.masterAuthorityRuntimeState.generation == generation + 1,
               "lost_member_place_is_taken_durably_before_the_launch");
  settle();
  suite.expect(spins() == 1 && deployment.state == DeploymentState::running && brain.masterAuthorityRuntimeState.statefulServingAuthorities.front().phase ==
                       StatefulWorkerTopologyUpgradePhase::none,
               "lost_member_is_replaced_under_the_settled_record");
  BrainReplicatedContainerRuntimeState state;
  ContainerPlan returned;
  suite.expect(brain.captureReplicatedContainerRuntimeState(replacement, state) && brain.projectStatefulServingPlan(state.plan, spare.uuid) &&
                   (returned = state.plan, returned.uuid = lostUUID, !brain.projectStatefulServingPlan(returned, lost.uuid)),
               "lost_member_that_returns_is_not_served_beside_its_replacement");

  // The record of a single writer lets one member declare the client role.
  deployment.containerIsHealthy(replacement);
  deployment.containerIsRuntimeReady(replacement);
  settle();
  const uint64_t client = replacement->explicitStatefulMeshRoles.client;
  auto& record = brain.masterAuthorityRuntimeState.statefulServingAuthorities.front();
  auto sealed = brain.statefulServingRuntimeStates.get();
  deployment.plan.stateful.writerMode = StatefulWriterMode::localSingleWriter;
  record.allMasters = false;
  bool resealed = true;
  for (auto& member : record.members)
    for (auto& one : sealed)
      if (one.plan.uuid == member.containerUUID)
      {
        member.advertiseClient = member.containerUUID == 0x7a512002;
        brain.containers.find(member.containerUUID)->second->clientListenerPort = one.plan.advertisements.at(client).port;
        if (!member.advertiseClient) one.plan.advertisements.erase(client);
        resealed &= prodigyStatefulServingRuntimeDigest(one, member.planSHA256);
      }
  brain.statefulServingRuntimeStates = sealed;
  lost.uuid += 0x100; // Another machine takes the lost one's room.
  brain.machines.insert(&lost);
  brain.machinesByUUID.insert_or_assign(lost.uuid, &lost);
  brain.neurons.insert(&lost.neuron);
  lost.state = MachineState::healthy;
  if (!suite.require(resealed && prodigyValidateStatefulServingAuthority(record, sealed, record.revision) &&
                         brain.refreshStatefulServingMachineCapacity({&lost, &machines[2], &machines[3], &spare}),
                     "lost_member_fixture_has_a_single_writer_record")) return;
  brain.machines.erase(&machines[3]);
  brain.machinesByUUID.erase(machines[3].uuid);
  lost.neuron.wBuffer.clear();
  deployment.drainMachine(&machines[3], true);
  settle();
  suite.expect(deployment.state == DeploymentState::running && deployment.containers.size() == 3 &&
                   countQueuedNeuronFrames(lost.neuron, NeuronTopic::spinContainer) == 1 &&
                   std::count_if(record.members.begin(), record.members.end(), [](const auto& member) { return member.advertiseClient; }) == 1,
               "lost_member_of_a_single_writer_is_replaced_without_a_second_client");
}

// Then the member that the single writer's record names as its client is lost.
// Only that member declares the role, so the record has to hand it on before
// another member can serve. The lost one is replaced once nothing can still run it.
static void testLostClientUnderServingRecord(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                             Machine *machines, Machine& spare)
{
  const uint128_t clientUUID = 0x7a512002;
  Machine& lost = machines[2], & room = machines[3];
  auto settle = [&] {
    for (int i = 0; i < 6; ++i)
    {
      deployment.resumeStatefulTopologyRetirement();
      while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
    }
  };
  // The one member that the record names and that declares the role, or 0.
  auto client = [&] {
    const auto& authorities = brain.masterAuthorityRuntimeState.statefulServingAuthorities;
    uint128_t named = 0;
    if (authorities.size() != 1 || authorities.front().members.size() != 3) return named;
    for (const auto& member : authorities.front().members)
    {
      if (!member.advertiseClient) continue;
      if (named != 0) return uint128_t(0);
      named = member.containerUUID;
    }
    for (const auto *member : deployment.containers)
      if (member->advertisements.contains(member->explicitStatefulMeshRoles.client) != (member->uuid == named)) return uint128_t(0);
    return named;
  };
  for (auto *member : deployment.containers)
  {
    if (member->machine == &lost) continue;
    deployment.containerIsHealthy(member);
    deployment.containerIsRuntimeReady(member);
  }
  settle();
  const uint64_t service = StatefulMeshRoles::forShardGroup(deployment.plan.stateful, deployment.plan.config.applicationID, 0).client;
  auto holder = [&] {
    const auto *record = prodigyFindSingleHolderRecord(brain.singleHolderRuntimeState, service);
    return record && !brain.singleHolderUndurable.contains(service) ? record->holderUUID : uint128_t(0);
  };
  room.uuid += 0x100; // Another machine takes its room.
  brain.machines.insert(&room);
  brain.machinesByUUID.insert_or_assign(room.uuid, &room);
  brain.neurons.insert(&room.neuron);
  room.state = MachineState::healthy;
  for (const Machine *machine : brain.machines) brain.persistedMachineInventoryUploaded.insert(machine->uuid);
  if (!suite.require(client() == clientUUID && holder() == clientUUID && deployment.containers.size() == 3 &&
                         brain.refreshStatefulServingMachineCapacity({&machines[1], &lost, &room, &spare}),
                     "lost_client_fixture_has_a_serving_client")) return;
  for (int i = 0; i < 4; ++i) machines[i].neuron.wBuffer.clear();
  const auto& record = brain.masterAuthorityRuntimeState.statefulServingAuthorities.front();
  auto& reported = brain.containerRetirementInventoryByMachine[lost.uuid];
  reported.authorityEpoch = brain.masterAuthorityEpoch;
  reported.ioGeneration = lost.neuron.ioGeneration++;
  lost.neuron.connected = false;
  lost.state = MachineState::missing;
  deployment.drainMachine(&lost, true);
  settle();
  const auto spins = [&] { return countQueuedNeuronFrames(room.neuron, NeuronTopic::spinContainer); };
  const auto held = [&](std::string_view reason) {
    const String hold = deployment.generateReport().rolloutHold;
    return std::string_view(reinterpret_cast<const char *>(hold.data()), hold.size()).find(reason) != std::string_view::npos;
  };
  const uint128_t next = client();
  suite.expect(!brain.containers.contains(clientUUID) && next != 0 && !spins() &&
                   std::any_of(record.members.begin(), record.members.end(), [&](const auto& member) { return member.containerUUID == clientUUID; }),
               "lost_client_is_not_replaced_while_it_may_still_run");
  brain.machines.erase(&lost);
  brain.machinesByUUID.erase(lost.uuid);
  settle();
  auto serving = brain.containers.find(next);
  suite.expect(next != 0 && next != clientUUID && serving != brain.containers.end() && serving->second->machine != &room &&
                   serving->second->state == ContainerState::healthy && holder() == next,
               "client_role_moves_to_a_survivor");
  suite.expect(!held("serves no clients"), "client_role_that_moved_is_not_reported");
  suite.expect(serving != brain.containers.end() &&
                   countQueuedNeuronFrames(serving->second->machine->neuron, NeuronTopic::singleHolder) > 0,
               "survivor_that_takes_the_client_role_is_told");
  suite.expect(spins() == 1 && deployment.containers.size() == 3 && deployment.state == DeploymentState::running,
               "lost_client_is_replaced_after_its_role_moved");
}

// A consumer of another application. It keeps what its Neuron was told.
class ExternalClient final : public MeshNode
{
public:
  std::map<uint128_t, uint16_t> ports; // By the member's address.
  size_t mostAtOnce = 0;

  void advertisementPairing(uint128_t, uint128_t, uint64_t, uint16_t, bool) override {}

  void subscriptionPairing(uint128_t, uint128_t address, uint64_t, uint16_t port, uint16_t, bool activate) override
  {
    if (activate) ports[address] = port;
    else ports.erase(address);
    mostAtOnce = std::max(mostAtOnce, ports.size());
  }

  // Paired with this member alone, on the port that its process bound.
  bool only(const ContainerView *member) const
  {
    const auto port = ports.find(member->pairingAddress());
    return ports.size() == 1 && port != ports.end() && port->second >= 1024 && port->second == member->clientListenerPort;
  }
};

// The port for this service in the plan that starts the member, or 0.
static uint16_t launchedPort(const String& serialized, uint128_t memberUUID, uint64_t service)
{
  String copy = serialized;
  NeuronContainerBootstrap bootstrap = {};
  if (!BitseryEngine::deserializeSafe(copy, bootstrap) || bootstrap.plan.uuid != memberUUID ||
      bootstrap.plan.statefulMeshRoles.client != service) return 0;
  const auto own = bootstrap.plan.advertisements.find(service);
  return own == bootstrap.plan.advertisements.end() ? 0 : own->second.port;
}

static uint16_t launchedPort(NeuronView& neuron, uint128_t memberUUID, uint64_t service)
{
  uint16_t port = 0;
  forEachMessageInBuffer(neuron.wBuffer, [&](Message *message) {
    if (NeuronTopic(message->topic) != NeuronTopic::spinContainer) return;
    uint128_t replaced = 0;
    uint64_t operationID = 0;
    String bootstrap = {};
    if (ProdigyIngressValidation::decodeSpinContainer(message->args, message->terminal(), replaced, bootstrap, operationID))
      port = std::max(port, launchedPort(bootstrap, memberUUID, service));
  });
  return port;
}

// Its Neuron's answer after a reconnect: what runs there, as it was launched.
static void uploadMachineState(StreamingTestBrain& brain, Machine& machine, const ContainerPlan& running)
{
  String frame = {};
  const uint32_t header = Message::appendHeader(frame, NeuronTopic::stateUpload);
  local_container_subnet6 fragment = {};
  fragment.dpfx = brain.brainConfig.datacenterFragment;
  fragment.mpfx[0] = uint8_t(machine.fragment >> 16);
  fragment.mpfx[1] = uint8_t(machine.fragment >> 8);
  fragment.mpfx[2] = uint8_t(machine.fragment);
  Message::appendAlignedBuffer<Alignment::one>(frame, reinterpret_cast<const uint8_t *>(&fragment), sizeof(fragment));
  String plan = {};
  BitseryEngine::serialize(plan, running);
  Message::appendValue(frame, plan);
  Message::finish(frame, header);
  brain.neuronHandler(&machine.neuron, reinterpret_cast<Message *>(frame.data()));
  // Its Switchboard confirms the (empty) routes that were replayed to it.
  auto member = brain.containers.find(running.uuid);
  if (member == brain.containers.end() || member->second->wormholeRuntimePendingMachines.empty()) return;
  member->second->wormholeRuntimePendingMachines.clear();
  brain.deployments.find(member->second->deploymentID)->second->containerIsRuntimeReady(member->second);
}

// What a member's Neuron is told about the client role, in order.
struct ClientRoleFrames
{
  uint32_t withdrawnBeforeNotice = 0, pairedBeforeNotice = 0, pairedWithOthers = 0;
  Vector<ProdigySingleHolderNotice> notices;

  ClientRoleFrames(NeuronView& neuron, uint128_t memberUUID, uint64_t service, uint128_t external)
  {
    forEachMessageInBuffer(neuron.wBuffer, [&](Message *message) {
      const auto topic = NeuronTopic(message->topic);
      if (topic != NeuronTopic::singleHolder && topic != NeuronTopic::advertisementPairing &&
          topic != NeuronTopic::subscriptionPairing) return;
      uint8_t *args = message->args;
      uint128_t uuid = 0;
      Message::extractArg<ArgumentNature::fixed>(args, uuid);
      if (uuid != memberUUID) return;
      if (topic == NeuronTopic::singleHolder)
      {
        String body = {};
        ProdigySingleHolderNotice notice = {};
        Message::extractToStringView(args, body);
        if (prodigyDecodeSingleHolderNotice(body.data(), body.size(), notice)) notices.push_back(notice);
        return;
      }
      String body;
      body.assign(args, uint64_t(message->terminal() - args));
      ProdigyWire::NeuronPairingControl control = {};
      if (!ProdigyWire::deserializeNeuronPairingControlPayload(body.data(), body.size(), control)) return;
      const bool client = topic == NeuronTopic::advertisementPairing && control.service == service && control.address == external;
      if (client && control.activate) ++pairedWithOthers;
      if (!notices.empty()) return;
      if (control.activate) ++pairedBeforeNotice;
      else if (client) ++withdrawnBeforeNotice;
    });
  }
};

// Only the member that the record names declares the client role, so the
// single-holder controller has nobody to choose when that member's machine is
// silent. It still decides that the member loses the role, and the record
// follows. The old process may run all the time.
static void testServingRecordFollowsTheSingleHolder(TestSuite& suite, StreamingTestBrain& brain,
                                                    ApplicationDeployment& deployment, Machine& room)
{
  const uint64_t service = StatefulMeshRoles::forShardGroup(deployment.plan.stateful, deployment.plan.config.applicationID, 0).client;
  auto persist = [&] { while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true); };
  auto settle = [&] {
    for (int i = 0; i < 6; ++i)
    {
      brain.resumeStatefulTopologyRetirements();
      persist();
    }
  };
  auto record = [&]() -> const ProdigyStatefulServingAuthority& { return brain.masterAuthorityRuntimeState.statefulServingAuthorities.front(); };
  auto named = [&] {
    for (const auto& member : record().members) if (member.advertiseClient) return member.containerUUID;
    return uint128_t(0);
  };
  auto holder = [&] {
    const auto *held = prodigyFindSingleHolderRecord(brain.singleHolderRuntimeState, service);
    return held && !brain.singleHolderUndurable.contains(service) ? held->holderUUID : uint128_t(0);
  };
  auto generation = [&] { return prodigyFindSingleHolderRecord(brain.singleHolderRuntimeState, service)->generation; };
  auto hold = [&](std::string_view reason) {
    const String text = deployment.generateReport().rolloutHold;
    return std::string_view(reinterpret_cast<const char *>(text.data()), text.size()).find(reason) != std::string_view::npos;
  };
  auto lose = [&](Machine& machine, int64_t forMs) {
    machine.neuron.connected = false;
    brain.singleHolderStreamLostAtMs.insert_or_assign(machine.uuid, brain.singleHolderNowMs() - forMs);
    brain.reconcileAllSingleHolderServices();
  };
  const int64_t grace = prodigyBrainSingleHolderStreamLossGraceMs;
  deployment.plan.minimumSubscriberCapacity = 64;
  // The retirements of the earlier cases are over. An open one would need
  // authenticated Neurons, which this fixture does not have.
  brain.masterAuthorityRuntimeState.taskExecutions.erase(prodigyContainerRetirementJournalExecutionID);

  for (auto *member : deployment.containers)
    if (member->machine == &room)
    {
      // A process learns its ports only when it starts.
      const uint16_t port = launchedPort(room.neuron, member->uuid, service);
      BrainReplicatedContainerRuntimeState state;
      suite.expect(port >= 1024 && !member->advertisements.contains(service) &&
                       brain.captureReplicatedContainerRuntimeState(member, state) && !state.plan.advertisements.contains(service),
                   "replacement_binds_a_client_listener_that_nothing_offers");
      suite.expect(member->clientListenerPort == port, "brain_knows_the_listener_of_a_replacement");
      deployment.containerIsHealthy(member);
      deployment.containerIsRuntimeReady(member);
    }
  settle();
  // What starts each member again, whether or not it has the role now.
  auto restated = [&] {
    std::map<uint128_t, uint16_t> ports;
    for (auto *member : deployment.containers)
    {
      Vector<String> bootstraps;
      if (!brain.collectNeuronStateUploadBootstraps(member->machine, bootstraps)) continue;
      for (const String& bootstrap : bootstraps)
        if (const uint16_t port = launchedPort(bootstrap, member->uuid, service)) ports[member->uuid] = port;
    }
    return ports;
  };
  const auto listeners = restated();
  suite.expect(listeners.size() == 3 && std::all_of(deployment.containers.begin(), deployment.containers.end(), [&](const auto *member) {
                 return listeners.contains(member->uuid) && listeners.at(member->uuid) == member->clientListenerPort;
               }), "every_member_is_started_again_with_its_client_listener");
  ExternalClient client = {};
  client.applicationID = 996;
  client.meshAddress = 0x7a51996;
  client.remainingSubscriberCapacity = 64;
  brain.reservedApplicationNamesByID[996].assign("ExternalClient"_ctv);
  brain.reservedApplicationNamesByID[deployment.plan.config.applicationID].assign("SingleWriterStore"_ctv);
  client.subscriptions.insert_or_assign(service, Subscription(service, ContainerState::scheduled, ContainerState::destroying, SubscriptionNature::all));
  brain.mesh->subscribe(service, &client, SubscriptionNature::all, true);
  auto found = brain.containers.find(named());
  if (!suite.require(deployment.containers.size() == 3 && found != brain.containers.end() && holder() == found->first &&
                         client.only(found->second) && !found->second->heldAdvertisementPairings.empty() &&
                         std::all_of(deployment.containers.begin(), deployment.containers.end(), [](const auto *member) {
                           return member->state == ContainerState::healthy && member->runtimeReady;
                         }), "client_role_fixture_serves_an_external_client")) return;
  ContainerView *old = found->second;
  const uint128_t oldUUID = old->uuid;
  Machine& silent = *old->machine;
  Vector<ContainerView *> others = {};
  for (auto *member : deployment.containers) if (member != old) others.push_back(member);
  // Its Neuron keeps the plan of its launch, with the role and this pairing.
  const ContainerPlan running = old->generatePlan(deployment.plan, deployment.nShardGroups);
  const uint64_t revision = record().revision;

  lose(silent, grace / 2);
  settle();
  suite.expect(named() == oldUUID && holder() == oldUUID && client.only(old) && record().revision == revision,
               "short_stream_loss_keeps_the_client_role");
  silent.neuron.connected = true;
  brain.reconcileAllSingleHolderServices();

  // A lone Brain that hears nobody may be the one that is cut off.
  const auto heard = std::exchange(brain.loneBrainHearsMachinesSinceMs, 0);
  lose(silent, grace + 1);
  settle();
  suite.expect(named() == oldUUID && holder() == oldUUID && client.only(old) && record().revision == revision,
               "lone_brain_in_doubt_keeps_the_client_role");
  brain.loneBrainHearsMachinesSinceMs = 1; // its own network is fine

  // It returns after it has lost the role and before the record moved.
  lose(silent, grace + 1);
  suite.expect(client.ports.empty() && holder() == 0, "long_stream_loss_ends_the_clients_first");
  persist();
  const uint64_t released = generation();
  silent.neuron.connected = true;
  silent.neuron.wBuffer.clear();
  uploadMachineState(brain, silent, running);
  {
    ClientRoleFrames told(silent.neuron, oldUUID, service, client.pairingAddress());
    suite.expect(told.withdrawnBeforeNotice == 1 && told.pairedBeforeNotice == 0 && told.pairedWithOthers == 0 && !told.notices.empty() &&
                     told.notices.front().generation == released && !told.notices.front().isHolder,
                 "member_that_returns_early_first_learns_that_it_lost_the_role");
  }
  settle();
  suite.expect(named() == oldUUID && holder() == oldUUID && client.only(old) && generation() > released,
               "member_that_returns_before_the_record_moved_takes_the_role_again");

  // No survivor can serve, so the role stays, and the report says why.
  for (auto *member : others) member->runtimeReady = false;
  lose(silent, grace + 1);
  settle();
  suite.expect(named() == oldUUID && holder() == 0 && client.ports.empty() && record().revision == revision,
               "client_role_stays_without_an_eligible_survivor");
  suite.expect(hold("serves no clients") && hold("its machine is not connected") && hold("no other member can serve"),
               "client_role_without_an_eligible_survivor_is_reported");

  // A master does not name a member before it knows what that one listens on.
  others.front()->runtimeReady = true;
  brain.persistedMachineInventoryUploaded.erase(others.front()->machine->uuid);
  settle();
  suite.expect(named() == oldUUID && hold("no other member can serve"), "client_role_waits_for_the_inventory_of_the_next_member");
  others.front()->runtimeReady = false;
  brain.persistedMachineInventoryUploaded.insert(others.front()->machine->uuid);

  // The master changes before the record moved. The new one knows the durable
  // state and has not seen the old member's machine.
  brain.loadSingleHolderRuntimeState(Vector<ProdigySingleHolderRecord>(brain.singleHolderRuntimeState));
  old->singleHolderStreamDemoted = false;
  brain.reconcileAllSingleHolderServices();
  settle();
  suite.expect(named() == oldUUID && holder() == 0 && hold("its machine is not connected"), "new_master_keeps_a_role_that_nobody_can_take");
  old->singleHolderStreamDemoted = true;
  others.front()->runtimeReady = true;
  suite.expect(hold("another member is taking the role"), "client_role_that_can_move_is_reported");
  for (auto *member : others) member->machine->neuron.wBuffer.clear();
  brain.resumeStatefulTopologyRetirements();
  suite.expect(record().revision > revision && named() == others.front()->uuid && client.ports.empty() && holder() == 0 &&
                   !others.front()->advertisements.contains(service), "next_member_waits_until_the_record_is_durable");
  persist();
  brain.resumeStatefulTopologyRetirements();
  suite.expect(client.ports.empty(), "next_member_waits_until_the_holder_is_durable");
  settle();
  ContainerView *next = others.front();
  suite.expect(restated() == listeners, "moved_client_role_does_not_change_how_members_start");
  suite.expect(named() == next->uuid && holder() == next->uuid && client.only(next) && !hold("serves no clients") &&
                   deployment.containers.size() == 3 && brain.containers.contains(oldUUID),
               "client_role_moves_after_a_long_stream_loss");

  // The old member's machine returns. Its process still has its client.
  auto returns = [&](bool newMaster, bool collecting, const char *first, const char *after) {
    if (newMaster)
    {
      auto *view = brain.containers.find(oldUUID)->second;
      brain.mesh->stopAllSubscriptions(view);
      brain.mesh->stopAllAdvertisments(view);
      silent.removeContainerIndexEntry(view->deploymentID, view);
      deployment.containers.erase(view);
      while (deployment.containersByShardGroup.eraseEntry(0, view)) {}
      brain.containers.erase(oldUUID);
      delete view;
      brain.loadSingleHolderRuntimeState(Vector<ProdigySingleHolderRecord>(brain.singleHolderRuntimeState));
    }
    silent.neuron.connected = true;
    silent.neuron.wBuffer.clear();
    brain.recoveringPersistedNeuronInventory = collecting;
    brain.recoveredNeuronPairingsUnified = false;
    uploadMachineState(brain, silent, running);
    if (collecting)
    {
      brain.recoveringPersistedNeuronInventory = false;
      brain.reconcileAllSingleHolderServices();
    }
    ClientRoleFrames told(silent.neuron, oldUUID, service, client.pairingAddress());
    suite.expect(told.withdrawnBeforeNotice == 1 && told.pairedBeforeNotice == 0 && told.pairedWithOthers == 0 && !told.notices.empty() &&
                     told.notices.front().generation == generation() && !told.notices.front().isHolder, first);
    settle();
    auto view = brain.containers.find(oldUUID);
    suite.expect(view != brain.containers.end() && !view->second->advertisements.contains(service) &&
                     view->second->clientListenerPort == running.advertisements.at(service).port &&
                     !view->second->heldAdvertisementPairings.contains(client.pairingAddress()) &&
                     named() == next->uuid && holder() == next->uuid && client.only(next), after);
    silent.neuron.connected = false;
  };
  returns(false, false, "member_that_returns_loses_its_clients_and_the_role", "member_that_returns_stays_without_the_role");
  returns(true, false, "member_that_returns_to_a_new_master_loses_its_clients_and_the_role",
          "member_that_returns_to_a_new_master_stays_without_the_role");
  returns(true, true, "member_that_a_new_master_recovers_loses_its_clients_and_the_role",
          "member_that_a_new_master_recovers_stays_without_the_role");
  silent.neuron.connected = true;

  // A holder that crashes loses the role as well, and does not get it back
  // when it recovers.
  for (auto *member : others) member->runtimeReady = true;
  next->state = ContainerState::crashedRestarting;
  deployment.handleContainerStateChange(next, false);
  settle();
  const uint128_t third = named();
  suite.expect(third != 0 && third != next->uuid && holder() == third && client.only(brain.containers.find(third)->second),
               "client_role_leaves_a_member_that_crashes");
  deployment.containerIsHealthy(next);
  settle();
  suite.expect(named() == third && holder() == third && !next->advertisements.contains(service),
               "member_that_recovers_does_not_take_the_role_back");
  suite.expect(client.mostAtOnce == 1, "client_never_has_two_members");
  brain.mesh->stopSubscription(service, &client, SubscriptionNature::all, false);
  brain.loneBrainHearsMachinesSinceMs = heard;
}

// A member's store is stale. Its group has a settled record, which has no room
// for a repair beside the three members. After a change of the master the
// deployment is not known to run while a member is not healthy.
// The first member that a rollout updates in place is not healthy in time. It
// returns to the predecessor, whose record still names it.
static void testRecordedMemberReturnsFromAnUpdate(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                                  ApplicationDeployment& successor, bool underNewMaster)
{
  while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
  ContainerView *member = nullptr;
  for (auto *each : successor.containers) if (each->inPlaceUpdateReceiptPending) member = each;
  if (!suite.require(member && successor.inPlaceAdoptions.contains(member->uuid) &&
                         countQueuedNeuronFrames(member->machine->neuron, NeuronTopic::updateContainerInPlace) == 1,
                     "rollback_fixture_updates_a_recorded_member")) return;
  const auto sealed = std::find_if(brain.statefulServingRuntimeStates.begin(), brain.statefulServingRuntimeStates.end(),
      [&](const auto& state) { return state.plan.uuid == member->uuid; });
  if (!suite.require(sealed != brain.statefulServingRuntimeStates.end(), "rollback_fixture_has_a_sealed_plan")) return;
  const ContainerPlan before = sealed->plan;
  const auto records = brain.masterAuthorityRuntimeState.statefulServingAuthorities;
  // A resize of its own version was open when the update took the member.
  const ApplicationConfig& grant = deployment.plan.config;
  const uint16_t cores = uint16_t(applicationSharedCPUCoreHint(grant));
  bool assigned = false;
  member->deploymentID = grant.deploymentID();
  const uint64_t deltaID = brain.resizeDeltaIDFor(member, cores, grant.memoryMB, grant.storageMB, false, assigned);
  member->deploymentID = successor.plan.config.deploymentID();
  ProdigyDeploymentTargetTestAccess::expectResize(deployment, member->uuid);
  successor.containerInPlaceUpdateReceipt(member, ContainerInPlaceUpdateResult::stopping, String());
  successor.containerInPlaceUpdateReceipt(member, ContainerInPlaceUpdateResult::applied, String());
  if (underNewMaster)
  {
    // It holds the durable operation, but not what the view declared before.
    ProdigyStatefulInPlaceUpdateOperation operation = {};
    operation.successorDeploymentID = successor.plan.config.deploymentID();
    operation.predecessorDeploymentID = deployment.plan.config.deploymentID();
    operation.containerUUID = member->uuid;
    operation.machineUUID = member->machine->uuid;
    successor.inPlaceAdoptions.erase(member->uuid);
    successor.recoverAppliedInPlaceUpdate(member, operation);
  }
  member->machine->neuron.wBuffer.clear();
  successor.inPlaceAdoptions.find(member->uuid)->second.healthDueMs = 0;
  successor.inPlaceHealthDeadlineExpired();
  suite.expect(countQueuedNeuronFrames(member->machine->neuron, NeuronTopic::updateContainerInPlace) == 1 &&
                   successor.inPlaceRollbackTargets(member, deployment.plan.config.deploymentID()), "recorded_member_is_rolled_back_in_place");
  if (!successor.inPlaceRollbackTargets(member, deployment.plan.config.deploymentID())) return;
  NeuronContainerBootstrap bootstrap;
  String command = successor.inPlaceAdoptions.find(member->uuid)->second.bootstrap;
  const bool read = BitseryEngine::deserializeSafe(command, bootstrap);
  const uint64_t client = StatefulMeshRoles::forShardGroup(deployment.plan.stateful, deployment.plan.config.applicationID, member->shardGroup).client;
  auto samePorts = [&](const auto& advertisements, bool listener) {
    return advertisements.size() == before.advertisements.size() + (listener && !before.advertisements.contains(client)) &&
        std::all_of(before.advertisements.begin(), before.advertisements.end(), [&](const auto& entry) {
          const auto found = advertisements.find(entry.first);
          return found != advertisements.end() && found->second.port == entry.second.port;
        });
  };
  suite.expect(read && bootstrap.plan.config.deploymentID() == deployment.plan.config.deploymentID() &&
                   samePorts(bootstrap.plan.advertisements, true) && bootstrap.plan.advertisements.contains(client),
               "rolled_back_member_starts_with_its_recorded_ports_and_a_client_listener");
  successor.containerInPlaceRollbackReceipt(member, ContainerInPlaceUpdateResult::stopping, String());
  successor.containerInPlaceRollbackReceipt(member, ContainerInPlaceUpdateResult::applied, String());
  while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
  suite.expect(deployment.containers.contains(member) && member->deploymentID == deployment.plan.config.deploymentID() &&
                   samePorts(member->advertisements, false) && member->clientListenerPort &&
                   brain.masterAuthorityRuntimeState.statefulServingAuthorities.size() == records.size() &&
                   brain.masterAuthorityRuntimeState.statefulServingAuthorities.front().members.size() == 3,
               "rolled_back_member_serves_what_its_record_says");

  // An earlier case can have reconnected this Neuron. The Brain takes a resize
  // answer only from a stream whose bundle it has checked.
  member->machine->neuron.verifiedInstalledBundleIOGeneration = member->machine->neuron.ioGeneration;
  member->machine->neuron.verifiedInstalledBundleAuthorityEpoch = brain.masterAuthorityEpoch;
  // Its Neuron gave the resize up when it replaced the process. The process
  // that the rollback started runs on the target, so the answer ends the wait.
  auto adjustments = [&] { return countQueuedNeuronFrames(member->machine->neuron, NeuronTopic::adjustContainerResources); };
  const auto adjustedBefore = adjustments();
  const uint32_t refusals = deployment.statefulResizeRefusalReports;
  deployment.containerIsHealthy(member);
  deployment.containerIsRuntimeReady(member);
  durableResizeRequests(brain);
  const bool asked = assigned && adjustedBefore == 0 && adjustments() == 1 &&
      ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, member->uuid);
  String reason = {};
  reason.assign("an in-place update replaced the deployment"_ctv);
  (void)sendResizeAdoptionReply(brain, *member->machine, member->uuid, cores, grant.memoryMB, grant.storageMB, false, deltaID,
                                ProdigyResizeOutcome::failed, reason);
  durableResizeRequests(brain);
  suite.expect(asked && !ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, member->uuid) &&
                   !brain.resizeAdoptionOutstanding(member->uuid) && deployment.statefulResizeRefusalReports == refusals,
               "rolled_back_member_ends_the_resize_that_the_update_interrupted");
}

enum class StaleMember : uint8_t { alone, underNewMaster, besideRollout };

static void testStaleMemberUnderServingRecord(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                              StaleMember event)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  const uint64_t service = StatefulMeshRoles::forShardGroup(deployment.plan.stateful, deployment.plan.config.applicationID, 0).client;
  const bool single = deployment.plan.stateful.writerMode != StatefulWriterMode::allMasters;
  auto settle = [&] {
    for (int i = 0; i < 6; ++i)
    {
      brain.retryBrainPeerWork();
      while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
    }
  };
  auto record = [&]() -> const ProdigyStatefulServingAuthority& { return brain.masterAuthorityRuntimeState.statefulServingAuthorities.front(); };
  auto names = [&](uint128_t uuid) {
    return std::any_of(record().members.begin(), record().members.end(), [&](const auto& member) { return member.containerUUID == uuid; });
  };
  auto contains = [](const String& text, std::string_view part) {
    return std::string_view(reinterpret_cast<const char *>(text.data()), text.size()).find(part) != std::string_view::npos;
  };
  auto held = [&](std::string_view reason) {
    const String hold = deployment.generateReport().rolloutHold;
    return contains(hold, "has a stale store") && contains(hold, reason);
  };
  brain.masterAuthorityRuntimeState.taskExecutions.erase(prodigyContainerRetirementJournalExecutionID);
  for (Machine *machine : brain.machines)
  {
    machine->state = MachineState::healthy;
    brain.persistedMachineInventoryUploaded.insert(machine->uuid);
    auto& reported = brain.containerRetirementInventoryByMachine[machine->uuid];
    reported = {};
    reported.authorityEpoch = brain.masterAuthorityEpoch;
    reported.ioGeneration = machine->neuron.ioGeneration;
  }
  settle();
  for (Machine *machine : brain.machines) (void)brain.refreshStatefulServingMachineCapacity({machine});
  ContainerView *stale = nullptr;
  for (const auto& member : record().members)
    if (const auto live = brain.containers.find(member.containerUUID); live != brain.containers.end() && (!stale || (single && member.advertiseClient)))
      stale = live->second;
  Vector<ContainerView *> others;
  for (auto *member : deployment.containers) if (member != stale) others.push_back(member);
  if (!suite.require(stale && others.size() == 2 && record().phase == StatefulWorkerTopologyUpgradePhase::none && record().members.size() == 3 &&
                         stale->state == ContainerState::healthy && deployment.state == DeploymentState::running &&
                         std::all_of(others.begin(), others.end(), [](const auto *member) {
                           return member->state == ContainerState::healthy && member->runtimeReady;
                         }) && !deployment.statefulGroupMajorityRefusal(others[1]).size() && !brain.statefulMemberMoveRefusal(others[1], false).size(),
                     "stale_member_fixture_has_a_whole_group")) return;
  const auto withoutFirst = [&](const ContainerView *member) { return member != others[0]; };
  suite.expect(deployment.statefulStoreState(withoutFirst) == StatefulStoreState::serves, "two_members_serve_before_one_reports_a_stale_store");
  const uint128_t staleUUID = stale->uuid;
  Machine& machine = *stale->machine;
  for (Machine *each : brain.machines) each->neuron.wBuffer.clear();
  auto kills = [&] { return countQueuedNeuronFrames(machine.neuron, NeuronTopic::killContainer); };
  auto spins = [&] {
    uint32_t count = 0;
    for (Machine *each : brain.machines) count += countQueuedNeuronFrames(each->neuron, NeuronTopic::spinContainer);
    return count;
  };
  stale->statefulReseedControlGeneration = machine.neuron.ioGeneration;
  stale->statefulReseedAuthorityEpoch = brain.masterAuthorityEpoch;
  stale->statefulReseedCrashCount = stale->nCrashes;

  ApplicationDeployment *successor = nullptr;
  if (event == StaleMember::besideRollout)
  {
    for (Machine *each : brain.machines)
    {
      each->neuron.reportedBinaryVersion = ProdigyBinaryVersion;
      each->neuron.reportedBinaryVersionIOGeneration = each->neuron.ioGeneration;
    }
    // Only a member that can be replaced by itself delays a rollout.
    const bool waits = brain.staleMemberDelaysRollout(&deployment);
    others[0]->statefulReseedControlGeneration = others[0]->machine->neuron.ioGeneration;
    others[0]->statefulReseedAuthorityEpoch = brain.masterAuthorityEpoch;
    others[0]->statefulReseedCrashCount = others[0]->nCrashes;
    const bool twoStale = brain.staleMemberDelaysRollout(&deployment);
    others[0]->statefulReseedControlGeneration = 0;
    others[1]->machine->neuron.connected = false;
    const bool disconnected = brain.staleMemberDelaysRollout(&deployment);
    others[1]->machine->state = MachineState::missing;
    const bool missing = brain.staleMemberDelaysRollout(&deployment);
    others[1]->machine->state = MachineState::healthy;
    others[1]->machine->neuron.connected = true;
    suite.expect(waits && disconnected && !twoStale && !missing, "only_a_replaceable_stale_member_delays_a_rollout");

    successor = new ApplicationDeployment();
    successor->plan = deployment.plan;
    ++successor->plan.config.versionID;
    successor->plan.canaryCount = 0;
    successor->plan.moveConstructively = successor->plan.stateful.allowUpdateInPlace = true;
    successor->previous = &deployment;
    deployment.next = successor;
    const uint64_t successorID = successor->plan.config.deploymentID();
    brain.deploymentPlans.insert_or_assign(successorID, successor->plan);
    brain.deployments.insert_or_assign(successorID, successor);
    brain.deploymentsByApp.insert_or_assign(successor->plan.config.applicationID, successor);
    deployment.rollForward();
  }
  auto queued = [&] {
    return !successor || (successor->state == DeploymentState::waitingToDeploy && successor->containers.empty() &&
                          deployment.state == DeploymentState::running &&
                          contains(successor->generateReport().rolloutHold, "has replaced a member whose store is stale"));
  };
  suite.expect(queued(), "rollout_waits_for_the_replacement_of_a_stale_member");
  if (!queued()) return;

  const auto *head = successor ? successor : &deployment;
  suite.expect(head->statefulStoreState([](const ContainerView *) { return true; }) == StatefulStoreState::serves &&
                   head->statefulStoreState(withoutFirst) == StatefulStoreState::lost,
               "stale_member_cannot_complete_a_serving_majority_even_during_rollout");

  if (!successor)
  {
    suite.expect(contains(brain.statefulMemberMoveRefusal(others[1], false), "has a stale store"),
                 "no_member_leaves_a_group_whose_other_member_is_stale");
    others[0]->runtimeReady = false;
    settle();
    suite.expect(!kills() && brain.containers.contains(staleUUID) && names(staleUUID) && held("the two others are not both serving"),
                 "stale_member_stays_and_is_reported_without_two_holders");
    suite.expect(deployment.statefulGroupMajorityRefusal(others[1]).size() > 0, "stale_member_counts_for_no_majority");
    if (single)
    {
      const auto *holder = prodigyFindSingleHolderRecord(brain.singleHolderRuntimeState, service);
      suite.expect(holder && holder->holderUUID == others[1]->uuid && !stale->advertisements.contains(service) &&
                       others[1]->advertisements.contains(service), "stale_member_loses_the_client_role");
    }
    others[0]->runtimeReady = true;
    deployment.statefulWorkerTopologyUpgradePending = true;
    brain.replaceStaleServingMembers();
    suite.require(!kills() && brain.containers.contains(staleUUID) && held("still being changed"), "stale_member_stays_while_an_upgrade_starts");
    deployment.statefulWorkerTopologyUpgradePending = false;
  }

  if (event == StaleMember::underNewMaster)
  {
    stale->state = ContainerState::scheduled;
    deployment.state = DeploymentState::none;
    deployment.recoveredCountersRebuilt = true;
  }
  settle();
  suite.expect(kills() == 1 && !spins() && names(staleUUID) && std::count(deployment.containers.begin(), deployment.containers.end(), stale) == 0,
               "stale_member_stops_before_its_replacement_starts");
  suite.expect(queued(), "rollout_waits_while_the_place_of_a_stale_member_is_empty");
  String buffer;
  brain.neuronHandler(&machine.neuron, buildNeuronMessage(buffer, NeuronTopic::killContainer, uint128_t(staleUUID)));
  settle();
  ContainerView *replacement = nullptr;
  for (auto *member : deployment.containers) if (member != others[0] && member != others[1]) replacement = member;
  suite.expect(!brain.containers.contains(staleUUID) && replacement && !names(staleUUID) && names(replacement->uuid) && spins() == 1 &&
                   deployment.containers.size() == 3 && brain.masterAuthorityRuntimeState.statefulServingAuthorities.size() == 1 &&
                   record().phase == StatefulWorkerTopologyUpgradePhase::none && record().members.size() == 3,
               "stale_member_is_replaced_under_the_settled_record");
  if (replacement == nullptr) return;
  suite.expect(queued(), "rollout_waits_while_the_replacement_of_a_stale_member_starts");
  suite.expect(std::count_if(record().members.begin(), record().members.end(), [](const auto& member) { return member.advertiseClient; }) == (single ? 1 : 3) &&
                   replacement->advertisements.contains(service) == !single, "replacement_of_a_stale_member_adds_no_client_to_a_single_writer");
  deployment.containerIsHealthy(replacement);
  deployment.containerIsRuntimeReady(replacement);
  settle();
  if (successor)
  {
    suite.expect(deployment.state == DeploymentState::decommissioning && successor->state == DeploymentState::deploying &&
                     successor->containers.size() == 1 && (*successor->containers.begin())->inPlaceUpdateReceiptPending,
                 "rollout_starts_once_a_stale_member_was_replaced");
    testRecordedMemberReturnsFromAnUpdate(suite, brain, deployment, *successor, single);
    return;
  }
  suite.expect(deployment.state == DeploymentState::running && brain.statefulServingDecisionExists(id) &&
                   !deployment.statefulGroupMajorityRefusal(others[1]).size() && !held(""),
               "group_is_whole_after_a_stale_member_was_replaced");
}

// A rollout starts while the member of a drained machine moves. Each machine
// holds one member, so only the spare that the move took can start the rollout.
static void testRolloutGivesUpAnOpenMove(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                         Machine *machines, ContainerView *source)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  Machine& drained = machines[0], & spare = machines[3];
  auto settle = [&] {
    for (int i = 0; i < 6; ++i)
    {
      deployment.resumeStatefulTopologyRetirement();
      while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
    }
  };
  deployment.state = DeploymentState::running;
  deployment.recomputeStatefulBaseTargetFromShardGroups();
  deployment.nDeployedBase = deployment.nHealthyBase = 3;
  brain.deploymentPlans.insert_or_assign(id, deployment.plan);
  const uint32_t memberMB = deployment.plan.config.totalMemoryMB();
  for (int i = 1; i < 4; ++i) machines[i].totalMemoryMB = machines[i].ownedMemoryMB = memberMB + memberMB / 2;
  for (auto *each : deployment.containers) each->reconcileMeshAgainstState(false); // They offer a seed.
  (void)brain.refreshStatefulServingMachineCapacity({&drained, &machines[1], &machines[2], &spare});
  drained.state = MachineState::updatingOS;
  (void)brain.prepareMemberRelocations(&deployment, source, &spare, deployment.plan.config, {});
  settle();
  const auto *move = brain.memberRelocation(id);
  if (!suite.require(move && move->relocationMachineUUID == spare.uuid && deployment.containers.size() == 4 &&
                         countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer) == 1 &&
                         spare.memoryMB_available < int32_t(memberMB), "rollout_fixture_has_an_open_move")) return;
  const uint128_t replacementUUID = move->replacementContainerUUID;
  for (int i = 0; i < 4; ++i) machines[i].neuron.wBuffer.clear();

  auto *successor = new ApplicationDeployment();
  successor->plan = deployment.plan;
  ++successor->plan.config.versionID;
  successor->plan.canaryCount = 0;
  successor->previous = &deployment;
  deployment.next = successor;
  const uint64_t successorID = successor->plan.config.deploymentID();
  brain.deploymentPlans.insert_or_assign(successorID, successor->plan);
  brain.deployments.insert_or_assign(successorID, successor);
  brain.deploymentsByApp.insert_or_assign(successor->plan.config.applicationID, successor);
  suite.expect(brain.memberRelocationYieldsToRollout(&deployment), "open_move_yields_to_a_rollout");
  brain.containers.erase(source->uuid);
  suite.expect(!brain.memberRelocationYieldsToRollout(&deployment), "move_that_cannot_be_given_up_holds_no_rollout");
  brain.containers.insert_or_assign(source->uuid, source);

  // Admission queues it while the replacement starts. That one's health ends
  // the wait, and the rollout is due.
  suite.require(deployment.nSuspended > 0, "rollout_fixture_waits_for_the_replacement");
  successor->state = DeploymentState::waitingToDeploy;
  ContainerView *replacement = brain.containers.find(replacementUUID)->second;
  deployment.containerIsHealthy(replacement);
  deployment.containerIsRuntimeReady(replacement);
  suite.expect(deployment.nSuspended == 0 && successor->state == DeploymentState::waitingToDeploy &&
                   successor->containers.empty() && deployment.state == DeploymentState::running,
               "rollout_waits_until_the_move_is_given_up");
  settle();
  suite.expect(countQueuedNeuronFrames(spare.neuron, NeuronTopic::killContainer) == 1 && successor->containers.empty(),
               "rollout_stops_the_replacement_of_the_move");
  brain.completeContainerDestructionAcknowledgement(replacementUUID);
  suite.require(!brain.pendingRuntimePersistence.empty(), "rollout_fixture_records_the_retirement");
  deployment.resumeStatefulTopologyRetirement();
  suite.expect(brain.memberRelocation(id) && successor->containers.empty(), "rollout_waits_while_a_revision_is_not_durable");
  settle();
  suite.expect(!brain.memberRelocation(id) && deployment.state == DeploymentState::decommissioning &&
                   source->state == ContainerState::healthy, "rollout_starts_after_the_move");
  suite.expect(successor->containers.size() == 1 && (*successor->containers.begin())->machine == &spare &&
                   countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer) == 1,
               "rollout_takes_the_room_of_the_move");
  drained.state = MachineState::healthy;
}

// Turns the fixture's only Brain into the elected master of three. One of the
// others is connected. The third was gone before this master took over, so it
// has proved nothing to it.
struct ElectedMasterOfThree
{
  StreamingTestBrain& brain;
  Machine machine = {};
  BrainView peer = {};
  ProdigyTransportTLSStream transport = {};
  bool connected = false;

  explicit ElectedMasterOfThree(StreamingTestBrain& master) : brain(master)
  {
    const uint128_t selfUUID = thisNeuron->uuid;
    brain.nBrains = 3;
    brain.brainConfig.clusterUUID = 0x7a514200;
    brain.boottimens = 751'142'000;
    brain.transportCredentialBootstrapRequired = brain.hasCompletedInitialMasterElection = true;
    brain.masterAuthorityRuntimeState.hasCompletedInitialMasterElection = true;
    auto& root = brain.masterAuthorityRuntimeState.transportCredentialAuthorityRoot;
    root.authorityEpoch = 71;
    root.keyEpoch = 72;
    root.authorityGeneration = 1;
    std::fill_n(root.root, sizeof(root.root), uint8_t(0x7a));
    ProdigyTransportCredentialEnrollment enrolled = {};
    enrolled.operationUUID = 0x7a514300;
    enrolled.nodeUUID = selfUUID;
    enrolled.clusterUUID = brain.brainConfig.clusterUUID;
    enrolled.authorityEpoch = root.authorityEpoch;
    enrolled.keyEpoch = root.keyEpoch;
    enrolled.authorityGeneration = 1;
    enrolled.role = ProdigyTransportCredentialNodeRole::brain;
    enrolled.state = ProdigyTransportCredentialEnrollmentState::active;
    brain.masterAuthorityRuntimeState.transportCredentialEnrollments.push_back(enrolled);
    for (uint128_t uuid : {uint128_t(0x7a514102), uint128_t(0x7a514103)})
    {
      ClusterMachine member = {};
      member.uuid = uuid;
      member.isBrain = true;
      brain.authoritativeTopology.machines.push_back(member);
    }
    machine.uuid = peer.uuid = 0x7a514102;
    machine.isBrain = true;
    peer.machine = &machine;
    peer.boottimens = 751'142'001;
    peer.ioGeneration = peer.transportEpoch = 1;
    peer.version = ProdigyBinaryVersion;
    peer.connected = peer.isFixedFile = peer.registrationFresh = true;
    peer.fslot = 62;
    peer.existingMasterUUID = selfUUID;
    std::array<uint8_t, 32> psk = {};
    psk.fill(0x7a);
    reserveTransportStream(peer);
    reserveTransportStream(transport);
    connected = peer.beginTransportAEGIS(false, psk.data(), "relocation-peer"_ctv, selfUUID, peer.uuid) &&
        transport.beginTransportAEGIS(true, psk.data(), "relocation-peer"_ctv, peer.uuid, selfUUID) &&
        completeTransportHandshake(peer, transport);
    peer.containerRetirementCapabilityAcknowledged = peer.statefulServingAuthorityCapabilityAcknowledged = true;
    peer.memberRelocationCapabilityAcknowledged = peer.sequentialRelocationCapabilityAcknowledged = true;
    peer.lateLaunchHealthGraceCapabilityAcknowledged = true;
    peer.containerRetirementCapabilityUUID = peer.uuid;
    peer.containerRetirementCapabilityBootNs = peer.boottimens;
    peer.containerRetirementCapabilityIOGeneration = peer.ioGeneration;
    brain.brains.insert(&peer);
    brain.noteProvenBrainCapabilities(&peer);
  }

  ~ElectedMasterOfThree()
  {
    brain.brains.erase(&peer);
    peer.machine = nullptr;
    brain.authoritativeTopology.machines.resize(1);
    brain.transportCredentialBootstrapRequired = false;
    brain.nBrains = 1;
  }

  void acknowledge()
  {
    String serialized = {}, digest = {};
    connected = connected && brain.serializeCurrentMasterAuthorityTransition(serialized, digest);
    brain.noteMasterAuthorityTransitionSentToPeer(&peer, brain.masterAuthorityRuntimeState, digest);
    ProdigyMasterAuthorityStateTransitionAck ack = {};
    ack.generation = brain.masterAuthorityRuntimeState.generation;
    ack.peerUUID = peer.uuid;
    ack.peerBootNs = peer.boottimens;
    ack.transitionDigest.assign(digest);
    brain.acknowledgeMasterAuthorityTransition(&peer, ack);
    connected = connected && brain.containerRetirementAuthorityAcknowledged();
  }
};

// What happens to a move after its cutover, while its source has yet to stop.
enum class AfterCutover : uint8_t { none, sourceLost, sourceLostRecorded, survivorLost, survivorAwaited, replacementLost, majorityLost,
                                    awaitedBeforeIt, queued, brainLost, rollout, rolloutBesideIt, survivorStale, survivorStaleBeforeIt,
                                    survivorLeaves, survivorUpdates, destinationLeaves, destinationUpdates, survivorUpdatesBeforeItGrows,
                                    siblingLeavesSince, twoMachinesLeave, typeRetires, anotherStoreMoves, growsBesideALease };

static void testMoveAfterItsCutover(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                    Machine *machines, AfterCutover event)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  // Only the machine of this Brain answers a kill here, and it cannot be lost.
  const bool sourceLost = event == AfterCutover::sourceLost || event == AfterCutover::sourceLostRecorded;
  const uint128_t sourceUUID = sourceLost ? 0x7a512001 : 0x7a512000;
  Machine& from = machines[sourceLost ? 1 : 0], & spare = machines[3];
  std::unique_ptr<ElectedMasterOfThree> elected;
  auto settle = [&] {
    for (int i = 0; i < 8; ++i)
    {
      (void)brain.reconcileContainerRetirements();
      if (elected) brain.resumeStatefulTopologyRetirements(); // As its heartbeat does.
      else deployment.resumeStatefulTopologyRetirement();
      while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
      if (elected) elected->acknowledge();
    }
  };
  deployment.state = DeploymentState::running;
  deployment.recomputeStatefulBaseTargetFromShardGroups();
  deployment.nDeployedBase = deployment.nHealthyBase = 3;
  brain.deploymentPlans.insert_or_assign(id, deployment.plan);
  if (event == AfterCutover::rollout) // Each machine has room for one member.
    for (int i = 0; i < 4; ++i) machines[i].totalMemoryMB = machines[i].ownedMemoryMB = deployment.plan.config.totalMemoryMB() * 3 / 2;
  for (auto *each : deployment.containers) each->reconcileMeshAgainstState(false); // They offer a seed.
  (void)brain.refreshStatefulServingMachineCapacity({&machines[0], &machines[1], &machines[2], &spare});
  ContainerView *source = brain.containers.find(sourceUUID)->second;
  // Two machines of the deployment are drained, or one that runs two members.
  if (event == AfterCutover::survivorLeaves) machines[2].leavingUntilMs = INT64_MAX;
  if (event == AfterCutover::survivorUpdates) machines[2].state = MachineState::updatingOS;
  ApplicationConfig larger = deployment.plan.config;
  larger.memoryMB += 1;
  if (event == AfterCutover::survivorLeaves || event == AfterCutover::survivorUpdates)
    suite.expect(deployment.memberRelocationFits(source, &spare, larger) && !brain.prepareMemberRelocations(&deployment, source, &spare, larger, {}) &&
                     !brain.memberRelocation(id), "no_member_grows_on_a_machine_that_is_emptied");
  const bool grows = event == AfterCutover::survivorUpdatesBeforeItGrows;
  (void)brain.prepareMemberRelocations(&deployment, source, &spare, grows ? larger : deployment.plan.config, {});
  if (grows)
  {
    suite.require(brain.memberRelocation(id) != nullptr, "cutover_fixture_has_a_planned_move");
    machines[2].state = MachineState::updatingOS;
    machines[2].neuron.wBuffer.clear();
    settle();
    suite.expect(countQueuedNeuronFrames(machines[2].neuron, NeuronTopic::adjustContainerResources) > 0, "member_grows_on_a_machine_that_began_to_update_since");
    machines[2].state = MachineState::healthy;
    return;
  }
  if (event == AfterCutover::destinationLeaves || event == AfterCutover::destinationUpdates)
  {
    suite.require(brain.memberRelocation(id) != nullptr, "cutover_fixture_has_a_planned_move");
    if (event == AfterCutover::destinationLeaves) spare.leavingUntilMs = INT64_MAX;
    else spare.state = MachineState::updatingOS;
    settle();
    suite.expect(!brain.memberRelocation(id) && deployment.containers.size() == 3 && source->state == ContainerState::healthy &&
                     !countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer), "move_to_a_machine_that_is_emptied_is_given_up");
    spare.leavingUntilMs = 0;
    spare.state = MachineState::healthy;
    return;
  }
  if (event == AfterCutover::brainLost)
  {
    brain.finishRuntimePersistence(true);
    elected = std::make_unique<ElectedMasterOfThree>(brain);
    elected->acknowledge();
    suite.expect(elected->connected && !brain.statefulServingPeersCapable(), "cutover_fixture_has_a_brain_that_is_gone_without_a_proof");
  }
  settle();
  const auto *move = brain.memberRelocation(id);
  if (event == AfterCutover::brainLost)
  {
    if (!suite.require(move && brain.containers.contains(move->replacementContainerUUID) &&
                           countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer) == 1,
                       "move_starts_its_replacement_without_a_proof_from_a_brain_that_is_gone")) return;
    ContainerView *started = brain.containers.find(move->replacementContainerUUID)->second;
    deployment.containerIsHealthy(started);
    deployment.containerIsRuntimeReady(started);
    settle();
    from.neuron.wBuffer.clear(); // The withdrawn pairings were sent.
    settle();
    suite.expect(countQueuedNeuronFrames(from.neuron, NeuronTopic::killContainer) > 0 &&
                     brain.noteContainerRetirementTerminal(sourceUUID, &from.neuron), "move_stops_its_source_without_a_proof_from_a_brain_that_is_gone");
    settle();
    suite.expect(!brain.memberRelocation(id) && !brain.containers.contains(sourceUUID) && deployment.containers.size() == 3 &&
                     deployment.state == DeploymentState::running, "move_ends_without_a_proof_from_a_brain_that_is_gone");
    return;
  }
  if (!suite.require(move && move->relocationSourceUUID == sourceUUID && deployment.containers.size() == 4 &&
                         countQueuedNeuronFrames(spare.neuron, NeuronTopic::spinContainer) == 1, "cutover_fixture_has_an_open_move")) return;
  const uint128_t replacementUUID = move->replacementContainerUUID;
  ContainerView *replacement = brain.containers.find(replacementUUID)->second;
  // A machine has been requested for the replacement of this lost member.
  auto await = [&](ContainerView *lost) {
    lost->processLost = true;
    lost->runtimeReady = false;
    lost->machine->state = MachineState::hardwareFailure;
    brain.machines.erase(lost->machine);
    brain.machinesByUUID.erase(lost->machine->uuid);
    settle();
  };
  // This survivor's store is stale. It is replaced under the settled record.
  auto spoil = [&] {
    ContainerView *stale = brain.containers.find(0x7a512002)->second;
    stale->statefulReseedControlGeneration = machines[2].neuron.ioGeneration;
    stale->statefulReseedAuthorityEpoch = brain.masterAuthorityEpoch;
    stale->statefulReseedCrashCount = stale->nCrashes;
    for (int i = 0; i < 4; ++i) machines[i].neuron.wBuffer.clear();
    settle();
  };
  auto staleReplaced = [&](uint128_t kept, uint128_t gone) {
    const auto& records = brain.masterAuthorityRuntimeState.statefulServingAuthorities;
    const auto names = [&](uint128_t uuid) {
      return std::any_of(records.front().members.begin(), records.front().members.end(), [&](const auto& member) { return member.containerUUID == uuid; });
    };
    if (brain.memberRelocation(id) || records.size() != 1 || records.front().members.size() != 3 || brain.containers.contains(gone) ||
        !names(kept) || names(gone) || !names(0x7a512002) || deployment.state != DeploymentState::running) return false;
    machines[2].neuron.wBuffer.clear();
    brain.replaceStaleServingMembers();
    return countQueuedNeuronFrames(machines[2].neuron, NeuronTopic::killContainer) == 1;
  };
  if (event == AfterCutover::survivorStaleBeforeIt)
  {
    spoil();
    if (!suite.require(countQueuedNeuronFrames(spare.neuron, NeuronTopic::killContainer) == 1, "move_is_given_up_for_a_stale_member")) return;
    brain.completeContainerDestructionAcknowledgement(replacementUUID);
    settle();
    suite.expect(source->state == ContainerState::healthy && staleReplaced(sourceUUID, replacementUUID), "stale_member_is_replaced_after_a_move_was_given_up");
    return;
  }
  if (event == AfterCutover::awaitedBeforeIt)
  {
    spare.neuron.wBuffer.clear();
    await(brain.containers.find(0x7a512002)->second);
    if (!suite.require(countQueuedNeuronFrames(spare.neuron, NeuronTopic::killContainer) == 1,
                       "move_is_given_up_while_a_lost_member_awaits_a_machine")) return;
    brain.completeContainerDestructionAcknowledgement(replacementUUID);
    settle();
    const auto& kept = brain.masterAuthorityRuntimeState.statefulServingAuthorities;
    suite.expect(!brain.memberRelocation(id) && kept.size() == 1 && kept.front().members.size() == 3 &&
                     source->state == ContainerState::healthy && deployment.state == DeploymentState::running,
                 "record_keeps_the_place_of_a_member_that_awaits_a_machine");
    return;
  }
  deployment.containerIsHealthy(replacement);
  deployment.containerIsRuntimeReady(replacement);
  deployment.resumeStatefulTopologyRetirement();
  brain.finishRuntimePersistence(true);
  move = brain.memberRelocation(id);
  if (!suite.require(move && move->phase == StatefulWorkerTopologyUpgradePhase::retiringMember &&
                         !brain.statefulTopologyRetirementStarted(id, move->operationID) && brain.pendingRuntimePersistence.empty() &&
                         deployment.nDeployedBase == 4, "cutover_fixture_has_cut_over")) return;
  const auto& authorities = brain.masterAuthorityRuntimeState.statefulServingAuthorities;
  auto names = [&](uint128_t uuid) {
    return authorities.size() == 1 && std::any_of(authorities.front().members.begin(), authorities.front().members.end(),
                                                  [&](const auto& member) { return member.containerUUID == uuid; });
  };
  auto lose = [&](Machine& machine) {
    machine.state = MachineState::missing;
    machine.neuron.connected = false;
    deployment.drainMachine(&machine, true);
    settle();
  };
  auto forget = [&](Machine& machine) {
    // A replacement may have been planned for the machine's return.
    machine.state = MachineState::hardwareFailure;
    deployment.drainMachine(&machine, true);
    brain.machines.erase(&machine);
    brain.machinesByUUID.erase(machine.uuid);
    settle();
  };

  const auto held = [&](std::string_view reason) {
    const String hold = deployment.generateReport().rolloutHold;
    return std::string_view(reinterpret_cast<const char *>(hold.data()), hold.size()).find(reason) != std::string_view::npos;
  };
  auto succeed = [&](bool inPlace) -> ApplicationDeployment * {
    auto *successor = new ApplicationDeployment();
    successor->plan = deployment.plan;
    ++successor->plan.config.versionID;
    successor->plan.canaryCount = 0;
    successor->plan.moveConstructively = true;
    successor->plan.stateful.allowUpdateInPlace = inPlace;
    successor->previous = &deployment;
    deployment.next = successor;
    const uint64_t successorID = successor->plan.config.deploymentID();
    brain.deploymentPlans.insert_or_assign(successorID, successor->plan);
    brain.deployments.insert_or_assign(successorID, successor);
    brain.deploymentsByApp.insert_or_assign(successor->plan.config.applicationID, successor);
    deployment.rollForward();
    return successor;
  };
  if (event == AfterCutover::rollout)
  {
    for (int i = 0; i < 4; ++i) machines[i].neuron.wBuffer.clear();
    ApplicationDeployment *successor = succeed(false);
    suite.expect(brain.memberRelocation(id) && successor->state == DeploymentState::waitingToDeploy && successor->containers.empty() &&
                     deployment.state == DeploymentState::running, "rollout_waits_for_the_end_of_a_move_that_cut_over");
    machines[1].neuron.connected = false;
    const bool waits = brain.memberRelocationYieldsToRollout(&deployment);
    machines[1].state = MachineState::missing;
    suite.expect(waits && !brain.memberRelocationYieldsToRollout(&deployment), "rollout_waits_for_a_connection_but_not_for_a_missing_machine");
    machines[1].state = MachineState::healthy;
    machines[1].neuron.connected = true;
    settle();
    suite.expect(countQueuedNeuronFrames(from.neuron, NeuronTopic::killContainer) == 1 && successor->containers.empty(),
                 "move_that_cut_over_ends_before_a_rollout");
    from.neuron.wBuffer.clear();
    (void)brain.noteContainerRetirementTerminal(sourceUUID, &from.neuron);
    settle();
    suite.expect(!brain.memberRelocation(id) && deployment.state == DeploymentState::decommissioning && !brain.containers.contains(sourceUUID) &&
                     successor->containers.size() == 1 && (*successor->containers.begin())->machine == &from &&
                     countQueuedNeuronFrames(from.neuron, NeuronTopic::spinContainer) == 1, "rollout_takes_the_room_of_the_retired_source");
    return;
  }
  if (event == AfterCutover::rolloutBesideIt)
  {
    // The move can't end while this member is not ready.
    settle();
    ContainerView *unready = brain.containers.find(0x7a512002)->second;
    unready->runtimeReady = false;
    if (!suite.require(brain.statefulTopologyRetirementStarted(id, move->operationID) &&
                           brain.containers.contains(sourceUUID), "cutover_fixture_has_a_move_that_can_not_end")) return;
    ApplicationDeployment *successor = succeed(true);
    suite.expect(brain.memberRelocation(id) && deployment.state == DeploymentState::decommissioning &&
                     successor->state == DeploymentState::deploying, "rollout_does_not_wait_for_a_move_that_can_not_end");
    const auto updated = [](const ContainerView *member) {
      return member->plannedWork && member->plannedWork->getBase()->lifecycle == LifecycleOp::updateInPlace;
    };
    suite.expect(!updated(source) && std::count_if(deployment.containers.begin(), deployment.containers.end(), updated) == 3,
                 "rollout_updates_no_source_that_a_move_has_replaced");
    suite.expect(!successor->statefulGroupMajorityRefusal(replacement).size(), "rollout_takes_a_member_down_beside_a_majority");
    unready->state = ContainerState::crashedRestarting;
    suite.expect(successor->statefulGroupMajorityRefusal(replacement).size() > 0, "replaced_source_is_no_part_of_a_majority");
    unready->state = ContainerState::healthy;
    unready->runtimeReady = true;
    return;
  }
  if (event == AfterCutover::survivorLeaves || event == AfterCutover::survivorUpdates)
  {
    from.neuron.wBuffer.clear();
    settle();
    suite.expect(countQueuedNeuronFrames(from.neuron, NeuronTopic::killContainer) == 1, "source_is_stopped_beside_a_machine_that_is_drained");
    (void)brain.noteContainerRetirementTerminal(sourceUUID, &from.neuron);
    settle();
    suite.expect(!brain.memberRelocation(id) && !brain.containers.contains(sourceUUID) && deployment.containers.size() == 3 &&
                     deployment.state == DeploymentState::running, "move_ends_beside_a_machine_that_is_drained");
    machines[2].leavingUntilMs = 0;
    machines[2].state = MachineState::healthy;
    return;
  }
  if (event == AfterCutover::survivorStale)
  {
    const auto operation = move->operationID;
    spoil();
    suite.expect(countQueuedNeuronFrames(from.neuron, NeuronTopic::killContainer) == 1 &&
                     brain.statefulTopologyRetirementStarted(id, operation), "source_is_stopped_beside_a_stale_member");
    (void)brain.noteContainerRetirementTerminal(sourceUUID, &from.neuron);
    settle();
    suite.expect(staleReplaced(replacementUUID, sourceUUID), "stale_member_is_replaced_after_a_move_has_ended");
    return;
  }
  if (event == AfterCutover::survivorAwaited)
  {
    const auto operation = move->operationID;
    from.neuron.wBuffer.clear();
    await(brain.containers.find(0x7a512002)->second);
    suite.expect(countQueuedNeuronFrames(from.neuron, NeuronTopic::killContainer) == 1 &&
                     brain.statefulTopologyRetirementStarted(id, operation), "source_is_stopped_while_a_lost_member_awaits_a_machine");
    (void)brain.noteContainerRetirementTerminal(sourceUUID, &from.neuron);
    settle();
    suite.expect(!brain.memberRelocation(id) && names(0x7a512002) && !names(sourceUUID) && authorities.front().members.size() == 3 &&
                     deployment.state == DeploymentState::running, "move_ends_while_a_lost_member_awaits_a_machine");
    return;
  }
  if (event == AfterCutover::survivorLost || event == AfterCutover::replacementLost || event == AfterCutover::majorityLost)
  {
    Machine& lost = event == AfterCutover::replacementLost ? spare : machines[2];
    const uint128_t lostUUID = event == AfterCutover::replacementLost ? replacementUUID : uint128_t(0x7a512002);
    const auto operation = move->operationID;
    const auto kills = [&] { return countQueuedNeuronFrames(from.neuron, NeuronTopic::killContainer); };
    for (int i = 0; i < 4; ++i) machines[i].neuron.wBuffer.clear();
    lose(lost);
    suite.expect(brain.memberRelocation(id) && !brain.statefulTopologyRetirementStarted(id, operation) && !kills() &&
                     source->state == ContainerState::healthy && names(lostUUID) && held("a machine that is not connected"),
                 "source_stays_while_a_missing_member_may_return");
    if (event == AfterCutover::majorityLost)
    {
      lose(spare);
      forget(lost);
      forget(spare);
      suite.expect(brain.memberRelocation(id) && !brain.statefulTopologyRetirementStarted(id, operation) && !kills() &&
                       source->state == ContainerState::healthy && deployment.containers.contains(source) &&
                       held("fewer than two others"), "source_stays_while_no_majority_has_its_data");
      return;
    }
    from.neuron.wBuffer.clear();
    forget(lost);
    suite.expect(brain.statefulTopologyRetirementStarted(id, operation) && kills() == 1 && brain.memberRelocation(id) &&
                     !brain.statefulTopologyRetirementSettled(id, operation) && brain.containers.contains(sourceUUID) && names(sourceUUID),
                 "source_is_stopped_once_a_lost_member_is_gone_for_good");
    from.neuron.wBuffer.clear();
    suite.expect(brain.noteContainerRetirementTerminal(sourceUUID, &from.neuron), "source_reports_that_it_stopped");
    settle();
    suite.expect(!brain.memberRelocation(id) && !brain.containers.contains(sourceUUID) && !names(sourceUUID) &&
                     authorities.front().phase == StatefulWorkerTopologyUpgradePhase::none && authorities.front().members.size() == 3,
                 "move_ends_although_a_member_was_lost_after_its_cutover");
    (void)brain.refreshStatefulServingMachineCapacity({&from});
    brain.placePendingReplacements();
    settle();
    ContainerView *member = nullptr;
    for (auto *each : deployment.containers) if (each->machine == &from) member = each;
    suite.expect(member && names(member->uuid) && !names(lostUUID) && deployment.containers.size() == 3 && deployment.nDeployedBase == 3 &&
                     countQueuedNeuronFrames(from.neuron, NeuronTopic::spinContainer) == 1 && deployment.state == DeploymentState::running,
                 "member_lost_after_the_cutover_is_replaced_after_the_move");
    return;
  }

  if (event == AfterCutover::sourceLostRecorded)
  {
    deployment.resumeStatefulTopologyRetirement();
    brain.finishRuntimePersistence(true);
    deployment.resumeStatefulTopologyRetirement();
    brain.finishRuntimePersistence(true);
    move = brain.memberRelocation(id);
    if (!suite.require(move && brain.statefulTopologyRetirementStarted(id, move->operationID) &&
                           !brain.statefulTopologyRetirementSettled(id, move->operationID) && brain.containers.contains(sourceUUID),
                       "cutover_fixture_has_recorded_the_retirement")) return;
  }
  lose(from);
  move = brain.memberRelocation(id);
  suite.expect(move && move->phase == StatefulWorkerTopologyUpgradePhase::retiringMember &&
                   !brain.statefulTopologyRetirementSettled(id, move->operationID) && names(sourceUUID),
               "move_waits_while_its_missing_source_may_return");
  suite.expect(deployment.state == DeploymentState::running && deployment.containers.size() == 3 && deployment.nDeployedBase == 3 &&
                   !deployment.containers.contains(source), "lost_source_of_a_finished_cutover_is_not_replaced");
  forget(from);
  suite.expect(!brain.memberRelocation(id) && authorities.size() == 1 && authorities.front().members.size() == 3 &&
                   authorities.front().phase == StatefulWorkerTopologyUpgradePhase::none && !names(sourceUUID) &&
                   names(replacementUUID) && !brain.containers.contains(sourceUUID),
               "move_ends_once_its_lost_source_is_gone_for_good");
  suite.expect(deployment.state == DeploymentState::running && deployment.containers.size() == 3 && deployment.nDeployedBase == 3 &&
                   deployment.nHealthyBase == 3, "group_stays_whole_after_its_source_is_lost");
}

// Machines with a member of a store that has a serving record are emptied. Its
// members leave one after the other, and three serve all the time.
static void testMembersLeaveTheirMachines(TestSuite& suite, StreamingTestBrain& brain, ApplicationDeployment& deployment,
                                          Machine *machines, AfterCutover event)
{
  const uint64_t id = deployment.plan.config.deploymentID();
  Vector<Machine *> all;
  for (int i = 0; i < (event == AfterCutover::twoMachinesLeave ? 5 : 4); ++i) all.push_back(&machines[i]);
  auto settle = [&] { settleServingStores(brain); };
  auto whole = [&] {
    return deployment.state == DeploymentState::running && std::count_if(deployment.containers.begin(), deployment.containers.end(), [](const auto *member) {
      return member->state == ContainerState::healthy && member->runtimeReady && prodigyMachineServesOn(member->machine);
    }) >= 3;
  };
  auto memberOn = [&](const Machine& machine) -> ContainerView * {
    for (auto *member : deployment.containers) if (member->machine == &machine) return member;
    return nullptr;
  };
  auto leaves = [&](const Machine& from, const Machine& to) {
    const auto *move = brain.memberRelocation(id);
    const auto *member = memberOn(from);
    return move && member && move->relocationSourceUUID == member->uuid && move->relocationMachineUUID == to.uuid;
  };
  auto finishMove = [&](Machine& from) {
    settle();
    const auto *move = brain.memberRelocation(id);
    auto started = move ? brain.containers.find(move->replacementContainerUUID) : brain.containers.end();
    if (started == brain.containers.end() || !whole()) return false;
    const uint128_t sourceUUID = move->relocationSourceUUID;
    deployment.containerIsHealthy(started->second);
    deployment.containerIsRuntimeReady(started->second);
    // Only the machine of this Brain answers a kill here.
    thisNeuron->uuid = brain.authoritativeTopology.machines.front().uuid = from.uuid;
    settle();
    from.neuron.wBuffer.clear(); // The withdrawn pairings were sent.
    settle();
    const bool stops = whole() && countQueuedNeuronFrames(from.neuron, NeuronTopic::killContainer) > 0;
    (void)brain.noteContainerRetirementTerminal(sourceUUID, &from.neuron);
    settle();
    return stops && whole() && !brain.memberRelocation(id) && !brain.containers.contains(sourceUUID) && deployment.containers.size() == 3;
  };
  const auto held = [&](std::string_view reason) {
    const String hold = deployment.generateReport().rolloutHold;
    return std::string_view(reinterpret_cast<const char *>(hold.data()), hold.size()).find(reason) != std::string_view::npos;
  };

  // The first move leaves a serving record and frees the first machine.
  brain.brainConfig.configBySlug.find(machines[0].slug)->second.nMemoryMB = 16'384;
  runServingStore(brain, deployment, all);
  (void)brain.prepareMemberRelocations(&deployment, memberOn(machines[0]), &machines[3], deployment.plan.config, {});
  settle();
  if (!suite.require(leaves(machines[0], machines[3]), "leaving_fixture_has_an_open_move")) return;
  if (event == AfterCutover::siblingLeavesSince) machines[1].leavingUntilMs = INT64_MAX;
  const bool moved = finishMove(machines[0]);
  if (event == AfterCutover::siblingLeavesSince)
  {
    suite.expect(moved, "open_move_ends_although_the_machine_of_a_sibling_is_emptied_since");
    deployment.drainMachine(&machines[1], false);
    suite.expect(leaves(machines[1], machines[0]) && finishMove(machines[1]), "sibling_leaves_after_the_open_move");
  }
  else if (!suite.require(moved && brain.statefulServingDecisionExists(id), "leaving_fixture_has_a_settled_record")) return;

  if (event == AfterCutover::twoMachinesLeave)
  {
    machines[1].leavingUntilMs = machines[2].leavingUntilMs = INT64_MAX;
    ApplicationConfig larger = deployment.plan.config;
    larger.memoryMB += 1;
    machines[3].memoryMB_available = 0;
    ApplicationDeployment::RoomMove room = {};
    suite.expect(deployment.planRoom(larger, room) == ApplicationDeployment::RoomVerdict::moves && room.member == memberOn(machines[3]),
                 "member_makes_room_beside_machines_that_are_emptied");
    (void)brain.refreshStatefulServingMachineCapacity(all);
    deployment.drainMachine(&machines[1], false);
    deployment.drainMachine(&machines[2], false);
    const auto *move = brain.memberRelocation(id);
    suite.expect(move && move->relocationSourceUUID == memberOn(machines[1])->uuid && whole() && held("a member move is already open"),
                 "one_of_two_leaving_machines_gives_up_its_member_first");
    suite.expect(finishMove(machines[1]) && memberOn(machines[2]), "first_leaving_machine_empties_beside_the_second");
    deployment.drainMachine(&machines[2], false);
    suite.expect(finishMove(machines[2]) && !memberOn(machines[1]) && !memberOn(machines[2]), "second_leaving_machine_empties_after_the_first");
  }
  if (event == AfterCutover::typeRetires)
  {
    // The three members are on machines of this type. The spare is of another.
    ProdigyManagedMachineSchema type = {};
    type.schema.assign(machines[1].slug);
    type.retiring = true;
    brain.masterAuthorityRuntimeState.machineSchemas.push_back(type);
    machines[1].leavingUntilMs = INT64_MAX;
    const String other = machines[0].slug;
    machines[0].slug.assign(type.schema);
    deployment.drainMachine(&machines[1], false);
    suite.expect(!brain.memberRelocation(id) && memberOn(machines[1])->drainAwaitingCapacity, "member_does_not_move_to_a_retiring_type");
    machines[0].slug.assign(other);
    machines[2].runtimeReady = false;
    deployment.drainMachine(&machines[1], false);
    suite.expect(!brain.memberRelocation(id) && held("preparation refused"), "member_stays_while_a_sibling_does_not_serve");
    machines[2].runtimeReady = true;
    deployment.drainMachine(&machines[1], false);
    suite.expect(leaves(machines[1], machines[0]) && finishMove(machines[1]) && memberOn(machines[2]) && memberOn(machines[3]),
                 "a_retiring_type_gives_up_one_member_at_a_time");
  }
  if (event == AfterCutover::anotherStoreMoves)
  {
    StuckServingStore another(brain, deployment, machines);
    if (suite.require(another.stays(), "leaving_fixture_has_another_store_with_a_stuck_move"))
    {
      machines[1].leavingUntilMs = INT64_MAX;
      deployment.drainMachine(&machines[1], false);
      suite.expect(leaves(machines[1], machines[0]) && another.stays(), "drained_member_moves_beside_a_stuck_move_of_another_store");
      suite.expect(finishMove(machines[1]) && another.stays(), "drained_machine_empties_beside_a_stuck_move_of_another_store");
    }
  }
  if (event == AfterCutover::growsBesideALease)
  {
    // One member is on a leased machine and another on a full one. The free
    // machine has room for the larger size, but only a move at the present
    // size may start beside the lease.
    const ApplicationConfig before = deployment.plan.config;
    machines[1].leavingUntilMs = INT64_MAX;
    MachineConfig full = brain.brainConfig.configBySlug.find(machines[3].slug)->second;
    full.slug.assign("full-member"_ctv);
    full.nMemoryMB = machines[3].totalMemoryMB = machines[3].ownedMemoryMB = before.totalMemoryMB() + 128;
    brain.brainConfig.configBySlug.insert_or_assign(full.slug, full);
    machines[3].slug = full.slug;
    (void)brain.refreshStatefulServingMachineCapacity(all);
    deployment.plan.verticalScalers.push_back(memoryGrowthRule());
    auto grow = [&](int64_t nowMs) {
      brain.metrics.record(id, memberOn(machines[2])->uuid, ProdigyMetrics::runtimeContainerMemoryUtilPctKey(), nowMs, 95.);
      ProdigyDeploymentTargetTestAccess::evaluateAt(deployment, nowMs);
    };
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    brain.spinApplicationProgressMessages.clear();
    grow(nowMs);
    const auto *move = brain.memberRelocation(id);
    const bool silent = std::none_of(brain.spinApplicationProgressMessages.begin(), brain.spinApplicationProgressMessages.end(), [](const String& message) {
      return std::string_view(reinterpret_cast<const char *>(message.data()), message.size()).find("has no room") != std::string_view::npos;
    });
    suite.expect(leaves(machines[3], machines[0]) && move->targetConfig.memoryMB == before.memoryMB && silent,
                 "a_member_makes_room_at_its_present_size_beside_a_leased_sibling");
    const bool made = finishMove(machines[3]);
    grow(nowMs + 120'000);
    settle();
    suite.expect(made && !brain.memberRelocation(id) &&
                     brain.masterAuthorityRuntimeState.statefulServingAuthorities.front().targetConfig.memoryMB == before.memoryMB + 256,
                 "a_store_grows_in_place_beside_a_leased_sibling");
  }
  for (Machine *machine : all) machine->leavingUntilMs = 0;
}

static void testStatefulServingResourceAdjustmentCase(TestSuite& suite, uint16_t applicationID,
                                                      bool neverShard, bool relocate, bool sequential,
                                                      bool abort = false, bool refused = false, bool removed = false,
                                                      AfterCutover after = AfterCutover::none)
{
  ScopedFreshRing ring = {};
  TestNeuron local = {};
  local.uuid = 0x7a510001;
  NeuronBase *previousNeuron = thisNeuron;
  BrainBase *previousBrain = thisBrain;
  thisNeuron = &local;

  AutoProvisionBrainIaaS provider = {};
  StreamingTestBrain brain = {};
  NoopBrainIaaS iaas = {};
  brain.iaas = &iaas;
  brain.brainConfig.datacenterFragment = 1;
  thisBrain = &brain;
  brain.weAreMaster = true;
  brain.nBrains = 1;
  brain.hasAuthoritativeTopology = true;
  ClusterMachine self = {}; self.uuid = local.uuid; self.isBrain = true;
  brain.authoritativeTopology.machines.push_back(self);
  brain.masterAuthorityEpoch = 0x7a51;
  brain.masterAuthorityRuntimeState.generation = 70;
  brain.masterAuthorityRuntimeStateDurable = true;
  brain.durableMasterAuthorityRuntimeStateGeneration = 70;
  brain.holdRuntimePersistence = true;

  auto owned = std::make_unique<ApplicationDeployment>();
  ApplicationDeployment& deployment = *owned;
  deployment.plan = makeDeploymentPlan(applicationID, 1);
  deployment.plan.isStateful = true;
  deployment.plan.config.type = ApplicationType::stateful;
  deployment.plan.config.nLogicalCores = 1;
  deployment.plan.config.memoryMB = 512;
  deployment.plan.config.storageMB = 1024;
  deployment.plan.stateful.writerMode = relocate ? StatefulWriterMode::allMasters : StatefulWriterMode::localSingleWriter;
  // Only a constructive plan may seed a replacement before its source retires.
  deployment.plan.moveConstructively = relocate;
  deployment.plan.stateful.neverShard = neverShard;
  prodigyDeriveStatefulServicePrefixes(deployment.plan.stateful, applicationID);
  deployment.nShardGroups = sequential ? 2 : 1;
  brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  brain.deploymentsByApp.insert_or_assign(deployment.plan.config.applicationID, &deployment);

  Machine machines[5] = {};
  Rack racks[5] = {};
  ContainerView containers[3] = {};
  ContainerView *moving = nullptr;
  const ApplicationConfig base = deployment.plan.config;
  for (uint32_t i = 0; i < (after == AfterCutover::twoMachinesLeave ? 5u : relocate ? 4u : 3u); ++i)
  {
    Machine& machine = machines[i];
    racks[i].uuid = 0x7a513000 + i;
    machine.rack = &racks[i];
    racks[i].machines.insert(&machine);
    brain.racks.insert_or_assign(racks[i].uuid, &racks[i]);
    machine.uuid = relocate && i == 0 ? local.uuid : 0x7a511000 + i;
    machine.slug.assign("resource-authority"_ctv);
    if (relocate)
    {
      machine.lifetime = MachineLifetime::owned;
      machine.hardware.cpu.architecture = base.architecture;
      machine.rackUUID = racks[i].uuid;
      if (!i) machine.slug.assign("constrained-member"_ctv);
    }
    machine.private4 = 0x0a7a5100 + i;
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
    machine.fragment = 100 + i;
    if (relocate)
    {
      machine.reportedFragment = machine.fragment;
      machine.reportedDatacenterFragment = brain.brainConfig.datacenterFragment;
    }
    machine.totalLogicalCores = machine.ownedLogicalCores = 8;
    machine.totalMemoryMB = machine.ownedMemoryMB = sequential && !i ? 1152 : 16'384;
    machine.totalStorageMB = machine.ownedStorageMB = 65'536;
    const int count = i >= 3 ? 0 : int(deployment.nShardGroups);
    machine.nLogicalCores_available = 8 - count;
    machine.memoryMB_available = int32_t(machine.totalMemoryMB) - count * int32_t(base.totalMemoryMB());
    machine.storageMB_available = 65'536 - count * int32_t(base.totalStorageMB());
    seedPlacementInventory(machine, 8192, 57'344);
    if (sequential)
    {
      machine.hardware.memory.totalMB = machine.totalMemoryMB;
      machine.hardware.cpu.logicalCores = machine.totalLogicalCores;
    }
    if (count) machine.storageReserved.adjust(base, count);
    connectServingNeuron(brain, machine, i);
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.neurons.insert(&machine.neuron);

    MachineConfig config = {};
    config.slug = machine.slug;
    config.nLogicalCores = 8;
    config.nMemoryMB = relocate && !i ? (sequential ? 1152 : 640) : 16'384;
    config.nStorageMB = 65'536;
    brain.brainConfig.configBySlug.insert_or_assign(config.slug, config);
  }
  for (uint32_t index = 0; index < 3u * deployment.nShardGroups; ++index)
  {
    const auto i = index % 3, shard = index / 3;
    Machine& machine = machines[i];
    if (relocate && index == 0) moving = new ContainerView();
    // A lost member's view is freed.
    ContainerView& container = shard || ((abort || after != AfterCutover::none) && i) ? *new ContainerView() : (relocate && !i ? *moving : containers[i]);
    seatServingMember(brain, deployment, machine, container, index, shard, relocate);
  }

  if (relocate)
  {
    if (sequential) testSequentialMemberRelocations(suite, brain, deployment, machines, after == AfterCutover::queued);
    else if (refused)
    {
      if (after == AfterCutover::none) testRefusedMemberStaysWithoutConstructiveMoves(suite, brain, deployment, moving);
      testRefusedMemberRelocation(suite, brain, deployment, machines, moving, after == AfterCutover::anotherStoreMoves);
    }
    else if (after >= AfterCutover::siblingLeavesSince) testMembersLeaveTheirMachines(suite, brain, deployment, machines, after);
    else if (after != AfterCutover::none) testMoveAfterItsCutover(suite, brain, deployment, machines, after);
    else if (removed)
    {
      if (applicationID == TestMesh::ShardedB::applicationID)
        testRolloutGivesUpAnOpenMove(suite, brain, deployment, machines, moving);
      else
        testServingRecordsEndWithTheirVersion(suite, brain, deployment, machines, moving);
      if (!brain.deployments.contains(base.deploymentID())) (void)owned.release(); // Its successor retired it.
      delete moving;
      brain.deploymentsByApp.erase(applicationID);
      thisBrain = previousBrain;
      thisNeuron = previousNeuron;
      return;
    }
    else if (abort)
    {
      const uint128_t movingUUID = moving->uuid;
      FollowedAuthority open;
      testMemberRelocationAbort(suite, brain, deployment, machines, moving, open);
      testDrainedMemberUnderServingRecord(suite, brain, deployment, machines, movingUUID, open);
      if (applicationID == TestMesh::ShardedB::applicationID)
      {
        testMemberLostDuringRelocation(suite, brain, deployment, machines);
        for (auto event : {StaleMember::alone, StaleMember::underNewMaster, StaleMember::besideRollout})
          testStaleMemberUnderServingRecord(suite, brain, deployment, event);
      }
      else
      {
        testLostMemberUnderServingRecord(suite, brain, deployment, machines, machines[0]);
        testLostClientUnderServingRecord(suite, brain, deployment, machines, machines[0]);
        testServingRecordFollowsTheSingleHolder(suite, brain, deployment, machines[3]);
        for (auto event : {StaleMember::alone, StaleMember::underNewMaster, StaleMember::besideRollout})
          testStaleMemberUnderServingRecord(suite, brain, deployment, event);
      }
    }
    else
    {
      // Price the full requested step. A fixed fleet can instead take a smaller
      // step in place when the spare is one MB short of the requested grant.
      brain.iaas = &provider;
      testSingleMemberRelocation(suite, brain, deployment, machines, moving);
    }
    thisBrain = &brain;
    for (auto *member : deployment.containers)
    {
      member->machine->removeContainerIndexEntry(member->deploymentID, member);
      brain.containers.erase(member->uuid);
      if (member != &containers[1] && member != &containers[2]) delete member;
    }
    deployment.containers.clear();
    brain.deployments.erase(base.deploymentID());
    brain.deploymentsByApp.erase(applicationID);
    thisBrain = previousBrain;
    thisNeuron = previousNeuron;
    return;
  }

  Whitehole verticalWhitehole = {};
  verticalWhitehole.transport = ExternalAddressTransport::tcp;
  verticalWhitehole.family = ExternalAddressFamily::ipv6;
  verticalWhitehole.source = ExternalAddressSource::hostPublicAddress;
  verticalWhitehole.hasAddress = true;
  verticalWhitehole.address = IPAddress("2001:db8:7a51::1", true);
  verticalWhitehole.sourcePort = 49'152;
  verticalWhitehole.bindingNonce = 0x7a510001;
  containers[0].whiteholes.push_back(verticalWhitehole);
  suite.require(deployment.reserveWhiteholeAddressPortLease(
                    verticalWhitehole, deployment.routableResourceLeaseOwner()),
                "serving_resource_fixture_reserves_live_whitehole_binding");
  // A steady single-writer group already has its durable, announced single
  // holder: the member that advertises clients.  Without it the first
  // restore would assign one and leave a pending authority commit.
  const uint64_t clientService = containers[0].explicitStatefulMeshRoles.client;
  ProdigySingleHolderRecord holderRecord = {};
  holderRecord.service = clientService;
  holderRecord.generation = 1;
  holderRecord.holderUUID = containers[0].uuid;
  prodigyUpsertSingleHolderRecord(brain.singleHolderRuntimeState, holderRecord);
  brain.singleHolderAnnouncedGeneration.insert_or_assign(clientService, holderRecord.generation);
  brain.finishRuntimePersistence(true);

  ProdigyStatefulServingAuthority authority = {};
  authority.deploymentID = deployment.plan.config.deploymentID();
  authority.applicationID = deployment.plan.config.applicationID;
  authority.operationID = 0x7a51;
  authority.revision = brain.masterAuthorityRuntimeState.generation;
  authority.phase = StatefulWorkerTopologyUpgradePhase::none;
  authority.sourceEpoch = 7;
  authority.targetEpoch = 7;
  authority.targetConfig = base;
  for (uint32_t i = 0; i < 3; ++i)
  {
    BrainReplicatedContainerRuntimeState state = {};
    suite.require(brain.captureReplicatedContainerRuntimeState(&containers[i], state),
                  "serving_resource_fixture_captures_exact_steady_member");
    state.machineUUID = machines[i].uuid;
    state.runtimeLogicalCores = containers[i].runtime_nLogicalCores;
    state.runtimeMemoryMB = containers[i].runtime_memoryMB;
    state.runtimeStorageMB = containers[i].runtime_storageMB;
    ProdigyStatefulServingAuthorityMember member = {};
    member.containerUUID = containers[i].uuid;
    member.machineUUID = machines[i].uuid;
    member.shardGroup = 0;
    member.advertiseClient = i == 0;
    suite.require(prodigyStatefulServingRuntimeDigest(state, member.planSHA256),
                  "serving_resource_fixture_hashes_exact_steady_member");
    authority.members.push_back(std::move(member));
    brain.statefulServingRuntimeStates.push_back(std::move(state));
  }
  suite.require(prodigyValidateStatefulServingAuthority(authority, brain.statefulServingRuntimeStates,
                                                         authority.revision),
                "serving_resource_fixture_validates_three_member_steady_authority");
  brain.masterAuthorityRuntimeState.statefulServingAuthorities.push_back(authority);
  suite.require(brain.containerRetirementAuthorityAcknowledged(),
                "serving_resource_fixture_has_commissioned_authority_ack");

  // The members were updated in place: the successor cannot seal them while
  // the predecessor's record does.
  auto successorAuthority = authority;
  auto successorStates = brain.statefulServingRuntimeStates.get();
  ++successorAuthority.targetConfig.versionID;
  successorAuthority.deploymentID = successorAuthority.targetConfig.deploymentID();
  for (uint32_t i = 0; i < 3; ++i)
  {
    successorStates[i].plan.config = successorAuthority.targetConfig;
    suite.require(prodigyStatefulServingRuntimeDigest(successorStates[i], successorAuthority.members[i].planSHA256),
                  "serving_resource_fixture_hashes_successor_member");
  }
  suite.require(prodigyValidateStatefulServingAuthority(successorAuthority, successorStates, successorAuthority.revision),
                "serving_resource_fixture_validates_successor_authority");
  (void)brain.commitStatefulServingDecision(successorAuthority, successorStates);
  suite.expect(brain.masterAuthorityRuntimeState.statefulServingAuthorities.size() == 1 &&
                   brain.statefulServingRuntimeStates.size() == 3 && brain.pendingRuntimePersistence.empty(),
               "serving_resource_member_updated_in_place_is_sealed_by_one_record");

  using Admission = BrainBase::StatefulServingResourceAdjustmentAdmission;
  ApplicationConfig desired = base;
  desired.memoryMB += 256;
  desired.storageMB += 512;
  // The extended request is allowed only on the same authenticated control
  // stream that supplied the installed-bundle capability witness.
  const String artifactWitness =
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"_ctv;
  machines[0].neuron.verifiedInstalledBundleSHA256.clear();
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, desired) == Admission::pending &&
                   brain.pendingRuntimePersistence.empty() && machines[0].neuron.wBuffer.empty() &&
                   machines[1].neuron.wBuffer.empty() && machines[2].neuron.wBuffer.empty(),
               "serving_resource_missing_bundle_witness_blocks_dispatch");
  machines[0].neuron.verifiedInstalledBundleSHA256.assign(artifactWitness);
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration + 1;
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, desired) == Admission::pending &&
                   brain.pendingRuntimePersistence.empty() && machines[0].neuron.wBuffer.empty() &&
                   machines[1].neuron.wBuffer.empty() && machines[2].neuron.wBuffer.empty(),
               "serving_resource_stale_bundle_io_witness_blocks_dispatch");
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration;
  machines[0].neuron.verifiedInstalledBundleAuthorityEpoch = brain.masterAuthorityEpoch + 1;
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, desired) == Admission::pending &&
                   brain.pendingRuntimePersistence.empty() && machines[0].neuron.wBuffer.empty() &&
                   machines[1].neuron.wBuffer.empty() && machines[2].neuron.wBuffer.empty(),
               "serving_resource_wrong_bundle_authority_witness_blocks_dispatch");
  machines[0].neuron.verifiedInstalledBundleAuthorityEpoch = brain.masterAuthorityEpoch;
  // The aggregate has ample spare space. Only a confirmed increase of
  // this member's data capacity may admit the larger durable target.
  auto& mount = machines[0].hardware.disks.back();
  const uint64_t normalDataMB = mount.sizeMB;
  mount.sizeMB = desired.storageMB - 1;
  machines[0].refreshStorageCapacity();
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, desired) == Admission::pending &&
                   brain.pendingRuntimePersistence.empty() && machines[0].neuron.wBuffer.empty() &&
                   machines[0].storageReserved.dataMB == base.storageMB,
               "serving_resource_short_data_mount_holds_growth_before_persistence");
  mount.sizeMB = normalDataMB;
  machines[0].refreshStorageCapacity();
  const uint32_t desiredTotalMemory = desired.totalMemoryMB();
  const uint32_t desiredTotalStorage = desired.totalStorageMB();
  const int32_t availableBefore[3] = {machines[0].memoryMB_available, machines[1].memoryMB_available,
                                      machines[2].memoryMB_available};
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, desired) == Admission::pending &&
                   brain.pendingRuntimePersistence.size() == 1,
               "serving_resource_holds_exact_authority_target_before_persistence");
  bool stagedExact = brain.masterAuthorityRuntimeState.statefulServingAuthorities[0].targetConfig.memoryMB == desired.memoryMB &&
                     brain.masterAuthorityRuntimeState.statefulServingAuthorities[0].targetConfig.storageMB == desired.storageMB;
  for (uint32_t i = 0; i < 3; ++i)
  {
    String digest = {};
    stagedExact &= prodigyStatefulServingApplicationConfigEqual(brain.statefulServingRuntimeStates[i].plan.config, desired) &&
                   prodigyStatefulServingRuntimeDigest(brain.statefulServingRuntimeStates[i], digest) &&
                   digest.equals(brain.masterAuthorityRuntimeState.statefulServingAuthorities[0].members[i].planSHA256) &&
                   deployment.plan.config.memoryMB == base.memoryMB &&
                   containers[i].runtime_memoryMB == base.totalMemoryMB() &&
                   machines[i].neuron.wBuffer.empty() &&
                   machines[i].memoryMB_available < availableBefore[i];
  }
  const bool stagedWhiteholeRetained = brain.statefulServingRuntimeStates.size() == 3 &&
                                      brain.statefulServingRuntimeStates[0].plan.whiteholes.size() == 1 &&
                                      equalSerializedObjects(
                                          brain.statefulServingRuntimeStates[0].plan.whiteholes[0], verticalWhitehole) &&
                                      containers[0].whiteholes.size() == 1 &&
                                      equalSerializedObjects(containers[0].whiteholes[0], verticalWhitehole) &&
                                      brain.routableResourceLeaseRuntimeState.size() == 1;
  suite.expect(stagedExact,
               "serving_resource_preack_seals_all_member_digests_reserves_capacity_without_runtime_mutation");
  suite.expect(stagedWhiteholeRetained,
               "serving_resource_preack_seals_live_whitehole_binding_with_vertical_target");

  brain.finishRuntimePersistence(false);
  suite.expect(deployment.plan.config.memoryMB == base.memoryMB &&
                   containers[0].runtime_memoryMB == base.totalMemoryMB() &&
                   machines[0].neuron.wBuffer.empty(),
               "serving_resource_failed_receipt_has_no_runtime_or_neuron_side_effect");
  brain.retryMasterAuthorityRuntimeStatePersistence();
  suite.expect(brain.pendingRuntimePersistence.size() == 1 && machines[0].neuron.wBuffer.empty(),
               "serving_resource_failed_receipt_retries_retained_exact_target");
  brain.finishRuntimePersistence(true);
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration + 1;
  (void)brain.restoreStatefulServingDecision(&deployment);
  // A resize request leaves the master only once its deltaID is durable.
  auto settle = [&]() -> void {
    while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
  };
  suite.expect(countQueuedNeuronFrames(machines[1].neuron, NeuronTopic::adjustContainerResources) == 0 &&
                   countQueuedNeuronFrames(machines[2].neuron, NeuronTopic::adjustContainerResources) == 0 &&
                   !brain.pendingRuntimePersistence.empty(),
               "resize_adoption_request_waits_for_its_durable_delta_id");
  settle();
  uint32_t supportedWitnessFrames = 0;
  for (uint32_t i = 1; i < 3; ++i)
    forEachMessageInBuffer(machines[i].neuron.wBuffer, [&](Message *message) {
      supportedWitnessFrames += NeuronTopic(message->topic) == NeuronTopic::adjustContainerResources;
    });
  suite.expect(machines[0].neuron.wBuffer.empty() && supportedWitnessFrames == 2 &&
                   containers[0].runtime_memoryMB == base.totalMemoryMB(),
               "serving_resource_stale_bundle_witness_skips_only_unsupported_machine");
  for (auto& machine : machines) machine.neuron.wBuffer.clear();
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration;
  suite.expect(brain.restoreStatefulServingDecision(&deployment),
               "serving_resource_durable_receipt_restores_steady_target");
  settle();
  suite.expect(containers[0].whiteholes.size() == 1 &&
                   equalSerializedObjects(containers[0].whiteholes[0], verticalWhitehole) &&
                   brain.routableResourceLeaseRuntimeState.size() == 1,
               "serving_resource_restore_preserves_live_whitehole_binding_after_vertical_target");

  auto countFrames = [&](NeuronTopic topic) -> uint32_t {
    uint32_t count = 0;
    for (auto& machine : machines)
      forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *message) {
        count += NeuronTopic(message->topic) == topic;
      });
    return count;
  };
  auto clearNeuronBuffers = [&]() -> void {
    for (auto& machine : machines) machine.neuron.wBuffer.clear();
  };
  auto sendResourceReply = servingResourceReplySender(suite, brain, machines);
  auto sendMalformedResourceReply = [&](uint32_t machineIndex, uint128_t uuid) -> void {
    String reply = {};
    const uint32_t header = Message::appendHeader(reply, NeuronTopic::adjustContainerResources);
    Message::append(reply, uint8_t(1));
    Message::append(reply, uuid);
    Message::append(reply, uint16_t(applicationSharedCPUCoreHint(desired)));
    Message::append(reply, desired.memoryMB);
    Message::append(reply, desired.storageMB);
    // Deliberately omit the required success byte.
    Message::finish(reply, header);
    Message *message = reinterpret_cast<Message *>(reply.data());
    suite.expect(ProdigyIngressValidation::validateNeuronPayloadForBrain(
                     message->topic, message->args, message->terminal()) == false,
                 "serving_resource_reply_validator_rejects_missing_success");
    brain.neuronHandler(&machines[machineIndex].neuron, message);
  };
  auto commandsCarry = [&](const ApplicationConfig& expected) -> bool {
    bool correct = true;
    for (uint32_t i = 0; i < 3; ++i)
      forEachMessageInBuffer(machines[i].neuron.wBuffer, [&](Message *message) {
        if (NeuronTopic(message->topic) != NeuronTopic::adjustContainerResources) return;
        uint8_t *args = message->args;
        correct &= ProdigyIngressValidation::validateNeuronPayloadForNeuron(
            message->topic, args, message->terminal());
        uint128_t uuid = 0; uint16_t cores = 0; uint32_t memory = 0, storage = 0;
        Message::extractArg<ArgumentNature::fixed>(args, uuid);
        Message::extractArg<ArgumentNature::fixed>(args, cores);
        Message::extractArg<ArgumentNature::fixed>(args, memory);
        Message::extractArg<ArgumentNature::fixed>(args, storage);
        bool downscale = false;
        uint32_t graceSeconds = 0;
        uint8_t requestObservation = 0;
        uint64_t deltaID = 0;
        Message::extractArg<ArgumentNature::fixed>(args, downscale);
        Message::extractArg<ArgumentNature::fixed>(args, graceSeconds);
        Message::extractArg<ArgumentNature::fixed>(args, requestObservation);
        Message::extractArg<ArgumentNature::fixed>(args, deltaID);
        const ProdigyResizeAdoptionRecord *record = brain.resizeAdoptionRecordView(uuid);
        correct &= uuid == containers[i].uuid &&
                   cores == uint16_t(applicationSharedCPUCoreHint(expected)) &&
                   memory == expected.memoryMB && storage == expected.storageMB &&
                   requestObservation == ProdigyIngressValidation::containerResourceObservationResizeAdoptionVersion &&
                   record != nullptr && deltaID == record->deltaID && record->outstanding();
      });
    return correct;
  };

  bool initialDispatch = deployment.plan.config.memoryMB == desired.memoryMB &&
                         deployment.plan.config.storageMB == desired.storageMB &&
                         countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                         countFrames(NeuronTopic::stateUpload) == 0 &&
                         countFrames(NeuronTopic::resetSwitchboardState) == 0 &&
                         commandsCarry(desired);
  for (uint32_t i = 0; i < 3; ++i)
  {
    // Dispatch is a request only: real allocation remains the old observation.
    initialDispatch &= containers[i].runtime_memoryMB == base.totalMemoryMB() &&
                       containers[i].runtime_storageMB == base.totalStorageMB() &&
                       machines[i].runtimeReady;
  }
  suite.expect(initialDispatch,
               "serving_resource_ack_dispatches_base_delta_without_inventory_or_runtime_rewrite");
  // A restarted Neuron adopts its retained slices at the grant of the plan
  // the Brain replays to it. That plan carries the grown grant.
  auto replayCarries = [&](const ApplicationConfig& expected) -> bool {
    Vector<String> replay = {};
    if (!brain.collectNeuronStateUploadBootstraps(&machines[0], replay)) return false;
    for (const String& serialized : replay)
    {
      NeuronContainerBootstrap bootstrap = {};
      if (!BitseryEngine::deserializeSafe(serialized, bootstrap)) return false;
      if (bootstrap.plan.uuid != containers[0].uuid) continue;
      return applicationSharedCPUCoreHint(bootstrap.plan.config) == applicationSharedCPUCoreHint(expected) &&
          bootstrap.plan.config.nLogicalCores == expected.nLogicalCores &&
          bootstrap.plan.config.memoryMB == expected.memoryMB && bootstrap.plan.config.storageMB == expected.storageMB;
    }
    return false;
  };
  suite.expect(replayCarries(desired), "serving_resource_neuron_replay_carries_the_grown_grant");

  const int32_t availableAfterDesiredReservation = machines[0].memoryMB_available;
  const int32_t storageAfterDesiredReservation = machines[0].storageMB_available;
  // A volume above the target stays: the member still only grows.
  clearNeuronBuffers();
  const uint32_t heldStorageMB = std::exchange(containers[0].runtime_storageMB, desired.totalStorageMB() + 512);
  bool onlyGrows = brain.restoreStatefulServingDecision(&deployment) && countFrames(NeuronTopic::adjustContainerResources) == 3;
  for (auto& machine : machines)
    forEachMessageInBuffer(machine.neuron.wBuffer, [&](Message *message) {
      if (NeuronTopic(message->topic) != NeuronTopic::adjustContainerResources) return;
      uint8_t *args = message->args;
      uint128_t uuid = 0; uint16_t cores = 0; uint32_t memoryMB = 0, storageMB = 0;
      bool isDownscale = true;
      Message::extractArg<ArgumentNature::fixed>(args, uuid);
      Message::extractArg<ArgumentNature::fixed>(args, cores);
      Message::extractArg<ArgumentNature::fixed>(args, memoryMB);
      Message::extractArg<ArgumentNature::fixed>(args, storageMB);
      Message::extractArg<ArgumentNature::fixed>(args, isDownscale);
      onlyGrows &= !isDownscale;
    });
  containers[0].runtime_storageMB = heldStorageMB;
  suite.expect(onlyGrows, "serving_resource_larger_volume_does_not_make_a_growth_a_downscale");
  clearNeuronBuffers();
  suite.expect(brain.restoreStatefulServingDecision(&deployment),
               "serving_resource_restore_retries_while_resource_reply_is_lost");
  suite.expect(countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                   countFrames(NeuronTopic::stateUpload) == 0 &&
                   countFrames(NeuronTopic::resetSwitchboardState) == 0 &&
                   commandsCarry(desired) &&
                   containers[0].runtime_memoryMB == base.totalMemoryMB() &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation,
               "serving_resource_lost_reply_retries_idempotent_delta_without_capacity_change");

  // Receipt identity, owning connection, and exact wire shape are all checked
  // before an observation is accepted.
  clearNeuronBuffers();
  sendResourceReply(1, containers[0].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, desired.storageMB, true);
  sendResourceReply(0, containers[0].uuid + 0x100, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, desired.storageMB, true);
  sendMalformedResourceReply(0, containers[0].uuid);
  sendResourceReply(0, containers[0].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, desired.storageMB, true, 2);
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration + 1;
  sendResourceReply(0, containers[0].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, desired.storageMB, true);
  machines[0].neuron.verifiedInstalledBundleIOGeneration = machines[0].neuron.ioGeneration;
  suite.expect(containers[0].runtime_memoryMB == base.totalMemoryMB() &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation &&
                   countFrames(NeuronTopic::adjustContainerResources) == 0,
               "serving_resource_rejects_wrong_machine_uuid_and_unsupported_reply_version");

  // Failure reports the actual old allocation.  It remains observed, keeps the
  // reservation, and the normal restore path reissues the sealed desired delta.
  for (uint32_t i = 0; i < 3; ++i)
    sendResourceReply(i, containers[i].uuid, uint16_t(applicationSharedCPUCoreHint(base)),
                      base.memoryMB, base.storageMB, false);
  suite.expect(containers[0].runtime_memoryMB == base.totalMemoryMB() &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation,
               "serving_resource_failed_reply_preserves_old_observation_and_capacity");
  settle();
  clearNeuronBuffers();
  (void)brain.restoreStatefulServingDecision(&deployment);
  settle();
  suite.expect(countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                   commandsCarry(desired) &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation,
               "serving_resource_failed_reply_retries_without_double_charge");

  // Only a matching successful receipt advances observed usage.
  clearNeuronBuffers();
  for (uint32_t i = 0; i < 3; ++i)
    sendResourceReply(i, containers[i].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                      desired.memoryMB, desired.storageMB, true);
  settle();
  (void)brain.restoreStatefulServingDecision(&deployment);
  bool desiredObserved = countFrames(NeuronTopic::adjustContainerResources) == 0;
  for (uint32_t i = 0; i < 3; ++i)
  {
    desiredObserved &= containers[i].runtime_memoryMB == desiredTotalMemory &&
                       containers[i].runtime_storageMB == desiredTotalStorage &&
                       machines[i].memoryMB_available == availableAfterDesiredReservation &&
                       machines[i].storageMB_available == storageAfterDesiredReservation;
  }
  desiredObserved &= brain.statefulServingRuntimeStates.size() == 3 &&
                     brain.statefulServingRuntimeStates[0].plan.whiteholes.size() == 1 &&
                     equalSerializedObjects(
                         brain.statefulServingRuntimeStates[0].plan.whiteholes[0], verticalWhitehole) &&
                     containers[0].whiteholes.size() == 1 &&
                     equalSerializedObjects(containers[0].whiteholes[0], verticalWhitehole) &&
                     brain.routableResourceLeaseRuntimeState.size() == 1;
  suite.expect(desiredObserved,
               "serving_resource_successful_upscale_reply_updates_observed_runtime_once_and_retains_live_whitehole_binding");

  // A failed observation may legitimately report no writable /storage volume.
  // It still records the filesystem allocation and retains the larger sealed
  // target reservation until an ordinary observation restores the prior fact.
  sendResourceReply(0, containers[0].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, 0, false);
  suite.expect(containers[0].runtime_storageMB == desired.filesystemMB &&
                   machines[0].storageMB_available == storageAfterDesiredReservation,
               "serving_resource_zero_storage_failure_observes_filesystem_and_preserves_target_reservation");
  sendResourceReply(0, containers[0].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                    desired.memoryMB, desired.storageMB, false);
  suite.expect(containers[0].runtime_storageMB == desiredTotalStorage &&
                   machines[0].storageMB_available == storageAfterDesiredReservation,
               "serving_resource_restores_positive_observation_after_zero_storage_failure");

  // Stored data never shrinks in place: a smaller storage target is refused
  // at admission, with or without a smaller memory target, and nothing is
  // staged, reserved or sent.
  ApplicationConfig smallerStorage = desired;
  smallerStorage.storageMB = base.storageMB;
  ApplicationConfig smallerBoth = smallerStorage;
  smallerBoth.memoryMB = base.memoryMB;
  {
    const uint64_t generation = brain.masterAuthorityRuntimeState.generation;
    clearNeuronBuffers();
    suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, smallerStorage) == Admission::rejected &&
                     brain.prepareStatefulServingResourceAdjustment(&deployment, smallerBoth) == Admission::rejected &&
                     brain.masterAuthorityRuntimeState.generation == generation &&
                     brain.pendingRuntimePersistence.empty() &&
                     brain.masterAuthorityRuntimeState.statefulServingAuthorities[0].targetConfig.storageMB == desired.storageMB &&
                     machines[0].storageMB_available == storageAfterDesiredReservation &&
                     countFrames(NeuronTopic::adjustContainerResources) == 0,
                 "serving_resource_storage_downscale_is_refused_at_admission");
  }

  // A memory downscale is asked of the store in place. It reserves the old
  // observed size through held and failed persistence and only releases
  // after a matching successful reply.
  ApplicationConfig smaller = desired;
  smaller.memoryMB = base.memoryMB;
  brain.holdRuntimePersistence = true;
  // The volume that an update grew before it was taken back holds up nothing.
  containers[1].runtime_storageMB += 512;
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, smaller) == Admission::pending &&
                   brain.pendingRuntimePersistence.size() == 1 &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation &&
                   machines[0].storageMB_available == storageAfterDesiredReservation,
               "serving_resource_downscale_stages_without_releasing_observed_capacity");
  containers[1].runtime_storageMB -= 512;
  brain.finishRuntimePersistence(false);
  suite.expect(containers[0].runtime_memoryMB == desiredTotalMemory &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation &&
                   machines[0].neuron.wBuffer.empty(),
               "serving_resource_downscale_failed_persistence_keeps_old_observation_and_capacity");
  brain.retryMasterAuthorityRuntimeStatePersistence();
  suite.expect(brain.pendingRuntimePersistence.size() == 1,
               "serving_resource_downscale_failed_persistence_retains_retry");
  brain.finishRuntimePersistence(true);
  clearNeuronBuffers();
  suite.expect(brain.restoreStatefulServingDecision(&deployment),
               "serving_resource_downscale_durable_receipt_restores_target");
  settle();
  bool downscaleDispatch = countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                           countFrames(NeuronTopic::stateUpload) == 0 &&
                           countFrames(NeuronTopic::resetSwitchboardState) == 0 &&
                           commandsCarry(smaller);
  for (uint32_t i = 0; i < 3; ++i)
    downscaleDispatch &= containers[i].runtime_memoryMB == desiredTotalMemory;
  suite.expect(downscaleDispatch,
               "serving_resource_downscale_dispatch_preserves_observed_runtime_until_reply");

  // A failed downscale receipt still reports the larger allocation. It does
  // not release capacity and causes the retained target to be retried.
  for (uint32_t i = 0; i < 3; ++i)
    sendResourceReply(i, containers[i].uuid, uint16_t(applicationSharedCPUCoreHint(desired)),
                      desired.memoryMB, desired.storageMB, false);
  settle();
  clearNeuronBuffers();
  (void)brain.restoreStatefulServingDecision(&deployment);
  settle();
  suite.expect(countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                   commandsCarry(smaller) &&
                   containers[0].runtime_memoryMB == desiredTotalMemory &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation,
               "serving_resource_downscale_failed_reply_retries_without_early_release");

  clearNeuronBuffers();
  for (uint32_t i = 0; i < 3; ++i)
    sendResourceReply(i, containers[i].uuid, uint16_t(applicationSharedCPUCoreHint(smaller)),
                      smaller.memoryMB, smaller.storageMB, true);
  settle();
  (void)brain.restoreStatefulServingDecision(&deployment);
  const int32_t availableAfterSmallerObservation = machines[0].memoryMB_available;
  const int32_t storageAfterSmallerObservation = machines[0].storageMB_available;
  bool smallerObserved = countFrames(NeuronTopic::adjustContainerResources) == 0;
  for (uint32_t i = 0; i < 3; ++i)
  {
    smallerObserved &= containers[i].runtime_memoryMB == base.totalMemoryMB() &&
                       containers[i].runtime_storageMB == desiredTotalStorage &&
                       machines[i].memoryMB_available == availableBefore[i] &&
                       machines[i].storageMB_available == storageAfterDesiredReservation;
  }
  suite.expect(smallerObserved,
               "serving_resource_successful_smaller_reply_releases_capacity_exactly_once");

  clearNeuronBuffers();
  (void)brain.restoreStatefulServingDecision(&deployment);
  suite.expect(countFrames(NeuronTopic::adjustContainerResources) == 0 &&
                   machines[0].memoryMB_available == availableAfterSmallerObservation &&
                   machines[0].storageMB_available == storageAfterSmallerObservation,
               "serving_resource_smaller_reply_makes_restore_and_release_idempotent");

  // Replicated stale runtime keeps its existing projection rule: it may report
  // an old allocation, but cannot replace the sealed smaller desired config or
  // debit capacity a second time.
  BrainReplicatedContainerRuntimeState stale = brain.statefulServingRuntimeStates[0];
  stale.plan.config = desired;
  stale.runtimeLogicalCores = uint16_t(applicationSharedCPUCoreHint(desired));
  stale.runtimeMemoryMB = desiredTotalMemory;
  stale.runtimeStorageMB = desiredTotalStorage;
  brain.recoveringPersistedNeuronInventory = true;
  brain.applyReplicatedContainerRuntimeState(stale);
  brain.recoveringPersistedNeuronInventory = false;
  suite.expect(deployment.plan.config.memoryMB == smaller.memoryMB &&
                   machines[0].memoryMB_available == availableAfterSmallerObservation &&
                   machines[0].storageMB_available == storageAfterSmallerObservation,
               "serving_resource_cold_stale_runtime_cannot_revert_authority_or_double_charge");

  // The normal inventory path remains authoritative for an observed allocation.
  // Its stale large config is projected back to the smaller durable target,
  // while the physical large allocation retains the conservative reservation.
  ContainerPlan staleInventory = brain.statefulServingRuntimeStates[0].plan;
  staleInventory.config = desired;
  staleInventory.runtimeReady = true;
  String serializedStaleInventory = {};
  BitseryEngine::serialize(serializedStaleInventory, staleInventory);
  String staleInventoryUpload = {};
  const uint32_t staleInventoryHeader =
      Message::appendHeader(staleInventoryUpload, NeuronTopic::stateUpload);
  local_container_subnet6 staleInventoryNetwork = {};
  staleInventoryNetwork.dpfx = brain.brainConfig.datacenterFragment;
  staleInventoryNetwork.mpfx[2] = uint8_t(machines[0].fragment);
  Message::appendAlignedBuffer<Alignment::one>(
      staleInventoryUpload, reinterpret_cast<const uint8_t *>(&staleInventoryNetwork),
      sizeof(staleInventoryNetwork));
  Message::appendValue(staleInventoryUpload, serializedStaleInventory);
  Message::finish(staleInventoryUpload, staleInventoryHeader);
  brain.neuronHandler(&machines[0].neuron,
                      reinterpret_cast<Message *>(staleInventoryUpload.data()));
  suite.expect(deployment.plan.config.memoryMB == smaller.memoryMB &&
                   containers[0].runtime_memoryMB == desiredTotalMemory &&
                   containers[0].runtime_storageMB == desiredTotalStorage &&
                   machines[0].memoryMB_available == availableAfterDesiredReservation &&
                   machines[0].storageMB_available == storageAfterDesiredReservation,
               "serving_resource_stale_inventory_preserves_observed_large_allocation_under_smaller_authority");
  ApplicationConfig topologyChange = desired;
  uint32_t probeCores = desired.nLogicalCores;
  while (prodigyStatefulWorkerCountForLogicalCores(probeCores) ==
         prodigyStatefulWorkerCountForLogicalCores(desired.nLogicalCores)) ++probeCores;
  topologyChange.nLogicalCores = probeCores;
  ApplicationConfig nonResource = desired;
  nonResource.sTilKillable += 1;
  const uint64_t generation = brain.masterAuthorityRuntimeState.generation;
  suite.expect(brain.prepareStatefulServingResourceAdjustment(&deployment, topologyChange) == Admission::rejected &&
                   brain.prepareStatefulServingResourceAdjustment(&deployment, nonResource) == Admission::rejected &&
                   brain.masterAuthorityRuntimeState.generation == generation,
               "serving_resource_rejects_topology_and_nonresource_mutations_without_authority_change");

  // Exercise the real uncovered loadStress branch.  It has no serving
  // authority, so the already-applied scalar target must enter the ordinary
  // DeploymentPlan map and persistent recovery snapshot.
  brain.masterAuthorityRuntimeState.statefulServingAuthorities.clear();
  brain.statefulServingRuntimeStates.clear();
  // A store decides growth only from a running, healthy cohort.
  deployment.state = DeploymentState::running;
  deployment.plan.verticalScalers.clear();
  VerticalScaler legacyMemory = {};
  legacyMemory.name.assign(ProdigyMetrics::runtimeContainerMemoryUtilPctName);
  legacyMemory.percentile = 95.0;
  legacyMemory.lookbackSeconds = 60;
  legacyMemory.threshold = 0.50;
  legacyMemory.direction = Scaler::Direction::upscale;
  legacyMemory.resource = ScalingDimension::memory;
  legacyMemory.increment = 128;
  deployment.plan.verticalScalers.push_back(legacyMemory);
  brain.deploymentPlans.insert_or_assign(deployment.plan.config.deploymentID(), deployment.plan);
  clearNeuronBuffers();
  brain.holdRuntimePersistence = false;
  const uint32_t persistenceBeforeLegacy = brain.persistCalls;
  brain.metrics.record(deployment.plan.config.deploymentID(), containers[0].uuid,
                       ProdigyMetrics::runtimeContainerMemoryUtilPctKey(),
                       Time::now<TimeResolution::ms>(), 1.0);
  TimeoutPacket legacyAutoscale = {};
  legacyAutoscale.flags = uint64_t(DeploymentTimeoutFlags::autoscale);
  deployment.dispatchTimeout(&legacyAutoscale);
  const uint32_t legacyTargetMemory = smaller.memoryMB + legacyMemory.increment;
  ProdigyPersistentMasterAuthorityPackage persistedLegacy = {};
  brain.capturePersistentMasterAuthorityPackage(persistedLegacy);
  StreamingTestBrain recoveredLegacy = {};
  recoveredLegacy.iaas = &iaas;
  const bool recoveredLegacyTarget =
      recoveredLegacy.applyPersistentMasterAuthorityPackage(persistedLegacy) &&
      recoveredLegacy.deploymentPlans.contains(deployment.plan.config.deploymentID()) &&
      recoveredLegacy.deploymentPlans.at(deployment.plan.config.deploymentID()).config.memoryMB == legacyTargetMemory;
  const auto publishedLegacy = brain.deploymentPlans.find(deployment.plan.config.deploymentID());
  suite.expect(brain.persistCalls > persistenceBeforeLegacy &&
                   publishedLegacy != brain.deploymentPlans.end() &&
                   publishedLegacy->second.config.memoryMB == legacyTargetMemory &&
                   persistedLegacy.deploymentPlans.at(deployment.plan.config.deploymentID()).config.memoryMB == legacyTargetMemory &&
                   recoveredLegacyTarget &&
                   deployment.statefulConstructionConfigForShardGroup(0).memoryMB == legacyTargetMemory &&
                   countFrames(NeuronTopic::adjustContainerResources) == 3 &&
                   brain.prepareStatefulServingResourceAdjustment(&deployment, deployment.plan.config) == Admission::ready,
               "serving_resource_legacy_load_stress_publishes_persists_and_recovers_uncovered_target");

  // Round trip for one stateful member: the scaler's adjustContainerResources
  // frame carries the grown target to its Neuron, which forwards resourceDelta
  // to the container; the container applies it and acknowledges.
  bool memberFrame = false, memberAcknowledged = false;
  uint32_t memberAppliedMemoryMB = 0, memberFrameMemoryMB = 0;
  forEachMessageInBuffer(machines[0].neuron.wBuffer, [&](Message *message) {
    if (NeuronTopic(message->topic) != NeuronTopic::adjustContainerResources) return;
    uint8_t *args = message->args;
    uint128_t uuid = 0; uint16_t cores = 0; uint32_t memoryMB = 0, storageMB = 0, graceSeconds = 0;
    bool isDownscale = true;
    Message::extractArg<ArgumentNature::fixed>(args, uuid);
    Message::extractArg<ArgumentNature::fixed>(args, cores);
    Message::extractArg<ArgumentNature::fixed>(args, memoryMB);
    Message::extractArg<ArgumentNature::fixed>(args, storageMB);
    Message::extractArg<ArgumentNature::fixed>(args, isDownscale);
    Message::extractArg<ArgumentNature::fixed>(args, graceSeconds);
    // This fixture proves every Neuron runs the current bundle. A resize
    // must request the resize adoption reply and carry its deltaID.
    if (uuid != containers[0].uuid || isDownscale || args >= message->terminal()) return;
    uint8_t observationVersion = 0;
    uint64_t deltaID = 0;
    Message::extractArg<ArgumentNature::fixed>(args, observationVersion);
    if (observationVersion != ProdigyIngressValidation::containerResourceObservationResizeAdoptionVersion) return;
    Message::extractArg<ArgumentNature::fixed>(args, deltaID);
    if (deltaID == 0 || args != message->terminal()) return;
    memberFrame = deliverResourceDeltaToContainerHub(cores, memoryMB, storageMB, isDownscale, graceSeconds,
                                                     memberAcknowledged, memberAppliedMemoryMB);
    memberFrameMemoryMB = memoryMB;
  });
  suite.expect(memberFrame && memberAcknowledged && memberFrameMemoryMB == legacyTargetMemory &&
                   memberAppliedMemoryMB == legacyTargetMemory,
               "serving_resource_vertical_scaler_round_trips_resource_delta_ack_on_a_stateful_member");
  suite.expect(replayCarries(deployment.plan.config) && deployment.plan.config.memoryMB == legacyTargetMemory,
               "serving_resource_neuron_replay_carries_the_uncovered_grown_grant");

  // A four-shared-core store on a plan that allows in-place updates.
  // Each CPU step raises every member's grant in place and delivers the new
  // core count; the database adds its workers live. Prodigy asserts nothing
  // about workers, and a member's topology stays as launched.
  for (uint32_t i = 0; i < 3; ++i)
  {
    sendResourceReply(i, containers[i].uuid, uint16_t(applicationSharedCPUCoreHint(deployment.plan.config)),
                      deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
    prodigyAdjustMachineCPUCommitment(&machines[i], deployment.plan.config, -1);
  }
  const StatefulTopology launchedTopology = containers[0].effectiveStatefulTopology(deployment.plan);
  deployment.plan.stateful.allowUpdateInPlace = true;
  deployment.plan.config.cpuMode = ApplicationCPUMode::shared;
  deployment.plan.config.sharedCPUMillis = 4'000;
  deployment.plan.config.nLogicalCores = 4;
  for (uint32_t i = 0; i < 3; ++i)
  {
    prodigyAdjustMachineCPUCommitment(&machines[i], deployment.plan.config, 1);
    containers[i].runtime_nLogicalCores = uint16_t(applicationSharedCPUCoreHint(deployment.plan.config));
    containers[i].explicitStatefulTopology = launchedTopology;
  }
  brain.deploymentPlans.insert_or_assign(deployment.plan.config.deploymentID(), deployment.plan);
  VerticalScaler legacyCPU = legacyMemory;
  legacyCPU.name.assign(ProdigyMetrics::runtimeContainerCpuUtilPctName);
  legacyCPU.resource = ScalingDimension::cpu;
  legacyCPU.increment = 1;
  deployment.plan.verticalScalers.clear();
  deployment.plan.verticalScalers.push_back(legacyCPU);
  const int32_t sharedBeforeSteps = machines[2].sharedCPUMillis_available;
  bool steppedInPlace = true;
  for (const uint16_t step : {uint16_t(5), uint16_t(6)})
  {
    clearNeuronBuffers();
    // Past the rule's default two-minute evaluation interval.
    deployment.recoverScalerEvaluationTime(Time::now<TimeResolution::ms>() - 600'000);
    brain.metrics.record(deployment.plan.config.deploymentID(), containers[0].uuid,
                         ProdigyMetrics::runtimeContainerCpuUtilPctKey(), Time::now<TimeResolution::ms>(), 1.0);
    deployment.dispatchTimeout(&legacyAutoscale);
    steppedInPlace &= deployment.plan.config.nLogicalCores == step &&
        applicationSharedCPUCoreHint(deployment.plan.config) == step &&
        countFrames(NeuronTopic::adjustContainerResources) == 3 && commandsCarry(deployment.plan.config) &&
        !deployment.statefulWorkerTopologyUpgradePending && !deployment.statefulDeferredScaleIntentPending() &&
        replayCarries(deployment.plan.config);
    for (uint32_t i = 0; i < 3; ++i)
      steppedInPlace &= equalSerializedObjects(containers[i].explicitStatefulTopology, launchedTopology);
    if (step == 6) break;
    for (uint32_t i = 0; i < 3; ++i)
      sendResourceReply(i, containers[i].uuid, step, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
    steppedInPlace &= ProdigyDeploymentTargetTestAccess::unobservedResizeMembers(deployment) == 0;
  }
  suite.expect(steppedInPlace, "serving_resource_four_core_store_steps_to_five_and_six_cores_in_place");

  // The third member's Neuron cannot apply six cores and reports the five it
  // still has. The Brain records five for it, returns the step's capacity on
  // its machine, reports it once, and waits for it no longer.
  sendResourceReply(0, containers[0].uuid, 6, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
  sendResourceReply(1, containers[1].uuid, 6, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
  const bool waitingOnRefusing = ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[2].uuid);
  sendResourceReply(2, containers[2].uuid, 5, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, false);
  suite.expect(waitingOnRefusing && ProdigyDeploymentTargetTestAccess::unobservedResizeMembers(deployment) == 0 &&
                   containers[2].runtime_nLogicalCores == 5 && containers[0].runtime_nLogicalCores == 6 &&
                   machines[2].sharedCPUMillis_available == sharedBeforeSteps - 1'000 &&
                   deployment.statefulResizeRefusalReports == 1,
               "serving_resource_refused_grant_releases_the_member_and_records_what_its_cgroup_has");

  // The machine capacity rebuild charges the refused member for the grant its
  // cgroup still has, not the plan's: both machines host one member, and the
  // refused one holds a core less.
  (void)brain.refreshStatefulServingMachineCapacity({&machines[1], &machines[2]});
  suite.expect(machines[2].sharedCPUMillis_available - machines[1].sharedCPUMillis_available == 1'000,
               "serving_resource_capacity_rebuild_charges_a_refused_member_what_it_holds");

  // Each refused grant is reported. The next step to seven cores reaches
  // every member; the formerly refused one applies it, another refuses it.
  clearNeuronBuffers();
  deployment.recoverScalerEvaluationTime(Time::now<TimeResolution::ms>() - 600'000);
  brain.metrics.record(deployment.plan.config.deploymentID(), containers[0].uuid,
                       ProdigyMetrics::runtimeContainerCpuUtilPctKey(), Time::now<TimeResolution::ms>(), 1.0);
  deployment.dispatchTimeout(&legacyAutoscale);
  const bool steppedToSeven = deployment.plan.config.nLogicalCores == 7;
  sendResourceReply(0, containers[0].uuid, 7, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
  sendResourceReply(2, containers[2].uuid, 7, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, true);
  const uint32_t reportsBeforeSecond = deployment.statefulResizeRefusalReports;
  sendResourceReply(1, containers[1].uuid, 6, deployment.plan.config.memoryMB, deployment.plan.config.storageMB, false);
  suite.expect(steppedToSeven && reportsBeforeSecond == 1 && deployment.statefulResizeRefusalReports == 2 &&
                   containers[2].runtime_nLogicalCores == 7 && containers[1].runtime_nLogicalCores == 6 &&
                   ProdigyDeploymentTargetTestAccess::unobservedResizeMembers(deployment) == 0,
               "serving_resource_reports_each_refused_grant_once");

  // Resize adoption on the next step (to eight cores). Deferred is neither
  // capacity gained nor a refusal; a stale deltaID is ignored; a first
  // rejection retries under a new deltaID and the second is the refusal.
  // Nothing here grows the deployment horizontally.
  {
    clearNeuronBuffers();
    deployment.recoverScalerEvaluationTime(Time::now<TimeResolution::ms>() - 600'000);
    brain.metrics.record(deployment.plan.config.deploymentID(), containers[0].uuid,
                         ProdigyMetrics::runtimeContainerCpuUtilPctKey(), Time::now<TimeResolution::ms>(), 1.0);
    const uint32_t groupsBefore = deployment.nShardGroups;
    deployment.dispatchTimeout(&legacyAutoscale);
    const uint32_t memoryMB = deployment.plan.config.memoryMB, storageMB = deployment.plan.config.storageMB;
    const auto *first = brain.resizeAdoptionRecordView(containers[0].uuid);
    const auto *second = brain.resizeAdoptionRecordView(containers[1].uuid);
    const bool stepped = deployment.plan.config.nLogicalCores == 8 && first != nullptr && second != nullptr &&
        first->cores == 8 && first->outstanding() && second->outstanding() && first->deltaID != second->deltaID;
    const uint64_t firstID = first ? first->deltaID : 0, secondID = second ? second->deltaID : 0;
    sendResourceReply(2, containers[2].uuid, 8, memoryMB, storageMB, true);

    String reason = {};
    reason.assign("workers not quiescent"_ctv);
    const bool deferredValid = sendResizeAdoptionReply(brain, machines[0], containers[0].uuid, 8, memoryMB, storageMB, true,
                                                       firstID, ProdigyResizeOutcome::deferred, reason);
    first = brain.resizeAdoptionRecordView(containers[0].uuid);
    const DeploymentStatusReport report = deployment.generateReport();
    String printed = {};
    report.stringify(printed, 0);
    suite.expect(stepped && deferredValid && first != nullptr && first->outstanding() && first->deferredSinceMs > 0 &&
                     ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[0].uuid) &&
                     deployment.statefulResizeRefusalReports == 2 &&
                     std::string_view(reinterpret_cast<const char *>(printed.data()), printed.size()).find("storeAdoption=deferred reason=\"workers not quiescent\"") != std::string_view::npos,
                 "resize_adoption_deferred_is_recorded_reported_and_not_capacity");

    (void)sendResizeAdoptionReply(brain, machines[0], containers[0].uuid, 8, memoryMB, storageMB, true, firstID + 1000,
                                  ProdigyResizeOutcome::adopted, String());
    const bool staleIgnored = ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[0].uuid);
    (void)sendResizeAdoptionReply(brain, machines[0], containers[0].uuid, 8, memoryMB, storageMB, true, firstID,
                                  ProdigyResizeOutcome::adopted, String());
    first = brain.resizeAdoptionRecordView(containers[0].uuid);
    suite.expect(staleIgnored && !ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[0].uuid) &&
                     first != nullptr && !first->outstanding() && first->outcome == uint8_t(ProdigyResizeOutcome::adopted),
                 "resize_adoption_ignores_a_stale_delta_id_then_completes_on_the_pending_one");

    clearNeuronBuffers();
    reason.assign("cannot add a worker"_ctv);
    (void)sendResizeAdoptionReply(brain, machines[1], containers[1].uuid, 7, memoryMB, storageMB, false, secondID,
                                  ProdigyResizeOutcome::rejected, reason);
    second = brain.resizeAdoptionRecordView(containers[1].uuid);
    const uint64_t retryID = second ? second->deltaID : 0;
    suite.expect(second != nullptr && retryID != secondID && second->outstanding() && second->failures == 1 &&
                     countFrames(NeuronTopic::adjustContainerResources) == 1 &&
                     deployment.statefulResizeRefusalReports == 2 &&
                     ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[1].uuid),
                 "resize_adoption_first_rejection_retries_under_a_new_delta_id");
    (void)sendResizeAdoptionReply(brain, machines[1], containers[1].uuid, 7, memoryMB, storageMB, false, retryID,
                                  ProdigyResizeOutcome::rejected, reason);
    suite.expect(deployment.statefulResizeRefusalReports == 3 &&
                     !ProdigyDeploymentTargetTestAccess::awaitsResize(deployment, containers[1].uuid) &&
                     deployment.nShardGroups == groupsBefore,
                 "resize_adoption_second_rejection_marks_resize_refused_without_horizontal_growth");

    // A rejection that names why (relaunchRequired) is never retried: the
    // same delta cannot succeed. It is recorded and reported with its code.
    clearNeuronBuffers();
    const bool dispatched = brain.dispatchResizeGrant(&containers[2], 9, memoryMB, storageMB, false, 0);
    durableResizeRequests(brain);
    const auto *third = brain.resizeAdoptionRecordView(containers[2].uuid);
    const uint64_t thirdID = third ? third->deltaID : 0;
    const bool asked = dispatched && third != nullptr && third->outstanding() &&
        countFrames(NeuronTopic::adjustContainerResources) == 1;
    clearNeuronBuffers();
    reason.assign("caches sized at start"_ctv);
    (void)sendResizeAdoptionReply(brain, machines[2], containers[2].uuid, 8, memoryMB, storageMB, false, thirdID,
                                  ProdigyResizeOutcome::rejected, reason, ProdigyWire::ResourceDeltaReasonCode::relaunchRequired);
    durableResizeRequests(brain);
    third = brain.resizeAdoptionRecordView(containers[2].uuid);
    String relaunchPrinted = {};
    deployment.generateReport().stringify(relaunchPrinted, 0);
    suite.expect(asked && third != nullptr && third->deltaID == thirdID && !third->outstanding() &&
                     third->reasonCode == uint8_t(ProdigyWire::ResourceDeltaReasonCode::relaunchRequired) &&
                     countFrames(NeuronTopic::adjustContainerResources) == 0 &&
                     deployment.nShardGroups == groupsBefore &&
                     std::string_view(reinterpret_cast<const char *>(relaunchPrinted.data()), relaunchPrinted.size())
                         .find("code=relaunchRequired") != std::string_view::npos,
                 "resize_adoption_coded_rejection_is_not_retried_and_reports_its_code");
  }

  // The container hub installs the delivered core count on an accepted
  // delta, and a dedicated grant's CPU range exactly as the frame states it:
  // the store never infers the range from its old lowCPU. A shared grant
  // carries no range. No worker count crosses the frame.
  bool isolatedAck = false, sharedAck = false;
  uint32_t ignoredMemoryMB = 0;
  int isolatedHighCPU = 0, sharedHighCPU = 0;
  uint16_t isolatedCores = 0, sharedCores = 0;
  suite.expect(deliverResourceDeltaToContainerHub(5, 512, 1024, false, 0, isolatedAck, ignoredMemoryMB, 8,
                                                  &isolatedHighCPU, &isolatedCores) &&
                   isolatedAck && isolatedCores == 5 && isolatedHighCPU == 12 &&
                   deliverResourceDeltaToContainerHub(5, 512, 1024, false, 0, sharedAck, ignoredMemoryMB, -1,
                                                      &sharedHighCPU, &sharedCores) &&
                   sharedAck && sharedCores == 5 && sharedHighCPU == -1,
               "resource_delta_hub_installs_the_cores_and_the_stated_dedicated_cpu_range");

  for (uint32_t i = 0; i < 3; ++i)
  {
    deployment.containers.erase(&containers[i]);
    while (deployment.containersByShardGroup.eraseEntry(0, &containers[i])) {}
    machines[i].removeContainerIndexEntry(containers[i].deploymentID, &containers[i]);
    brain.containers.erase(containers[i].uuid);
    brain.neurons.erase(&machines[i].neuron);
    brain.machinesByUUID.erase(machines[i].uuid);
    brain.machines.erase(&machines[i]);
    brain.racks.erase(racks[i].uuid);
    racks[i].machines.erase(&machines[i]);
  }
  brain.deployments.erase(deployment.plan.config.deploymentID());
  brain.deploymentsByApp.erase(deployment.plan.config.applicationID);
  thisBrain = previousBrain;
  thisNeuron = previousNeuron;
}

static void testDeferredResizeObservationIdentity(TestSuite& suite)
{
  using Outcome = ProdigyResizeOutcome;
  Brain::DeferredResizeObservation observation{nullptr, 7, 2, 512, 1024, 0, 11, 42, Outcome::rejected};
  ProdigyResizeAdoptionRecord record = {};
  record.deploymentID = 11;
  record.deltaID = 42;
  record.answered = true;
  record.outcome = uint8_t(Outcome::rejected);
  suite.expect(observation.matches(&record, 7, 11) && !observation.matches(&record, 8, 11) &&
                   !observation.matches(&record, 7, 12) && !observation.matches(nullptr, 7, 11),
               "resize_refusal_requires_same_epoch_deployment_and_record");
  ++record.deltaID;
  suite.expect(!observation.matches(&record, 7, 11), "resize_new_delta_cannot_release_previous_refusal");
  --record.deltaID;
  record.outcome = uint8_t(Outcome::adopted);
  suite.expect(!observation.matches(&record, 7, 11), "resize_adoption_cannot_release_refusal");
  observation.outcome = Outcome::adopted;
  observation.applied = 1;
  record.adoptedCores = observation.cores;
  record.adoptedMemoryMB = observation.memoryMB;
  record.adoptedStorageMB = observation.storageMB;
  suite.expect(observation.matches(&record, 7, 11), "resize_exact_adoption_replay_matches");
  ++observation.memoryMB;
  suite.expect(!observation.matches(&record, 7, 11), "resize_altered_replay_cannot_replace_durable_observation");
}

// A store without room for its step orders one machine. While that machine is
// on its way, and once it has joined, the store orders no other one.
static void testStoreOrdersOneMachineForAStep(TestSuite& suite)
{
  ScopedFreshRing ring = {};
  ProvisioningTicketFixture fixture(62'031);
  auto& brain = fixture.brain;
  auto& provider = fixture.provider;
  auto& deployment = fixture.deployment;
  fixture.approveShape();
  const String type = brain.masterAuthorityRuntimeState.machineSchemas.front().schema;
  brain.brainConfig.bootstrapSshUser = "root"_ctv;
  brain.brainConfig.bootstrapSshPrivateKeyPath = "/tmp/test-key"_ctv;
  brain.brainConfig.remoteProdigyPath = "/root/prodigy"_ctv;
  brain.brainConfig.controlSocketPath = "/run/prodigy/control.sock"_ctv;
  deployment.plan.config.memoryMB = 1024;
  deployment.plan.stateful.writerMode = StatefulWriterMode::allMasters;
  deployment.plan.moveConstructively = true;
  deployment.state = DeploymentState::running;
  deployment.recomputeStatefulBaseTargetFromShardGroups();
  deployment.nDeployedBase = deployment.nHealthyBase = 3;
  MachineConfig owned = {};
  owned.slug.assign("owned-host"_ctv);
  owned.nLogicalCores = 8;
  owned.nMemoryMB = owned.nStorageMB = 8192;
  brain.brainConfig.configBySlug.insert_or_assign(owned.slug, owned);

  Machine machines[3] = {};
  Rack racks[3] = {};
  ContainerView members[3] = {};
  auto serve = [&](Machine& machine, uint32_t index, const String& slug) {
    machine.slug = slug;
    machine.state = MachineState::healthy;
    machine.runtimeReady = true;
    machine.fragment = machine.reportedFragment = 100 + index;
    machine.reportedDatacenterFragment = brain.brainConfig.datacenterFragment;
    machine.ownedLogicalCores = machine.totalLogicalCores = machine.nLogicalCores_available = 8;
    machine.ownedMemoryMB = machine.totalMemoryMB = machine.memoryMB_available = 8192;
    machine.ownedStorageMB = machine.totalStorageMB = machine.storageMB_available = 8192;
    prodigyRecomputeMachineCPUAvailability(&machine, prodigyActiveSharedCPUOvercommitPermille());
    machine.hardware = {};
    machine.hardware.cpu.architecture = brain.brainConfig.architecture;
    machine.hardwareRestoredFromTopology = false;
    seedPlacementInventory(machine, 4096, 4096);
    connectServingNeuron(brain, machine, index);
    brain.machines.insert(&machine);
    brain.machinesByUUID.insert_or_assign(machine.uuid, &machine);
    brain.neurons.insert(&machine.neuron);
  };
  for (uint32_t index = 0; index < 3; ++index)
  {
    machines[index].uuid = index ? uint128_t(0x62031100 + index) : fixture.self.uuid;
    machines[index].private4 = 0x0a090014 + index;
    machines[index].lifetime = MachineLifetime::owned;
    racks[index].uuid = machines[index].rackUUID = 0x62031200 + index;
    racks[index].machines.insert(&machines[index]);
    machines[index].rack = &racks[index];
    brain.racks.insert_or_assign(racks[index].uuid, &racks[index]);
    serve(machines[index], index, owned.slug);
    seatServingMember(brain, deployment, machines[index], members[index], index, 0, true);
  }
  brain.authoritativeTopology.machines.front().rackUUID = racks[0].uuid;
  machines[0].memoryMB_available = 0;
  ApplicationConfig larger = deployment.plan.config;
  larger.memoryMB += 256;
  const auto asks = [&] {
    const bool ordered = deployment.requestStatefulShortfall(larger);
    brain.flushProvisioningAcknowledgements();
    return ordered;
  };

  provider.suspendSpinForResult = true;
  provider.snapshotsToReturn.push_back(makeMachineSnapshot(type, "10.9.0.23"_ctv, "ordered-1"_ctv, 0x62031103));
  suite.expect(asks() && provider.spinCalls == 1 && provider.spinCounts.front() == 1 && provider.purchasePermits == 1 && provider.suspendedSpinStack,
               "store_without_room_orders_one_machine");
  suite.expect(asks() && provider.spinCalls == 1, "store_waits_for_the_machine_that_is_bought");
  provider.finishSuspendedSpinFailure();
  const auto& state = brain.masterAuthorityRuntimeState;
  Machine *joined = brain.findMachineByUUID(0x62031103);
  if (suite.require(joined && brain.authoritativeTopology.machines.size() == 2 && state.pendingAddMachinesOperations.empty() &&
                        state.pendingAddMachinesProvisioningIntents.empty(), "ordered_machine_is_recorded"))
  {
    serve(machines[0], 0, owned.slug);
    machines[0].memoryMB_available = 0;
    (void)asks();
    suite.expect(provider.spinCalls == 1, "store_waits_for_the_machine_that_starts");
    serve(*joined, 3, type);
    ApplicationDeployment::RoomMove move = {};
    suite.expect(!asks() && provider.spinCalls == 1 && provider.purchasePermits == 1 && state.pendingAddMachinesOperations.empty() &&
                     deployment.planRoom(larger, move) == ApplicationDeployment::RoomVerdict::moves && move.member == &members[0] &&
                     move.destination == joined,
                 "store_uses_the_machine_that_joined_and_orders_no_other");
  }
  deployment.containers.clear();
  brain.containers.clear();
  brain.neurons.clear();
  brain.machines.clear();
  brain.machinesByUUID.clear();
  brain.racks.clear();
  if (joined) delete joined->rack;
  delete joined;
}

static void testStatefulServingResourceAdjustment(TestSuite& suite, uint16_t applicationID = 0x7a51,
                                                  bool neverShard = false, bool relocate = false)
{
  testDeferredResizeObservationIdentity(suite);
  testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, relocate, false);
  if (relocate) testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, true, true);
  if (relocate) testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, true, false, true);
  if (relocate) testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, true, false, false, true);
  if (relocate) testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, true, false, false, false, true);
  if (relocate) testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, true, true, false, false, false, AfterCutover::queued);
  if (relocate)
    for (auto after : {AfterCutover::sourceLost, AfterCutover::sourceLostRecorded, AfterCutover::survivorLost,
                       AfterCutover::survivorAwaited, AfterCutover::replacementLost, AfterCutover::majorityLost,
                       AfterCutover::awaitedBeforeIt, AfterCutover::brainLost,
                       AfterCutover::rollout, AfterCutover::rolloutBesideIt, AfterCutover::survivorStale,
                       AfterCutover::survivorStaleBeforeIt, AfterCutover::survivorLeaves, AfterCutover::survivorUpdates,
                       AfterCutover::destinationLeaves, AfterCutover::destinationUpdates, AfterCutover::survivorUpdatesBeforeItGrows,
                       AfterCutover::siblingLeavesSince, AfterCutover::twoMachinesLeave, AfterCutover::typeRetires,
                       AfterCutover::anotherStoreMoves, AfterCutover::growsBesideALease})
      testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, true, false, false, false, false, after);
  if (relocate)
    testStatefulServingResourceAdjustmentCase(suite, applicationID, neverShard, true, false, false, true, false, AfterCutover::anotherStoreMoves);
}
