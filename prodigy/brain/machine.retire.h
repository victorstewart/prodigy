#pragma once

#include <prodigy/brain/brain.h>
#include <prodigy/brain/retire.placement.h>

// Inventory and scheduling are single-threaded. No pointers from this
// snapshot or its provisional machines survive the call.
inline bool Brain::planMachineTypeRetirement(RetireMachineType& reply, bool& commit, String& failure)
{
  using Action = RetireMachineTypeAction;
  auto& state = masterAuthorityRuntimeState;
  commit = false;
  auto refuse = [&](const String& why) {
    failure = why;
    reply.growth.clear();
    if (reply.plan.size() > reply.planLimit) reply.plan.resize(reply.planLimit);
    return false;
  };
  if (!isActiveMaster() || !masterAuthorityEpoch ||
      reply.clusterUUID != brainConfig.clusterUUID || state.generation >= UINT64_MAX - 1)
    return refuse("cluster authority is unavailable or the cluster identity changed"_ctv);
  auto *schema = prodigyFindManagedMachineSchema(state.machineSchemas, reply.schema);
  if (!schema) return refuse("unknown machine type"_ctv);
  // A state that passes. Once the type is marked, the command asks again until
  // it is over. Nothing starts in such a state, and it cancels nothing.
  auto wait = [&](const String& reason) {
    if (!schema->retiring || reply.action == Action::cancel) return refuse(reason);
    reply.waiting = true;
    reply.plan = reason;
    return true;
  };
  if (!budgetAuthorityDurable()) return wait("waiting for the cluster state to be stored"_ctv);
  ClusterTopology topology = {};
  if (!loadAuthoritativeClusterTopology(topology) || !nBrains || clusterTopologyBrainCount(topology) != nBrains)
    return refuse("the Brain inventory is incomplete"_ctv);
  for (BrainView *peer : brains)
    if (peer && peer->connected && peer->version < ProdigyRetireMachineTypeMinimumVersion)
      return refuse("a connected Brain cannot read a retirement mark, update Prodigy first"_ctv);
  for (const auto& member : topology.machines)
    if (member.isBrain && !clusterMachineMatchesThisBrain(member))
    {
      BrainView *peer = brainPeerForTopologyMember(member);
      if (!masterHandoffPeerReady(peer)) return wait("a Brain is away or not ready"_ctv);
      if (peer->version < ProdigyRetireMachineTypeMinimumVersion)
        return refuse("a staying Brain cannot read a retirement mark"_ctv);
    }
  if (reply.action == Action::cancel)
  {
    commit = std::exchange(schema->retiring, false);
    reply.done = true;
    return true;
  }
  if (reply.action == Action::next && !schema->retiring && schema->budget)
    return refuse("this machine type is no longer being retired"_ctv);
  if (state.machineSchemas.size() < 2) return refuse("this is the only approved machine type"_ctv);
  for (const auto& other : state.machineSchemas)
    if (&other != schema && other.retiring) return refuse("finish the other machine type retirement first"_ctv);
  if (provisioningFrozen() || bundleUpdateOwnsMachineSet() || countActiveOSDrains() || hasPendingVMReimage())
    return refuse("cluster removal or a Prodigy or operating system update is open"_ctv);
  if (!statefulServingRecoveryReady() || recoveryPersistencePending || deploymentRecoveryOwed)
    return wait("cluster recovery is open"_ctv);
  for (const auto& pending : state.pendingAddMachinesProvisioningIntents)
    if (machineOrderNeedsOperator(pending))
      return refuse("an order needs a decision in listMachinePurchases"_ctv);
  for (const auto& operation : state.pendingAddMachinesOperations)
    if (!operation.request.removedMachines.empty()) return refuse("a machine removal is open"_ctv);
  if (!state.pendingAddMachinesOperations.empty() || !state.pendingAddMachinesProvisioningIntents.empty() ||
      !state.pendingAutonomousProvisioningOperations.empty())
    return wait("waiting for the open order and its topology commit"_ctv);
  for (const auto& [id, retired] : retiredMachineIdentities)
    if (!retired.authoritySettled)
    {
      if (retired.destroyRequired && !retired.destroySucceeded)
        return refuse("a machine has left the cluster but provider deletion is unconfirmed, its budget is still charged"_ctv);
      return wait("waiting for a previous removal to settle"_ctv);
    }

  std::vector<Machine *> existing, leaving;
  std::vector<RetireMember> displaced;
  bool rented = false;
  for (const auto& entry : topology.machines)
  {
    Machine *machine = findMachineByUUID(entry.uuid);
    String id;
    id.assignItoh(entry.uuid);
    if (machine && bareMetalAwaitsReturn(machine))
    {
      failure.snprintf<"bare metal machine {} is away"_ctv>(id);
      return false;
    }
    if (machine && (machine->state == MachineState::updatingOS || machine->osUpdateCommandIssued))
      return refuse("a machine is updating its operating system"_ctv);
    if (!machine || !prodigyMachineServes(machine) || !machineReportedItsContainers(machine))
      return wait("waiting for every published machine to register and report healthy inventory"_ctv);
    const bool target = entry.cloud.schema.equals(schema->schema);
    if (target != machine->slug.equals(schema->schema))
      return refuse("machine type differs between the topology and live inventory"_ctv);
    if (!target)
    {
      if (!prodigyMachineReadyForScheduling(machine)) return wait("another machine is leaving"_ctv);
      if (ApplicationDeployment::currentPlacementInventory(machine)) existing.push_back(machine);
      continue;
    }
    if (!machine->claims.empty()) return wait("a placement claim has not settled on a leaving machine"_ctv);
    if (entry.isBrain || machine->isBrain)
      return refuse("a replacement Brain must be ready first, but adding a fourth voting Brain violates the odd membership rule"_ctv);
    for (const auto& prefix : brainConfig.distributableExternalSubnets)
      if (prefix.ingressScope == RoutableIngressScope::singleMachine && prefix.machineUUID == entry.uuid)
      {
        failure.snprintf<"machine {} owns a singleMachine ingress prefix"_ctv>(id);
        return false;
      }
    rented |= entry.source == ClusterMachineSource::created;
    leaving.push_back(machine);
    reply.plan.snprintf_add<"Machine {} will leave. "_ctv>(id);
    if (entry.source == ClusterMachineSource::created) reply.plan.append("Provider deletion must be confirmed.\n"_ctv);
    else reply.plan.append("Adopted machine stays at the provider.\n"_ctv);
  }

  if (leaving.empty())
  {
    uint64_t used = 0, reserved = 0;
    if (!managedMachineSchemaUsage(topology, *schema, used, reserved) || used)
      return refuse("the type still has billed machines or an open order"_ctv);
    reply.done = true;
    reply.plan.assign("No machines remain. The completed type keeps a zero budget."_ctv);
    if (reply.action != Action::check && (schema->budget || schema->retiring))
    {
      schema->budget = 0;
      schema->retiring = false;
      commit = true;
    }
    return true;
  }
  if (reply.action == Action::next && !schema->retiring) return refuse("retirement was cancelled"_ctv);
  for (const auto& [id, deployment] : deployments)
    if (deployment && (deployment->nHealthyBase < deployment->nTargetBase ||
                       !deployment->unlaunchedPlannerReservationsQuiescent()))
      return wait("a deployment has missing healthy members or outstanding placements"_ctv);
  for (const auto& [uuid, member] : containers)
  {
    if (!member || !member->machine || member->state == ContainerState::destroyed ||
        member->state == ContainerState::none) continue;
    auto owner = deployments.find(member->deploymentID);
    if (owner == deployments.end() || !owner->second) return refuse("a container has no deployment"_ctv);
    auto *deployment = owner->second;
    if (member->state != ContainerState::healthy || !member->runtimeReady || member->recoveryHeld ||
        member->processLost || member->plannedWork || deployment->state != DeploymentState::running ||
        deployment->previous || deployment->next || deployment->lifecycleAwaitingPromotionResume() ||
        (member->isStateful && (statefulReseedRequired(member) || memberRelocation(member->deploymentID))))
      return wait("a member is unhealthy, moving, updating or still recovering"_ctv);
    if (!member->machine->slug.equals(schema->schema)) continue;
    if (std::find(leaving.begin(), leaving.end(), member->machine) == leaving.end())
      return refuse("a container belongs to an unpublished machine"_ctv);
    if (deployment->plan.config.type == ApplicationType::task)
      return refuse("a task must finish before its machine can leave"_ctv);
    displaced.push_back({deployment, deployment->resourceConfigForContainer(member), member->shardGroup});
    if (member->isStateful && !deployment->plan.moveConstructively &&
        deployment->plan.stateful.writerMode == StatefulWriterMode::localSingleWriter)
      reply.plan.snprintf_add<"{} group {itoa} runs with two replicas during seeding. Writes may pause during writer handoff.\n"_ctv>(
          operatorApplicationName(member->applicationID), uint64_t(member->shardGroup));
  }

  std::vector<std::unique_ptr<Machine>> shapes;
  std::vector<RetireType> types;
  for (const auto& other : state.machineSchemas)
  {
    if (&other == schema || other.retiring || other.lifetime == MachineLifetime::spot ||
        !other.deployable.valid() || !other.cpu.authoritative() || !iaas || !iaas->supports(other.kind)) continue;
    uint64_t used = 0, reserved = 0;
    if (!managedMachineSchemaUsage(topology, other, used, reserved) || used > other.budget)
      return refuse("the alternative machine type has inconsistent billing records"_ctv);
    auto& prototype = *shapes.emplace_back(std::make_unique<Machine>());
    const auto& capacity = other.deployable;
    const uint64_t shared = uint64_t(capacity.logicalCores) * prodigyActiveSharedCPUOvercommitPermille();
    const uint64_t storage = uint64_t(capacity.artifactMB) + capacity.dataMB;
    if (shared > INT32_MAX || storage > INT32_MAX || capacity.memoryMB > INT32_MAX)
      return refuse("the approved machine size exceeds the placement limits"_ctv);
    prototype.slug = other.schema;
    prototype.state = MachineState::deploying;
    prototype.lifetime = other.lifetime;
    prototype.hardware.cpu.architecture = other.cpu.architecture;
    prototype.hardware.cpu.isaFeatures = other.cpu.isaFeatures;
    prototype.nLogicalCores_available = int32_t(capacity.logicalCores);
    prototype.sharedCPUMillis_available = int32_t(shared);
    prototype.memoryMB_available = int32_t(capacity.memoryMB);
    prototype.storageMB_available = int32_t(storage);
    prototype.storageCapacity.artifactMB = capacity.artifactMB;
    prototype.storageCapacity.dataMB = capacity.dataMB;
    types.push_back({&prototype, uint32_t(other.budget - used), std::nullopt});
  }

  sortRetireMembersForPlacement(displaced);
  const auto placement = calculateRetirePlacement(displaced, existing, types);
  if (!placement.possible)
  {
    if (placement.inconclusive) return refuse("the placement search limit was reached, capacity is unproven"_ctv);
    for (const auto index : placement.blocked)
    {
      const auto& member = displaced[index];
      reply.plan.snprintf_add<"{} group {itoa} needs {itoa} CPU millis, {itoa} MiB memory and {itoa} MiB storage.\n"_ctv>(
          operatorApplicationName(member.config.applicationID), uint64_t(member.shardGroup),
          uint64_t(applicationRequestedCPUMillis(member.config)), uint64_t(member.config.totalMemoryMB()),
          uint64_t(member.config.totalStorageMB()));
    }
    for (size_t i = 0; i < types.size(); ++i)
      if (placement.extraBudget[i])
        reply.plan.snprintf_add<"Increase the {} budget by {itoa}.\n"_ctv>(types[i].prototype->slug, uint64_t(placement.extraBudget[i]));
    return refuse("no eligible placement within the approved sizes, racks and budgets"_ctv);
  }
  for (size_t i = 0; i < types.size(); ++i)
  {
    if (!placement.rentals[i]) continue;
    if (!iaas->supportsAutoProvision() || !iaas->supportsDurableProvisioningRetryIdentity())
      return refuse("the provider cannot safely order the replacement machines"_ctv);
    auto& growth = reply.growth.emplace_back();
    growth.clusterUUID = reply.clusterUUID;
    growth.schema = types[i].prototype->slug;
    growth.count = placement.rentals[i];
    for (const auto& entry : topology.machines)
      if (entry.cloud.schema.equals(growth.schema)) ++growth.count;
    reply.plan.snprintf_add<"Rent {itoa} of type {}. Monthly price unavailable.\n"_ctv>(uint64_t(placement.rentals[i]), growth.schema);
  }
  if (placement.inconclusive)
    reply.plan.append("The search limit was reached, fewer machines may be enough.\n"_ctv);
  if (reply.plan.size() > reply.planLimit || reply.growth.size() > 256) return refuse("the retirement plan exceeds the reply limit"_ctv);
  if (rented)
  {
    if (reply.action != Action::check)
      return refuse("rented machines need journal-first removal recovery before this command can proceed"_ctv);
    reply.plan.append("Capacity check only. Execution awaits journal-first removal recovery.\n"_ctv);
    if (reply.plan.size() > reply.planLimit) return refuse("the retirement plan exceeds the reply limit"_ctv);
  }
  std::sort(leaving.begin(), leaving.end(), [](auto *a, auto *b) { return a->uuid < b->uuid; });
  if (reply.growth.empty()) reply.machineUUID = leaving.front()->uuid;
  if (reply.action == Action::begin && !schema->retiring)
  {
    schema->retiring = true;
    commit = true;
  }
  if (reply.action == Action::next && reply.machineUUID) noteHostedShardGroups(leaving.front());
  return true;
}

// Resolve the worker on the master that admits each step. A cancelled or
// superseded plan cannot turn a delayed client message into a new removal.
// Reuse the drain and membership responses, including their refusal details.
inline void Brain::advanceRetiringWorker(Mothership *stream, const RetireMachineType& request)
{
  const uint128_t uuid = request.machineUUID;
  String failure;
  ClusterTopology topology = {};
  const auto& state = masterAuthorityRuntimeState;
  Machine *machine = findMachineByUUID(uuid);
  if (!isActiveMaster() || brainConfig.clusterUUID != request.clusterUUID || !machine ||
      !machineSchemaRetiring(request.schema) || !machine->slug.equals(request.schema) || machine->isBrain ||
      !loadAuthoritativeClusterTopology(topology))
    failure.assign("the retirement mark or worker is no longer current"_ctv);
  const auto worker = std::find_if(topology.machines.begin(), topology.machines.end(), [&](const auto& item) {
    return item.uuid == uuid && !item.isBrain && item.source == ClusterMachineSource::adopted &&
           item.cloud.schema.equals(request.schema);
  });
  if (failure.empty() && worker == topology.machines.end()) failure.assign("the adopted worker has changed"_ctv);
  if (request.action == RetireMachineTypeAction::drain)
  {
    ProdigyMachinesLeave question = {}, answer = {};
    question.clusterUUID = request.clusterUUID;
    question.machines.emplace_back().machineUUID = uuid;
    answer.clusterUUID = request.clusterUUID;
    if (failure.empty() && (!budgetAuthorityDurable() || !statefulServingRecoveryReady() || bundleUpdateOwnsMachineSet() ||
        !masterAuthorityGenerationAcknowledgedByTopologyPeers(state.generation, true)))
      failure.assign("the retirement is waiting for a ready cluster and Brain receipts"_ctv);
    if (failure.empty()) answerMachinesLeave(question, answer);
    else answer.failure = failure;
    String bytes;
    BitseryEngine::serialize(bytes, answer);
    Message::construct(stream->wBuffer, MothershipTopic::retireMachineType, bytes);
    return;
  }

  PendingAuthorityReply<AddMachines> result = {};
  result.stream = stream;
  result.streamIncarnation = stream->connectionIncarnation;
  result.authorityEpoch = masterAuthorityEpoch;
  if (failure.empty())
  {
    RetireMachineType check = request;
    check.action = RetireMachineTypeAction::check;
    check.machineUUID = 0;
    bool commit = false;
    if (planMachineTypeRetirement(check, commit, failure))
    {
      // Progress tells Mothership that this step can succeed later.
      if (check.waiting) failure = check.plan;
      else if (check.machineUUID != uuid || !machine->leavingUntilMs || machine->leavingUntilMs <= Time::msSinceBoot() ||
               machineHasRemainingProcesses(machine) || machine->indexedContainerCount() || machine->leavesWithLoss)
        failure.assign("the retiring worker is no longer confirmed empty and ready to leave"_ctv);
      else if (!masterAuthorityGenerationAcknowledgedByTopologyPeers(state.generation, true))
      {
        check.waiting = true;
        failure.assign("waiting for Brain receipts"_ctv);
      }
      result.response.isProgress = check.waiting;
    }
  }
  if (!failure.empty())
  {
    result.response.failure = failure;
    sendAuthorityReply(result, MothershipTopic::retireMachineType, "retiring-worker-refused");
    return;
  }
  AddMachines removal = {};
  removal.clusterUUID = request.clusterUUID;
  removal.removedMachines.push_back(*worker);
  const std::weak_ptr<uint8_t> alive = persistenceLifetime;
  addMachines(nullptr, std::move(removal), {}, nullptr,
      [this, alive, result = std::move(result)](AddMachines reply) mutable {
        if (alive.expired() || result.authorityEpoch != masterAuthorityEpoch) return;
        result.response = std::move(reply);
        sendAuthorityReply(result, MothershipTopic::retireMachineType, "retiring-worker-removed");
      });
}
