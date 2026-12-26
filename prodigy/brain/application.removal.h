#pragma once

// Removing an application from this cluster: every container of every version
// is stopped, and only when each is known to be gone do the versions, their
// images, leases and routes go. Until then the versions stay on every Brain, so
// that a new master, or a machine that was away, still finds the owner of what
// it runs. Nothing else in the cluster waits for this.
//
// Included at the end of prodigy/brain/brain.h.

struct ProdigyApplicationRemoval {
  struct Kill {
    uint64_t stream = 0; // the Neuron stream it was last sent on, plus one
    bool acknowledged = false;
  };
  uint64_t epoch = 0; // of the master that carries it out
  bytell_hash_map<uint128_t, Kill> kills;
};

// Its machine has stopped it, or no longer had it. Returns whether nothing else
// waits for that.
inline bool Brain::noteRemovedContainerStopped(NeuronView *neuron, uint128_t containerUUID)
{
  auto view = containers.find(containerUUID);
  if (view == containers.end() || view->second == nullptr || neuron == nullptr || view->second->machine != neuron->machine) return false;
  const uint16_t applicationID = ApplicationConfig::extractApplicationID(view->second->deploymentID);
  if (!applicationBeingRemoved(applicationID)) return false;
  auto& kills = applicationRemovals.find(applicationID)->second->kills;
  auto kill = kills.find(containerUUID);
  if (kill == kills.end() || containerRuntimeStateRetired(masterAuthorityRuntimeState, containerUUID)) return false;
  kill->second.acknowledged = true;
  noteContainerLaunchSettled(containerUUID, neuron);
  return !memberSuperseded(containerUUID);
}

inline bool Brain::applicationBeingRemoved(uint16_t applicationID) const
{
  auto removal = applicationRemovals.find(applicationID);
  return removal != applicationRemovals.end() && removal->second->epoch == masterAuthorityEpoch && weAreMaster;
}

inline bool Brain::removalAwaitsKill(const ContainerView *container) const
{
  if (container == nullptr) return false;
  const uint16_t applicationID = ApplicationConfig::extractApplicationID(container->deploymentID);
  if (!applicationBeingRemoved(applicationID)) return false;
  const auto& kills = applicationRemovals.find(applicationID)->second->kills;
  auto kill = kills.find(container->uuid);
  return kill != kills.end() && !kill->second.acknowledged;
}

// Asks the container's machine to stop it, once on each stream to it. Returns
// whether the container is known to be gone.
inline bool Brain::stopRemovedContainer(ProdigyApplicationRemoval& removal, ContainerView *container)
{
  // One that was only planned never had a process.
  if (container->machine == nullptr || container->state == ContainerState::none || container->state == ContainerState::planned) return true;
  ProdigyApplicationRemoval::Kill& kill = removal.kills[container->uuid];
  Machine *machine = container->machine;
  if (kill.acknowledged || retirementMachineGoneForGood(machine->uuid)) return true;
  ProdigyContainerRetirementJournal journal = {};
  if (decodeContainerRetirementJournal(masterAuthorityRuntimeState, journal))
    if (const auto *intent = prodigyFindContainerRetirementIntentInValidatedJournal(journal, container->uuid); intent != nullptr) return intent->killAcked;
  if (!neuronControlStreamActive(machine) || kill.stream == machine->neuron.ioGeneration + 1) return false;
  if (kill.stream == 0)
  {
    prodigyCancelWormholeRuntimeAckDeadline(container);
    if (mesh != nullptr)
    {
      mesh->stopAllSubscriptions(container);
      mesh->stopAllAdvertisments(container);
    }
    if (!container->wormholes.empty()) sendNeuronCloseSwitchboardWormholesToContainer(container);
    if (!container->whiteholes.empty()) sendNeuronCloseSwitchboardWhiteholesToContainer(container);
  }
  kill.stream = machine->neuron.ioGeneration + 1;
  machine->queueSend(NeuronTopic::killContainer, container->uuid);
  return false;
}

// Goes on removing the application. Called about once a second until it returns
// true: nothing of it runs here and no Brain knows a version of it.
inline bool Brain::removeApplication(uint16_t applicationID)
{
  if (!isActiveMaster()) return false;
  Vector<uint64_t> versions;
  for (const auto& [deploymentID, deployment] : deployments)
    if (deployment != nullptr && ApplicationConfig::extractApplicationID(deploymentID) == applicationID) versions.push_back(deploymentID);
  // A plan with no deployment yet belongs to an admission or a recovery.
  if (versions.empty() && std::none_of(deploymentPlans.begin(), deploymentPlans.end(), [&](const auto& entry) {
        return ApplicationConfig::extractApplicationID(entry.first) == applicationID; }))
  {
    applicationRemovals.erase(applicationID);
    return true;
  }
  std::shared_ptr<ProdigyApplicationRemoval>& removal = applicationRemovals[applicationID];
  if (removal == nullptr || removal->epoch != masterAuthorityEpoch)
  {
    removal = std::make_shared<ProdigyApplicationRemoval>();
    removal->epoch = masterAuthorityEpoch;
  }
  if (deploymentLifecycleRecoveryPending()) return false;

  bool stopped = true;
  Vector<ContainerView *> views;
  for (const auto& [uuid, container] : containers)
    if (container != nullptr && ApplicationConfig::extractApplicationID(container->deploymentID) == applicationID) views.push_back(container);
  for (ContainerView *container : views) stopped = stopRemovedContainer(*removal, container) && stopped;
  // A machine that has not said yet what it runs can have one that this master
  // was never told about.
  for (Machine *machine : machines)
  {
    if (machine == nullptr || machine->inventoryQuarantined || !neuronControlStreamActive(machine)) continue;
    const auto inventory = containerRetirementInventoryByMachine.find(machine->uuid);
    stopped = stopped && inventory != containerRetirementInventoryByMachine.end() && inventory->second.authorityEpoch == masterAuthorityEpoch &&
              inventory->second.ioGeneration == machine->neuron.ioGeneration;
  }
  if (!stopped) return false;

  // The oldest first, so that none of them is ever handed back to an older one.
  std::sort(versions.begin(), versions.end());
  for (const auto& [deploymentID, plan] : deploymentPlans)
    if (ApplicationConfig::extractApplicationID(deploymentID) == applicationID && !deployments.contains(deploymentID)) versions.push_back(deploymentID);
  for (uint64_t deploymentID : versions)
  {
    if (auto held = deployments.find(deploymentID); held != deployments.end() && held->second != nullptr)
    {
      spinApplicationFailed(held->second, String("the application was removed from this cluster"_ctv));
      held->second->clearDeferredStatefulScaleIntent();
      releaseGoneDeployment(held->second);
    }
    releaseRoutableResourceLeasesForDeployment(deploymentID);
    (void)removeTlsResumptionStateForDeployment(deploymentID);
    queueBrainReplication(BrainTopic::cullDeployment, deploymentID);
    ContainerStore::destroy(deploymentID);
    pendingReplicatedContainerRuntimeStates.erase(deploymentID);
    deploymentPlans.erase(deploymentID);
    if (auto failed = failedDeployments.find(deploymentID); failed != failedDeployments.end() && !failed->second.hasOperatorCancellation)
      failedDeployments.erase(failed);
  }
  applicationRemovals.erase(applicationID);
  machineCapacityFreed = true;
  basics_log("removed applicationID=%u versions=%u\n", unsigned(applicationID), unsigned(versions.size()));
  refreshMasterAuthorityRuntimeStateFromLiveFields();
  persistLocalRuntimeStateAsync();
  return true;
}
