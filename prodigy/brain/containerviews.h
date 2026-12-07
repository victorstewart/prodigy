#pragma once

#include <prodigy/debug.h>
#include <prodigy/stateful.local.topology.handoff.h>

class DeploymentWork;

class ContainerView : public MeshNode, public Stream, public CoroutineStack, public SocketBase {
public:

  ApplicationLifetime lifetime;
  ContainerState state = ContainerState::none;

  uint128_t uuid;
  Machine *machine;
  uint64_t deploymentID;
  int64_t createdAtMs;
  uint32_t taskAttemptNumber = 0;
  Vector<IPPrefix> addresses;
  Vector<Wormhole> wormholes;
  Vector<Whitehole> whiteholes;
  ContainerNetworkAccess networkAccess = ContainerNetworkAccess::unrestricted;
  Vector<uint32_t> assignedGPUMemoryMBs;
  Vector<AssignedGPUDevice> assignedGPUDevices;
  uint8_t fragment;
  // Ephemeral launch fence for a durable Truth placement.  The resulting
  // meshAddress is persisted in the ordinary ContainerPlan; this only stops
  // the scheduler from replacing an assigned endpoint with a random fragment.
  uint128_t requiredGlobalSingleWriterMeshAddress = 0;
  int32_t globalSingleWriterMemberID = 0;

  uint32_t nCrashes;
  uint64_t statefulReseedControlGeneration = 0;
  uint64_t statefulReseedAuthorityEpoch = 0;
  uint32_t statefulReseedCrashCount = 0;

  DeploymentWork *plannedWork = nullptr;
  uint64_t destructionWaiterDeploymentID = 0;
  bool suppressStartupPairingNotifications = false;
  bool runtimeReady = false;
  // An authenticated current-stream readiness event can identify a process
  // started after the worker's last full inventory. Never use it for absence.
  uint64_t workerReadinessIOGeneration = 0;
  uint64_t workerReadinessAuthorityEpoch = 0;
  uint32_t workerReadinessCrashCount = 0;
  bool hasCredentialBundle = false;
  bool hasPendingCredentialBundle = false;
  int64_t pendingCredentialBundleSinceMs = 0;
  CredentialBundle credentialBundle;
  CredentialBundle pendingCredentialBundle;
  String credentialRefreshFailure;
  // Restored from the revision-bound desired bytes, never from a terminal ACK.
  uint64_t replacementTCPDrain = 0;
  bytell_hash_map<uint32_t, uint64_t> replacementTCPRouterAcks;
  uint64_t replacementTCPStopGeneration = 0;
  int64_t replacementTCPStopSentAtMs = 0;
  bool replacementTCPStopSent = false;
  String wormholeRuntimeRevision;
  String wormholeRuntimeDesired;
  bytell_hash_set<uint32_t> wormholeRuntimePendingMachines;
  bytell_hash_set<uint32_t> wormholeRuntimeFailedMachines;
  // Ephemeral per-machine acknowledgement fences. The operation wire format
  // predates version negotiation, so the live control-stream incarnation is
  // the request identity. Durable recovery restores only unresolved machine
  // sets; the next registered stream assigns its current incarnation.
  bytell_hash_map<uint32_t, uint64_t> wormholeRuntimePendingIOGenerations;
  // This is Brain-local delivery bookkeeping.  The durable route transaction
  // remains the revision plus desired bytes above; a recovered Brain may make
  // a fresh bounded delivery attempt for an unresolved machine.
  bytell_hash_map<uint32_t, uint8_t> wormholeRuntimeRetryAttempts;
  String wormholeRuntimeRetryRevision;
  String wormholeRuntimeFailure;
  TimeoutPacket *wormholeRuntimeAckDeadline = nullptr;
  bool wormholeRuntimeAckDeadlineIsRetry = false;
  bool wormholeRuntimeFailureSuppressedReady = false;
  bool statefulTopologyCutoverReady = false;
  uint32_t statefulTopologyCutoverSourceEpoch = 0;
  uint32_t statefulTopologyCutoverTargetEpoch = 0;
  // Current-stream observation only. Durable pair authority retains any
  // accepted proof; reconnect/recovery must request a fresh application reply.
  StatefulDataAuthorityReceipt statefulDataAuthorityReceipt;
  uint64_t statefulDataAuthorityReceiptIOGeneration = 0;
  uint64_t statefulDataAuthorityReceiptAuthorityEpoch = 0;
  uint32_t statefulDataAuthorityReceiptCrashCount = 0;
  // Per-Neuron incarnation only: the durable topology authority remains in
  // Brain's serving owner. A reconnect/crash always requires a fresh reply.
  StatefulLocalTopologyHandoffFrame statefulLocalTopologyHandoffRequest;
  StatefulLocalTopologyHandoffFrame statefulLocalTopologyHandoffReceipt;
  ProdigyStatefulStoreReceipt localTopologySeedReceipt = {.protocolVersion = 0};
  uint64_t localTopologySeedMasterEpoch = 0, localTopologySeedIOGeneration = 0;
  uint32_t localTopologySeedCrashCount = 0, localTopologySeedTargetEpoch = 0;
  uint64_t statefulLocalTopologyHandoffIOGeneration = 0;
  uint64_t statefulLocalTopologyHandoffAuthorityGeneration = 0;
  uint32_t statefulLocalTopologyHandoffCrashCount = 0;
  StatefulDataAuthorityPreparation statefulPreparationRequest;
  StatefulDataAuthorityPreparation statefulPreparationReceipt;
  String statefulPreparationPlanSHA256;
  uint64_t statefulPreparationIOGeneration = 0;
  uint64_t statefulPreparationAuthorityEpoch = 0;
  uint32_t statefulPreparationCrashCount = 0;

  bool isStateful = false;
  uint32_t shardGroup = 0; // only for stateful
  StatefulMeshRoles explicitStatefulMeshRoles = {};
  StatefulTopology explicitStatefulTopology = {};
  uint64_t declaredStatefulClientService = 0;
  uint16_t declaredStatefulClientPort = 0;

  // Runtime resource assignments tracked on the brain
  uint16_t runtime_nLogicalCores = 0;
  uint32_t runtime_memoryMB = 0;
  uint32_t runtime_storageMB = 0;

  bytell_hash_set<uint16_t> advertisingOnPorts;

  uint32_t generateContainerID(void)
  {
    // 3 machines bytes
    // 1 container byte

    uint32_t containerID = 0;

    uint8_t *head = reinterpret_cast<uint8_t *>(&containerID);
    memcpy(head, &machine->fragment, 3);
    memcpy(head + 3, &fragment, 1);

    return containerID;
  }

  bool canProxySendToNeuron(void) const
  {
    if (machine == nullptr)
    {
      return false;
    }

    NeuronView *neuron = &machine->neuron;
    if (Ring::socketIsClosing(neuron))
    {
      return false;
    }

    if (neuron->isFixedFile)
    {
      return neuron->fslot >= 0;
    }

    return neuron->fd >= 0;
  }

  // these are sent out through the brain's connection to the neuron on that machine
  template <typename... Args>
  void proxySend(NeuronTopic topic, Args&&...args)
  {
    if (canProxySendToNeuron() == false)
    {
      return;
    }

    machine->queueSend(topic, std::forward<Args>(args)...);
  }

  void proxySendPairingPayload(NeuronTopic topic, const String& payload, uint128_t address, bool activate)
  {
    if (canProxySendToNeuron() == false)
    {
      return;
    }

    uint32_t payloadBytes = uint32_t(payload.size());
    if (uint64_t(payloadBytes) != payload.size())
    {
      return;
    }

    if (activate && (!thisBrain ||
        !thisBrain->prepareNeuronPairingOverlay(machine, reinterpret_cast<const uint8_t *>(&address)))) return;
    uint32_t headerOffset = Message::appendHeader(machine->neuron.wBuffer, topic);
    Message::append(machine->neuron.wBuffer, uuid);
    if (payloadBytes > 0)
    {
      Message::append<Alignment::one>(machine->neuron.wBuffer, payload.data(), payloadBytes);
    }
    Message::finish(machine->neuron.wBuffer, headerOffset);
    Ring::queueSend(&machine->neuron);
  }

  void advertisementPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t applicationID, bool activate) override
  {
    if (suppressStartupPairingNotifications)
    {
      return;
    }

    String payload;
    if (ProdigyWire::serializeAdvertisementPairingPayload(payload, secret, address, service, applicationID, activate))
    {
      proxySendPairingPayload(NeuronTopic::advertisementPairing, payload, address, activate);
    }
  }

  void replayAdvertisementPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t applicationID) override
  {
    if (suppressStartupPairingNotifications)
    {
      return;
    }

    String payload;
    if (ProdigyWire::serializeAdvertisementPairingControlPayload(payload, secret, address, service, applicationID, true, true))
    {
      proxySendPairingPayload(NeuronTopic::advertisementPairing, payload, address, true);
    }
  }

  void subscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port, uint16_t applicationID, bool activate) override
  {
    if (suppressStartupPairingNotifications)
    {
      return;
    }

    if (activate == false)
    {
      PRODIGY_DEBUG_LOG(
                   "containerview subscriptionPairing uuid=%llu appID=%u service=%llu port=%u activate=%d state=%u runtimeReady=%d\n",
                   (unsigned long long)uuid,
                   unsigned(this->applicationID),
                   (unsigned long long)service,
                   unsigned(port),
                   int(activate),
                   unsigned(state),
                   int(runtimeReady));
      PRODIGY_DEBUG_FLUSH();
    }

    String payload;
    if (ProdigyWire::serializeSubscriptionPairingPayload(payload, secret, address, service, port, applicationID, activate))
    {
      proxySendPairingPayload(NeuronTopic::subscriptionPairing, payload, address, activate);
    }
  }

  void replaySubscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port, uint16_t applicationID) override
  {
    if (suppressStartupPairingNotifications)
    {
      return;
    }

    String payload;
    if (ProdigyWire::serializeSubscriptionPairingControlPayload(payload, secret, address, service, port, applicationID, true, true))
    {
      proxySendPairingPayload(NeuronTopic::subscriptionPairing, payload, address, true);
    }
  }

  uint128_t pairingAddress(void) const override
  {
    if (addresses.size() > 0)
    {
      uint128_t address = 0;
      memcpy(&address, addresses[0].network.v6, 16);
      return address;
    }

    return meshAddress;
  }

  uint16_t getRandomAdvertisementPort(void)
  {
    uint16_t port;

    do
    {
      port = Random::generateNumberWithNBits<16, uint16_t>();

    } while (port < 1024 || advertisingOnPorts.contains(port));

    return port;
  }

  uint32_t countSubscribers(void)
  {
    uint32_t count = 0;

    for (const auto& [key, subset] : advertisingTo)
    {
      count += subset.size();
    }

    return count;
  }

  bool readyForPairingNotifications(void) const override
  {
    return runtimeReady && state != ContainerState::destroyed && state != ContainerState::destroying && state != ContainerState::aboutToDestroy;
  }

  bool readyForSubscriptionPairingNotifications(void) const override
  {
    return canProxySendToNeuron() &&
           (state == ContainerState::scheduled ||
            state == ContainerState::healthy ||
           state == ContainerState::crashedRestarting);
  }

  uint64_t pairingDeploymentID(void) const override
  {
    return deploymentID;
  }

  uint32_t pairingShardGroup() const override { return shardGroup; }

  uint64_t canonicalSingletonSubscriptionFor(uint64_t service) const override
  {
    if (applicationID != MeshRegistry::Nametag::applicationID || !thisBrain) return 0;
    const auto plan = thisBrain->deploymentPlans.find(deploymentID);
    if (plan != thisBrain->deploymentPlans.end() && !prodigyNametagCurrentApp6PlanValid(plan->second)) return 0;
    for (uint64_t prefix : ProdigyNametagDatabaseClientPrefixes)
      if (MeshServices::prefixContainsShard(prefix, service)) return prefix;
    return 0;
  }

  bool acceptsSubscriptionPairingFrom(const MeshNode *advertiser, uint64_t service) const override
  {
    const uint64_t prefix = canonicalSingletonSubscriptionFor(service);
    if (!prefix) return true;
    return thisBrain->deploymentPlans.contains(deploymentID) && advertiser &&
        service == MeshServices::constrainPrefixToGroup(prefix, 0) &&
        advertiser->applicationID == ApplicationConfig::extractApplicationID(prefix) &&
        advertiser->pairingShardGroup() == 0 &&
        advertiser->readyForPairingNotifications() &&
        thisBrain->currentNametagDatabaseAdvertiser(advertiser);
  }

  const void *pairingMachineIdentity(void) const override
  {
    return machine;
  }

  bool excludesPairingWith(const MeshNode *peer) const override
  {
    return peer != nullptr && machine != nullptr && destructionWaiterDeploymentID != 0 &&
           destructionWaiterDeploymentID == peer->pairingDeploymentID() &&
           machine == peer->pairingMachineIdentity();
  }

  void clearStatefulTopologyCutoverBarrier(void)
  {
    statefulTopologyCutoverReady = false;
    statefulTopologyCutoverSourceEpoch = 0;
    statefulTopologyCutoverTargetEpoch = 0;
  }

  bool hasStatefulTopologyCutoverBarrier(uint32_t sourceEpoch, uint32_t targetEpoch) const
  {
    return (statefulTopologyCutoverReady && statefulTopologyCutoverSourceEpoch == sourceEpoch && statefulTopologyCutoverTargetEpoch == targetEpoch);
  }

  bool applyStatefulTopologyCutoverMetric(uint64_t metricKey, uint64_t metricValue)
  {
    if (metricKey == ProdigyMetrics::runtimeStatefulTopologyCutoverReadyKey())
    {
      bool ready = (metricValue != 0);
      if (ready == false)
      {
        clearStatefulTopologyCutoverBarrier();
        return true;
      }

      statefulTopologyCutoverReady = true;
      return true;
    }

    if (metricKey == ProdigyMetrics::runtimeStatefulTopologyCutoverSourceEpochKey())
    {
      statefulTopologyCutoverSourceEpoch = uint32_t(metricValue);
      return true;
    }

    if (metricKey == ProdigyMetrics::runtimeStatefulTopologyCutoverTargetEpochKey())
    {
      statefulTopologyCutoverTargetEpoch = uint32_t(metricValue);
      return true;
    }

    return false;
  }

  void reconcileMeshAgainstState(bool notifySelf) // called during ContainerState changes
  {
    for (const auto& [service, subscription] : subscriptions)
    {
      if (subscription.startAt == state)
      {
        thisBrain->mesh->subscribe(service, this, subscription.nature, notifySelf);
      }
      else if (subscription.stopAt == state)
      {
        thisBrain->mesh->stopSubscription(service, this, subscription.nature, notifySelf);
      }
    }

    for (const auto& [service, advertisement] : advertisements)
    {
      if (advertisement.startAt == state)
      {
        thisBrain->mesh->advertise(service, this, advertisement.port, notifySelf);
      }
      else if (advertisement.stopAt == state)
      {
        thisBrain->mesh->stopAdvertisement(service, this, notifySelf);
      }
    }
  }

  void replayActivePairingsToSelf(bool replayRuntime = false)
  {
    if (runtimeReady == false || thisBrain == nullptr || thisBrain->mesh == nullptr)
    {
      return;
    }

    for (const auto& [service, advertisers] : subscribedTo)
    {
      for (MeshNode *advertiserNode : advertisers)
      {
        ContainerView *advertiser = static_cast<ContainerView *>(advertiserNode);
        if (advertiser == nullptr || advertiser->runtimeReady == false)
        {
          continue;
        }

        auto advertisementIt = advertiser->advertisements.find(service);
        if (advertisementIt == advertiser->advertisements.end())
        {
          continue;
        }

        uint128_t secret = thisBrain->mesh->pairingSecretFor(advertiser, this, service);
        if (secret == 0)
        {
          continue;
        }

        if (replayRuntime)
        {
          replaySubscriptionPairing(secret, advertiser->pairingAddress(), service, advertisementIt->second.port, advertiser->applicationID);
        }
        else
        {
          subscriptionPairing(secret, advertiser->pairingAddress(), service, advertisementIt->second.port, advertiser->applicationID, true);
        }
      }
    }

    for (const auto& [service, subscribers] : advertisingTo)
    {
      auto advertisementIt = advertisements.find(service);
      if (advertisementIt == advertisements.end())
      {
        continue;
      }

      for (MeshNode *subscriberNode : subscribers)
      {
        ContainerView *subscriber = static_cast<ContainerView *>(subscriberNode);
        if (subscriber == nullptr)
        {
          continue;
        }

        uint128_t secret = thisBrain->mesh->pairingSecretFor(this, subscriber, service);
        if (secret == 0)
        {
          continue;
        }

        if (replayRuntime)
        {
          replayAdvertisementPairing(secret, subscriber->pairingAddress(), service, subscriber->applicationID);
        }
        else
        {
          advertisementPairing(secret, subscriber->pairingAddress(), service, subscriber->applicationID, true);
        }
      }
    }
  }

  void replayActivePairingsToPeers(bool replayRuntime = false)
  {
    if (runtimeReady == false || thisBrain == nullptr || thisBrain->mesh == nullptr)
    {
      return;
    }

    for (const auto& [service, subscribers] : advertisingTo)
    {
      auto advertisementIt = advertisements.find(service);
      if (advertisementIt == advertisements.end())
      {
        continue;
      }

      for (MeshNode *subscriberNode : subscribers)
      {
        ContainerView *subscriber = static_cast<ContainerView *>(subscriberNode);
        if (subscriber == nullptr || subscriber->readyForSubscriptionPairingNotifications() == false)
        {
          continue;
        }

        uint128_t secret = thisBrain->mesh->pairingSecretFor(this, subscriber, service);
        if (secret == 0)
        {
          continue;
        }

        if (replayRuntime)
        {
          subscriber->replaySubscriptionPairing(secret, pairingAddress(), service, advertisementIt->second.port, applicationID);
        }
        else
        {
          subscriber->subscriptionPairing(secret, pairingAddress(), service, advertisementIt->second.port, applicationID, true);
        }
      }
    }
  }

  void deactivateActivePeerSubscriptionsForRestart(void)
  {
    if (runtimeReady == false || thisBrain == nullptr || thisBrain->mesh == nullptr)
    {
      return;
    }

    for (const auto& [service, subscribers] : advertisingTo)
    {
      auto advertisementIt = advertisements.find(service);
      if (advertisementIt == advertisements.end())
      {
        continue;
      }

      for (MeshNode *subscriberNode : subscribers)
      {
        ContainerView *subscriber = static_cast<ContainerView *>(subscriberNode);
        if (subscriber == nullptr || subscriber->readyForSubscriptionPairingNotifications() == false)
        {
          continue;
        }

        uint128_t secret = thisBrain->mesh->pairingSecretFor(this, subscriber, service);
        if (secret == 0)
        {
          continue;
        }

        subscriber->subscriptionPairing(secret, pairingAddress(), service, advertisementIt->second.port, applicationID, false);
      }
    }
  }

  void replayRuntimeReadyPairings(void)
  {
    replayActivePairingsToSelf();
    replayActivePairingsToPeers();
  }

  StatefulMeshRoles effectiveStatefulMeshRoles(const DeploymentPlan& dplan) const
  {
    if (prodigyStatefulMeshRolesConfigured(explicitStatefulMeshRoles))
    {
      return explicitStatefulMeshRoles;
    }

    return StatefulMeshRoles::forShardGroup(dplan.stateful, dplan.config.applicationID, shardGroup);
  }

  StatefulTopology effectiveStatefulTopology(const DeploymentPlan& dplan, const ApplicationConfig *configOverride = nullptr) const
  {
    StatefulTopology topology = explicitStatefulTopology;
    prodigyPopulateDefaultStatefulTopology(topology, shardGroup, (configOverride ? *configOverride : dplan.config));
    return topology;
  }

  ContainerPlan generatePlan(const DeploymentPlan& dplan, uint32_t deploymentShardGroups = 0, const ApplicationConfig *configOverride = nullptr)
  {
    ContainerPlan plan;

    plan.uuid = uuid;
    plan.config = (configOverride ? *configOverride : dplan.config);
    if (dplan.stateful.writerMode == StatefulWriterMode::globalSingleWriter) {
      // Preserve the opt-in on replay even if authority is unavailable. An
      // incomplete present projection is rejected by the launch decoder.
      plan.globalSingleWriterMembership.protocolVersion = GlobalSingleWriterMembershipProjection::version;
      if (thisBrain) thisBrain->desiredGlobalSingleWriterMembership(plan.config.deploymentID(), plan.globalSingleWriterMembership);
    }
    plan.subscriptions = subscriptions;
    plan.advertisements = advertisements;
    plan.requiresDatacenterUniqueTag = dplan.requiresDatacenterUniqueTag;
    plan.runtimeReady = runtimeReady;

    for (const auto& [service, advertisers] : subscribedTo)
    {
      for (MeshNode *advertiser : advertisers)
      {
        if (advertiser == nullptr || advertiser->readyForPairingNotifications() == false)
        {
          continue;
        }

        auto advertisementIt = advertiser->advertisements.find(service);
        if (advertisementIt == advertiser->advertisements.end())
        {
          continue;
        }

        plan.subscriptionPairings.emplace(service, thisBrain->mesh->pairingSecretFor(advertiser, this, service), advertiser->pairingAddress(), service, advertisementIt->second.port);
      }
    }

    for (const auto& [service, subscribers] : advertisingTo)
    {
      for (MeshNode *subscriber : subscribers)
      {
        if (subscriber == nullptr)
        {
          continue;
        }

        plan.advertisementPairings.emplace(service, thisBrain->mesh->pairingSecretFor(this, subscriber, service), subscriber->pairingAddress(), service);
      }
    }

    if (dplan.config.type == ApplicationType::task || lifetime == ApplicationLifetime::canary)
    {
      plan.restartOnFailure = false;
    }
    else
    {
      // plan.restartOnFailure = dplan.restartOnFailure; // basically every container should restart on failure
      plan.restartOnFailure = true;
    }

    plan.fragment = fragment;
    plan.wormholes = wormholes;
    plan.whiteholes = whiteholes;
    plan.networkAccess = networkAccess;
    plan.useHostNetworkNamespace = dplan.useHostNetworkNamespace;
    plan.addresses = addresses;
    plan.assignedGPUMemoryMBs = assignedGPUMemoryMBs;
    plan.assignedGPUDevices = assignedGPUDevices;

    plan.isStateful = isStateful;
    if (plan.isStateful)
    {
      plan.statefulMeshRoles = effectiveStatefulMeshRoles(dplan);
      auto pruneRole = [&](uint64_t& service) -> void {
        if (service == 0)
        {
          return;
        }

        if (plan.advertisements.find(service) != plan.advertisements.end() ||
            plan.subscriptions.find(service) != plan.subscriptions.end())
        {
          return;
        }

        service = 0;
      };

      pruneRole(plan.statefulMeshRoles.client);
      pruneRole(plan.statefulMeshRoles.sibling);
      pruneRole(plan.statefulMeshRoles.cousin);
      pruneRole(plan.statefulMeshRoles.seeding);
      pruneRole(plan.statefulMeshRoles.sharding);
      pruneRole(plan.statefulMeshRoles.topologyBridge);
      plan.statefulTopology = effectiveStatefulTopology(dplan, &plan.config);
      plan.declaredStatefulClientService = declaredStatefulClientService;
      plan.declaredStatefulClientPort = declaredStatefulClientPort;
    }

    plan.lifetime = lifetime;
    plan.state = state;
    plan.createdAtMs = createdAtMs;
    plan.taskAttemptNumber = taskAttemptNumber;
    plan.shardGroup = shardGroup;
    plan.nShardGroups = (plan.isStateful ? deploymentShardGroups : 0);
    plan.hasCredentialBundle = hasCredentialBundle;
    plan.credentialBundle = credentialBundle;

    return plan;
  }
};
