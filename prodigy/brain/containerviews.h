#pragma once

#include <prodigy/debug.h>
#include <prodigy/fleet.address.h>
#include <prodigy/ingress.weights.h>

class DeploymentWork;

class ContainerView : public MeshNode, public Stream, public CoroutineStack, public SocketBase {
public:

  ApplicationLifetime lifetime;
  ContainerState state = ContainerState::none;

  uint128_t uuid = 0;
  // Unplaced until scheduling binds a machine; code that walks a deployment's
  // containers tests it, so it must never hold stack garbage.
  Machine *machine = nullptr;
  uint64_t deploymentID = 0;
  int64_t createdAtMs = 0;
  // Pairing activations this container's Neuron refused, as (service,
  // advertisement), most recent last and bounded.
  Vector<std::pair<uint64_t, bool>> refusedPairingActivations;
  uint32_t taskAttemptNumber = 0;
  Vector<IPPrefix> addresses;
  Vector<Wormhole> wormholes;
  Vector<Whitehole> whiteholes;
  ContainerNetworkAccess networkAccess = ContainerNetworkAccess::unrestricted;
  Vector<uint32_t> assignedGPUMemoryMBs;
  Vector<AssignedGPUDevice> assignedGPUDevices;
  uint8_t fragment;
  // The port that this member's process bound for its group's client role when
  // it started, or 0. A serving record can keep the member from declaring the
  // role meanwhile. The Neuron's inventory carries it to a new master.
  uint16_t clientListenerPort = 0;

  uint32_t nCrashes;
  uint64_t statefulReseedControlGeneration = 0;
  uint64_t statefulReseedAuthorityEpoch = 0;
  uint32_t statefulReseedCrashCount = 0;

  // Stateful member retirement. A member destroyed before it ever launched
  // retires nothing; a known successor orders the notice after its pairings.
  bool statefulRetirementNeverLaunched = false;
  uint128_t statefulRetirementReplacementUUID = 0;
  // Brain-local: this member moves to another machine and stops only once this
  // replacement, a member of the same version, serves in its place.
  uint128_t moveReplacementUUID = 0;
  // From adoption for a same-container update until the member is healthy
  // and runtime ready again (or the update is refused): the update owns the
  // member's identity, so no destruction in that window is a retirement.
  bool statefulInPlaceUpdateOpen = false;
  // Brain-local delivery bookkeeping for notices this member has not yet
  // acknowledged: sequence -> {Neuron stream incarnation, last send}.
  struct StatefulRetirementSend {
    uint64_t ioGeneration = 0;
    int64_t sentAtMs = 0;
  };
  bytell_hash_map<uint64_t, StatefulRetirementSend> statefulRetirementSends;

  // A destroyed stateful member's UUID never returns, so its identity is
  // permanently retired unless it never launched or was inside an in-place
  // update.
  bool statefulRetirementApplies(void) const
  {
    return isStateful && applicationID != 0 && !statefulRetirementNeverLaunched && !statefulInPlaceUpdateOpen;
  }

  void noteStatefulInPlaceUpdateSettled(void)
  {
    if (statefulInPlaceUpdateOpen && !inPlaceUpdateReceiptPending && state == ContainerState::healthy && runtimeReady)
    {
      statefulInPlaceUpdateOpen = false;
      // It serves again and may hold its group's single-holder role.
      if (thisBrain != nullptr) thisBrain->noteSingleHolderMemberChanged(this);
    }
  }

  DeploymentWork *plannedWork = nullptr;
  uint64_t destructionWaiterDeploymentID = 0;
  // Brain asked this container's Neuron (registered at Brain's binary
  // version) to confirm the launch on stream incarnation
  // launchConfirmationIOGeneration. Zero once the Neuron confirmed or
  // reported the launch, or when it was never asked. Brain-local only.
  int64_t launchConfirmationDeadlineMs = 0;
  uint64_t launchConfirmationIOGeneration = 0;
  // Per dispatched member. A sibling's send cannot authorize this reply.
  uint64_t initialDispatchEpoch = 0;
  uint64_t initialDispatchOperation = 0;
  // The start deadline expired and Brain killed the UUID on its Neuron. The
  // kill echo must not tear down a task view whose terminal commit is still
  // in flight.
  bool launchConfirmationExpired = false;
  bool suppressStartupPairingNotifications = false;
  bool runtimeReady = false;
  // The state and readiness in the last record of this container that the
  // master sent out or was itself given, and whether its once-a-tick look has
  // seen this view (Brain::recordContainerRuntimeStateChanges).
  ContainerState recordedState = ContainerState::none;
  bool recordedRuntimeReady = false;
  bool seenByRuntimeStateRecord = false;
  bool runtimeRecordDeferredByUpdate = false;
  // The latest recovery progress its Neuron relayed (not durable; the Neuron
  // replays it to a new master), and the Neuron-observed time of its last
  // advance. recoveryProgressReported is false until a frame arrives.
  ProdigyRecoveryProgress recoveryProgress;
  bool recoveryProgressReported = false;
  int64_t recoveryLastAdvanceMs = 0;
  // Held, needs an operator (RecoveryPhase::held). Replicated through the
  // container runtime plan. A held member counts as healthy for pairings and
  // as not healthy for updates, retirement, topology arming, shard growth and
  // vertical steps; no deadline or stall kills, relaunches or replaces it.
  bool recoveryHeld = false;
  String recoveryHeldReason;
  int64_t recoveryHeldSinceMs = 0;
  // A same-container binary update was sent and its Neuron receipt has not
  // arrived.  Health from the old process must not count for the new plan.
  bool inPlaceUpdateReceiptPending = false;
  // What an aboutToDestroy member was before its retirement was planned. Only
  // one that was healthy is still in its deployment's healthy counts.
  ContainerState stateBeforeRetirement = ContainerState::healthy;
  // Its machine failed. Withdraw pairings and exclude this placement from
  // single-holder selection. A planned view clears this Brain-local flag
  // when it gets a new placement.
  bool processLost = false;
  // A voluntary drain has asked for a new place for this member. While the
  // member is still live on the drained machine, the drain waits for capacity.
  bool drainAwaitingCapacity = false;
  // It held a single-holder advertisement and was demoted because its
  // machine's control stream stayed lost past the grace: every pairing was
  // withdrawn and it pairs with nothing until its machine's next accepted
  // state upload (`singleHolderStreamDemotedUploaded`) and the durable
  // generation it was told, when it is re-paired as an ordinary member.
  // Brain-local only.
  bool singleHolderStreamDemoted = false;
  bool singleHolderStreamDemotedUploaded = false;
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
  // Credentials this container reported failing, oldest first. Soft state:
  // its Neuron sends them again to a new master.
  Vector<ProdigyCredentialFailure> credentialFailures;
  // Pushes its reports caused since credentialFailurePushesSinceMs, and
  // repeats of an API credential delivery it has not acknowledged.
  int64_t credentialFailurePushesSinceMs = 0;
  uint32_t credentialFailurePushes = 0;
  uint32_t credentialDeliveryRepeats = 0;
  bool credentialFailureRefusalLogged = false;
  // Why its Neuron has no control connection to it, or empty: it runs and
  // serves, but nothing reaches it from the Neuron. Soft state, sent again to
  // a new master.
  String controlAbsenceReason;
  // Restored from the revision-bound desired bytes, never from a terminal ACK.
  uint64_t replacementTCPDrain = 0;
  bytell_hash_map<uint32_t, uint64_t> replacementTCPRouterAcks;
  // Brain-local: since when some router has not confirmed the drain on its
  // current control stream, zero once all have, and which router control
  // streams this Brain renewed after the withdrawal bound, and when.
  struct ReplacementTCPRouterRenewal
  {
    uint64_t generation = 0;
    int64_t atMs = 0;
  };
  int64_t replacementTCPUnconfirmedSinceMs = 0;
  bytell_hash_map<uint32_t, ReplacementTCPRouterRenewal> replacementTCPRouterRenewals;
  uint64_t replacementTCPStopGeneration = 0;
  int64_t replacementTCPStopSentAtMs = 0;
  // Since when the owner's Neuron has not answered, on one stream.
  int64_t replacementTCPStopUnansweredSinceMs = 0;
  bool replacementTCPStopSent = false;
  // What this Brain knows about one drain ends with it.
  void forgetReplacementProgress(void)
  {
    replacementTCPRouterAcks.clear();
    replacementTCPRouterRenewals.clear();
    replacementTCPUnconfirmedSinceMs = 0;
    replacementTCPStopGeneration = 0;
    replacementTCPStopSent = false;
    replacementDrainInherited = false;
    clientHandover = {};
    replacementSuccessorMissingSinceMs = 0;
  }
  // The successor was lost before the stop: the restore marker is out and
  // the source returns to the rings once every router confirms it. Restored
  // from the revision-bound desired bytes like replacementTCPDrain.
  bool replacementRestoring = false;
  // Brain-local: the restore passed its bound while nothing else served.
  bool replacementRestoreHeld = false;
  // Brain-local: another Brain began this drain, or its restore.
  bool replacementDrainInherited = false;
  // Brain-local: how far the source's clients are on their way to the copies
  // that succeed it. That follows the withdrawal and comes before the stop
  // (NeuronTopic::clientHandover). A promoted master learns it again from the
  // source's Neuron, which keeps the clock.
  struct ClientHandover
  {
    enum class Phase : uint8_t {
      // Its Neuron has not said whether it takes part.
      unknown = 0,
      // It takes part, and as many copies hand over as can receive.
      waits,
      runs,
      // Finished, out of time, or nothing to do: the stop may follow.
      ended
    };
    Phase phase = Phase::unknown;
    int64_t phaseSinceMs = 0;
    uint64_t askedGeneration = 0;
    int64_t askedAtMs = 0;
    uint32_t remaining = 0;

    // It has clients to move, now or once it is its turn.
    bool active(void) const { return phase == Phase::waits || phase == Phase::runs; }
  } clientHandover;
  // Since when no successor covers a source that hands its clients over.
  int64_t replacementSuccessorMissingSinceMs = 0;
  // The source takes part in client handovers, so that its retirement takes
  // minutes. The operation that retires it still ends only with it, but holds
  // back nothing else for it (ApplicationDeployment::schedulerAwaitsContainers).
  bool handsClientsOver = false;
  // Brain-local: after a restore, the successor deployment this source
  // still waits on; the drain starts again once it covers every endpoint.
  uint64_t replacementAwaitingSuccessor = 0;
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
  // The Neuron control stream incarnation each machine's attempts were
  // counted on. A new stream starts a fresh bounded budget: its replay is a
  // new delivery, and a stream that dies mid-budget never exhausts it.
  bytell_hash_map<uint32_t, uint64_t> wormholeRuntimeRetryIOGenerations;
  String wormholeRuntimeRetryRevision;
  String wormholeRuntimeFailure;
  // Unlike a stream's retry budget, the rollout wait survives reconnects.
  int64_t wormholeRuntimeAwaitingSinceMs = -1;
  TimeoutPacket *wormholeRuntimeAckDeadline = nullptr;
  bool wormholeRuntimeAckDeadlineIsRetry = false;
  bool wormholeRuntimeFailureSuppressedReady = false;
  // Master-local. Set when this stateless replica's machine was lost or its
  // Neuron process was replaced, or a fresh inventory no longer reports it
  // healthy: its endpoints were closed on every other Switchboard exactly as
  // at destroy, and no publication may re-open them until containerIsHealthy
  // accepts a current process. Not replicated: a successor master derives the
  // same verdict from its own machine-loss and inventory observations.
  bool switchboardAdmissionWithheld = false;
  // Per wormhole: how full this copy says that port is, and the share of new
  // connections the master gave it (prodigy/ingress.weights.h). Only the master
  // uses it, and it stays in memory: reports repeat within seconds, and the
  // Switchboards keep the last table through a failover. Times count from boot.
  struct IngressShare
  {
    uint16_t containerPort = 0;
    uint8_t layer4 = 0;
    uint64_t metricKey = 0;
    uint32_t permille = 0;
    int64_t reportedAtMs = 0; // 0: never
    uint16_t factor = ProdigyIngressFactor::neutral;
  };
  Vector<IngressShare> ingressShares;
  // Whether it took new connections at the last look, and since when. Unset
  // if it never did.
  bool ingressOpen = false;
  std::optional<int64_t> ingressOpenSinceMs;
  bool statefulTopologyCutoverReady = false;
  uint32_t statefulTopologyCutoverSourceEpoch = 0;
  uint32_t statefulTopologyCutoverTargetEpoch = 0;

  bool isStateful = false;
  uint32_t shardGroup = 0; // only for stateful
  StatefulMeshRoles explicitStatefulMeshRoles = {};
  StatefulTopology explicitStatefulTopology = {};
  // ContainerPlan::initialEmptyStoreAuthorized: set at a genesis
  // construction, cleared at the first healthy report and never set again.
  bool initialEmptyStoreAuthorized = false;
  // Whether this member ever reported healthy; empty while this Brain can't
  // tell. A Neuron keeps reporting `scheduled` for one that never did.
  std::optional<bool> reportedHealthy;
  // Its Neuron confirmed the stop, and deletes the storage with it.
  bool storageDeleted = false;

  // Runtime resource assignments tracked on the brain
  uint16_t runtime_nLogicalCores = 0;
  uint32_t runtime_memoryMB = 0;
  uint32_t runtime_storageMB = 0;
  // The storage grant it holds when that is above its plan's: a volume stays
  // as large as it was when the plan steps down or when an update in place
  // that grew it is taken back.
  uint32_t keptStorageMB = 0;

  // Whether its Neuron applied this grant. Neurons never shrink a volume, so
  // the storage can exceed it.
  bool holdsGrant(const ApplicationConfig& config) const
  {
    return runtime_nLogicalCores == applicationSharedCPUCoreHint(config) &&
        runtime_memoryMB == config.totalMemoryMB() && runtime_storageMB >= config.totalStorageMB();
  }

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

  bool proxySendPairingPayload(NeuronTopic topic, const String& payload, uint128_t address, bool activate)
  {
    if (canProxySendToNeuron() == false)
    {
      return false;
    }

    uint32_t payloadBytes = uint32_t(payload.size());
    if (uint64_t(payloadBytes) != payload.size())
    {
      return false;
    }

    if (activate && (!thisBrain ||
        !thisBrain->prepareNeuronPairingOverlay(machine, reinterpret_cast<const uint8_t *>(&address)))) return false;
    uint32_t headerOffset = Message::appendHeader(machine->neuron.wBuffer, topic);
    Message::append(machine->neuron.wBuffer, uuid);
    if (payloadBytes > 0)
    {
      Message::append<Alignment::one>(machine->neuron.wBuffer, payload.data(), payloadBytes);
    }
    Message::finish(machine->neuron.wBuffer, headerOffset);
    Ring::queueSend(&machine->neuron);
    return true;
  }

  // The pairings this container's process holds, exactly as they were handed
  // to it (in its startup plan or by an activation), keyed by the peer's
  // pairing address and the service.  A withdrawal always repeats the held
  // tuple, so it retires what the process holds even when the Brain re-keyed
  // the pairing without telling it; a pairing the process never received is
  // never withdrawn; and an activation that replaces a held tuple first
  // withdraws it.  Every held pairing is therefore withdrawn exactly once.
  bytell_hash_map<uint128_t, Vector<SubscriptionPairing>> heldSubscriptionPairings;
  bytell_hash_map<uint128_t, Vector<AdvertisementPairing>> heldAdvertisementPairings;

  template <typename Pairing>
  static Pairing *findHeldPairing(bytell_hash_map<uint128_t, Vector<Pairing>>& held, uint128_t address, uint64_t service)
  {
    auto it = held.find(address);
    if (it == held.end()) return nullptr;
    for (Pairing& pairing : it->second)
    {
      if (pairing.service == service) return &pairing;
    }
    return nullptr;
  }

  template <typename Pairing>
  static void eraseHeldPairing(bytell_hash_map<uint128_t, Vector<Pairing>>& held, uint128_t address, uint64_t service)
  {
    auto it = held.find(address);
    if (it == held.end()) return;
    Vector<Pairing>& pairings = it->second;
    for (uint32_t index = 0; index < pairings.size(); ++index)
    {
      if (pairings[index].service == service)
      {
        pairings.erase(pairings.begin() + index);
        break;
      }
    }
    if (pairings.empty()) held.erase(it);
  }

  template <typename Pairing>
  static void holdPairing(bytell_hash_map<uint128_t, Vector<Pairing>>& held, const Pairing& pairing)
  {
    if (Pairing *existing = findHeldPairing(held, pairing.address, pairing.service))
    {
      *existing = pairing;
      return;
    }
    held[pairing.address].push_back(pairing);
  }

  // A process starts holding exactly the pairings its startup plan carries;
  // whatever an earlier process of this container held ended with it.  A
  // Neuron's inventory names what its running process holds the same way.
  void holdPlanPairings(const ContainerPlan& plan)
  {
    heldSubscriptionPairings.clear();
    heldAdvertisementPairings.clear();
    for (const auto& [service, pairings] : plan.subscriptionPairings.map)
    {
      for (const SubscriptionPairing& pairing : pairings) holdPairing(heldSubscriptionPairings, pairing);
    }
    for (const auto& [service, pairings] : plan.advertisementPairings.map)
    {
      for (const AdvertisementPairing& pairing : pairings) holdPairing(heldAdvertisementPairings, pairing);
    }
  }

  // An inventory can predate activations queued for the same process. Retain
  // its prior deliveries only until the entire upload has been applied.
  struct PriorPairings {
    uint128_t uuid = 0;
    decltype(heldSubscriptionPairings) subscriptions;
    decltype(heldAdvertisementPairings) advertisements;
  };

  void retainLiveDeliveries(PriorPairings& prior)
  {
    if (prior.subscriptions.empty() && prior.advertisements.empty()) return;
    for (const auto& [service, advertisers] : subscribedTo)
    {
      for (MeshNode *advertiser : advertisers)
      {
        const uint128_t address = advertiser->pairingAddress();
        const auto *previous = findHeldPairing(prior.subscriptions, address, service);
        if (previous && !findHeldPairing(heldSubscriptionPairings, address, service) &&
            previous->secret == thisBrain->mesh->pairingSecretFor(advertiser, this, service) &&
            previous->port == thisBrain->mesh->pairingPortFor(advertiser, this, service))
          holdPairing(heldSubscriptionPairings, *previous);
      }
    }
    for (const auto& [service, subscribers] : advertisingTo)
    {
      for (MeshNode *subscriber : subscribers)
      {
        const uint128_t address = subscriber->pairingAddress();
        const auto *previous = findHeldPairing(prior.advertisements, address, service);
        if (previous && !findHeldPairing(heldAdvertisementPairings, address, service) &&
            previous->secret == thisBrain->mesh->pairingSecretFor(this, subscriber, service))
          holdPairing(heldAdvertisementPairings, *previous);
      }
    }
  }

  // The process stopped: nothing it held can be withdrawn any more.
  void releaseHeldPairings(void)
  {
    heldSubscriptionPairings.clear();
    heldAdvertisementPairings.clear();
  }

  // The peer's name as the container is told it.  A subscriber's peer is the
  // service's own application; an advertiser's is the subscriber's.
  String pairingPeerName(uint16_t peerApplicationID) const
  {
    return thisBrain ? thisBrain->pairingApplicationName(peerApplicationID) : String();
  }

  bool sendPairing(NeuronTopic topic, uint128_t secret, uint128_t address, uint64_t service, uint16_t port,
                   uint32_t peerShardGroup, const String& peerApplicationName, bool activate, bool replayRuntime)
  {
    ProdigyWire::NeuronPairingControl control = {};
    control.secret = secret;
    control.address = address;
    control.service = service;
    control.port = port;
    control.peerShardGroup = peerShardGroup;
    control.peerApplicationName = peerApplicationName;
    control.activate = activate;
    control.replayRuntime = replayRuntime;
    String payload;
    if (ProdigyWire::serializeNeuronPairingControlPayload(payload, control) == false)
    {
      basics_log("containerview pairing not sent: invalid peer application name\n");
      return false;
    }
    return proxySendPairingPayload(topic, payload, address, activate);
  }

  uint16_t advertisedPort(uint64_t service) const
  {
    auto it = advertisements.find(service);
    return it == advertisements.end() ? uint16_t(0) : it->second.port;
  }

  void deliverAdvertisementPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t subscriberApplicationID,
                                   const uint32_t *subscriberShardGroup, bool activate, bool replayRuntime)
  {
    if (suppressStartupPairingNotifications)
    {
      return;
    }

    AdvertisementPairing *held = findHeldPairing(heldAdvertisementPairings, address, service);
    if (activate == false)
    {
      // A withdrawal repeats exactly what the process holds, its peer included.
      if (held == nullptr) return;
      if (sendPairing(NeuronTopic::advertisementPairing, held->secret, address, service, advertisedPort(service),
                      held->peerShardGroup, held->peerApplicationName, false, false))
        eraseHeldPairing(heldAdvertisementPairings, address, service);
      return;
    }

    AdvertisementPairing pairing(secret, address, service,
        subscriberShardGroup ? *subscriberShardGroup : (held ? held->peerShardGroup : ProdigySDK::NoShardGroup),
        pairingPeerName(subscriberApplicationID));
    if (held != nullptr && held->secret != secret)
    {
      if (sendPairing(NeuronTopic::advertisementPairing, held->secret, address, service, advertisedPort(service),
                      held->peerShardGroup, held->peerApplicationName, false, false) == false) return;
      eraseHeldPairing(heldAdvertisementPairings, address, service);
    }
    if (sendPairing(NeuronTopic::advertisementPairing, secret, address, service, advertisedPort(service),
                    pairing.peerShardGroup, pairing.peerApplicationName, true, replayRuntime))
      holdPairing(heldAdvertisementPairings, pairing);
  }

  // Subscriptions that this container is not told of yet: the advertiser's
  // Neuron was asked whether the advertiser can send here, and has not
  // answered. Nothing durable: a new master finds the advertiser's half alone,
  // withdraws it and pairs again.
  struct AwaitedSubscription {
    uint128_t secret = 0, address = 0, advertiser = 0;
    uint64_t service = 0, askedIOGeneration = 0;
    bool replayRuntime = false;
  };
  Vector<AwaitedSubscription> awaitedSubscriptions;

  // A startup plan names services too, and its process dials them at once. So
  // the launch waits until their machines can answer this address, but never
  // longer than this: a service out of reach must not keep a process from
  // starting. An answer normally takes one round trip, and a machine that has
  // just joined gets its routes within seconds. Nothing durable: a new master
  // launches at once.
  static constexpr int64_t launchForwardingBoundMs = 3'000;
  struct LaunchForwarding {
    uint128_t advertiser = 0;
    uint64_t askedIOGeneration = 0;
  };
  Vector<LaunchForwarding> launchForwarding;
  int64_t launchForwardingDeadlineMs = 0; // set once this launch has asked

  // Never for a stateful member: its group can depend on when it starts.
  void askLaunchForwarding(int64_t nowMs)
  {
    if (launchForwardingDeadlineMs != 0 || isStateful || thisBrain == nullptr) return;
    launchForwardingDeadlineMs = nowMs + launchForwardingBoundMs;
    if (!thisBrain->confirmsPairingForwarding(machine)) return;
    for (const auto& [service, advertisers] : subscribedTo)
      for (MeshNode *node : advertisers)
      {
        if (node == nullptr || !node->readyForPairingNotifications() || !node->advertisements.contains(service)) continue;
        ContainerView *advertiser = static_cast<ContainerView *>(node);
        if (advertiser->machine == machine || !thisBrain->confirmsPairingForwarding(advertiser->machine) ||
            std::any_of(launchForwarding.begin(), launchForwarding.end(),
                        [&](const LaunchForwarding& asked) { return asked.advertiser == advertiser->uuid; })) continue;
        launchForwarding.push_back({advertiser->uuid, advertiser->machine->neuron.ioGeneration});
        thisBrain->askPairingForwarding(advertiser, pairingAddress());
      }
  }

  // Whether that was the last answer the launch waited for.
  bool noteLaunchForwarding(uint128_t advertiserUUID)
  {
    return std::erase_if(launchForwarding, [&](const LaunchForwarding& asked) { return asked.advertiser == advertiserUUID; }) != 0 &&
           launchForwarding.empty();
  }

  bool launchAwaitsForwarding(int64_t nowMs)
  {
    // A machine that lost its stream answers nothing more.
    std::erase_if(launchForwarding, [&](const LaunchForwarding& asked) {
      const ContainerView *advertiser = thisBrain->pairingContainer(asked.advertiser);
      return advertiser == nullptr || !thisBrain->confirmsPairingForwarding(advertiser->machine) ||
             advertiser->machine->neuron.ioGeneration != asked.askedIOGeneration;
    });
    if (launchForwarding.empty()) return false;
    if (nowMs < launchForwardingDeadlineMs) return true;
    std::fprintf(stderr, "brain launches containerUUID=%llu deploymentID=%llu although %zu of its services did not confirm within %lld ms "
                 "that they can answer it\n",
                 (unsigned long long)uuid, (unsigned long long)deploymentID, size_t(launchForwarding.size()),
                 (long long)launchForwardingBoundMs);
    launchForwarding.clear();
    return false;
  }

  bool holdsSubscriptionPairing(uint128_t secret) const
  {
    for (const auto& [address, pairings] : heldSubscriptionPairings)
      for (const SubscriptionPairing& pairing : pairings)
        if (pairing.secret == secret) return true;
    return false;
  }

  ContainerView *advertiserAt(uint64_t service, uint128_t address)
  {
    const auto edges = subscribedTo.find(service);
    if (edges == subscribedTo.end()) return nullptr;
    for (MeshNode *node : edges->second)
      if (node != nullptr && node->pairingAddress() == address) return static_cast<ContainerView *>(node);
    return nullptr;
  }

  // True when the advertiser was asked on its current stream and has not
  // answered yet for this address.
  bool forgetAwaitedSubscription(uint128_t address, uint64_t service, uint64_t ioGeneration = 0)
  {
    bool asked = false;
    for (auto it = awaitedSubscriptions.begin(); it != awaitedSubscriptions.end();)
    {
      asked = asked || (it->address == address && it->askedIOGeneration == ioGeneration);
      if (it->address == address && it->service == service) it = awaitedSubscriptions.erase(it);
      else ++it;
    }
    return asked;
  }

  // Only a machine that can still answer is waited for. On one machine, the
  // Neuron itself orders both halves.
  bool awaitAdvertiserForwarding(uint128_t secret, uint128_t address, uint64_t service, bool replayRuntime)
  {
    ContainerView *advertiser = advertiserAt(service, address);
    if (advertiser == nullptr || thisBrain == nullptr || advertiser->machine == machine ||
        !thisBrain->confirmsPairingForwarding(advertiser->machine) || !thisBrain->confirmsPairingForwarding(machine)) return false;
    const uint64_t ioGeneration = advertiser->machine->neuron.ioGeneration;
    const bool asked = forgetAwaitedSubscription(address, service, ioGeneration);
    awaitedSubscriptions.push_back({secret, address, advertiser->uuid, service, ioGeneration, replayRuntime});
    if (!asked) thisBrain->askPairingForwarding(advertiser, pairingAddress());
    return true;
  }

  // Whatever changed meanwhile is checked again. A pairing that cannot be told
  // now is delivered by the event that makes it possible, as any other.
  void deliverAwaitedSubscriptions(uint128_t advertiserUUID)
  {
    Vector<AwaitedSubscription> due = {};
    for (auto it = awaitedSubscriptions.begin(); it != awaitedSubscriptions.end();)
    {
      if (it->advertiser != advertiserUUID)
      {
        ++it;
        continue;
      }
      due.push_back(*it);
      it = awaitedSubscriptions.erase(it);
    }
    for (const AwaitedSubscription& awaited : due)
    {
      ContainerView *advertiser = advertiserAt(awaited.service, awaited.address);
      if (advertiser == nullptr || advertiser->uuid != advertiserUUID || !readyForSubscriptionPairingNotifications() ||
          !advertiser->servesPeers() || advertiser->advertisementGated(awaited.service) || advertiser->advertisementGatedTo(this) ||
          thisBrain->mesh->pairingSecretFor(advertiser, this, awaited.service) != awaited.secret) continue;
      tellSubscriptionPairing(awaited.secret, awaited.address, awaited.service,
                              thisBrain->mesh->pairingPortFor(advertiser, this, awaited.service), advertiser->applicationID,
                              awaited.replayRuntime);
    }
  }

  void tellSubscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port,
                               uint16_t advertiserApplicationID, bool replayRuntime)
  {
    // The advertiser member is its service's own group. The peer is named
    // from the advertiser's own application, never from the service number,
    // which a plan does not choose.
    SubscriptionPairing pairing(secret, address, service, port, prodigyPairingServiceShardGroup(service),
                                pairingPeerName(advertiserApplicationID));
    if (sendPairing(NeuronTopic::subscriptionPairing, secret, address, service, port, pairing.peerShardGroup,
                    pairing.peerApplicationName, true, replayRuntime))
      holdPairing(heldSubscriptionPairings, pairing);
  }

  void deliverSubscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port,
                                  uint16_t advertiserApplicationID, bool activate, bool replayRuntime)
  {
    if (suppressStartupPairingNotifications)
    {
      return;
    }

    SubscriptionPairing *held = findHeldPairing(heldSubscriptionPairings, address, service);
    if (activate == false)
    {
      PRODIGY_DEBUG_LOG(
                   "containerview subscriptionPairing uuid=%llu appID=%u service=%llu port=%u heldPort=%u held=%d activate=%d state=%u runtimeReady=%d\n",
                   (unsigned long long)uuid,
                   unsigned(this->applicationID),
                   (unsigned long long)service,
                   unsigned(port),
                   unsigned(held ? held->port : 0),
                   int(held != nullptr),
                   int(activate),
                   unsigned(state),
                   int(runtimeReady));
      PRODIGY_DEBUG_FLUSH();
      forgetAwaitedSubscription(address, service);
      if (held == nullptr) return;
      if (sendPairing(NeuronTopic::subscriptionPairing, held->secret, address, service, held->port, held->peerShardGroup,
                      held->peerApplicationName, false, false))
        eraseHeldPairing(heldSubscriptionPairings, address, service);
      return;
    }

    // A container that already holds a pairing with this peer was reached.
    const bool reached = heldSubscriptionPairings.contains(address);
    if (held != nullptr && (held->secret != secret || held->port != port))
    {
      if (sendPairing(NeuronTopic::subscriptionPairing, held->secret, address, service, held->port, held->peerShardGroup,
                      held->peerApplicationName, false, false) == false) return;
      eraseHeldPairing(heldSubscriptionPairings, address, service);
    }
    if (!reached && awaitAdvertiserForwarding(secret, address, service, replayRuntime)) return;
    forgetAwaitedSubscription(address, service);
    tellSubscriptionPairing(secret, address, service, port, advertiserApplicationID, replayRuntime);
  }

  // Both ends keep a pairing the mesh made while this member's stream was
  // down, so no later mesh event repeats it. A repeated activation the report
  // merely predates changes nothing at the Neuron.
  void deliverMissedPairings(void)
  {
    if (readyForPairingNotifications())
    {
      for (const auto& [service, subscribers] : advertisingTo)
      {
        if (advertisementGated(service)) continue;
        for (MeshNode *subscriber : subscribers)
        {
          const uint128_t address = subscriber->pairingAddress();
          const uint128_t secret = thisBrain->mesh->pairingSecretFor(this, subscriber, service);
          if (secret != 0 && !findHeldPairing(heldAdvertisementPairings, address, service) &&
              !advertisementGatedTo(subscriber))
            advertisementPairingFor(subscriber, secret, address, service, true);
        }
      }
    }
    if (readyForSubscriptionPairingNotifications())
    {
      for (const auto& [service, advertisers] : subscribedTo)
      {
        for (MeshNode *advertiser : advertisers)
        {
          const uint128_t address = advertiser->pairingAddress();
          const uint128_t secret = thisBrain->mesh->pairingSecretFor(advertiser, this, service);
          if (secret != 0 && !findHeldPairing(heldSubscriptionPairings, address, service) &&
              advertiser->readyForPairingNotifications() && !advertiser->advertisementGated(service) &&
              !advertiser->advertisementGatedTo(this))
            subscriptionPairing(secret, address, service, thisBrain->mesh->pairingPortFor(advertiser, this, service),
                                advertiser->applicationID, true);
        }
      }
    }
  }

  // A withdrawal that could not be sent (its Neuron stream was down) leaves
  // the tuple held, and the process keeps a pairing the mesh has retired.
  // The Neuron's next inventory names what the process holds
  // (holdPlanPairings); the master then checks every held tuple against the
  // mesh. One the mesh no longer pairs is withdrawn now. One the mesh pairs
  // under another secret or port is replaced by the live pairing, or only
  // withdrawn while the pair cannot be notified yet; its activation follows
  // when it can. An activation can be missed the same way: a live pairing the
  // process was not told about is delivered now.
  void reconcileHeldPairingsWithMesh(PriorPairings& prior)
  {
    if (thisBrain == nullptr || thisBrain->mesh == nullptr) return;
    auto peerAt = [](bytell_hash_subset<uint64_t, MeshNode *>& edges, uint64_t service, uint128_t address) -> MeshNode * {
      auto it = edges.find(service);
      if (it == edges.end()) return nullptr;
      for (MeshNode *node : it->second)
      {
        if (node != nullptr && node->pairingAddress() == address) return node;
      }
      return nullptr;
    };

    Vector<SubscriptionPairing> subscriptionsHeld = {};
    // The mesh knows nothing of a store's pairing with another cluster; its
    // owner checks what is held by itself (prodigy/brain/fleet.pairing.h).
    const uint8_t localTag = thisBrain->brainConfig.datacenterFragment;
    for (const auto& [address, pairings] : heldSubscriptionPairings)
      for (const SubscriptionPairing& pairing : pairings) subscriptionsHeld.push_back(pairing);
    for (const SubscriptionPairing& held : subscriptionsHeld)
    {
      MeshNode *advertiser = peerAt(subscribedTo, held.service, held.address);
      if (advertiser == nullptr && prodigyFleetRemoteAddress(held.address, localTag)) continue;
      const uint128_t secret = advertiser ? thisBrain->mesh->pairingSecretFor(advertiser, this, held.service) : 0;
      const uint16_t port = advertiser ? thisBrain->mesh->pairingPortFor(advertiser, this, held.service) : 0;
      if (secret == held.secret && port == held.port) continue;
      if (secret != 0 && advertiser->readyForPairingNotifications() && readyForSubscriptionPairingNotifications())
        deliverSubscriptionPairing(secret, held.address, held.service, port, advertiser->applicationID, true, false);
      else
        deliverSubscriptionPairing(held.secret, held.address, held.service, held.port, 0, false, false);
    }

    Vector<AdvertisementPairing> advertisementsHeld = {};
    for (const auto& [address, pairings] : heldAdvertisementPairings)
      for (const AdvertisementPairing& pairing : pairings) advertisementsHeld.push_back(pairing);
    for (const AdvertisementPairing& held : advertisementsHeld)
    {
      MeshNode *subscriber = peerAt(advertisingTo, held.service, held.address);
      if (subscriber == nullptr && prodigyFleetRemoteAddress(held.address, localTag)) continue;
      const uint128_t secret = subscriber ? thisBrain->mesh->pairingSecretFor(this, subscriber, held.service) : 0;
      if (secret == held.secret) continue;
      if (secret != 0 && readyForPairingNotifications())
      {
        const uint32_t group = subscriber->pairingShardGroup();
        deliverAdvertisementPairing(secret, held.address, held.service, subscriber->applicationID, &group, true, false);
      }
      else
        deliverAdvertisementPairing(held.secret, held.address, held.service, 0, nullptr, false, false);
    }
    deliverMissedPairings();
    // A stale report may have named an old key while its replacement was
    // temporarily unready. Restore only known deliveries still in the mesh.
    retainLiveDeliveries(prior);
  }

  // The subscriber's shard group comes from the node the mesh is pairing
  // (advertisementPairingFor); without one, from the held record.
  void advertisementPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t applicationID, bool activate) override
  {
    const uint32_t group = pairingSubscriber ? pairingSubscriber->pairingShardGroup() : ProdigySDK::NoShardGroup;
    deliverAdvertisementPairing(secret, address, service, applicationID, pairingSubscriber ? &group : nullptr, activate, false);
  }

  void replayAdvertisementPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t applicationID) override
  {
    const uint32_t group = pairingSubscriber ? pairingSubscriber->pairingShardGroup() : ProdigySDK::NoShardGroup;
    deliverAdvertisementPairing(secret, address, service, applicationID, pairingSubscriber ? &group : nullptr, true, true);
  }

  void subscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port, uint16_t applicationID, bool activate) override
  {
    deliverSubscriptionPairing(secret, address, service, port, applicationID, activate, false);
  }

  void replaySubscriptionPairing(uint128_t secret, uint128_t address, uint64_t service, uint16_t port, uint16_t applicationID) override
  {
    deliverSubscriptionPairing(secret, address, service, port, applicationID, true, true);
  }

  uint32_t pairingShardGroup(void) const override
  {
    return isStateful ? shardGroup : ProdigySDK::NoShardGroup;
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

    } while (port < 1024 || port == clientListenerPort || advertisingOnPorts.contains(port));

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

  // Its state apart from a retirement that is only planned. Such a member
  // serves on until the retirement runs, which can take a whole rollout, or
  // the wait for a successor.
  ContainerState serviceState(void) const
  {
    return state == ContainerState::aboutToDestroy ? stateBeforeRetirement : state;
  }

  bool readyForPairingNotifications(void) const override
  {
    return runtimeReady && state != ContainerState::destroyed && state != ContainerState::destroying;
  }

  // Also while only the acknowledgement of its public routes is outstanding,
  // which withholds readiness from a process that has it.
  bool servesPeers(void) const
  {
    return (runtimeReady || wormholeRuntimeFailureSuppressedReady) && state != ContainerState::destroyed &&
           state != ContainerState::destroying;
  }

  // Whether new connections should come to this copy. One whose retirement is
  // only planned serves on until its drain.
  bool takesNewConnections(void) const
  {
    return servesPeers() && serviceState() == ContainerState::healthy &&
           (replacementTCPDrain == 0 || replacementRestoring) && !switchboardAdmissionWithheld;
  }

  // One entry for each wormhole, in the same order.
  Vector<IngressShare>& matchIngressShares(void)
  {
    const auto matches = [](const IngressShare& share, const Wormhole& wormhole) {
      return share.containerPort == wormhole.containerPort && share.layer4 == wormhole.layer4;
    };
    if (std::equal(ingressShares.begin(), ingressShares.end(), wormholes.begin(), wormholes.end(), matches)) return ingressShares;
    Vector<IngressShare> former = std::move(ingressShares);
    ingressShares.clear();
    for (const Wormhole& wormhole : wormholes)
    {
      IngressShare share = {};
      share.containerPort = wormhole.containerPort;
      share.layer4 = wormhole.layer4;
      share.metricKey = ProdigyMetrics::runtimeIngressLoadKey(wormhole.layer4 == IPPROTO_UDP, wormhole.containerPort);
      for (const IngressShare& held : former)
        if (matches(held, wormhole)) share = held;
      ingressShares.push_back(share);
    }
    return ingressShares;
  }

  // True if the metric is this copy's load on one of its own public ports.
  // A port reached over IPv4 and IPv6 has a share for each, and one load. The
  // caller has matched the shares.
  bool applyIngressLoadMetric(uint64_t metricKey, uint64_t metricValue, int64_t nowMs, bool master)
  {
    bool own = false;
    for (IngressShare& share : ingressShares)
    {
      if (share.metricKey != metricKey) continue;
      own = true;
      if (!master) break; // Consume a late report without seeding the next term.
      share.permille = uint32_t(std::min<uint64_t>(metricValue, 1000));
      share.reportedAtMs = nowMs;
    }
    return own;
  }

  bool readyForSubscriptionPairingNotifications(void) const override
  {
    const ContainerState serving = serviceState();
    return canProxySendToNeuron() &&
           (serving == ContainerState::scheduled ||
            serving == ContainerState::healthy ||
            serving == ContainerState::crashedRestarting);
  }

  uint64_t pairingDeploymentID(void) const override
  {
    return deploymentID;
  }


  const void *pairingMachineIdentity(void) const override
  {
    return machine;
  }

  bool leavingService(void) const override { return inPlaceUpdateReceiptPending || state == ContainerState::aboutToDestroy; }

  bool advertisementGated(uint64_t service) const override
  {
    (void)service;
    return singleHolderStreamDemoted;
  }

  bool advertisementGatedTo(const MeshNode *subscriber) const override
  {
    return thisBrain != nullptr && thisBrain->singleHolderPairingGated(this, subscriber);
  }

  bool excludesPairingWith(const MeshNode *peer) const override
  {
    if (peer != nullptr && singleHolderStreamDemoted)
    {
      return true;
    }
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

  // The one owner of a subscription's start state after it is declared. A
  // start that the member's current state already reaches subscribes now;
  // reconcileMeshAgainstState acts only on the transition into startAt.
  void setSubscriptionStart(uint64_t service, ContainerState start)
  {
    auto it = subscriptions.find(service);
    if (it == subscriptions.end() || it->second.startAt == start) return;
    const bool wasActive = serviceBlueprintActiveAtContainerState(it->second, state);
    it->second.startAt = start;
    if (!wasActive && serviceBlueprintActiveAtContainerState(it->second, state))
      thisBrain->mesh->subscribe(service, this, it->second.nature, false);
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

    thisBrain->noteSingleHolderMemberChanged(this);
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
          replayAdvertisementPairingFor(subscriber, secret, subscriber->pairingAddress(), service);
        }
        else
        {
          advertisementPairingFor(subscriber, secret, subscriber->pairingAddress(), service, true);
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
    if (runtimeReady == false || thisBrain == nullptr || thisBrain->mesh == nullptr)
    {
      return;
    }

    // Mesh can record an edge before the donor's control stream can queue its
    // advertisement. Queue missing donor advertisements before replaying dials.
    for (const auto& [service, advertisers] : subscribedTo)
    {
      for (MeshNode *advertiserNode : advertisers)
      {
        ContainerView *advertiser = static_cast<ContainerView *>(advertiserNode);
        // A gate raised after the edge was recorded (a demoted or undurable
        // single holder, a held shard successor) withdraws it; never resend.
        if (advertiser == nullptr || !advertiser->readyForPairingNotifications() ||
            advertiser->advertisementGated(service) || advertiser->advertisementGatedTo(this))
        {
          continue;
        }

        const uint128_t address = pairingAddress();
        const uint128_t secret = thisBrain->mesh->pairingSecretFor(advertiser, this, service);
        const auto *held = findHeldPairing(advertiser->heldAdvertisementPairings, address, service);
        if (secret != 0 && (held == nullptr || held->secret != secret))
        {
          advertiser->advertisementPairingFor(this, secret, address, service, true);
        }
      }
    }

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

  // The member's active pairings with their current secrets, as a plan
  // carries them to a starting process.
  void populateActivePairings(ContainerPlan& plan)
  {
    plan.subscriptionPairings = {};
    plan.advertisementPairings = {};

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

        plan.subscriptionPairings.emplace(service, thisBrain->mesh->pairingSecretFor(advertiser, this, service), advertiser->pairingAddress(), service,
                                          advertisementIt->second.port, prodigyPairingServiceShardGroup(service),
                                          pairingPeerName(advertiser->applicationID));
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

        plan.advertisementPairings.emplace(service, thisBrain->mesh->pairingSecretFor(this, subscriber, service), subscriber->pairingAddress(), service,
                                           subscriber->pairingShardGroup(), pairingPeerName(subscriber->applicationID));
      }
    }
  }

  ContainerPlan generatePlan(const DeploymentPlan& dplan, uint32_t deploymentShardGroups = 0, const ApplicationConfig *configOverride = nullptr)
  {
    ContainerPlan plan;

    plan.uuid = uuid;
    plan.config = (configOverride ? *configOverride : dplan.config);
    plan.applicationName = pairingPeerName(plan.config.applicationID);
    plan.subscriptions = subscriptions;
    plan.advertisements = advertisements;
    plan.requiresDatacenterUniqueTag = dplan.requiresDatacenterUniqueTag;
    plan.runtimeReady = runtimeReady;
    plan.recoveryHeld = recoveryHeld;
    plan.recoveryHeldReason = recoveryHeldReason;
    plan.recoveryHeldSinceMs = recoveryHeldSinceMs;
    populateActivePairings(plan);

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
    plan.initialEmptyStoreAuthorized = isStateful && initialEmptyStoreAuthorized;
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
