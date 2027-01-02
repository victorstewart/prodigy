#pragma once

// The Brain's side of the client addresses a fleet shares
// (prodigy/fleet.client.h): the prefixes themselves, which applications here
// answer at them, what the machines announce, and the DNS records that every
// cluster of the fleet keeps alike.
//
// BrainFleetClients is one user of the fleet links. Their owner fills the
// client part of every ProdigyFleetRouting with control.fillRouting(), and
// sends the routing again when `resendRouting` is called. It ticks also without
// a fleet, to end what an earlier one left.

inline BrainFleetClients::BrainFleetClients(Brain& owner) : brain(owner)
{
  attach(owner.fleet.control, [&owner] { owner.fleet.control.reconcile(); });
}

inline void BrainFleetClients::attach(ProdigyFleetLinks& fleetLinks, std::function<void()> resend)
{
  links = &fleetLinks;
  resendRouting = std::move(resend);
  links->useFleetTopic(ProdigyFleetTopic::clients, this);
}

inline void BrainFleetClients::fleetPeerUp(uint8_t tag)
{
  refreshRoster();
  control.peerUp(tag);
}

inline void BrainFleetClients::fleetPeerDown(uint8_t tag)
{
  control.peerDown(tag);
}

inline bool BrainFleetClients::fleetMessage(uint8_t tag, ProdigyFleetTopic topic, const String& body)
{
  ProdigyFleetClientReport report = {};
  return topic == ProdigyFleetTopic::clients && ProdigyFleetLinks::readFleet(body, report) &&
         control.peerReport(tag, report, Time::msSinceBoot());
}

inline void BrainFleetClients::fleetChanged(void)
{
  fleetTick(Time::msSinceBoot());
}

inline void BrainFleetClients::refreshRoster(void)
{
  const ProdigyFleetRoster *roster = links->fleetRoster();
  const uint8_t tag = roster ? links->fleetTag() : 0;
  const uint64_t generation = roster ? roster->generation : 0;
  if (rosterGiven && rosterTag == tag && rosterGeneration == generation) return;
  rosterGiven = true;
  rosterTag = tag;
  rosterGeneration = generation;
  control.setRoster(roster ? *roster : ProdigyFleetRoster {}, tag);
}

inline void BrainFleetClients::fleetTick(int64_t nowMs)
{
  if (links == nullptr) return;
  // As the links see it: before they run for a new master, that there is no
  // roster says nothing.
  if (!brain.fleet.fleetMaster())
  {
    if (master) reset();
    return;
  }
  if (!master || masterEpoch != brain.masterAuthorityEpoch)
  {
    reset();
    master = true;
    masterEpoch = brain.masterAuthorityEpoch;
  }
  refreshRoster();
  // A link that came up before this Brain counted as the master.
  if (peersMissed)
  {
    peersMissed = false;
    if (const ProdigyFleetRoster *roster = links->fleetRoster())
      for (const ProdigyFleetCluster& cluster : roster->clusters)
        if (cluster.tag != rosterTag && links->fleetPeerConnected(cluster.tag)) control.peerUp(cluster.tag);
  }

  reconcilePrefixes();
  if (!control.inFleet() && !leftovers())
  {
    if (control.tick(nowMs) && resendRouting) resendRouting();
    if (lastOwnValue != OwnValue::absent || nowMs >= nextOwnReviewMs) reviewDNS(nowMs);
    return;
  }
  control.setPeersTried(links->fleetPeersTried());
  control.setAnnounceable(prefixesUsable && brain.environmentBGPEnabled());
  control.setAnnounced(announcesShared());
  refreshQuicKeys();
  collectApplications();
  if (knowsEnough(nowMs)) control.setApplications(applications, nowMs);
  collectProgress();
  if (control.tick(nowMs) && resendRouting) resendRouting();
  if (saidReason != control.reason())
  {
    saidReason = control.reason();
    basics_log("fleet clients advertising=%d reason=%s\n", int(control.advertises()), prodigyFleetClientReasonName(saidReason));
  }

  control.takeReports(nowMs, outgoing);
  for (ProdigyFleetClientControl::Outgoing& report : outgoing) (void)links->sendFleet(report.tag, ProdigyFleetTopic::clients, report.report);
  reviewDNS(nowMs);
}

inline void BrainFleetClients::reset(void)
{
  control.begin();
  announcing.clear();
  applications.clear();
  master = rosterGiven = prefixesUsable = prefixCommitPending = prefixCommitAgain = false;
  peersMissed = true;
  recoveringSinceMs = -1;
  knewAll = false;
  rosterTag = 0;
  rosterGeneration = 0;
  prefixProblem.clear();
  nextDNSReviewMs = 0;
  lastOwnValue = OwnValue::wait;
  nextOwnReviewMs = nextRetiredReviewMs = retiredReviewMs = 0;
  retiredGeneration = 0;
  retiredLeasesLeft = 0;
  saidReason = ProdigyFleetClientReason::notInFleet;
}

inline void BrainFleetClients::reconcilePrefixes(void)
{
  if (prefixCommitPending) return;
  auto leased = [this](uint128_t uuid) { return brain.routablePrefixHasOwnedResourceLease(uuid); };
  Vector<DistributableExternalSubnet>& subnets = brain.brainConfig.distributableExternalSubnets;
  if (control.inFleet() == false && leftovers() == false) return;

  Vector<DistributableExternalSubnet> next;
  for (const DistributableExternalSubnet& subnet : subnets)
  {
    DistributableExternalSubnet owned;
    prodigyOwnDistributableExternalSubnet(subnet, owned);
    next.push_back(std::move(owned));
  }
  String problem;
  const bool changed = prodigyReconcileFleetSharedSubnets(control.inFleet() ? links->fleetRoster() : nullptr, next, leased, prefixesUsable, problem, rosterTag);
  if (!problem.equals(prefixProblem))
  {
    prefixProblem.assign(problem);
    if (problem.size() > 0) basics_log("fleet clients %s\n", prefixProblem.c_str());
  }
  if (!changed && !prefixCommitAgain) return;
  // The entries follow from the roster: a change that could not be written is
  // written again, and the next master would make it too.
  subnets.swap(next);
  prefixCommitPending = true;
  prefixCommitAgain = false;
  brain.commitRoutableSubnetRegistryChangeAsync([this, lifetime = std::weak_ptr<uint8_t>(lifetime), epoch = brain.masterAuthorityEpoch](bool durable) {
    if (lifetime.expired() || epoch != masterEpoch) return;
    prefixCommitPending = false;
    prefixCommitAgain = !durable;
    if (!durable) basics_log("fleet clients could not store the shared prefixes yet\n");
  });
}

// Fleet entries that outlive the fleet while addresses in them are in use.
inline bool BrainFleetClients::leftovers(void) const
{
  for (const DistributableExternalSubnet& subnet : brain.brainConfig.distributableExternalSubnets)
    if (subnet.usage == ExternalSubnetUsage::fleetShared || subnet.usage == ExternalSubnetUsage::fleetOwn) return true;
  return false;
}

inline const DistributableExternalSubnet *BrainFleetClients::sharedPrefix(uint128_t uuid) const
{
  const DistributableExternalSubnet *prefix = findRegisteredRoutablePrefix(brain.brainConfig.distributableExternalSubnets, uuid);
  return prefix != nullptr && prefix->usage == ExternalSubnetUsage::fleetShared ? prefix : nullptr;
}

inline bool BrainFleetClients::usesSharedAddress(const DeploymentPlan& plan) const
{
  return std::any_of(plan.wormholes.begin(), plan.wormholes.end(), [this](const Wormhole& wormhole) { return sharedAddress(wormhole); });
}

inline bool BrainFleetClients::sharedAddress(const Wormhole& wormhole) const
{
  if (wormhole.source == ExternalAddressSource::registeredRoutablePrefix) return sharedPrefix(wormhole.routablePrefixUUID) != nullptr;
  for (const DistributableExternalSubnet& subnet : brain.brainConfig.distributableExternalSubnets)
    if (subnet.usage == ExternalSubnetUsage::fleetShared && distributableExternalSubnetContainsAddress(subnet, wormhole.externalAddress)) return true;
  return false;
}

inline bool BrainFleetClients::shareQuicKeys(const DeploymentPlan& plan, Wormhole& wormhole, const Vector<const Wormhole *>& live,
                                             const Vector<const Wormhole *>& proposed, int64_t wallMs, bool allowRotation, bool& changed)
{
  // A version from before the application went to every cluster joins in once a
  // newer one has the chain.
  auto shares = [&](const Wormhole *member) {
    return (plan.fleet.scope == DeploymentFleetScope::every || !member->quicCidKeyState.chain.absent()) && sharedAddress(*member);
  };
  if (std::none_of(live.begin(), live.end(), shares) && std::none_of(proposed.begin(), proposed.end(), shares)) return false;

  // Keys in use here come before those of a plan that is not live yet.
  const Wormhole::QuicCidKeyState *held = nullptr;
  uint64_t intervalMs = Brain::wormholeQuicCidRotationIntervalMs(wormhole);
  const ProdigyFleetQuicKeys *theirs = nullptr;
  for (const auto *members : {&live, &proposed})
  {
    const bool counts = held == nullptr;
    for (const Wormhole *member : *members)
    {
      if (sharedAddress(*member))
        if (const ProdigyFleetQuicKeys *keys = control.quicKeys(plan.config.applicationID, member->externalAddress, member->externalPort);
            keys != nullptr && (theirs == nullptr || keys->chain.precedes(theirs->chain))) theirs = keys;
      if (!counts || !member->hasQuicCidKeyState) continue;
      const Wormhole::QuicCidKeyState& state = member->quicCidKeyState;
      intervalMs = std::max(intervalMs, Brain::wormholeQuicCidRotationIntervalMs(*member));
      if (held == nullptr || state.chain.precedes(held->chain) ||
          (state.chain.absent() && held->chain.absent() && state.rotatedAtMs > held->rotatedAtMs)) held = &state;
    }
  }

  Wormhole next = wormhole;
  if (held != nullptr)
  {
    const uint32_t rotationHours = next.quicCidKeyState.rotationHours;
    next.quicCidKeyState = *held;
    next.quicCidKeyState.rotationHours = rotationHours;
    next.hasQuicCidKeyState = true;
  }
  else
  {
    // No new keys where another cluster has some in use.
    next.hasQuicCidKeyState = theirs != nullptr;
    next.quicCidKeyState.chain = {};
    if (theirs != nullptr) prodigyTakeFleetQuicKeys(next.quicCidKeyState, *theirs, wallMs);
  }
  (void)brain.ensureWormholeQuicCidKeyState(next, wallMs, false);
  Wormhole::QuicCidKeyState& state = next.quicCidKeyState;
  if (state.chain.absent()) prodigyStartQuicKeyChain(state, Random::generateNumberWithNBits<128, uint128_t>());
  if (theirs != nullptr && theirs->chain.precedes(state.chain)) prodigyTakeFleetQuicKeys(state, *theirs, wallMs);
  if (allowRotation) (void)prodigyAdvanceQuicKeyChain(state, wallMs, intervalMs);

  if (wormhole.hasQuicCidKeyState && prodigyQuicKeysEqual(wormhole.quicCidKeyState, state) &&
      wormhole.quicCidKeyState.rotationHours == state.rotationHours) return true;
  wormhole.quicCidKeyState = state;
  wormhole.hasQuicCidKeyState = true;
  changed = true;
  return true;
}

// Every second, so that the clusters rotate together and a chain that a peer
// told is in use here before this cluster decides to take clients.
inline void BrainFleetClients::refreshQuicKeys(void)
{
  const int64_t wallMs = Time::now<TimeResolution::ms>();
  for (const auto& [deploymentID, deployment] : brain.deployments)
  {
    (void)deploymentID;
    if (deployment != nullptr && usesSharedAddress(deployment->plan)) (void)brain.refreshDeploymentWormholeQuicCidState(deployment, wallMs, true);
  }
}

// A shared address leads each client to any of the clusters, so the application
// has to run in all of them.
inline bool BrainFleetClients::admits(const DeploymentPlan& plan, String& failure) const
{
  // Resolved wormholes have only A or AAAA records. Each cluster adds its
  // own value, while other addresses require exclusive use of the record.
  auto conflict = [&] {
    failure.assign("the DNS name moves between fleetAddress \"cluster\" and another address; use a new name"_ctv);
    return false;
  };
  for (const Wormhole& wormhole : plan.wormholes)
  {
    if (!wormhole.hasDNSConfig) continue;
    const bool own = prodigyFleetOwnPrefixUUID(wormhole.routablePrefixUUID);
    if (own)
    {
      for (const Wormhole& other : plan.wormholes)
        if (other.hasDNSConfig && other.externalAddress.is6 == wormhole.externalAddress.is6 &&
            (!prodigyFleetOwnPrefixUUID(other.routablePrefixUUID) || !other.externalAddress.equals(wormhole.externalAddress)) &&
            routableResourceDNSPartEquals(other.dns.name, wormhole.dns.name, true)) return conflict();
    }
    String type = {};
    if (!wormholeDNSRecordType(wormhole, type, &failure)) return false;
    // A pending removal still owns the name until the provider confirms it.
    for (const RoutableResourceLease& lease : brain.routableResourceLeaseRuntimeState)
      if (lease.kind == RoutableResourceLeaseKind::dnsRecord && prodigyFleetOwnPrefixUUID(lease.registeredPrefixUUID) != own &&
          routableResourceDNSPartEquals(lease.dnsType, type, false) &&
          routableResourceDNSPartEquals(lease.dnsName, wormhole.dns.name, true)) return conflict();
  }
  if (plan.fleet.scope == DeploymentFleetScope::every || !usesSharedAddress(plan)) return true;
  failure.assign(prodigyFleetSharedAddressNeedsEveryCluster);
  return false;
}

// A machine that is away takes no client and gets every route on its return, so
// what it has yet to acknowledge does not make a ready process unreachable.
inline bool BrainFleetClients::routed(const ContainerView *container) const
{
  if (container->runtimeReady) return true;
  return container->wormholeRuntimeFailureSuppressedReady &&
         std::none_of(brain.machines.begin(), brain.machines.end(), [&](const Machine *machine) {
           return Brain::neuronControlStreamActive(machine) && (container->wormholeRuntimePendingMachines.contains(machine->fragment) ||
                                                                container->wormholeRuntimeFailedMachines.contains(machine->fragment));
         });
}

inline bool BrainFleetClients::toldHealthy(const ContainerView *container) const
{
  return container != nullptr && container->state == ContainerState::healthy && !container->processLost && routed(container);
}

inline bool BrainFleetClients::answersHere(const ContainerView *container) const
{
  if (!toldHealthy(container)) return false;
  // A new master has the states that its predecessor told it, those of a
  // machine that crashed with it included. Only the machine's own word counts.
  return !brain.recoveringPersistedNeuronInventory ||
         (container->machine != nullptr && brain.persistedMachineInventoryUploaded.contains(container->machine->uuid) &&
          !brain.persistedInventoryConfirmedAbsentContainers.contains(container->uuid));
}

// Whether the applications collected are what this cluster should be judged by.
// A new master has all of them at once when every machine answers. When one is
// away it goes by the others: at once if they serve everything, or else within
// seconds, so that a site where nothing answers does not keep its clients.
inline bool BrainFleetClients::knowsEnough(int64_t nowMs)
{
  if (!brain.recoveringPersistedNeuronInventory)
  {
    recoveringSinceMs = -1;
    knewAll = true;
    return true;
  }
  // A master that has known everything collects the inventory anew when it is
  // about to update itself. Its last word stands until then.
  if (knewAll) return false;
  if (recoveringSinceMs < 0) recoveringSinceMs = nowMs;
  if (brain.plansMayArrive()) return false;
  // One that restarts for an update returns within its patience.
  const bool restarting = std::any_of(brain.machines.begin(), brain.machines.end(), [this](const Machine *machine) {
    return brain.inheritedBundleExecPending(machine) && !brain.persistedMachineInventoryUploaded.contains(machine->uuid);
  });
  if (nowMs - recoveringSinceMs >= (!restarting && brain.everyMachineInReachReported() ? absencePatienceMs : inventoryPatienceMs)) return true;
  // At once only if the list has no gap at all.
  return brain.copiesLackedAtPromotion.empty() && announcesShared() &&
         std::all_of(applications.begin(), applications.end(), [](const ProdigyFleetClientLocalApplication& application) {
           return !application.shared || (application.healthy && application.stores == StatefulStoreState::serves);
         });
}

inline void BrainFleetClients::collectApplications(void)
{
  applications.clear();
  // A lone Brain that lost its own network cannot judge the stores.
  const bool cutOff = brain.loneBrainMayBeCutOff();
  for (const auto& [applicationID, head] : brain.deploymentsByApp)
  {
    if (head == nullptr) continue;
    ProdigyFleetClientLocalApplication application = {};
    application.applicationID = applicationID;
    application.fleet = brain.currentFleet(head->plan);
    if (head->plan.isStateful && application.fleet.replicate) application.shardGroups = head->nShardGroups;
    // During a rollout, the version before still answers.
    for (const ApplicationDeployment *deployment = head; deployment != nullptr; deployment = deployment->previous)
    {
      if (!usesSharedAddress(deployment->plan)) continue;
      application.shared = true;
      if (!cutOff && application.stores != StatefulStoreState::lost)
      {
        for (const Subscription& subscription : deployment->plan.subscriptions)
        {
          const uint16_t storeID = uint16_t(subscription.service >> 48);
          const auto store = brain.deploymentsByApp.find(storeID);
          if (store == brain.deploymentsByApp.end() || !store->second)
          {
            // The fleet may bring an application before the store that it uses.
            if (brain.fleetBringsStore(storeID, links->fleetTag())) application.stores = std::max(application.stores, StatefulStoreState::starting);
            continue;
          }
          if (!store->second->plan.isStateful) continue;
          application.stores = std::max(application.stores, store->second->statefulStoreState([this](const ContainerView *member) {
            return answersHere(member) && prodigyMachineServesOn(member->machine);
          }));
          if (application.stores == StatefulStoreState::lost) break;
        }
      }
      for (const Wormhole& wormhole : deployment->plan.wormholes)
      {
        const Wormhole::QuicCidKeyState& state = wormhole.quicCidKeyState;
        if (!wormholeUsesQuicCidEncryption(wormhole) || !wormhole.hasQuicCidKeyState || state.chain.absent() || !sharedAddress(wormhole) ||
            std::any_of(application.quicKeys.begin(), application.quicKeys.end(), [&](const ProdigyFleetQuicKeys& other) {
              return other.serves(applicationID, wormhole.externalAddress, wormhole.externalPort);
            })) continue;
        ProdigyFleetQuicKeys& keys = application.quicKeys.emplace_back();
        keys.applicationID = applicationID;
        keys.externalAddress = wormhole.externalAddress;
        keys.externalPort = wormhole.externalPort;
        keys.chain = state.chain;
        keys.rotatedAtMs = state.rotatedAtMs;
        keys.keyMaterialByIndex[0] = state.keyMaterialByIndex[0];
        keys.keyMaterialByIndex[1] = state.keyMaterialByIndex[1];
      }
      for (const ContainerView *container : deployment->containers)
      {
        if (answersHere(container)) application.healthy = true;
        else if (toldHealthy(container)) application.served = true;
      }
    }
    if (application.shared || application.shardGroups > 0) applications.push_back(std::move(application));
  }
}

inline void BrainFleetClients::collectProgress(void)
{
  const ProdigyFleetRoster *roster = links->fleetRoster();
  if (roster == nullptr) return;
  for (const ProdigyFleetClientLocalApplication& application : applications)
    for (const ProdigyFleetCluster& cluster : roster->clusters)
    {
      if (cluster.tag == rosterTag || !application.fleet.replicatesWith(cluster.tag)) continue;
      for (uint32_t group = 0; group < application.shardGroups; ++group)
        for (const bool sending : {false, true})
          if (const ProdigyFleetReportedProgress *reported =
                  links->fleetProgress(application.applicationID, group, sending ? rosterTag : cluster.tag, sending ? cluster.tag : rosterTag))
            control.cousinProgress(reported->progress, reported->reportedAtMs);
    }
}

inline void BrainFleetClients::machineAnnounces(uint128_t machineUUID, ProdigyFleetAnnouncing&& value)
{
  announcing.insert_or_assign(machineUUID, std::move(value));
}

template <typename Announces>
inline bool BrainFleetClients::anyMachine(Announces&& announces) const
{
  for (Machine *machine : brain.machines)
  {
    if (machine == nullptr || !brain.neuronControlStreamActive(machine)) continue;
    const auto found = announcing.find(machine->uuid);
    if (found != announcing.end() && announces(found->second)) return true;
  }
  return false;
}

inline bool BrainFleetClients::announcesShared(void) const
{
  return anyMachine([](const ProdigyFleetAnnouncing& value) { return value.sharedPrefixes.empty() == false; });
}

inline void BrainFleetClients::fillStatus(ProdigyFleetStatus& status) const
{
  control.fillStatus(status);
  if (!prefixProblem.empty()) status.sharedReason.assign(prefixProblem);
  else if (control.inFleet()) status.sharedReason.assign(prodigyFleetClientReasonName(control.reason()));
  status.advertisingSlice = anyMachine([](const ProdigyFleetAnnouncing& value) { return value.slice; });
}

// Whether the pending removal of a DNS record is this cluster's to carry out.
inline ProdigyFleetSharedDNS BrainFleetClients::retirement(const RoutableResourceLease& lease, int64_t nowMs) const
{
  if (sharedPrefix(lease.registeredPrefixUUID) == nullptr) return ProdigyFleetSharedDNS::remove;
  // The application moved to another address, in every cluster alike: a
  // provider holds one value for a name, so the old one has to go.
  for (const RoutableResourceLease& other : brain.routableResourceLeaseRuntimeState)
    if (other.kind == RoutableResourceLeaseKind::dnsRecord && !other.dnsDeletePending && other.owner.applicationID == lease.owner.applicationID &&
        routableResourceDNSIdentityMatches(other, lease)) return ProdigyFleetSharedDNS::remove;
  return control.retireDNS(lease.owner.applicationID, nowMs);
}

inline BrainFleetClients::OwnValue BrainFleetClients::ownValue(void) const
{
  if (!rosterGiven || !master || masterEpoch != brain.masterAuthorityEpoch) return OwnValue::wait;
  const auto *roster = links->fleetRoster();
  const auto *here = roster ? roster->find(rosterTag) : nullptr;
  return here && here->state == ProdigyFleetClusterState::serving && brain.environmentBGPEnabled() ?
      OwnValue::present : OwnValue::absent;
}

inline void BrainFleetClients::retiredValuesFailed(String& failure)
{
  basics_log("dns retired fleet values failed failure=%s\n", failure.c_str());
  const int64_t retry = std::max<int64_t>(retiredReviewMs, Time::msSinceBoot()) + hourMs;
  nextRetiredReviewMs = std::min(nextRetiredReviewMs, retry);
}

inline void BrainFleetClients::reviewDNS(int64_t nowMs)
{
  Vector<uint16_t> applicationIDs;
  control.takeDNSReassertions(nowMs, applicationIDs);
  bool review = false;
  const OwnValue desired = ownValue();
  const bool refreshOwn = desired != lastOwnValue || nowMs >= nextOwnReviewMs;
  if (refreshOwn)
  {
    lastOwnValue = desired;
    // Pick a minute once per term. Reassert hourly even if a simultaneous
    // replacement of a whole record set silently lost this cluster's value.
    if (!nextOwnReviewMs)
      nextOwnReviewMs = nowMs + (1 + Random::generateNumberWithNBits<32, uint32_t>() % 60) * 60'000;
    else if (nowMs >= nextOwnReviewMs) nextOwnReviewMs = nowMs + hourMs;
    // A new master may have no applied leases at all.
    review = std::any_of(brain.routableResourceLeaseRuntimeState.begin(), brain.routableResourceLeaseRuntimeState.end(),
        [](const auto& lease) { return lease.kind == RoutableResourceLeaseKind::dnsRecord && lease.registeredPrefixUUID == prodigyFleetOwnIPv6UUID; });
  }
  if (refreshOwn || !applicationIDs.empty())
  {
    auto& applied = brain.appliedDNSRecordLeases;
    for (auto it = applied.begin(); it != applied.end();)
    {
      const bool again = (refreshOwn && it->registeredPrefixUUID == prodigyFleetOwnIPv6UUID) ||
          (sharedPrefix(it->registeredPrefixUUID) != nullptr &&
           std::find(applicationIDs.begin(), applicationIDs.end(), it->owner.applicationID) != applicationIDs.end());
      review = review || again;
      it = again ? applied.erase(it) : it + 1;
    }
  }
  if (nowMs >= nextDNSReviewMs)
  {
    // A removal that waited for word from another cluster.
    nextDNSReviewMs = nowMs + dnsReviewMs;
    for (const RoutableResourceLease& lease : brain.routableResourceLeaseRuntimeState)
      review = review || (lease.kind == RoutableResourceLeaseKind::dnsRecord && lease.dnsDeletePending && sharedPrefix(lease.registeredPrefixUUID) != nullptr &&
                          retirement(lease, nowMs) != ProdigyFleetSharedDNS::wait);
  }
  if (review) brain.reconcileAuthoritativeDNSState();

  if (!control.inFleet())
  {
    retiredGeneration = retiredLeasesLeft = 0;
    return;
  }
  const auto& leases = brain.routableResourceLeaseRuntimeState;
  const auto *roster = links->fleetRoster();
  if (!roster) return;
  if (retiredGeneration != rosterGeneration || nowMs >= nextRetiredReviewMs)
  {
    retiredGeneration = rosterGeneration;
    retiredReviewMs = nowMs;
    nextRetiredReviewMs = nowMs + 24 * hourMs;
    retiredLeasesLeft = std::any_of(roster->retiredTags.begin(), roster->retiredTags.end(),
                                    [](uint8_t byte) { return byte != 0; }) ? leases.size() : 0;
  }
  // An asynchronous provider can fill the queue. Resume at the next
  // unsent lease on a later tick, even if the list has since shrunk.
  retiredLeasesLeft = std::min<size_t>(retiredLeasesLeft, leases.size());
  while (retiredLeasesLeft && brain.dnsOperations.canEnqueue())
  {
    const auto& lease = leases[--retiredLeasesLeft];
    if (lease.kind != RoutableResourceLeaseKind::dnsRecord || lease.registeredPrefixUUID != prodigyFleetOwnIPv6UUID) continue;
    String failure;
    if (!brain.removeRetiredFleetValues(lease, *roster, failure)) retiredValuesFailed(failure);
  }
}
