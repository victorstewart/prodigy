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
    return;
  }
  control.setPeersTried(links->fleetPeersTried());
  control.setAnnounceable(prefixesUsable && brain.environmentBGPEnabled());
  control.setAnnounced(announcesShared());
  if (!brain.recoveringPersistedNeuronInventory)
  {
    collectApplications();
    control.setApplications(applications, nowMs);
  }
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
  rosterTag = 0;
  rosterGeneration = 0;
  prefixProblem.clear();
  nextDNSReviewMs = 0;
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
  const bool changed = prodigyReconcileFleetSharedSubnets(control.inFleet() ? links->fleetRoster() : nullptr, next, leased, prefixesUsable, problem);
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

// Shared entries that outlive the fleet while addresses in them are in use.
inline bool BrainFleetClients::leftovers(void) const
{
  for (const DistributableExternalSubnet& subnet : brain.brainConfig.distributableExternalSubnets)
    if (subnet.usage == ExternalSubnetUsage::fleetShared) return true;
  return false;
}

inline const DistributableExternalSubnet *BrainFleetClients::sharedPrefix(uint128_t uuid) const
{
  const DistributableExternalSubnet *prefix = findRegisteredRoutablePrefix(brain.brainConfig.distributableExternalSubnets, uuid);
  return prefix != nullptr && prefix->usage == ExternalSubnetUsage::fleetShared ? prefix : nullptr;
}

inline bool BrainFleetClients::usesSharedAddress(const DeploymentPlan& plan) const
{
  for (const Wormhole& wormhole : plan.wormholes)
  {
    if (wormhole.source == ExternalAddressSource::registeredRoutablePrefix)
    {
      if (sharedPrefix(wormhole.routablePrefixUUID)) return true;
      continue;
    }
    for (const DistributableExternalSubnet& subnet : brain.brainConfig.distributableExternalSubnets)
      if (subnet.usage == ExternalSubnetUsage::fleetShared && distributableExternalSubnetContainsAddress(subnet, wormhole.externalAddress)) return true;
  }
  return false;
}

// A shared address leads each client to any of the clusters, so the application
// has to run in all of them.
inline bool BrainFleetClients::admits(const DeploymentPlan& plan, String& failure) const
{
  if (plan.fleet.scope == DeploymentFleetScope::every || !usesSharedAddress(plan)) return true;
  failure.assign("a wormhole at a shared fleet address requires a deployment to every cluster"_ctv);
  return false;
}

inline void BrainFleetClients::collectApplications(void)
{
  applications.clear();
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
      for (const ContainerView *container : deployment->containers)
        application.healthy = application.healthy ||
            (container != nullptr && container->state == ContainerState::healthy && container->runtimeReady && !container->processLost);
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

inline void BrainFleetClients::reviewDNS(int64_t nowMs)
{
  Vector<uint16_t> applicationIDs;
  control.takeDNSReassertions(nowMs, applicationIDs);
  bool review = false;
  if (!applicationIDs.empty())
  {
    auto& applied = brain.appliedDNSRecordLeases;
    for (auto it = applied.begin(); it != applied.end();)
    {
      const bool again = sharedPrefix(it->registeredPrefixUUID) != nullptr &&
          std::find(applicationIDs.begin(), applicationIDs.end(), it->owner.applicationID) != applicationIDs.end();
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
}
