#pragma once

// Moves `any` clients between the advertisers of one service without a gap.
//
// An `any` subscriber holds one pairing (one per shard group for a sharded
// prefix) and normally stays on it for as long as its advertiser serves.  Two
// things move one:
//
//   Drain.      A member about to be updated in place first hands its clients
//               to the other advertisers, and only then is told to stop.
//   Rebalance.  An advertiser that appears (a rollout's last member, a
//               scale-out, a replacement) starts with no clients.  Once every
//               advertiser of the service is healthy, no rollout is running
//               and that has held for a while, clients move from the
//               advertiser with the least remaining capacity to the one with
//               the most, a small batch at a time, until no move helps.
//
// A move is make-before-break:
//   1. pair the subscriber with its new advertiser, both sides told;
//   2. tell the subscriber which pairing retires and which replaces it
//      (NeuronTopic::pairingHandover);
//   3. withdraw the retiring pairing once the subscriber confirms it no
//      longer uses it, or at the deadline it was given.
// A subscriber that does not take part (an older SDK, or a Neuron that does
// not run this Brain's bundle) keeps both pairings for a fixed overlap.
//
// Nothing here is durable.  A move names containers by UUID and pairings by
// secret, and every step checks them again.  When the retiring pairing is
// already gone there is nothing left to do; when the replacement is gone, or
// its advertiser no longer serves, the subscriber stays on the retiring one.
// A Brain that takes over mid-move recovers both pairings from the Neuron
// inventories and keeps one (Mesh::unifyPairingHalves).

static constexpr int64_t prodigyPairingHandoverDeadlineMs = 30 * 1000;
static constexpr int64_t prodigyPairingHandoverOverlapMs = 5 * 1000;
static constexpr int64_t prodigyPairingDrainLimitMs = prodigyPairingHandoverDeadlineMs + prodigyPairingHandoverOverlapMs;
static constexpr int64_t prodigyPairingRebalanceSettleMs = 10 * 1000;
static constexpr uint32_t prodigyPairingRebalanceBatchDivisor = 10;

inline ContainerView *BrainBase::pairingContainer(uint128_t uuid) const
{
  auto live = containers.find(uuid);
  return live == containers.end() ? nullptr : live->second;
}

inline bool BrainBase::pairingSwapInProgress(const ContainerView *from, const ContainerView *subscriber, uint64_t service) const
{
  for (const PairingSwap& swap : pairingSwaps)
    if (swap.service == service && swap.subscriber == subscriber->uuid && swap.from == from->uuid) return true;
  return false;
}

// A store member's streams with its own store (seeding) stay where they are.
inline bool BrainBase::pairingIsMovableClient(const ContainerView *advertiser, MeshNode *subscriber, uint64_t service) const
{
  return mesh->heldThroughAny(subscriber, service) &&
         (advertiser->isStateful == false || subscriber->applicationID != advertiser->applicationID);
}

inline bool BrainBase::pairingMoveAllowed(ContainerView *from, ContainerView *to, ContainerView *subscriber, uint64_t service) const
{
  return to->state == ContainerState::healthy && to->leavingService() == false && to->canProxySendToNeuron() &&
         subscriber->readyForSubscriptionPairingNotifications() && mesh->mayMoveAnyPairing(from, to, subscriber, service);
}

inline bool BrainBase::startPairingSwap(ContainerView *from, ContainerView *to, ContainerView *subscriber, uint64_t service,
                                        int64_t nowMs)
{
  PairingSwap swap = {};
  swap.retiring = mesh->pairingSecretFor(from, subscriber, service);
  if (swap.retiring == 0 || mesh->ensureExactPairing(to, subscriber, service) == false) return false;
  swap.replacement = mesh->pairingSecretFor(to, subscriber, service);
  swap.subscriber = subscriber->uuid;
  swap.from = from->uuid;
  swap.to = to->uuid;
  swap.service = service;
  swap.dueMs = nowMs + prodigyPairingHandoverDeadlineMs;
  if (subscriber->holdsSubscriptionPairing(swap.replacement)) announcePairingSwap(swap, subscriber, nowMs);
  basics_log("pairing handover started service=%llu subscriberApp=%u subscriber=%llu from=%llu to=%llu\n",
             (unsigned long long)service, unsigned(subscriber->applicationID), (unsigned long long)subscriber->uuid,
             (unsigned long long)from->uuid, (unsigned long long)to->uuid);
  pairingSwaps.push_back(swap);
  return true;
}

// The subscriber has its new pairing: it may leave the retiring one.
inline void BrainBase::announcePairingSwap(PairingSwap& swap, ContainerView *subscriber, int64_t nowMs)
{
  swap.announced = true;
  swap.overlapEndsMs = nowMs + prodigyPairingHandoverOverlapMs;
  swap.dueMs = swap.overlapEndsMs;
  // The same proof as for monitoring: the Neuron runs this Brain's bundle.
  if (subscriber->machine->neuron.answersMonitoring && neuronControlStreamActive(subscriber->machine))
  {
    subscriber->machine->queueSend(NeuronTopic::pairingHandover, subscriber->uuid, swap.retiring, swap.replacement,
                                   uint32_t(prodigyPairingHandoverDeadlineMs));
    swap.dueMs = nowMs + prodigyPairingHandoverDeadlineMs;
  }
}

// True when the move needs no more attention.
inline bool BrainBase::settlePairingSwap(PairingSwap& swap, int64_t nowMs)
{
  ContainerView *subscriber = pairingContainer(swap.subscriber);
  ContainerView *from = pairingContainer(swap.from);
  ContainerView *to = pairingContainer(swap.to);
  if (subscriber == nullptr || from == nullptr || to == nullptr ||
      mesh->pairingSecretFor(from, subscriber, swap.service) != swap.retiring ||
      mesh->pairingSecretFor(to, subscriber, swap.service) != swap.replacement) return true;
  if (!swap.announced && subscriber->holdsSubscriptionPairing(swap.replacement)) announcePairingSwap(swap, subscriber, nowMs);
  if (nowMs < swap.dueMs) return false;
  // A subscriber that was never told of the replacement stays where it is.
  const bool serving = swap.announced && to->state == ContainerState::healthy && to->readyForPairingNotifications();
  mesh->withdrawPairing(serving ? "handover" : "handover-cancelled", serving ? from : to, subscriber, swap.service);
  return true;
}

inline void BrainBase::settlePairingSwaps(int64_t nowMs)
{
  Vector<PairingSwap> waiting = {};
  for (PairingSwap& swap : pairingSwaps)
    if (settlePairingSwap(swap, nowMs) == false) waiting.push_back(swap);
  pairingSwaps = std::move(waiting);
}

// Starts moving every client that can leave `member`.  True while one is
// still on its way.
inline bool BrainBase::moveClientsFrom(ContainerView *member, int64_t nowMs)
{
  // A client on its way here stays where it was.
  Vector<PairingSwap> kept = {};
  for (const PairingSwap& swap : pairingSwaps)
  {
    if (swap.to != member->uuid)
    {
      kept.push_back(swap);
      continue;
    }
    ContainerView *subscriber = pairingContainer(swap.subscriber);
    ContainerView *from = pairingContainer(swap.from);
    if (subscriber != nullptr && from != nullptr && mesh->pairingSecretFor(from, subscriber, swap.service) == swap.retiring &&
        mesh->pairingSecretFor(member, subscriber, swap.service) == swap.replacement)
      mesh->withdrawPairing("handover-cancelled", member, subscriber, swap.service);
  }
  pairingSwaps = std::move(kept);

  Vector<std::pair<uint64_t, ContainerView *>> clients = {};
  for (const auto& [service, subscribers] : member->advertisingTo)
    for (MeshNode *subscriber : subscribers)
      if (pairingIsMovableClient(member, subscriber, service)) clients.emplace_back(service, static_cast<ContainerView *>(subscriber));

  bool moving = false;
  for (const auto& [service, subscriber] : clients)
  {
    if (pairingSwapInProgress(member, subscriber, service))
    {
      moving = true;
      continue;
    }
    ContainerView *best = nullptr;
    int32_t bestCapacity = 0;
    for (MeshNode *node : mesh->advertisersOf(service))
    {
      ContainerView *candidate = static_cast<ContainerView *>(node);
      if (pairingMoveAllowed(member, candidate, subscriber, service) == false) continue;
      const int32_t capacity = mesh->remainingCapacity(candidate, service);
      if (best != nullptr && (capacity < bestCapacity || (capacity == bestCapacity && candidate->uuid > best->uuid))) continue;
      best = candidate;
      bestCapacity = capacity;
    }
    if (best != nullptr && startPairingSwap(member, best, subscriber, service, nowMs)) moving = true;
  }
  return moving;
}

// Hands `member`'s clients to the other advertisers, then calls `resume`: at
// once when none can move, and never later than the drain limit.  A drain
// dies with this Brain's mastership; the next master starts it again.
inline void BrainBase::drainPairings(ContainerView *member, int64_t nowMs, std::function<void()> resume)
{
  if (member == nullptr || mesh == nullptr || canControlNeurons() == false || moveClientsFrom(member, nowMs) == false)
  {
    resume();
    return;
  }
  pairingDrains.push_back(PairingDrain {member->uuid, nowMs + prodigyPairingDrainLimitMs, std::move(resume)});
}

inline void BrainBase::resumeDrainedMembers(int64_t nowMs)
{
  Vector<PairingDrain> drains = std::move(pairingDrains);
  pairingDrains.clear();
  Vector<std::function<void()>> drained = {};
  for (PairingDrain& drain : drains)
  {
    ContainerView *member = pairingContainer(drain.member);
    if (member != nullptr && nowMs < drain.dueMs && moveClientsFrom(member, nowMs)) pairingDrains.push_back(std::move(drain));
    else drained.push_back(std::move(drain.resume));
  }
  for (auto& resume : drained) resume();
}

// Moves one client from a fuller advertiser to an emptier one, if that
// narrows the difference.  `later` is set when a client that should move is
// not serving at the moment.
inline bool BrainBase::rebalanceOnePairing(uint64_t service, const Vector<ContainerView *>& advertisers, int64_t nowMs, bool& later)
{
  Vector<std::pair<int64_t, ContainerView *>> byCapacity = {};
  for (ContainerView *advertiser : advertisers)
  {
    // A client on its way out still charges the advertiser it leaves.
    int64_t capacity = mesh->remainingCapacity(advertiser, service);
    for (const PairingSwap& swap : pairingSwaps)
      if (swap.from == advertiser->uuid) capacity += 1;
    byCapacity.emplace_back(capacity, advertiser);
  }
  std::sort(byCapacity.begin(), byCapacity.end(), [](const auto& left, const auto& right) {
    return left.first != right.first ? left.first < right.first : left.second->uuid < right.second->uuid;
  });
  for (const auto& [fullerCapacity, fuller] : byCapacity)
  {
    const auto paired = fuller->advertisingTo.find(service);
    if (paired == fuller->advertisingTo.end()) continue;
    for (size_t index = byCapacity.size(); index-- > 0;)
    {
      const auto& [capacity, emptier] = byCapacity[index];
      if (capacity - fullerCapacity < 2) break;
      for (MeshNode *node : paired->second)
      {
        if (pairingIsMovableClient(fuller, node, service) == false) continue;
        ContainerView *subscriber = static_cast<ContainerView *>(node);
        if (subscriber->state != ContainerState::healthy || subscriber->runtimeReady == false || subscriber->canProxySendToNeuron() == false)
        {
          later = true;
          continue;
        }
        if (pairingSwapInProgress(fuller, subscriber, service) ||
            pairingMoveAllowed(fuller, emptier, subscriber, service) == false) continue;
        // On success nothing below reads the containers just changed.
        if (startPairingSwap(fuller, emptier, subscriber, service, nowMs)) return true;
      }
    }
  }
  return false;
}

// False when this service needs no more moves.
inline bool BrainBase::rebalancePairings(uint64_t service, int64_t nowMs)
{
  Vector<ContainerView *> advertisers = {};
  for (MeshNode *node : mesh->advertisersOf(service)) advertisers.push_back(static_cast<ContainerView *>(node));
  if (advertisers.size() < 2) return false;

  bool settled = true;
  uint32_t subscribers = 0;
  for (ContainerView *advertiser : advertisers)
  {
    auto owner = deployments.find(advertiser->deploymentID);
    settled = settled && owner != deployments.end() && owner->second != nullptr && owner->second->settledForRebalancing() &&
              advertiser->state == ContainerState::healthy && advertiser->runtimeReady && advertiser->canProxySendToNeuron();
    subscribers += advertiser->advertisingTo.countEntriesFor(service);
  }
  if (settled == false)
  {
    pairingSettledSinceMs.erase(service);
    return true;
  }
  if (pairingSettledSinceMs.contains(service) == false) pairingSettledSinceMs.insert_or_assign(service, nowMs);
  if (nowMs - pairingSettledSinceMs.find(service)->second < prodigyPairingRebalanceSettleMs) return true;
  for (const PairingSwap& swap : pairingSwaps)
    if (swap.service == service) return true; // the previous batch finishes first

  uint32_t started = 0;
  bool later = false;
  const uint32_t batch = std::max(1u, subscribers / prodigyPairingRebalanceBatchDivisor);
  while (started < batch && rebalanceOnePairing(service, advertisers, nowMs, later)) started += 1;
  return started > 0 || later;
}

inline void BrainBase::drivePairingHandovers(int64_t nowMs)
{
  if (mesh == nullptr || canControlNeurons() == false)
  {
    pairingSwaps.clear();
    pairingDrains.clear();
    pairingSettledSinceMs.clear();
    return;
  }
  settlePairingSwaps(nowMs);
  resumeDrainedMembers(nowMs);
  Vector<uint64_t> services = {};
  for (uint64_t service : mesh->unevenServices) services.push_back(service);
  for (uint64_t service : services)
  {
    if (rebalancePairings(service, nowMs)) continue;
    mesh->unevenServices.erase(service);
    pairingSettledSinceMs.erase(service);
  }
}

// A Neuron's answer: the container left the retiring pairing, or it takes no
// part and the fixed overlap applies.
inline void BrainBase::notePairingHandoverAnswer(const Machine *machine, uint128_t subscriberUUID, uint128_t retiring,
                                                 bool confirmed, int64_t nowMs)
{
  const ContainerView *subscriber = pairingContainer(subscriberUUID);
  if (mesh == nullptr || subscriber == nullptr || subscriber->machine != machine) return;
  for (PairingSwap& swap : pairingSwaps)
    if (swap.subscriber == subscriberUUID && swap.retiring == retiring)
      swap.dueMs = std::min(swap.dueMs, confirmed ? nowMs : swap.overlapEndsMs);
  settlePairingSwaps(nowMs);
  resumeDrainedMembers(nowMs);
}
