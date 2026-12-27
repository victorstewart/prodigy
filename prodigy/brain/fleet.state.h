#pragma once

// What a cluster knows of its fleet, and what its master does about it.
//
// Every Brain holds the same ProdigyFleetState and persists it. Brains swap it
// whenever they meet and the newest one wins, whoever has it, so no Brain needs
// to have been there when it changed. A state holds a roster that Mothership
// signed, so accepting one from a peer cluster is as safe as from Mothership.
//
// The master alone runs the links to the other clusters and tells the machines
// how to route to them. A new master starts its own links; the machines, the
// containers and their connections go on meanwhile as they are.
//
// This class knows nothing of the rest of the Brain: ProdigyFleetHost is what
// it needs, and prodigy/brain/fleet.links.h is what it offers.

#include <bitset>
#include <functional>
#include <map>
#include <memory>

#include <prodigy/brain/fleet.link.runtime.h>
#include <prodigy/brain/fleet.links.h>
#include <prodigy/fleet.container.wire.h>
#include <prodigy/version.gates.h>

// Whether a state can be held at all: its roster is genuine and gives this
// cluster the key it has, or no place any more.
static inline bool prodigyFleetStateValid(const ProdigyFleetState& state, uint128_t clusterUUID, uint8_t datacenterTag,
                                          ProdigyFleetRoster& roster, String *failure = nullptr)
{
  roster = {};
  auto fail = [&](const char *reason) {
    if (failure != nullptr) failure->assign(reason);
    roster = {};
    return false;
  };
  if (state.empty()) return fail("the fleet state has no generation");
  if (state.roster.bytes.empty()) return true; // the cluster has left
  if (!prodigyVerifyFleetRoster(state.roster, state.fleetPublicKey, roster, failure)) return false;
  const ProdigyFleetCluster *self = roster.findUUID(clusterUUID);
  if (self == nullptr)
    return roster.retired(datacenterTag) || fail("the fleet roster does not list this cluster");
  if (self->tag != datacenterTag) return fail("the fleet roster gives this cluster another datacenter tag than it has");
  std::array<uint8_t, 32> publicKey = {};
  if (!prodigyManagementPublicFromPrivate(state.clusterPrivateKey.data(), publicKey.data()) || publicKey != self->publicKey)
    return fail("the fleet roster names another key for this cluster than it holds");
  return true;
}

// A total order, so that Brains that changed apart settle on the same one.
static inline bool prodigyFleetStateNewer(const ProdigyFleetState& candidate, uint64_t candidateRoster, const ProdigyFleetState& held,
                                          uint64_t heldRoster)
{
  if (candidate.configurationGeneration != held.configurationGeneration)
    return candidate.configurationGeneration > held.configurationGeneration;
  if (candidateRoster != heldRoster) return candidateRoster > heldRoster;
  const uint64_t shared = std::min(candidate.roster.bytes.size(), held.roster.bytes.size());
  const int order = shared == 0 ? 0 : std::memcmp(candidate.roster.bytes.data(), held.roster.bytes.data(), shared);
  return order != 0 ? order > 0 : candidate.roster.bytes.size() > held.roster.bytes.size();
}

class ProdigyFleetHost {
public:

  struct BrainPeer {
    uint128_t uuid = 0;
    bool capable = false; // connected, and it acknowledged ProdigyFleetCapability
    bool connected = false;
  };

  virtual ~ProdigyFleetHost() = default;

  virtual int64_t fleetNowMs(void) const = 0;     // monotonic
  virtual int64_t fleetWallMs(void) const = 0;
  virtual bool fleetMaster(void) const = 0;
  virtual uint128_t fleetClusterUUID(void) const = 0;
  virtual uint8_t fleetDatacenterTag(void) const = 0;
  virtual uint128_t fleetBrainUUID(void) const = 0;
  // Every other Brain of this cluster, reachable or not.
  virtual void fleetBrainPeers(std::vector<BrainPeer>& peers) const = 0;
  // Writes the state on this Brain's own disk. `done` may run at once.
  virtual void persistFleetState(const ProdigyFleetState& state, std::function<void(bool)> done) = 0;
  // BrainTopic::replicateFleetState to one capable Brain.
  virtual void sendFleetState(uint128_t brainUUID, const String& body) = 0;
  // Machines whose Neuron is connected and runs this Brain's bundle.
  virtual void fleetMachines(std::vector<uint128_t>& machines) const = 0;
  virtual void sendFleetRouting(uint128_t machineUUID, ProdigyFleetRouting& routing) = 0;
  // The prefixes of the shared client addresses this cluster should announce,
  // and whether that is decided yet.
  virtual void fleetSharedPrefixes(bool& decided, Vector<IPPrefix>& prefixes) const { decided = false; prefixes.clear(); }
  // Something that containers are told about changed.
  virtual void fleetContainersOutdated(void) {}
  virtual void startFleetWake(int fd) = 0; // call ProdigyFleetControl::drain when it is readable
  virtual void stopFleetWake(void) = 0;
  virtual ProdigyFleetLinkRuntime::Config fleetLinkConfig(const ProdigyFleetRoster& roster, uint8_t localTag) const
  {
    ProdigyFleetLinkRuntime::Config config = {};
    const IPPrefix aggregate = roster.aggregate;
    config.localTag = localTag;
    config.address = [aggregate](uint8_t tag, ProdigyFleetLinkRuntime::Endpoint& endpoint) {
      IPAddress address = {};
      if (!prodigyFleetLinkAddress(aggregate, tag, address)) return false;
      endpoint = ProdigyFleetLinkRuntime::Endpoint::of(address, uint16_t(ReservedPorts::fleet));
      return true;
    };
    config.admits = [aggregate](const ProdigyFleetLinkRuntime::Endpoint& source) {
      const std::array<uint8_t, 16> host = source.host();
      IPAddress address = {};
      return prodigyFleetLinkAddress(aggregate, host[5], address) && std::memcmp(host.data(), address.v6, 16) == 0;
    };
    return config;
  }
};

class ProdigyFleetControl final : public ProdigyFleetLinks {
public:

  using ConfigureCompletion = std::function<void(ProdigyFleetConfigure&)>;

  // How long configureFleet waits for the other Brains before it answers.
  static constexpr int64_t confirmationWaitMs = 5'000;
  static constexpr int64_t startRetryMs = 1'000;
  // A Brain that has not confirmed the state may have missed it, or have been
  // unable to hold it before it knew its cluster.
  static constexpr int64_t resendMs = 3'000;
  static constexpr int64_t progressKeptMs = 60 * 60 * 1000;
  static constexpr uint32_t progressLimit = 1u << 20;

  explicit ProdigyFleetControl(ProdigyFleetHost& host) : host(host) {}

  ~ProdigyFleetControl()
  {
    runtime.stop();
    OPENSSL_cleanse(state.clusterPrivateKey.data(), state.clusterPrivateKey.size());
  }

  // ---- state ----

  // The state found on disk at startup.
  bool restore(const ProdigyFleetState& stored, String *failure = nullptr)
  {
    if (stored.empty()) return true;
    ProdigyFleetRoster parsed = {};
    if (!prodigyFleetStateValid(stored, host.fleetClusterUUID(), host.fleetDatacenterTag(), parsed, failure)) return false;
    take(stored, std::move(parsed));
    durableGeneration = state.configurationGeneration;
    return true;
  }

  const ProdigyFleetState& held(void) const { return state; }
  bool member(void) const { return localTag != 0; }
  // What the held state says of the fleet, on every Brain.
  const ProdigyFleetRoster& known(void) const { return roster; }
  // Whether this cluster was removed from its fleet and has not been told so
  // by Mothership yet.
  bool removed(void) const { return !roster.clusters.empty() && localTag == 0; }

  // The /64 of this cluster's slice that no application may use, or cidr 0.
  IPPrefix reservedSubnet(void) const
  {
    IPPrefix reserved = {};
    if (!member() || !prodigyFleetReservedSubnet(roster.aggregate, localTag, reserved)) reserved = {};
    return reserved;
  }

  // Where other clusters dial this one, or null outside a fleet.
  IPAddress linkAddress(void) const
  {
    IPAddress link = {};
    if (!member() || !prodigyFleetLinkAddress(roster.aggregate, localTag, link)) link = {};
    return link;
  }

  // MothershipTopic::configureFleet on the master. Repeating a request is
  // harmless. `done` runs once the state is durable here and the reachable
  // Brains have confirmed it or had time to.
  void configure(const ProdigyFleetConfigure& request, ConfigureCompletion done)
  {
    ProdigyFleetConfigure reply = {};
    auto refuse = [&](const char *reason) {
      reply.failure.assign(reason);
      reply.appliedGeneration = confirmedRosterGeneration();
      done(reply);
    };
    if (!host.fleetMaster()) return refuse("the fleet can only be configured on the master Brain");
    ProdigyFleetState next = {};
    next.configurationGeneration = state.configurationGeneration + 1;
    if (request.roster.bytes.empty())
    {
      if (state.empty() || state.roster.bytes.empty()) return await(std::move(done));
      if (request.roster.signature != std::array<uint8_t, 64> {} || !zero(request.fleetPublicKey) || !zero(request.clusterPrivateKey))
        return refuse("an empty fleet roster cannot carry keys");
      adopt(std::move(next), {});
      return await(std::move(done));
    }
    const bool inFleet = !state.roster.bytes.empty();
    next.roster = request.roster;
    next.fleetPublicKey = zero(request.fleetPublicKey) ? state.fleetPublicKey : request.fleetPublicKey;
    next.clusterPrivateKey = zero(request.clusterPrivateKey) ? state.clusterPrivateKey : request.clusterPrivateKey;
    if (zero(next.fleetPublicKey) || zero(next.clusterPrivateKey))
      return refuse("the first fleet configuration of a cluster must carry its keys");
    if (inFleet && next.fleetPublicKey != state.fleetPublicKey) return refuse("this cluster belongs to another fleet");
    ProdigyFleetRoster parsed = {};
    if (!prodigyFleetStateValid(next, host.fleetClusterUUID(), host.fleetDatacenterTag(), parsed, &reply.failure))
    {
      reply.appliedGeneration = confirmedRosterGeneration();
      done(reply);
      return;
    }
    if (!inFleet)
    {
      // A Brain that cannot hold the state would drop it when it leads.
      std::vector<ProdigyFleetHost::BrainPeer> peers;
      host.fleetBrainPeers(peers);
      for (const auto& peer : peers)
        if (peer.connected && !peer.capable) return refuse("a Brain of this cluster runs a version without fleets, update Prodigy first");
    }
    else
    {
      const bool sameRoster = next.roster.bytes.equals(state.roster.bytes);
      if (sameRoster && next.clusterPrivateKey == state.clusterPrivateKey) return await(std::move(done));
      // Another cluster passed on something newer before Mothership got here.
      if (!sameRoster && parsed.generation < roster.generation) return await(std::move(done));
      if (!sameRoster && !prodigyFleetRosterSucceeds(roster, parsed, &reply.failure))
      {
        reply.appliedGeneration = confirmedRosterGeneration();
        done(reply);
        return;
      }
    }
    adopt(std::move(next), std::move(parsed));
    await(std::move(done));
  }

  // A roster that another cluster handed on.
  void learn(const ProdigySignedFleetRoster& signedRoster)
  {
    ProdigyFleetRoster parsed = {};
    if (state.roster.bytes.empty() || !prodigyVerifyFleetRoster(signedRoster, state.fleetPublicKey, parsed) ||
        parsed.generation <= roster.generation || !prodigyFleetRosterSucceeds(roster, parsed)) return;
    ProdigyFleetState next = state;
    next.configurationGeneration += 1;
    next.roster = signedRoster;
    if (!prodigyFleetStateValid(next, host.fleetClusterUUID(), host.fleetDatacenterTag(), parsed)) return;
    adopt(std::move(next), std::move(parsed));
  }

  // Another Brain of this cluster acknowledged ProdigyFleetCapability.
  void brainReady(uint128_t brainUUID)
  {
    if (!state.empty()) sendState(brainUUID);
  }

  // BrainTopic::replicateFleetState: a whole state, or the generation(8) of
  // the one that the sender now holds durably.
  void receiveState(uint128_t brainUUID, const String& body)
  {
    if (body.size() == sizeof(uint64_t))
    {
      uint64_t generation = 0;
      std::memcpy(&generation, body.data(), sizeof(generation));
      if (generation == state.configurationGeneration) confirmed[brainUUID] = generation;
      settle();
      return;
    }
    ProdigyFleetState incoming = {};
    ProdigyFleetRoster parsed = {};
    if (!BitseryEngine::deserializeSafe(body, incoming) ||
        !prodigyFleetStateValid(incoming, host.fleetClusterUUID(), host.fleetDatacenterTag(), parsed)) return;
    if (prodigyFleetStateNewer(incoming, parsed.generation, state, roster.generation))
    {
      // The sender gets the state back as well, and answers when it is durable
      // there.
      adopt(std::move(incoming), std::move(parsed));
      owedConfirmations.push_back(brainUUID);
      settle();
    }
    else if (incoming.configurationGeneration == state.configurationGeneration && incoming.roster.bytes.equals(state.roster.bytes))
    {
      owedConfirmations.push_back(brainUUID);
      settle();
    }
    else sendState(brainUUID);
  }

  // The lowest roster generation that every Brain of this cluster is known to
  // hold.
  uint64_t confirmedRosterGeneration(void) const
  {
    if (state.roster.bytes.empty() || durableGeneration != state.configurationGeneration) return 0;
    std::vector<ProdigyFleetHost::BrainPeer> peers;
    host.fleetBrainPeers(peers);
    for (const auto& peer : peers)
      if (const auto found = confirmed.find(peer.uuid); found == confirmed.end() || found->second != state.configurationGeneration) return 0;
    return roster.generation;
  }

  // ---- links ----

  const ProdigyFleetRoster *fleetRoster(void) const override { return active ? &roster : nullptr; }
  uint8_t fleetTag(void) const override { return active ? localTag : 0; }

  bool fleetPeerConnected(uint8_t tag) const override
  {
    const auto found = links.find(tag);
    return found != links.end() && found->second.ready;
  }

  bool fleetPeersTried(void) const override
  {
    if (!active || !runtime.running()) return false;
    for (const ProdigyFleetCluster& cluster : roster.clusters)
      if (cluster.tag != localTag && !tried.test(cluster.tag)) return false;
    return true;
  }

  bool sendFleetBody(uint8_t tag, ProdigyFleetTopic topic, const String& body) override
  {
    const auto found = links.find(tag);
    return found != links.end() && found->second.ready && runtime.send(found->second.link, topic, body);
  }

  bool fleetMachineReaches(uint128_t machineUUID, uint8_t tag) const override
  {
    const auto found = machines.find(machineUUID);
    return active && tag != 0 && found != machines.end() && found->second.reaches.test(tag);
  }

  const ProdigyFleetReportedProgress *fleetProgress(uint16_t applicationID, uint32_t shardGroup, uint8_t fromTag, uint8_t toTag) const override
  {
    const auto found = progress.find({applicationID, shardGroup, fromTag, toTag});
    return found == progress.end() ? nullptr : &found->second;
  }

  void useFleetTopic(ProdigyFleetTopic topic, ProdigyFleetLinkUser *user) override
  {
    if (user == nullptr) users.erase(topic);
    else users[topic] = user;
  }

  // The runtime has events.
  void drain(void)
  {
    std::deque<ProdigyFleetLinkRuntime::Event> events = runtime.drain();
    for (ProdigyFleetLinkRuntime::Event& event : events)
    {
      // A user or a newer roster may have ended the links meanwhile.
      if (!active || !runtime.running()) return;
      handle(event);
    }
  }

  // ---- machines ----

  // A Neuron registered, or its connection was replaced: it may be a new
  // process, but its host programs keep what they were told.
  void machineReady(uint128_t machineUUID)
  {
    machines.erase(machineUUID);
    if (leading && host.fleetMaster() && routingGeneration != 0) publishRouting();
  }

  void machineGone(uint128_t machineUUID)
  {
    if (machines.erase(machineUUID) != 0) tellRouted(machineUUID);
  }

  // NeuronTopic::fleetRouting: the host programs of this machine hold it.
  void machineConfirmed(uint128_t machineUUID, uint64_t generation)
  {
    const auto found = machines.find(machineUUID);
    if (found == machines.end() || generation == 0 || generation != found->second.sent || generation == found->second.confirmed) return;
    found->second.confirmed = generation;
    found->second.reaches = routedTags;
    tellRouted(machineUUID);
  }

  bool machineCurrent(uint128_t machineUUID) const
  {
    const auto found = machines.find(machineUUID);
    return found != machines.end() && found->second.confirmed == routingGeneration;
  }

  // ---- containers ----

  // What a container whose plan has this fleet section is told. False when
  // there is nothing to say.
  bool containerNotice(const DeploymentFleet& fleet, ProdigyFleetContainerNotice& notice) const
  {
    notice = {};
    if (roster.clusters.empty() && !roster.retired(host.fleetDatacenterTag())) return false;
    notice.localTag = host.fleetDatacenterTag();
    notice.historyPercent = fleet.historyPercent;
    notice.rosterGeneration = roster.generation;
    notice.retiredTags = roster.retiredTags;
    for (const ProdigyFleetCluster& cluster : roster.clusters)
      notice.clusters.push_back({cluster.tag, cluster.state, cluster.tag == localTag || reported.test(cluster.tag),
                                 localTag != 0 && cluster.tag != localTag && fleet.replicatesWith(cluster.tag)});
    return notice.valid();
  }

  // One cousinProgress of a container of this shard group.
  void noteProgress(uint128_t containerUUID, uint16_t applicationID, uint32_t shardGroup, const ProdigyCousinProgress& told)
  {
    const uint8_t remote = told.fromTag == localTag ? told.toTag : told.toTag == localTag ? told.fromTag : 0;
    if (!active || remote == 0 || remote == localTag || roster.find(remote) == nullptr) return;
    const Stream key = {applicationID, shardGroup, told.fromTag, told.toTag};
    if (progress.size() >= progressLimit && !progress.contains(key)) return;
    ProdigyFleetReportedProgress& entry = progress[key];
    entry.progress = {applicationID, shardGroup, told.fromTag, told.toTag, told.state, told.bytesBehind, told.oldestWaitingMs};
    entry.containerUUID = containerUUID;
    entry.reportedAtMs = host.fleetNowMs();
  }

  void status(ProdigyFleetStatus& status) const
  {
    status = {};
    status.tag = localTag;
    status.rosterGeneration = roster.generation;
    if (const ProdigyFleetCluster *self = roster.find(localTag)) status.state = self->state;
    if (!active) return;
    const int64_t nowMs = host.fleetNowMs();
    for (const ProdigyFleetCluster& cluster : roster.clusters)
    {
      if (cluster.tag == localTag) continue;
      ProdigyFleetPeerStatus peer = {};
      peer.tag = cluster.tag;
      peer.lastHeardMs = -1;
      if (const auto known = links.find(cluster.tag); known != links.end())
      {
        peer.linkUp = known->second.ready;
        peer.rosterGeneration = known->second.rosterGeneration;
        if (known->second.lastUpMs >= 0) peer.lastHeardMs = known->second.ready ? 0 : nowMs - known->second.lastUpMs;
        peer.lastFailure.assign(known->second.failure);
      }
      if (peer.lastFailure.empty() && !peer.linkUp && startFailure.size() != 0) peer.lastFailure.assign(startFailure);
      for (ProdigyFleetLinkUser *user : distinctUsers()) user->fleetPeerStatus(peer);
      status.peers.push_back(peer);
    }
    for (const auto& [_, entry] : progress)
    {
      status.progress.push_back(entry.progress);
      // What waited when it was reported may still wait.
      if (uint64_t& oldestMs = status.progress.back().oldestWaitingMs; oldestMs != 0) oldestMs += uint64_t(std::max<int64_t>(nowMs - entry.reportedAtMs, 0));
    }
  }

  // ---- time ----

  // Whenever the master, the state or the shared prefixes changed, and about
  // once a second.
  void reconcile(void)
  {
    const int64_t nowMs = host.fleetNowMs();
    if (durableGeneration != state.configurationGeneration) persist();
    settle();
    if (!state.empty() && nowMs - lastSentMs >= resendMs) resendState(nowMs);
    const bool master = host.fleetMaster();
    const bool lead = master && localTag != 0;
    if (!lead && active) endLinks();
    if (master && !leading)
    {
      // Machines may hold what an earlier master told them, but only their
      // confirmation of this master's own routing counts.
      machines.clear();
      routing = {};
      routingGeneration = 0;
      progress.clear();
    }
    leading = master;
    if (lead)
    {
      if (!active) beginLinks();
      if (!runtime.running() && nowMs >= nextStartMs) startRuntime(nowMs);
    }
    if (master && !state.empty()) publishRouting();
    if (!active) return;
    for (auto entry = progress.begin(); entry != progress.end();)
      entry = nowMs - entry->second.reportedAtMs > progressKeptMs ? progress.erase(entry) : std::next(entry);
    // A link that drops and returns at once is not worth telling containers.
    std::bitset<256> now;
    for (const auto& [tag, link] : links)
      if (link.ready || (reported.test(tag) && nowMs - link.lastUpMs < 10'000)) now.set(tag);
    if (now != reported)
    {
      reported = now;
      host.fleetContainersOutdated();
    }
    for (ProdigyFleetLinkUser *user : distinctUsers()) user->fleetTick(nowMs);
  }

private:

  using Stream = std::tuple<uint16_t, uint32_t, uint8_t, uint8_t>;

  struct Link {
    uint64_t link = 0;
    bool ready = false; // the peer has said hello
    uint64_t rosterGeneration = 0;
    int64_t lastUpMs = -1;
    String failure;
  };

  struct MachineRouting {
    uint64_t sent = 0;
    uint64_t confirmed = 0;
    std::bitset<256> reaches;
  };

  struct Waiting {
    uint64_t generation = 0;
    int64_t deadlineMs = 0;
    ConfigureCompletion done;
  };

  ProdigyFleetHost& host;
  ProdigyFleetState state;
  ProdigyFleetRoster roster;
  uint8_t localTag = 0; // 0 outside a fleet, and after removal from one
  uint64_t durableGeneration = 0;
  bool persisting = false;
  bool lastPersistFailed = false;
  std::map<uint128_t, uint64_t> confirmed; // the generation each Brain holds
  std::vector<uint128_t> owedConfirmations;
  std::vector<Waiting> waiting;
  bool settling = false;
  int64_t lastSentMs = 0;

  bool active = false;  // this Brain runs the links
  bool leading = false; // it was the master when last reconciled
  ProdigyFleetLinkRuntime runtime;
  int64_t nextStartMs = 0;
  String startFailure;
  std::map<uint8_t, Link> links;
  std::bitset<256> tried;
  std::bitset<256> reported; // what containers were told about reachability
  std::map<ProdigyFleetTopic, ProdigyFleetLinkUser *> users;

  ProdigyFleetRouting built; // the part that depends on the state alone
  uint64_t builtFrom = 0;
  ProdigyFleetRouting routing;
  uint64_t routingGeneration = 0;
  std::bitset<256> routedTags;
  std::map<uint128_t, MachineRouting> machines;
  std::map<Stream, ProdigyFleetReportedProgress> progress;

  static bool zero(const std::array<uint8_t, 32>& key)
  {
    return !prodigyManagementNonZero(key.data(), uint32_t(key.size()));
  }

  std::vector<ProdigyFleetLinkUser *> distinctUsers(void) const
  {
    std::vector<ProdigyFleetLinkUser *> found;
    for (const auto& [_, user] : users)
      if (std::find(found.begin(), found.end(), user) == found.end()) found.push_back(user);
    return found;
  }

  void take(const ProdigyFleetState& next, ProdigyFleetRoster&& parsed)
  {
    state = next;
    roster = std::move(parsed);
    const ProdigyFleetCluster *self = roster.findUUID(host.fleetClusterUUID());
    localTag = self == nullptr ? 0 : self->tag;
  }

  void adopt(ProdigyFleetState&& next, ProdigyFleetRoster&& parsed)
  {
    // The containers of a cluster that leaves keep the last thing they heard.
    const bool tellContainers = !next.roster.bytes.empty();
    take(next, std::move(parsed));
    OPENSSL_cleanse(next.clusterPrivateKey.data(), next.clusterPrivateKey.size());
    confirmed.clear();
    resendState(host.fleetNowMs());
    if (active && localTag != 0) refreshLinks();
    reconcile();
    if (tellContainers) host.fleetContainersOutdated();
    for (ProdigyFleetLinkUser *user : distinctUsers()) user->fleetChanged();
  }

  void resendState(int64_t nowMs)
  {
    lastSentMs = nowMs;
    std::vector<ProdigyFleetHost::BrainPeer> peers;
    host.fleetBrainPeers(peers);
    for (const auto& peer : peers)
      if (const auto found = confirmed.find(peer.uuid);
          peer.capable && (found == confirmed.end() || found->second != state.configurationGeneration)) sendState(peer.uuid);
  }

  void sendState(uint128_t brainUUID)
  {
    String body = {};
    BitseryEngine::serialize(body, state);
    host.sendFleetState(brainUUID, body);
    OPENSSL_cleanse(body.data(), body.size());
  }

  void persist(void)
  {
    if (persisting) return;
    persisting = true;
    const uint64_t generation = state.configurationGeneration;
    host.persistFleetState(state, [this, generation](bool durable) {
      persisting = false;
      lastPersistFailed = !durable;
      if (durable) durableGeneration = std::max(durableGeneration, generation);
      if (durable && durableGeneration != state.configurationGeneration) persist();
      settle();
    });
  }

  void await(ConfigureCompletion done)
  {
    waiting.push_back({state.configurationGeneration, host.fleetNowMs() + confirmationWaitMs, std::move(done)});
    settle();
  }

  // Answers what can be answered now.
  void settle(void)
  {
    if (settling) return;
    settling = true;
    const bool durable = durableGeneration == state.configurationGeneration;
    if (durable)
    {
      for (uint128_t brainUUID : owedConfirmations)
      {
        String body = {};
        body.append(reinterpret_cast<const uint8_t *>(&state.configurationGeneration), sizeof(uint64_t));
        host.sendFleetState(brainUUID, body);
      }
      owedConfirmations.clear();
    }
    const int64_t nowMs = host.fleetNowMs();
    std::vector<Waiting> ready;
    for (size_t index = 0; index < waiting.size();)
    {
      const bool everywhere = durable && everyReachableBrainConfirmed();
      if (!everywhere && nowMs < waiting[index].deadlineMs && host.fleetMaster()) { ++index; continue; }
      ready.push_back(std::move(waiting[index]));
      waiting.erase(waiting.begin() + index);
    }
    settling = false;
    for (Waiting& entry : ready)
    {
      ProdigyFleetConfigure reply = {};
      reply.success = durable && host.fleetMaster();
      reply.appliedGeneration = confirmedRosterGeneration();
      if (!reply.success)
        reply.failure.assign(!host.fleetMaster() ? "this Brain is no longer the master, repeat the request" :
                             lastPersistFailed ? "the fleet configuration could not be stored" : "the fleet configuration is still being stored, repeat the request");
      entry.done(reply);
    }
  }

  bool everyReachableBrainConfirmed(void) const
  {
    std::vector<ProdigyFleetHost::BrainPeer> peers;
    host.fleetBrainPeers(peers);
    for (const auto& peer : peers)
      if (const auto found = confirmed.find(peer.uuid);
          peer.capable && (found == confirmed.end() || found->second != state.configurationGeneration)) return false;
    return true;
  }

  // ---- links ----

  void beginLinks(void)
  {
    active = true;
    nextStartMs = 0;
    startFailure.clear();
    tried.reset();
    reported.reset();
    for (ProdigyFleetLinkUser *user : distinctUsers()) user->fleetChanged();
  }

  void startRuntime(int64_t nowMs)
  {
    if (runtime.start(host.fleetLinkConfig(roster, localTag), &startFailure))
    {
      startFailure.clear();
      refreshLinks();
      host.startFleetWake(runtime.eventFD());
      return;
    }
    nextStartMs = nowMs + startRetryMs;
    basics_log("fleet link start failed reason=%s\n", startFailure.c_str());
  }

  void endLinks(void)
  {
    host.stopFleetWake();
    runtime.stop();
    active = false;
    std::map<uint8_t, Link> ended;
    ended.swap(links);
    progress.clear();
    for (const auto& [tag, link] : ended)
      if (link.ready)
        for (ProdigyFleetLinkUser *user : distinctUsers()) user->fleetPeerDown(tag);
    for (ProdigyFleetLinkUser *user : distinctUsers()) user->fleetChanged();
  }

  // Tells the runtime who the peers are, and connected peers that they are
  // behind.
  void refreshLinks(void)
  {
    std::vector<ProdigyFleetLinkRuntime::Peer> peers;
    for (const ProdigyFleetCluster& cluster : roster.clusters)
    {
      if (cluster.tag == localTag) continue;
      ProdigyFleetLinkRuntime::Peer peer = {.tag = cluster.tag};
      if (prodigyFleetLinkBind(roster, localTag, cluster.tag, state.clusterPrivateKey, peer.binding)) peers.push_back(peer);
    }
    for (auto& [tag, link] : links)
      if (link.ready && link.rosterGeneration < roster.generation) offerRoster(link);
    runtime.setPeers(peers, roster.generation, state.roster);
    for (auto& peer : peers) OPENSSL_cleanse(peer.binding.pairSecret.data(), peer.binding.pairSecret.size());
  }

  void offerRoster(Link& link)
  {
    String body = {};
    BitseryEngine::serialize(body, state.roster);
    // The peer accepts it by the same rules, so it holds it from here on.
    if (runtime.send(link.link, ProdigyFleetTopic::roster, body)) link.rosterGeneration = roster.generation;
  }

  void handle(ProdigyFleetLinkRuntime::Event& event)
  {
    using Kind = ProdigyFleetLinkRuntime::Event::Kind;
    switch (event.kind)
    {
      case Kind::tried:
        tried.set(event.tag);
        return;
      case Kind::failed:
        links[event.tag].failure.assign(event.reason);
        return;
      case Kind::roster:
      {
        ProdigySignedFleetRoster offered = {};
        if (BitseryEngine::deserializeSafe(event.body, offered)) learn(offered);
        return;
      }
      case Kind::up:
      {
        Link& link = links[event.tag];
        link.link = event.link;
        link.ready = false;
        ProdigyFleetHello hello = {};
        hello.tag = localTag;
        hello.clusterUUID = host.fleetClusterUUID();
        hello.rosterGeneration = roster.generation;
        hello.binaryVersion = ProdigyBinaryVersion;
        hello.masterUUID = host.fleetBrainUUID();
        String body = {};
        BitseryEngine::serialize(body, hello);
        (void)runtime.send(event.link, ProdigyFleetTopic::hello, body);
        return;
      }
      case Kind::down:
      {
        const auto found = links.find(event.tag);
        if (found == links.end() || found->second.link != event.link) return;
        const bool wasReady = found->second.ready;
        found->second.link = 0;
        found->second.ready = false;
        found->second.failure.assign(event.reason);
        if (wasReady)
        {
          found->second.lastUpMs = host.fleetNowMs();
          basics_log("fleet link down tag=%u reason=%s\n", unsigned(event.tag), event.reason);
          for (ProdigyFleetLinkUser *user : distinctUsers()) user->fleetPeerDown(event.tag);
        }
        return;
      }
      case Kind::message: break;
    }
    const auto found = links.find(event.tag);
    if (found == links.end() || found->second.link != event.link) return;
    Link& link = found->second;
    if (event.topic == ProdigyFleetTopic::hello)
    {
      ProdigyFleetHello hello = {};
      const ProdigyFleetCluster *peer = roster.find(event.tag);
      if (link.ready || !BitseryEngine::deserializeSafe(event.body, hello) || peer == nullptr || hello.tag != event.tag ||
          hello.clusterUUID != peer->clusterUUID || hello.binaryVersion < ProdigyFleetMinimumVersion)
      {
        runtime.close(event.link, "the peer's hello does not match the roster");
        return;
      }
      link.ready = true;
      link.rosterGeneration = hello.rosterGeneration;
      link.lastUpMs = host.fleetNowMs();
      link.failure.clear();
      if (hello.rosterGeneration < roster.generation) offerRoster(link);
      basics_log("fleet link up tag=%u rosterGeneration=%llu\n", unsigned(event.tag), (unsigned long long)hello.rosterGeneration);
      const uint64_t current = event.link;
      for (ProdigyFleetLinkUser *user : distinctUsers())
      {
        const auto still = links.find(event.tag);
        if (still == links.end() || still->second.link != current || !still->second.ready) return;
        user->fleetPeerUp(event.tag);
      }
      return;
    }
    if (!link.ready)
    {
      runtime.close(event.link, "the peer spoke before its hello");
      return;
    }
    if (event.topic == ProdigyFleetTopic::roster)
    {
      ProdigySignedFleetRoster offered = {};
      ProdigyFleetRoster parsed = {};
      if (!BitseryEngine::deserializeSafe(event.body, offered) || !prodigyVerifyFleetRoster(offered, state.fleetPublicKey, parsed))
      {
        runtime.close(event.link, "the peer sent a roster that Mothership did not sign");
        return;
      }
      link.rosterGeneration = std::max(link.rosterGeneration, parsed.generation);
      learn(offered);
      return;
    }
    const auto user = users.find(event.topic);
    if (user != users.end() && !user->second->fleetMessage(event.tag, event.topic, event.body))
      runtime.close(event.link, "the peer broke the protocol");
  }

  // ---- machines ----

  void publishRouting(void)
  {
    ProdigyFleetRouting next = {};
    if (localTag != 0)
    {
      if (builtFrom != state.configurationGeneration)
      {
        if (!prodigyBuildFleetRouting(roster, localTag, state.clusterPrivateKey, built)) return;
        builtFrom = state.configurationGeneration;
      }
      next = built;
      host.fleetSharedPrefixes(next.sharedDecided, next.sharedPrefixes);
    }
    else next.sharedDecided = true; // left: announce nothing shared
    String before = {}, after = {};
    BitseryEngine::serialize(before, routing);
    BitseryEngine::serialize(after, next);
    if (routingGeneration == 0 || !before.equals(after))
    {
      // A route whose keys or packet size changed is not reached until the
      // machine confirms the new one. The others still are.
      std::bitset<256> kept, now;
      for (const ProdigyFleetRoute& route : next.routes)
      {
        now.set(route.tag);
        for (const ProdigyFleetRoute& old : routing.routes)
          if (old.tag == route.tag && old.innerMTU <= route.innerMTU && old.sendSecret == route.sendSecret && old.receiveSecret == route.receiveSecret)
            kept.set(route.tag);
      }
      routing = next;
      routedTags = now;
      // Later masters must go above this one's, and machines never compare
      // two clusters' numbers.
      routingGeneration = std::max(routingGeneration + 1, uint64_t(std::max<int64_t>(host.fleetWallMs(), 1)));
      for (auto& [_, machine] : machines) machine.reaches &= kept;
    }
    OPENSSL_cleanse(before.data(), before.size());
    OPENSSL_cleanse(after.data(), after.size());
    std::vector<uint128_t> present;
    host.fleetMachines(present);
    for (auto machine = machines.begin(); machine != machines.end();)
    {
      if (std::find(present.begin(), present.end(), machine->first) != present.end()) { ++machine; continue; }
      const uint128_t gone = machine->first;
      machine = machines.erase(machine);
      tellRouted(gone);
    }
    for (uint128_t machineUUID : present)
      if (const auto known = machines.find(machineUUID); known == machines.end() || known->second.sent != routingGeneration) sendRouting(machineUUID);
  }

  void sendRouting(uint128_t machineUUID)
  {
    ProdigyFleetRouting own = routing;
    own.generation = routingGeneration;
    if (machineUUID == host.fleetBrainUUID()) own.link = linkAddress();
    machines[machineUUID].sent = routingGeneration;
    host.sendFleetRouting(machineUUID, own);
  }

  void tellRouted(uint128_t machineUUID)
  {
    for (ProdigyFleetLinkUser *user : distinctUsers()) user->fleetMachineRouted(machineUUID);
  }
};
