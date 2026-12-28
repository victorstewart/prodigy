#pragma once

#include <cstdio>

#include <networking/bgp.h>
#include <prodigy/fleet.client.h>
#include <prodigy/iaas/iaas.h>
#include <prodigy/netdev.detect.h>
#include <prodigy/types.h>

class NeuronBGPHub final : public BGPHub {
public:
  void hasShutdownBGP(void) override {}
};

static inline bool neuronBGPMachinePrefixAllowed(const IPPrefix& prefix)
{
  return prefix.network.is6 && prefix.cidr == 120 &&
      (prefix.network.v6[0] & 0xfeu) == 0xfcu;
}

static inline bool neuronBGPPublicPrefixAllowed(const IPPrefix& prefix)
{
  if (prefix.network.is6) return (prefix.network.v6[0] & 0xe0u) == 0x20u;
  return prodigyIPv4IsGlobalUnicast(prefix.network.v4);
}

static inline bool neuronBGPPeerMayReceivePrefix(NeuronBGPPeerScope scope, const IPPrefix& prefix)
{
  if (scope == NeuronBGPPeerScope::upstreamPublic) return neuronBGPPublicPrefixAllowed(prefix);
  return scope == NeuronBGPPeerScope::internalMachine && neuronBGPMachinePrefixAllowed(prefix);
}

static inline bool neuronBGPHasInternalPeers(const NeuronBGPConfig& config)
{
  for (const NeuronBGPPeerConfig& peer : config.peers)
  {
    if (peer.scope == NeuronBGPPeerScope::internalMachine) return true;
  }
  return false;
}

// How a provider refresh changes a running BGP runtime. Peer indexes refer to
// the current and next configurations' peer lists.
class NeuronBGPReconfigurePlan {
public:

  bool apply = false;
  Vector<uint32_t> removeCurrentPeers;
  Vector<uint32_t> addNextPeers;
  bool reannounce = false;
};

// A peer session depends on every field of its configuration (ASN, source,
// MD5 key, hop limit, scope) and on our BGP identifier, so any change to them
// replaces the session. A refresh that reports BGP disabled after sessions
// exist is treated as transient provider state (for example public IPv6 not
// yet visible) and leaves the running sessions alone.
static inline NeuronBGPReconfigurePlan neuronBGPPlanReconfigure(const NeuronBGPConfig& current,
                                                                bool configured,
                                                                const NeuronBGPConfig& next)
{
  NeuronBGPReconfigurePlan plan;
  if (!next.enabled) return plan;
  if (configured && current == next) return plan;

  plan.apply = true;
  plan.reannounce = true;
  const bool replaceAll = !configured || current.ourBGPID != next.ourBGPID;
  auto contains = [](const Vector<NeuronBGPPeerConfig>& peers, const NeuronBGPPeerConfig& peer) -> bool {
    for (const NeuronBGPPeerConfig& candidate : peers) if (candidate == peer) return true;
    return false;
  };

  if (configured)
  {
    for (uint32_t index = 0; index < current.peers.size(); ++index)
    {
      const NeuronBGPPeerConfig& peer = current.peers[index];
      if (!neuronBGPPeerScopeValid(peer.scope)) continue;
      if (replaceAll || !contains(next.peers, peer)) plan.removeCurrentPeers.push_back(index);
    }
  }

  for (uint32_t index = 0; index < next.peers.size(); ++index)
  {
    const NeuronBGPPeerConfig& peer = next.peers[index];
    if (!neuronBGPPeerScopeValid(peer.scope)) continue;
    if (replaceAll || !contains(current.peers, peer)) plan.addNextPeers.push_back(index);
  }
  return plan;
}

// A hop limit applies with or without an MD5 key; an empty key sets none.
template <typename Hub>
static inline void neuronBGPAddPeer(Hub& hub, const NeuronBGPPeerConfig& peer)
{
  if (peer.hopLimit > 0) hub.addPeer(peer.peerASN, peer.peerAddress, peer.sourceAddress, peer.md5Password, peer.hopLimit);
  else if (peer.md5Password.size() > 0) hub.addPeer(peer.peerASN, peer.peerAddress, peer.sourceAddress, peer.md5Password);
  else hub.addPeer(peer.peerASN, peer.peerAddress, peer.sourceAddress);
}

class NeuronBGPRuntime {
private:
  NeuronBGPHub upstreamHub;
  NeuronBGPHub internalHub;
  NeuronBGPConfig config;
  bool configured = false;
  IPAddress internalNextHop4;
  IPAddress internalNextHop6;
  Vector<IPPrefix> machinePrefixes;
  Vector<IPPrefix> publicPrefixes;
  Vector<IPPrefix> ordinaryPublicPrefixes;
  // Registered inter-cluster slices are never exported by an ordinary router;
  // they are tracked only so an identical ordinary registration stays withheld.
  Vector<IPPrefix> interClusterPublicPrefixes;
  Vector<IPPrefix> ordinaryForwardingPrefixes;

  // A cluster in a fleet (setFleetRouting). Outside one, all of it stays empty.
  bool inFleet = false;
  bool fleetGatewayForwarding = false;
  IPPrefix fleetSlice = {};
  // What the master last decided to announce of the fleet's shared prefixes.
  Vector<IPPrefix> fleetSharedAllowed;
  // Every registered shared prefix. Kept over a new master's reset, so that a
  // held one is still known to be shared.
  Vector<IPPrefix> fleetSharedKnown;
  bool fleetSharedPaused = false;
  // Announced before a new master's reset and not yet restored by it.
  Vector<IPPrefix> heldPublicPrefixes;

#if defined(PRODIGY_R142_PUBLIC_BGP_EXPORT_DIAGNOSTICS) && PRODIGY_R142_PUBLIC_BGP_EXPORT_DIAGNOSTICS
  bool publicExportDiagnosticPublished = false;
  uint64_t publicExportDiagnosticFingerprint = 0;

  static void publicExportDiagnosticMix(uint64_t& fingerprint, uint8_t value)
  {
    fingerprint ^= value;
    fingerprint *= 1099511628211ull;
  }

  static void publicExportDiagnosticMixPrefix(uint64_t& fingerprint, const IPPrefix& prefix)
  {
    publicExportDiagnosticMix(fingerprint, prefix.network.is6 ? 1 : 0);
    publicExportDiagnosticMix(fingerprint, prefix.cidr);
    const uint8_t bytes = prefix.network.is6 ? 16 : 4;
    for (uint8_t index = 0; index < bytes; ++index)
      publicExportDiagnosticMix(fingerprint, prefix.network.v6[index]);
  }

  static void publicExportDiagnosticPrintPrefix(const char *label, const IPPrefix& prefix)
  {
    std::fprintf(stderr, "r142 public-bgp %s=%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x/%u\n",
               label,
               unsigned(prefix.network.v6[0]), unsigned(prefix.network.v6[1]),
               unsigned(prefix.network.v6[2]), unsigned(prefix.network.v6[3]),
               unsigned(prefix.network.v6[4]), unsigned(prefix.network.v6[5]),
               unsigned(prefix.network.v6[6]), unsigned(prefix.network.v6[7]),
               unsigned(prefix.network.v6[8]), unsigned(prefix.network.v6[9]),
               unsigned(prefix.network.v6[10]), unsigned(prefix.network.v6[11]),
               unsigned(prefix.network.v6[12]), unsigned(prefix.network.v6[13]),
               unsigned(prefix.network.v6[14]), unsigned(prefix.network.v6[15]),
               unsigned(prefix.cidr));
  }

  void reportPublicExportDecision()
  {
    uint64_t fingerprint = 1469598103934665603ull;
    publicExportDiagnosticMix(fingerprint, configured ? 1 : 0);
    publicExportDiagnosticMix(fingerprint, config.enabled ? 1 : 0);
    for (uint8_t octet : config.nextHop6.v6) publicExportDiagnosticMix(fingerprint, octet);
    for (const IPPrefix& prefix : publicPrefixes)
      publicExportDiagnosticMixPrefix(fingerprint, prefix);
    if (publicExportDiagnosticPublished && publicExportDiagnosticFingerprint == fingerprint) return;
    publicExportDiagnosticPublished = true;
    publicExportDiagnosticFingerprint = fingerprint;

    IPPrefix nextHop = {};
    nextHop.network = config.nextHop6;
    nextHop.cidr = config.nextHop6.is6 ? 128 : 0;
    std::fprintf(stderr, "r142 public-bgp decision configured=%d enabled=%d ordinaryForwarding=%u selectedPrefixes=%u upstreamPeerRouteQueue=not-exposed\n",
               int(configured), int(config.enabled), unsigned(ordinaryForwardingPrefixes.size()),
               unsigned(publicPrefixes.size()));
    publicExportDiagnosticPrintPrefix("nextHop6", nextHop);
    for (const IPPrefix& prefix : publicPrefixes)
      publicExportDiagnosticPrintPrefix("selectedExport", prefix);
    std::fflush(stderr);
  }
#else
  void reportPublicExportDecision() {}
#endif

  static bool prefixPresent(const Vector<IPPrefix>& haystack, const IPPrefix& needle)
  {
    for (const IPPrefix& candidate : haystack) if (candidate.equals(needle)) return true;
    return false;
  }

  static void announce(NeuronBGPHub& hub, const IPPrefix& prefix, const IPAddress& nextHop, uint32_t community)
  {
    if (nextHop.isNull()) return;
    if (community > 0) hub.announceWithCommunity(prefix, nextHop, community);
    else hub.announceLocalPrefix(prefix, nextHop);
  }

  void announceMachinePrefixIfPossible(const IPPrefix& prefix)
  {
    if (!configured || !neuronBGPMachinePrefixAllowed(prefix)) return;
    announce(internalHub, prefix, prefix.network.is6 ? internalNextHop6 : internalNextHop4, 0);
  }

  void announcePublicPrefixIfPossible(const IPPrefix& prefix)
  {
    if (!configured || !neuronBGPPublicPrefixAllowed(prefix)) return;
    announce(upstreamHub, prefix, prefix.network.is6 ? config.nextHop6 : config.nextHop4, config.community);
  }

  void reconcileMachinePrefixes(const Vector<IPPrefix>& desired)
  {
    const Vector<IPPrefix> previous = machinePrefixes;
    for (const IPPrefix& prefix : previous) if (!prefixPresent(desired, prefix)) internalHub.withdrawPrefix(prefix);
    machinePrefixes = desired;
    for (const IPPrefix& prefix : machinePrefixes) if (!prefixPresent(previous, prefix)) announceMachinePrefixIfPossible(prefix);
  }

  void reconcilePublicPrefixes(const Vector<IPPrefix>& desired)
  {
    const Vector<IPPrefix> previous = publicPrefixes;
    for (const IPPrefix& prefix : previous) if (!prefixPresent(desired, prefix)) upstreamHub.withdrawPrefix(prefix);
    publicPrefixes = desired;
    for (const IPPrefix& prefix : publicPrefixes) if (!prefixPresent(previous, prefix)) announcePublicPrefixIfPossible(prefix);
  }

  // A shared prefix leaves this machine only while its master says so.
  bool fleetSharedWithheld(const IPPrefix& prefix) const
  {
    return prefixPresent(fleetSharedKnown, prefix) &&
           (!inFleet || fleetSharedPaused || !prefixPresent(fleetSharedAllowed, prefix));
  }

  void reconcileAdvertisedPublicPrefixes()
  {
    Vector<IPPrefix> desired;
    for (const IPPrefix& prefix : ordinaryPublicPrefixes)
      if (prefixPresent(ordinaryForwardingPrefixes, prefix) && !prefixPresent(interClusterPublicPrefixes, prefix) &&
          !fleetSharedWithheld(prefix))
        desired.push_back(prefix);
    Vector<IPPrefix> held;
    for (const IPPrefix& prefix : heldPublicPrefixes)
    {
      if (prefixPresent(desired, prefix) || fleetSharedWithheld(prefix)) continue;
      held.push_back(prefix);
      desired.push_back(prefix);
    }
    heldPublicPrefixes = std::move(held);
    if (inFleet && fleetGatewayForwarding && !prefixPresent(desired, fleetSlice)) desired.push_back(fleetSlice);
    reconcilePublicPrefixes(desired);
    reportPublicExportDecision();
  }

public:
  void setOrdinaryPublicForwardingPrefixes(const Vector<IPPrefix>& prefixes)
  {
    if (std::equal(prefixes.begin(), prefixes.end(), ordinaryForwardingPrefixes.begin(), ordinaryForwardingPrefixes.end(),
                   [](const IPPrefix& a, const IPPrefix& b) { return a.equals(b); })) return;
    ordinaryForwardingPrefixes = prefixes;
    reconcileAdvertisedPublicPrefixes();
  }

  bool selectsPublicPrefix(const IPPrefix& prefix) const
  {
    return prefixPresent(publicPrefixes, prefix);
  }

  // Applies the first enabled configuration and every later provider refresh
  // that changes it: replaced peers are withdrawn and reconnected, and all
  // owned prefixes are re-announced with the current next hops and community.
  void configure(const NeuronBGPConfig& newConfig)
  {
    const NeuronBGPReconfigurePlan plan = neuronBGPPlanReconfigure(config, configured, newConfig);
    if (!plan.apply)
    {
      if (!configured) config = newConfig;
      return;
    }

    for (uint32_t index : plan.removeCurrentPeers)
    {
      const NeuronBGPPeerConfig& peer = config.peers[index];
      (peer.scope == NeuronBGPPeerScope::upstreamPublic ? upstreamHub : internalHub).withdrawPeer(peer.peerAddress);
    }

    config = newConfig;
    configured = true;
    upstreamHub.ourBGPID = config.ourBGPID;
    internalHub.ourBGPID = config.ourBGPID;
    for (uint32_t index : plan.addNextPeers)
    {
      const NeuronBGPPeerConfig& peer = config.peers[index];
      neuronBGPAddPeer(peer.scope == NeuronBGPPeerScope::upstreamPublic ? upstreamHub : internalHub, peer);
    }

    internalNextHop4 = {};
    internalNextHop6 = {};
    for (const NeuronBGPPeerConfig& peer : config.peers)
    {
      if (peer.scope != NeuronBGPPeerScope::internalMachine) continue;
      IPAddress& nextHop = peer.sourceAddress.is6 ? internalNextHop6 : internalNextHop4;
      // A BGPHub has one NEXT_HOP per address family. Do not guess an origin
      // address when an internal configuration is ambiguous.
      if (nextHop.isNull()) nextHop = peer.sourceAddress;
    }

    if (!plan.reannounce) return;
    // Retained sessions receive an implicit replacement; new sessions receive
    // these routes once established. A prefix whose family lost its next hop
    // is withdrawn rather than left advertised through the old one.
    for (const IPPrefix& prefix : machinePrefixes)
    {
      if ((prefix.network.is6 ? internalNextHop6 : internalNextHop4).isNull()) internalHub.withdrawPrefix(prefix);
      else announceMachinePrefixIfPossible(prefix);
    }
    for (const IPPrefix& prefix : publicPrefixes)
    {
      if ((prefix.network.is6 ? config.nextHop6 : config.nextHop4).isNull()) upstreamHub.withdrawPrefix(prefix);
      else announcePublicPrefixIfPossible(prefix);
    }
  }

  // A new master starts from nothing and sends the prefixes again. In a fleet,
  // what this machine announced stays announced until then or until
  // releaseHeldPublicPrefixes: a withdrawal of a few milliseconds would move
  // every client of the shared addresses to another cluster and back.
  void resetPublicRoutablePrefixes(void)
  {
    ordinaryForwardingPrefixes.clear();
    interClusterPublicPrefixes.clear();
    ordinaryPublicPrefixes.clear();
    if (inFleet)
    {
      heldPublicPrefixes.clear();
      for (const IPPrefix& prefix : publicPrefixes)
        if (!prefix.equals(fleetSlice)) heldPublicPrefixes.push_back(prefix);
    }
    reconcileAdvertisedPublicPrefixes();
  }

  bool holdsPublicPrefixes(void) const
  {
    return heldPublicPrefixes.empty() == false;
  }

  void releaseHeldPublicPrefixes(void)
  {
    if (heldPublicPrefixes.empty()) return;
    heldPublicPrefixes.clear();
    reconcileAdvertisedPublicPrefixes();
  }

  // The master's fleet state. `gatewayForwarding`: this machine unwraps what
  // other clusters send to the cluster's slice. A routing without a tag means
  // the cluster is in no fleet.
  void setFleetRouting(const ProdigyFleetRouting& routing, bool gatewayForwarding)
  {
    inFleet = routing.tag != 0 && routing.gateway.is6;
    fleetGatewayForwarding = inFleet && gatewayForwarding;
    fleetSlice = {};
    if (inFleet)
    {
      fleetSlice.network = routing.gateway;
      fleetSlice.cidr = 48;
      fleetSlice = fleetSlice.canonicalized();
      if (routing.sharedDecided) fleetSharedAllowed = routing.sharedPrefixes;
    }
    else
    {
      fleetSharedAllowed.clear();
      heldPublicPrefixes.clear();
    }
    reconcileAdvertisedPublicPrefixes();
  }

  bool belongsToFleet(void) const
  {
    return inFleet;
  }

  // Before a planned restart of this machine or its Prodigy: its routes go
  // elsewhere first, while it still forwards. The cluster's own slice stays,
  // since no other cluster can take its packets.
  void pauseFleetShared(bool paused)
  {
    if (fleetSharedPaused == paused) return;
    fleetSharedPaused = paused;
    reconcileAdvertisedPublicPrefixes();
  }

  bool announcesFleetShared(void) const
  {
    for (const IPPrefix& prefix : publicPrefixes) if (prefixPresent(fleetSharedKnown, prefix)) return true;
    return false;
  }

  // What an upstream router has been told, by an open session of the family.
  void fleetAnnouncing(ProdigyFleetAnnouncing& announcing) const
  {
    fleetAnnouncing(announcing, upstreamHub.hasEstablishedPeer(false), upstreamHub.hasEstablishedPeer(true));
  }

  void fleetAnnouncing(ProdigyFleetAnnouncing& announcing, bool session4, bool session6) const
  {
    announcing = {};
    if (!inFleet || !configured) return;
    for (const IPPrefix& prefix : publicPrefixes)
    {
      const bool is6 = prefix.network.is6;
      if ((is6 ? config.nextHop6 : config.nextHop4).isNull() || !(is6 ? session6 : session4)) continue;
      if (prefix.equals(fleetSlice)) announcing.slice = true;
      else if (prefixPresent(fleetSharedKnown, prefix)) announcing.sharedPrefixes.push_back(prefix);
    }
  }

  void setMachinePrefixes(const Vector<IPPrefix>& requested)
  {
    Vector<IPPrefix> desired;
    for (const IPPrefix& prefix : requested)
    {
      if (neuronBGPMachinePrefixAllowed(prefix) && !prefixPresent(desired, prefix)) desired.push_back(prefix);
    }
    reconcileMachinePrefixes(desired);
  }

  void setPublicRoutableSubnets(const Vector<DistributableExternalSubnet>& subnets)
  {
    Vector<IPPrefix> desired;
    Vector<IPPrefix> interCluster;
    Vector<IPPrefix> fleetShared;
    for (const DistributableExternalSubnet& subnet : subnets)
    {
      if (subnet.kind != RoutablePrefixKind::BGP || subnet.routing != ExternalSubnetRouting::switchboardBGP ||
          subnet.ingressScope != RoutableIngressScope::switchboardFleet || subnet.machineUUID ||
          !neuronBGPPublicPrefixAllowed(subnet.subnet) || !subnet.subnet.equals(subnet.subnet.canonicalized())) continue;
      if (subnet.usage == ExternalSubnetUsage::interCluster)
      {
        if (interClusterRoutableSubnetValid(subnet) && !prefixPresent(interCluster, subnet.subnet))
          interCluster.push_back(subnet.subnet);
      }
      else if (subnet.usage != ExternalSubnetUsage::fleetOwn && externalSubnetUsageIsValid(subnet.usage) && !prefixPresent(desired, subnet.subnet))
      {
        desired.push_back(subnet.subnet);
        if (subnet.usage == ExternalSubnetUsage::fleetShared) fleetShared.push_back(subnet.subnet);
      }
    }
    fleetSharedKnown = std::move(fleetShared);
    // Nothing is held against the registry of the new master.
    Vector<IPPrefix> held;
    for (const IPPrefix& prefix : heldPublicPrefixes) if (prefixPresent(desired, prefix)) held.push_back(prefix);
    heldPublicPrefixes = std::move(held);
    ordinaryPublicPrefixes = std::move(desired);
    interClusterPublicPrefixes = std::move(interCluster);
    reconcileAdvertisedPublicPrefixes();
  }
};
