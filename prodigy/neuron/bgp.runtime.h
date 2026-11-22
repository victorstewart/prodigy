#pragma once

#include <cstdio>

#include <networking/bgp.h>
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
  Vector<IPPrefix> interClusterPublicPrefixes;
  Vector<IPPrefix> ordinaryForwardingPrefixes;
  Vector<IPPrefix> interClusterForwardingPrefixes;
  Vector<IPPrefix> assignedGatewayEndpoints;
  Vector<IPPrefix> announcedGatewayEndpoints;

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
    for (const IPPrefix& prefix : interClusterPublicPrefixes)
    {
      publicExportDiagnosticMixPrefix(fingerprint, prefix);
      publicExportDiagnosticMix(fingerprint, prefixPresent(interClusterForwardingPrefixes, prefix) ? 1 : 0);
      publicExportDiagnosticMix(fingerprint, prefixPresent(publicPrefixes, prefix) ? 1 : 0);
      for (const IPPrefix& endpoint : assignedGatewayEndpoints)
        if (prefix.containsAddress(endpoint.network)) publicExportDiagnosticMixPrefix(fingerprint, endpoint);
    }
    for (const IPPrefix& prefix : announcedGatewayEndpoints)
      publicExportDiagnosticMixPrefix(fingerprint, prefix);
    if (publicExportDiagnosticPublished && publicExportDiagnosticFingerprint == fingerprint) return;
    publicExportDiagnosticPublished = true;
    publicExportDiagnosticFingerprint = fingerprint;

    IPPrefix nextHop = {};
    nextHop.network = config.nextHop6;
    nextHop.cidr = config.nextHop6.is6 ? 128 : 0;
    std::fprintf(stderr, "r142 public-bgp decision configured=%d enabled=%d registeredInterClusterSlices=%u forwardingSlices=%u assignedEndpoints=%u selectedPrefixes=%u announcedEndpoints=%u upstreamPeerRouteQueue=not-exposed\n",
               int(configured), int(config.enabled), unsigned(interClusterPublicPrefixes.size()),
               unsigned(interClusterForwardingPrefixes.size()), unsigned(assignedGatewayEndpoints.size()),
               unsigned(publicPrefixes.size()), unsigned(announcedGatewayEndpoints.size()));
    publicExportDiagnosticPrintPrefix("nextHop6", nextHop);
    for (const IPPrefix& slice : interClusterPublicPrefixes)
    {
      uint32_t endpointsWithinSlice = 0;
      for (const IPPrefix& endpoint : assignedGatewayEndpoints)
        if (slice.containsAddress(endpoint.network)) ++endpointsWithinSlice;
      const bool forwarding = prefixPresent(interClusterForwardingPrefixes, slice);
      const bool selected = prefixPresent(publicPrefixes, slice);
      publicExportDiagnosticPrintPrefix("registeredSlice", slice);
      std::fprintf(stderr, "r142 public-bgp slice forwarding=%d assignedEndpointCount=%u selectedExport=%d\n",
                 int(forwarding), unsigned(endpointsWithinSlice), int(selected));
      for (const IPPrefix& endpoint : assignedGatewayEndpoints)
        if (slice.containsAddress(endpoint.network)) publicExportDiagnosticPrintPrefix("assignedEndpoint", endpoint);
    }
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

  static void addPeer(NeuronBGPHub& hub, const NeuronBGPPeerConfig& peer)
  {
    if (peer.md5Password.size() > 0)
    {
      if (peer.hopLimit > 0) hub.addPeer(peer.peerASN, peer.peerAddress, peer.sourceAddress, peer.md5Password, peer.hopLimit);
      else hub.addPeer(peer.peerASN, peer.peerAddress, peer.sourceAddress, peer.md5Password);
    }
    else hub.addPeer(peer.peerASN, peer.peerAddress, peer.sourceAddress);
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

  void reconcileAdvertisedPublicPrefixes()
  {
    Vector<IPPrefix> desired;
    for (const IPPrefix& prefix : ordinaryPublicPrefixes)
      if (prefixPresent(ordinaryForwardingPrefixes, prefix) && !prefixPresent(interClusterPublicPrefixes, prefix))
        desired.push_back(prefix);
    for (const IPPrefix& prefix : interClusterPublicPrefixes)
      if (prefixPresent(interClusterForwardingPrefixes, prefix) &&
          std::any_of(assignedGatewayEndpoints.begin(), assignedGatewayEndpoints.end(),
                      [&](const auto& local) { return prefix.containsAddress(local.network); }))
        desired.push_back(prefix);
    reconcilePublicPrefixes(desired);
    reportPublicExportDecision();
  }

  void reconcileGatewayEndpoints()
  {
    Vector<IPPrefix> desired;
    if (configured && config.nextHop6.is6 && !config.nextHop6.isNull())
      for (const auto& endpoint : assignedGatewayEndpoints)
        if (std::any_of(interClusterPublicPrefixes.begin(), interClusterPublicPrefixes.end(), [&](const auto& slice) {
              return prefixPresent(publicPrefixes, slice) && slice.containsAddress(endpoint.network);
            })) desired.push_back(endpoint);
    for (const auto& previous : announcedGatewayEndpoints)
      if (!prefixPresent(desired, previous)) upstreamHub.withdrawPrefix(previous);
    // Site-internal more specifics steer each endpoint to its owning host. Only
    // the covering /48 is exported beyond the provider's local routing domain.
    constexpr uint32_t noExport = 0xffffff01u;
    for (const auto& endpoint : desired)
      if (!prefixPresent(announcedGatewayEndpoints, endpoint))
        announce(upstreamHub, endpoint, config.nextHop6, noExport);
    announcedGatewayEndpoints = std::move(desired);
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

  void setInterClusterForwardingPrefixes(const Vector<IPPrefix>& prefixes)
  {
    if (std::equal(prefixes.begin(), prefixes.end(), interClusterForwardingPrefixes.begin(), interClusterForwardingPrefixes.end(),
                   [](const IPPrefix& a, const IPPrefix& b) { return a.equals(b); })) return;
    interClusterForwardingPrefixes = prefixes;
    reconcileAdvertisedPublicPrefixes();
    reconcileGatewayEndpoints();
  }

  bool selectsPublicPrefix(const IPPrefix& prefix) const
  {
    return prefixPresent(publicPrefixes, prefix);
  }

  void setGatewayEndpointAssigned(const IPPrefix& endpoint, bool assigned)
  {
    if (!endpoint.network.is6 || endpoint.cidr != 128 || !neuronBGPPublicPrefixAllowed(endpoint)) return;
    auto found = std::find_if(assignedGatewayEndpoints.begin(), assignedGatewayEndpoints.end(),
        [&](const auto& prior) { return prior.equals(endpoint); });
    if (assigned && found == assignedGatewayEndpoints.end()) assignedGatewayEndpoints.push_back(endpoint);
    else if (!assigned && found != assignedGatewayEndpoints.end()) assignedGatewayEndpoints.erase(found);
    else return;
    reconcileAdvertisedPublicPrefixes();
    reconcileGatewayEndpoints();
  }

  void configure(const NeuronBGPConfig& newConfig)
  {
    if (configured) return;
    config = newConfig;
    if (!config.enabled) return;

    configured = true;
    upstreamHub.ourBGPID = config.ourBGPID;
    internalHub.ourBGPID = config.ourBGPID;
    for (const NeuronBGPPeerConfig& peer : config.peers)
    {
      if (!neuronBGPPeerScopeValid(peer.scope)) continue;
      if (peer.scope == NeuronBGPPeerScope::upstreamPublic)
      {
        addPeer(upstreamHub, peer);
        continue;
      }
      addPeer(internalHub, peer);
      IPAddress& nextHop = peer.sourceAddress.is6 ? internalNextHop6 : internalNextHop4;
      // A BGPHub has one NEXT_HOP per address family. Do not guess an origin
      // address when an internal configuration is ambiguous.
      if (nextHop.isNull()) nextHop = peer.sourceAddress;
    }

    for (const IPPrefix& prefix : machinePrefixes) announceMachinePrefixIfPossible(prefix);
    for (const IPPrefix& prefix : publicPrefixes) announcePublicPrefixIfPossible(prefix);
    reconcileGatewayEndpoints();
  }

  void resetPublicRoutablePrefixes(void)
  {
    ordinaryForwardingPrefixes.clear();
    interClusterForwardingPrefixes.clear();
    interClusterPublicPrefixes.clear();
    ordinaryPublicPrefixes.clear();
    reconcileGatewayEndpoints();
    Vector<IPPrefix> noPrefixes;
    reconcilePublicPrefixes(noPrefixes);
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
      else if (externalSubnetUsageIsValid(subnet.usage) && !prefixPresent(desired, subnet.subnet))
        desired.push_back(subnet.subnet);
    }
    ordinaryPublicPrefixes = std::move(desired);
    interClusterPublicPrefixes = std::move(interCluster);
    reconcileAdvertisedPublicPrefixes();
    reconcileGatewayEndpoints();
  }
};
