#pragma once

#include <cstring>
#include <string_view>

#include <simdjson.h>

#include <prodigy/fleet.h>
#include <prodigy/mothership/mothership.cluster.test.h>

// Several test clusters on one host form a fleet through a simulated internet
// that the virtual datacenter provider owns: `connectTestClusters` joins them
// and `configureTestClusterInternet` changes one site's connection to it.

// The AS of the router that each virtual datacenter has at its border.
constexpr static uint16_t mothershipTestSiteRouterASN = 64512;

// A test cluster that enables BGP without a peer peers with its site's router.
// Every machine of the site speaks to it from its own address.
static inline void mothershipFillTestSiteBGP(const MothershipProdigyCluster& cluster, NeuronBGPConfig& config)
{
  if (!mothershipClusterUsesVirtualDatacenter(cluster) || !config.enabled || !config.peers.empty() || cluster.datacenterFragment == 0) return;
  const uint32_t domain = uint32_t(cluster.datacenterFragment) - 1;
  String gateway6 = {};
  if (domain == 0) gateway6.assign("fd00:10::1"_ctv);
  else
  {
    char text[32] = {};
    std::snprintf(text, sizeof(text), "fd00:10:%x::1", unsigned(domain));
    gateway6.assign(text);
  }
  String gateway4 = {};
  gateway4.snprintf<"10.0.{itoa}.1"_ctv>(uint64_t(domain));
  for (const String& gateway : {gateway6, gateway4})
  {
    NeuronBGPPeerConfig peer = {};
    peer.peerASN = mothershipTestSiteRouterASN;
    if (ClusterMachine::parseIPAddressLiteral(gateway, peer.peerAddress)) config.peers.push_back(std::move(peer));
  }
}

struct MothershipTestSiteConnection {
  bool up = true;
  uint32_t delayMs = 0;       // added to the round trip
  uint32_t lossPermille = 0;  // each way
  uint32_t preference = 100;  // of the sites with one prefix, the lowest gets its clients
};

static inline bool mothershipParseTestSiteConnection(const String& json, MothershipTestSiteConnection& connection, String& failure)
{
  connection = {};
  simdjson::dom::parser parser;
  simdjson::dom::element document;
  String terminated = {};
  terminated.assign(json);
  terminated.need(simdjson::SIMDJSON_PADDING);
  if (parser.parse(terminated.data(), terminated.size()).get(document) != simdjson::SUCCESS || !document.is_object())
  {
    failure.assign("the site connection must be a JSON object"_ctv);
    return false;
  }
  for (const auto field : document.get_object())
  {
    if (field.key == "up")
    {
      if (field.value.get(connection.up) == simdjson::SUCCESS) continue;
    }
    else
    {
      uint32_t *value = field.key == "delayMs" ? &connection.delayMs : field.key == "lossPermille" ? &connection.lossPermille :
          field.key == "preference" ? &connection.preference : nullptr;
      const uint64_t limit = field.key == "delayMs" ? 10'000 : 1'000;
      uint64_t given = 0;
      if (value != nullptr && field.value.is_uint64() && field.value.get(given) == simdjson::SUCCESS && given <= limit)
      {
        *value = uint32_t(given);
        continue;
      }
    }
    failure.assign("a site connection takes up (boolean), delayMs (0 to 10000), lossPermille and preference (0 to 1000)"_ctv);
    return false;
  }
  return true;
}

// Whether the provider can join this cluster to the simulated internet.
static inline bool mothershipTestClusterMayJoinInternet(const MothershipProdigyCluster& cluster, String& failure)
{
  const char *reason = !mothershipClusterUsesVirtualDatacenter(cluster) ? "it is not a test cluster"
      : !mothershipTestClusterWorkspaceRootOwned(cluster)               ? "its workspace is not the one Mothership derives"
      : cluster.test.enableFakeIpv4Boundary                             ? "it uses the single-cluster test boundary"
      : !mothershipClusterBGPEnabled(cluster)                           ? "it was created without BGP"
                                                                        : nullptr;
  if (reason == nullptr) return true;
  failure.snprintf<"{} cannot join: {}"_ctv>(cluster.name, String(reason));
  return false;
}

static inline void mothershipBuildTestInternetArguments(const char *operation, const MothershipProdigyCluster& cluster, Vector<String>& arguments)
{
  arguments.clear();
  arguments.emplace_back(operation);
  arguments.push_back(cluster.test.workspaceRoot);
  arguments.emplace_back();
  mothershipResolveTestClusterControlSocketPath(cluster, arguments.back());
}

static inline bool mothershipBuildTestInternetJoin(const MothershipProdigyCluster& cluster, const String& aggregateText, Vector<String>& arguments,
                                                   String& failure)
{
  if (!mothershipTestClusterMayJoinInternet(cluster, failure)) return false;
  const std::string_view text(reinterpret_cast<const char *>(aggregateText.data()), aggregateText.size());
  IPPrefix aggregate = {};
  String network = {};
  if (text.size() > 3) network.assign(aggregateText.data(), aggregateText.size() - 3);
  aggregate.cidr = 40;
  if (!text.ends_with("/40") || !ClusterMachine::parseIPAddressLiteral(network, aggregate.network) || !prodigyFleetAggregateValid(aggregate))
  {
    failure.assign("the fleet's prefix must be a global IPv6 /40"_ctv);
    return false;
  }
  mothershipBuildTestInternetArguments("--internet-join", cluster, arguments);
  arguments.push_back(aggregateText);
  return true;
}

static inline bool mothershipBuildTestInternetSet(const MothershipProdigyCluster& cluster, const MothershipTestSiteConnection& connection,
                                                  Vector<String>& arguments, String& failure)
{
  if (!mothershipTestClusterMayJoinInternet(cluster, failure)) return false;
  mothershipBuildTestInternetArguments("--internet-set", cluster, arguments);
  for (uint32_t value : {uint32_t(connection.up), connection.delayMs, connection.lossPermille, connection.preference})
  {
    arguments.emplace_back();
    arguments.back().assignItoa(value);
  }
  return true;
}
