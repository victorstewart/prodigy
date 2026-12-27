#pragma once

#include <arpa/inet.h>
#include <cstring>

#include <prodigy/mothership/mothership.cluster.types.h>

constexpr static uint32_t mothershipTestClusterMachineLogicalCoresMax = 65'535;
constexpr static uint32_t mothershipTestClusterMachineMemoryMBMax = 16'777'216;
constexpr static uint32_t mothershipTestClusterMachineStorageMBMax = 1'048'576;
constexpr static uint32_t mothershipTestClusterStorageDeviceCountMax = 16;

static inline bool mothershipClusterUsesVirtualDatacenter(const MothershipProdigyCluster& cluster)
{
  return cluster.deploymentMode == MothershipClusterDeploymentMode::test;
}

// Mothership owns every test-cluster workspace.  The provider creates it as
// root and later deletes it recursively, so it is always derived from the
// cluster UUID under this fixed base and never taken from a request.  The
// base is deliberately outside /var/lib/prodigy, which local cluster removal
// wipes as Prodigy runtime state.
constexpr static const char *mothershipTestClusterWorkspaceBase = "/var/lib/prodigy-test-clusters";
constexpr static const char *mothershipTestClusterWorkspacePrefix = "/var/lib/prodigy-test-clusters/prodigy-vdc-0x";

static inline void mothershipDeriveTestClusterWorkspaceRoot(uint128_t clusterUUID, String& workspaceRoot)
{
  String clusterID = {};
  clusterID.assignItoh(clusterUUID);
  // The caller's String may be a read-only view, where assign and append
  // silently do nothing; reset makes it an owned buffer first.
  workspaceRoot.reset();
  workspaceRoot.assign(mothershipTestClusterWorkspaceBase);
  workspaceRoot.append("/prodigy-vdc-"_ctv);
  workspaceRoot.append(clusterID);
}

// Shape check for a string that claims to be a Mothership-derived workspace:
// the fixed base, then prodigy-vdc-0x and 1..32 hex digits.  Anything else
// (including any nested, relative, or caller-chosen path) is rejected.
static inline bool mothershipTestClusterWorkspaceRootValid(const String& workspaceRoot)
{
  const size_t prefixSize = std::strlen(mothershipTestClusterWorkspacePrefix);
  if (workspaceRoot.size() <= prefixSize || workspaceRoot.size() > prefixSize + 32 ||
      std::memcmp(workspaceRoot.data(), mothershipTestClusterWorkspacePrefix, prefixSize) != 0)
  {
    return false;
  }
  for (size_t index = prefixSize; index < workspaceRoot.size(); ++index)
  {
    const char byte = workspaceRoot[index];
    if ((byte < '0' || byte > '9') && (byte < 'a' || byte > 'f') && (byte < 'A' || byte > 'F'))
    {
      return false;
    }
  }
  return true;
}

// The stored workspace must be exactly the one Mothership derives for this
// cluster.  A corrupted or legacy record never becomes a provisioning or
// recursive-cleanup root.
static inline bool mothershipTestClusterWorkspaceRootOwned(const MothershipProdigyCluster& cluster)
{
  if (cluster.clusterUUID == 0)
  {
    return false;
  }
  String expected = {};
  mothershipDeriveTestClusterWorkspaceRoot(cluster.clusterUUID, expected);
  return cluster.test.workspaceRoot.equals(expected);
}

// Requests may omit test.workspaceRoot (preferred) or repeat the exact derived
// value; any other caller-supplied root is rejected rather than silently
// replaced so that a client cannot believe it chose the workspace.
static inline bool mothershipNormalizeTestClusterWorkspaceRoot(MothershipProdigyCluster& cluster, String *failure = nullptr)
{
  if (cluster.clusterUUID == 0)
  {
    if (failure) failure->assign("test cluster workspace requires a cluster UUID"_ctv);
    return false;
  }
  if (cluster.test.workspaceRoot.empty())
  {
    mothershipDeriveTestClusterWorkspaceRoot(cluster.clusterUUID, cluster.test.workspaceRoot);
    return true;
  }
  if (mothershipTestClusterWorkspaceRootOwned(cluster) == false)
  {
    if (failure)
    {
      failure->assign("test.workspaceRoot is owned by Mothership and derived from the cluster UUID under /var/lib/prodigy-test-clusters; omit it from the request"_ctv);
    }
    return false;
  }
  return true;
}

static inline bool mothershipParseCanonicalIPv4(const String& value, uint32_t& host)
{
  String terminated = {};
  terminated.assign(value);
  in_addr address = {};
  char canonical[INET_ADDRSTRLEN] = {};
  if (::inet_pton(AF_INET, terminated.c_str(), &address) != 1 ||
      !::inet_ntop(AF_INET, &address, canonical, sizeof(canonical)) || !value.equals(String(canonical))) return false;
  host = ntohl(address.s_addr);
  return true;
}

static inline bool mothershipTestClusterPublicIngressSourcePreservingIPv4Valid(const String& value)
{
  if (value.empty()) return true;
  // The original scalar spelling remains valid.  A comma-separated pair is
  // canonical only when both members are distinct, ordered test-boundary
  // hosts; this lets one Mothership policy own native and web preservation.
  size_t start = 0;
  uint32_t previous = 0;
  uint32_t count = 0;
  while (start < value.size())
  {
    size_t end = start;
    while (end < value.size() && value[end] != ',') ++end;
    const bool hasComma = end != value.size();
    if (end == start || count == 2) return false;
    String terminated;
    terminated.assign(value.data() + start, end - start);
    uint32_t host = 0;
    if (!mothershipParseCanonicalIPv4(terminated, host)) return false;
    if ((host & 0xffff0000u) != 0xc6120000u || (host & 0xffu) == 0 ||
        (host & 0xffu) == 0xff || (count != 0 && host <= previous)) return false;
    previous = host;
    ++count;
    if (!hasComma) return true;
    start = end + 1;
  }
  return false;
}

static inline bool mothershipParseTestPublicIngressPrefixes(const String& value, Vector<String>& addresses)
{
  addresses.clear();
  if (value.empty()) return true;
  String listeners = {};
  size_t start = 0;
  for (size_t end = 0; end <= value.size(); ++end)
  {
    if (end < value.size() && value[end] != ',') continue;
    if (end - start <= 3 || value[end - 3] != '/' || value[end - 2] != '3' ||
        value[end - 1] != '2' || addresses.size() == 2) return false;
    addresses.emplace_back();
    addresses.back().assign(value.data() + start, end - start - 3);
    if (!listeners.empty()) listeners.append(',');
    listeners.append(addresses.back());
    start = end + 1;
  }
  return mothershipTestClusterPublicIngressSourcePreservingIPv4Valid(listeners);
}

// The provider numbers its machines from 1 and never reuses a number, so a
// machine's number can exceed machineCount once another machine was removed.
static constexpr uint32_t mothershipVirtualDatacenterMachineSlotsMax = 128;

// A binding names its machine by the address that the provider made it with.
// After faultTestCluster renumber the machine holds the counterpart of that.
static inline String mothershipTestMachineOriginalIPv4(const MothershipProdigyCluster& cluster, const String& address)
{
  uint32_t host = 0;
  const uint32_t domain = uint32_t(cluster.datacenterFragment) - 1;
  if (mothershipParseCanonicalIPv4(address, host) == false || (host >> 8) != (0x0a0100u | domain)) return address;
  String original = {};
  original.snprintf<"10.0.{itoa}.{itoa}"_ctv>(domain, host & 0xffu);
  return original;
}

static inline bool mothershipTestPublicIngressBindingsValid(
    const MothershipProdigyCluster& cluster, const Vector<MothershipTestPublicIngressBinding>& bindings)
{
  if (bindings.empty()) return true;
  if (!mothershipClusterUsesVirtualDatacenter(cluster) || !cluster.test.enableFakeIpv4Boundary ||
      cluster.datacenterFragment == 0 || bindings.size() > 2) return false;
  String listeners = {};
  uint128_t previousSubnet = 0;
  for (const auto& binding : bindings)
  {
    uint32_t host = 0, publicHost = 0;
    if (binding.subnetUUID == 0 || binding.subnetUUID == previousSubnet || binding.machineUUID == 0 ||
        !mothershipParseCanonicalIPv4(binding.publicIPv4, publicHost) ||
        !mothershipParseCanonicalIPv4(binding.nextHopIPv4, host)) return false;
    const uint32_t domain = uint32_t(cluster.datacenterFragment) - 1;
    const uint32_t octet = host & 0xffu;
    if ((host >> 8) != (0x0a0000u | domain) || octet < 10 ||
        octet == 255 || octet - 9 > mothershipVirtualDatacenterMachineSlotsMax) return false;
    if (!listeners.empty()) listeners.append(',');
    listeners.append(binding.publicIPv4);
    previousSubnet = binding.subnetUUID;
  }
  return mothershipTestClusterPublicIngressSourcePreservingIPv4Valid(listeners);
}

static inline void mothershipFormatTestPublicIngressBindings(
    const Vector<MothershipTestPublicIngressBinding>& bindings, String& output)
{
  output.clear();
  for (const auto& binding : bindings)
  {
    if (!output.empty()) output.append(',');
    output.snprintf_add<"{}/32={}"_ctv>(binding.publicIPv4, binding.nextHopIPv4);
  }
}

static inline void mothershipResolveTestClusterControlSocketPath(const MothershipProdigyCluster& cluster, String& path)
{
  String clusterUUID = {};
  clusterUUID.assignItoh(cluster.clusterUUID);
  path.assign("/tmp/prodigy-vdc-"_ctv);
  path.append(clusterUUID);
  // Fragment one preserves the long-standing single-VDC control path.  Later
  // registry-assigned test fragments bind the provider's private domain without
  // granting callers a network-identity knob.
  if (cluster.datacenterFragment > 1)
  {
    path.append("-d"_ctv);
    String fragment = {};
    fragment.assignItoa(cluster.datacenterFragment);
    path.append(fragment);
  }
  path.append("/mothership.sock"_ctv);
}

static inline void mothershipResolveTestClusterManifestPath(const MothershipProdigyCluster& cluster, String& path)
{
  path.assign(cluster.test.workspaceRoot);
  if (path.size() > 0 && path[path.size() - 1] != '/')
  {
    path.append("/"_ctv);
  }
  path.append("test-cluster-manifest.json"_ctv);
}

static inline void mothershipResolveVirtualDatacenterPIDPath(const MothershipProdigyCluster& cluster, String& path)
{
  path.assign(cluster.test.workspaceRoot);
  if (path.size() > 0 && path[path.size() - 1] != '/')
  {
    path.append("/"_ctv);
  }
  path.append("virtual-datacenter.pid"_ctv);
}

static inline void mothershipResolveVirtualDatacenterLogPath(const MothershipProdigyCluster& cluster, String& path)
{
  path.assign(cluster.test.workspaceRoot);
  if (path.size() > 0 && path[path.size() - 1] != '/')
  {
    path.append("/"_ctv);
  }
  path.append("virtual-datacenter.log"_ctv);
}

static inline void mothershipResolveTestClusterControlRecord(Vector<MothershipProdigyClusterControl>& controls, const MothershipProdigyCluster& cluster)
{
  controls.clear();

  String socketPath = {};
  mothershipResolveTestClusterControlSocketPath(cluster, socketPath);
  controls.push_back(MothershipProdigyClusterControl {
      .kind = MothershipClusterControlKind::unixSocket,
      .path = socketPath});
}
