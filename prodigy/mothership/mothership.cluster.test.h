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
    in_addr address = {};
    if (::inet_pton(AF_INET, terminated.c_str(), &address) != 1) return false;
    const uint32_t host = ntohl(address.s_addr);
    if ((host & 0xffff0000u) != 0xc6120000u || (host & 0xffu) == 0 ||
        (host & 0xffu) == 0xff || (count != 0 && host <= previous)) return false;
    previous = host;
    ++count;
    if (!hasComma) return true;
    start = end + 1;
  }
  return false;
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
