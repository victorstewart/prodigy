#pragma once

#include <cerrno>
#include <cstdlib>
#include <functional>
#include <string>
#include <vector>

#include <fcntl.h>
#include <unistd.h>

#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.cluster.test.h>
#include <prodigy/mothership/mothership.provider.credentials.h>
#include <prodigy/mothership/mothership.acme.accounts.h>
#include <prodigy/mothership/mothership.fleet.releases.h>
#include <prodigy/mothership/mothership.daemon.h>

// Reads at most 64 KiB of a small file; errno-style failure in error.
static inline bool mothershipDaemonReadSmallFile(const std::string& path, std::string& contents, int& error)
{
  contents.clear();
  error = 0;
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
  {
    error = errno;
    return false;
  }
  char buffer[4096];
  for (;;)
  {
    const ssize_t count = ::read(fd, buffer, sizeof(buffer));
    if (count < 0 && errno == EINTR) continue;
    if (count < 0) { error = errno; ::close(fd); return false; }
    if (count == 0) break;
    contents.append(buffer, size_t(count));
    if (contents.size() > 65'536) { error = EFBIG; ::close(fd); return false; }
  }
  ::close(fd);
  return true;
}

// Whether the virtual-datacenter provider that serves this workspace is still
// running: the PID it published names a live `--serve` or `--serve-adopt`
// process of exactly this workspace (the provider script's provider_process
// test).  A workspace that is gone, or whose provider has exited, runs nothing
// even if its directory (or its cleanup receipt) still awaits removeCluster.
// Anything this process may not read is reported as running, since it cannot
// prove otherwise.
static inline bool mothershipTestClusterProviderRunning(const std::string& workspace)
{
  std::string text;
  int error = 0;
  if (!mothershipDaemonReadSmallFile(workspace + "/virtual-datacenter.pid", text, error))
    return error != ENOENT && error != ENOTDIR;
  while (!text.empty() && (text.back() == '\n' || text.back() == ' ')) text.pop_back();
  if (text.empty() || text.size() > 10 || text.find_first_not_of("0123456789") != std::string::npos) return false;
  const long pid = std::strtol(text.c_str(), nullptr, 10);
  if (pid <= 1) return false;
  std::string cmdline;
  if (!mothershipDaemonReadSmallFile("/proc/" + text + "/cmdline", cmdline, error))
    return error != ENOENT && error != ESRCH;
  std::vector<std::string> arguments;
  for (size_t start = 0; start < cmdline.size();)
  {
    size_t end = cmdline.find('\0', start);
    if (end == std::string::npos) end = cmdline.size();
    arguments.emplace_back(cmdline, start, end - start);
    start = end + 1;
  }
  if (arguments.size() >= 4 && arguments[2] == "--serve" && arguments[3] == workspace) return true;
  return arguments.size() >= 6 && arguments[2] == "--serve-adopt" && arguments[5] == workspace;
}

// Where a registered test cluster's provider workspace lives on this host.
using MothershipDaemonWorkspaceResolver = std::function<std::string(const MothershipProdigyCluster& cluster)>;

static inline std::string mothershipDaemonDerivedWorkspace(const MothershipProdigyCluster& cluster)
{
  // Derived from the UUID, never taken from the stored record.
  String workspace;
  mothershipDeriveTestClusterWorkspaceRoot(cluster.clusterUUID, workspace);
  return std::string(reinterpret_cast<const char *>(workspace.data()), workspace.size());
}

// True while the registry records a test cluster whose provider still runs.
static inline bool mothershipDaemonOwnsLiveTestCluster(const std::string& state, const MothershipDaemonWorkspaceResolver& workspaceOf)
{
  String path;
  path.assign((state + "/clusters").c_str());
  MothershipClusterRegistry registry(path);
  Vector<MothershipProdigyCluster> clusters;
  String failure;
  // A registry that cannot be read cannot prove there is nothing to outlive.
  if (registry.listClusters(clusters, &failure) == false) return true;
  for (const MothershipProdigyCluster& cluster : clusters)
    if (mothershipClusterUsesVirtualDatacenter(cluster) && mothershipTestClusterProviderRunning(workspaceOf(cluster))) return true;
  return false;
}

// What the Mothership daemon knows about its control stores: it prepares
// (and, when needed, migrates) each store once at start, and it stays up while
// the registry records a test cluster whose provider is still running.  A
// record alone (a cluster whose provider has exited, or one never started)
// does not hold it: the daemon cannot remove anything itself, so outliving
// such a record would only leak the daemon.
static inline MothershipDaemon::Hooks mothershipDaemonHooks(MothershipDaemonWorkspaceResolver workspaceOf = mothershipDaemonDerivedWorkspace)
{
  MothershipDaemon::Hooks hooks;
  hooks.warm = [](const std::string& state) {
    auto at = [&](const char *store) { String path; path.assign((state + "/" + store).c_str()); return path; };
    String failure;
    { MothershipClusterRegistry registry(at("clusters")); (void)registry.openStore(&failure); }
    { MothershipProviderCredentialRegistry credentials(at("provider_credentials")); (void)credentials.openStore(&failure); }
    { MothershipACMEAccountRegistry accounts(at("acme_accounts")); (void)accounts.openStore(&failure); }
    { MothershipFleetReleaseRegistry releases(at("fleet_releases")); if (releases.used()) (void)releases.openStore(&failure); }
  };
  hooks.ownsLiveResources = [workspaceOf = std::move(workspaceOf)](const std::string& state) {
    return mothershipDaemonOwnsLiveTestCluster(state, workspaceOf);
  };
  return hooks;
}
