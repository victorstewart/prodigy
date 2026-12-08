#pragma once

#include <string>

#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.cluster.test.h>
#include <prodigy/mothership/mothership.provider.credentials.h>
#include <prodigy/mothership/mothership.acme.accounts.h>
#include <prodigy/mothership/mothership.daemon.h>

// What the Mothership daemon knows about its control stores: it prepares
// (and, when needed, migrates) each store once at start, and it stays up while
// the registry records a test cluster whose provider resources are live.
static inline MothershipDaemon::Hooks mothershipDaemonHooks(void)
{
  MothershipDaemon::Hooks hooks;
  hooks.warm = [](const std::string& state) {
    auto at = [&](const char *store) { String path; path.assign((state + "/" + store).c_str()); return path; };
    String failure;
    { MothershipClusterRegistry registry(at("clusters")); (void)registry.openStore(&failure); }
    { MothershipProviderCredentialRegistry credentials(at("provider_credentials")); (void)credentials.openStore(&failure); }
    { MothershipACMEAccountRegistry accounts(at("acme_accounts")); (void)accounts.openStore(&failure); }
  };
  hooks.ownsLiveResources = [](const std::string& state) {
    String path;
    path.assign((state + "/clusters").c_str());
    MothershipClusterRegistry registry(path);
    Vector<MothershipProdigyCluster> clusters;
    String failure;
    // A registry that cannot be read cannot prove there is nothing to outlive.
    if (registry.listClusters(clusters, &failure) == false) return true;
    for (const MothershipProdigyCluster& cluster : clusters)
      if (mothershipClusterUsesVirtualDatacenter(cluster)) return true;
    return false;
  };
  return hooks;
}
