#pragma once

#include <prodigy/mothership/mothership.acme.account.types.h>
#include <prodigy/mothership/mothership.cluster.registry.h>

// One referencing cluster's outcome of an ACME account contact change.
class MothershipACMEAccountClusterRollout {
public:

  String clusterName;
  uint128_t clusterUUID = 0;
  bool persisted = false;
  bool changed = false;
  bool configured = false;
  String failure;
};

// Makes every cluster that references `account` follow its contact.  For each
// one, under the registry's full-record writer lock, the durable record is
// updated first (so any later configure carries the new contact) and then
// `configure(stored, failure)` pushes it through the Mothership->Brain
// configure path.  Every referencing cluster is attempted and gets exactly one
// result; a failure on one never skips the others.  Returns true only when
// every referencing cluster persisted and configured.  Listing the clusters
// failing returns false with no results and `failure` set.
template <typename OpenRegistry, typename Configure>
static bool mothershipRolloutACMEAccountContact(OpenRegistry&& openRegistry,
                                                const MothershipACMEAccount& account,
                                                Vector<MothershipACMEAccountClusterRollout>& results,
                                                Configure&& configure,
                                                String *failure = nullptr)
{
  results.clear();
  if (failure) failure->clear();
  Vector<MothershipProdigyCluster> clusters = {};
  {
    MothershipClusterRegistry registry = openRegistry();
    if (registry.listClusters(clusters, failure) == false)
    {
      return false;
    }
  }

  bool allConfigured = true;
  for (const MothershipProdigyCluster& listed : clusters)
  {
    if (listed.acmeAccountName.size() == 0 || listed.acmeAccountName.equals(account.name) == false)
    {
      continue;
    }
    MothershipACMEAccountClusterRollout result = {};
    result.clusterName = listed.name;
    result.clusterUUID = listed.clusterUUID;
    {
      MothershipClusterRegistry registry = openRegistry();
      MothershipClusterRegistry::BGPOriginPolicyLock registryLock = {};
      MothershipProdigyCluster stored = {};
      if (registry.lockBGPOriginPolicy(registryLock, &result.failure) &&
          registry.applyACMEAccountContact(listed.name, account, &stored, &result.failure, &registryLock, &result.changed))
      {
        result.persisted = true;
        result.failure.clear();
        result.configured = configure(static_cast<const MothershipProdigyCluster&>(stored), result.failure);
      }
    }
    if (result.configured)
    {
      result.failure.clear();
    }
    else
    {
      allConfigured = false;
      if (result.failure.size() == 0)
      {
        if (result.persisted) result.failure.assign("configure failed"_ctv);
        else result.failure.assign("cluster record update failed"_ctv);
      }
    }
    results.push_back(std::move(result));
  }
  if (failure && allConfigured == false)
  {
    failure->assign("one or more referencing clusters were not updated"_ctv);
  }
  return allConfigured;
}
