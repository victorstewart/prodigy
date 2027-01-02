#pragma once

#include <prodigy/iaas/iaas.h>

// The Brain's adapter for a cluster whose machines all belong to its operator
// and are listed by SSH address. There is no provider behind it, so it never
// makes a network request. Growth is refused by name, and an act that only a
// provider could perform fails instead of appearing to succeed.
//
// A Neuron needs nothing from a provider here: it uses the same interface
// detection as during bootstrap, and BGP comes from the cluster's own
// configuration.
class OwnedBrainIaaS : public BrainIaaS {
public:

  void boot(void) override
  {}

  bool hasNoProvider(void) const override
  {
    return true;
  }

  uint32_t supportedMachineKindsMask() const override
  {
    return 3u;
  }

  void spinMachines(CoroutineStack *coro, MachineLifetime lifetime, const MachineConfig& config, uint32_t count, bytell_hash_set<Machine *>& newMachines, String& error) override
  {
    (void)coro;
    (void)lifetime;
    (void)config;
    (void)count;
    (void)newMachines;
    error.assign(prodigyNoProviderToBuyFrom);
  }

  // The cluster topology names every machine. An empty inventory is therefore
  // complete: it says that no provider holds one more.
  void getMachines(CoroutineStack *coro, const String& metro, bytell_hash_set<Machine *>& machines, String& failure) override
  {
    (void)coro;
    (void)metro;
    (void)machines;
    failure.clear();
  }

  void getBrains(CoroutineStack *coro, uint128_t selfUUID, bool& selfIsBrain, bytell_hash_set<BrainView *>& brains, String& failure) override
  {
    (void)coro;
    (void)selfUUID;
    (void)selfIsBrain;
    (void)brains;
    failure.assign("a cluster without a provider finds its Brains through its own configuration"_ctv);
  }

  void inferMachineSchemaCpuCapability(CoroutineStack *coro, const MachineConfig& config, MachineSchemaCpuCapability& capability, String& error) override
  {
    (void)coro;
    (void)config;
    capability = {};
    error.assign(prodigyNoProviderToBuyFrom);
  }

  void hardRebootMachine(CoroutineStack *coro, const String& cloudID, String& failure) override
  {
    (void)coro;
    (void)cloudID;
    failure.assign("this cluster has no provider that could restart a machine"_ctv);
  }

  void reportHardwareFailure(uint128_t uuid, const String& report) override
  {
    (void)uuid;
    (void)report;
  }

  void checkForSpotTerminations(CoroutineStack *coro, Vector<String>& decommissionedIDs) override
  {
    (void)coro;
    (void)decommissionedIDs;
  }

  void destroyMachine(CoroutineStack *coro, const String& cloudID, String& failure) override
  {
    (void)coro;
    (void)cloudID;
    failure.assign("this cluster has no provider that could delete a machine"_ctv);
  }

  void destroyClusterMachines(CoroutineStack *coro, const String& clusterUUID, uint32_t& destroyed, String& error,
                              const Vector<String>& skipCloudIDs = {}, bool *foundMachine = nullptr) override
  {
    (void)coro;
    (void)clusterUUID;
    (void)skipCloudIDs;
    (void)foundMachine;
    destroyed = 0;
    error.assign("this cluster has no provider that could delete a machine"_ctv);
  }
};
