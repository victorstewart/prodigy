#pragma once

#include <prodigy/mothership/mothership.provider.credentials.h>
#include <prodigy/mothership/mothership.provider.machine.destroy.h>
#include <prodigy/mothership/mothership.ring.runtime.h>
#include <prodigy/cluster.machine.helpers.h>
#include <prodigy/iaas/runtime/runtime.h>

// Providers whose API transport is backed by the host Ring must execute their
// lifecycle coroutine on that Ring.  GCP additionally prepares a short-lived
// credential environment before its specialized jobs; callers retain that
// preparation and use this adapter for providers such as Vultr.
template <typename Runtime, typename Operation>
static inline bool mothershipRunProviderHostJob(
    Runtime& runtime,
    const ProdigyRuntimeEnvironmentConfig& environment,
    MultiCurlClient::TimePoint deadline,
    const char *operationName,
    String& failure,
    Operation&& operation)
{
  failure.clear();
  bool providerCreated = false;
  bool completed = false;
  const bool ran = runtime.run([&](ProdigyProviderServices services, CoroutineStack *coro) -> void {
    services.operationDeadline = deadline;
    std::unique_ptr<BrainIaaS> provider = prodigyCreateProviderBrainIaaS(environment, services);
    providerCreated = provider != nullptr;
    if (providerCreated == false)
    {
      failure.snprintf<"failed to construct provider for {}"_ctv>(String(operationName));
      co_return;
    }
    provider->configureRuntimeEnvironment(environment);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          operation(coro, *provider, completed, failure);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
  });
  if (ran == false && failure.empty())
  {
    failure.snprintf<"provider {} host Ring unavailable"_ctv>(String(operationName));
  }
  else if (providerCreated && completed == false && failure.empty())
  {
    failure.snprintf<"provider {} did not complete"_ctv>(String(operationName));
  }
  return ran && providerCreated && completed && failure.empty();
}

template <typename Runtime>
static inline bool mothershipRunGcpMachineDestroyJob(
    Runtime& runtime,
    const MothershipProviderCredential& credential,
    const ProdigyRuntimeEnvironmentConfig& sourceEnvironment,
    uint128_t clusterUUID,
    const Vector<String>& cloudIDs,
    String& failure,
    MultiCurlClient::TimePoint deadline)
{
  failure.clear();
  if (sourceEnvironment.kind != ProdigyEnvironmentKind::gcp || cloudIDs.empty())
  {
    failure.assign("gcp machine destroy job requires provider scope and cloud IDs"_ctv);
    return false;
  }

  ProdigyRuntimeEnvironmentConfig jobEnvironment;
  if (MothershipProviderCredentialRegistry::prepareGcpRingRuntimeEnvironment(
          credential,
          sourceEnvironment,
          jobEnvironment,
          &failure,
          deadline) == false)
  {
    return false;
  }

  bool providerCreated = false;
  bool destroyed = false;
  const bool ran = runtime.run([&](ProdigyProviderServices services, CoroutineStack *coro) -> void {
    services.operationDeadline = deadline;
    std::unique_ptr<BrainIaaS> provider = prodigyCreateProviderBrainIaaS(jobEnvironment, services);
    providerCreated = provider != nullptr;
    if (providerCreated == false)
    {
      failure.assign("failed to construct GCP provider for machine destroy"_ctv);
      co_return;
    }
    provider->configureRuntimeEnvironment(jobEnvironment);
    provider->configureClusterIdentity(clusterUUID);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          mothershipDestroyProviderMachines(coro, *provider, cloudIDs, destroyed, &failure);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
  });
  if (ran == false && failure.empty())
  {
    failure.assign("GCP machine destroy host Ring unavailable"_ctv);
  }
  return ran && providerCreated && destroyed && failure.empty();
}

template <typename Runtime>
static inline bool mothershipRunGcpClusterDestroyJob(
    Runtime& runtime,
    const MothershipProviderCredential& credential,
    const ProdigyRuntimeEnvironmentConfig& sourceEnvironment,
    const String& clusterUUID,
    uint32_t& destroyed,
    String& failure,
    MultiCurlClient::TimePoint deadline,
    const Vector<String>& skipCloudIDs = {}, bool *foundMachine = nullptr)
{
  String targetClusterUUID;
  targetClusterUUID.assign(clusterUUID);
  destroyed = 0;
  failure.clear();
  uint128_t clusterID = 0;
  if (sourceEnvironment.kind != ProdigyEnvironmentKind::gcp || !prodigyParseCanonicalHex128(targetClusterUUID, clusterID))
  {
    failure.assign("gcp cluster destroy job requires provider scope and cluster UUID"_ctv);
    return false;
  }

  ProdigyRuntimeEnvironmentConfig jobEnvironment;
  if (MothershipProviderCredentialRegistry::prepareGcpRingRuntimeEnvironment(
          credential,
          sourceEnvironment,
          jobEnvironment,
          &failure,
          deadline) == false)
  {
    return false;
  }

  bool providerCreated = false;
  bool completed = false;
  const bool ran = runtime.run([&](ProdigyProviderServices services, CoroutineStack *coro) -> void {
    services.operationDeadline = deadline;
    std::unique_ptr<BrainIaaS> provider = prodigyCreateProviderBrainIaaS(jobEnvironment, services);
    providerCreated = provider != nullptr;
    if (providerCreated == false)
    {
      failure.assign("failed to construct GCP provider for cluster destroy"_ctv);
      co_return;
    }
    provider->configureRuntimeEnvironment(jobEnvironment);
    provider->configureClusterIdentity(clusterID);
    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          mothershipDestroyProviderClusterMachines(coro,
                                                   *provider,
                                                   targetClusterUUID,
                                                   destroyed,
                                                   completed,
                                                   &failure,
                                                   skipCloudIDs, foundMachine);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }
  });
  if (ran == false && failure.empty())
  {
    failure.assign("GCP cluster destroy host Ring unavailable"_ctv);
  }
  return ran && providerCreated && completed && failure.empty();
}

static inline bool mothershipRunGcpMachineTagJob(
    MothershipHostRingRuntime& runtime,
    const MothershipProviderCredential& credential,
    const ProdigyRuntimeEnvironmentConfig& sourceEnvironment,
    uint128_t clusterUUID,
    const Vector<ClusterMachine>& machines,
    String& failure,
    MultiCurlClient::TimePoint deadline)
{
  failure.clear();
  if (sourceEnvironment.kind != ProdigyEnvironmentKind::gcp || clusterUUID == 0)
  {
    failure.assign("gcp machine tag job requires provider scope and cluster UUID"_ctv);
    return false;
  }

  ProdigyRuntimeEnvironmentConfig jobEnvironment;
  if (MothershipProviderCredentialRegistry::prepareGcpRingRuntimeEnvironment(
          credential,
          sourceEnvironment,
          jobEnvironment,
          &failure,
          deadline) == false)
  {
    return false;
  }

  bool providerCreated = false;
  bool tagged = false;
  const bool ran = runtime.run([&](ProdigyProviderServices services, CoroutineStack *coro) -> void {
    services.operationDeadline = deadline;
    std::unique_ptr<BrainIaaS> provider = prodigyCreateProviderBrainIaaS(jobEnvironment, services);
    providerCreated = provider != nullptr;
    if (providerCreated == false)
    {
      failure.assign("failed to construct GCP provider for machine tagging"_ctv);
      co_return;
    }
    provider->configureRuntimeEnvironment(jobEnvironment);
    provider->configureClusterIdentity(clusterUUID);
    tagged = true;
    for (const ClusterMachine& machine : machines)
    {
      tagged = false;
      if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
            prodigyEnsureCloudMachineTagged(coro,
                                            *provider,
                                            clusterUUID,
                                            machine,
                                            tagged,
                                            &failure);
          }))
      {
        co_await coro->suspendAtIndex(suspendIndex);
      }
      if (tagged == false)
      {
        co_return;
      }
    }
  });
  if (ran == false && failure.empty())
  {
    failure.assign("GCP machine tag host Ring unavailable"_ctv);
  }
  return ran && providerCreated && tagged && failure.empty();
}

// Destroys exactly cloudIDs, for every provider.  Every provider runs its
// job on the host Ring, so its API transport has the Ring's HTTP and delay
// services: a provider built without them (AWS, Azure) cannot send a
// request.
template <typename Runtime>
static inline bool mothershipRunProviderMachineDestroyJob(
    Runtime& runtime,
    const MothershipProviderCredential& credential,
    const ProdigyRuntimeEnvironmentConfig& environment,
    uint128_t clusterUUID,
    const Vector<String>& cloudIDs,
    String& failure,
    MultiCurlClient::TimePoint deadline)
{
  failure.clear();
  if (!clusterUUID)
  {
    failure.assign("cluster machine destroy requires cluster identity"_ctv);
    return false;
  }
  if (cloudIDs.empty())
  {
    return true;
  }
  if (environment.kind == ProdigyEnvironmentKind::gcp)
  {
    return mothershipRunGcpMachineDestroyJob(runtime, credential, environment, clusterUUID, cloudIDs, failure, deadline);
  }
  return mothershipRunProviderHostJob(
      runtime, environment, deadline, "exact cluster machine destroy", failure,
      [&](CoroutineStack *coro, BrainIaaS& provider, bool& completed, String& jobFailure) -> void {
        provider.configureClusterIdentity(clusterUUID);
        if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
              mothershipDestroyProviderMachines(coro, provider, cloudIDs, completed, &jobFailure);
            }))
        {
          co_await coro->suspendAtIndex(suspendIndex);
        }
      });
}

// Deletes one elastic address the cluster allocated; one that is already gone
// is a success. The provider refuses if the name now means another address.
template <typename Runtime>
static inline bool mothershipRunProviderElasticReleaseJob(
    Runtime& runtime,
    const MothershipProviderCredential& credential,
    const ProdigyRuntimeEnvironmentConfig& sourceEnvironment,
    uint128_t clusterUUID,
    const DistributableExternalSubnet& prefix,
    String& failure,
    MultiCurlClient::TimePoint deadline)
{
  failure.clear();
  ProdigyRuntimeEnvironmentConfig environment = sourceEnvironment;
  if (sourceEnvironment.kind == ProdigyEnvironmentKind::gcp &&
      MothershipProviderCredentialRegistry::prepareGcpRingRuntimeEnvironment(
          credential, sourceEnvironment, environment, &failure, deadline) == false)
  {
    return false;
  }
  ProviderElasticAddressRelease release = {};
  while (release.transactionNonce == 0) release.transactionNonce = Random::generateNumberWithNBits<128, uint128_t>();
  release.kind = prefix.kind;
  release.assignedPrefix = prefix.subnet;
  release.allocationID.assign(prefix.providerAllocationID);
  release.associationID.assign(prefix.providerAssociationID);
  release.releaseOnRemove = prefix.releaseOnRemove;
  return mothershipRunProviderHostJob(
      runtime, environment, deadline, "elastic address release", failure,
      [&](CoroutineStack *coro, BrainIaaS& provider, bool& completed, String& jobFailure) -> void {
        provider.configureClusterIdentity(clusterUUID);
        if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
              provider.releaseProviderElasticAddress(coro, release, jobFailure);
            }))
        {
          co_await coro->suspendAtIndex(suspendIndex);
        }
        completed = jobFailure.empty();
      });
}

// Sweep tagged machines on the host Ring, leaving excluded identities alone.
template <typename Runtime>
static inline bool mothershipRunProviderClusterSweepJob(
    Runtime& runtime,
    const MothershipProviderCredential& credential,
    const ProdigyRuntimeEnvironmentConfig& environment,
    const String& clusterUUID,
    uint32_t& destroyed,
    String& failure,
    MultiCurlClient::TimePoint deadline,
    const Vector<String>& skipCloudIDs = {}, bool *foundMachine = nullptr)
{
  destroyed = 0;
  failure.clear();
  uint128_t clusterID = 0;
  if (!prodigyParseCanonicalHex128(clusterUUID, clusterID))
  {
    failure.assign("cluster sweep requires canonical cluster UUID"_ctv);
    return false;
  }
  if (environment.kind == ProdigyEnvironmentKind::gcp)
  {
    return mothershipRunGcpClusterDestroyJob(runtime, credential, environment, clusterUUID, destroyed, failure, deadline, skipCloudIDs, foundMachine);
  }
  return mothershipRunProviderHostJob(
      runtime, environment, deadline, "cluster destroy", failure,
      [&](CoroutineStack *coro, BrainIaaS& provider, bool& completed, String& jobFailure) -> void {
        provider.configureClusterIdentity(clusterID);
        if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
              mothershipDestroyProviderClusterMachines(coro, provider, clusterUUID, destroyed, completed, &jobFailure, skipCloudIDs, foundMachine);
            }))
        {
          co_await coro->suspendAtIndex(suspendIndex);
        }
      });
}

// Rolls back a created seed.  The tag sweep, allowed only when no adopted
// machine can carry the cluster tag, is best effort and leaves time for the
// exact deletion that proves the seed absent.
template <typename Runtime>
static inline bool mothershipRunCreatedSeedDestroyJob(
    Runtime& runtime,
    const MothershipProviderCredential& credential,
    const ProdigyRuntimeEnvironmentConfig& environment,
    uint128_t clusterUUID,
    const String& seedCloudID,
    bool sweepClusterTag,
    String& failure,
    MultiCurlClient::TimePoint cleanupDeadline)
{
  String sweepFailure = {};
  if (sweepClusterTag)
  {
    uint32_t swept = 0;
    String clusterTag = {};
    prodigyRenderClusterUUIDTagValue(clusterUUID, clusterTag);
    (void)mothershipRunProviderClusterSweepJob(runtime, credential, environment, clusterTag, swept, sweepFailure,
                                               cleanupDeadline - std::chrono::minutes(3));
  }
  Vector<String> seedCloudIDs = {};
  seedCloudIDs.push_back(seedCloudID);
  if (mothershipRunProviderMachineDestroyJob(runtime, credential, environment, clusterUUID, seedCloudIDs, failure, cleanupDeadline))
  {
    return true;
  }
  if (sweepFailure.empty() == false)
  {
    failure.append("; bulk cleanup also failed: "_ctv);
    failure.append(sweepFailure);
  }
  return false;
}
