#pragma once

#include <macros/bytes.h>
#include <prodigy/types.h>
#include <services/bitsery.h>
#include <networking/time.h>
#include <networking/ip.h>
#include <networking/msg.h>
#include <networking/pool.h>
#include <networking/socket.h>
#include <prodigy/host.device.h>
#include <prodigy/host.http.operation.h>
#include <prodigy/host.delay.operation.h>
#include <prodigy/host.async.task.h>
#include <openssl/evp.h>
#include <chrono>
#include <cstdio>
#include <mutex>
#include <vector>

class CoroutineStack;
class Machine;
class BrainView;

class ProviderElasticAddressRequest
{
public:

  String cloudID;
  ExternalAddressFamily family = ExternalAddressFamily::ipv4;
  ElasticPrefixIntent intent = ElasticPrefixIntent::any;
  String requestedAddress;
  String providerPool;
  IPPrefix deliveryPrefix;
};

class ProviderElasticAddressAssignment
{
public:

  IPPrefix assignedPrefix;
  IPPrefix deliveryPrefix;
  String allocationID;
  String associationID;
  bool releaseOnRemove = false;
};

class ProviderElasticAddressRelease
{
public:

  uint128_t transactionNonce = 0;
  RoutablePrefixKind kind = RoutablePrefixKind::elastic;
  IPPrefix assignedPrefix;
  String allocationID;
  String associationID;
  bool releaseOnRemove = false;
};

class ProviderElasticAddressPlan
{
public:

  constexpr static uint32_t maximumBytes = 32_KB;

  String opaque;
};

class ProviderElasticAddressPlanBinding
{
public:

  constexpr static uint8_t currentVersion = 1;

  uint8_t version = currentVersion;
  uint128_t transactionNonce = 0;
  String cloudID;
  ExternalAddressFamily family = ExternalAddressFamily::ipv4;
  ElasticPrefixIntent intent = ElasticPrefixIntent::any;
  String requestedAddress;
  String providerPool;
  IPPrefix deliveryPrefix;
  String providerPlan;
};

template <typename S>
static void serialize(S&& serializer, ProviderElasticAddressPlanBinding& binding)
{
  serializer.value1b(binding.version);
  serializer.value16b(binding.transactionNonce);
  serializer.text1b(binding.cloudID, UINT32_MAX);
  serializer.value1b(binding.family);
  serializer.value1b(binding.intent);
  serializer.text1b(binding.requestedAddress, UINT32_MAX);
  serializer.text1b(binding.providerPool, UINT32_MAX);
  serializer.object(binding.deliveryPrefix);
  serializer.text1b(binding.providerPlan, UINT32_MAX);
}

// The sweep may resume after its caller's skip vector or input frame expires.
// String copies can still be views, so own the bytes as well as the vector.
static inline Vector<String> prodigyOwnSweepExclusions(const Vector<String>& exclusions)
{
  Vector<String> result;
  result.reserve(exclusions.size());
  for (const String& id : exclusions) result.emplace_back().assign(id);
  return result;
}

// Whether a cluster sweep was asked to leave this cloud ID alone.
static inline bool prodigyCloudIDSkipped(const Vector<String>& skipCloudIDs, std::string_view cloudID)
{
  for (const String& skip : skipCloudIDs)
  {
    if (std::string_view(reinterpret_cast<const char *>(skip.data()), size_t(skip.size())) == cloudID)
    {
      return true;
    }
  }
  return false;
}

static inline bool prodigyComputeElasticAddressPlanBindingDigest(
    const ProviderElasticAddressPlan& plan,
    const ProviderElasticAddressRequest& request,
    uint128_t transactionNonce,
    String& digest)
{
  digest.clear();
  if (transactionNonce == 0 || request.cloudID.empty() ||
      request.cloudID.size() > 4_KB || request.requestedAddress.size() > 4_KB ||
      request.providerPool.size() > 4_KB ||
      (request.family != ExternalAddressFamily::ipv4 &&
       request.family != ExternalAddressFamily::ipv6) ||
      elasticPrefixIntentIsValid(request.intent) == false ||
      request.deliveryPrefix.network.isNull() ||
      request.deliveryPrefix.network.is6 != (request.family == ExternalAddressFamily::ipv6) ||
      request.deliveryPrefix.cidr != (request.family == ExternalAddressFamily::ipv6 ? 128 : 32) ||
      request.deliveryPrefix.equals(request.deliveryPrefix.canonicalized()) == false ||
      plan.opaque.empty() || plan.opaque.size() > ProviderElasticAddressPlan::maximumBytes)
  {
    return false;
  }

  ProviderElasticAddressPlanBinding binding;
  binding.transactionNonce = transactionNonce;
  binding.cloudID.assign(request.cloudID);
  binding.family = request.family;
  binding.intent = request.intent;
  binding.requestedAddress.assign(request.requestedAddress);
  binding.providerPool.assign(request.providerPool);
  binding.deliveryPrefix = request.deliveryPrefix;
  binding.providerPlan.assign(plan.opaque);
  String material;
  BitseryEngine::serialize(material, binding);

  uint8_t rawDigest[EVP_MAX_MD_SIZE];
  unsigned int rawDigestSize = 0;
  EVP_MD_CTX *context = EVP_MD_CTX_new();
  const bool ok = context != nullptr &&
                  EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
                  EVP_DigestUpdate(context, material.data(), size_t(material.size())) == 1 &&
                  EVP_DigestFinal_ex(context, rawDigest, &rawDigestSize) == 1 &&
                  rawDigestSize == 32;
  if (context != nullptr)
  {
    EVP_MD_CTX_free(context);
  }
  if (ok == false)
  {
    return false;
  }

  constexpr static char hex[] = "0123456789abcdef";
  digest.reserve(64);
  for (uint32_t index = 0; index < rawDigestSize; ++index)
  {
    digest.append(hex[rawDigest[index] >> 4]);
    digest.append(hex[rawDigest[index] & 0x0f]);
  }
  return true;
}

static inline bool prodigyValidateElasticAddressPlanBinding(
    const ProviderElasticAddressPlan& plan,
    const ProviderElasticAddressRequest& request,
    uint128_t transactionNonce,
    const String& expectedDigest)
{
  String actualDigest;
  return expectedDigest.size() == 64 &&
         prodigyComputeElasticAddressPlanBindingDigest(plan, request, transactionNonce,
                                                       actualDigest) &&
         actualDigest.equals(expectedDigest);
}

class ProdigyProviderServices {
public:

  ProdigyHostHttpSubmission http;
  ProdigyHostDelayOperation::Submission delay;
  std::chrono::steady_clock::time_point operationDeadline = std::chrono::steady_clock::time_point::max();
};

class BrainIaaSClusterCreatePreflight {
public:

  Vector<MachineConfig> configs;
  String gcpServiceAccountEmail;
  String gcpNetwork;
  String gcpSubnetwork;
  String azureManagedIdentityResourceID;
  // Receives what a preflight that passed could not check.
  String *notChecked = nullptr;
};

class BrainIaaSMachineProvisioningProgressSink {
public:

  virtual ~BrainIaaSMachineProvisioningProgressSink() = default;
  virtual void reportMachineProvisioningAccepted(const String& cloudID)
  {
    (void)cloudID;
  }
  virtual void reportMachineProvisioned(const Machine& machine)
  {
    (void)machine;
  }
  // A ready machine is offered to the caller. Return true only when the
  // caller has journaled it as a cluster member, so it stays the caller's
  // even if the rest of the batch fails. A provider rolls back every machine
  // whose offer returned false, exactly as if it had never been reported.
  virtual bool adoptProvisionedMachine(const Machine& machine)
  {
    reportMachineProvisioned(machine);
    return false;
  }
  virtual void reportMachineProvisioningProgress(const Vector<MachineProvisioningProgress>& progress) = 0;
};

class BrainIaaSMachineProvisioningProgressReporter {
private:

  BrainIaaSMachineProvisioningProgressSink *sink = nullptr;
  // Sink owners lend stack-backed callbacks to a provider spin.  Registration
  // and invocation share this lock so configureSink(nullptr) is a quiescence
  // barrier: it cannot return while an in-flight provider callback still owns
  // the borrowed sink.
  std::mutex sinkMutex;
  Vector<MachineProvisioningProgress> progress;
  int64_t nextEmitAtMs = 0;

  static bool matchesIdentity(const MachineProvisioningProgress& candidate, const String& providerName, const String& cloudID)
  {
    if (cloudID.size() > 0 && candidate.cloud.cloudID.size() > 0)
    {
      return candidate.cloud.cloudID.equals(cloudID);
    }

    if (providerName.size() > 0 && candidate.providerName.size() > 0)
    {
      return candidate.providerName.equals(providerName);
    }

    return false;
  }

public:

  void configureSink(BrainIaaSMachineProvisioningProgressSink *progressSink)
  {
    std::lock_guard<std::mutex> lock(sinkMutex);
    sink = progressSink;
  }

  bool hasSink()
  {
    std::lock_guard<std::mutex> lock(sinkMutex);
    return sink != nullptr;
  }

  MachineProvisioningProgress& upsert(const String& schema, const String& providerMachineType, const String& providerName, const String& cloudID)
  {
    for (MachineProvisioningProgress& candidate : progress)
    {
      if (matchesIdentity(candidate, providerName, cloudID))
      {
        if (schema.size() > 0)
        {
          candidate.cloud.schema = schema;
        }
        if (providerMachineType.size() > 0)
        {
          candidate.cloud.providerMachineType = providerMachineType;
        }
        if (providerName.size() > 0)
        {
          candidate.providerName = providerName;
        }
        if (cloudID.size() > 0)
        {
          candidate.cloud.cloudID = cloudID;
        }
        return candidate;
      }
    }

    MachineProvisioningProgress& created = progress.emplace_back();
    created.cloud.schema = schema;
    created.cloud.providerMachineType = providerMachineType;
    created.providerName = providerName;
    created.cloud.cloudID = cloudID;
    return created;
  }

  void emitMaybe(int64_t nowMs, int64_t intervalMs = 15'000)
  {
    std::lock_guard<std::mutex> lock(sinkMutex);
    if (sink == nullptr || progress.empty())
    {
      return;
    }

    if (nextEmitAtMs == 0 || nowMs >= nextEmitAtMs)
    {
      sink->reportMachineProvisioningProgress(progress);
      nextEmitAtMs = nowMs + intervalMs;
    }
  }

  void emitNow(void)
  {
    std::lock_guard<std::mutex> lock(sinkMutex);
    if (sink != nullptr && progress.empty() == false)
    {
      sink->reportMachineProvisioningProgress(progress);
    }
  }

  void notifyMachineProvisioningAccepted(const String& cloudID)
  {
    std::lock_guard<std::mutex> lock(sinkMutex);
    if (sink != nullptr && cloudID.size() > 0)
    {
      sink->reportMachineProvisioningAccepted(cloudID);
    }
  }

  // Returns whether the sink took ownership of the machine.
  bool notifyMachineProvisioned(const Machine& machine)
  {
    std::lock_guard<std::mutex> lock(sinkMutex);
    if (sink != nullptr)
    {
#if PRODIGY_DEBUG
      std::fprintf(stderr,
                   "iaas provisioning notify-provisioned sink=%p machine=%p\n",
                   static_cast<void *>(sink),
                   static_cast<const void *>(&machine));
#endif
      return sink->adoptProvisionedMachine(machine);
    }
    return false;
  }
};

// Owned by one caller's coroutine through completion. No mutable provider
// slot can be overwritten by another launch while this one is suspended.
class BrainIaaSProvisioningCall {
  bool completed = false;

public:
  const uint128_t clusterUUID;
  const uint64_t operationID;
  const uint32_t instructionIndex;
  BrainIaaSMachineProvisioningProgressReporter progress;

  BrainIaaSProvisioningCall(uint128_t cluster, uint64_t operation, uint32_t index,
                            BrainIaaSMachineProvisioningProgressSink *sink = nullptr)
      : clusterUUID(cluster), operationID(operation), instructionIndex(index)
  {
    progress.configureSink(sink);
  }

  ~BrainIaaSProvisioningCall() { progress.configureSink(nullptr); }

  // The provider resolves the final body first. Persist the whole instruction
  // once and give each outbound request exactly one last authority check.
  using PurchaseRows = std::vector<ProdigyPurchaseAttempt>;
  using PurchaseReceipt = std::function<void(bool)>;
  using PreparePurchase = std::function<void(const PurchaseRows&, PurchaseReceipt)>;

private:
  CoroutineStack *purchaseStack = nullptr;
  PreparePurchase prepare;
  std::function<bool()> current;
  std::vector<uint32_t> ordinals;
  size_t taken = 0;
  bool submitted = false;
  bool permitted = false;

public:
  void bindPurchase(CoroutineStack& stack, PreparePurchase save, std::function<bool()> validate)
  {
    purchaseStack = &stack;
    prepare = std::move(save);
    current = std::move(validate);
  }

  bool purchaseBound() const { return purchaseStack != nullptr; }

  ProdigyHostTask<bool> preparePurchase(const PurchaseRows& attempts)
  {
    if (!purchaseBound() || !prepare || !current || submitted || attempts.empty()) co_return false;
    submitted = true;
    for (const auto& attempt : attempts) ordinals.push_back(attempt.ordinal);
    // Register the actual provider stack before returning to its caller.
    // A naked HostCompletion would not increment its suspension generation.
    struct Receipt { bool done = false, ok = false; CoroutineStack *wake = nullptr; };
    auto receipt = std::make_shared<Receipt>();
    prepare(attempts, [weak = std::weak_ptr<Receipt>(receipt)](bool ok) {
      auto pending = weak.lock();
      if (!pending || pending->done) return;
      pending->done = true;
      pending->ok = ok;
      if (pending->wake) pending->wake->co_consume();
    });
    if (!receipt->done)
    {
      receipt->wake = purchaseStack;
      co_await ProdigyHostSuspend(*purchaseStack);
      receipt->wake = nullptr;
    }
    permitted = receipt->done && receipt->ok;
    co_return permitted;
  }

  bool takePurchasePermit(uint32_t ordinal)
  {
    if (!permitted || taken >= ordinals.size() || ordinals[taken] != ordinal || !current())
    {
      permitted = false;
      return false;
    }
    ++taken;
    return true;
  }

  bool purchaseIssued() const { return permitted && taken == ordinals.size(); }

  // No permit was consumed, so no purchase request left this call. A provider
  // takes a permit immediately before its single send of each request.
  bool purchaseUnsent() const { return taken == 0; }

  // An error alone is not a settlement. Only a known outcome (including
  // confirmed compensation) releases the matching durable reservation.
  void settle() { completed = true; }
  bool settled() const { return completed; }
};

// What the operator reads whenever a cluster without a provider would have to
// grow beyond the machines it lists.
static constexpr auto prodigyNoProviderToBuyFrom =
    "this cluster has no provider to buy machines from; add a machine that you own with setClusterMachines"_ctv;

class BrainIaaS {
protected:

  ProdigyProviderServices providerServices;

  // The canonical membership value (the assignItoh form of the cluster UUID)
  // that every provider writes on the machines it creates. Once configured,
  // inventory, brain discovery, reboot and destroy act only on
  // machines carrying it, so two clusters sharing one account and region can
  // never adopt, reboot or destroy each other's machines. Empty means the
  // caller is not a cluster (account-wide Mothership tooling).
  String clusterMembershipValue;

public:

  virtual void configureClusterIdentity(uint128_t clusterUUID)
  {
    clusterMembershipValue.clear();
    if (clusterUUID != 0)
    {
      clusterMembershipValue.assignItoh(clusterUUID);
    }
  }

  const String& clusterIdentity(void) const
  {
    return clusterMembershipValue;
  }

  struct MachineInventoryBinding {
    uint64_t generation = 0;
    bool cloud = false; // new cloud work may start on this binding
    // Work that already started stays bound while no new work may start.
    bool operator==(const MachineInventoryBinding& other) const { return generation == other.generation; }
  };

  // An uninstrumented provider can supply local data only.
  virtual MachineInventoryBinding machineInventoryBinding() const { return {1, false}; }

  virtual ~BrainIaaS() = default;

  void configureProviderServices(ProdigyProviderServices services)
  {
    providerServices = services;
  }

  virtual void boot(void) = 0;
  virtual void configureRuntimeEnvironment(const ProdigyRuntimeEnvironmentConfig& config)
  {
    (void)config;
  }

  virtual void configureBootstrapSSHAccess(const String& user, const Vault::SSHKeyPackage& keyPackage, const Vault::SSHKeyPackage& hostKeyPackage, const String& privateKeyPath)
  {
    (void)user;
    (void)keyPackage;
    (void)hostKeyPackage;
    (void)privateKeyPath;
  }

  virtual bool supportsDurableProvisioningRetryIdentity(void) const
  {
    return false;
  }
  virtual bool resolveLocalBrainPeerAddress(IPAddress& address, String& addressText) const
  {
    address = {};
    addressText.clear();
    return false;
  }
  virtual bool bgpEnabledForEnvironment(void) const
  {
    return false;
  }
  virtual void inferMachineSchemaCpuCapability(CoroutineStack *coro, const MachineConfig& config, MachineSchemaCpuCapability& capability, String& error)
  {
    (void)coro;
    (void)config;
    capability = {};
    error.assign("inferMachineSchemaCpuCapability not implemented"_ctv);
  }
  virtual bool supportsAuthoritativeMachineSchemaCpuCapabilityInference(void) const
  {
    return false;
  }
  virtual void preflightClusterCreate(CoroutineStack *coro, const BrainIaaSClusterCreatePreflight& preflight, String& error)
  {
    (void)coro;
    (void)preflight;
    error.clear();
  }
  // Context-free adapters are local/test providers only. Cloud providers
  // implement the call-bound entry and reject unbound provisioning.
  virtual void spinMachines(CoroutineStack *, MachineLifetime, const MachineConfig&, uint32_t,
                            bytell_hash_set<Machine *>&, String& error)
  {
    error.assign("machine provisioning requires an operation context"_ctv);
  }
  virtual void spinMachinesForCall(BrainIaaSProvisioningCall&, CoroutineStack *coro, MachineLifetime lifetime,
                                   const MachineConfig& config, uint32_t count, bool,
                                   bytell_hash_set<Machine *>& newMachines, String& error)
  {
    spinMachines(coro, lifetime, config, count, newMachines, error);
  }
  virtual void getMachines(CoroutineStack *coro, const String& metro, bytell_hash_set<Machine *>& machines, String& failure) = 0;
  virtual void getBrains(CoroutineStack *coro, uint128_t selfUUID, bool& selfIsBrain, bytell_hash_set<BrainView *>& brains, String& failure) = 0;
  virtual void hardRebootMachine(CoroutineStack *coro, const String& cloudID, String& failure) = 0;
  virtual void reportHardwareFailure(uint128_t uuid, const String& report) = 0;
  virtual bool hasActiveControlOperations(void) const
  {
    return false;
  }
  virtual bool beginElasticAddressOperationBatch(void)
  {
    return true;
  }
  virtual void endElasticAddressOperationBatch(void)
  {}
  virtual bool supportsTransactionalElasticAddresses(void) const
  {
    return false;
  }
  virtual bool validateProviderElasticAddressPlan(const ProviderElasticAddressPlan& plan,
                                                  const ProviderElasticAddressRequest& request,
                                                  uint128_t transactionNonce) const
  {
    (void)plan;
    (void)request;
    (void)transactionNonce;
    return false;
  }
  virtual bool setElasticAddressReleaseFenceActive(bool active)
  {
    (void)active;
    return true;
  }
  virtual bool setProviderReconfigurationFenceActive(bool active)
  {
    (void)active;
    return true;
  }
  // Names reclaimed spot machines. A provider that has already dropped a
  // machine's tags may name one of another cluster, so the caller acts only on
  // the IDs of its own machines.
  virtual void checkForSpotTerminations(CoroutineStack *coro, Vector<String>& decommissionedIDs) = 0;
  virtual void destroyMachine(CoroutineStack *coro, const String& cloudID, String& failure) = 0;
  // Exact roster only. Providers that can overlap shutdowns may wait for the
  // whole roster together, but success still confirms every requested ID.
  // One machine's failure never keeps the others running: every requested ID
  // is tried, and failure names each one that is not confirmed gone.
  virtual void destroyMachines(CoroutineStack *coro, Vector<String> cloudIDs, String& failure)
  {
    failure.reset();
    for (const String& cloudID : cloudIDs)
    {
      String machineFailure = {};
      if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
            destroyMachine(coro, cloudID, machineFailure);
          }))
      {
        co_await coro->suspendAtIndex(suspendIndex);
      }
      if (!machineFailure.empty()) noteMachineDestroyFailure(failure, cloudID, machineFailure, cloudIDs.size() > 1);
    }
  }

protected:

  // A roster's failure names the machine; a single machine's needs no name.
  static void noteMachineDestroyFailure(String& failures, const String& cloudID, const String& failure, bool roster)
  {
    if (!failures.empty()) failures.append("; "_ctv);
    if (roster)
    {
      failures.append(cloudID);
      failures.append(": "_ctv);
    }
    failures.append(failure);
  }

public:

  // Sweeps every machine of the cluster except those whose cloud IDs are in
  // skipCloudIDs: a caller that retires some machines on its own path (the
  // last Brain, a machine whose removal is still settling) keeps them out of
  // the sweep, and the sweep neither deletes nor waits for them. destroyed
  // counts only the machines the sweep itself deleted. Set foundMachine to
  // true on finding a non-excluded machine, even if deletion then fails.
  // Callers initialize it to false before the first sweep.
  virtual void destroyClusterMachines(CoroutineStack *coro, const String& clusterUUID, uint32_t& destroyed, String& error,
                                      const Vector<String>& skipCloudIDs = {}, bool *foundMachine = nullptr)
  {
    (void)coro;
    (void)clusterUUID;
    (void)skipCloudIDs;
    (void)foundMachine;
    destroyed = 0;
    error.assign("destroyClusterMachines not implemented"_ctv);
  }
  virtual void ensureProdigyMachineTags(CoroutineStack *coro,
                                        const String& clusterUUID,
                                        const String& cloudID,
                                        String& error)
  {
    (void)coro;
    (void)clusterUUID;
    (void)cloudID;
    error.clear();
  }
  // Retirement is deliberately distinct from machine destruction: adopted
  // provider machines remain allocated and may retain unrelated provider tags.
  // Implementations must first prove that cloudID still carries clusterUUID's
  // canonical membership tag before patching the exact provider machine.
  virtual void clearProdigyMachineTags(CoroutineStack *coro,
                                       const String& clusterUUID,
                                       const String& cloudID,
                                       String& error)
  {
    (void)coro;
    (void)clusterUUID;
    (void)cloudID;
    error.assign("provider membership tag cleanup is not implemented"_ctv);
  }
  virtual void prepareProviderElasticAddress(CoroutineStack *coro,
                                             const ProviderElasticAddressRequest& request,
                                             uint128_t transactionNonce,
                                             ProviderElasticAddressPlan& plan,
                                             String& error)
  {
    (void)coro;
    (void)request;
    (void)transactionNonce;
    plan = {};
    error.assign("prepareProviderElasticAddress not implemented"_ctv);
  }
  virtual void applyProviderElasticAddress(CoroutineStack *coro,
                                           const ProviderElasticAddressPlan& plan,
                                           ProviderElasticAddressAssignment& assignment,
                                           String& error)
  {
    (void)coro;
    (void)plan;
    assignment = {};
    error.assign("applyProviderElasticAddress not implemented"_ctv);
  }
  virtual void compensateProviderElasticAddress(CoroutineStack *coro,
                                                const ProviderElasticAddressPlan& plan,
                                                String& error)
  {
    (void)coro;
    (void)plan;
    error.assign("compensateProviderElasticAddress not implemented"_ctv);
  }
  virtual void releaseProviderElasticAddress(CoroutineStack *coro,
                                             const ProviderElasticAddressRelease& release,
                                             String& error)
  {
    (void)coro;
    (void)release;
    error.assign("releaseProviderElasticAddress not implemented"_ctv);
  }
  // Capability mask for supported machine kinds (bit 0 = bareMetal, bit 1 = vm)
  virtual uint32_t supportedMachineKindsMask() const = 0;
  virtual bool supportsAutoProvision() const
  {
    return false;
  }
  // True only for a cluster made of machines that somebody owns. An adapter
  // that merely cannot buy, such as the one used before a Brain knows its
  // environment, leaves this false.
  virtual bool hasNoProvider(void) const
  {
    return false;
  }
  virtual bool supportsIncrementalProvisioningCallbacks() const
  {
    return false;
  }
  bool supports(MachineConfig::MachineKind kind) const
  {
    uint32_t bit = (kind == MachineConfig::MachineKind::bareMetal) ? 1u : 2u;
    return (supportedMachineKindsMask() & bit) != 0u;
  }
};

// Ephemeral provider-owned gather result. This is deliberately not part of the
// serialized BGP configuration: it only tells Neuron whether a bounded local
// readiness retry can make the same provider inputs usable.
enum class NeuronBGPConfigurationRetry : uint8_t {
  none,
  waitForPublicIPv6,
  // This machine filled in its own addresses (prodigy/bgp.own.addresses.h).
  // Gather again now and then: they can change, or a route may be missing.
  followOwnAddresses
};

class NeuronIaaS {
protected:

  ProdigyProviderServices providerServices;

public:

  virtual ~NeuronIaaS() = default;

  void configureProviderServices(ProdigyProviderServices services)
  {
    providerServices = services;
  }

  virtual void gatherSelfData(CoroutineStack *coro, uint128_t& uuid, String& metro, bool& isBrain, EthDevice& eth, IPAddress& private4) = 0;

  virtual void configureRuntimeEnvironment(const ProdigyRuntimeEnvironmentConfig& config)
  {
    (void)config;
  }

  // Provider account data that is intentionally absent from the bootstrap
  // environment may need to be resolved after Brain supplies the durable
  // runtime environment.  Keep that resolution asynchronous and provider
  // owned; callers receive only readiness, never credential material.
  virtual ProdigyHostTask<bool> refreshBGPConfiguration(CoroutineStack *coro)
  {
    (void)coro;
    co_return true;
  }

  virtual NeuronBGPConfigurationRetry gatherBGPConfig(
      NeuronBGPConfig& config, EthDevice& eth, const IPAddress& private4)
  {
    (void)config;
    (void)eth;
    (void)private4;
    return NeuronBGPConfigurationRetry::none;
  }

  virtual void setLocalContainerPrefixes(const Vector<IPPrefix>& prefixes)
  {
    (void)prefixes;
  }

};
