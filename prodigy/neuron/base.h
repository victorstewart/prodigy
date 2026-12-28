#include <prodigy/containerstore.h>
#include <prodigy/container.inplace.update.h>
#include <prodigy/neuron/storage.steps.h>
#include <prodigy/container.device.map.h>
#include <prodigy/iaas/iaas.h>
#include <prodigy/machine.hardware.types.h>
#include <prodigy/runtime.environment.h>
#include <prodigy/peer.address.helpers.h>
#ifdef __linux__
#include <ebpf/program.h>
#include <prodigy/neuron/fleet.routing.h>
#endif
#include <ebpf/common/structs.h>

#pragma once

enum class NeuronTimeoutFlags : uint64_t {

  canceled = 0,
  killContainer,
  logTick,
  logGC,
  preemptCheck,
  restartContainer,
  metricsTick,
  walSync,
  resizeAdoptionTimeout,
  networkCleanup,
  bgpIPv6ReadinessRetry,
  probeContainerTCPListeners,
  healthDeadline,
  recoveryProgressRelay,
  brainControlHandshakeDeadline,
  unpinnedStateUploadMemberRetry,
  reconnectContainerControl
};

// Cloud BGP cannot be configured until the kernel has installed a usable
// global IPv6 address. Keep this deliberately finite: 1/2/4/8/16/32-second
// retries followed by nine one-minute retries cover the ten-minute provider
// provisioning window without turning an unavailable account into an
// unbounded background poll.
constexpr static uint32_t prodigyBGPIPv6ReadinessRetryMaximumAttempts = 15;
constexpr static uint32_t prodigyBGPIPv6ReadinessRetryInitialDelayMs = 1'000;
constexpr static uint32_t prodigyBGPIPv6ReadinessRetryMaximumDelayMs = 60'000;

static inline bool prodigyBGPIPv6ReadinessRetryEligible(
    bool providerReady, const NeuronBGPConfig& config,
    NeuronBGPConfigurationRetry configurationRetry, uint32_t attempts)
{
  return providerReady && config.enabled == false &&
         configurationRetry == NeuronBGPConfigurationRetry::waitForPublicIPv6 &&
         attempts < prodigyBGPIPv6ReadinessRetryMaximumAttempts;
}

// A NeuronTopic::hardwareFailure report with one of these prefixes says that
// the machine still works, and why its Brain has to act. A Brain older than
// the prefix takes it for a hardware failure.
//
// No update command ran, and the machine is as it was:
constexpr static char prodigyOSUpdateNotStartedPrefix[] = "OS update not started: ";
// Containers can no longer store anything here:
constexpr static char prodigyStorageFailurePrefix[] = "container storage failed: ";

static inline void prodigyOSUpdateNotStartedReport(const String& reason, String& report)
{
  report.assign(prodigyOSUpdateNotStartedPrefix);
  report.append(reason);
}

static inline void prodigyStorageFailureReport(const String& reason, String& report)
{
  report.assign(prodigyStorageFailurePrefix);
  report.append(reason);
}

template <uint64_t N>
static inline bool prodigyReportHasPrefix(const String& report, const char (&prefix)[N])
{
  return report.size() >= N - 1 && memcmp(report.data(), prefix, N - 1) == 0;
}

// Leaves the reason alone in reason when the report is one.
static inline bool prodigyOSUpdateNotStarted(const String& report, String& reason)
{
  constexpr uint64_t prefixBytes = sizeof(prodigyOSUpdateNotStartedPrefix) - 1;
  if (!prodigyReportHasPrefix(report, prodigyOSUpdateNotStartedPrefix)) return false;
  reason.clear();
  reason.append(report.data() + prefixBytes, report.size() - prefixBytes);
  return true;
}

static inline bool prodigyStorageFailed(const String& report)
{
  return prodigyReportHasPrefix(report, prodigyStorageFailurePrefix);
}

static inline uint32_t prodigyBGPIPv6ReadinessRetryDelayMs(uint32_t attempts)
{
  // The caller checks the attempt cap; retain the delay cap for robustness.
  if (attempts >= 6)
  {
    return prodigyBGPIPv6ReadinessRetryMaximumDelayMs;
  }
  return prodigyBGPIPv6ReadinessRetryInitialDelayMs << attempts;
}

class Container;
class ContainerPlan;
class TaskTermination;
class SwitchboardOverlayRoutingConfig;

class NeuronBase {
public:

  uint128_t uuid;
  uint32_t lcoreCount = 0;
  // Retained containers book their cores here before the first launch reads
  // the machine's CPU set, so the table starts empty.
  uint16_t lcores[256] = {}; // 0 = available, else count of consequentialy taken cores
  // Topology and placement helpers
  uint16_t lcoreNode[256]; // NUMA node id per lcore
  uint16_t lcoreSibling[256]; // SMT sibling lcore id (or self if unknown)
  uint16_t nodeCount = 1; // number of NUMA nodes detected
  uint16_t lastPlacePerNode[16] = {0}; // Next-Fit rotation per node (up to 16 nodes)
  double perCoreUtil[256] = {0.0}; // rolling avg per-core utilization estimate
  double nodeLoad[16] = {0.0}; // rolling avg per-node load
  bytell_hash_map<uint128_t, Container *> containers;

  // Only the Ring plans storage and publishes changes in mount availability.
  ProdigyStorageSteps storageSteps;
  Vector<String> silentStorageMounts;
  bool storageMountSilent(const String& path) const
  {
    for (const String& mount : silentStorageMounts)
      if (mount.equals(path)) return true;
    return false;
  }
  virtual void planStorageMount(const String&) {}

  // A spin coroutine can await its artifact before pushContainer publishes a
  // live Container. Preserve the canonical UUID and plan across that gap.
  bytell_hash_map<uint128_t, ContainerPlan> pendingContainerLaunchPlans;
  bytell_hash_map<uint128_t, uint64_t> pendingContainerLaunchGenerations;
  // A terminal lifecycle decision can overtake an already queued spin frame.
  // Keep that UUID retired for the current Brain-control generation so the
  // stale frame cannot publish an owner after Brain removes its canonical view.
  constexpr static uint32_t maximumTerminalContainerLaunchUUIDs = 4096;
  struct TerminalContainerLaunch {
    uint64_t generation = 0; // the control generation that last retired it
    uint64_t order = 0;
  };
  bytell_hash_map<uint128_t, TerminalContainerLaunch> terminalContainerLaunchUUIDs;
  uint64_t terminalContainerLaunchOrder = 0;
  uint64_t containerLaunchControlGeneration = 1;

  bytell_hash_map<uint128_t, Container *> quarantinedContainerNetworks;
  bytell_hash_map<pid_t, Container *> containerByPid;

  // A container keeps one PID entry at a time. Restarts replace the process,
  // so any entry still naming this container for another PID is stale: once
  // the container is freed, a reused PID would dereference freed memory.
  void forgetContainerProcessIDs(const Container *container)
  {
    for (auto it = containerByPid.begin(); it != containerByPid.end();)
    {
      if (it->second == container)
      {
        it = containerByPid.erase(it);
      }
      else
      {
        ++it;
      }
    }
  }

  void bindContainerProcessID(Container *container, pid_t pid)
  {
    forgetContainerProcessIDs(container);
    if (pid > 0)
    {
      containerByPid.insert_or_assign(pid, container);
    }
  }

  // A cloned process whose container is not published yet, by PID. The start
  // that cloned it suspends on the Ring before publication, and the machine's
  // inventory must account for the process meanwhile.
  struct StartingContainerProcess {
    uint128_t uuid = 0;
    String name;
    // Its start gave up and killed it. The kernel can take a while to finish
    // the kill, and until the reaper has it nothing else accounts for it.
    bool abandoned = false;
  };
  bytell_hash_map<pid_t, StartingContainerProcess> startingContainerProcesses;

  void noteStartingContainerProcess(pid_t pid, uint128_t uuid, const String& name)
  {
    StartingContainerProcess process = {};
    process.uuid = uuid;
    process.name.assign(name);
    startingContainerProcesses.insert_or_assign(pid, std::move(process));
  }

  // The start ended. An abandoned child stays recorded until it is reaped.
  void forgetStartingContainerProcess(pid_t pid)
  {
    auto starting = startingContainerProcesses.find(pid);
    if (starting != startingContainerProcesses.end() && starting->second.abandoned == false)
    {
      startingContainerProcesses.erase(starting);
    }
  }

  void abandonStartingContainerProcess(pid_t pid)
  {
    auto starting = startingContainerProcesses.find(pid);
    if (starting != startingContainerProcesses.end()) starting->second.abandoned = true;
  }

  void reapedStartingContainerProcess(pid_t pid)
  {
    auto starting = startingContainerProcesses.find(pid);
    if (starting != startingContainerProcesses.end() && starting->second.abandoned)
    {
      startingContainerProcesses.erase(starting);
    }
  }

  bytell_hash_set<uint128_t> statefulCrashed; // waiting on word from the brain what to do with the data

  EthDevice eth;
  uint32_t configuredInterContainerMTU = 0;
  bool configuredFakeIpv4Boundary = false;
  BPFProgram *tcx_ingress_program = nullptr;
  BPFProgram *tcx_egress_program = nullptr;
  ProdigyContainerDeviceMapCoordinator containerDeviceMaps;
  TimeoutPacket containerNetworkCleanupTick;
  bool containerNetworkCleanupTickQueued = false;
  struct local_container_subnet6 lcsubnet6 = {};
#ifdef __linux__
  ProdigyFleetDatapath fleetDatapath;
#endif

  String metro;
  IPAddress private4;
  IPAddress gateway4;
  int64_t gatewayAnsweredMs = 0; // since boot
  String kernel;
  String osID;
  String osVersionID;
  int64_t bootTimeMs = 0;
  String processInstance = {};

  uint8_t datacenterUniqueTag(void)
  {
    return lcsubnet6.dpfx;
  }

  uint32_t desiredInterContainerMTU(void) const
  {
    return configuredInterContainerMTU > 0 ? configuredInterContainerMTU : eth.mtu;
  }

  uint32_t controlPlaneTCPMaxSegmentSize(int family) const
  {
    return prodigyTCPMaxSegmentSizeForMTU(desiredInterContainerMTU(), family);
  }

  bool haveFragments(void)
  {
    return (lcsubnet6.dpfx != 0);
  }

  IPPrefix generateAddress(const struct container_network_subnet6_prefix& subnet, uint8_t fragment, uint8_t cidr)
  {
    IPPrefix address;
    address.cidr = cidr;
    address.network.is6 = true;
    memcpy(address.network.v6, subnet.value, 11);
    memcpy(address.network.v6 + 11, &lcsubnet6.dpfx, 1);
    memcpy(address.network.v6 + 12, lcsubnet6.mpfx, 3);
    memcpy(address.network.v6 + 15, &fragment, 1);

    return address;
  }

  uint64_t beginPendingContainerLaunch(const ContainerPlan& plan)
  {
    if (plan.uuid == 0 || terminalContainerLaunchUUIDs.contains(plan.uuid) ||
        containers.contains(plan.uuid) || pendingContainerLaunchPlans.contains(plan.uuid) ||
        containerRestartInFlight(plan.uuid))
    {
      return 0;
    }
    pendingContainerLaunchPlans.insert_or_assign(plan.uuid, plan);
    pendingContainerLaunchGenerations.insert_or_assign(plan.uuid, containerLaunchControlGeneration);
    return containerLaunchControlGeneration;
  }

  bool finishPendingContainerLaunch(uint128_t uuid, uint64_t admissionGeneration)
  {
    auto found = pendingContainerLaunchGenerations.find(uuid);
    if (admissionGeneration == 0 || found == pendingContainerLaunchGenerations.end() ||
        found->second != admissionGeneration)
    {
      return false;
    }
    if (admissionGeneration != containerLaunchControlGeneration)
    {
      // The old worker owns its private cgroup/rootfs until its scope has
      // completed cleanup.  Keep the UUID reserved after that drain so an
      // authenticated replacement replay can start only once it is safe.
      found->second = 0;
      pendingContainerLaunchDrained(uuid);
      return true;
    }
    pendingContainerLaunchGenerations.erase(found);
    auto pending = pendingContainerLaunchPlans.find(uuid);
    if (pending == pendingContainerLaunchPlans.end()) return true;
    const ApplicationLifetime lifetime = pending->second.lifetime;
    pendingContainerLaunchPlans.erase(pending);
    pendingContainerLaunchSettled(uuid, lifetime);
    return true;
  }

  bool isPendingContainerLaunch(uint128_t uuid) const
  {
    return pendingContainerLaunchPlans.contains(uuid);
  }

  bool pendingContainerLaunchIsDrained(uint128_t uuid) const
  {
    auto found = pendingContainerLaunchGenerations.find(uuid);
    return found != pendingContainerLaunchGenerations.end() && found->second == 0 &&
           pendingContainerLaunchPlans.contains(uuid);
  }

  bool rebindPendingContainerLaunchForStateUploadRestore(uint128_t uuid,
                                                         uint64_t admissionGeneration)
  {
    auto found = pendingContainerLaunchGenerations.find(uuid);
    if (admissionGeneration == 0 || found == pendingContainerLaunchGenerations.end() ||
        found->second != admissionGeneration || pendingContainerLaunchPlans.contains(uuid) == false)
    {
      return false;
    }
    found->second = containerLaunchControlGeneration;
    return true;
  }

  bool pendingContainerLaunchIsCurrent(uint128_t uuid, uint64_t admissionGeneration) const
  {
    auto found = pendingContainerLaunchGenerations.find(uuid);
    return admissionGeneration != 0 && found != pendingContainerLaunchGenerations.end() &&
           found->second == admissionGeneration &&
           admissionGeneration == containerLaunchControlGeneration &&
           pendingContainerLaunchPlans.contains(uuid) &&
           terminalContainerLaunchUUIDs.contains(uuid) == false;
  }

  bool retireContainerLaunch(uint128_t uuid)
  {
    if (uuid == 0)
    {
      return false;
    }
    if (terminalContainerLaunchUUIDs.contains(uuid) == false &&
        terminalContainerLaunchUUIDs.size() >= maximumTerminalContainerLaunchUUIDs &&
        forgetOldestSupersededContainerLaunch() == false)
    {
      return false;
    }
    TerminalContainerLaunch launch = {};
    launch.generation = containerLaunchControlGeneration;
    launch.order = ++terminalContainerLaunchOrder;
    terminalContainerLaunchUUIDs.insert_or_assign(uuid, launch);
    return true;
  }

  // Makes room in a full fence. A decision of the current control generation
  // still guards against frames queued on its stream and is never dropped; an
  // earlier generation's stream is gone, so once this Neuron owns nothing
  // under that UUID its entry has done its work.
  bool forgetOldestSupersededContainerLaunch(void)
  {
    uint128_t oldest = 0;
    uint64_t oldestOrder = 0;
    for (const auto& [uuid, launch] : terminalContainerLaunchUUIDs)
    {
      if (launch.generation == containerLaunchControlGeneration || containerCgroupOwned(uuid)) continue;
      if (oldest == 0 || launch.order < oldestOrder)
      {
        oldest = uuid;
        oldestOrder = launch.order;
      }
    }
    if (oldest == 0) return false;
    terminalContainerLaunchUUIDs.erase(oldest);
    return true;
  }

  bool isContainerLaunchRetired(uint128_t uuid) const
  {
    return terminalContainerLaunchUUIDs.contains(uuid);
  }

  // NeuronTopic::containerLaunched. A Brain at this Neuron's binary version
  // asks, after each spin, to hear when that container's process started.
  // A request that arrives while the launch is still pending is answered by
  // the launch itself; a failed launch answers through its failure report.
  // Requests belong to one Brain control generation: a new stream re-asks.
  // Zero is the ordinary UUID-only form. A question never assigns launch identity.
  bytell_hash_map<uint128_t, uint64_t> containerLaunchConfirmationRequests;

  virtual void reportPairingActivationRefused(uint128_t containerUUID, uint64_t service, bool advertisement)
  {
    (void)containerUUID;
    (void)service;
    (void)advertisement;
  }

  // Looks again which address this machine has.
  virtual void refreshPrivate4(void) {}

  virtual void ensureMetricsTickQueued(void)
  {
  }

  virtual void reportContainerLaunched(uint128_t containerUUID, uint64_t operationID = 0)
  {
    (void)containerUUID;
    (void)operationID;
  }

  // A restored UUID alone cannot attest to an initial spin.
  void noteContainerLaunched(uint128_t containerUUID, uint64_t operationID = 0)
  {
    auto request = containerLaunchConfirmationRequests.find(containerUUID);
    if (request == containerLaunchConfirmationRequests.end() || request->second != operationID) return;
    containerLaunchConfirmationRequests.erase(request);
    reportContainerLaunched(containerUUID, operationID);
  }

  void forgetContainerLaunchConfirmation(uint128_t containerUUID)
  {
    containerLaunchConfirmationRequests.erase(containerUUID);
  }

  void resetContainerLaunchControlGeneration(bool preservePendingLaunches = false)
  {
    containerLaunchControlGeneration += 1;
    if (containerLaunchControlGeneration == 0)
    {
      containerLaunchControlGeneration = 1;
    }
    containerLaunchConfirmationRequests.clear();
    if (preservePendingLaunches == false)
    {
      pendingContainerLaunchPlans.clear();
      pendingContainerLaunchGenerations.clear();
      terminalContainerLaunchUUIDs.clear();
    }
  }

  // The old worker has drained its cgroup/rootfs cleanup.  Only the
  // authenticated replacement state-upload path may release this reservation
  // and issue the canonical replay.
  bool handoffDrainedPendingContainerLaunchForAuthenticatedReplay(uint128_t uuid)
  {
    auto found = pendingContainerLaunchGenerations.find(uuid);
    if (found == pendingContainerLaunchGenerations.end() || found->second != 0 ||
        terminalContainerLaunchUUIDs.contains(uuid))
    {
      return false;
    }
    pendingContainerLaunchPlans.erase(uuid);
    pendingContainerLaunchGenerations.erase(found);
    return true;
  }

  virtual void pushContainer(Container *container) = 0;
  // A container restart awaiting the artifact worker defers Brain lifecycle
  // frames for its UUID; the restart replays them when it settles. A cold
  // restart also passes its plan: until the container is published, only that
  // plan tells Brain the member is still here.
  virtual void deferFramesBehindRestart(uint128_t containerUUID, const ContainerPlan *unpublished = nullptr)
  {
    (void)containerUUID;
    (void)unpublished;
  }
  // The cold restart found another storage grant than its plan asks for and
  // starts on that one.
  virtual void coldRestartHoldsStorageGrant(uint128_t containerUUID, uint32_t storageMB)
  {
    (void)containerUUID;
    (void)storageMB;
  }
  virtual void replayFramesBehindRestart(uint128_t containerUUID)
  {
    (void)containerUUID;
  }
  // A restarting container owns its UUID even before it is republished.
  virtual bool containerRestartInFlight(uint128_t containerUUID) const
  {
    (void)containerUUID;
    return false;
  }
  // A containers.slice child named for this UUID belongs to a live record,
  // a launch or a restart; an unowned, unpopulated one is garbage.
  virtual bool containerCgroupOwned(uint128_t containerUUID) const
  {
    return containers.contains(containerUUID) || pendingContainerLaunchPlans.contains(containerUUID) ||
           containerRestartInFlight(containerUUID);
  }
  virtual void popContainer(Container *container) = 0;
  virtual void pendingContainerLaunchDrained(uint128_t) {}
  // A launch of the current control generation ended: published or failed. The
  // lifetime is the last one that the Brain gave it.
  virtual void pendingContainerLaunchSettled(uint128_t, ApplicationLifetime) {}
  virtual bool ensureHostNetworkingReady(String *failureReport = nullptr) = 0;

  // Seeding /sys/fs/cgroup/containers.slice rewrites the cgroup root of the
  // machine this process runs on: it enables controllers there and isolates
  // every CPU except the reserved ones. Only the Prodigy daemon's Neuron owns
  // its machine's root cgroup. Any other Neuron (a unit fixture, a fuzzer)
  // would rewrite the cgroup root it happens to run under, which on a bare
  // host starves every other process, so it fails closed before touching it.
  virtual bool ownsMachineRootCgroup(void) const
  {
    return false;
  }

  virtual void downloadContainer(CoroutineStack *coro, uint64_t deploymentID) = 0;

  virtual void queueContainerKillAck(uint128_t containerUUID)
  {
    (void)containerUUID;
  }

  // Neuron -> Brain receipt for NeuronTopic::updateContainerInPlace.
  virtual void reportContainerUpdatedInPlace(uint128_t containerUUID, uint64_t deploymentID,
                                             ContainerInPlaceUpdateResult result, const String& report)
  {
    (void)containerUUID;
    (void)deploymentID;
    (void)result;
    (void)report;
  }

  virtual void reportContainerFailed(uint128_t containerUUID, int64_t failureTimeMs, int terminalSignal, const String& crashReport, bool restart)
  {
    (void)containerUUID;
    (void)failureTimeMs;
    (void)terminalSignal;
    (void)crashReport;
    (void)restart;
  }

  virtual bool prepareTaskAttemptLaunch(const ContainerPlan& plan, bool& skipLaunch, String *failureReport = nullptr)
  {
    (void)plan;
    (void)failureReport;
    skipLaunch = false;
    return true;
  }

  virtual void noteTaskAttemptRunning(const ContainerPlan& plan)
  {
    (void)plan;
  }

  // True once retained containers can no longer return: their state upload
  // has been applied and every retained candidate restored or retired.
  virtual bool retainedRecoverySettled(void) const
  {
    return true;
  }

  virtual bool noteTaskAttemptTerminal(const ContainerPlan& plan, const TaskTermination& termination)
  {
    (void)plan;
    (void)termination;
    return true;
  }

  virtual void reportTaskAttemptTerminal(uint64_t deploymentID, uint32_t attemptNumber, uint128_t containerUUID, const TaskTermination& termination)
  {
    (void)deploymentID;
    (void)attemptNumber;
    (void)containerUUID;
    (void)termination;
  }

  virtual void refreshContainerSwitchboardWormholes(Container *container)
  {
    (void)container;
  }

  virtual void openWhiteholesForLocalContainer(uint8_t fragment, const Vector<Whitehole>& whiteholes)
  {
    (void)fragment;
    (void)whiteholes;
  }

  virtual void closeWhiteholesForLocalContainer(uint8_t fragment)
  {
    (void)fragment;
  }

  virtual void syncWhiteholeBindingsForContainerPeer(Container *container)
  {
    (void)container;
  }

  virtual void syncContainerSwitchboardRuntime(Container *container)
  {
    (void)container;
  }

  // The machines that serve this cluster's wormholes, as machine identities.
  virtual void collectWormholeMachines(BPFProgram *program, Vector<uint32_t>& machines)
  {
    (void)program;
    (void)machines;
  }

  virtual void retryPendingPairingsAfterDeviceRegistration() {}

  virtual void deferStartupPairing(uint128_t, bool, const String&) {}
  virtual bool hasPendingStartupPairings(uint128_t) const { return false; }


  // The addresses that this machine's interfaces hold now. False when unknown.
  virtual bool collectInterfaceAddresses(Vector<ProdigyInterfaceAddress>&) { return false; }
  virtual uint32_t readyPrivateOverlayInterfaceIndex() const { return 0; }
  virtual uint32_t readyPrivateOverlayMTU() const { return 0; }

  virtual const SwitchboardOverlayRoutingConfig *overlayRoutingConfigForContainerNetworking(void) const
  {
    return nullptr;
  }

  virtual const MachineHardwareProfile *latestHardwareProfileIfReady(void) const
  {
    return nullptr;
  }

  // The digest of the bundle this process runs, once attested.
  virtual const String *runningBundleDigest(void) const
  {
    return nullptr;
  }

  virtual void ensureDeferredHardwareInventoryProgress(void)
  {
  }

  virtual ProdigyArtifactIO *containerArtifactIO(void)
  {
    return nullptr;
  }

  // Before withdrawing shared addresses or closing anything. False with
  // no reason means a check is still running and the Ring must try again.
  virtual bool prepareStorageForBundleExec(String&) { return true; }
  virtual void resumeStorageChecksAfterCancelledExec() {}

  virtual bool quiesceArtifactIOForBundleExec(void)
  {
    return true;
  }

  virtual bool retirePrimaryBalancerForNextAdmission(const String&, uint128_t, String&) { return true; }

  virtual bool applyApprovedPrimaryBalancerHandoff(const class ProdigyPreparedPrimaryRuntimeBPFHandoff&,
                                                     String& failure, bool)
  {
    failure.assign("this Neuron cannot apply a primary balancer handoff"_ctv);
    return false;
  }

  // The Neuron computes this from the installed bundle in its ArtifactIO
  // worker before it registers with Brain.  Consumers may only observe the
  // ready cached attestation; they must never trigger filesystem work here.
  virtual const String *readyInstalledBundleDigest(void) const
  {
    return nullptr;
  }

  // Counts live containers that declare storageMB and those whose storage
  // quota this runtime cannot enforce. A base-only Neuron cannot prove the
  // storage backing of its containers, so it reports nothing observed.
  virtual bool observeContainerStorageEnforcement(uint32_t& declared, uint32_t& unenforceable) const
  {
    declared = 0;
    unenforceable = 0;
    return false;
  }

  // A base-only Neuron implementation cannot prove that its live containers
  // have no control operations.  Block bundle exec until it has none.
  virtual bool quiesceContainerControlSocketsForBundleExec(bool successorAdopts)
  {
    (void)successorAdopts;
    return containers.empty();
  }

  // After quiescence for a successor that adopts them: names the sealed
  // carrier in the environment and returns the descriptors the final exec
  // must keep open, or none.
  virtual void exposeContainerControlsForBundleExec(Vector<int>& descriptors) { descriptors.clear(); }

  // A Brain machine's process execs from Brain::transitionToNewBundle with
  // Brain's own prepared install. When this machine's Neuron holds a current
  // master-issued transition binding, it seals the same exec carrier a worker
  // passes, so the successor inherits the live wormhole endpoints. Without a
  // binding the exec proceeds as before; a binding that cannot be sealed
  // refuses this exec attempt.
  enum class BundleExecCarrierSeal : uint8_t { unbound, sealed, refused };

  // Ahead of a planned exec, a machine of a fleet withdraws the shared client
  // addresses while it still forwards. Returns the milliseconds to wait.
  virtual uint32_t withdrawFleetSharedForRestart(void) { return 0; }
  virtual void announceFleetSharedAgain(void) {}

  virtual BundleExecCarrierSeal sealBrainMachineBundleExecCarrier(const class ProdigyPreparedBundleInstall&)
  {
    return BundleExecCarrierSeal::unbound;
  }

  // After quiescence: whether the sealed endpoints and authority still match.
  // A mismatch resumes the incumbent, which inherits the carrier as source.
  virtual bool brainMachineBundleExecCarrierStillMatches(const class ProdigyPreparedBundleInstall&)
  {
    return false;
  }

  // Marks the sealed carrier inheritable and names it for the successor.
  // Returns the descriptor the final exec must keep open, or -1.
  virtual int exposeBrainMachineBundleExecCarrier(void)
  {
    return -1;
  }

  // The exec carrier this Brain machine's Neuron inherited and has not
  // retired, whichever master issued it.
  virtual const struct ProdigyWorkerBundleTransitionBinding *inheritedBrainMachineCarrier(void) const { return nullptr; }

  // Drops a sealed carrier whose exec attempt was cancelled.
  virtual void cancelBrainMachineBundleExecCarrier(const char *) {}
};

inline NeuronBase *thisNeuron = nullptr;
