#pragma once

#include <prodigy/child.process.signal.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <services/debug.h>
#include <chrono>
#include <deque>
#include <exception>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <poll.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/statfs.h>
#include <linux/magic.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <spawn.h>
#include <time.h>
#include <unistd.h>
#include <openssl/crypto.h>

#include <macros/bytes.h>
#include <services/bitsery.h>
#include <networking/time.h>
#include <networking/ip.h>
#include <networking/msg.h>
#include <networking/pool.h>
#include <networking/socket.h>
#include <networking/netlink.h>
#include <networking/netkit.h>
#include <networking/eth.h>

#include <macros/datacenter.h>
#include <ebpf/interface.h>
#include <ebpf/common/structs.h>

#include <prodigy/neuron/base.h>
#include <prodigy/debug.h>
#include <prodigy/brain/base.h>
#include <prodigy/brain/timing.knobs.h>
#include <prodigy/neuron/fleet.announce.h>
#include <prodigy/neuron/containers.h>
#include <prodigy/neuron/primary.balancer.handoff.h>
#include <prodigy/neuron/runtime.bpf.upgrade.h>
#include <prodigy/neuron/storage.check.h>
#include <prodigy/neuron/worker.bundle.exec.carrier.h>
#include <prodigy/bundle.artifact.h>
#include <prodigy/bundle.upgrade.h>
#include <prodigy/artifact.io.h>
#include <prodigy/storage.usage.h>
#include <prodigy/persistent.state.h>
#include <prodigy/machine.hardware.h>
#include <prodigy/disk.wear.reader.h>
#include <prodigy/machine.load.h>
#include <prodigy/netdev.detect.h>
#include <prodigy/transport.artifact.h>
#include <switchboard/overlay.route.h>
#include <switchboard/switchboard.h>
#include <switchboard/whitehole.route.h>
#include <switchboard/host.tcx.retention.h>
#include <prodigy/ingress.validation.h>
#include <prodigy/additional.ingress.h>
#include <prodigy/wire.h>

struct ProdigyWorkerStagedRuntimeBPF {
  String sourceBundleSHA256;
  String targetContractSHA256;
  ProdigyRuntimeBPFDelta delta;
};

class NeuronBrainControlStream : public RingInterface, public ProdigyArtifactStream {
public:

  bool connected = false;
  bool initialMachineHardwareProfileQueued = false;
  bool hardwareInventoryFailureRequested = false;
  bool credentialFailuresRequested = false;
  bool controlAbsencesRequested = false;
  // The Brain waits to hear that a container can send to a peer's address.
  Vector<std::pair<uint128_t, uint128_t>> forwardingQuestions;
  String sentHardwareInventoryFailure;
  bool transitionAfterBundleAck = false;
  String durableWorkerBundleStageSHA256;
  String durableWorkerBundleStageExecutableSHA256;
  ProdigyWorkerStagedRuntimeBPF durableWorkerStagedRuntimeBPF;
  bool isolatedTestRuntime = false;
  bool workerBundleTransitionAdvertised = false;
  bool workerBundleResetSolicitationAnswered = false;
  bool closeAfterWorkerBundleResetFailure = false;
  uint64_t pendingWorkerBundleResetSequence = 0;
  uint64_t acceptedWorkerBundleResetSequence = 0;
  ProdigyBoundWorkerSwitchboardReset acceptedWorkerBundleResetProof;
  uint64_t pendingWorkerBundleRetirementSequence = 0;
  bool transportLifecycleCandidate = false;
  bool closeAfterTransportLifecycleAck = false;
  bool commandsRejected = false;
  // Accepted control streams: when this one was accepted, its peer's
  // address (IPv6, IPv4 mapped; sourceKnown once read from the accept), and
  // its identity while it waits to authenticate.
  int64_t acceptedAtMs = 0;
  uint8_t sourceAddress[16] = {};
  bool sourceKnown = false;
  uint64_t pendingControlID = 0;
  std::shared_ptr<uint8_t> connectionLifetime = std::make_shared<uint8_t>(0);

  // The Neuron remembers by address and generation what it told a connection,
  // and what that one asked for. The next connection often gets the freed
  // address, so each object starts with a generation that no other one had.
  NeuronBrainControlStream()
  {
    static uint64_t opened = 0;
    ioGeneration = (++opened << 8) | 1;
  }

  void reset(void) override
  {
    ProdigyArtifactStream::reset();
    connectionLifetime = std::make_shared<uint8_t>(0);
    connected = false;
    initialMachineHardwareProfileQueued = false;
    hardwareInventoryFailureRequested = false;
    credentialFailuresRequested = false;
    controlAbsencesRequested = false;
    forwardingQuestions.clear();
    sentHardwareInventoryFailure.clear();
    transitionAfterBundleAck = false;
    durableWorkerBundleStageSHA256.clear();
    durableWorkerBundleStageExecutableSHA256.clear();
    durableWorkerStagedRuntimeBPF = {};
    isolatedTestRuntime = false;
    workerBundleTransitionAdvertised = false;
    workerBundleResetSolicitationAnswered = false;
    closeAfterWorkerBundleResetFailure = false;
    pendingWorkerBundleResetSequence = 0;
    acceptedWorkerBundleResetSequence = 0;
    acceptedWorkerBundleResetProof = {};
    pendingWorkerBundleRetirementSequence = 0;
    transportLifecycleCandidate = false;
    closeAfterTransportLifecycleAck = false;
    commandsRejected = false;
    acceptedAtMs = 0;
    memset(sourceAddress, 0, sizeof(sourceAddress));
    sourceKnown = false;
    pendingControlID = 0;
  }
};

class Neuron : public NeuronBase, public RingInterface {
protected:

  // Exact local process identity: pid, boot-relative start time, cgroup leaf
  // and network namespace.  Worker exec endpoint proofs bind retained
  // endpoints to it, so pid reuse cannot impersonate a retained process.
  struct ProcessPeerIdentity {
    pid_t pid = -1;
    uint64_t startTime = 0;
    String cgroupLeaf = {};
    uint64_t netnsDevice = 0, netnsInode = 0;
    bool operator==(const ProcessPeerIdentity& rhs) const
    { return pid == rhs.pid && startTime == rhs.startTime && cgroupLeaf == rhs.cgroupLeaf && netnsDevice == rhs.netnsDevice && netnsInode == rhs.netnsInode; }

    static bool captureFromProc(pid_t pid, ProcessPeerIdentity& identity)
    {
      identity = {};
      if (pid <= 0) return false;
      String stat = {}, cgroup = {}, proc = {};
      proc.snprintf<"/proc/{itoa}/stat"_ctv>(uint64_t(pid));
      Filesystem::openReadAtClose(-1, proc, stat, 4096);
      proc.snprintf<"/proc/{itoa}/cgroup"_ctv>(uint64_t(pid));
      Filesystem::openReadAtClose(-1, proc, cgroup, 512);
      if (stat.empty() || cgroup.empty()) return false;
      const char *closing = strrchr(stat.c_str(), ')');
      if (closing == nullptr || closing[1] != ' ') return false;
      // starttime is field 22; the post-comm tail begins at field 3.
      const char *cursor = closing + 2;
      for (uint32_t field = 3; field < 22; ++field) {
        cursor = strchr(cursor, ' '); if (cursor == nullptr) return false; ++cursor;
      }
      char *end = nullptr; errno = 0;
      const unsigned long long start = strtoull(cursor, &end, 10);
      if (errno || end == cursor || start == 0) return false;
      const char *prefix = "0::";
      if (strncmp(cgroup.c_str(), prefix, 3) != 0) return false;
      const char *newline = strchr(cgroup.c_str(), '\n');
      if (newline == nullptr || newline[1] != '\0' || newline == cgroup.c_str() + 3) return false;
      proc.snprintf<"/proc/{itoa}/ns/net"_ctv>(uint64_t(pid));
      struct stat netns = {};
      if (::stat(proc.c_str(), &netns) != 0 || netns.st_dev == 0 || netns.st_ino == 0) return false;
      identity.pid = pid; identity.startTime = uint64_t(start);
      identity.cgroupLeaf.assign(cgroup.c_str() + 3, uint32_t(newline - (cgroup.c_str() + 3)));
      identity.netnsDevice = uint64_t(netns.st_dev); identity.netnsInode = uint64_t(netns.st_ino);
      return true;
    }
  };

  class OSUpdateProcess : public SocketBase {
  public:

    pid_t pid = -1;
    bool active = false;
    bool pollQueued = false;
    String targetOSID;
    String targetOSVersionID;
    // The control stream that asked for the update.
    NeuronBrainControlStream *requestStream = nullptr;
    uint64_t requestGeneration = 0;
  };

  struct LocalWhiteholeBindingEntry {

    portal_definition key = {};
    switchboard_whitehole_binding value = {};

    bool equals(const LocalWhiteholeBindingEntry& rhs) const
    {
      return switchboardPortalDefinitionEquals(key, rhs.key) && switchboardWhiteholeBindingEquals(value, rhs.value);
    }

    bool operator==(const LocalWhiteholeBindingEntry& rhs) const
    {
      return equals(rhs);
    }
  };

  struct PendingReceivedBundleArtifact {
    NeuronBrainControlStream *stream = nullptr;
    uint64_t streamGeneration = 0;
    uint128_t peerUUID = 0;
    String bundle = {};
    String expectedDigest = {};
    String actualDigest = {};
    String approvedExecutableSHA256;
    uint128_t workerExecClusterUUID = 0;
    String workerInstalledBundlePath;
    ProdigyWorkerStagedRuntimeBPF workerRuntimeBPF;
    bool verifyWorkerRuntimeBPF = false;
    String failure = {};
    ProdigyPreparedBundleArtifact prepared = {};
    bool durable = false;
  };

  NeuronIaaS *iaas;
  std::unique_ptr<NeuronBGPRuntime> bgp;
  std::unique_ptr<Switchboard> switchboard;
  // Neuron-private records of which process incarnation each local container
  // had accepted healthy, one file per container UUID holding "pid starttime".
  // They live on /run, outside any container's runtime directory, so a
  // restarted Neuron can re-admit a retained process that already proved
  // itself, while a restarted one waits for its own healthy report.
  String ingressAdmissionRecordRoot = ContainerStoreRoot::runtimePath("ingress-admission");
  std::unique_ptr<EthDevice> additionalIngressEth;
  std::unique_ptr<EthDevice> privateOverlayEth;
  bool privateOverlayHostRoutingReady = false;
  // These are local ownership receipts for the exact links this Neuron made
  // restart-recoverable. They are not a second lifecycle authority: the pins
  // survive an unexpected same-boot process death, while the Guardian's
  // ordinary shutdown path releases them before it tears the service down.
  SwitchboardHostTCXRetentionPair retainedPrimaryHostTCX = {};
  SwitchboardHostTCXRetentionPair retainedPrivateOverlayHostTCX = {};
  bool retainedPrimaryHostTCXPresent = false;
  bool retainedPrivateOverlayHostTCXPresent = false;
  SwitchboardOverlayRoutingConfig overlayRoutingConfig;
  // The master is the only overlay routing authority. A successor process
  // inherits the predecessor's live overlay maps but starts with an empty
  // config; reconciling those maps before the master speaks would erase the
  // routes and peer authorizations that serving traffic still depends on.
  bool overlayRoutingConfigReceived = false;
  ProdigyOverlayPresenceMirror<switchboard_overlay_prefix4_key> installedIngressOverlayPrefixes4;
  ProdigyOverlayPresenceMirror<switchboard_overlay_prefix6_key> installedIngressOverlayPrefixes6;
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route> installedIngressOverlayRouteKeysFull;
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route> installedIngressOverlayRouteKeysLow8;
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_site_route_set> installedIngressOverlaySiteRouteSets;
  ProdigyOverlayValueMirror<switchboard_overlay_prefix4_key, switchboard_overlay_hosted_ingress_route4> installedIngressHostedIngressRouteKeys4;
  ProdigyOverlayValueMirror<switchboard_overlay_prefix6_key, switchboard_overlay_hosted_ingress_route6> installedIngressHostedIngressRouteKeys6;
  ProdigyOverlayPresenceMirror<switchboard_overlay_ingress_peer4_key> installedIngressOverlayPeers4;
  ProdigyOverlayPresenceMirror<switchboard_overlay_ingress_peer6_key> installedIngressOverlayPeers6;
  // Mothership management endpoint delivered on this host (master only).
  SwitchboardManagementEndpointDelivery managementEndpointDelivery;
  SwitchboardManagementEndpointDelivery installedManagementEndpointAddress;
  // Whether a master has said since this process started which address, if any,
  // this machine delivers, and whether what an earlier process left is gone.
  bool managementEndpointDeliveryReceived = false;
  bool leftoverManagementEndpointsRemoved = false;
  ProdigyOverlayPresenceMirror<switchboard_host_management6_key> installedHostManagementKeys;
  // The fleet link address, held on lo by the master's machine only.
  IPAddress installedFleetLink = {};
  IPAddress absentFleetLink = {}; // the address lo is known not to hold
  uint64_t unconfirmedFleetRouting = 0;
  // What the BGP runtime was last told: whether the gateway's programs hold
  // the present routing. Empty when a routing arrived since.
  std::optional<bool> announcedFleetForwarding;
  ProdigyOverlayEgressDeviceMirror installedIngressOverlayEgressDevices;
  ProdigyOverlayEgressDeviceMirror installedEgressOverlayEgressDevices;
  ProdigyOverlayEgressDeviceMirror installedBalancerOverlayEgressDevices;
  ProdigyOverlayEgressMTUMirror installedIngressOverlayEgressMTUs;
  ProdigyOverlayEgressMTUMirror installedEgressOverlayEgressMTUs;
  ProdigyOverlayPresenceMirror<switchboard_overlay_prefix4_key> installedEgressOverlayPrefixes4;
  ProdigyOverlayPresenceMirror<switchboard_overlay_prefix6_key> installedEgressOverlayPrefixes6;
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route> installedOverlayRouteKeysFull;
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route> installedOverlayRouteKeysLow8;
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_site_route_set> installedOverlaySiteRouteSets;
  ProdigyOverlayValueMirror<switchboard_overlay_prefix4_key, switchboard_overlay_hosted_ingress_route4> installedHostedIngressRouteKeys4;
  ProdigyOverlayValueMirror<switchboard_overlay_prefix6_key, switchboard_overlay_hosted_ingress_route6> installedHostedIngressRouteKeys6;
  ProdigyOverlayPresenceMirror<switchboard_overlay_prefix4_key> installedBalancerOverlayPrefixes4;
  ProdigyOverlayPresenceMirror<switchboard_overlay_prefix6_key> installedBalancerOverlayPrefixes6;
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route> installedBalancerOverlayRouteKeysFull;
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_machine_route> installedBalancerOverlayRouteKeysLow8;
  ProdigyOverlayValueMirror<switchboard_overlay_machine_route_key, switchboard_overlay_site_route_set> installedBalancerOverlaySiteRouteSets;
  ProdigyOverlayValueMirror<switchboard_overlay_prefix4_key, switchboard_overlay_hosted_ingress_route4> installedBalancerHostedIngressRouteKeys4;
  ProdigyOverlayValueMirror<switchboard_overlay_prefix6_key, switchboard_overlay_hosted_ingress_route6> installedBalancerHostedIngressRouteKeys6;
  ProdigyOverlayValueMirror<portal_definition, switchboard_whitehole_binding> installedIngressWhiteholeBindingKeys;
  ProdigyOverlayValueMirror<portal_definition, switchboard_whitehole_binding> installedEgressWhiteholeBindingKeys;
  bytell_hash_subvector<uint32_t, LocalWhiteholeBindingEntry> whiteholeBindingsByContainer;
  bytell_hash_subvector<uint64_t, CoroutineStack *> pendingContainerDownloads;
  // The same images in the order they were first needed. The first
  // requestedContainerDownloads of them have been asked of the Brain; the rest
  // wait their turn. The Neuron holds each image whole in memory until the
  // artifact worker has stored it, and the Brain closes a stream it would owe
  // more than ProdigyBulkTransfer's queue holds. Two keep one on its way while
  // the other is stored.
  constexpr static uint32_t maximumRequestedContainerDownloads = 2;
  std::deque<uint64_t> containerDownloadOrder;
  uint32_t requestedContainerDownloads = 0;
  std::unique_ptr<ProdigyArtifactIO> artifactIO;
  // Storage accounting walks a container filesystem and can take arbitrarily
  // longer than a metric cadence.  Keep it off both the Ring and the artifact
  // worker: deploy/download progress must not sit behind telemetry.
  // Its queue also lets grants progress during a long directory walk.
  std::unique_ptr<ProdigyStorageSteps> storageTelemetryIO;
  // Receipt-driven operations may complete after their control stream was
  // replaced.  The callback must not touch a destroyed Neuron.
  std::shared_ptr<uint8_t> asyncOperationLifetime = std::make_shared<uint8_t>(0);
  // A state upload can restore a live process before it has a Neuron control
  // socket.  Keep that candidate and its coroutine together until the
  // Netlink operation has reached a terminal callback; `containers` remains
  // the published, connectable set only.
  struct StateUploadRestoreOperation final {
    CoroutineStack coro;
    std::unique_ptr<Container> container;
    local_container_subnet6 fragment = {};
    NeuronBrainControlStream *stream = nullptr;
    uint64_t streamGeneration = 0;
    uint64_t epoch = 0;
    NeuronBrainControlStream *requestedStream = nullptr;
    uint64_t requestedGeneration = 0;
    bool settled = false;
    bool terminalRetirementPending = false;
    uint64_t launchAdmissionGeneration = 0;
    String planIdentity = {};
    // A retried restore keeps the network it already adopted.
    bool networkRestored = false;
    // The last current attempt failed to restore the network of a live
    // retained process: the runner watches the process and retries.
    bool networkRestoreFailed = false;
    // Failed restore attempts under the admitting upload. A candidate that
    // has failed once no longer holds this upload's reply.
    uint32_t restoreFailures = 0;
    // When the current run of failures specific to this container began
    // (0: none). A host-wide failure ends the run only when its attempt got
    // past the step at which this container last failed (steps run in a
    // fixed order), proving that condition cleared; one at or before that
    // step proves nothing and keeps it. A restore or a new authoritative
    // upload also ends it. Only this run can end the process.
    int64_t containerSpecificFailureSinceMs = 0;
    // Consecutive container-specific failures, the only ones that count
    // toward ending the process.
    uint32_t containerSpecificFailures = 0;
    Container::NetworkRestoreStep lastContainerFailedStep = Container::NetworkRestoreStep::none;
    bool lastFailureContainerSpecific = false;
    // When this candidate was admitted, and whether the Brain has been told
    // it is still not restored after stateUploadRestoreOverallReportMs.
    // Neither kind of failure resets these.
    int64_t admittedAtMs = 0;
    bool overallStallReported = false;
    // When the current run of host-wide failures began (0: none), and
    // whether the Brain has been told this run outlasted its bound.
    int64_t hostWideFailureSinceMs = 0;
    bool hostWideFailureReported = false;
    bool awaitingAuthoritativeRetry = false;
    std::unique_ptr<CoroutineGenerator<uint8_t>> runner;

    ~StateUploadRestoreOperation()
    {
      // Destroying the outer coroutine destroys the HostTask awaiter, which
      // detaches its pending Netlink/command callback before this candidate
      // is released.
      coro.cancelSuspended();
      runner.reset();
      if (container != nullptr)
      {
        // This Neuron can be destroyed for bundle replacement while the
        // adopted process and its netkit pair remain live. The Container
        // handoff disarms link removal and retires only wrapper resources;
        // the replacement Neuron discovers the retained process.
        container->abandonRetainedNetworkForNeuronReplacement();
      }
    }
  };

  struct BGPConfigurationRefreshOperation final {
    CoroutineStack coro;
    uint64_t generation = 0;
    bool settled = false;
    std::unique_ptr<CoroutineGenerator<uint8_t>> runner;

    ~BGPConfigurationRefreshOperation()
    {
      coro.cancelSuspended();
      runner.reset();
    }
  };
  std::unique_ptr<BGPConfigurationRefreshOperation> bgpConfigurationRefresh;
  uint64_t runtimeEnvironmentGeneration = 0;
  NeuronFleetAnnouncer fleetAnnouncer;
  TimeoutPacket fleetAnnounceTick;
  bool fleetAnnounceTickQueued = false;
  static constexpr uint32_t bgpAddressTickMs = 5'000;
  TimeoutPacket bgpAddressTick;
  bool bgpAddressTickQueued = false;
  bool bgpFollowsOwnAddresses = false;
  TimeoutPacket bgpIPv6ReadinessRetryTick;
  bool bgpIPv6ReadinessRetryQueued = false;
  uint32_t bgpIPv6ReadinessRetryAttempts = 0;
  uint32_t bgpProviderRefreshFailures = 0;
  uint64_t bgpIPv6ReadinessRetryPendingGeneration = 0;
  bytell_hash_map<uint128_t, std::unique_ptr<StateUploadRestoreOperation>> pendingStateUploadRestores;
  // Every retained container with its own network namespace holds one
  // container fragment (ContainerPlan::fragment), so a machine can hold at
  // most this many restore candidates. A smaller bound rejected the whole
  // upload of a fuller machine, and the candidates it had already admitted
  // stayed owned, so every retry was rejected again.
  constexpr static uint32_t maximumPendingStateUploadRestores =
      uint32_t(std::numeric_limits<decltype(ContainerPlan::fragment)>::max()) + 1;
  // An authenticated state upload may arrive while the prior control
  // generation still owns artifact/cgroup cleanup for this UUID. Keep its
  // canonical replay beside the existing pending-launch owner until that
  // owner signals its final drain callback.
  struct PendingContainerLaunchReplay final {
    ContainerPlan plan;
    NeuronContainerMetricPolicy metricPolicy;
  };
  bytell_hash_map<uint128_t, PendingContainerLaunchReplay> pendingContainerLaunchReplays;
  uint64_t stateUploadRestoreEpoch = 0;
  // True once the latest accepted state upload has admitted every plan it
  // carried. Its networking is set up before any candidate is admitted, so
  // "no candidate pending" proves nothing until this is set.
  bool stateUploadPlansAdmitted = false;
  // The master gave this process its first address instead of a state upload,
  // so it had started no container. An earlier process can have left some data.
  bool firstAddressAssigned = false;
  // Upload members held back (unpinned, or held for in-place recovery)
  // whose process may be live: their whitehole bindings stay wanted, so
  // the retained sweep keeps that process's keys while it removes every
  // other unwanted one. Each records the fragment it binds and the upload
  // that last held it; one no later upload holds again is released.
  struct HeldWhiteholeMember {
    uint8_t fragment = 0;
    uint64_t upload = 0;
    ProdigyBundleArtifactFD pidfd;
    String leafPath;
  };
  TimeoutPacket heldWhiteholeTick;
  bool heldWhiteholeTickQueued = false;
  bytell_hash_map<uint128_t, HeldWhiteholeMember> heldWhiteholeMembers;
  uint64_t heldWhiteholeUpload = 0;
  uint32_t stateUploadRestoreRemaining = 0;
  bool stateUploadRestoreReplyPending = false;
  NeuronBrainControlStream *withheldInventoryStream = nullptr;
  uint64_t withheldInventoryGeneration = 0;
  uint128_t withheldInventoryPeer = 0;
  TimeoutPacket inventoryRetryTick;
  bool inventoryRetryTickQueued = false;
  // Public routing that serves on from an earlier control stream while the
  // current one replays it: by container ID, how long it may still wait for
  // the replay to claim it. A replay normally takes seconds. A new master also
  // waits for the other machines, and calls a dead one gone only after
  // minutes. The bound covers an inventory and a repeated acknowledgement of a
  // route; past it, rows that nobody claims close, as a reset closes them at
  // once. Time counts only while a control stream is up, because until then
  // nobody can claim anything, and a second replay does not start it again.
  static constexpr int64_t unclaimedRouteBoundMs = 90'000;
  static constexpr int64_t unclaimedRouteTickMs = 5'000;
  bytell_hash_map<uint32_t, int64_t> unclaimedWormholes;
  bytell_hash_map<uint32_t, int64_t> unclaimedWhiteholes;
  // Kept because the end of a replay named their container, although nothing
  // opened it yet: a local one that is still starting, or a draining source.
  // Whenever the first open comes, it still has to prove these rows.
  bytell_hash_set<uint32_t> namedWormholes;
  TimeoutPacket unclaimedRouteTick;
  bool unclaimedRouteTickQueued = false;
  std::shared_ptr<PendingReceivedBundleArtifact> pendingBundleArtifact;
  bool deferredBundleTransition = false;
  String installedBundleDigest = {};
  bool installedBundleDigestReady = false;
  bool installedBundleDigestInFlight = false;
  ProdigyWorkerBundleTransitionBinding validatedWorkerBundleTransition;
  ProdigyWorkerBundleTransitionBinding refusedWorkerBundlePreparation;
  uint128_t acceptedWorkerBundleTransitionOperationID = 0;
  uint64_t validatedWorkerBundleTransitionIOGeneration = 0;
  // A Brain machine's Neuron never execs itself. It holds the master's
  // binding for its Brain's exec, on the control stream that delivered it.
  ProdigyWorkerBundleTransitionBinding brainMachineBundleTransition;
  uint64_t brainMachineBundleTransitionIOGeneration = 0;

  struct WorkerExecEndpointProof {
    Switchboard::RetainedWormholeEndpoint endpoint;
    ProcessPeerIdentity process;
    uint64_t cgroupDevice = 0, cgroupInode = 0;
    uint64_t deploymentID = 0;
    String containerArtifactSHA256;

    template <typename S>
    friend void serialize(S&& serializer, WorkerExecEndpointProof& proof)
    {
      serializer.object(proof.endpoint);
      serializer.value4b(proof.process.pid);
      serializer.value8b(proof.process.startTime);
      serializer.text1b(proof.process.cgroupLeaf, 511);
      serializer.value8b(proof.process.netnsDevice);
      serializer.value8b(proof.process.netnsInode);
      serializer.value8b(proof.cgroupDevice);
      serializer.value8b(proof.cgroupInode);
      serializer.value8b(proof.deploymentID);
      serializer.text1b(proof.containerArtifactSHA256, 64);
    }
  };

  struct WorkerExecSnapshot {
    static constexpr uint8_t legacyVersion = 4;
    static constexpr uint8_t version = 5;
    uint8_t protocolVersion = version;
    ProdigyWorkerBundleTransitionBinding binding;
    uint128_t workerUUID = 0;
    pid_t pid = -1;
    uint64_t startTime = 0;
    String bootID;
    String sourceExecutableSHA256;
    String targetExecutableSHA256;
    Vector<WorkerExecEndpointProof> endpoints;
    Vector<Switchboard::RetainedWormholeEndpoint> replicatedEndpoints;
    String predecessorStageRoot;
    uint64_t predecessorDevice = 0;
    uint64_t predecessorInode = 0;

    template <typename S>
    friend void serialize(S&& serializer, WorkerExecSnapshot& snapshot)
    {
      serializer.value1b(snapshot.protocolVersion);
      serializer.object(snapshot.binding);
      serializer.value16b(snapshot.workerUUID);
      serializer.value4b(snapshot.pid);
      serializer.value8b(snapshot.startTime);
      serializer.text1b(snapshot.bootID, 36);
      serializer.text1b(snapshot.sourceExecutableSHA256, 64);
      serializer.text1b(snapshot.targetExecutableSHA256, 64);
      serializer.container(snapshot.endpoints, size_t(SwitchboardWormholeDesiredState::maximumWormholes),
          [](auto& rowSerializer, auto& endpoint) { rowSerializer.object(endpoint); });
      serializer.container(snapshot.replicatedEndpoints, size_t(SwitchboardWormholeDesiredState::maximumWormholes),
          [](auto& rowSerializer, auto& endpoint) { rowSerializer.object(endpoint); });
      if (snapshot.protocolVersion >= version)
      {
        serializer.text1b(snapshot.predecessorStageRoot, PATH_MAX - 1);
        serializer.value8b(snapshot.predecessorDevice);
        serializer.value8b(snapshot.predecessorInode);
      }
    }
  };

  static inline String pendingInheritedWorkerExecCarrier;
  std::optional<WorkerExecSnapshot> inheritedWorkerExecSnapshot;
  // Observation only: retired rows may verify an existing attachment on a new
  // authenticated stream, but cannot reopen an endpoint or retire a root.
  std::optional<WorkerExecSnapshot> retiredWorkerExecEvidence;
  bytell_hash_set<uint128_t> inheritedWorkerExecEndpointsTaken;
  bytell_hash_set<uint32_t> inheritedWorkerReplicatedOwnersTaken;
  // The carrier itself is intentionally one-shot, but a completed local
  // retirement must survive a lost result frame on a replacement control
  // stream. This in-process tombstone is bound to the exact process identity
  // that consumed the carrier; it naturally disappears on exec or exit.
  ProdigyWorkerBundleTransitionBinding retiredWorkerBundleBinding;
  uint64_t retiredWorkerBundleSequence = 0;
  bool retiredWorkerBundleResumedSource = false;
  pid_t retiredWorkerBundlePID = -1;
  uint64_t retiredWorkerBundleStartTime = 0;
  String retiredWorkerBundleBootID;
  ProdigyBundleArtifactFD workerExecCarrierFD;
  String workerExecCarrierMemo;
  String workerExecSourceExecutableSHA256;
  bool inheritedWorkerExecResumedSource = false;
  std::shared_ptr<ProdigyPreparedBundleInstall> workerExecInstall;
  ProdigyBundleArtifactFD workerExecSourceExecutable;
  ProdigyBundleArtifactFD workerExecTargetExecutable;
  String workerExecBinaryPath;
  Vector<char *> workerExecArguments;
  std::vector<std::string> workerExecEnvironment;
  std::vector<char *> workerExecEnvironmentPointers;
  bool workerExecResumeSource = false;
  bool workerExecForceTargetExecFailure = false;
  // The control connections this image's predecessor passed on, each until its
  // container is adopted.
  static inline bytell_hash_map<uint128_t, ProdigyContainerControlRecord> inheritedContainerControls;

  enum class WorkerExecFault : uint8_t { none, lateRevocation, targetExecFailed };

  // This is intentionally not a general fault interface.  The disposable VDC
  // provider writes one exact descriptor and the protected worker transition
  // consumes it only after every ordinary exec-quiescence owner has drained.
  static bool parseWorkerExecFaultDescriptor(const String& value, uint128_t expectedCluster,
                                             uint128_t expectedWorker, uint32_t expectedMachineIndex,
                                             const ProdigyWorkerBundleTransitionBinding& binding,
                                             WorkerExecFault& fault)
  {
    fault = WorkerExecFault::none;
    std::array<String, 8> fields = {};
    const std::string_view descriptor(reinterpret_cast<const char *>(value.data()), value.size());
    size_t begin = 0;
    for (size_t index = 0; index < fields.size(); ++index)
    {
      const size_t end = descriptor.find('|', begin);
      if (index + 1 == fields.size())
      {
        if (end != std::string_view::npos || begin >= descriptor.size() || descriptor.back() != '\n') return false;
        fields[index].assign(descriptor.data() + begin, descriptor.size() - begin - 1);
      }
      else
      {
        if (end == std::string_view::npos) return false;
        fields[index].assign(descriptor.data() + begin, end - begin);
        begin = end + 1;
      }
    }
    auto parseIndex = [](const String& text, uint64_t& number) {
      number = 0;
      if (text.empty()) return false;
      for (const char byte : text) {
        if (byte < '0' || byte > '9' || number > (UINT32_MAX - uint64_t(byte - '0')) / 10) return false;
        number = number * 10 + uint64_t(byte - '0');
      }
      return true;
    };
    uint64_t machineIndex = 0;
    const uint128_t cluster = String::numberFromHexString<uint128_t>(fields[2]);
    const uint128_t worker = String::numberFromHexString<uint128_t>(fields[3]);
    const uint128_t operation = String::numberFromHexString<uint128_t>(fields[5]);
    if (fields[0] != "v1"_ctv || !parseIndex(fields[4], machineIndex) ||
        cluster != expectedCluster || worker != expectedWorker || machineIndex != expectedMachineIndex ||
        operation != binding.operationID || fields[6] != binding.sourceBundleSHA256 ||
        fields[7] != binding.targetBundleSHA256 || !prodigyIsSHA256HexDigest(fields[6]) ||
        !prodigyIsSHA256HexDigest(fields[7])) return false;
    if (fields[1] == "late-revocation"_ctv) fault = WorkerExecFault::lateRevocation;
    else if (fields[1] == "target-exec-failed"_ctv) fault = WorkerExecFault::targetExecFailed;
    else return false;
    return true;
  }

  static WorkerExecFault takeWorkerExecFaultDescriptor(const char *path, uint128_t clusterUUID,
                                                       uint128_t workerUUID, uint32_t machineIndex,
                                                       const ProdigyWorkerBundleTransitionBinding& binding)
  {
    int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return WorkerExecFault::none;
    struct stat state = {};
    String descriptor;
    char bytes[512];
    ssize_t count = ::read(fd, bytes, sizeof(bytes));
    const bool readable = ::fstat(fd, &state) == 0 && S_ISREG(state.st_mode) && state.st_nlink == 1 &&
        state.st_size > 0 && state.st_size < off_t(sizeof(bytes)) && count == state.st_size;
    if (readable) descriptor.append(bytes, size_t(count));
    ::close(fd);
    WorkerExecFault fault = WorkerExecFault::none;
    if (!readable || !parseWorkerExecFaultDescriptor(descriptor, clusterUUID, workerUUID, machineIndex, binding, fault))
      return WorkerExecFault::none;
    // unlink after exact validation makes a rejected/stale descriptor inert and
    // makes a valid descriptor unrepeatable even if this process re-enters.
    if (::unlink(path) != 0) return WorkerExecFault::none;
    return fault;
  }

  WorkerExecFault consumeWorkerExecFault()
  {
    const char *path = std::getenv("PRODIGY_VDC_WORKER_EXEC_FAULT_PATH");
    const char *indexText = std::getenv("PRODIGY_VDC_MACHINE_INDEX");
    if (!path || !indexText || !workerBundleTransitionBindingCurrent()) return WorkerExecFault::none;
    uint64_t machineIndex = 0;
    for (const char *cursor = indexText; *cursor; ++cursor) {
      if (*cursor < '0' || *cursor > '9' || machineIndex > (UINT32_MAX - uint64_t(*cursor - '0')) / 10)
        return WorkerExecFault::none;
      machineIndex = machineIndex * 10 + uint64_t(*cursor - '0');
    }
    if (machineIndex == 0) return WorkerExecFault::none;
    return takeWorkerExecFaultDescriptor(path, controlTransportCredentials.self.clusterUUID, uuid,
                                         uint32_t(machineIndex), validatedWorkerBundleTransition);
  }
  // Disposable-VDC fault only; production never sets its path. The provider
  // arms one exact descriptor naming this cluster, machine index and the
  // source/target bundles. While it stays armed and this process runs the
  // target, registration reports the source digest, so the master observes a
  // post-exec bundle digest mismatch. The descriptor is never consumed here:
  // only Mothership clears it, after which this Neuron drops its control
  // stream so its next registration is fresh and reports the real digest.
  static bool postExecDigestFaultDescriptorActive(const String& value, uint128_t expectedCluster,
                                                  uint32_t expectedMachineIndex, const String& installedDigest,
                                                  String& reportedDigest)
  {
    reportedDigest.clear();
    std::array<String, 6> fields = {};
    const std::string_view descriptor(reinterpret_cast<const char *>(value.data()), value.size());
    size_t begin = 0;
    for (size_t index = 0; index < fields.size(); ++index)
    {
      const size_t end = descriptor.find('|', begin);
      if (index + 1 == fields.size())
      {
        if (end != std::string_view::npos || begin >= descriptor.size() || descriptor.back() != '\n') return false;
        fields[index].assign(descriptor.data() + begin, descriptor.size() - begin - 1);
      }
      else
      {
        if (end == std::string_view::npos) return false;
        fields[index].assign(descriptor.data() + begin, end - begin);
        begin = end + 1;
      }
    }
    uint64_t machineIndex = 0;
    if (fields[3].empty()) return false;
    for (const char byte : fields[3])
    {
      if (byte < '0' || byte > '9' || machineIndex > (UINT32_MAX - uint64_t(byte - '0')) / 10) return false;
      machineIndex = machineIndex * 10 + uint64_t(byte - '0');
    }
    if (fields[0] != "v1"_ctv || fields[1] != "post-exec-digest-mismatch"_ctv || expectedCluster == 0 ||
        String::numberFromHexString<uint128_t>(fields[2]) != expectedCluster || machineIndex == 0 ||
        machineIndex != expectedMachineIndex || !prodigyIsSHA256HexDigest(fields[4]) ||
        !prodigyIsSHA256HexDigest(fields[5]) || fields[4] == fields[5] || installedDigest != fields[5])
      return false;
    reportedDigest = fields[4];
    return true;
  }

  static bool readPostExecDigestFaultDescriptor(const char *path, String& descriptor)
  {
    descriptor.clear();
    int fd = ::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat state = {};
    char bytes[512];
    ssize_t count = ::read(fd, bytes, sizeof(bytes));
    const bool readable = ::fstat(fd, &state) == 0 && S_ISREG(state.st_mode) && state.st_nlink == 1 &&
        state.st_size > 0 && state.st_size < off_t(sizeof(bytes)) && count == state.st_size;
    if (readable) descriptor.append(bytes, size_t(count));
    ::close(fd);
    return readable;
  }

  bool postExecDigestFaultActive(String& reportedDigest) const
  {
    reportedDigest.clear();
    const char *path = std::getenv("PRODIGY_VDC_POST_EXEC_DIGEST_FAULT_PATH");
    const char *indexText = std::getenv("PRODIGY_VDC_MACHINE_INDEX");
    if (!path || !indexText || !installedBundleDigestReady || !controlTransportCredentials.enabled) return false;
    uint64_t machineIndex = 0;
    for (const char *cursor = indexText; *cursor; ++cursor)
    {
      if (*cursor < '0' || *cursor > '9' || machineIndex > (UINT32_MAX - uint64_t(*cursor - '0')) / 10) return false;
      machineIndex = machineIndex * 10 + uint64_t(*cursor - '0');
    }
    String descriptor;
    return machineIndex != 0 && readPostExecDigestFaultDescriptor(path, descriptor) &&
        postExecDigestFaultDescriptorActive(descriptor, controlTransportCredentials.self.clusterUUID,
                                            uint32_t(machineIndex), installedBundleDigest, reportedDigest);
  }

  TimeoutPacket postExecDigestFaultTick;
  bool postExecDigestFaultTickQueued = false;
  bool postExecDigestFaultReported = false;

  void schedulePostExecDigestFaultTick()
  {
    if (postExecDigestFaultTickQueued) return;
    postExecDigestFaultTick.clear(); postExecDigestFaultTick.originator = this;
    postExecDigestFaultTick.setTimeoutMs(250); postExecDigestFaultTickQueued = true;
    Ring::queueTimeout(&postExecDigestFaultTick);
  }

  void servicePostExecDigestFaultTick()
  {
    if (!postExecDigestFaultReported) return;
    String reported;
    if (postExecDigestFaultActive(reported))
    {
      schedulePostExecDigestFaultTick();
      return;
    }
    // Cleared by Mothership: the master still holds the mismatched
    // registration, so present a fresh one on a new control stream.
    postExecDigestFaultReported = false;
    if (brain != nullptr) queueCloseIfActive(brain);
  }

  bytell_hash_map<uint128_t, Vector<String>> pendingAdvertisementPairings;
  bytell_hash_map<uint128_t, Vector<String>> pendingSubscriptionPairings;
  bytell_hash_map<uint128_t, Vector<String>> pendingCredentialRefreshes;

  // Brain pairs a member and refreshes its credentials from the moment it is
  // scheduled, which can be before its spin is sent, so payloads for a UUID
  // unknown here wait for its launch. Call this once that launch cannot come.
  void dropPendingContainerPayloads(uint128_t containerUUID)
  {
    pendingAdvertisementPairings.erase(containerUUID);
    pendingSubscriptionPairings.erase(containerUUID);
    pendingCredentialRefreshes.erase(containerUUID);
    if (brain == nullptr) return;
    auto& questions = brain->forwardingQuestions;
    questions.erase(std::remove_if(questions.begin(), questions.end(),
                                   [&](const auto& question) { return question.first == containerUUID; }), questions.end());
  }

  struct BrainContainerResize {
    uint16_t cores = 0;
    uint32_t memoryMB = 0;
    uint32_t storageMB = 0;
    bool isDownscale = false;
    uint32_t graceSeconds = 0;
    uint8_t observationVersion = 0;
    uint64_t deltaID = 0;
  };
  // The newest resize of each container whose launch is still pending,
  // applied once that launch settles.
  bytell_hash_map<uint128_t, BrainContainerResize> pendingContainerResizes;
  // The latest single-holder notice per (container, role, group).  Brain owns the
  // decision; the Neuron only relays it and replays it to the container's
  // control stream whenever that stream (re)connects.
  bytell_hash_map<uint128_t, Vector<ProdigySingleHolderNotice>> singleHolderNotices;

  static bool sendSingleHolderNotice(Container *container, const ProdigySingleHolderNotice& notice)
  {
    String payload = {};
    prodigyEncodeSingleHolderNotice(notice, payload);
    return ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::singleHolder, payload);
  }

  void recordSingleHolderNotice(uint128_t containerUUID, const ProdigySingleHolderNotice& notice)
  {
    Vector<ProdigySingleHolderNotice>& notices = singleHolderNotices[containerUUID];
    for (ProdigySingleHolderNotice& existing : notices)
    {
      if (existing.role == notice.role && existing.shardGroup == notice.shardGroup)
      {
        existing = notice;
        return;
      }
    }
    notices.push_back(notice);
  }

  bool knowsSingleHolderNotice(uint128_t containerUUID, const ProdigySingleHolderNotice& notice) const
  {
    const auto notices = singleHolderNotices.find(containerUUID);
    return notices != singleHolderNotices.end() &&
        std::any_of(notices->second.begin(), notices->second.end(), [&](const ProdigySingleHolderNotice& known) {
          return known.role == notice.role && known.shardGroup == notice.shardGroup && known.generation >= notice.generation;
        });
  }

  // Brain sends a new member its status right behind its launch, before the
  // container exists here.  It is kept for a launch that is pending, or whose
  // spin may be waiting behind a restart, and pushContainer replays it.  The
  // notices of launches that ended without a container are dropped here.
  void keepSingleHolderNoticeForLaunch(uint128_t containerUUID, const ProdigySingleHolderNotice& notice)
  {
    if (isContainerLaunchRetired(containerUUID)) return;
    if (framesBehindRestart.empty())
    {
      for (auto it = singleHolderNotices.begin(); it != singleHolderNotices.end();)
      {
        if (containers.contains(it->first) || isPendingContainerLaunch(it->first)) ++it;
        else it = singleHolderNotices.erase(it);
      }
      if (!isPendingContainerLaunch(containerUUID)) return;
    }
    recordSingleHolderNotice(containerUUID, notice);
  }

  // A restarted process starts as a non-holder; Brain moves the role off a
  // member whose process exits and tells it again if it is chosen later.
  void clearSingleHolderStatus(uint128_t containerUUID)
  {
    if (auto it = singleHolderNotices.find(containerUUID); it != singleHolderNotices.end())
    {
      for (ProdigySingleHolderNotice& notice : it->second) notice.isHolder = false;
    }
  }

  // Current status first, so a holder learns it holds the role before the
  // pairings its assignment caused.
  void replaySingleHolderNotices(Container *container)
  {
    if (container == nullptr) return;
    auto it = singleHolderNotices.find(container->plan.uuid);
    if (it == singleHolderNotices.end()) return;
    bool queued = false;
    for (const ProdigySingleHolderNotice& notice : it->second)
    {
      queued = sendSingleHolderNotice(container, notice) || queued;
    }
    container->singleHolderMissed = false;
    if (queued && streamIsActive(container)) Ring::queueSend(container);
  }

  // The body of the last fleetClusters for each container, kept and dropped
  // by the same rules.
  bytell_hash_map<uint128_t, String> fleetClustersNotices;
  // The Brain connection that sent one, which therefore reads cousinProgress.
  const void *fleetBrain = nullptr;
  uint64_t fleetBrainIOGeneration = 0;

  void recordFleetClusters(uint128_t containerUUID, const String& body)
  {
    String& kept = fleetClustersNotices[containerUUID];
    kept.clear();
    kept.append(body.data(), body.size());
  }

  void keepFleetClustersForLaunch(uint128_t containerUUID, const String& body)
  {
    if (isContainerLaunchRetired(containerUUID)) return;
    if (framesBehindRestart.empty())
    {
      for (auto it = fleetClustersNotices.begin(); it != fleetClustersNotices.end();)
      {
        if (containers.contains(it->first) || isPendingContainerLaunch(it->first)) ++it;
        else it = fleetClustersNotices.erase(it);
      }
      if (!isPendingContainerLaunch(containerUUID)) return;
    }
    recordFleetClusters(containerUUID, body);
  }

  void replayFleetClusters(Container *container)
  {
    if (container == nullptr) return;
    container->fleetClustersMissed = false;
    const auto it = fleetClustersNotices.find(container->plan.uuid);
    if (it == fleetClustersNotices.end()) return;
    if (ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::fleetClusters, it->second) && streamIsActive(container))
      Ring::queueSend(container);
  }

  void queueCousinProgressToBrain(uint128_t containerUUID, const String& body)
  {
    if (brain == nullptr || !streamIsActive(brain) || fleetBrain != brain || fleetBrainIOGeneration != brain->ioGeneration) return;
    Message::construct(brain->wBuffer, NeuronTopic::cousinProgress, containerUUID, body);
    Ring::queueSend(brain);
  }

  bytell_hash_map<uint128_t, TaskAttemptJournalRecord> taskAttemptJournal;
  // Each direction's queue must hold every pairing the plan may hold
  // (seedDynamicData defers all of them until forwarding is ready) plus one
  // revocation for each. A smaller bound closes the Brain stream on every
  // replay of the same snapshot and never converges.
  constexpr static uint32_t pendingPairingLimitPerContainer = 2u * prodigyContainerPairingsMax;
  constexpr static uint32_t pendingCredentialRefreshLimitPerContainer = 128;
  uint32_t brainControlKeepaliveSeconds = 15;
  TimeoutPacket metricsTick;
  bool metricsTickQueued = false;
  TimeoutPacket bundleExecRetryTick;
  bool bundleExecRetryTickQueued = false;
  // Once bundle exec begins, container control sockets must drain without
  // reconnecting. The replacement Neuron adopts them, or reopens them after
  // stateUpload when it cannot.
  bool bundleExecQuiescing = false;
  // Some container's controlReadHeld is set.
  bool containerReadsHeld = false;
  bool bundleExecKeepsContainerControls = false;
  class WormholeFlowGC final : public TimeoutDispatcher {
    SwitchboardWormholeFlowGCPinnedMaps map;

    TimeoutPacket tick;
    SwitchboardWormholeFlowGCCursor cursor;
    bool stopping = false;

    void arm(void)
    {
      tick.clear();
      tick.dispatcher = this;
      tick.setTimeoutMs(WORMHOLE_FLOW_GC_INTERVAL_MS);
      Ring::queueTimeout(&tick);
    }

  public:
    explicit WormholeFlowGC(uint32_t ifindex) : map(ifindex)
    {
      arm();
    }

    void stop(void)
    {
      if (stopping == false)
      {
        stopping = true;
        map.reset();
        Ring::queueCancelTimeout(&tick);
      }
    }

    void dispatchTimeout(TimeoutPacket *packet) override
    {
      if (packet != &tick)
      {
        return;
      }
      if (stopping)
      {
        delete this;
        return;
      }
      (void)switchboardCleanupExpiredWormholeFlows(&map, monotonicNowNs(), cursor);
      arm();
    }
  };
  WormholeFlowGC *wormholeFlowGC = nullptr;

  // Every program forwards with a copy of the gateway's MAC. A replaced
  // gateway answers with another one, and a gateway that was silent at boot
  // answers later, so ask again for as long as this Neuron runs.
  class GatewayMACRefresh final : public TimeoutDispatcher {
    static constexpr uint32_t intervalMs = 30'000;
    static constexpr uint32_t retryMs = 5'000;
    static constexpr uint32_t answerMs = 500;

    Neuron *owner;
    SwitchboardGatewayMACQuery query;
    bool asked = false;

    void arm(uint32_t delayMs)
    {
      tick.clear();
      tick.dispatcher = this;
      tick.setTimeoutMs(delayMs);
      Ring::queueTimeout(&tick);
    }

  public:
    TimeoutPacket tick;

    explicit GatewayMACRefresh(Neuron *neuron) : owner(neuron)
    {
      arm(retryMs);
    }

    void stop(void)
    {
      if (owner)
      {
        owner = nullptr;
        query.close();
        Ring::queueCancelTimeout(&tick);
      }
    }

    void dispatchTimeout(TimeoutPacket *packet) override
    {
      if (packet != &tick)
      {
        return;
      }
      if (owner == nullptr)
      {
        delete this;
        return;
      }
      if (asked == false)
      {
        owner->refreshPrivate4();
        owner->refreshInventoryAddresses();
        if (owner->private4.v4 == 0 || owner->gateway4.v4 == 0)
        {
          arm(retryMs);
          return;
        }
        asked = query.ask(owner->eth.ifidx, owner->eth.mac, owner->private4.v4, owner->gateway4.v4);
        arm(asked ? answerMs : retryMs);
        return;
      }
      asked = false;
      uint8_t mac[ETH_ALEN] = {};
      const bool answered = query.answered(owner->gateway4.v4, owner->eth.gateway_mac, mac);
      if (answered)
      {
        owner->gatewayAnsweredMs = Time::msSinceBoot();
        owner->adoptGatewayMAC(mac);
      }
      arm(answered ? intervalMs : retryMs);
    }
  };
  GatewayMACRefresh *gatewayMACRefresh = nullptr;

  // Wrapper keys follow the clock and the outer source address follows the
  // machine's routes, so look at both for as long as this Neuron runs.
  class FleetRoutingRefresh final : public TimeoutDispatcher {
    static constexpr uint32_t intervalMs = 15'000;

    Neuron *owner;
    TimeoutPacket tick;

    void arm(void)
    {
      tick.clear();
      tick.dispatcher = this;
      tick.setTimeoutMs(intervalMs);
      Ring::queueTimeout(&tick);
    }

  public:
    explicit FleetRoutingRefresh(Neuron *neuron) : owner(neuron)
    {
      arm();
    }

    void stop(void)
    {
      owner = nullptr;
      Ring::queueCancelTimeout(&tick);
    }

    void dispatchTimeout(TimeoutPacket *packet) override
    {
      if (packet != &tick) return;
      if (owner == nullptr)
      {
        delete this;
        return;
      }
      (void)owner->syncFleetRouting();
      arm();
    }
  };
  FleetRoutingRefresh *fleetRoutingRefresh = nullptr;
  TimeoutPacket failedContainerArtifactGCTick;
  bool failedContainerArtifactGCTickQueued = false;
  bool failedContainerArtifactGCInFlight = false;
  MachineHardwareProfile hardwareProfile;
  String serializedHardwareProfile;
  struct DeferredHardwareInventoryWake : public SocketBase {
  } deferredHardwareInventoryWake;
  bool deferredHardwareInventoryWakePollQueued = false;
  class DeferredHardwareInventoryRetryWake;
  DeferredHardwareInventoryRetryWake *deferredHardwareInventoryRetryWake = nullptr;
  uint32_t deferredHardwareInventoryRetryAttempts = 0;
  // The latest failed collection, for a Brain that asks; cleared once a
  // complete inventory is adopted.
  String serializedIncompleteHardwareProfile;
  MachineHardwareProfile incompleteHardwareProfile;

  enum class DeferredInventoryPart : uint8_t { whole, gpus, ipv6Routes };

  struct DeferredHardwareInventoryResult {

    MachineHardwareProfile hardware;
    String serializedHardwareProfile;
    DeferredInventoryPart part = DeferredInventoryPart::whole;
  };

  // New addresses wait here for the IPv6 routes that came with them. Until
  // then every reader of the profile gets the earlier ones.
  bool inventoryRoutesPending = false;
  Vector<ProdigyInterfaceAddress> addressesAwaitingRoutes = {};

  std::mutex deferredHardwareInventoryMutex;
  std::optional<DeferredHardwareInventoryResult> deferredHardwareInventoryReady;
  bool deferredHardwareInventoryInFlight = false;

  // The Internet benchmark runs off the boot path on its own cadence and is
  // published by refreshing hardwareProfile.network.internet. The detached
  // worker owns only this handoff, never the Neuron.
  struct InternetBenchmarkHandoff {

    std::mutex mutex;
    bool ready = false;
    ProdigyInternetBenchmarkOutcome outcome = ProdigyInternetBenchmarkOutcome::failed;
    MachineInternetBenchmarkProfile benchmark;
  };

  ProdigyInternetBenchmarkSchedule internetBenchmarkSchedule;
  // Only boot() enables timers; a Neuron built for a unit test never spawns
  // a speedtest on its own.
  bool internetBenchmarkTimersEnabled = false;
  std::shared_ptr<InternetBenchmarkHandoff> internetBenchmarkHandoff;
  class NeuronWake;
  NeuronWake *internetBenchmarkWake = nullptr;

  // How worn the drives are, read off the boot path like the benchmark and
  // published in hardwareProfile.disks. The worker owns only this handoff.
  struct DiskWearHandoff {

    std::mutex mutex;
    bool ready = false;
    std::vector<ProdigyDiskWearReading> disks;
  };

  // Only boot() enables it: a test's Neuron must not open the host's drives.
  bool diskWearEnabled = false;
  std::shared_ptr<DiskWearHandoff> diskWearHandoff;
  // Only the worker uses it, and there is one at a time.
  std::shared_ptr<ProdigyDiskWearReader> diskWearReader = std::make_shared<ProdigyDiskWearReader>();
  NeuronWake *diskWearWake = nullptr;

  // Container storage is checked off the ring, because a failing disk can
  // block whoever touches it.
  NeuronWake *storageCheckWake = nullptr;
  Vector<std::shared_ptr<ProdigyStorageCheckHandoff>> storageChecks;
  bytell_hash_set<String> plannedStorageMounts;
  bool storageChecksPaused = false;
  ProdigyStorageHealth storageHealth;
  int64_t storageFailureReportedMs = 0;
  uint64_t storageFailureReportedOn = 0;

  struct StorageMetricScan;
  struct ContainerMetricSampleState {

    uint64_t lastSampleNs = 0;
    uint64_t lastCpuUsageUs = 0;
    uint64_t lastCpuWaitUs = 0;
    uint64_t lastStorageRequestNs = 0;
    uint64_t storageRequestGeneration = 0;
    // A mount can answer again before its abandoned walk returns.
    std::weak_ptr<StorageMetricScan> storageScan;
    bool hasLastCpuUsage = false;
    bool hasLastCpuWait = false;
    // The background child (see prodigyBackgroundChildAdmitsMemorySample).
    uint64_t backgroundPopulatedSinceNs = 0;
    uint64_t backgroundPeakWorkingSetBytes = 0; // the container's, while the child is populated
    uint64_t backgroundOOMKillsSeen = 0;
    bool backgroundOOMKillsPrimed = false;
    bool backgroundPastWindowReported = false;
  };

  bytell_hash_map<uint128_t, ContainerMetricSampleState> metricSampleStateByContainer;
  uint128_t storageTelemetryCursor = 0;
  bool storageTelemetryCursorSet = false;
  uint64_t nextStorageTelemetryRequestGeneration = 0;
  bool storageTelemetryInFlight = false;
  std::atomic<bool> stopStorageTelemetry = false;

  const MachineHardwareProfile *latestHardwareProfileIfReady(void) const override
  {
    return hardwareProfile.inventoryComplete ? &hardwareProfile : nullptr;
  }

  const String *runningBundleDigest(void) const override
  {
    return installedBundleDigestReady ? &installedBundleDigest : nullptr;
  }

  void ensureDeferredHardwareInventoryProgress(void) override
  {
    (void)completeDeferredHardwareInventoryIfReady();
    (void)queueMachineHardwareProfileToBrainIfReady("ensure-progress");
  }

  static bool verboseNeuronSocketLogsEnabled(void)
  {
    static int cached = -1;
    if (cached == -1)
    {
      const char *value = std::getenv("PRODIGY_NEURON_VERBOSE_LOGS");
      cached = (value && value[0] == '1' && value[1] == '\0') ? 1 : 0;
    }

    return (cached == 1);
  }

  static String taskAttemptJournalRoot(void)
  {
    if (const char *root = getenv("PRODIGY_TASK_ATTEMPT_JOURNAL_ROOT"); root && root[0])
    {
      String path = {};
      path.assign(root);
      return path;
    }
    // Construct an owning String. Returning the compile-time view directly
    // retains its terminator in this String implementation, so a later path
    // append is placed after NUL and atomic persistence targets the directory.
    String path = {};
    path.assign("/var/lib/prodigy/task-attempts"_ctv);
    return path;
  }

  static String taskAttemptJournalPath(uint64_t deploymentID, uint32_t attemptNumber)
  {
    String path = taskAttemptJournalRoot();
    if (path.size() == 0 || path[path.size() - 1] != '/')
    {
      path.append('/');
    }
    String leaf = {};
    leaf.snprintf<"{itoa}-{itoa}.bin"_ctv>(deploymentID, uint64_t(attemptNumber));
    path.append(leaf);
    return path;
  }

  bool persistTaskAttemptJournalRecord(TaskAttemptJournalRecord& record, String *failureReport = nullptr)
  {
    // A fresh machine need not have /var/lib/prodigy yet: create the whole
    // journal path and name the failure rather than letting the write fail
    // later with a bare ENOENT.
    String directoryFailure = {};
    if (ContainerStore::ensureDirectoryTree(taskAttemptJournalRoot(), 0755, &directoryFailure) == false)
    {
      if (failureReport)
      {
        failureReport->snprintf<"task attempt journal directory unavailable: {}"_ctv>(directoryFailure);
      }
      return false;
    }
    String payload = {};
    BitseryEngine::serialize(payload, record);
    return ContainerStore::atomicWriteRuntimeFile(taskAttemptJournalPath(record.deploymentID, record.attemptNumber), payload, failureReport);
  }

  void eraseTaskAttemptJournalRecord(const TaskAttemptJournalRecord& record)
  {
    (void)::unlink(taskAttemptJournalPath(record.deploymentID, record.attemptNumber).c_str());
  }

  void pruneExpiredTaskAttemptJournalRecords(int64_t nowMs)
  {
    for (auto it = taskAttemptJournal.begin(); it != taskAttemptJournal.end();)
    {
      if (it->second.expired(nowMs))
      {
        eraseTaskAttemptJournalRecord(it->second);
        it = taskAttemptJournal.erase(it);
      }
      else
      {
        ++it;
      }
    }
  }

  void loadTaskAttemptJournal(void)
  {
    taskAttemptJournal.clear();
    String root = taskAttemptJournalRoot();
    int fd = Filesystem::openDirectoryAt(-1, root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
    {
      return;
    }

    DIR *dir = fdopendir(fd);
    if (dir == nullptr)
    {
      close(fd);
      return;
    }

    while (struct dirent *entry = readdir(dir))
    {
      if (entry->d_name[0] == '.')
      {
        continue;
      }

      String path = root;
      if (path.size() == 0 || path[path.size() - 1] != '/')
      {
        path.append('/');
      }
      path.append(entry->d_name);
      String payload = {};
      Filesystem::openReadAtClose(-1, path, payload);
      TaskAttemptJournalRecord record = {};
      if (payload.size() > 0 && BitseryEngine::deserializeSafe(payload, record) && record.deploymentID > 0 && record.attemptNumber > 0)
      {
        taskAttemptJournal.insert_or_assign(record.key(), record);
      }
    }
    closedir(dir);
    pruneExpiredTaskAttemptJournalRecords(Time::now<TimeResolution::ms>());
  }

  void replayTerminalTaskAttemptJournal(void)
  {
    pruneExpiredTaskAttemptJournalRecords(Time::now<TimeResolution::ms>());
    for (const auto& [key, record] : taskAttemptJournal)
    {
      (void)key;
      if (record.terminalOutbox())
      {
        reportTaskAttemptTerminal(record.deploymentID, record.attemptNumber, record.containerUUID, record.termination);
      }
    }
  }

  // Whether the journaled outcome is the one of the attempt that containerUUID
  // is for. Brain keeps a finished execution for the retention time and
  // accepts the same deployment as a new execution afterwards, whose attempts
  // count from one again: an older outcome under another UUID is not its own.
  static bool taskAttemptOutcomeStands(const TaskAttemptJournalRecord& record, uint128_t containerUUID, int64_t nowMs)
  {
    return record.hasTermination && (record.containerUUID == containerUUID ||
                                     nowMs - record.updatedAtMs < prodigyTaskExecutionRecordRetentionMs);
  }

  bool prepareTaskAttemptLaunch(const ContainerPlan& plan, bool& skipLaunch, String *failureReport = nullptr) override
  {
    skipLaunch = false;
    if (plan.config.type != ApplicationType::task)
    {
      return true;
    }

    const uint64_t deploymentID = plan.config.deploymentID();
    const uint32_t attemptNumber = plan.taskAttemptNumber;
    if (deploymentID == 0 || attemptNumber == 0)
    {
      if (failureReport)
      {
        failureReport->assign("task launch missing deployment or attempt id"_ctv);
      }
      return false;
    }

    const int64_t nowMs = Time::now<TimeResolution::ms>();
    pruneExpiredTaskAttemptJournalRecords(nowMs);
    auto key = prodigyTaskAttemptJournalKey(deploymentID, attemptNumber);
    if (auto it = taskAttemptJournal.find(key); it != taskAttemptJournal.end() &&
        (it->second.hasTermination == false || taskAttemptOutcomeStands(it->second, plan.uuid, nowMs)))
    {
      // This attempt already ran here and never runs again. Its container may
      // be one this Brain never learned of (the Brain that launched it
      // stopped before that was replicated), so its outcome is reported under
      // the container that Brain now tracks the attempt by.
      skipLaunch = true;
      const uint128_t earlierUUID = it->second.containerUUID;
      if (containers.contains(earlierUUID) || (earlierUUID != plan.uuid && containerCgroupOwned(earlierUUID)))
      {
        return true;
      }
      TaskTermination termination = {};
      termination.kind = TaskTerminationKind::lost;
      termination.observedAtMs = nowMs;
      termination.summary.assign("lost before duplicate task launch"_ctv);
      (void)noteTaskAttemptTerminal(plan, termination);
      return true;
    }

    TaskAttemptJournalRecord record = {};
    record.deploymentID = deploymentID;
    record.attemptNumber = attemptNumber;
    record.containerUUID = plan.uuid;
    record.state = TaskAttemptJournalState::accepted;
    record.updatedAtMs = nowMs;
    if (persistTaskAttemptJournalRecord(record, failureReport) == false)
    {
      return false;
    }
    taskAttemptJournal.insert_or_assign(record.key(), record);
    return true;
  }

  void noteTaskAttemptRunning(const ContainerPlan& plan) override
  {
    if (plan.config.type != ApplicationType::task || plan.taskAttemptNumber == 0)
    {
      return;
    }

    TaskAttemptJournalRecord& record = taskAttemptJournal[prodigyTaskAttemptJournalKey(plan.config.deploymentID(), plan.taskAttemptNumber)];
    record.deploymentID = plan.config.deploymentID();
    record.attemptNumber = plan.taskAttemptNumber;
    record.containerUUID = plan.uuid;
    record.state = TaskAttemptJournalState::running;
    record.updatedAtMs = Time::now<TimeResolution::ms>();
    record.expiresAtMs = 0;
    record.hasTermination = false;
    record.termination = {};
    String ignored = {};
    (void)persistTaskAttemptJournalRecord(record, &ignored);
  }

  bool noteTaskAttemptTerminal(const ContainerPlan& plan, const TaskTermination& termination) override
  {
    if (plan.config.type != ApplicationType::task || plan.taskAttemptNumber == 0)
    {
      return true;
    }

    TaskAttemptJournalRecord& record = taskAttemptJournal[prodigyTaskAttemptJournalKey(plan.config.deploymentID(), plan.taskAttemptNumber)];
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    // A process that is gone says nothing against the outcome recorded when it
    // ended: that one is reported again.
    const bool recorded = termination.kind == TaskTerminationKind::lost && taskAttemptOutcomeStands(record, plan.uuid, nowMs);
    record.deploymentID = plan.config.deploymentID();
    record.attemptNumber = plan.taskAttemptNumber;
    record.containerUUID = plan.uuid;
    record.state = TaskAttemptJournalState::terminal;
    record.expiresAtMs = 0;
    if (recorded == false)
    {
      record.updatedAtMs = termination.observedAtMs ? termination.observedAtMs : nowMs;
      record.hasTermination = true;
      record.termination = termination;
    }

    String failure = {};
    const bool durable = persistTaskAttemptJournalRecord(record, &failure);
    if (durable == false)
    {
      basics_log("task terminal journal persist failed deploymentID=%llu attempt=%u reason=%s\n",
                 (unsigned long long)record.deploymentID,
                 unsigned(record.attemptNumber),
                 failure.c_str());
    }

    // The journal only makes the outcome survive a Neuron restart. A failed
    // write must not also withhold it from Brain: the attempt would stay
    // "running" there forever. The in-memory terminal record still replays
    // on every Brain reconnect until Brain acknowledges it.
    reportTaskAttemptTerminal(record.deploymentID, record.attemptNumber, record.containerUUID, record.termination);
    return durable;
  }

  void acknowledgeTaskAttemptTerminal(uint64_t deploymentID, uint32_t attemptNumber)
  {
    auto it = taskAttemptJournal.find(prodigyTaskAttemptJournalKey(deploymentID, attemptNumber));
    if (it == taskAttemptJournal.end())
    {
      return;
    }

    TaskAttemptJournalRecord& record = it->second;
    int64_t nowMs = Time::now<TimeResolution::ms>();
    record.state = TaskAttemptJournalState::acknowledged;
    // The outcome stays: a Brain promoted before it was replicated asks for
    // the attempt again. It is kept from the end of the attempt, as Brain
    // keeps its own record, and is gone once Brain accepts a new execution.
    if (record.hasTermination == false) record.updatedAtMs = nowMs;
    record.expiresAtMs = record.updatedAtMs + prodigyTaskExecutionRecordRetentionMs;
    String ignored = {};
    (void)persistTaskAttemptJournalRecord(record, &ignored);
    pruneExpiredTaskAttemptJournalRecords(nowMs);
  }

  template <typename... Args>
  static void verboseNeuronSocketLog(const char *format, Args... args)
  {
    if (verboseNeuronSocketLogsEnabled())
    {
      basics_log(format, args...);
    }
  }

  template <typename T>
  static bool rawStreamIsActive(T *stream)
  {
    if (stream == nullptr)
    {
      return false;
    }

    if (Ring::socketIsClosing(stream))
    {
      return false;
    }

    if (stream->isFixedFile)
    {
      return (stream->fslot >= 0);
    }

    // Brain reconnect can briefly reintroduce a live direct-fd control stream
    // before the steady-state fixed-file path is restored.
    return (stream->fd >= 0);
  }

  template <typename T>
  static bool streamIsActive(T *stream)
  {
    if (rawStreamIsActive(stream) == false)
    {
      return false;
    }

    if constexpr (requires (T *value) { value->connected; })
    {
      return stream->connected;
    }

    return true;
  }

  template <typename T>
  static void queueCloseIfActive(T *stream)
  {
    if (rawStreamIsActive(stream) == false || Ring::socketIsClosing(stream))
    {
      return;
    }

    Ring::queueClose(stream);
  }

  // The failed process is gone and the next one has not started. A fired
  // restart timer whose control close is still in flight (restartAfterClose)
  // is the same state, although pid still names the failed process: nothing
  // can answer a stop frame, and no exit will follow.
  static bool containerBetweenRestarts(const Container *container)
  {
    return container->restartTimer != nullptr || container->pid <= 0 || container->restartAfterClose;
  }

  static void cancelContainerRestart(Container *container)
  {
    if (container->restartTimer != nullptr)
    {
      Ring::queueCancelTimeout(container->restartTimer);
      container->restartTimer = nullptr;
    }
    container->killedOnPurpose = true;
  }

  // Stops a drained source, or retires it at once, as killContainer does, when
  // it has no process to drain. The process can also have failed while its UDP
  // targets were being retired.
  void stopDrainedReplacement(Container *container)
  {
    if (containerBetweenRestarts(container) == false)
    {
      container->stopDrainedReplacement();
      return;
    }
    cancelContainerRestart(container);
    container->replacementTCPStopIssued = true;
    queueDrainedReplacementAck(container);
    ContainerManager::destroyContainer(container);
  }

  bool retireContainerControlBeforeRestart(Container *container)
  {
    if (Ring::socketIsClosing(container))
    {
      container->restartAfterClose = true;
      return true;
    }
    if (rawStreamIsActive(container))
    {
      container->restartAfterClose = true;
      Ring::queueClose(container);
      return true;
    }

    container->reset();
    return false;
  }

  // A state-upload cold restart that settled after its upload was applied.
  // Retire a failed UUID before reporting it, as the upload path does, so a
  // spin frame Brain queued earlier cannot create an untracked owner. The
  // upload can no longer be rejected; a full fence closes the stream as
  // killContainer does.
  void finishRestoredContainerRestart(uint128_t containerUUID, bool restarted, String restartFailure)
  {
    if (!restarted && !retireContainerLaunch(containerUUID))
    {
      basics_log("neuron restored restart retirement fence full uuid=%llu\n", (unsigned long long)containerUUID);
      if (brain != nullptr)
      {
        brain->commandsRejected = true;
        queueCloseIfActive(brain);
      }
      return;
    }
    if (!restarted && restartFailure.size() == 0)
    {
      restartFailure.assign("container process missing during neuron restore"_ctv);
    }
    reportContainerFailed(containerUUID, 0, 0, restartFailure, restarted);
  }

  // The process restart itself. Tests substitute it to exercise the failure
  // report without starting a real process.
  virtual void restartContainerProcess(Container *container, ContainerManager::RestartCompletion done)
  {
    ContainerManager::restartContainer(container, std::move(done));
  }

  // Brain was told restarted=true when the process failed. A restart that
  // cannot start the process again tears the container down, so Brain must
  // hear a named terminal failure or it keeps the replica forever.
  //
  // The restart can await the artifact worker. False once it has failed;
  // true while it runs or after it started the process.
  bool restartFailedContainerOrReport(Container *container)
  {
    if (container == nullptr)
    {
      return false;
    }
    // The failed restart can free the container: keep its identity first.
    const uint128_t containerUUID = container->plan.uuid;
    auto failed = std::make_shared<bool>(false);
    restartContainerProcess(container, [this, containerUUID, failed](bool restarted, String restartFailure) {
      if (restarted) return;
      *failed = true;
      if (restartFailure.size() > 0)
      {
        basics_log("neuron container restart failed uuid=%llu reason=%s\n",
                   (unsigned long long)containerUUID, restartFailure.c_str());
        reportContainerFailed(containerUUID, Time::now<TimeResolution::ms>(), 0, restartFailure, false);
      }
    });
    return *failed == false;
  }

  virtual bool resumeFailedContainerRestart(Container *container)
  {
    return retireContainerControlBeforeRestart(container) || restartFailedContainerOrReport(container);
  }

  void scheduleFailedContainerRestart(Container *container, int64_t failureTimeMs)
  {
    if (container == nullptr || container->pendingDestroy || container->restartTimer != nullptr)
    {
      return;
    }

    uint32_t nextStreak = 0;
    uint32_t delayMs = ContainerManager::failedContainerRestartDelayMs(
        container->restartFailureStreak,
        container->lastRestartFailureMs,
        failureTimeMs,
        nextStreak);
    container->lastRestartFailureMs = failureTimeMs;
    container->restartFailureStreak = nextStreak;
    TimeoutPacket *timer = new TimeoutPacket();
    timer->identifier = container->plan.uuid;
    timer->flags = uint64_t(NeuronTimeoutFlags::restartContainer);
    timer->originator = this;
    timer->setTimeoutMs(delayMs);
    container->restartTimer = timer;
    basics_log("neuron scheduling failed container restart uuid=%llu streak=%u delayMs=%u\n",
               (unsigned long long)container->plan.uuid,
               container->restartFailureStreak,
               delayMs);
    Ring::queueTimeout(timer);
  }

  virtual bool beginAcceptedBrainTransportTLS(NeuronBrainControlStream *stream)
  {
    if (controlTransportCredentials.enabled)
    {
      if (!stream) return false;
      if (controlTransportCredentialLifecycleProjection.protocolVersion == 1 &&
          controlTransportCredentialLifecycleProjection.operation.predecessor.role == ProdigyTransportCredentialNodeRole::neuron &&
          controlTransportCredentialLifecycleProjection.operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::revoke &&
          uint8_t(controlTransportCredentialLifecycleProjection.operation.lifecyclePhase) >= uint8_t(ProdigyTransportCredentialLifecyclePhase::active))
      {
        const auto& operation = controlTransportCredentialLifecycleProjection.operation;
        std::fprintf(stderr, "transport lifecycle credential-refused role=neuron node=%016llx%016llx operation=%016llx%016llx generation=%llu reason=revoked\n",
            (unsigned long long)(uuid >> 64), (unsigned long long)uuid,
            (unsigned long long)(operation.lifecycleOperationUUID >> 64), (unsigned long long)operation.lifecycleOperationUUID,
            (unsigned long long)controlTransportCredentialLifecycleProjection.committedAuthorityGeneration);
        return false;
      }
      // A server cannot initiate a retry with its staged credential. Alternate
      // only on new accepted connections, retaining the selected bundle for
      // this handshake. Ordinary commands stay fenced until activation.
      const bool staged = controlTransportCredentialLifecycleProjection.protocolVersion == 1 &&
          uint8_t(controlTransportCredentialLifecycleProjection.operation.lifecyclePhase) < uint8_t(ProdigyTransportCredentialLifecyclePhase::active);
      stream->transportLifecycleCandidate = staged && tryStagedTransportCredentialOnNextAccept;
      tryStagedTransportCredentialOnNextAccept = staged && !tryStagedTransportCredentialOnNextAccept;
      auto selected = stream->transportLifecycleCandidate ? controlTransportCredentialLifecycleProjection.target : controlTransportCredentials;
      if (!prodigyTransportCredentialBootstrapValid(selected) ||
          selected.self.role != ProdigyTransportCredentialNodeRole::neuron) return false;
      String prelude;
      if (!prodigyRenderLocalTransportCredentialPrelude(selected, prelude)) return false;
      return stream->beginTransportAEGISWithPrelude(true, selected.self.nodeUUID, prelude,
          [selected = std::move(selected)](const String& peer, std::array<uint8_t, 32>& psk, String& context, uint128_t& peerUUID) {
            return prodigyResolveTransportCredentialBootstrapPeer(selected, peer,
                "brain-neuron"_ctv, psk.data(), context, peerUUID);
          });
    }
    return stream->beginTransportTLS(true);
  }

  uint32_t readyPrivateOverlayInterfaceIndex() const override
  {
    return privateOverlayHostRoutingReady && privateOverlayEth ? privateOverlayEth->ifidx : 0;
  }

  uint32_t readyPrivateOverlayMTU() const override
  {
    return privateOverlayHostRoutingReady && privateOverlayEth ? privateOverlayEth->mtu : 0;
  }

  const SwitchboardOverlayRoutingConfig *overlayRoutingConfigForContainerNetworking(void) const override
  {
    return overlayRoutingConfigReceived ? &overlayRoutingConfig : nullptr;
  }

  void collectWormholeMachines(BPFProgram *program, Vector<uint32_t>& machines) override
  {
    if (switchboard) switchboard->collectWormholeMachines(program, machines);
    else Switchboard::collectAdoptedWormholeMachines(program, machines);
  }

  // Keeps the machine routes of declaredOnly containers with whiteholes equal
  // to the machines serving wormholes, after that set changed.
  void syncWhiteholeContainerWormholeRoutes(void)
  {
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container == nullptr || container->plan.useHostNetworkNamespace || container->peer_program == nullptr ||
          container->plan.networkAccess != ContainerNetworkAccess::declaredOnly || container->plan.whiteholes.empty())
        continue;
      (void)container->syncPeerOverlayRoutingProgram();
    }
  }

  bool syncContainerOverlayRoutingPrograms(void)
  {
    bool converged = true;
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container == nullptr || container->plan.useHostNetworkNamespace)
      {
        continue;
      }

      const bool containerConverged = container->syncPeerOverlayRoutingProgram();
      converged = containerConverged && converged;
      // Pair delivery depends on this container's peer map, not on an
      // unrelated ingress/boundary map. Retry only after its own exact map
      // synchronization, without re-entering the global reconciler.
      if (containerConverged && !container->pendingDestroy) applyPendingPairings(container);
    }
    return converged;
  }

  bool syncSwitchboardBalancerOverlayRoutingProgram(void)
  {
    if (switchboard == nullptr || !overlayRoutingConfigReceived)
    {
      return false;
    }

    // XDP answers on the link a packet arrived on. It needs a row only for a
    // route that leaves elsewhere, so a machine with one interface has none.
    auto devices = prodigyReadOverlayEgressDevices(overlayRoutingConfig);
    if (devices && !additionalIngressEth)
      devices->rows.erase(std::remove_if(devices->rows.begin(), devices->rows.end(), [&](const auto& row) {
                            return row.second.ifindex == uint32_t(eth.ifidx);
                          }), devices->rows.end());
    const bool devicesReady = prodigySyncOverlayEgressDevices(switchboard->boundaryRouterProgram(), devices,
                                                              installedBalancerOverlayEgressDevices);

    return prodigySyncOverlayEgressRoutingProgram(switchboard->boundaryRouterProgram(),
                                                  overlayRoutingConfig,
                                                  installedBalancerOverlayPrefixes4,
                                                  installedBalancerOverlayPrefixes6,
                                                  installedBalancerOverlayRouteKeysFull,
                                                  installedBalancerOverlayRouteKeysLow8,
                                                  installedBalancerOverlaySiteRouteSets,
                                                  installedBalancerHostedIngressRouteKeys4,
                                                  installedBalancerHostedIngressRouteKeys6) && devicesReady;
  }

  static bool hostManagementKeyLess(const switchboard_host_management6_key& lhs, const switchboard_host_management6_key& rhs)
  {
    return std::memcmp(&lhs, &rhs, sizeof(lhs)) < 0;
  }

  // Whether lo currently holds this exact IPv6 address. An unreadable
  // address list is not proof of absence.
  virtual bool managementEndpointLoopbackAddressPresent(const IPPrefix& prefix)
  {
    struct ifaddrs *addresses = nullptr;
    if (getifaddrs(&addresses) != 0) return true;
    bool present = false;
    for (struct ifaddrs *entry = addresses; entry != nullptr && present == false; entry = entry->ifa_next)
    {
      if (entry->ifa_addr == nullptr || entry->ifa_addr->sa_family != AF_INET6 ||
          entry->ifa_name == nullptr || std::strcmp(entry->ifa_name, "lo") != 0) continue;
      const auto *address = reinterpret_cast<const struct sockaddr_in6 *>(entry->ifa_addr);
      present = std::memcmp(address->sin6_addr.s6_addr, prefix.network.v6, 16) == 0;
    }
    freeifaddrs(addresses);
    return present;
  }

  // Delete the /128 from lo. Done when the kernel acknowledges the delete, or
  // when the delete is refused because the address is already gone (verified
  // by reading lo back, since the netlink layer does not surface the errno).
  // Any other failure leaves the delivery unapplied for the next sync.
  virtual bool deleteManagementEndpointLoopbackAddress(const IPPrefix& prefix)
  {
    NetDevice loopback;
    loopback.name.assign("lo"_ctv);
    loopback.getInfo();
    if (loopback.ifidx == 0) return false;
    char addressText[INET6_ADDRSTRLEN] = {0};
    if (inet_ntop(AF_INET6, prefix.network.v6, addressText, sizeof(addressText)) == nullptr) return false;
    String address;
    address.assign(addressText);
    return loopback.generateRequest([&](NetlinkMessage *request) {
      loopback.socket.removeIPFromInterface(request, 0, address, prefix.cidr, true, loopback.ifidx);
    }) && loopback.flushDiscardChecked();
  }

  bool removeManagementEndpointLoopbackAddress(const IPPrefix& prefix)
  {
    if (deleteManagementEndpointLoopbackAddress(prefix)) return true;
    const bool absent = managementEndpointLoopbackAddressPresent(prefix) == false;
    if (absent == false) basics_log("neuron management endpoint lo delete failed; retrying on next sync\n");
    return absent;
  }

  virtual bool installManagementEndpointLoopbackAddress(const IPPrefix& prefix, uint8_t mark)
  {
    NetDevice loopback;
    loopback.name.assign("lo"_ctv);
    loopback.getInfo();
    return loopback.ifidx != 0 && addNeuronLoopbackAddress(loopback, prefix, mark);
  }

  virtual bool heldManagementEndpoints(Vector<IPPrefix>& addresses)
  {
    NetDevice loopback;
    loopback.name.assign("lo"_ctv);
    loopback.getInfo();
    return loopback.ifidx != 0 && readMarkedAddresses(loopback, managementEndpointAddressMark, addresses);
  }

  // The master knows only the address that is configured now. One that was
  // retired while this machine was away and its Neuron down is known to nobody,
  // so every other endpoint that an earlier process left on lo goes.
  bool removeLeftoverManagementEndpoints(void)
  {
    Vector<IPPrefix> held = {};
    if (!heldManagementEndpoints(held)) return false;
    bool removed = true;
    for (const IPPrefix& prefix : held)
    {
      if (managementEndpointDelivery.configured() && std::memcmp(prefix.network.v6, managementEndpointDelivery.address.data(), 16) == 0) continue;
      removed = removeManagementEndpointLoopbackAddress(prefix) && removed;
    }
    return removed;
  }

  // Install the master's endpoint address on lo (deprecated, no DAD, so it is
  // never a default source) and admit sibling-encapsulated TCP to it. Only
  // the host netns and its own ingress map are touched; no service restarts.
  bool syncManagementEndpointDelivery(void)
  {
    Vector<switchboard_host_management6_key> keys = {};
    if (managementEndpointDelivery.configured())
    {
      switchboard_host_management6_key key = {};
      std::memcpy(key.address, managementEndpointDelivery.address.data(), sizeof(key.address));
      key.port = htons(managementEndpointDelivery.port);
      keys.push_back(key);
    }
    if (const IPAddress& link = fleetDatapath.routing().link; !link.isNull())
    {
      switchboard_host_management6_key key = {};
      std::memcpy(key.address, link.v6, sizeof(key.address));
      key.port = htons(uint16_t(ReservedPorts::fleet));
      keys.push_back(key);
    }
    bool converged = prodigySyncOverlayPresenceMap(tcx_ingress_program, "host_mgmt6"_ctv, installedHostManagementKeys,
                                                   keys, hostManagementKeyLess);
    if (managementEndpointDeliveryReceived && !leftoverManagementEndpointsRemoved)
    {
      leftoverManagementEndpointsRemoved = removeLeftoverManagementEndpoints();
      converged = leftoverManagementEndpointsRemoved && converged;
    }
    if ((installedManagementEndpointAddress == managementEndpointDelivery) == false)
    {
      auto prefixFor = [](const SwitchboardManagementEndpointDelivery& delivery) -> IPPrefix {
        IPPrefix prefix = {};
        prefix.network.is6 = true;
        std::memcpy(prefix.network.v6, delivery.address.data(), 16);
        prefix.cidr = 128;
        return prefix;
      };
      // Remove what this Neuron installed, and the address the master says
      // this machine must not hold (a former master's address survives a
      // Neuron restart on lo). A removal counts as done only when lo verifiably
      // no longer holds the address; otherwise the delivery stays unapplied and
      // the next state sync or delivery retries it.
      bool removed = true;
      if (installedManagementEndpointAddress.configured() &&
          installedManagementEndpointAddress.address != managementEndpointDelivery.address)
        removed = removeManagementEndpointLoopbackAddress(prefixFor(installedManagementEndpointAddress)) && removed;
      if (!managementEndpointDelivery.empty() && !managementEndpointDelivery.configured())
        removed = removeManagementEndpointLoopbackAddress(prefixFor(managementEndpointDelivery)) && removed;
      bool installed = removed;
      if (removed && managementEndpointDelivery.configured())
        installed = installManagementEndpointLoopbackAddress(prefixFor(managementEndpointDelivery), managementEndpointAddressMark);
      if (installed) installedManagementEndpointAddress = managementEndpointDelivery;
      converged = installed && converged;
      basics_log("neuron management endpoint delivery %s port=%u removed=%d installed=%d\n",
                 managementEndpointDelivery.configured() ? "local" : "absent",
                 unsigned(managementEndpointDelivery.port), int(removed), int(installed));
    }
    return converged;
  }

  // The master's machine holds the fleet link address on lo, as it holds the
  // management endpoint. A machine that is not told to hold it makes sure that
  // it does not: a former master's address survives a restart of the Neuron.
  bool syncFleetLinkAddress(void)
  {
    const ProdigyFleetRouting& routing = fleetDatapath.routing();
    auto prefixOf = [](const IPAddress& address) -> IPPrefix {
      IPPrefix prefix = {};
      prefix.network = address;
      prefix.cidr = 128;
      return prefix;
    };
    if (!installedFleetLink.isNull() && !installedFleetLink.equals(routing.link))
    {
      if (!removeManagementEndpointLoopbackAddress(prefixOf(installedFleetLink))) return false;
      absentFleetLink = installedFleetLink;
      installedFleetLink = {};
    }
    if (!routing.link.isNull())
    {
      if (installedFleetLink.equals(routing.link)) return true;
      if (!installManagementEndpointLoopbackAddress(prefixOf(routing.link), 0)) return false;
      installedFleetLink = routing.link;
      absentFleetLink = {};
      return true;
    }
    if (routing.tag == 0) return true;
    IPAddress link = routing.gateway; // the two differ in the last byte (prodigyFleetLinkAddress)
    link.v6[15] = 2;
    if (!absentFleetLink.equals(link))
    {
      if (!removeManagementEndpointLoopbackAddress(prefixOf(link))) return false;
      absentFleetLink = link;
    }
    return true;
  }

  // Brings every program in line with the fleet routing the Brain gave, the
  // clock and the machine's routes. The Brain hears of a routing once, when the
  // host programs first hold it.
  bool syncFleetRouting(void)
  {
    if (!fleetDatapath.received()) return false;
    fleetDatapath.refresh(Time::now<TimeResolution::ms>());
    const bool host = fleetDatapath.syncHost(tcx_ingress_program, switchboard ? switchboard->boundaryRouterProgram() : nullptr);
    if (announcedFleetForwarding != host)
    {
      announcedFleetForwarding = host;
      applyFleetRoutingToBGP(fleetDatapath.routing(), host);
    }
    const bool link = syncFleetLinkAddress();
    const bool delivery = syncManagementEndpointDelivery();
    bool converged = host && link && delivery;
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container == nullptr || container->pendingDestroy || container->plan.useHostNetworkNamespace || container->peer_program == nullptr) continue;
      if (container->fleetGrantsUnsettled) converged = container->syncFleetGrants() && converged;
      const bool routed = container->syncFleetRoutes();
      converged = routed && converged;
      if (routed && hasPendingStartupPairings(uuid)) applyPendingPairings(container);
    }
    if (host && unconfirmedFleetRouting != 0 && brain != nullptr && streamIsActive(brain))
    {
      Message::construct(brain->wBuffer, NeuronTopic::fleetRouting, unconfirmedFleetRouting);
      Ring::queueSend(brain);
      unconfirmedFleetRouting = 0;
    }
    return converged;
  }

  void configureFleetRouting(const String& serialized)
  {
    ProdigyFleetRouting routing = {};
    String copy = serialized;
    if (!BitseryEngine::deserializeSafe(copy, routing) || !fleetDatapath.adopt(routing, lcsubnet6.dpfx))
    {
      basics_log("neuron refused a fleet routing localTag=%u\n", unsigned(lcsubnet6.dpfx));
      return;
    }
    unconfirmedFleetRouting = routing.generation;
    announcedFleetForwarding.reset();
    basics_log("neuron fleet routing generation=%llu tag=%u clusters=%u link=%d\n", (unsigned long long)routing.generation,
               unsigned(routing.tag), unsigned(routing.routes.size()), int(!routing.link.isNull()));
    (void)syncFleetRouting();
    if (fleetDatapath.unreachable() != 0)
      basics_log("neuron has no route with a global source address to %u clusters of its fleet\n", fleetDatapath.unreachable());
    if (fleetRoutingRefresh == nullptr && Ring::getRingFD() > 0) fleetRoutingRefresh = new FleetRoutingRefresh(this);
  }

  bool syncOverlayRoutingPrograms(void)
  {
    if (!overlayRoutingConfigReceived)
    {
      publishOrdinaryPublicForwardingPrefixes();
      return false;
    }

    const bool ingressOverlayRoutesReady = prodigySyncOverlayEgressRoutingProgram(
        tcx_ingress_program, overlayRoutingConfig, installedIngressOverlayPrefixes4,
        installedIngressOverlayPrefixes6, installedIngressOverlayRouteKeysFull,
        installedIngressOverlayRouteKeysLow8, installedIngressOverlaySiteRouteSets,
        installedIngressHostedIngressRouteKeys4, installedIngressHostedIngressRouteKeys6, true);
    const bool ingressPeersReady = prodigySyncOverlayIngressPeers(
        tcx_ingress_program, overlayRoutingConfig, installedIngressOverlayPeers4,
        installedIngressOverlayPeers6);
    const auto egressDevices = prodigyReadOverlayEgressDevices(overlayRoutingConfig);
    const bool ingressDevicesReady = prodigySyncOverlayEgressDevices(tcx_ingress_program, egressDevices,
                                                                     installedIngressOverlayEgressDevices,
                                                                     &installedIngressOverlayEgressMTUs);
    const bool egressDevicesReady = prodigySyncOverlayEgressDevices(tcx_egress_program, egressDevices,
                                                                    installedEgressOverlayEgressDevices,
                                                                    &installedEgressOverlayEgressMTUs);
    bool converged = ingressOverlayRoutesReady && ingressPeersReady && ingressDevicesReady && egressDevicesReady;

    converged = prodigySyncOverlayEgressRoutingProgram(tcx_egress_program,
                                           overlayRoutingConfig,
                                           installedEgressOverlayPrefixes4,
                                           installedEgressOverlayPrefixes6,
                                           installedOverlayRouteKeysFull,
                                           installedOverlayRouteKeysLow8,
                                           installedOverlaySiteRouteSets,
                                           installedHostedIngressRouteKeys4,
                                           installedHostedIngressRouteKeys6) && converged;

    converged = syncSwitchboardBalancerOverlayRoutingProgram() && converged;
    converged = syncContainerOverlayRoutingPrograms() && converged;
    converged = syncManagementEndpointDelivery() && converged;
    (void)syncFleetRouting(); // a program loaded since then starts with empty maps
    publishOrdinaryPublicForwardingPrefixes();
    return converged;
  }

  void collectWhiteholeBindings(Vector<std::pair<portal_definition, switchboard_whitehole_binding>>& desiredBindings)
  {
    desiredBindings.reserve(whiteholeBindingsByContainer.size());

    for (const auto& [containerID, bindings] : whiteholeBindingsByContainer)
    {
      (void)containerID;
      for (const LocalWhiteholeBindingEntry& binding : bindings)
      {
        desiredBindings.emplace_back(binding.key, binding.value);
      }
    }
  }

  void syncTrackedContainerPeerWhiteholeBindings(void)
  {
    Vector<std::pair<portal_definition, switchboard_whitehole_binding>> desiredBindings = {};
    collectWhiteholeBindings(desiredBindings);

    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container != nullptr && container->pendingDestroy == false)
      {
        container->syncPeerWhiteholeBindingEntries(desiredBindings);
      }
    }
  }

  void syncWhiteholeBindingsProgram(void)
  {
    Vector<std::pair<portal_definition, switchboard_whitehole_binding>> desiredBindings = {};
    collectWhiteholeBindings(desiredBindings);

    // Retained containers' bindings may not be desired again until their
    // recovery settles, so unknown keys are swept only then.
    const bool sweep = retainedRecoverySettled();
    prodigySyncOverlayValueMap(tcx_ingress_program,
                               "whiteholes"_ctv,
                               installedIngressWhiteholeBindingKeys,
                               desiredBindings,
                               prodigyPortalDefinitionLess,
                               switchboardWhiteholeBindingEquals,
                               sweep);
    prodigySyncOverlayValueMap(tcx_egress_program,
                               "whiteholes"_ctv,
                               installedEgressWhiteholeBindingKeys,
                               desiredBindings,
                               prodigyPortalDefinitionLess,
                               switchboardWhiteholeBindingEquals,
                               sweep);
  }

  // Settled: the latest state upload admitted all of its plans, and each
  // retained candidate among them has since been restored, handed to its
  // waitid owner or retired. A member the upload held back does not keep
  // recovery open (a hold may need an operator): its bindings are wanted
  // instead while its process may be live (heldWhiteholeMembers).
  bool retainedRecoverySettled(void) const override
  {
    return stateUploadPlansAdmitted && !stateUploadRestoresPending() && !retainedStateUploadCandidatesPending();
  }

  // Decides an upload member's in-place staging (see
  // ContainerManager::resolveContainerInPlaceStaging). Virtual only so a
  // unit test can hold a member without staging a real in-place root.
  virtual ContainerManager::InPlaceRecovery resolveStateUploadInPlaceStaging(
      const ContainerPlan& plan, bool processPresent, const std::function<bool(int)>& verifyProcessRoot, String& reason)
  {
    return ContainerManager::resolveContainerInPlaceStaging(plan.uuid, plan.config.deploymentID(), processPresent,
                                                            verifyProcessRoot, reason);
  }

  void armHeldWhiteholeTick()
  {
    if (heldWhiteholeTickQueued) return;
    heldWhiteholeTick.clear();
    heldWhiteholeTick.originator = this;
    heldWhiteholeTick.setTimeoutMs(1000);
    heldWhiteholeTickQueued = true;
    Ring::queueTimeout(&heldWhiteholeTick);
  }

  // An unpinned hold has its own retry. For an in-place hold, keep the
  // upload's exact pin without adopting, signalling or reaping the process.
  void keepHeldMemberWhiteholes(const ContainerPlan& plan, const String& leafPath, int pidfd = -1)
  {
    HeldWhiteholeMember& held = heldWhiteholeMembers[plan.uuid];
    held.fragment = plan.fragment;
    held.upload = heldWhiteholeUpload;
    held.pidfd = pidfd;
    held.leafPath = leafPath;
    openWhiteholesForLocalContainer(plan.fragment, plan.whiteholes);
    if (pidfd >= 0) armHeldWhiteholeTick();
  }

  // Check the current holds on each tick so a superseded watch can never
  // release a new owner's fragment. Another task in the leaf or any lookup
  // failure other than a missing leaf keeps the bindings.
  void checkHeldWhiteholeExits()
  {
    releaseHeldMemberWhiteholes([&](const HeldWhiteholeMember& held) {
      if (held.pidfd < 0) return false;
      struct pollfd watch = {held.pidfd, POLLIN, 0};
      if (::poll(&watch, 1, 0) == 1 && (watch.revents & POLLIN))
      {
        ProdigyBundleArtifactFD leaf;
        leaf = Filesystem::openDirectoryAt(-1, held.leafPath);
        pid_t pid = -1;
        if (readStateUploadProcess(leaf, leaf < 0 ? errno : 0, pid) && pid <= 0) return true;
      }
      armHeldWhiteholeTick();
      return false;
    });
  }

  // Release only if no other owner or retained candidate binds the fragment.
  template <typename ShouldRelease>
  void releaseHeldMemberWhiteholes(ShouldRelease shouldRelease)
  {
    for (auto it = heldWhiteholeMembers.begin(); it != heldWhiteholeMembers.end();)
    {
      if (!shouldRelease(it->second)) { ++it; continue; }
      const uint8_t fragment = it->second.fragment;
      it = heldWhiteholeMembers.erase(it);
      bool bound = false;
      for (const auto& [uuid, container] : containers)
        if (container != nullptr && container->plan.fragment == fragment) bound = true;
      for (const auto& [uuid, operation] : pendingStateUploadRestores)
        if (operation != nullptr && operation->container != nullptr && operation->container->plan.fragment == fragment)
          bound = true;
      for (const auto& [uuid, held] : heldWhiteholeMembers)
        if (held.fragment == fragment) bound = true;
      if (!bound) closeLocalWhiteholesToContainer(generateLocalContainerID(fragment));
    }
  }

  // Whitehole maps retained from a previous Neuron are synced without a
  // sweep while retained recovery is open. Once it settles, sweep them once:
  // a binding of a container that died while no Neuron ran, or of a
  // candidate that was never restored, is no longer desired by anything.
  bool retainedWhiteholeSweepPending = true;

  bool storageTeardownRecoveryPending = true;

  bool unreferencedImageSweepPending = true;

  // Containers that ended while no Neuron ran left their images behind. Once
  // each container of this machine is known to hold its own, the rest go. A
  // Brain machine's store is the Brain's to clean: it serves other machines.
  void sweepUnreferencedImagesOnceSettled(void)
  {
    String failure = {};
    if (unreferencedImageSweepPending == false || ContainerStore::autoDestroy == false ||
        retainedRecoverySettled() == false || heldWhiteholeMembers.empty() == false ||
        ContainerManager::heldInPlaceRecoveries.empty() == false || liveContainerInventoryComplete(failure) == false)
    {
      return;
    }
    unreferencedImageSweepPending = false;
    const uint32_t removed = ContainerStore::removeUnreferencedImages([](uint64_t deploymentID) -> bool {
      return ContainerRegistry::referenced(deploymentID);
    });
    if (removed > 0) basics_log("neuron removed %u unreferenced container images\n", removed);
  }

  // A member or a process that may still use the storage under this UUID.
  bool mayOwnStorage(uint128_t uuid) const
  {
    return isPendingContainerLaunch(uuid) || containerRestartInFlight(uuid) || heldWhiteholeMembers.contains(uuid) ||
        containerCgroupOwned(uuid) || quarantinedContainerNetworks.contains(uuid) || ContainerManager::heldInPlaceRecoveries.contains(uuid);
  }

  // Until each container of this machine is known, any storage may have one.
  bool knowsStorageOwners(String& failure) const
  {
    if (firstAddressAssigned || retainedRecoverySettled()) return liveContainerInventoryComplete(failure);
    failure.assign("the containers of this machine are not all recovered yet"_ctv);
    return false;
  }

  // One scan at a time: a disk that hangs keeps one worker step, not one more
  // with each question. Meanwhile the answer is a list that says nothing, and
  // the copies to delete wait for the next scan.
  struct StatefulCopyQuestion {
    const NeuronBrainControlStream *stream = nullptr;
    uint64_t ioGeneration = 0;
    bool operator==(const StatefulCopyQuestion&) const = default;
  } statefulCopyQuestion;
  bool statefulCopyScanInFlight = false;
  Vector<ProdigyStatefulCopyName> statefulCopiesToRemove;
  std::chrono::steady_clock::time_point statefulCopiesToRemoveSince;
  // Why the last list may miss a copy. The machine's log has each reason once.
  String statefulCopiesUnlisted;

  StatefulCopyQuestion presentStatefulCopyQuestion(void) const
  {
    return brain ? StatefulCopyQuestion {brain, brain->ioGeneration} : StatefulCopyQuestion {};
  }

  void sendStatefulCopies(ProdigyStatefulCopyList& list, const String& unlisted)
  {
    if (list.complete) statefulCopiesUnlisted.clear();
    else if (!statefulCopiesUnlisted.equals(unlisted))
    {
      statefulCopiesUnlisted = unlisted;
      basics_log("neuron cannot list all stateful copies yet: %s\n", statefulCopiesUnlisted.c_str());
    }
    list.machineUUID = uuid;
    String serialized;
    BitseryEngine::serialize(serialized, list);
    Message::construct(brain->wBuffer, NeuronTopic::statefulCopies, serialized);
    if (streamIsActive(brain)) Ring::queueSend(brain);
  }

  void scanStatefulCopies(void)
  {
    statefulCopyScanInFlight = true;
    ProdigyStatefulCopyList list = {};
    String unlisted;
    const bool listed = co_await ContainerManager::listStatefulCopies(
        [this](uint128_t uuid) { return mayOwnStorage(uuid); },
        // Another master has not decided it.
        [this, question = statefulCopyQuestion] {
          String failure;
          return presentStatefulCopyQuestion() == question && knowsStorageOwners(failure);
        },
        std::exchange(statefulCopiesToRemove, {}), statefulCopiesToRemoveSince, list, unlisted);
    statefulCopyScanInFlight = false;
    if (brain == nullptr || presentStatefulCopyQuestion() != statefulCopyQuestion) co_return;
    String unknown;
    const bool known = knowsStorageOwners(unknown);
    if (known && statefulCopiesToRemove.empty() == false)
    {
      scanStatefulCopies();
      co_return;
    }
    list.complete = list.complete && listed && known;
    sendStatefulCopies(list, known ? unlisted : unknown);
  }

  void answerStatefulCopies(const ProdigyStatefulCopyRequest& request)
  {
    // The identity of this machine, which it has on every transport.
    if (brain == nullptr || request.version != ProdigyStatefulCopyRequest::currentVersion || request.machineUUID == 0 ||
        request.machineUUID != uuid) return;
    if (presentStatefulCopyQuestion() != statefulCopyQuestion)
    {
      statefulCopyQuestion = presentStatefulCopyQuestion();
      statefulCopiesToRemove.clear();
    }
    String unlisted;
    const bool known = knowsStorageOwners(unlisted);
    if (known && !request.remove.empty())
    {
      if (statefulCopiesToRemove.empty()) statefulCopiesToRemoveSince = std::chrono::steady_clock::now();
      for (const ProdigyStatefulCopyName& name : request.remove)
        if (statefulCopiesToRemove.size() < ProdigyStatefulCopyRequest::maximumRemovals) statefulCopiesToRemove.push_back(name);
    }
    if (known && !statefulCopyScanInFlight)
    {
      scanStatefulCopies();
      return;
    }
    if (known) unlisted.assign("an earlier look at the disks has not ended"_ctv);
    ProdigyStatefulCopyList list = {};
    sendStatefulCopies(list, unlisted);
  }

  void sweepRetainedWhiteholesOnceSettled(void)
  {
    sweepUnreferencedImagesOnceSettled();
    // A process outside the inventory may still use what a member left.
    if (String failure = {}; storageTeardownRecoveryPending && retainedRecoverySettled() && liveContainerInventoryComplete(failure))
    {
      storageTeardownRecoveryPending = false;
      const auto mayOwn = [this](uint128_t uuid) { return mayOwnStorage(uuid); };
      ContainerManager::recoverStorageTeardowns(mayOwn);
      ContainerManager::retireForgottenArtifactRoots(mayOwn);
    }
    if (retainedWhiteholeSweepPending == false || retainedRecoverySettled() == false) return;
    retainedWhiteholeSweepPending = false;
    installedIngressWhiteholeBindingKeys.mapID = 0;
    installedEgressWhiteholeBindingKeys.mapID = 0;
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container != nullptr) container->installedPeerWhiteholeBindingKeys.mapID = 0;
    }
    syncWhiteholeBindingsProgram();
    syncTrackedContainerPeerWhiteholeBindings();
  }

  void openLocalWhiteholes(uint32_t containerID, const Vector<Whitehole>& whiteholes)
  {
    unclaimedWhiteholes.erase(containerID);
    whiteholeBindingsByContainer.erase(containerID);

    for (const Whitehole& whitehole : whiteholes)
    {
      LocalWhiteholeBindingEntry entry = {};
      if (switchboardBuildWhiteholeBinding(whitehole, containerID, lcsubnet6, entry.key, entry.value) == false)
      {
        continue;
      }

      whiteholeBindingsByContainer.emplace(containerID, entry);
    }

    syncWhiteholeBindingsProgram();
    syncTrackedContainerPeerWhiteholeBindings();
  }

  void closeLocalWhiteholesToContainer(uint32_t containerID)
  {
    unclaimedWhiteholes.erase(containerID);
    whiteholeBindingsByContainer.erase(containerID);
    syncWhiteholeBindingsProgram();
    syncTrackedContainerPeerWhiteholeBindings();
  }

  bool resolveOptionalHostRouterBPFPaths(String& hostIngressPath, String& hostEgressPath, String *failureReport = nullptr) const
  {
    hostIngressPath.clear();
    hostEgressPath.clear();

    const char *ingressEnv = getenv("PRODIGY_HOST_INGRESS_EBPF");
    const char *egressEnv = getenv("PRODIGY_HOST_EGRESS_EBPF");
    bool haveIngress = (ingressEnv && *ingressEnv);
    bool haveEgress = (egressEnv && *egressEnv);

    if (haveIngress != haveEgress)
    {
      if (failureReport)
      {
        failureReport->assign("PRODIGY_HOST_INGRESS_EBPF and PRODIGY_HOST_EGRESS_EBPF must be set together"_ctv);
      }
      return false;
    }

    if (haveIngress == false)
    {
      String executablePath = {};
      if (prodigyResolveCurrentExecutablePath(executablePath) == false)
      {
        return false;
      }

      String executableDirectory = {};
      prodigyDirname(executablePath, executableDirectory);
      hostIngressPath.assign(executableDirectory);
      hostEgressPath.assign(executableDirectory);
      if (hostIngressPath.size() > 0 && hostIngressPath[hostIngressPath.size() - 1] != '/')
      {
        hostIngressPath.append('/');
        hostEgressPath.append('/');
      }
      hostIngressPath.append("host.ingress.router.ebpf.o"_ctv);
      hostEgressPath.append("host.egress.router.ebpf.o"_ctv);

      bool defaultIngressReadable = prodigyFileReadable(hostIngressPath);
      bool defaultEgressReadable = prodigyFileReadable(hostEgressPath);
      if (defaultIngressReadable != defaultEgressReadable)
      {
        if (failureReport)
        {
          failureReport->assign("bundled host ingress and egress BPF objects must be present together"_ctv);
        }
        hostIngressPath.clear();
        hostEgressPath.clear();
        return false;
      }
      if (defaultIngressReadable == false)
      {
        hostIngressPath.clear();
        hostEgressPath.clear();
        return false;
      }
      return true;
    }

    hostIngressPath.assign(ingressEnv);
    hostEgressPath.assign(egressEnv);
    return true;
  }

  bool resolveOptionalAdditionalIngressDevice(String& device, String *failureReport = nullptr) const
  {
    return prodigyResolveOptionalAdditionalIngressDevice(device, failureReport);
  }

  void queueBrainAccept(void)
  {
    if (brainListener.isFixedFile == false || brainListener.fslot < 0)
    {
      basics_log("queueBrainAccept missing fixed-file listener listenerFD=%d listenerFslot=%d\n",
                 brainListener.fd,
                 brainListener.fslot);
      return;
    }

    // Exactly one accept is armed at a time: its peer address lands in the
    // single buffer below, which acceptHandler reads before arming the next.
    // A second armed accept would write the same buffer.
    if (brainAcceptArmed) return;
    brainAcceptArmed = true;
    brainAcceptAddress = {};
    brainAcceptAddressLength = sizeof(brainAcceptAddress);
    submitBrainAccept();
  }

  virtual void submitBrainAccept(void)
  {
    Ring::queueAccept(&brainListener, reinterpret_cast<struct sockaddr *>(&brainAcceptAddress),
                      &brainAcceptAddressLength, SOCK_NONBLOCK | SOCK_CLOEXEC);
  }

  bool brainAcceptArmed = false;
  struct sockaddr_storage brainAcceptAddress = {};
  socklen_t brainAcceptAddressLength = 0;

  // The peer address of the accept that just completed, as IPv6 (IPv4 as
  // ::ffff:a.b.c.d). False when the accept reported none.
  bool takeBrainAcceptAddress(uint8_t address[16]) const
  {
    memset(address, 0, 16);
    if (brainAcceptAddress.ss_family == AF_INET6 && brainAcceptAddressLength >= socklen_t(sizeof(sockaddr_in6)))
    {
      memcpy(address, &reinterpret_cast<const sockaddr_in6 *>(&brainAcceptAddress)->sin6_addr, 16);
      return true;
    }
    if (brainAcceptAddress.ss_family == AF_INET && brainAcceptAddressLength >= socklen_t(sizeof(sockaddr_in)))
    {
      address[10] = address[11] = 0xff;
      memcpy(address + 12, &reinterpret_cast<const sockaddr_in *>(&brainAcceptAddress)->sin_addr, 4);
      return true;
    }
    return false;
  }

  bool verifyBrainTransportTLSPeer(void)
  {
    return verifyBrainTransportTLSPeer(brain);
  }

  // Verifies the current stream or an accepted one that has not yet proven
  // its peer. Only the current stream gets the post-authentication kick.
  bool verifyBrainTransportTLSPeer(NeuronBrainControlStream *stream)
  {
    if (stream != nullptr && stream->transportAEGISEnabled() && stream->tlsPeerVerified)
    {
      noteAuthenticatedBrainSource(stream);
      // The stream has just published the mutual proof. Preserve the same
      // post-authentication hardware-profile kick as the TLS path.
      if (stream == brain && !stream->transportLifecycleCandidate)
        (void)queueMachineHardwareProfileToBrainIfReady("transport-aegis-peer-verified");
      return true;
    }
    if (stream == nullptr || stream->transportEncryptionEnabled() == false || stream->tlsPeerVerified)
    {
      return true;
    }

    if (stream->isTransportNegotiated() == false)
    {
      return true;
    }

    uint128_t peerUUID = 0;
    if (stream->extractAuthenticatedPeerUUID(peerUUID) == false)
    {
      basics_log("neuron transport tls missing brain peer uuid fd=%d fslot=%d\n", stream->fd, stream->fslot);
      PRODIGY_DEBUG_LOG(
                   "neuron brain tls-verify missing-peer-uuid fd=%d fslot=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d\n",
                   stream->fd,
                   stream->fslot,
                   int(stream->pendingSend),
                   int(stream->pendingRecv),
                   int(stream->isTransportNegotiated()));
      PRODIGY_DEBUG_FLUSH();
      return false;
    }

    stream->tlsPeerUUID = peerUUID;
    stream->tlsPeerVerified = true;
    noteAuthenticatedBrainSource(stream);
    basics_log("neuron brain transport tls peer verified fd=%d fslot=%d\n", stream->fd, stream->fslot);
    PRODIGY_DEBUG_LOG(
                 "neuron brain tls-verify ok peerUUID=%llu fd=%d fslot=%d pendingSend=%d pendingRecv=%d queued=%llu\n",
                 (unsigned long long)peerUUID,
                 stream->fd,
                 stream->fslot,
                 int(stream->pendingSend),
                 int(stream->pendingRecv),
                 (unsigned long long)stream->queuedSendOutstandingBytes());
    PRODIGY_DEBUG_FLUSH();
    if (stream == brain) (void)queueMachineHardwareProfileToBrainIfReady("transport-tls-peer-verified");
    return true;
  }

  void destroyRetiredBrainControlStream(NeuronBrainControlStream *stream)
  {
    if (stream == nullptr)
    {
      return;
    }

    closingBrainControls.erase(stream);
    RingDispatcher::eraseMultiplexee(stream);
    delete stream;
  }

  void destroyRetiredBrainControlStreamIfDrained(NeuronBrainControlStream *stream)
  {
    if (stream == nullptr || closingBrainControls.contains(stream) == false)
    {
      return;
    }

    if (Ring::socketIsClosing(stream) || rawStreamIsActive(stream) || stream->pendingSend || stream->pendingRecv)
    {
      return;
    }

    destroyRetiredBrainControlStream(stream);
  }

  void fenceStateUploadRestoresForControl(NeuronBrainControlStream *stream)
  {
    if (withheldInventoryStream == stream) withheldInventoryStream = nullptr;
    // Pointer plus socket generation does not identify a newly allocated
    // stream at a retired address. Revoke the old identity before deletion;
    // only a newly admitted state upload can authorize another attempt.
    for (auto& [uuid, operation] : pendingStateUploadRestores)
    {
      (void)uuid;
      if (operation->stream == stream) operation->stream = nullptr;
      if (operation->requestedStream == stream) operation->requestedStream = nullptr;
    }
  }

  void resetContainerLaunchControlForBrainReplacement(void)
  {
    // Keep ordinary pending plans visible until the replacement stream has
    // authenticated and replayed them. Their old generation remains fenced,
    // and explicit terminal kills remain terminal across this handoff.
    resetContainerLaunchControlGeneration(true);
    // A replay is authorized by one exact Brain-control stream. The next
    // replacement must authenticate and supply it again.
    pendingContainerLaunchReplays.clear();
    // The replacement stream sends every outstanding resize again.
    pendingContainerResizes.clear();
    // Retained-process restoration owns an already-live process, so preserve
    // that exact owner while invalidating ordinary queued launches. The
    // operation still needs a new authenticated state upload before its
    // stream identity can become current again.
    for (auto& [containerUUID, operation] : pendingStateUploadRestores)
    {
      (void)containerUUID;
      if (operation != nullptr && operation->container != nullptr &&
          operation->container->pendingDestroy == false)
      {
        if (operation->terminalRetirementPending)
        {
          const bool rebound = rebindPendingContainerLaunchForStateUploadRestore(
              operation->container->plan.uuid, operation->launchAdmissionGeneration);
          operation->launchAdmissionGeneration =
              rebound ? containerLaunchControlGeneration : 0;
          (void)retireContainerLaunch(operation->container->plan.uuid);
        }
        else
        {
          // This retained-process operation already owns the exact pending
          // claim. Rebind that claim to the replacement control generation;
          // it must continue through admitRepeatedStateUploadRestore rather
          // than be treated as an ordinary artifact replay.
          if (!rebindPendingContainerLaunchForStateUploadRestore(
                  operation->container->plan.uuid, operation->launchAdmissionGeneration))
          {
            operation->launchAdmissionGeneration =
                beginPendingContainerLaunch(operation->container->plan);
          }
          else
          {
            operation->launchAdmissionGeneration = containerLaunchControlGeneration;
          }
        }
      }
    }
  }

  template <typename Map>
  static void canonicalizeContainerPlanIdentityMap(Map& map)
  {
    Vector<typename Map::value_type> entries = {};
    entries.reserve(map.size());
    for (const auto& entry : map)
    {
      entries.push_back(entry);
    }
    std::sort(entries.begin(), entries.end(), [](const auto& left, const auto& right) {
      return left.first < right.first;
    });

    Map canonical = {};
    canonical.reserve(entries.size());
    for (auto& entry : entries)
    {
      canonical.emplace(std::move(entry.first), std::move(entry.second));
    }
    map = std::move(canonical);
  }

  static void canonicalizeContainerPlanIdentityCapabilities(bytell_hash_set<int>& capabilities)
  {
    Vector<int> entries = {};
    entries.reserve(capabilities.size());
    for (const int capability : capabilities)
    {
      entries.push_back(capability);
    }
    std::sort(entries.begin(), entries.end());

    bytell_hash_set<int> canonical = {};
    canonical.reserve(entries.size());
    for (const int capability : entries)
    {
      canonical.insert(capability);
    }
    capabilities = std::move(canonical);
  }

  static bool subscriptionPairingIdentityLess(const SubscriptionPairing& left,
                                              const SubscriptionPairing& right)
  {
    if (left.address != right.address) return left.address < right.address;
    if (left.service != right.service) return left.service < right.service;
    if (left.port != right.port) return left.port < right.port;
    return left.secret < right.secret;
  }

  static bool advertisementPairingIdentityLess(const AdvertisementPairing& left,
                                               const AdvertisementPairing& right)
  {
    if (left.address != right.address) return left.address < right.address;
    if (left.service != right.service) return left.service < right.service;
    return left.secret < right.secret;
  }

  static void canonicalizeContainerPlanIdentity(ContainerPlan& plan)
  {
    canonicalizeContainerPlanIdentityCapabilities(plan.config.capabilities);
    canonicalizeContainerPlanIdentityMap(plan.subscriptions);
    canonicalizeContainerPlanIdentityMap(plan.advertisements);
    canonicalizeContainerPlanIdentityMap(plan.subscriptionPairings.map);
    canonicalizeContainerPlanIdentityMap(plan.advertisementPairings.map);
    for (auto& [service, pairings] : plan.subscriptionPairings.map)
    {
      (void)service;
      std::sort(pairings.begin(), pairings.end(), subscriptionPairingIdentityLess);
    }
    for (auto& [service, pairings] : plan.advertisementPairings.map)
    {
      (void)service;
      std::sort(pairings.begin(), pairings.end(), advertisementPairingIdentityLess);
    }
  }

  // What the Brain itself changes on a container whose launch is still
  // pending: the mesh pairs and re-keys it, credentials and QUIC connection-ID
  // keys rotate, a live deployment update restates its wormholes, whiteholes
  // and network access, a canary becomes base, and the store gains a shard
  // group. The rest is runtime status. Every other field was fixed when the
  // launch was scheduled; a field added to the plan counts as fixed until it
  // is named here.
  static void copyBrainUpdatedLaunchFields(ContainerPlan& to, const ContainerPlan& from)
  {
    to.subscriptionPairings = from.subscriptionPairings;
    to.advertisementPairings = from.advertisementPairings;
    to.hasCredentialBundle = from.hasCredentialBundle;
    to.credentialBundle = from.credentialBundle;
    to.wormholes = from.wormholes;
    to.whiteholes = from.whiteholes;
    to.networkAccess = from.networkAccess;
    to.lifetime = from.lifetime;
    to.restartOnFailure = from.restartOnFailure; // follows the lifetime
    to.nShardGroups = from.nShardGroups;
    to.state = from.state;
    to.runtimeReady = from.runtimeReady;
    to.recoveryHeld = from.recoveryHeld;
    to.recoveryHeldReason = from.recoveryHeldReason;
    to.recoveryHeldSinceMs = from.recoveryHeldSinceMs;
  }

  // The grant an in-place vertical resize changes on every member, a pending
  // one included. No process holds the old grant once the old worker drained,
  // so the relaunch starts at the new one. Preparation of a storage image that
  // exists never shrinks or recreates it, and refuses one smaller than the
  // grant.
  static void copyBrainResizedLaunchFields(ContainerPlan& to, const ContainerPlan& from)
  {
    to.config.nLogicalCores = from.config.nLogicalCores;
    to.config.sharedCPUMillis = from.config.sharedCPUMillis;
    to.config.memoryMB = from.config.memoryMB;
    to.config.storageMB = from.config.storageMB;
  }

  static bool endSeedBootstrap(ContainerPlan& plan)
  {
    if (!prodigyStatefulSeededMemberBecomesOrdinary(plan.statefulTopology, plan.subscriptions, plan.advertisements,
                                                    plan.statefulMeshRoles)) return false;
    plan.initialEmptyStoreAuthorized = false;
    return true;
  }

  // Null when both plans describe the same launch; otherwise the name of a
  // field that differs and may not, for the rejection's error line.
  static const char *containerLaunchIdentityMismatch(ContainerPlan admitted, ContainerPlan supplied)
  {
    copyBrainUpdatedLaunchFields(supplied, admitted);
    copyBrainResizedLaunchFields(supplied, admitted);
    // A repair can finish between two statements of its replacement's launch.
    if (admitted.statefulTopology.servingMode != supplied.statefulTopology.servingMode)
      for (ContainerPlan *plan : {&admitted, &supplied})
        endSeedBootstrap(*plan);
    // The client role can move between them, and a new master may not know yet
    // which port the process has. The inventory names what the process holds.
    for (ContainerPlan *plan : {&admitted, &supplied})
    {
      plan->advertisements.erase(plan->statefulMeshRoles.client);
      plan->statefulMeshRoles.client = 0;
    }
    canonicalizeContainerPlanIdentity(admitted);
    canonicalizeContainerPlanIdentity(supplied);
    String admittedIdentity = {}, suppliedIdentity = {};
    if (!BitseryEngine::serialize(admittedIdentity, admitted) ||
        !BitseryEngine::serialize(suppliedIdentity, supplied)) return "unserializable";
    if (admittedIdentity == suppliedIdentity) return nullptr;

    const char *mismatch = nullptr;
    auto check = [&](const char *name, auto&& field) {
      if (mismatch != nullptr) return;
      ContainerPlan probe = admitted;
      field(probe) = field(supplied);
      String identity = {};
      if (!BitseryEngine::serialize(identity, probe) || identity != admittedIdentity) mismatch = name;
    };
    check("uuid", [](ContainerPlan& plan) -> auto& { return plan.uuid; });
    check("config.applicationID", [](ContainerPlan& plan) -> auto& { return plan.config.applicationID; });
    check("config.versionID", [](ContainerPlan& plan) -> auto& { return plan.config.versionID; });
    check("config.containerBlobSHA256", [](ContainerPlan& plan) -> auto& { return plan.config.containerBlobSHA256; });
    check("config.filesystemMB", [](ContainerPlan& plan) -> auto& { return plan.config.filesystemMB; });
    check("config", [](ContainerPlan& plan) -> auto& { return plan.config; });
    check("applicationName", [](ContainerPlan& plan) -> auto& { return plan.applicationName; });
    check("subscriptions", [](ContainerPlan& plan) -> auto& { return plan.subscriptions; });
    check("advertisements", [](ContainerPlan& plan) -> auto& { return plan.advertisements; });
    check("taskAttemptNumber", [](ContainerPlan& plan) -> auto& { return plan.taskAttemptNumber; });
    check("fragment", [](ContainerPlan& plan) -> auto& { return plan.fragment; });
    check("useHostNetworkNamespace", [](ContainerPlan& plan) -> auto& { return plan.useHostNetworkNamespace; });
    check("addresses", [](ContainerPlan& plan) -> auto& { return plan.addresses; });
    check("assignedGPUMemoryMBs", [](ContainerPlan& plan) -> auto& { return plan.assignedGPUMemoryMBs; });
    check("assignedGPUDevices", [](ContainerPlan& plan) -> auto& { return plan.assignedGPUDevices; });
    check("createdAtMs", [](ContainerPlan& plan) -> auto& { return plan.createdAtMs; });
    check("shardGroup", [](ContainerPlan& plan) -> auto& { return plan.shardGroup; });
    check("requiresDatacenterUniqueTag", [](ContainerPlan& plan) -> auto& { return plan.requiresDatacenterUniqueTag; });
    check("isStateful", [](ContainerPlan& plan) -> auto& { return plan.isStateful; });
    check("statefulMeshRoles", [](ContainerPlan& plan) -> auto& { return plan.statefulMeshRoles; });
    check("statefulTopology", [](ContainerPlan& plan) -> auto& { return plan.statefulTopology; });
    check("initialEmptyStoreAuthorized", [](ContainerPlan& plan) -> auto& { return plan.initialEmptyStoreAuthorized; });
    return mismatch != nullptr ? mismatch : "unnamed";
  }

  // Holds the launch the current Brain stream restated until the old worker
  // has drained. The newest restatement on that stream is the one launched.
  bool queuePendingContainerLaunchReplay(ContainerPlan plan,
                                         NeuronContainerMetricPolicy metricPolicy,
                                         const char **mismatch = nullptr)
  {
    auto pending = pendingContainerLaunchPlans.find(plan.uuid);
    if (pending == pendingContainerLaunchPlans.end())
    {
      return false;
    }
    const char *differs = containerLaunchIdentityMismatch(pending->second, plan);
    if (mismatch != nullptr) *mismatch = differs;
    if (differs != nullptr)
    {
      return false;
    }
    // The inventory reports this plan until the launch is published, and the
    // Brain takes the pairings it names as the ones the process will hold.
    copyBrainUpdatedLaunchFields(pending->second, plan);
    copyBrainResizedLaunchFields(pending->second, plan);
    // The restated plan already reflects every change sent before it. A
    // change still queued from an earlier stream would undo a later one.
    dropPendingContainerPayloads(plan.uuid);
    pendingContainerResizes.erase(plan.uuid);
    PendingContainerLaunchReplay replay = {};
    replay.plan = std::move(plan);
    replay.metricPolicy = metricPolicy;
    const uint128_t uuid = replay.plan.uuid;
    pendingContainerLaunchReplays.insert_or_assign(uuid, std::move(replay));
    return true;
  }

  void resumeDrainedPendingContainerLaunchReplay(uint128_t uuid)
  {
    auto found = pendingContainerLaunchReplays.find(uuid);
    if (found == pendingContainerLaunchReplays.end())
    {
      return;
    }
    PendingContainerLaunchReplay replay = std::move(found->second);
    pendingContainerLaunchReplays.erase(found);
    if (isContainerLaunchRetired(uuid) ||
        !handoffDrainedPendingContainerLaunchForAuthenticatedReplay(uuid))
    {
      return;
    }
    launchContainerFromBrain(std::move(replay.plan), 0, replay.metricPolicy);
  }

  void pendingContainerLaunchDrained(uint128_t uuid) override
  {
    resumeDrainedPendingContainerLaunchReplay(uuid);
    pendingContainerInventorySettled();
  }

  void pendingContainerInventorySettled()
  {
    if (withheldInventoryStream == nullptr) return;
    if (brain != withheldInventoryStream || brain->ioGeneration != withheldInventoryGeneration ||
        !streamIsActive(brain) || Ring::socketIsClosing(brain) || brain->commandsRejected ||
        brain->transportLifecycleCandidate ||
        (controlTransportCredentials.enabled &&
         !transportPeerProjectionControlCurrent(brain, withheldInventoryGeneration, withheldInventoryPeer)))
    {
      withheldInventoryStream = nullptr;
      return;
    }
    if (!stateUploadRestoresPending() && !stateUploadReplyHeldByCandidates())
      queueNeuronStateUpload();
  }

  void retireBrainControlStream(NeuronBrainControlStream *stream, const char *reason = nullptr)
  {
    if (stream == nullptr)
    {
      return;
    }

    fenceStateUploadRestoresForControl(stream);

    if (pendingBundleArtifact != nullptr && pendingBundleArtifact->stream == stream)
    {
      pendingBundleArtifact.reset();
      deferredBundleTransition = false;
    }

    if (stream == brain)
    {
      validatedWorkerBundleTransitionIOGeneration = 0;
      // Frames and suspended launches belong to this exact control stream.
      // A replacement stream starts a new bounded launch generation; stale
      // coroutines verify their generation before they can publish.
      resetContainerLaunchControlForBrainReplacement();
      brain = nullptr;
      resumeHeldContainerReads();
      fleetAnnouncer.controlLost();
    }

    // Keep replaced brain-control stream objects alive until their own close CQE
    // lands. Deleting them early lets stale close completions race with allocator
    // reuse and tear down the replacement control stream instead.
    bool awaitingCloseCompletion =
        Ring::socketIsClosing(stream) || rawStreamIsActive(stream) || stream->pendingSend || stream->pendingRecv;
    if (awaitingCloseCompletion == false)
    {
      destroyRetiredBrainControlStream(stream);
      return;
    }

    if (rawStreamIsActive(stream) && Ring::socketIsClosing(stream) == false)
    {
      queueCloseIfActive(stream);
    }

    closingBrainControls.insert(stream);
    basics_log("neuron retire brain control stream=%p reason=%s closing=%d active=%d pendingSend=%d pendingRecv=%d fd=%d fslot=%d retained=%zu\n",
               static_cast<void *>(stream),
               (reason ? reason : "unknown"),
               int(Ring::socketIsClosing(stream)),
               int(streamIsActive(stream)),
               int(stream->pendingSend),
               int(stream->pendingRecv),
               stream->fd,
               stream->fslot,
               size_t(closingBrainControls.size()));
  }

  static uint64_t monotonicNowNs(void)
  {
    struct timespec ts = {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    {
      return 0;
    }

    return (uint64_t(ts.tv_sec) * 1'000'000'000ULL) + uint64_t(ts.tv_nsec);
  }

  constexpr static uint64_t collectableScalingDimensionsMask(void)
  {
    return ProdigyMetrics::maskForScalingDimension(ScalingDimension::cpu) | ProdigyMetrics::maskForScalingDimension(ScalingDimension::memory) | ProdigyMetrics::maskForScalingDimension(ScalingDimension::storage);
  }

  static uint64_t activeMetricsMask(const Container *container)
  {
    if (container == nullptr)
    {
      return 0;
    }

    return (container->neuronScalingDimensionsMask & collectableScalingDimensionsMask());
  }

  // A background child is observed (its charge, its OOM kills) whether or
  // not a scaler samples the container.
  static bool containerNeedsMetricsTick(const Container *container)
  {
    return activeMetricsMask(container) != 0 || (container != nullptr && container->backgroundChildCgroup >= 0);
  }

  static uint32_t normalizedMetricsCadenceMs(const Container *container)
  {
    uint32_t cadenceMs = (container ? container->neuronMetricsCadenceMs : 0);
    if (cadenceMs == 0)
    {
      cadenceMs = ProdigyMetrics::defaultNeuronCollectionCadenceMs;
    }

    if (cadenceMs < 250)
    {
      cadenceMs = 250;
    }

    return cadenceMs;
  }

  // How often a container whose cores moved is searched for threads on the
  // cores it gave up.
  constexpr static uint32_t strayThreadsCadenceMs = 1000;

  uint32_t minimumActiveMetricsCadenceMs(void) const
  {
    uint32_t cadenceMs = 0;

    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (containerNeedsMetricsTick(container))
      {
        uint32_t candidate = normalizedMetricsCadenceMs(container);
        if (cadenceMs == 0 || candidate < cadenceMs)
        {
          cadenceMs = candidate;
        }
      }
      if (container->isolatedCoresMoved && (cadenceMs == 0 || strayThreadsCadenceMs < cadenceMs))
      {
        cadenceMs = strayThreadsCadenceMs;
      }
    }

    return cadenceMs;
  }

  void armMetricsTick(uint32_t cadenceMs)
  {
    if (cadenceMs == 0)
    {
      return;
    }

    metricsTick.clear();
    metricsTick.flags = uint64_t(NeuronTimeoutFlags::metricsTick);
    metricsTick.originator = this;
    metricsTick.setTimeoutMs(cadenceMs);
    Ring::queueTimeout(&metricsTick);
    metricsTickQueued = true;
  }

  void ensureMetricsTickQueued(void) override
  {
    if (metricsTickQueued)
    {
      return;
    }

    uint32_t cadenceMs = minimumActiveMetricsCadenceMs();
    if (cadenceMs == 0)
    {
      return;
    }

    armMetricsTick(cadenceMs);
  }

  void ensureWormholeFlowGCTickQueued(void)
  {
    if (wormholeFlowGC == nullptr && tcx_egress_program != nullptr && eth.ifidx != 0)
    {
      wormholeFlowGC = new WormholeFlowGC(uint32_t(eth.ifidx));
    }
  }

  void ensureGatewayMACRefresh(void)
  {
    if (gatewayMACRefresh == nullptr && eth.ifidx != 0)
    {
      gatewayMACRefresh = new GatewayMACRefresh(this);
    }
  }

  bool collectInterfaceAddresses(Vector<ProdigyInterfaceAddress>& addresses) override
  {
    return prodigyCollectInterfaceAddresses(addresses);
  }

  // Whether any interface holds private4, and the private IPv4 addresses that
  // this one holds, in its order. False when they cannot be read.
  virtual bool readInterfacePrivate4(bool& present, Vector<uint32_t>& held)
  {
    struct ifaddrs *interfaces = nullptr;
    if (getifaddrs(&interfaces) != 0) return false;
    for (const struct ifaddrs *entry = interfaces; entry != nullptr; entry = entry->ifa_next)
    {
      if (entry->ifa_addr == nullptr || entry->ifa_name == nullptr || entry->ifa_addr->sa_family != AF_INET) continue;
      const uint32_t address = reinterpret_cast<const struct sockaddr_in *>(entry->ifa_addr)->sin_addr.s_addr;
      present = present || address == private4.v4;
      if (std::strcmp(entry->ifa_name, eth.name.c_str()) == 0 && isRFC1918Private4(address)) held.push_back(address);
    }
    freeifaddrs(interfaces);
    return true;
  }

  virtual uint32_t readPrivate4Gateway(uint32_t address)
  {
    return eth.getPrivate4Gateway(address);
  }

  // A DHCP lease can end, or first arrive, while this Neuron runs. The machine
  // binds this address when it dials and asks for this gateway's MAC, so
  // follow the interface. Without a successor, the last known values stay.
  void refreshPrivate4(void) override
  {
    bool present = false;
    Vector<uint32_t> held;
    if (readInterfacePrivate4(present, held) == false || (present == false && held.empty())) return;
    if (present == false)
    {
      // The same choice as at boot: the interface's last private address.
      basics_log("neuron private4 changed ifidx=%d from %u to %u\n", eth.ifidx, ntohl(private4.v4), ntohl(held.back()));
      private4.is6 = false;
      private4.v4 = held.back();
    }
    const uint32_t gateway = readPrivate4Gateway(private4.v4);
    if (gateway == 0 || gateway == gateway4.v4) return;
    basics_log("neuron gateway4 changed ifidx=%d from %u to %u\n", eth.ifidx, ntohl(gateway4.v4), ntohl(gateway));
    const uint32_t previous = gateway4.v4;
    gateway4.is6 = false;
    gateway4.v4 = gateway;
    if (thisBrain != nullptr) thisBrain->noteLocalGatewayChange(previous, gateway);
  }

  // The master finds this machine, and every other one wraps packets to it, by
  // the addresses in its inventory. A new inventory would run every probe.
  void refreshInventoryAddresses(void)
  {
    Vector<ProdigyInterfaceAddress> held = {};
    bool newPrefix6 = false;
    if (inventoryRoutesPending || hardwareProfile.inventoryComplete == false || collectInterfaceAddresses(held) == false) return;
    MachineHardwareProfile refreshed = hardwareProfile;
    if (prodigyRefreshInventoryAddresses(refreshed, held, &newPrefix6) == false) return;
    basics_log("neuron interface addresses changed ifidx=%d\n", eth.ifidx);
    // The Brain decides by the captured routes whether peers in a new IPv6
    // prefix are on this link. The addresses go out together with those.
    if (newPrefix6 && beginDeferredHardwareInventoryCollection(DeferredInventoryPart::ipv6Routes))
    {
      inventoryRoutesPending = true;
      addressesAwaitingRoutes = std::move(held);
      return;
    }
    hardwareProfile = std::move(refreshed);
    if (newPrefix6) replaceCapturedIPv6Routes({});
    republishMachineHardwareProfile("interface-addresses");
  }

  // Without a capture the Brain goes by the gateway that it has on record.
  void replaceCapturedIPv6Routes(const Vector<MachineToolCapture>& captures)
  {
    Vector<MachineToolCapture>& stored = hardwareProfile.network.captures;
    stored.erase(std::remove_if(stored.begin(), stored.end(), [](const MachineToolCapture& capture) {
                   return capture.tool.equal("ip"_ctv) && capture.phase.equal("route-show-ipv6"_ctv);
                 }), stored.end());
    for (const MachineToolCapture& capture : captures) if (capture.succeeded) stored.push_back(capture);
  }

  // Writes every copy even when the MAC is unchanged: a container whose
  // network was being set up during a change took the earlier one.
  void adoptGatewayMAC(const uint8_t mac[ETH_ALEN])
  {
    if (std::memcmp(eth.gateway_mac, mac, sizeof(eth.gateway_mac)) != 0)
    {
      basics_log("neuron gateway mac changed ifidx=%d to %02x:%02x:%02x:%02x:%02x:%02x\n",
                 eth.ifidx, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
      std::memcpy(eth.gateway_mac, mac, sizeof(eth.gateway_mac));
    }
    switchboardSyncGatewayMAC(tcx_ingress_program, eth.gateway_mac);
    switchboardSyncGatewayMAC(tcx_egress_program, eth.gateway_mac);
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container) switchboardSyncGatewayMAC(container->peer_program, eth.gateway_mac);
    }
    if (switchboard) switchboard->syncGatewayMAC();
  }

  void armFailedContainerArtifactGCTick(void)
  {
    failedContainerArtifactGCTick.clear();
    failedContainerArtifactGCTick.flags = uint64_t(NeuronTimeoutFlags::logGC);
    failedContainerArtifactGCTick.originator = this;
    failedContainerArtifactGCTick.setTimeoutMs(failedContainerArtifactCleanupIntervalMs);
    Ring::queueTimeout(&failedContainerArtifactGCTick);
    failedContainerArtifactGCTickQueued = true;
  }

  void ensureFailedContainerArtifactGCTickQueued(void)
  {
    if (failedContainerArtifactGCTickQueued)
    {
      return;
    }

    armFailedContainerArtifactGCTick();
  }

  // The walk and removals grow with the retention tree, so they run on the
  // artifact worker. One pass at a time: a tick that finds one still running
  // leaves it to finish, and a pass the worker cannot take now is retried on
  // the next tick. Without a worker the pass runs here, as before.
  void cleanupExpiredFailedContainerArtifacts(void)
  {
    if (failedContainerArtifactGCInFlight)
    {
      return;
    }
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    if (artifactIO)
    {
      auto failure = std::make_shared<String>();
      auto cleaned = std::make_shared<bool>(true);
      failedContainerArtifactGCInFlight = artifactIO->submitFinal(
          0,
          [nowMs, failure, cleaned] {
            *cleaned = ContainerManager::cleanupExpiredFailedContainerArtifacts(nowMs, failure.get());
          },
          [this, failure, cleaned] {
            failedContainerArtifactGCInFlight = false;
            if (*cleaned == false && failure->size() > 0)
            {
              basics_log("neuron failed-container artifact gc failed reason=%s\n", failure->c_str());
            }
          },
          [this](std::exception_ptr) {
            failedContainerArtifactGCInFlight = false;
            basics_log("neuron failed-container artifact gc failed reason=worker job failed\n");
          });
      return;
    }
    String failure = {};
    if (ContainerManager::cleanupExpiredFailedContainerArtifacts(nowMs, &failure) == false && failure.size() > 0)
    {
      basics_log("neuron failed-container artifact gc failed reason=%s\n", failure.c_str());
    }
  }

  // Kernel-wide tunables such as transparent hugepages belong to the daemon's
  // Neuron only when it runs directly on its machine. A fake machine in a test
  // cluster runs the same daemon in its own cgroup namespace on a shared kernel.
  bool ownsMachineKernel(void) const
  {
    return ownsMachineRootCgroup() && prodigyProcessInInitialKernelNamespaces();
  }

  // The driver may initialize every GPU for each nvidia-smi run, which takes up
  // to a few seconds per GPU. By now the machine is registered without them.
  static DeferredHardwareInventoryResult collectDeferredGpuInventoryResult(void)
  {
    DeferredHardwareInventoryResult result = {};
    ProdigyMachineHardwareCollectorOptions options = {};
    options.gpuProbeTimeoutSeconds = 30;
    prodigyCollectGpuInventory(result.hardware.gpus, options);
    result.part = DeferredInventoryPart::gpus;
    return result;
  }

  static DeferredHardwareInventoryResult collectDeferredIPv6RoutesResult(void)
  {
    DeferredHardwareInventoryResult result = {};
    result.part = DeferredInventoryPart::ipv6Routes;
    String output = {};
    (void)prodigyCaptureRouteTables(true, result.hardware.network.captures, output);
    return result;
  }

  static DeferredHardwareInventoryResult collectDeferredHardwareInventoryResult(bool machineKernelOwned, bool acceptUnansweredProbes)
  {
    DeferredHardwareInventoryResult result = {};
    // Configure before measuring, so the report describes the machine as it
    // will run containers. Each retry reapplies the same idempotent policy.
    MachineToolCapture transparentHugepages = {};
    if (prodigyConfigureTransparentHugepages(machineKernelOwned, String(prodigyTransparentHugepageSysfsRoot), transparentHugepages) == false)
    {
      basics_log("error: neuron could not disable transparent hugepages: %s\n", transparentHugepages.failure.c_str());
    }
    ProdigyMachineHardwareCollectorOptions hardwareCollectorOptions = {};
    // This already runs on the deferred inventory worker.  Route discovery is
    // required for family-specific egress placement, while benchmarks remain
    // outside the boot path.
    hardwareCollectorOptions.allowLocalCommands = true;
    hardwareCollectorOptions.collectOptionalBenchmarks = false;
    hardwareCollectorOptions.acceptUnansweredProbes = acceptUnansweredProbes;
    hardwareCollectorOptions.verifyQuotaRoot = ContainerManager::containerQuotaRootSample;
    prodigyCollectMachineHardwareProfile(result.hardware, hardwareCollectorOptions);
    result.hardware.memory.captures.push_back(std::move(transparentHugepages));
    struct utsname names = {};
    if (uname(&names) == 0) prodigyRecordMachineHostname(names.nodename, result.hardware.captures);
    serializeMachineHardwareProfileForBrainTransport(result.hardware, result.serializedHardwareProfile);
    return result;
  }

  static void serializeMachineHardwareProfileForBrainTransport(const MachineHardwareProfile& hardware, String& serialized)
  {
    MachineHardwareProfile transportHardware = hardware;
    // The brain needs one bounded kernel-route capture to distinguish an
    // on-link IPv6 prefix from a routed one. Other large tool captures stay
    // local so the initial neuron-control frame remains compact.
    prodigyStripMachineHardwareCapturesForBrainTransport(transportHardware);
    serialized.clear();
    BitseryEngine::serialize(serialized, transportHardware);
  }

  static bool deferredHardwareInventoryResultReadyForAdoption(const DeferredHardwareInventoryResult& result)
  {
    return result.serializedHardwareProfile.size() > 0 && result.hardware.inventoryComplete;
  }

  static uint32_t deferredHardwareInventoryRetryDelayMs(uint32_t attempts)
  {
    return 250u << std::min(attempts, 4u);
  }

  // The inventory is adopted once per process, so a slow probe gets time to
  // answer. A disk that hangs for good must not keep the rest of its machine
  // out of the cluster.
  static bool deferredHardwareInventoryAcceptsUnansweredProbes(uint32_t attempts)
  {
    return attempts >= 3;
  }

  // A canceled io_uring timeout can be dispatched after its original owner
  // begins destruction. Keep the packet in this heap-owned dispatcher until
  // that terminal completion, rather than leaving a member packet for Ring to
  // dereference after Neuron's storage has gone away.
  class DeferredHardwareInventoryRetryWake final : public TimeoutDispatcher {
  private:
    Neuron *owner = nullptr;
    TimeoutPacket packet = {};

  public:
    DeferredHardwareInventoryRetryWake(Neuron& requestedOwner, uint32_t delayMs)
        : owner(&requestedOwner)
    {
      packet.dispatcher = this;
      packet.setTimeoutMs(delayMs);
      Ring::queueTimeout(&packet);
    }

    void abandon(void)
    {
      owner = nullptr;
      Ring::queueCancelTimeout(&packet);
    }

    void dispatchTimeout(TimeoutPacket *completedPacket) override
    {
      if (completedPacket != &packet)
      {
        return;
      }
      Neuron *completedOwner = owner;
      owner = nullptr;
      if (completedOwner != nullptr)
      {
        completedOwner->deferredHardwareInventoryRetryWake = nullptr;
        completedOwner->beginDeferredHardwareInventoryCollection();
      }
      delete this;
    }
  };

  void scheduleDeferredHardwareInventoryRetry(void)
  {
    if (deferredHardwareInventoryRetryWake != nullptr || hardwareProfile.inventoryComplete)
    {
      return;
    }

    const uint32_t delayMs = deferredHardwareInventoryRetryDelayMs(deferredHardwareInventoryRetryAttempts);
    if (deferredHardwareInventoryRetryAttempts != UINT32_MAX)
    {
      ++deferredHardwareInventoryRetryAttempts;
    }
    deferredHardwareInventoryRetryWake = new DeferredHardwareInventoryRetryWake(*this, delayMs);
  }

  void resetDeferredHardwareInventoryRetry(void)
  {
    deferredHardwareInventoryRetryAttempts = 0;
    if (deferredHardwareInventoryRetryWake != nullptr)
    {
      DeferredHardwareInventoryRetryWake *wake = deferredHardwareInventoryRetryWake;
      deferredHardwareInventoryRetryWake = nullptr;
      wake->abandon();
    }
  }

  // Heap-owned like DeferredHardwareInventoryRetryWake: a canceled timeout may
  // complete after the Neuron is gone, so the packet must outlive it.
  class NeuronWake final : public TimeoutDispatcher {
  private:
    Neuron *owner = nullptr;
    NeuronWake *Neuron::*slot = nullptr;
    void (Neuron::*woken)(void) = nullptr;
    TimeoutPacket packet = {};

  public:
    NeuronWake(Neuron& requestedOwner, NeuronWake *Neuron::*requestedSlot, void (Neuron::*requestedWoken)(void), uint32_t delayMs)
        : owner(&requestedOwner), slot(requestedSlot), woken(requestedWoken)
    {
      packet.dispatcher = this;
      packet.setTimeoutMs(delayMs);
      Ring::queueTimeout(&packet);
    }

    void abandon(void)
    {
      owner = nullptr;
      Ring::queueCancelTimeout(&packet);
    }

    void dispatchTimeout(TimeoutPacket *completedPacket) override
    {
      if (completedPacket != &packet)
      {
        return;
      }
      Neuron *completedOwner = owner;
      owner = nullptr;
      if (completedOwner != nullptr)
      {
        completedOwner->*slot = nullptr;
        (completedOwner->*woken)();
      }
      delete this;
    }
  };

  void abandonNeuronWake(NeuronWake *Neuron::*slot)
  {
    if (NeuronWake *wake = std::exchange(this->*slot, nullptr); wake != nullptr)
    {
      wake->abandon();
    }
  }

  static int64_t internetBenchmarkClockMs(void)
  {
    return prodigyMonotonicNs() / 1'000'000LL;
  }

  void armInternetBenchmarkWake(int64_t delayMs)
  {
    if (delayMs < 0 || internetBenchmarkTimersEnabled == false || internetBenchmarkWake != nullptr || Ring::getRingFD() <= 0)
    {
      return;
    }

    constexpr int64_t maximumDelayMs = 7LL * 24LL * 60LL * 60LL * 1000LL;
    internetBenchmarkWake = new NeuronWake(*this, &Neuron::internetBenchmarkWake, &Neuron::driveInternetBenchmarkNow,
                                           uint32_t(std::clamp<int64_t>(delayMs, 1'000, maximumDelayMs)));
  }

  void driveStorageCheck(void)
  {
    const int64_t nowMs = internetBenchmarkClockMs();
    for (auto it = storageChecks.begin(); it != storageChecks.end();)
    {
      const auto& check = **it;
      const String& path = check.result.path;
      if (check.ready.load(std::memory_order_acquire))
      {
        storageHealth.note(check.result);
        auto silent = std::find_if(silentStorageMounts.begin(), silentStorageMounts.end(), [&](const String& mount) { return mount.equals(path); });
        if (silent != silentStorageMounts.end())
        {
          basics_log("neuron storage mount %.*s answers again (error=%d)\n", int(path.size()), reinterpret_cast<const char *>(path.data()), check.result.error);
          silentStorageMounts.erase(silent);
        }
        it = storageChecks.erase(it);
        continue;
      }
      if (nowMs - check.startedMs >= prodigyStorageCheckSilentMs && !storageMountSilent(path))
      {
        silentStorageMounts.emplace_back().assign(path);
        basics_log("neuron storage mount %.*s is silent\n", int(path.size()), reinterpret_cast<const char *>(path.data()));
      }
      ++it;
    }
    storageSteps.refresh(silentStorageMounts);
    if (storageTelemetryIO) storageTelemetryIO->refresh(silentStorageMounts);
    if (!storageChecksPaused) startStorageCheckWorker();
    reportStorageFailure(nowMs);
    if (storageCheckWake == nullptr && Ring::getRingFD() > 0)
    {
      storageCheckWake = new NeuronWake(*this, &Neuron::storageCheckWake, &Neuron::driveStorageCheck, prodigyStorageCheckIntervalMs);
    }
  }

  void startStorageMountCheck(const String& path)
  {
    for (const auto& check : storageChecks)
      if (check->result.path.equals(path)) return;
    auto check = std::make_shared<ProdigyStorageCheckHandoff>();
    check->result.path.assign(path);
    check->startedMs = internetBenchmarkClockMs();
    storageChecks.push_back(check);
    std::thread([check, planned = plannedStorageMounts.contains(path)]() {
      prodigyRunStorageCheck(check->result, planned);
      check->ready.store(true, std::memory_order_release);
    }).detach();
  }

  virtual void startStorageCheckWorker(void)
  {
    Vector<String> paths = {};
    ContainerManager::collectConfiguredContainerStorageMountPaths(paths);
    paths.push_back(String(ContainerStoreRoot::containers()));
    for (const String& path : paths) startStorageMountCheck(path);
  }

  // Said again to every new master, and every minute, because the master may
  // have to wait before it can spare this machine.
  void reportStorageFailure(int64_t nowMs)
  {
    String path = {};
    int error = 0;
    if (!storageHealth.failure(path, error) || brain == nullptr || !streamIsActive(brain)) return;
    if (storageFailureReportedOn == brain->ioGeneration && nowMs - storageFailureReportedMs < prodigyStorageFailureRepeatMs) return;
    storageFailureReportedOn = brain->ioGeneration;
    storageFailureReportedMs = nowMs;

    String reason = {};
    reason.snprintf<"{}: {}"_ctv>(path, String(strerror(error)));
    for (const MachineDiskHardwareProfile& disk : hardwareProfile.disks)
    {
      if (!disk.mountPath.equals(path) || prodigyDiskIsContainerStorageFilesystem(disk)) continue;
      reason.snprintf_add<", disk {} {} {}"_ctv>(disk.name, disk.model, disk.serial);
    }
    String report = {};
    prodigyStorageFailureReport(reason, report);
    basics_log("neuron %.*s\n", int(report.size()), reinterpret_cast<const char *>(report.data()));
    Message::construct(brain->wBuffer, NeuronTopic::hardwareFailure, report);
    Ring::queueSend(brain);
  }

  // Artifact downloads are the Neuron's own bulk link traffic; never measure
  // over them. The worker separately refuses a link already carrying traffic.
  bool internetBenchmarkLocallyBusy(void)
  {
    return pendingContainerDownloads.begin() != pendingContainerDownloads.end();
  }

  // Machine join: arm the first measurement. Idempotent once armed.
  void noteInternetBenchmarkJoined(void)
  {
    if (internetBenchmarkSchedule.armed == false)
    {
      internetBenchmarkSchedule.seedJitter(uint64_t(uuid) ^ uint64_t(uuid >> 64) ^ uint64_t(prodigyMonotonicNs()));
    }
    const int64_t nowMs = internetBenchmarkClockMs();
    internetBenchmarkSchedule.noteJoined(nowMs);
    driveInternetBenchmark(nowMs);
  }

  void driveInternetBenchmarkNow(void)
  {
    driveInternetBenchmark(internetBenchmarkClockMs());
  }

  void driveInternetBenchmark(int64_t nowMs)
  {
    std::shared_ptr<InternetBenchmarkHandoff> finished = internetBenchmarkHandoff;
    if (finished != nullptr)
    {
      bool ready = false;
      ProdigyInternetBenchmarkOutcome outcome = ProdigyInternetBenchmarkOutcome::failed;
      MachineInternetBenchmarkProfile benchmark = {};
      {
        std::lock_guard<std::mutex> lock(finished->mutex);
        if (finished->ready)
        {
          ready = true;
          outcome = finished->outcome;
          benchmark = std::move(finished->benchmark);
        }
      }
      if (ready)
      {
        internetBenchmarkHandoff.reset();
        completeInternetBenchmark(outcome, std::move(benchmark), nowMs);
      }
    }

    const ProdigyInternetBenchmarkDecision decision = internetBenchmarkSchedule.poll(nowMs, internetBenchmarkLocallyBusy());
    if (decision == ProdigyInternetBenchmarkDecision::start)
    {
      startInternetBenchmarkWorker();
    }
    else if (decision == ProdigyInternetBenchmarkDecision::postponeBusy || decision == ProdigyInternetBenchmarkDecision::skipBusy)
    {
      basics_log("neuron internet benchmark %s: container artifact download in progress\n",
                 decision == ProdigyInternetBenchmarkDecision::skipBusy ? "skipped this cycle" : "postponed");
    }

    armInternetBenchmarkWake(internetBenchmarkSchedule.wakeDelayMs(nowMs));
  }

  virtual void startInternetBenchmarkWorker(void)
  {
    auto handoff = std::make_shared<InternetBenchmarkHandoff>();
    internetBenchmarkHandoff = handoff;

    // Hand the worker owned copies only.
    ProdigyInternetBenchmarkPolicy policy = {};
    policy = internetBenchmarkSchedule.policy;
    policy.serverID.assign(internetBenchmarkSchedule.policy.serverID);
    policy.host.assign(internetBenchmarkSchedule.policy.host);
    policy.toolPathOverride.assign(internetBenchmarkSchedule.policy.toolPathOverride);
    // Count bytes on the kernel-selected Internet interfaces. None known
    // means every non-loopback interface, which only tightens the caps.
    Vector<String> interfaces = {};
    for (const MachineNicHardwareProfile& nic : hardwareProfile.network.nics)
    {
      for (const MachineNicSubnetHardwareProfile& subnet : nic.subnets)
      {
        if (subnet.internetReachable)
        {
          String name = {};
          name.assign(nic.name);
          interfaces.push_back(std::move(name));
          break;
        }
      }
    }

    std::thread([handoff, policy = std::move(policy), interfaces = std::move(interfaces)]() mutable {
      MachineInternetBenchmarkProfile benchmark = {};
      ProdigyInternetBenchmarkOutcome outcome = ProdigyInternetBenchmarkOutcome::failed;
      try
      {
        outcome = prodigyRunInternetBenchmarkWorker(
            benchmark,
            policy,
            [&](uint64_t& bytes) -> bool { return prodigySampleNetworkBytes(interfaces, bytes); },
            [](uint32_t ms) { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); });
      } catch (...)
      {
        benchmark = {};
        benchmark.attempted = true;
        benchmark.failure.assign("internet benchmark worker failed"_ctv);
        outcome = ProdigyInternetBenchmarkOutcome::failed;
      }

      std::lock_guard<std::mutex> lock(handoff->mutex);
      handoff->benchmark = std::move(benchmark);
      handoff->outcome = outcome;
      handoff->ready = true;
    }).detach();
  }

  // Apply a finished run on the Neuron thread and republish the hardware
  // profile when the benchmark section changed. A failed run publishes as
  // unknown (failure set, figures zero), never as a zero measurement.
  void completeInternetBenchmark(ProdigyInternetBenchmarkOutcome outcome, MachineInternetBenchmarkProfile benchmark, int64_t nowMs)
  {
    (void)internetBenchmarkSchedule.noteFinished(nowMs, outcome);
    if (outcome == ProdigyInternetBenchmarkOutcome::busy)
    {
      basics_log("neuron internet benchmark postponed: link busy\n");
      return;
    }

    prodigySanitizeInternetBenchmarkForPublication(benchmark);
    basics_log("neuron internet benchmark %s downloadMbps=%u uploadMbps=%u latencyMs=%u server=%s failure=%s\n",
               outcome == ProdigyInternetBenchmarkOutcome::measured
                   ? "measured"
                   : (outcome == ProdigyInternetBenchmarkOutcome::minimum ? "stopped at its byte cap, rates are minimums," : "unknown"),
               benchmark.downloadMbps,
               benchmark.uploadMbps,
               benchmark.latencyMs,
               benchmark.serverName.c_str(),
               benchmark.failure.c_str());

    if (hardwareProfile.inventoryComplete == false || hardwareProfile.network.internet == benchmark)
    {
      return;
    }

    hardwareProfile.network.internet = std::move(benchmark);
    republishMachineHardwareProfile("internet-benchmark");
  }

  // Send the changed profile to the Brain, which already has an earlier one.
  void republishMachineHardwareProfile(const char *reason)
  {
    serializeMachineHardwareProfileForBrainTransport(hardwareProfile, serializedHardwareProfile);
    if (thisBrain != nullptr)
    {
      thisBrain->adoptLocalMachineHardwareProfile(hardwareProfile);
    }
    if (brain != nullptr)
    {
      // The profile frame is the one channel every Brain version accepts.
      brain->initialMachineHardwareProfileQueued = false;
    }
    (void)queueMachineHardwareProfileToBrainIfReady(reason);
  }

  // Takes a finished reading, or starts one, and sets the next wake.
  void driveDiskWear(void)
  {
    static constexpr uint32_t everyMs = 6 * 60 * 60 * 1000, pollMs = 1'000;
    if (diskWearEnabled == false || diskWearWake != nullptr)
    {
      return;
    }
    uint32_t delayMs = pollMs;
    if (diskWearHandoff == nullptr)
    {
      startDiskWearWorker();
    }
    else
    {
      std::unique_lock<std::mutex> lock(diskWearHandoff->mutex);
      if (diskWearHandoff->ready)
      {
        const std::vector<ProdigyDiskWearReading> disks = std::move(diskWearHandoff->disks);
        lock.unlock();
        diskWearHandoff.reset();
        completeDiskWear(disks);
        delayMs = everyMs;
      }
    }
    if (Ring::getRingFD() > 0)
    {
      diskWearWake = new NeuronWake(*this, &Neuron::diskWearWake, &Neuron::driveDiskWear, delayMs);
    }
  }

  virtual void startDiskWearWorker(void)
  {
    diskWearHandoff = std::make_shared<DiskWearHandoff>();
    std::vector<ProdigyDiskWearReading> disks;
    for (const MachineDiskHardwareProfile& disk : hardwareProfile.disks)
    {
      // The others are filesystems on these.
      if (ProdigyDiskWearReading reading = ProdigyDiskWearReading::of(disk); reading.path.starts_with("/dev/")) disks.push_back(std::move(reading));
    }
    std::thread([handoff = diskWearHandoff, reader = diskWearReader, disks = std::move(disks)]() mutable {
      static constexpr auto directory = "/var/lib/prodigy"_ctv;
      String path = {}, text = {}, failure = {};
      path.snprintf<"{}/disk-wear"_ctv>(directory);
      ProdigyDiskWearHistory history = {};
      std::ifstream file(path.c_str());
      history.load(file);
      if (prodigyReadDiskWear(disks, *reader, history, Time::now<TimeResolution::ms>()))
      {
        text.assign(history.text());
        if (!ContainerStore::ensureDirectoryTree(directory, 0755, &failure) || !ContainerStore::atomicWriteRuntimeFile(path, text, &failure))
          std::fprintf(stderr, "could not keep the disk wear history: %s\n", failure.c_str());
      }
      std::lock_guard<std::mutex> lock(handoff->mutex);
      handoff->disks = std::move(disks);
      handoff->ready = true;
    }).detach();
  }

  // Publishes what is new. The counters move with every write, so those alone
  // go out once a day.
  void completeDiskWear(const std::vector<ProdigyDiskWearReading>& disks)
  {
    static constexpr int64_t dayMs = 24LL * 60 * 60 * 1000;
    bool changed = false;
    for (const ProdigyDiskWearReading& read : disks)
    {
      basics_log("neuron disk wear %s model=%s %s\n", read.name.c_str(), read.model.c_str(), prodigyDescribeDiskWear(read.wear).c_str());
      for (MachineDiskHardwareProfile& disk : hardwareProfile.disks)
      {
        // The inventory can have changed while the worker read.
        if (!read.isOf(disk)) continue;
        if (MachineDiskWear known = {}; prodigyDiskWear(disk, known))
        {
          if (known.outlasts(read.wear) || (known.sameFinding(read.wear) && read.wear.readAtMs - known.readAtMs < dayMs)) continue;
        }
        prodigySetDiskWear(disk, read.wear);
        changed = true;
      }
    }
    if (changed)
    {
      republishMachineHardwareProfile("disk-wear");
    }
  }

  void armDeferredHardwareInventoryWakePoll(void)
  {
    if (deferredHardwareInventoryWakePollQueued || deferredHardwareInventoryWake.fd < 0)
    {
      return;
    }

    Ring::queuePollProcessFD(&deferredHardwareInventoryWake, deferredHardwareInventoryWake.fd, false, POLLIN);
    deferredHardwareInventoryWakePollQueued = true;
  }

  void drainDeferredHardwareInventoryWake(void)
  {
    if (deferredHardwareInventoryWake.fd < 0)
    {
      return;
    }

    uint64_t signal = 0;
    while (::read(deferredHardwareInventoryWake.fd, &signal, sizeof(signal)) == sizeof(signal))
    {
    }
  }

  // False if another collection still runs.
  bool beginDeferredHardwareInventoryCollection(DeferredInventoryPart part = DeferredInventoryPart::whole)
  {
    {
      std::lock_guard<std::mutex> lock(deferredHardwareInventoryMutex);
      if (deferredHardwareInventoryInFlight)
      {
        return false;
      }

      deferredHardwareInventoryInFlight = true;
    }

    PRODIGY_DEBUG_LOG( "neuron deferred hardware begin wakeFD=%d\n", deferredHardwareInventoryWake.fd);
    PRODIGY_DEBUG_FLUSH();

    const bool ownsKernel = ownsMachineKernel();
    const bool acceptUnanswered = deferredHardwareInventoryAcceptsUnansweredProbes(deferredHardwareInventoryRetryAttempts);
    std::thread([this, ownsKernel, acceptUnanswered, part]() mutable {
      DeferredHardwareInventoryResult result = {};
      result.part = part;
      try
      {
        result = part == DeferredInventoryPart::gpus         ? collectDeferredGpuInventoryResult()
                 : part == DeferredInventoryPart::ipv6Routes ? collectDeferredIPv6RoutesResult()
                                                             : collectDeferredHardwareInventoryResult(ownsKernel, acceptUnanswered);
      } catch (const std::exception& ex)
      {
        basics_log("Neuron deferred hardware inventory threw exception=%s\n", ex.what());
      } catch (...)
      {
        basics_log("Neuron deferred hardware inventory threw exception=unknown\n");
      }

      PRODIGY_DEBUG_LOG( "neuron deferred hardware collected inventoryComplete=%d serializedBytes=%llu logicalCores=%u memoryMB=%u disks=%llu nics=%llu failure=%s\n",
                   int(result.hardware.inventoryComplete),
                   (unsigned long long)result.serializedHardwareProfile.size(),
                   result.hardware.cpu.logicalCores,
                   result.hardware.memory.totalMB,
                   (unsigned long long)result.hardware.disks.size(),
                   (unsigned long long)result.hardware.network.nics.size(),
                   result.hardware.inventoryFailure.c_str());
      PRODIGY_DEBUG_FLUSH();

      {
        std::lock_guard<std::mutex> lock(deferredHardwareInventoryMutex);
        deferredHardwareInventoryReady = std::move(result);
      }

      if (deferredHardwareInventoryWake.fd >= 0)
      {
        uint64_t signal = 1;
        ssize_t wrote = ::write(deferredHardwareInventoryWake.fd, &signal, sizeof(signal));
        PRODIGY_DEBUG_LOG( "neuron deferred hardware wake-signaled fd=%d wrote=%lld errno=%d(%s)\n",
                     deferredHardwareInventoryWake.fd,
                     (long long)wrote,
                     (wrote < 0 ? errno : 0),
                     (wrote < 0 ? strerror(errno) : "ok"));
        PRODIGY_DEBUG_FLUSH();
      }
      else
      {
        PRODIGY_DEBUG_LOG( "neuron deferred hardware wake-skipped fd=%d\n", deferredHardwareInventoryWake.fd);
        PRODIGY_DEBUG_FLUSH();
      }
    }).detach();
    return true;
  }

  // Keep the failed collection with its reason, tell the local Brain, and
  // report it to a Brain that asked. Collection keeps retrying with backoff.
  void noteIncompleteHardwareInventory(MachineHardwareProfile partial)
  {
    if (hardwareProfile.inventoryComplete)
    {
      return;
    }

    partial.inventoryComplete = false;
    if (partial.inventoryFailure.size() == 0)
    {
      partial.inventoryFailure.assign("hardware inventory collection produced no profile"_ctv);
    }
    serializeMachineHardwareProfileForBrainTransport(partial, serializedIncompleteHardwareProfile);
    incompleteHardwareProfile = std::move(partial);
    if (thisBrain != nullptr)
    {
      thisBrain->noteLocalMachineHardwareInventoryFailure(incompleteHardwareProfile);
    }
    (void)queueMachineHardwareInventoryFailureToBrainIfReady();
  }

  bool queueMachineHardwareInventoryFailureToBrainIfReady(void)
  {
    if (brain == nullptr || brain->hardwareInventoryFailureRequested == false || streamIsActive(brain) == false ||
        (brain->transportEncryptionEnabled() && (brain->isTransportNegotiated() == false || brain->tlsPeerVerified == false)))
    {
      return false;
    }

    if (serializedHardwareProfile.size() > 0 || serializedIncompleteHardwareProfile.size() == 0 ||
        brain->sentHardwareInventoryFailure.equals(incompleteHardwareProfile.inventoryFailure))
    {
      return false;
    }

    Message::construct(brain->wBuffer, NeuronTopic::machineHardwareInventoryFailure, serializedIncompleteHardwareProfile);
    brain->sentHardwareInventoryFailure = incompleteHardwareProfile.inventoryFailure;
    Ring::queueSend(brain);
    if (RingDispatcher::dispatcher != nullptr && Ring::getRingFD() > 0)
    {
      Ring::submitPending();
    }
    return true;
  }

  bool appendMachineHardwareProfileFrameIfReady(String& outbound)
  {
    if (serializedHardwareProfile.size() == 0)
    {
      return false;
    }

    Message::construct(outbound, NeuronTopic::machineHardwareProfile, serializedHardwareProfile);
    return true;
  }

  void appendInitialBrainControlFrames(String& outbound)
  {
    // The master uses this attestation together with the following stateUpload
    // before it advances the next worker.
    String faultDigest;
    if (postExecDigestFaultActive(faultDigest))
    {
      postExecDigestFaultReported = true;
      schedulePostExecDigestFaultTick();
    }
    const String& reportedDigest = faultDigest.empty() ? installedBundleDigest : faultDigest;
    // Capability tail: projection(1), two retired zero bytes (formerly the
    // cluster-pair and cousin-discovery capabilities), lifecycle(1), the
    // retired COUSIN purpose byte (zero), then this binary's
    // ProdigyBinaryVersion(8). The Brain reads the slots positionally, so the
    // retired bytes stay zero.  Brain holds work that needs every Neuron at its
    // own version (in-place stateful rollouts) on this value.
    // processInstance follows, so a Brain can limit a stop of this machine
    // to the Prodigy that registered.
    if (controlTransportCredentials.enabled)
      Message::construct(outbound, NeuronTopic::registration, bootTimeMs, kernel, osID, osVersionID,
                         haveFragments(), reportedDigest, uint8_t(1), uint8_t(0), uint8_t(0), uint8_t(1), uint8_t(0),
                         uint64_t(ProdigyBinaryVersion), processInstance);

    else
      Message::construct(outbound, NeuronTopic::registration, bootTimeMs, kernel, osID, osVersionID,
                         haveFragments(), installedBundleDigest, uint8_t(1), uint8_t(0), uint8_t(0), uint8_t(1), uint8_t(0),
                         uint64_t(ProdigyBinaryVersion), processInstance);
  }

  void queueAttestedInitialBrainControlFrames(NeuronBrainControlStream *stream)
  {
    if (installedBundleDigestReady == false || stream != brain || streamIsActive(stream) == false)
    {
      return;
    }
    stream->initialMachineHardwareProfileQueued = false;
    appendInitialBrainControlFrames(stream->wBuffer);
    // No image an earlier stream was asked for counts on this one. The Brain
    // closes the stream over an image it cannot read, so the one that was due
    // goes last: it must not keep the others from their turn.
    if (requestedContainerDownloads > 0)
    {
      containerDownloadOrder.push_back(containerDownloadOrder.front());
      containerDownloadOrder.pop_front();
    }
    requestedContainerDownloads = 0;
    receivedArtifactsAwaitingAdmission.clear();
    if (stream->transportLifecycleCandidate)
    {
      Ring::queueSend(stream);
      return;
    }
    (void)appendContainerDownloadRequests(stream->wBuffer);
    (void)queueMachineHardwareProfileToBrainIfReady("brain-control-accept");
    (void)appendHealthyContainerFrames(stream->wBuffer);
    if (stream->pendingSend == false)
    {
      Ring::queueSend(stream);
    }
    Ring::submitPending();
  }

  void queueInstalledBundleDigestAttestation(NeuronBrainControlStream *stream)
  {
    if (installedBundleDigestReady)
    {
      queueAttestedInitialBrainControlFrames(stream);
      return;
    }
    if (installedBundleDigestInFlight || artifactIO == nullptr)
    {
      if (artifactIO == nullptr && stream == brain) queueCloseIfActive(stream);
      return;
    }
    String executable = {};
    if (prodigyResolveCurrentExecutablePath(executable) == false)
    {
      if (stream == brain) queueCloseIfActive(stream);
      return;
    }
    installedBundleDigestInFlight = true;
    auto digest = std::make_shared<String>();
    const uint64_t streamGeneration = stream->ioGeneration;
    if (artifactIO->submit(
            0,
            [executable, digest] { (void)prodigyResolveInstalledBundleDigestForExecutable(executable, *digest); },
            [this, stream, streamGeneration, digest] {
              installedBundleDigestInFlight = false;
              if (digest->empty())
              {
                if (brain == stream && stream->ioGeneration == streamGeneration)
                {
                  queueCloseIfActive(stream);
                }
                else if (brain != nullptr)
                {
                  queueInstalledBundleDigestAttestation(brain);
                }
                return;
              }
              installedBundleDigest = std::move(*digest);
              installedBundleDigestReady = true;
              if (brain == stream && stream->ioGeneration == streamGeneration)
              {
                queueAttestedInitialBrainControlFrames(stream);
              }
              else if (brain != nullptr)
              {
                queueInstalledBundleDigestAttestation(brain);
              }
            },
            [this, stream, streamGeneration](std::exception_ptr) {
              installedBundleDigestInFlight = false;
              if (brain == stream && stream->ioGeneration == streamGeneration)
              {
                queueCloseIfActive(stream);
              }
              else if (brain != nullptr)
              {
                queueInstalledBundleDigestAttestation(brain);
              }
            }) == false)
    {
      installedBundleDigestInFlight = false;
      if (stream == brain) queueCloseIfActive(stream);
    }
  }

  uint32_t appendHealthyContainerFrames(String& outbound)
  {
    uint32_t queued = 0;

    for (const auto& [containerUUID, container] : containers)
    {
      (void)containerUUID;
      if (container == nullptr || container->plan.state != ContainerState::healthy)
      {
        continue;
      }

      Message::construct(outbound, NeuronTopic::containerHealthy, container->plan.uuid);
      queued += 1;
    }

    return queued;
  }

  bool queueMachineHardwareProfileToBrainIfReady(const char *reason)
  {
    // The deferred inventory worker can finish before its wake poll is
    // drained. If the first queue attempt arrives on a live brain stream,
    // adopt the ready snapshot here so the initial hardware profile does
    // not depend on that wake ordering.
    if (serializedHardwareProfile.size() == 0)
    {
      (void)completeDeferredHardwareInventoryIfReady();
    }

    bool brainPresent = (brain != nullptr);
    bool brainActive = (brainPresent && streamIsActive(brain));
    bool brainAppReady = (brainPresent && brainActive && (brain->transportEncryptionEnabled() == false || (brain->isTransportNegotiated() && brain->tlsPeerVerified)));
    bool alreadyQueued = (brainPresent && brain->initialMachineHardwareProfileQueued);
    bool queuedHardwareProfile = false;
    if (brainPresent && brainAppReady && alreadyQueued == false && appendMachineHardwareProfileFrameIfReady(brain->wBuffer))
    {
      brain->initialMachineHardwareProfileQueued = true;
      queuedHardwareProfile = true;
      Ring::queueSend(brain);
      if (RingDispatcher::dispatcher != nullptr && Ring::getRingFD() > 0)
      {
        Ring::submitPending();
      }
    }
    else if (brainPresent && brainAppReady && alreadyQueued == false && serializedHardwareProfile.size() == 0)
    {
      bool deferredReadyPresent = false;
      bool deferredInFlight = false;
      {
        std::lock_guard<std::mutex> lock(deferredHardwareInventoryMutex);
        deferredReadyPresent = (deferredHardwareInventoryReady != std::nullopt);
        deferredInFlight = deferredHardwareInventoryInFlight;
      }

      PRODIGY_DEBUG_LOG( "neuron machineHardwareProfile unavailable reason=%s deferredReady=%d deferredInFlight=%d fd=%d fslot=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d\n",
                   (reason != nullptr ? reason : ""),
                   int(deferredReadyPresent),
                   int(deferredInFlight),
                   (brainPresent ? brain->fd : -1),
                   (brainPresent ? brain->fslot : -1),
                   int(brainPresent ? brain->pendingSend : 0),
                   int(brainPresent ? brain->pendingRecv : 0),
                   int(brainPresent ? brain->isTransportNegotiated() : 0),
                   int(brainPresent ? brain->tlsPeerVerified : 0));
      PRODIGY_DEBUG_FLUSH();
    }

#if PRODIGY_DEBUG
    basics_log("Neuron machineHardwareProfile queue-to-brain reason=%s brainPresent=%d brainActive=%d brainAppReady=%d alreadyQueued=%d queued=%d serializedBytes=%llu fd=%d fslot=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d\n",
               (reason != nullptr ? reason : ""),
               int(brainPresent),
               int(brainActive),
               int(brainAppReady),
               int(alreadyQueued),
               int(queuedHardwareProfile),
               (unsigned long long)serializedHardwareProfile.size(),
               (brainPresent ? brain->fd : -1),
               (brainPresent ? brain->fslot : -1),
               int(brainPresent ? brain->pendingSend : 0),
               int(brainPresent ? brain->pendingRecv : 0),
               int(brainPresent ? brain->isTransportNegotiated() : 0),
               int(brainPresent ? brain->tlsPeerVerified : 0));
#endif
    return queuedHardwareProfile;
  }

  void adoptDeferredHardwareInventoryResult(DeferredHardwareInventoryResult result)
  {
    bool brainPresentBeforeAdopt = (brain != nullptr);
    bool brainActiveBeforeAdopt = (brainPresentBeforeAdopt && streamIsActive(brain));
    PRODIGY_DEBUG_LOG(
                 "neuron deferred hardware adopt-begin inventoryComplete=%d serializedBytes=%llu brainPresent=%d brainActive=%d fd=%d fslot=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d\n",
                 int(result.hardware.inventoryComplete),
                 (unsigned long long)result.serializedHardwareProfile.size(),
                 int(brainPresentBeforeAdopt),
                 int(brainActiveBeforeAdopt),
                 (brainPresentBeforeAdopt ? brain->fd : -1),
                 (brainPresentBeforeAdopt ? brain->fslot : -1),
                 int(brainPresentBeforeAdopt ? brain->pendingSend : 0),
                 int(brainPresentBeforeAdopt ? brain->pendingRecv : 0),
                 int(brainPresentBeforeAdopt ? brain->isTransportNegotiated() : 0),
                 int(brainPresentBeforeAdopt ? brain->tlsPeerVerified : 0));
    PRODIGY_DEBUG_FLUSH();
    basics_log("Neuron adopting deferred hardware inventory inventoryComplete=%d serializedBytes=%llu logicalCores=%u memoryMB=%u disks=%llu nics=%llu\n",
               int(result.hardware.inventoryComplete),
               (unsigned long long)result.serializedHardwareProfile.size(),
               result.hardware.cpu.logicalCores,
               result.hardware.memory.totalMB,
               (unsigned long long)result.hardware.disks.size(),
               (unsigned long long)result.hardware.network.nics.size());
    MachineInternetBenchmarkProfile measuredInternet = {};
    const bool keepMeasuredInternet = (result.hardware.network.internet.attempted == false && hardwareProfile.network.internet.attempted);
    if (keepMeasuredInternet)
    {
      measuredInternet = std::move(hardwareProfile.network.internet);
    }
    // The inventory does not read the drives' wear either.
    const bool keepDiskWear = prodigyCopyDiskWear(hardwareProfile, result.hardware, false);
    hardwareProfile = std::move(result.hardware);
    if (prodigyMachineHardwareInventoryReady(hardwareProfile))
      prodigyTraceMachineStage("neuron-inventory-ready", uuid);
    serializedHardwareProfile = std::move(result.serializedHardwareProfile);
    serializedIncompleteHardwareProfile.clear();
    incompleteHardwareProfile = {};
    if (keepMeasuredInternet)
    {
      // A later inventory pass does not re-measure; keep the last result.
      hardwareProfile.network.internet = std::move(measuredInternet);
    }
    if (keepMeasuredInternet || keepDiskWear)
    {
      serializeMachineHardwareProfileForBrainTransport(hardwareProfile, serializedHardwareProfile);
    }
    resetDeferredHardwareInventoryRetry();

    if (hardwareProfile.inventoryComplete)
    {
      // Members adopted before the inventory named their storage mounts.
      for (auto& [containerUUID, container] : containers)
      {
        (void)containerUUID;
        if (container && container->storageHydrationAwaitsInventory && !container->pendingDestroy)
          ContainerManager::hydrateObservedContainerStorageBackendAsync(container);
      }
      // A member still restoring its network is not published yet.
      for (auto& [containerUUID, operation] : pendingStateUploadRestores)
      {
        (void)containerUUID;
        Container *container = operation ? operation->container.get() : nullptr;
        if (container && container->storageHydrationAwaitsInventory && !container->pendingDestroy)
          ContainerManager::hydrateObservedContainerStorageBackendAsync(container);
      }
      ContainerManager::resumeUnprovenStorageTeardowns();
      ContainerManager::resumeColdRestartsAwaitingInventory();
    }

    // Networking may start before the local hardware inventory arrives.
    // Install the private ingress before publishing this machine's inventory.
    if (hardwareProfile.inventoryComplete && tcx_ingress_program && tcx_egress_program &&
        !privateOverlayHostRoutingReady)
    {
      String failure;
      if (!ensurePrivateOverlayHostRoutingReady(&failure))
        std::fprintf(stderr, "private overlay hardware reconciliation failed: %s\n", failure.c_str());
    }

    if (hardwareProfile.inventoryComplete && thisBrain != nullptr)
    {
      thisBrain->adoptLocalMachineHardwareProfile(hardwareProfile);
    }

    bool brainPresent = (brain != nullptr);
    bool brainActive = (brainPresent && streamIsActive(brain));
    bool queuedHardwareProfile = queueMachineHardwareProfileToBrainIfReady("deferred-hardware-adopt");
    if (hardwareProfile.inventoryComplete)
    {
      // The boot-path inventory deliberately skips benchmarks. The machine
      // has joined: schedule its Internet measurement off that path.
      noteInternetBenchmarkJoined();
      if (prodigyUnansweredToolRun(hardwareProfile.captures, "nvidia-smi"_ctv) != nullptr)
      {
        beginDeferredHardwareInventoryCollection(DeferredInventoryPart::gpus);
      }
      driveDiskWear();
    }
    PRODIGY_DEBUG_LOG(
                 "neuron deferred hardware adopt-end brainPresent=%d brainActive=%d queued=%d serializedBytes=%llu fd=%d fslot=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d\n",
                 int(brainPresent),
                 int(brainActive),
                 int(queuedHardwareProfile),
                 (unsigned long long)serializedHardwareProfile.size(),
                 (brainPresent ? brain->fd : -1),
                 (brainPresent ? brain->fslot : -1),
                 int(brainPresent ? brain->pendingSend : 0),
                 int(brainPresent ? brain->pendingRecv : 0),
                 int(brainPresent ? brain->isTransportNegotiated() : 0),
                 int(brainPresent ? brain->tlsPeerVerified : 0));
    PRODIGY_DEBUG_FLUSH();

#if PRODIGY_DEBUG
    basics_log("Neuron deferred hardware inventory send brainPresent=%d brainActive=%d queued=%d serializedBytes=%llu fd=%d fslot=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d\n",
               int(brainPresent),
               int(brainActive),
               int(queuedHardwareProfile),
               (unsigned long long)serializedHardwareProfile.size(),
               (brainPresent ? brain->fd : -1),
               (brainPresent ? brain->fslot : -1),
               int(brainPresent ? brain->pendingSend : 0),
               int(brainPresent ? brain->pendingRecv : 0),
               int(brainPresent ? brain->isTransportNegotiated() : 0),
               int(brainPresent ? brain->tlsPeerVerified : 0));
#endif
  }

  bool completeDeferredHardwareInventoryIfReady(void)
  {
    std::optional<DeferredHardwareInventoryResult> ready = std::nullopt;
    bool deferredReadyPresent = false;
    bool deferredInFlight = false;

    {
      std::lock_guard<std::mutex> lock(deferredHardwareInventoryMutex);
      deferredReadyPresent = (deferredHardwareInventoryReady != std::nullopt);
      deferredInFlight = deferredHardwareInventoryInFlight;
      if (deferredHardwareInventoryReady == std::nullopt)
      {
        bool completed = (deferredHardwareInventoryInFlight == false);
        PRODIGY_DEBUG_LOG(
                     "neuron deferred hardware complete-skip readyPresent=%d inFlight=%d completed=%d serializedBytes=%llu brainPresent=%d brainActive=%d fd=%d fslot=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d\n",
                     int(deferredReadyPresent),
                     int(deferredInFlight),
                     int(completed),
                     (unsigned long long)serializedHardwareProfile.size(),
                     int(brain != nullptr),
                     int(brain != nullptr && streamIsActive(brain)),
                     (brain ? brain->fd : -1),
                     (brain ? brain->fslot : -1),
                     int(brain ? brain->pendingSend : 0),
                     int(brain ? brain->pendingRecv : 0),
                     int(brain ? brain->isTransportNegotiated() : 0),
                     int(brain ? brain->tlsPeerVerified : 0));
        PRODIGY_DEBUG_FLUSH();
        return completed;
      }

      ready = std::move(deferredHardwareInventoryReady);
      deferredHardwareInventoryReady.reset();
      deferredHardwareInventoryInFlight = false;
    }

    if (ready == std::nullopt)
    {
      PRODIGY_DEBUG_LOG(
                   "neuron deferred hardware complete-nullopt readyPresent=%d inFlight=%d serializedBytes=%llu brainPresent=%d brainActive=%d fd=%d fslot=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d\n",
                   int(deferredReadyPresent),
                   int(deferredInFlight),
                   (unsigned long long)serializedHardwareProfile.size(),
                   int(brain != nullptr),
                   int(brain != nullptr && streamIsActive(brain)),
                   (brain ? brain->fd : -1),
                   (brain ? brain->fslot : -1),
                   int(brain ? brain->pendingSend : 0),
                   int(brain ? brain->pendingRecv : 0),
                   int(brain ? brain->isTransportNegotiated() : 0),
                   int(brain ? brain->tlsPeerVerified : 0));
      PRODIGY_DEBUG_FLUSH();
      return true;
    }

    DeferredHardwareInventoryResult result = std::move(*ready);
    if (result.part == DeferredInventoryPart::ipv6Routes)
    {
      inventoryRoutesPending = false;
      (void)prodigyRefreshInventoryAddresses(hardwareProfile, addressesAwaitingRoutes);
      replaceCapturedIPv6Routes(result.hardware.network.captures);
      republishMachineHardwareProfile("interface-addresses");
      return true;
    }
    if (result.part == DeferredInventoryPart::gpus)
    {
      basics_log("neuron late gpu inventory gpus=%llu\n", (unsigned long long)result.hardware.gpus.size());
      if (result.hardware.gpus.empty() == false)
      {
        hardwareProfile.gpus = std::move(result.hardware.gpus);
        republishMachineHardwareProfile("late-gpu-inventory");
      }
      return true;
    }
    PRODIGY_DEBUG_LOG(
                 "neuron deferred hardware complete-ready readyPresent=%d inFlight=%d inventoryComplete=%d serializedBytes=%llu brainPresent=%d brainActive=%d fd=%d fslot=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d\n",
                 int(deferredReadyPresent),
                 int(deferredInFlight),
                 int(result.hardware.inventoryComplete),
                 (unsigned long long)result.serializedHardwareProfile.size(),
                 int(brain != nullptr),
                 int(brain != nullptr && streamIsActive(brain)),
                 (brain ? brain->fd : -1),
                 (brain ? brain->fslot : -1),
                 int(brain ? brain->pendingSend : 0),
                 int(brain ? brain->pendingRecv : 0),
                 int(brain ? brain->isTransportNegotiated() : 0),
                 int(brain ? brain->tlsPeerVerified : 0));
    PRODIGY_DEBUG_FLUSH();
    if (deferredHardwareInventoryResultReadyForAdoption(result) == false)
    {
      PRODIGY_DEBUG_LOG(
                   "neuron deferred hardware complete-retry inventoryComplete=%d serializedBytes=%llu failure=%s\n",
                   int(result.hardware.inventoryComplete),
                   (unsigned long long)result.serializedHardwareProfile.size(),
                   result.hardware.inventoryFailure.c_str());
      PRODIGY_DEBUG_FLUSH();
      basics_log("Neuron deferred hardware inventory retry inventoryComplete=%d serializedBytes=%llu logicalCores=%u memoryMB=%u disks=%llu nics=%llu failure=%s\n",
                 int(result.hardware.inventoryComplete),
                 (unsigned long long)result.serializedHardwareProfile.size(),
                 result.hardware.cpu.logicalCores,
                 result.hardware.memory.totalMB,
                 (unsigned long long)result.hardware.disks.size(),
                 (unsigned long long)result.hardware.network.nics.size(),
                 result.hardware.inventoryFailure.c_str());
      noteIncompleteHardwareInventory(result.hardware);
      scheduleDeferredHardwareInventoryRetry();
      return false;
    }

    adoptDeferredHardwareInventoryResult(std::move(result));
    return true;
  }

  static bool parseUnsignedDecimal(const String& text, uint64_t& value)
  {
    value = 0;
    uint64_t index = 0;

    while (index < text.size())
    {
      uint8_t c = text[index];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
      {
        index += 1;
        continue;
      }

      break;
    }

    if (index >= text.size() || text[index] < '0' || text[index] > '9')
    {
      return false;
    }

    while (index < text.size())
    {
      uint8_t c = text[index];
      if (c < '0' || c > '9')
      {
        break;
      }

      value = (value * 10) + uint64_t(c - '0');
      index += 1;
    }

    return true;
  }

  static bool extractCpuUsageUsec(const String& cpuStat, uint64_t& usageUsec)
  {
    constexpr static const char *key = "usage_usec";
    constexpr static uint64_t keyLength = 10;

    const uint8_t *bytes = reinterpret_cast<const uint8_t *>(cpuStat.data());
    uint64_t length = cpuStat.size();
    uint64_t offset = 0;

    while (offset < length)
    {
      uint64_t lineStart = offset;
      while (offset < length && bytes[offset] != '\n')
      {
        offset += 1;
      }
      uint64_t lineEnd = offset;
      if (offset < length && bytes[offset] == '\n')
      {
        offset += 1;
      }

      if ((lineEnd - lineStart) <= keyLength)
      {
        continue;
      }

      if (std::memcmp(bytes + lineStart, key, keyLength) != 0)
      {
        continue;
      }

      uint64_t valueStart = lineStart + keyLength;
      if (valueStart >= lineEnd || (bytes[valueStart] != ' ' && bytes[valueStart] != '\t'))
      {
        continue;
      }

      while (valueStart < lineEnd && (bytes[valueStart] == ' ' || bytes[valueStart] == '\t'))
      {
        valueStart += 1;
      }

      if (valueStart >= lineEnd || bytes[valueStart] < '0' || bytes[valueStart] > '9')
      {
        return false;
      }

      usageUsec = 0;
      while (valueStart < lineEnd)
      {
        uint8_t c = bytes[valueStart];
        if (c < '0' || c > '9')
        {
          break;
        }

        usageUsec = (usageUsec * 10) + uint64_t(c - '0');
        valueStart += 1;
      }

      return true;
    }

    return false;
  }

  // container->cgroup is the slice's `leaf` child, which holds the container's
  // processes. create_cgroupv2 sets cpu.max and memory.max on the slice and
  // delegates no controller to the leaf unless the container has isolated
  // children, so the leaf has no memory.current, and its cpu.stat misses any
  // isolated child. Sample the slice: it accounts for the whole container
  // against the limits each utilization is measured against.
  static bool readContainerCpuUsageUsec(const Container *container, uint64_t& usageUsec)
  {
    if (container == nullptr || container->cgroup < 0)
    {
      return false;
    }

    String cpuStat;
    Filesystem::openReadAtClose(container->cgroup, "../cpu.stat"_ctv, cpuStat);
    if (cpuStat.size() == 0)
    {
      return false;
    }

    return extractCpuUsageUsec(cpuStat, usageUsec);
  }

  // Wall time in which at least one of the container's threads was runnable
  // but not running: the "some" total of the slice's cpu.pressure.
  static bool readContainerCpuWaitUsec(const Container *container, uint64_t& waitUsec)
  {
    if (container == nullptr || container->cgroup < 0)
    {
      return false;
    }

    String pressure;
    Filesystem::openReadAtClose(container->cgroup, "../cpu.pressure"_ctv, pressure);
    return pressure.size() > 0 &&
        prodigyParseCpuPressureSomeTotalUsec(std::string(reinterpret_cast<const char *>(pressure.data()), pressure.size()), waitUsec);
  }

  // Memory utilisation is the working set, not the raw charge: memory.current
  // includes inactive page cache the kernel reclaims before it would deny an
  // allocation, so a cache-heavy container would otherwise read as full and
  // drive the memory scaler to grow a container that is not short of memory.
  // prodigyContainerMemoryWorkingSetBytes holds the definition; the in-place
  // shrink check in container.memory.limit.h uses the same one.
  static bool readContainerMemoryWorkingSetBytes(const Container *container, uint64_t& workingSetBytes)
  {
    if (container == nullptr || container->cgroup < 0)
    {
      return false;
    }

    String memoryCurrent;
    String memoryStat;
    Filesystem::openReadAtClose(container->cgroup, "../memory.current"_ctv, memoryCurrent);
    Filesystem::openReadAtClose(container->cgroup, "../memory.stat"_ctv, memoryStat);
    if (memoryCurrent.size() == 0 || memoryStat.size() == 0)
    {
      return false;
    }

    return prodigyContainerMemoryWorkingSetBytes(
        std::string_view(reinterpret_cast<const char *>(memoryCurrent.data()), memoryCurrent.size()),
        std::string_view(reinterpret_cast<const char *>(memoryStat.data()), memoryStat.size()),
        workingSetBytes);
  }

  static bool readBackgroundChildPopulated(const Container *container, bool& populated)
  {
    return container != nullptr && container->backgroundChildCgroup >= 0 &&
        prodigyCgroupPopulatedAt(container->backgroundChildCgroup, populated);
  }

  static bool readBackgroundChildWorkingSetBytes(const Container *container, uint64_t& workingSetBytes)
  {
    return container != nullptr && container->backgroundChildCgroup >= 0 &&
        prodigyCgroupWorkingSetBytesAt(container->backgroundChildCgroup, workingSetBytes);
  }

  static bool readBackgroundChildOOMKills(const Container *container, uint64_t& kills)
  {
    if (container == nullptr || container->backgroundChildCgroup < 0) return false;
    const std::string events = prodigyReadCgroupTextAt(container->backgroundChildCgroup, "memory.events");
    return events.empty() == false && prodigyCgroupOOMKills(events, kills);
  }

  static uint64_t memoryPctOfContainerLimit(const Container *container, uint64_t bytes)
  {
    const uint64_t limitBytes = uint64_t(container->plan.config.memoryMB) * 1024ULL * 1024ULL;
    if (limitBytes == 0) return 0;
    const uint64_t pct = (bytes * 100 + limitBytes / 2) / limitBytes;
    return pct > 100 ? 100 : pct;
  }

  static bool approximateDirectoryUsageBytes(const String& path, uint64_t& usageBytes,
                                             const std::atomic<bool> *stop = nullptr)
  {
    return prodigyApproximateAllocatedStorageBytes(prodigyFilesystemPathFromString(path), usageBytes, stop);
  }

  static bool sampleContainerCpuUtilPct(Container *container, ContainerMetricSampleState& sampleState, uint64_t sampleTimeNs, uint64_t& utilPct)
  {
    uint64_t usageUsec = 0;
    if (readContainerCpuUsageUsec(container, usageUsec) == false)
    {
      sampleState.hasLastCpuUsage = false;
      return false;
    }

    if (sampleState.hasLastCpuUsage == false || sampleState.lastSampleNs == 0 || usageUsec < sampleState.lastCpuUsageUs)
    {
      sampleState.lastCpuUsageUs = usageUsec;
      sampleState.hasLastCpuUsage = true;
      sampleState.hasLastCpuWait = false;
      return false;
    }

    uint64_t elapsedNs = (sampleTimeNs > sampleState.lastSampleNs) ? (sampleTimeNs - sampleState.lastSampleNs) : 0;
    uint64_t deltaUsageUsec = usageUsec - sampleState.lastCpuUsageUs;
    sampleState.lastCpuUsageUs = usageUsec;

    // Time a thread waited for a CPU counts as demand (see
    // prodigyContainerCpuDemandPct). Without cpu.pressure (PSI disabled) or
    // on its first reading, the sample is usage alone.
    uint64_t deltaWaitUsec = 0;
    uint64_t waitUsec = 0;
    if (readContainerCpuWaitUsec(container, waitUsec))
    {
      if (sampleState.hasLastCpuWait && waitUsec >= sampleState.lastCpuWaitUs) deltaWaitUsec = waitUsec - sampleState.lastCpuWaitUs;
      sampleState.lastCpuWaitUs = waitUsec;
      sampleState.hasLastCpuWait = true;
    }
    else
    {
      sampleState.hasLastCpuWait = false;
    }

    if (elapsedNs == 0)
    {
      return false;
    }

    double elapsedUsec = double(elapsedNs) / 1'000.0;
    double cpuBudgetCores = 1.0;
    if (applicationUsesSharedCPUs(container->plan.config))
    {
      cpuBudgetCores = double(applicationRequestedCPUMillis(container->plan.config)) / double(prodigyCPUUnitsPerCore);
    }
    else
    {
      cpuBudgetCores = double(container->plan.config.nLogicalCores);
    }

    if (cpuBudgetCores <= 0.0)
    {
      cpuBudgetCores = 1.0;
    }

    utilPct = prodigyContainerCpuDemandPct(deltaUsageUsec, deltaWaitUsec, elapsedUsec, cpuBudgetCores);
    return true;
  }

  // The background child's own charge is reported apart and is not the
  // workload's memory need, so it is left out of the scaler's sample.
  static bool sampleContainerMemoryUtilPct(const Container *container, uint64_t& utilPct)
  {
    uint64_t workingSetBytes = 0;
    if (readContainerMemoryWorkingSetBytes(container, workingSetBytes) == false)
    {
      return false;
    }
    if (container->backgroundChildCgroup >= 0)
    {
      const int slice = openat(container->cgroup, "..", O_PATH | O_DIRECTORY | O_CLOEXEC);
      const bool sampled = slice >= 0 &&
          prodigyContainerScalerWorkingSetBytesAt(slice, container->backgroundChildCgroup, workingSetBytes);
      if (slice >= 0) close(slice);
      if (sampled == false)
      {
        return false;
      }
    }

    uint64_t memoryLimitBytes = uint64_t(container->plan.config.memoryMB) * 1024ULL * 1024ULL;
    if (memoryLimitBytes == 0)
    {
      return false;
    }

    double util = (double(workingSetBytes) * 100.0) / double(memoryLimitBytes);
    if (util < 0.0)
    {
      util = 0.0;
    }
    else if (util > 100.0)
    {
      util = 100.0;
    }

    utilPct = uint64_t(util + 0.5);
    return true;
  }

  static bool containerStoragePayloadPath(const Container *container, String& storagePath)
  {
    // Adoption leaves the backend empty until it proves the mounted
    // payload. Its parent is not a substitute, even on a failed adoption.
    if (!container || !container->plan.config.storageMB || !prodigyStoragePayloadPublished(*container)) return false;
    storagePath.assign(container->storagePayloadPath);
    return true;
  }

  static bool storageUtilPctForUsage(const Container *container, uint64_t usageBytes, uint64_t& utilPct)
  {
    if (container == nullptr) return false;
    const uint64_t storageLimitBytes = uint64_t(container->plan.config.storageMB) * 1024ULL * 1024ULL;
    if (storageLimitBytes == 0)
    {
      return false;
    }

    double util = (double(usageBytes) * 100.0) / double(storageLimitBytes);
    if (util < 0.0)
    {
      util = 0.0;
    }
    else if (util > 100.0)
    {
      util = 100.0;
    }

    utilPct = uint64_t(util + 0.5);
    return true;
  }

  struct StorageMetricScan final {
    std::weak_ptr<uint8_t> owner;
    uint64_t storageTurnGeneration = 0;
    String path = {};
    uint64_t usageBytes = 0;
  };

  void completeStorageMetricScan(uint128_t containerUUID, uint64_t requestGeneration,
                                 NeuronBrainControlStream *requestStream, uint64_t streamGeneration,
                                 uint64_t deploymentID, uint64_t storageLimitBytes,
                                 std::shared_ptr<StorageMetricScan> scan)
  {
    storageTelemetryInFlight = false;
    if (stopStorageTelemetry.load(std::memory_order_relaxed)) return;
    const auto scheduleNext = [this] {
      const uint64_t nowNs = monotonicNowNs();
      if (nowNs > 0) queueDueStorageMetricScan(nowNs);
    };
    // A set-aside walk still owns its result. Never read it on abandonment.
    if (!scan) { scheduleNext(); return; }
    const auto found = containers.find(containerUUID);
    if (found == containers.end()) { scheduleNext(); return; }
    ContainerMetricSampleState *state = nullptr;
    if (auto sample = metricSampleStateByContainer.find(containerUUID); sample != metricSampleStateByContainer.end())
      state = &sample->second;
    String currentStoragePath = {};
    uint64_t utilPct = 0;
    if (state == nullptr || state->storageRequestGeneration != requestGeneration ||
        brain != requestStream || requestStream == nullptr || requestStream->ioGeneration != streamGeneration ||
        !streamIsActive(requestStream) || (activeMetricsMask(found->second) &
        ProdigyMetrics::maskForScalingDimension(ScalingDimension::storage)) == 0 ||
        scan->owner.lock() != found->second->storageLifetime ||
        scan->storageTurnGeneration != found->second->storageTurnGeneration ||
        found->second->plan.config.deploymentID() != deploymentID || storageLimitBytes == 0 ||
        containerStoragePayloadPath(found->second, currentStoragePath) == false || currentStoragePath != scan->path ||
        uint64_t(found->second->plan.config.storageMB) * 1024ULL * 1024ULL != storageLimitBytes ||
        storageUtilPctForUsage(found->second, scan->usageBytes, utilPct) == false)
    {
      scheduleNext();
      return;
    }

    const int64_t sampleTimeMs = Time::now<TimeResolution::ms>();
    uint32_t headerOffset = Message::appendHeader(requestStream->wBuffer, NeuronTopic::containerStatistics);
    Message::append(requestStream->wBuffer, found->second->plan.config.deploymentID());
    Message::append(requestStream->wBuffer, containerUUID);
    Message::append(requestStream->wBuffer, sampleTimeMs);
    Message::append(requestStream->wBuffer, ProdigyMetrics::runtimeContainerStorageUtilPctKey());
    Message::append(requestStream->wBuffer, utilPct);
    Message::finish(requestStream->wBuffer, headerOffset);
    Ring::queueSend(requestStream);
    scheduleNext();
  }

  ProdigyStorageSteps& ensureStorageTelemetryIO(void)
  {
    if (!storageTelemetryIO)
    {
      storageTelemetryIO = std::make_unique<ProdigyStorageSteps>();
      storageTelemetryIO->refresh(silentStorageMounts);
    }
    return *storageTelemetryIO;
  }

  void queueDueStorageMetricScan(uint64_t sampleTimeNs)
  {
    if (storageSteps.dispatchPaused()) return;
    if (storageTelemetryInFlight || stopStorageTelemetry.load(std::memory_order_relaxed) || brain == nullptr || !streamIsActive(brain)) return;

    Container *selected = nullptr;
    uint128_t selectedUUID = 0;
    auto eligible = [this, sampleTimeNs](uint128_t uuid, Container *container) {
      if (container == nullptr || (activeMetricsMask(container) &
          ProdigyMetrics::maskForScalingDimension(ScalingDimension::storage)) == 0 ||
          container->plan.config.storageMB == 0 || !prodigyStoragePayloadPublished(*container)) return false;
      for (const auto& device : container->storageLoopDevices)
        if (storageMountSilent(device.mountPath)) return false;
      ContainerMetricSampleState& state = metricSampleStateByContainer[uuid];
      if (!state.storageScan.expired()) return false;
      const uint64_t cadenceNs = uint64_t(normalizedMetricsCadenceMs(container)) * 1'000'000ULL;
      return state.storageRequestGeneration == 0 ||
          (sampleTimeNs > state.lastStorageRequestNs && sampleTimeNs - state.lastStorageRequestNs >= cadenceNs);
    };
    auto iterator = containers.begin();
    if (storageTelemetryCursorSet)
    {
      auto cursor = containers.find(storageTelemetryCursor);
      if (cursor != containers.end())
      {
        iterator = cursor;
        ++iterator;
        if (iterator == containers.end()) iterator = containers.begin();
      }
    }
    for (size_t examined = 0; iterator != containers.end() && examined < containers.size(); ++examined)
    {
      const uint128_t uuid = iterator->first;
      Container *container = iterator->second;
      ++iterator;
      if (iterator == containers.end()) iterator = containers.begin();
      if (eligible(uuid, container)) { selected = container; selectedUUID = uuid; break; }
    }
    if (selected == nullptr) return;

    String storagePath = {};
    if (containerStoragePayloadPath(selected, storagePath) == false) return;
    const uint64_t storageLimitBytes = uint64_t(selected->plan.config.storageMB) * 1024ULL * 1024ULL;
    if (storageLimitBytes == 0) return;
    ContainerMetricSampleState& state = metricSampleStateByContainer[selectedUUID];
    const uint64_t requestGeneration = ++nextStorageTelemetryRequestGeneration;
    const uint64_t deploymentID = selected->plan.config.deploymentID();
    const std::weak_ptr<uint8_t> lifetime = asyncOperationLifetime;
    NeuronBrainControlStream *requestStream = brain;
    const uint64_t streamGeneration = requestStream->ioGeneration;
    auto scan = std::make_shared<StorageMetricScan>();
    scan->owner = selected->storageLifetime;
    scan->storageTurnGeneration = selected->storageTurnGeneration;
    scan->path = std::move(storagePath);
    // Publish before submit, which can synchronously refuse a scan.
    state.storageScan = scan;
    state.lastStorageRequestNs = sampleTimeNs;
    state.storageRequestGeneration = requestGeneration;
    storageTelemetryCursor = selectedUUID;
    storageTelemetryCursorSet = true;
    storageTelemetryInFlight = true;
    ensureStorageTelemetryIO().submit({selectedUUID}, ContainerManager::knownStorageMounts(selected),
        [scan, stop = &stopStorageTelemetry](String *) {
          return approximateDirectoryUsageBytes(scan->path, scan->usageBytes, stop);
        },
        [this, lifetime, selectedUUID, requestGeneration, requestStream, streamGeneration, deploymentID, storageLimitBytes, scan]
        (bool ok, int, String) {
          if (lifetime.expired()) return;
          completeStorageMetricScan(selectedUUID, requestGeneration, requestStream, streamGeneration, deploymentID, storageLimitBytes,
                                    ok ? scan : nullptr);
        }, true);
  }

  void returnStrayContainerThreads(void)
  {
    for (const auto& [uuid, container] : containers)
    {
      // A move in progress corrects the threads itself.
      if (container->isolatedCoresMoved == false || container->isolatedCoresMoving || container->cgroup < 0) continue;
      std::vector<uint16_t> cores;
      std::string failure;
      if (prodigyParseCPUListText(prodigyReadCgroupFileAt(container->cgroup, "../cpuset.cpus.effective"), cores) == false) continue;
      for (int cgroup : {container->cgroup, container->backgroundChildCgroup})
      {
        if (cgroup >= 0 && prodigyReturnStrayThreadsAt(cgroup, cores, failure) == false)
          basics_log("neuron container %llu keeps threads on cores it gave up: %s\n", (unsigned long long)uuid, failure.c_str());
      }
    }
  }

  void collectContainerMetricsAndForward(uint64_t sampleTimeNs)
  {
    bool queuedToBrain = false;
    bool hasStorageMetric = false;
    int64_t sampleTimeMs = Time::now<TimeResolution::ms>();

    for (const auto& [containerUUID, container] : containers)
    {
      (void)containerUUID;

      uint64_t mask = activeMetricsMask(container);
      if (containerNeedsMetricsTick(container) == false)
      {
        continue;
      }

      hasStorageMetric |= (mask & ProdigyMetrics::maskForScalingDimension(ScalingDimension::storage)) != 0;
      auto& sampleState = metricSampleStateByContainer[container->plan.uuid];
      uint32_t cadenceMs = normalizedMetricsCadenceMs(container);
      if (sampleState.lastSampleNs > 0)
      {
        uint64_t elapsedNs = (sampleTimeNs > sampleState.lastSampleNs) ? (sampleTimeNs - sampleState.lastSampleNs) : 0;
        if (elapsedNs < (uint64_t(cadenceMs) * 1'000'000ULL))
        {
          continue;
        }
      }

      uint64_t metricKeys[6] = {};
      uint64_t metricValues[6] = {};
      uint32_t metricCount = 0;

      bool backgroundPopulated = false;
      bool backgroundObserved = false;
      if (container->backgroundChildCgroup >= 0)
      {
        backgroundObserved = readBackgroundChildPopulated(container, backgroundPopulated);
        uint64_t childBytes = 0;
        if (readBackgroundChildWorkingSetBytes(container, childBytes))
        {
          metricKeys[metricCount] = ProdigyMetrics::runtimeContainerBackgroundChildMemoryBytesKey();
          metricValues[metricCount] = childBytes;
          metricCount += 1;
        }
        uint64_t kills = 0;
        if (readBackgroundChildOOMKills(container, kills))
        {
          // The kernel killed the background child alone; the main process
          // keeps running and learns of it from its own wait.
          if (sampleState.backgroundOOMKillsPrimed && kills > sampleState.backgroundOOMKillsSeen)
          {
            basics_log("neuron container %llu: background child OOM-killed (%llu)\n",
                       (unsigned long long)container->plan.uuid,
                       (unsigned long long)(kills - sampleState.backgroundOOMKillsSeen));
          }
          sampleState.backgroundOOMKillsSeen = kills;
          sampleState.backgroundOOMKillsPrimed = true;
          metricKeys[metricCount] = ProdigyMetrics::runtimeContainerBackgroundChildOOMKillsKey();
          metricValues[metricCount] = kills;
          metricCount += 1;
        }
        uint64_t containerWorkingSetBytes = 0;
        if (backgroundObserved && backgroundPopulated &&
            readContainerMemoryWorkingSetBytes(container, containerWorkingSetBytes))
        {
          // The peak the container reached while the child ran, as a share
          // of its limit: reported apart, never in the scaler window.
          sampleState.backgroundPeakWorkingSetBytes =
              std::max(sampleState.backgroundPeakWorkingSetBytes, containerWorkingSetBytes);
          metricKeys[metricCount] = ProdigyMetrics::runtimeContainerBackgroundPeakMemoryPctKey();
          metricValues[metricCount] = memoryPctOfContainerLimit(container, sampleState.backgroundPeakWorkingSetBytes);
          metricCount += 1;
        }
        else if (backgroundObserved && backgroundPopulated == false)
        {
          sampleState.backgroundPeakWorkingSetBytes = 0;
        }
      }

      if ((mask & ProdigyMetrics::maskForScalingDimension(ScalingDimension::cpu)) > 0)
      {
        uint64_t value = 0;
        if (sampleContainerCpuUtilPct(container, sampleState, sampleTimeNs, value))
        {
          metricKeys[metricCount] = ProdigyMetrics::runtimeContainerCpuUtilPctKey();
          metricValues[metricCount] = value;
          metricCount += 1;
        }
      }
      else
      {
        // lastSampleNs still moves on below. When a later in-place update
        // brings the CPU scaler back, usage from here on must not be measured
        // against one cadence.
        sampleState.hasLastCpuUsage = false;
      }

      if ((mask & ProdigyMetrics::maskForScalingDimension(ScalingDimension::memory)) > 0)
      {
        uint64_t value = 0;
        if (sampleContainerMemoryUtilPct(container, value))
        {
          bool reportPastWindow = false;
          const bool admitted = container->backgroundChildCgroup < 0 ||
              (backgroundObserved && prodigyBackgroundChildAdmitsMemorySample(
                  backgroundPopulated, sampleTimeNs, sampleState.backgroundPopulatedSinceNs,
                  sampleState.backgroundPastWindowReported, reportPastWindow));
          if (reportPastWindow)
          {
            basics_log("neuron container %llu: background child populated past one scaler window\n",
                       (unsigned long long)container->plan.uuid);
          }
          if (admitted)
          {
            metricKeys[metricCount] = ProdigyMetrics::runtimeContainerMemoryUtilPctKey();
            metricValues[metricCount] = value;
            metricCount += 1;
          }
        }
      }

      sampleState.lastSampleNs = sampleTimeNs;

      if (metricCount == 0 || brain == nullptr)
      {
        continue;
      }

      uint32_t headerOffset = Message::appendHeader(brain->wBuffer, NeuronTopic::containerStatistics);
      Message::append(brain->wBuffer, container->plan.config.deploymentID());
      Message::append(brain->wBuffer, container->plan.uuid);
      Message::append(brain->wBuffer, sampleTimeMs);

      for (uint32_t index = 0; index < metricCount; index++)
      {
        Message::append(brain->wBuffer, metricKeys[index]);
        Message::append(brain->wBuffer, metricValues[index]);
      }

      Message::finish(brain->wBuffer, headerOffset);
      queuedToBrain = true;
    }

    if (queuedToBrain && streamIsActive(brain))
    {
      Ring::queueSend(brain);
    }
    if (hasStorageMetric) queueDueStorageMetricScan(sampleTimeNs);
  }

  template <typename T>
  static bool extractFixedArgBounded(uint8_t *& cursor, uint8_t *terminal, T& value)
  {
    static_assert(std::is_trivially_copyable_v<T>);

    constexpr uintptr_t alignmentMask = uintptr_t(alignof(T) - 1);
    uintptr_t aligned = (reinterpret_cast<uintptr_t>(cursor) + alignmentMask) & ~alignmentMask;
    uint8_t *alignedCursor = reinterpret_cast<uint8_t *>(aligned);

    if (alignedCursor > terminal || (terminal - alignedCursor) < ptrdiff_t(sizeof(T)))
    {
      return false;
    }

    value = *reinterpret_cast<T *>(alignedCursor);
    cursor = alignedCursor + sizeof(T);
    return true;
  }

  // Folds a later credential delta into the one queued before it: applying
  // `folded` leaves what applying both in order would. A delta applies its
  // removals before its updates.
  static bool foldCredentialPayloads(const String& queued, const String& later, String& folded)
  {
    CredentialDelta delta = {};
    CredentialDelta next = {};
    if (ProdigyWire::deserializeCredentialDelta(queued, delta) == false ||
        ProdigyWire::deserializeCredentialDelta(later, next) == false)
    {
      return false;
    }

    auto fold = [](auto& updated, Vector<String>& removed, const auto& laterUpdated, const Vector<String>& laterRemoved, auto nameOf) -> void {
      auto forget = [&](const String& name) -> void {
        std::erase_if(updated, [&](const auto& credential) { return nameOf(credential).equals(name); });
      };
      for (const String& name : laterRemoved)
      {
        forget(name);
        if (std::none_of(removed.begin(), removed.end(), [&](const String& known) { return known.equals(name); }))
          removed.push_back(name);
      }
      for (const auto& credential : laterUpdated)
      {
        forget(nameOf(credential));
        updated.push_back(credential);
      }
    };
    fold(delta.updatedTls, delta.removedTlsNames, next.updatedTls, next.removedTlsNames,
         [](const TlsIdentity& identity) -> const String& { return identity.name; });
    fold(delta.updatedApi, delta.removedApiNames, next.updatedApi, next.removedApiNames,
         [](const ApiCredential& credential) -> const String& { return credential.name; });
    fold(delta.updatedResumptionSnapshots, delta.removedResumptionWormholeNames, next.updatedResumptionSnapshots,
         next.removedResumptionWormholeNames,
         [](const TlsResumptionSnapshot& snapshot) -> const String& { return snapshot.wormholeName; });
    delta.bundleGeneration = next.bundleGeneration;
    delta.reason = std::move(next.reason);
    return ProdigyWire::serializeCredentialDelta(folded, delta);
  }

  void queuePendingPayload(bytell_hash_map<uint128_t, Vector<String>>& pendingPayloads,
                           uint128_t containerUUID,
                           uint32_t limitPerContainer,
                           const String& payload)
  {
    if (payload.size() == 0)
    {
      return;
    }

    if (auto it = pendingPayloads.find(containerUUID); it != pendingPayloads.end())
    {
      // Only a repeat of the newest delta is redundant: an older one queued
      // again undoes those that came between.
      if (it->second.back().equals(payload))
      {
        return;
      }

      if (it->second.size() >= limitPerContainer)
      {
        // The container's acknowledgement of any delta settles everything
        // Brain has pending for it, so one dropped here is never sent again.
        String folded = {};
        if (foldCredentialPayloads(it->second.back(), payload, folded))
        {
          it->second.back() = std::move(folded);
          return;
        }
        it->second.pop_back();
      }

      String copy;
      copy.assign(payload.data(), payload.size());
      it->second.push_back(std::move(copy));
    }
    else
    {
      Vector<String> payloads;
      String copy;
      copy.assign(payload.data(), payload.size());
      payloads.push_back(std::move(copy));
      pendingPayloads.insert_or_assign(containerUUID, std::move(payloads));
    }
  }

  void queuePendingPayload(bytell_hash_map<uint128_t, Vector<String>>& pendingPayloads,
                           uint128_t containerUUID,
                           uint32_t limitPerContainer,
                           uint8_t *start,
                           uint8_t *terminal)
  {
    if (start == nullptr || terminal == nullptr || terminal <= start)
    {
      return;
    }

    String payload;
    payload.assign(start, uint64_t(terminal - start));
    queuePendingPayload(pendingPayloads, containerUUID, limitPerContainer, payload);
  }

  void queuePendingPairing(bytell_hash_map<uint128_t, Vector<String>>& pendingPairings,
                           uint128_t containerUUID,
                           const uint8_t *start,
                           const uint8_t *terminal)
  {
    if (start == nullptr || terminal == nullptr || terminal <= start) return;
    String payload = {};
    payload.assign(start, uint64_t(terminal - start));
    auto it = pendingPairings.find(containerUUID);
    if (it == pendingPairings.end())
    {
      Vector<String> payloads = {};
      payloads.push_back(std::move(payload));
      pendingPairings.insert_or_assign(containerUUID, std::move(payloads));
      return;
    }
    for (const auto& existing : it->second)
      if (existing.equals(payload)) return;
    // A pairing revocation may be the only record suppressing a deferred
    // activation. Never evict an unrelated queued control record at capacity.
    if (it->second.size() >= pendingPairingLimitPerContainer)
    {
      // Registration replays the current plan and pairing snapshot. Reopen
      // the control stream when the queue cannot represent another update.
      basics_log("neuron pairing queue full requesting authoritative replay containerUUID=%llu\n",
                 (unsigned long long)containerUUID);
      if (brain) queueCloseIfActive(brain);
      return;
    }
    it->second.push_back(std::move(payload));
  }

  static bool pendingPairingActivationMatches(const String& payload, bool advertisement,
                                              uint128_t secret, uint128_t address, uint64_t service)
  {
    (void)advertisement;
    ProdigyWire::NeuronPairingControl queued = {};
    const bool decoded = ProdigyWire::deserializeNeuronPairingControlPayload(payload.data(), payload.size(), queued);
    // A removal is scoped by the service-secret capability. Its peer address
    // may already have been replaced by a newer forwarding projection, but it
    // must still cancel this exact deferred activation rather than revive it.
    (void)address;
    return decoded && queued.activate && queued.secret == secret && queued.service == service;
  }

  // A withdrawal the Brain could not name still names the peer the container
  // was told, from the pairing this plan holds.
  static void pairingIdentityFromPlan(const ContainerPlan& plan, bool advertisement, ProdigyWire::NeuronPairingControl& control)
  {
    if (control.peerApplicationName.size() > 0) return;
    if (advertisement)
    {
      if (const AdvertisementPairing *held = ContainerPlan::findPairing(plan.advertisementPairings,
              AdvertisementPairing(control.secret, control.address, control.service)))
      {
        control.peerShardGroup = held->peerShardGroup;
        control.peerApplicationName = held->peerApplicationName;
      }
      return;
    }
    if (const SubscriptionPairing *held = ContainerPlan::findPairing(plan.subscriptionPairings,
            SubscriptionPairing(control.secret, control.address, control.service, control.port)))
    {
      control.peerShardGroup = held->peerShardGroup;
      control.peerApplicationName = held->peerApplicationName;
    }
  }

  static bool applyPairingControlToPlan(ContainerPlan& plan, bool advertisement, const ProdigyWire::NeuronPairingControl& control)
  {
    if (advertisement)
    {
      return plan.applyAdvertisementPairing(AdvertisementPairing(control.secret, control.address, control.service,
                                                                 control.peerShardGroup, control.peerApplicationName),
                                            control.activate);
    }
    return plan.applySubscriptionPairing(SubscriptionPairing(control.secret, control.address, control.service, control.port,
                                                             control.peerShardGroup, control.peerApplicationName),
                                         control.activate);
  }

  // Frames one pairing for the container.  A pairing on a slot that is not
  // one of the five roles is never delivered; one without a valid peer name
  // is an error and is skipped.  Returns true when a frame was queued.
  static bool framePairingForContainer(Container *container, bool advertisement, const ProdigyWire::NeuronPairingControl& control,
                                       uint16_t advertisedPort)
  {
    ProdigyPairingFrame frame = {};
    String packedPayload;
    if (ProdigyWire::containerPairingFrameFor(control.service, control.peerShardGroup,
                                              advertisement ? advertisedPort : control.port, control.secret, control.address,
                                              control.peerApplicationName, control.activate, frame) == false ||
        prodigyEncodePairingFrame(frame, packedPayload) == false)
    {
      prodigyLogUndeliveredPairing(advertisement ? "neuron advertisementPairing" : "neuron subscriptionPairing",
                                   container->plan.uuid, control.service, control.peerApplicationName);
      return false;
    }
    return ProdigyWire::constructPackedFrame(container->wBuffer,
        advertisement ? ContainerTopic::advertisementPairing : ContainerTopic::subscriptionPairing, packedPayload);
  }

  // An activation on one of the five roles is applied only when the
  // container can be told it. Otherwise the whole activation is refused: no
  // plan change and no network policy for a peer the container cannot name.
  // A slot that is not a role is never told and keeps its policy path.
  static bool pairingActivationRefused(const Container *container, bool advertisement,
                                       const ProdigyWire::NeuronPairingControl& control, uint16_t advertisedPort)
  {
    if (control.activate == false || prodigyPairingServiceRole(control.service) == 0) return false;
    ProdigyPairingFrame frame = {};
    if (ProdigyWire::containerPairingFrameFor(control.service, control.peerShardGroup,
                                              advertisement ? advertisedPort : control.port, control.secret, control.address,
                                              control.peerApplicationName, true, frame) == false)
    {
      basics_log("neuron %s refused: the peer cannot be framed containerUUID=%llu service=%llu nameBytes=%llu\n",
                 advertisement ? "advertisementPairing" : "subscriptionPairing",
                 (unsigned long long)container->plan.uuid, (unsigned long long)control.service,
                 (unsigned long long)control.peerApplicationName.size());
      return true;
    }
    // A new pairing past prodigyContainerPairingsMax could never be carried
    // in the container's startup parameters after a restart.
    if (pairingWouldPassContainerLimit(container->plan, advertisement, control))
    {
      basics_log("neuron %s refused: the container already holds %u pairings in this direction containerUUID=%llu service=%llu\n",
                 advertisement ? "advertisementPairing" : "subscriptionPairing", unsigned(prodigyContainerPairingsMax),
                 (unsigned long long)container->plan.uuid, (unsigned long long)control.service);
      return true;
    }
    return false;
  }

  // True when the activation adds a pairing the plan does not already hold
  // (a subscription endpoint whose secret rotates is the same pairing) and
  // the plan already holds prodigyContainerPairingsMax in that direction.
  static bool pairingWouldPassContainerLimit(const ContainerPlan& plan, bool advertisement,
                                             const ProdigyWire::NeuronPairingControl& control)
  {
    auto heldAndCount = [&](const auto& pairings, auto&& sameEndpoint) -> bool {
      uint64_t held = 0;
      for (const auto& [service, entries] : pairings.map)
      {
        for (const auto& existing : entries)
        {
          if (service == control.service && sameEndpoint(existing)) return false;
          held += 1;
        }
      }
      return held >= prodigyContainerPairingsMax;
    };
    if (advertisement)
    {
      return heldAndCount(plan.advertisementPairings, [&](const AdvertisementPairing& existing) {
        return existing.secret == control.secret && existing.address == control.address;
      });
    }
    return heldAndCount(plan.subscriptionPairings, [&](const SubscriptionPairing& existing) {
      return existing.address == control.address && existing.port == control.port;
    });
  }

  static void cancelPendingPairingActivation(Vector<String>& payloads, bool advertisement,
                                             uint128_t secret, uint128_t address, uint64_t service)
  {
    for (auto it = payloads.begin(); it != payloads.end();)
    {
      if (pendingPairingActivationMatches(*it, advertisement, secret, address, service)) it = payloads.erase(it);
      else ++it;
    }
  }

  void cancelPendingPairingActivation(bytell_hash_map<uint128_t, Vector<String>>& pendingPairings,
                                      uint128_t containerUUID, bool advertisement,
                                      uint128_t secret, uint128_t address, uint64_t service)
  {
    auto it = pendingPairings.find(containerUUID);
    if (it == pendingPairings.end()) return;
    cancelPendingPairingActivation(it->second, advertisement, secret, address, service);
    if (it->second.empty()) pendingPairings.erase(it);
  }

  void deferStartupPairing(uint128_t container, bool advertisement, const String& payload) override
  {
    auto& pending = advertisement ? pendingAdvertisementPairings : pendingSubscriptionPairings;
    queuePendingPairing(pending, container, payload.data(), payload.data() + payload.size());
  }

  bool hasPendingStartupPairings(uint128_t container) const override
  {
    return pendingAdvertisementPairings.contains(container) || pendingSubscriptionPairings.contains(container);
  }

  void retryPendingPairingsAfterDeviceRegistration() override
  {
    if (pendingAdvertisementPairings.empty() && pendingSubscriptionPairings.empty()) return;
    // Registration installs the device in existing peers' maps. A running
    // peer can already have the opposite half of a pairing queued for it.
    for (const auto& [uuid, container] : containers)
    {
      if (container != nullptr && !container->pendingDestroy && streamIsActive(container) &&
          hasPendingStartupPairings(uuid)) applyPendingPairings(container);
    }
  }

  bool subscriptionActivationWaits(uint128_t container, uint128_t secret) const
  {
    const auto waiting = pendingSubscriptionPairings.find(container);
    if (waiting == pendingSubscriptionPairings.end()) return false;
    for (const String& payload : waiting->second)
    {
      ProdigyWire::NeuronPairingControl control = {};
      if (ProdigyWire::deserializeNeuronPairingControlPayload(payload.data(), payload.size(), control) &&
          control.activate && control.secret == secret) return true;
    }
    return false;
  }

  static void sendPairingHandover(Container *container, const ProdigyPairingHandover& notice)
  {
    String payload = {};
    if (prodigyEncodePairingHandover(notice, payload))
      (void)ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::pairingHandover, payload);
  }

  static void sendClientHandover(Container *container, uint32_t perSecond, uint32_t remainingMs)
  {
    String payload = {};
    ProdigyWire::Writer writer(payload);
    writer.u32(perSecond);
    writer.u32(remainingMs);
    (void)ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::clientHandover, payload);
    if (streamIsActive(container)) Ring::queueSend(container);
  }

  // The container stays after all: it keeps the clients that it has.
  static void cancelClientHandover(Container *container)
  {
    if (container == nullptr || container->clientHandover.startedAtMs == 0) return;
    const bool declared = container->clientHandover.declared;
    container->clientHandover = {};
    container->clientHandover.declared = declared;
    sendClientHandover(container, 0, 0);
  }

  // Whether the process can be told to hand its clients over. One that is
  // stopping, restarting or gone cannot, nor one that has had no connection
  // for longer than a connection takes to come back.
  static bool containerTakesClientHandover(const Container *container)
  {
    return container != nullptr && container->clientHandover.declared && !container->pendingDestroy && !container->killedOnPurpose &&
           !containerBetweenRestarts(container) &&
           (container->controlAbsentSinceMs == 0 ||
            containerControlNowMs() - container->controlAbsentSinceMs < containerControlReportDelayMs);
  }

  // The Brain repeats its question until the handover has ended, so nothing
  // here needs a timer. The clock runs from the first request.
  void answerClientHandover(uint128_t containerUUID, uint32_t perSecond, uint32_t limitMs)
  {
    const auto it = containers.find(containerUUID);
    Container *container = it == containers.end() ? nullptr : it->second;
    if (perSecond == 0)
    {
      cancelClientHandover(container);
      return;
    }
    if (!containerTakesClientHandover(container))
    {
      queueClientHandoverStateToBrain(containerUUID, ProdigyClientHandover::State::unsupported, 0);
      return;
    }
    ProdigyContainerClientHandover& handover = container->clientHandover;
    const int64_t nowMs = containerControlNowMs();
    if (limitMs != 0)
    {
      const bool starts = handover.startedAtMs == 0;
      if (starts)
      {
        handover.startedAtMs = nowMs;
        handover.limitMs = limitMs;
      }
      const bool changes = handover.perSecond != perSecond;
      handover.perSecond = perSecond;
      if ((starts || changes) && handover.state(nowMs) == ProdigyClientHandover::State::running)
        sendClientHandover(container, perSecond, handover.leftMs(nowMs));
    }
    queueClientHandoverStateToBrain(containerUUID, handover.state(nowMs), handover.remaining);
  }

  void applyPendingPairings(Container *container)
  {
    if (container == nullptr)
    {
      return;
    }

    bool queuedMessages = false;

    auto applyPendingForTopic = [&](bytell_hash_map<uint128_t, Vector<String>>& pendingPairings, ContainerTopic topic, bool advertisement) {
      auto it = pendingPairings.find(container->plan.uuid);
      if (it == pendingPairings.end())
      {
        return;
      }

      Vector<String> payloads = std::move(it->second);
      pendingPairings.erase(container->plan.uuid);
      Vector<String> deferredPayloads;

      for (String& payload : payloads)
      {
        ProdigyWire::NeuronPairingControl control = {};
        if (ProdigyWire::deserializeNeuronPairingControlPayload(payload.data(), payload.size(), control) == false)
        {
          continue;
        }

        if (control.activate && !container->pairingForwardingReady(control.address))
        {
          deferredPayloads.push_back(std::move(payload));
          continue;
        }
        if (!control.activate)
        {
          cancelPendingPairingActivation(deferredPayloads, advertisement, control.secret, control.address, control.service);
          pairingIdentityFromPlan(container->plan, advertisement, control);
        }

        const uint16_t advertisedPort = prodigyContainerAdvertisedPort(container->plan, control.service);
        if (pairingActivationRefused(container, advertisement, control, advertisedPort))
        {
          reportPairingActivationRefused(container->plan.uuid, control.service, advertisement);
          continue;
        }
        const bool changed = applyPairingControlToPlan(container->plan, advertisement, control);
        if ((changed || control.replayRuntime) &&
            container->syncDeclaredNetworkPairingPolicy(control.activate == false, control.address,
                                                        advertisement ? advertisedPort : control.port, advertisement) == false)
        {
          basics_log("neuron %s network policy sync failed containerUUID=%llu\n",
                     advertisement ? "advertisementPairing" : "subscriptionPairing",
                     (unsigned long long)container->plan.uuid);
          if (container->pid > 0)
          {
            ContainerManager::signalLiveContainerProcess(container, SIGKILL);
          }
          continue;
        }
        if (!control.activate && container->plan.networkAccess == ContainerNetworkAccess::declaredOnly && container->peer_program != nullptr)
          container->syncPeerOverlayRoutingProgram();
        (void)topic;
        if (framePairingForContainer(container, advertisement, control, advertisedPort))
        {
          queuedMessages = true;
        }
      }
      if (!deferredPayloads.empty()) pendingPairings.insert_or_assign(container->plan.uuid, std::move(deferredPayloads));
    };

    applyPendingForTopic(pendingAdvertisementPairings, ContainerTopic::advertisementPairing, true);
    applyPendingForTopic(pendingSubscriptionPairings, ContainerTopic::subscriptionPairing, false);

    // A handover notice follows the activation of its replacement.
    Vector<ProdigyPairingHandover> handovers = std::move(container->waitingPairingHandovers);
    container->waitingPairingHandovers.clear();
    for (const ProdigyPairingHandover& notice : handovers)
    {
      if (subscriptionActivationWaits(container->plan.uuid, notice.replacement))
      {
        container->waitingPairingHandovers.push_back(notice);
        continue;
      }
      sendPairingHandover(container, notice);
      queuedMessages = true;
    }

    if (queuedMessages && streamIsActive(container))
    {
      Ring::queueSend(container);
    }
    answerForwardingQuestions(container);
  }

  void applyPendingCredentialRefreshes(Container *container)
  {
    if (container == nullptr)
    {
      return;
    }

    auto it = pendingCredentialRefreshes.find(container->plan.uuid);
    if (it == pendingCredentialRefreshes.end())
    {
      return;
    }

    Vector<String> payloads = std::move(it->second);
    pendingCredentialRefreshes.erase(container->plan.uuid);

    bool queuedMessages = false;
    for (String& payload : payloads)
    {
      CredentialDelta delta;
      if (ProdigyWire::deserializeCredentialDelta(payload, delta) == false)
      {
        continue;
      }

      container->plan.hasCredentialBundle = true;
      applyCredentialDelta(container->plan.credentialBundle, delta);
      (void)prodigyForgetRedeliveredCredentialFailures(container->credentialFailures, delta);
      if (ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::credentialsRefresh, payload))
      {
        queuedMessages = true;
      }
    }

    if (queuedMessages && streamIsActive(container))
    {
      Ring::queueSend(container);
    }
  }

  void sendWormholesRefresh(Container *container)
  {
    container->wormholesMissed = false;
    String serialized = {};
    BitseryEngine::serialize(serialized, container->plan.wormholes);
    Message::construct(container->wBuffer, ContainerTopic::wormholesRefresh, serialized);
  }

  // What Brain sent while this running process had no connection and will not
  // send again. The frames wait in wBuffer if there is still none.
  void deliverMissedContainerState(Container *container)
  {
    if (container->singleHolderMissed) replaySingleHolderNotices(container);
    if (container->fleetClustersMissed) replayFleetClusters(container);
    applyPendingPairings(container);
    applyPendingCredentialRefreshes(container);
    for (const String& notice : container->statefulShardGroupsMissed)
      Message::construct(container->wBuffer, ContainerTopic::statefulShardGroups, notice);
    container->statefulShardGroupsMissed.clear();
    if (container->wormholesMissed) sendWormholesRefresh(container);
  }

  // The first frames of a new connection to a process that had an earlier one:
  // its holder status, what that connection left behind, what came since, and
  // a stop last, after which the process may read no more.
  void resumeContainerControl(Container *container)
  {
    ProdigyUndeliveredContainerControl left(container->takeUndeliveredControlFrames());
    for (const ProdigySingleHolderNotice& notice : left.holders)
    {
      if (!knowsSingleHolderNotice(container->plan.uuid, notice)) recordSingleHolderNotice(container->plan.uuid, notice);
      container->singleHolderMissed = true;
    }
    if (left.fleetClusters.size() > 0)
    {
      if (!fleetClustersNotices.contains(container->plan.uuid)) recordFleetClusters(container->plan.uuid, left.fleetClusters);
      container->fleetClustersMissed = true;
    }
    Vector<String> since = std::move(container->statefulShardGroupsMissed);
    container->statefulShardGroupsMissed = std::move(left.shardGroups);
    for (String& notice : since) prodigyKeepStatefulShardGroupsNotice(container->statefulShardGroupsMissed, std::move(notice));

    if (container->singleHolderMissed) replaySingleHolderNotices(container);
    if (container->fleetClustersMissed) replayFleetClusters(container);
    container->wBuffer.append(left.changes);
    if (left.resize.size() > 0 && containerHoldsResizeGrant(container, left.resizeRequest)) container->wBuffer.append(left.resize);
    if (container->wormholesMissed == false) container->wBuffer.append(left.wormholes);
    deliverMissedContainerState(container);
    if (left.stop) Message::construct(container->wBuffer, ContainerTopic::stop);
  }

  // A process told of a grant it does not have would use what it lost. One
  // that is still being asked is asked again after its ready frame.
  static bool containerHoldsResizeGrant(const Container *container, const ProdigyWire::ResourceDelta& request)
  {
    const ProdigyResizeGrant held = currentResizeGrant(container);
    ProdigyResizeGrant told = ProdigyResizeGrant::of(request);
    // Storage is granted in one direction only.
    if (told.storageMB <= held.storageMB) told.storageMB = held.storageMB;
    return told == held;
  }

  bool isTrackedContainerSocket(void *socket) const
  {
    Container *target = static_cast<Container *>(socket);
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container == target)
      {
        return true;
      }
    }

    return false;
  }

  void loadKernelVersion(void)
  {
    struct utsname buffer;
    uname(&buffer);

    kernel.assign(buffer.release); // 6.10.1-1453.native
    // kernel.resize(kernel.findChar('-'));
  }

  static bool parseOSReleaseValue(const String& osRelease, const char *key, String& parsed)
  {
    parsed.clear();
    if (key == nullptr)
    {
      return false;
    }

    uint64_t keySize = strlen(key);
    for (uint64_t start = 0; start < osRelease.size();)
    {
      uint64_t end = start;
      while (end < osRelease.size() && osRelease[end] != '\n')
      {
        end += 1;
      }

      if (end - start > keySize && memcmp(osRelease.data() + start, key, keySize) == 0 && osRelease[start + keySize] == '=')
      {
        uint64_t valueStart = start + keySize + 1;
        uint64_t valueEnd = end;
        if (valueStart < valueEnd && osRelease[valueStart] == '"')
        {
          valueStart += 1;
          if (valueEnd > valueStart && osRelease[valueEnd - 1] == '"')
          {
            valueEnd -= 1;
          }
        }

        if (valueStart == valueEnd)
        {
          return false;
        }

        parsed.assign(osRelease.substr(valueStart, valueEnd - valueStart, Copy::yes));
        return parsed.size() > 0;
      }

      start = (end < osRelease.size()) ? end + 1 : end;
    }

    return false;
  }

  static bool parseOSReleaseMetadata(const String& osRelease, String& parsedOSID, String& parsedOSVersionID)
  {
    bool haveID = parseOSReleaseValue(osRelease, "ID", parsedOSID);
    bool haveVersionID = parseOSReleaseValue(osRelease, "VERSION_ID", parsedOSVersionID);
    return haveID || haveVersionID;
  }

  void loadOSReleaseMetadata(void)
  {
    osID.clear();
    osVersionID.clear();
    String osRelease = {};

    const char *devMode = std::getenv("PRODIGY_DEV_MODE");
    const char *devOSReleasePath = std::getenv("PRODIGY_DEV_OS_RELEASE_PATH");
    if (devMode != nullptr && devMode[0] != '\0' && devMode[0] != '0' && devOSReleasePath != nullptr && devOSReleasePath[0] != '\0')
    {
      String path = {};
      path.assign(devOSReleasePath);
      Filesystem::openReadAtClose(-1, path, osRelease);
      if (parseOSReleaseMetadata(osRelease, osID, osVersionID))
      {
        return;
      }

      osRelease.clear();
    }

    Filesystem::openReadAtClose(-1, "/usr/lib/os-release"_ctv, osRelease);
    if (parseOSReleaseMetadata(osRelease, osID, osVersionID))
    {
      return;
    }

    osRelease.clear();
    Filesystem::openReadAtClose(-1, "/etc/os-release"_ctv, osRelease);
    (void)parseOSReleaseMetadata(osRelease, osID, osVersionID);
  }

  Switchboard *ensureSwitchboard(void)
  {
    if (!switchboard)
    {
      bytell_hash_set<uint32_t> retainedOwners;
      if (inheritedWorkerExecSnapshot)
      {
        for (const auto& proof : inheritedWorkerExecSnapshot->endpoints)
          retainedOwners.insert(proof.endpoint.containerID);
        for (const auto& row : inheritedWorkerExecSnapshot->replicatedEndpoints)
          retainedOwners.insert(row.containerID);
      }
      switchboard = std::make_unique<Switchboard>(eth, std::move(retainedOwners));
      // Direct retained startup has already accepted this fragment before the
      // first optional ingress asks for Switchboard. Seed it on creation so
      // boundary-router setup does not observe the default empty subnet.
      switchboard->setLocalContainerSubnet(lcsubnet6);
      switchboard->ingressAdmission = [this](uint32_t containerID) {
        return localIngressAdmission(containerID);
      };
      switchboard->forwardingPrefixesChanged = [this]() { publishOrdinaryPublicForwardingPrefixes(); };
    }

    switchboard->setHostIngressRouter(tcx_ingress_program);
    switchboard->setHostEgressRouter(tcx_egress_program);
    syncSwitchboardBalancerOverlayRoutingProgram();

    return switchboard.get();
  }

  uint32_t generateLocalContainerID(uint8_t fragment) const
  {
    uint32_t containerID = uint32_t(lcsubnet6.mpfx[2]);
    containerID |= uint32_t(lcsubnet6.mpfx[1]) << 8;
    containerID |= uint32_t(lcsubnet6.mpfx[0]) << 16;
    containerID |= uint32_t(fragment) << 24;
    return containerID;
  }

  // This machine's Switchboard admits new public flows to one of its own
  // containers only while that container's current process has been accepted
  // healthy. Its wormholes are installed at launch for their egress bindings;
  // admission follows health. A container being destroyed is never admitted.
  // A local endpoint whose owner this Neuron does not track (yet) is left
  // undecided, so it keeps its current ring membership until the owner's
  // push decides. Endpoints of other machines' containers are admitted by the
  // Brain's publication, which follows their health.
  Switchboard::IngressAdmission localIngressAdmission(uint32_t containerID) const
  {
    if (containerID == 0 || generateLocalContainerID(uint8_t(containerID >> 24)) != containerID)
      return Switchboard::IngressAdmission::admit;
    bool stopping = false;
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container == nullptr || generateLocalContainerID(container->plan.fragment) != containerID) continue;
      if (container->pendingDestroy) { stopping = true; continue; }
      return (container->pid > 0 && container->ingressAdmittedPid == container->pid) ?
          Switchboard::IngressAdmission::admit : Switchboard::IngressAdmission::withhold;
    }
    return stopping ? Switchboard::IngressAdmission::withhold : Switchboard::IngressAdmission::undecided;
  }

  bool localIngressAdmissionWithheld(uint32_t containerID) const
  {
    return localIngressAdmission(containerID) != Switchboard::IngressAdmission::admit;
  }

  void refreshLocalIngressAdmission(Container *container)
  {
    if (switchboard && container) switchboard->refreshIngressAdmission(generateLocalContainerID(container->plan.fragment));
  }

  bool ingressAdmissionRecordPath(const Container *container, String& path) const
  {
    if (container == nullptr || container->plan.uuid == 0 || ingressAdmissionRecordRoot.size() == 0) return false;
    String name = {};
    name.assignItoa(container->plan.uuid);
    path.assign(ingressAdmissionRecordRoot);
    path.append("/"_ctv);
    path.append(name);
    return true;
  }

  // The boot-relative start time distinguishes this incarnation from any
  // later process that reuses its pid.
  static bool processStartTime(pid_t pid, uint64_t& startTime)
  {
    startTime = 0;
    if (pid <= 0) return false;
    String proc = {}, stat = {};
    proc.snprintf<"/proc/{itoa}/stat"_ctv>(uint64_t(pid));
    Filesystem::openReadAtClose(-1, proc, stat, 4096);
    if (stat.empty()) return false;
    const char *closing = strrchr(stat.c_str(), ')');
    if (closing == nullptr || closing[1] != ' ') return false;
    const char *cursor = closing + 2;
    for (uint32_t field = 3; field < 22; ++field)
    {
      cursor = strchr(cursor, ' ');
      if (cursor == nullptr) return false;
      ++cursor;
    }
    char *end = nullptr;
    errno = 0;
    const unsigned long long start = strtoull(cursor, &end, 10);
    if (errno || end == cursor || start == 0) return false;
    startTime = uint64_t(start);
    return true;
  }

  // Nothing that armed the health deadline of a member still starting up
  // outlives its Neuron. The next one arms what is left of msTilHealthy since
  // the process started, so no number of Neuron restarts extends it. But the
  // process may have been healthy, or recovering, unheard: it always gets a
  // recovery stall bound to reconnect and say so.
  void armAdoptedHealthDeadline(Container *container)
  {
    if (container->plan.state != ContainerState::scheduled && container->plan.state != ContainerState::crashedRestarting) return;
    uint64_t startTime = 0;
    const int64_t ticksPerSecond = ::sysconf(_SC_CLK_TCK);
    int64_t runningMs = 0;
    if (ticksPerSecond > 0 && processStartTime(container->pid, startTime))
      runningMs = std::max<int64_t>(Time::msSinceBoot() - int64_t(startTime) * 1000 / ticksPerSecond, 0);
    container->armHealthDeadlineIn(std::max<int64_t>(int64_t(container->plan.config.msTilHealthy) - runningMs,
                                                     prodigyRecoveryStallMs(container->plan.config)));
  }

  void clearIngressAdmissionRecord(const Container *container)
  {
    String path = {};
    if (ingressAdmissionRecordPath(container, path)) (void)::unlink(path.c_str());
  }

  void persistIngressAdmissionRecord(const Container *container)
  {
    String path = {};
    uint64_t startTime = 0;
    if (!ingressAdmissionRecordPath(container, path)) return;
    if (!processStartTime(container->pid, startTime))
    {
      clearIngressAdmissionRecord(container);
      return;
    }
    (void)::mkdir(ingressAdmissionRecordRoot.c_str(), 0700);
    String temporary = path;
    temporary.append(".tmp"_ctv);
    String body = {};
    body.snprintf<"{itoa} {itoa}\n"_ctv>(uint64_t(container->pid), startTime);
    const int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    bool written = false;
    if (fd >= 0)
    {
      written = ::write(fd, body.data(), body.size()) == ssize_t(body.size());
      written = (::close(fd) == 0) && written;
    }
    if (!written || ::rename(temporary.c_str(), path.c_str()) != 0)
    {
      (void)::unlink(temporary.c_str());
      clearIngressAdmissionRecord(container);
      basics_log("neuron ingress admission record write failed uuid=%llu errno=%d\n",
                 (unsigned long long)container->plan.uuid, errno);
    }
  }

  // A restored container is admitted at once only when the process this
  // Neuron now adopts is the exact incarnation that was accepted healthy
  // before. A healthy plan.state alone is not enough: it can predate a
  // restart. Any other healthy process is re-qualified instead
  // (requalifyRestoredIngress).
  void restoreLocalIngressAdmission(Container *container)
  {
    if (container == nullptr) return;
    container->ingressAdmittedPid = -1;
    container->ingressRequalifyPid = -1;
    String path = {}, record = {};
    if (ingressAdmissionRecordPath(container, path)) Filesystem::openReadAtClose(-1, path, record, 64);
    uint64_t startTime = 0;
    unsigned long long recordedPid = 0, recordedStart = 0;
    if (container->plan.state == ContainerState::healthy && container->pid > 0 && record.size() > 0 &&
        std::sscanf(record.c_str(), "%llu %llu", &recordedPid, &recordedStart) == 2 &&
        recordedPid == (unsigned long long)container->pid && processStartTime(container->pid, startTime) &&
        recordedStart == startTime)
    {
      container->ingressAdmittedPid = container->pid;
      return;
    }
    if (record.size() > 0) clearIngressAdmissionRecord(container);
    if (container->plan.state == ContainerState::healthy && container->pid > 0) requalifyRestoredIngress(container);
  }

  // A restored healthy process whose admission record is missing (lost, or
  // written by no earlier Neuron) or names another incarnation cannot wait
  // for its SDK: the healthy report is one-shot, so a live, serving process
  // would be withheld forever. It is re-qualified by the same TCP listener
  // proof a fresh healthy report must pass: it is admitted once each of its
  // declared TCP container ports accepts again, and stays withheld until then.
  // It is not failed when that takes long: its lifecycle follows its own
  // exits, and a withheld container drops no established flow. A container
  // without a declared TCP port has no proof to repeat; its healthy state
  // stands.
  void requalifyRestoredIngress(Container *container)
  {
    container->ingressRequalifyPid = -1;
    if (container->pendingDestroy || container->killedOnPurpose || container->pid <= 0 ||
        container->ingressAdmittedPid == container->pid) return;
    uint16_t port = 0;
    if (!ContainerManager::containerDeclaresTCPListener(container) ||
        ContainerManager::probeContainerTCPListeners(container, port) == ContainerManager::TCPListenerProbe::accepting)
    {
      container->tcpListenersProvenPid = container->pid;
      basics_log("neuron restored container re-qualified for ingress uuid=%llu deploymentID=%llu\n",
                 (unsigned long long)container->plan.uuid, (unsigned long long)container->plan.config.deploymentID());
      admitLocalIngress(container);
      return;
    }
    container->ingressRequalifyPid = container->pid;
    if (container->tcpListenerProbeTimer == nullptr)
    {
      TimeoutPacket *timer = new TimeoutPacket();
      timer->identifier = container->plan.uuid;
      timer->flags = uint64_t(NeuronTimeoutFlags::probeContainerTCPListeners);
      timer->originator = this;
      timer->setTimeoutMs(prodigyContainerTCPListenerProbeIntervalMs);
      container->tcpListenerProbeTimer = timer;
      Ring::queueTimeout(timer);
    }
  }

  void admitLocalIngress(Container *container)
  {
    if (container == nullptr || container->pid <= 0 || container->ingressAdmittedPid == container->pid) return;
    // A stop withdrew this container's ingress (killContainer) and marks it
    // killed on purpose until its process exits; a healthy frame it sends
    // meanwhile must not route new public flows back to it.
    if (container->killedOnPurpose || container->pendingDestroy) return;
    container->ingressRequalifyPid = -1;
    container->ingressAdmittedPid = container->pid;
    persistIngressAdmissionRecord(container);
    refreshLocalIngressAdmission(container);
  }

  void withdrawLocalIngress(Container *container)
  {
    if (container != nullptr) container->ingressRequalifyPid = -1;
    if (container == nullptr || container->ingressAdmittedPid < 0) return;
    container->ingressAdmittedPid = -1;
    clearIngressAdmissionRecord(container);
    refreshLocalIngressAdmission(container);
  }

  Container *findTrackedContainerByLocalID(uint32_t containerID) const
  {
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container == nullptr || container->pendingDestroy)
      {
        continue;
      }

      if (generateLocalContainerID(container->plan.fragment) == containerID)
      {
        return container;
      }
    }

    return nullptr;
  }

  uint64_t nextSwitchboardRuntimeIncarnation = 0;

  SwitchboardLocalWormholeOwner localSwitchboardWormholeOwner(Container *container, bool recordProcess = false,
      const WorkerExecSnapshot *observation = nullptr)
  {
    if (!container || container->pendingDestroy || container->pid <= 0 || container->pidfd < 0 ||
        !container->plan.uuid || !container->plan.fragment) return {};
    if (!container->switchboardRuntimeIncarnation && recordProcess && nextSwitchboardRuntimeIncarnation < UINT64_MAX)
      container->switchboardRuntimeIncarnation = ++nextSwitchboardRuntimeIncarnation;
    // Without a proven control connection the endpoint has no retainable
    // owner, but it still belongs to this process. That holds without any
    // connection too: a process can start while no master is there.
    SwitchboardLocalWormholeOwner unproven = {};
    unproven.incarnation = container->switchboardRuntimeIncarnation;
    if (!brain || !streamIsActive(brain)) return unproven;
    if (isBrain)
    {
      if (brain->transportEncryptionEnabled())
      {
        if (!brain->isTransportNegotiated() || !brain->tlsPeerVerified) return unproven;
        // A follower can host a retained endpoint. Its control peer is the
        // elected master, so require the same bound reset and live process
        // that authorize adoption of this machine's exec snapshot.
        if (brain->tlsPeerUUID != uuid &&
            (!currentWorkerBundleResetEvidence() ||
             !inheritedEndpointProcessStillMatches(container->plan.uuid, observation))) return unproven;
      }
    }
    else if (!inheritedEndpointProcessStillMatches(container->plan.uuid, observation) ||
        !transportPeerProjectionControlCurrent(brain, brain->ioGeneration, brain->tlsPeerUUID) ||
        !controlPeerCurrentlyAuthorized(brain->tlsPeerUUID)) return unproven;
    return {container->plan.uuid, container->switchboardRuntimeIncarnation, brain->ioGeneration, brain->connectionLifetime, lcsubnet6};
  }

  std::function<void(bool)> wormholeOperationReply(SwitchboardWormholeOperation operation)
  {
    NeuronBrainControlStream *requestStream = brain;
    const uint64_t requestGeneration = requestStream ? requestStream->ioGeneration : 0;
    const std::weak_ptr<uint8_t> lifetime = asyncOperationLifetime;
    operation.desired.clear();
    return [this, lifetime, requestStream, requestGeneration, operation = std::move(operation)](bool ready) mutable {
      if (lifetime.expired() || brain != requestStream || requestStream == nullptr ||
          requestStream->ioGeneration != requestGeneration || !streamIsActive(requestStream)) return;
      if (!ready && operation.status == SwitchboardWormholeOperationStatus::applied)
        operation.status = SwitchboardWormholeOperationStatus::rollbackFailed;
      String response = {};
      BitseryEngine::serialize(response, operation);
      Message::construct(requestStream->wBuffer, NeuronTopic::openSwitchboardWormholes, response);
      Ring::queueSend(requestStream);
    };
  }

  std::function<void(bool)> wormholeContainerRefresh(Container *container)
  {
    const uint128_t containerUUID = container->plan.uuid;
    NeuronBrainControlStream *requestStream = brain;
    const uint64_t requestGeneration = requestStream ? requestStream->ioGeneration : 0;
    const std::weak_ptr<uint8_t> lifetime = asyncOperationLifetime;
    return [this, lifetime, container, containerUUID, requestStream, requestGeneration](bool ready) {
      if (lifetime.expired() || !ready || brain != requestStream || requestStream == nullptr ||
          requestStream->ioGeneration != requestGeneration || !streamIsActive(requestStream)) return;
      const auto current = containers.find(containerUUID);
      if (current == containers.end() || current->second != container || container->pendingDestroy) return;
      if (!streamIsActive(container))
      {
        container->wormholesMissed = true;
        return;
      }
      // The waiter coalesces newer refreshes for this container. Serialize the
      // current owned plan only after its routing is ready, never retain a
      // view into the original receive buffer across worker completion. A
      // connection opened meanwhile has not carried it either.
      sendWormholesRefresh(container);
      Ring::queueSend(container);
    };
  }

  static bool buildContainerWormholeDesiredState(const Vector<Wormhole>& wormholes,
                                                 SwitchboardWormholeDesiredState& desired)
  {
    desired = {};
    desired.wormholes = wormholes;
    return prodigyWormholeDesiredStateValid(desired);
  }

  bool applyContainerSwitchboardWormholes(Container *container, const SwitchboardWormholeDesiredState& desired)
  {
    if (container == nullptr)
    {
      return false;
    }

    Switchboard *activeSwitchboard = ensureSwitchboard();
    uint32_t containerID = generateLocalContainerID(container->plan.fragment);

    if (prodigyWormholeDesiredStateValid(desired) == false)
    {
      basics_log("neuron wormhole refresh rejected invalid desired state containerID=%u count=%u\n",
                 containerID,
                 unsigned(container->plan.wormholes.size()));
      return false;
    }

    activeSwitchboard->setLocalContainerSubnet(lcsubnet6);
    SwitchboardWormholeOperationStatus status =
        openWorkerWormholes(*activeSwitchboard, containerID, desired, container);
    if (status != SwitchboardWormholeOperationStatus::applied)
    {
      basics_log("neuron wormhole refresh failed containerID=%u count=%u\n",
                 containerID,
                 unsigned(container->plan.wormholes.size()));
      return false;
    }
    syncSwitchboardBalancerOverlayRoutingProgram();
    syncWhiteholeContainerWormholeRoutes();

    // Include the live peer and primary programs in the same reconciliation
    // barrier as the broader Switchboard state. The refresh receipt is held
    // until their egress bindings and the current routing generation converge.
    syncContainerSwitchboardRuntime(container);
    return true;
  }

  void refreshContainerSwitchboardWormholes(Container *container) override
  {
    if (container == nullptr)
    {
      return;
    }

    SwitchboardWormholeDesiredState desired = {};
    if (buildContainerWormholeDesiredState(container->plan.wormholes, desired) == false)
    {
      basics_log("neuron wormhole refresh rejected invalid local desired state count=%u\n",
                 unsigned(container->plan.wormholes.size()));
      return;
    }
    (void)applyContainerSwitchboardWormholes(container, desired);
  }

  void openWhiteholesForLocalContainer(uint8_t fragment, const Vector<Whitehole>& whiteholes) override
  {
    if (whiteholes.empty())
    {
      return;
    }

    openLocalWhiteholes(generateLocalContainerID(fragment), whiteholes);
  }

  void closeWhiteholesForLocalContainer(uint8_t fragment) override
  {
    closeLocalWhiteholesToContainer(generateLocalContainerID(fragment));
  }

  void syncWhiteholeBindingsForContainerPeer(Container *container) override
  {
    if (container == nullptr || container->pendingDestroy)
    {
      return;
    }

    Vector<std::pair<portal_definition, switchboard_whitehole_binding>> desiredBindings = {};
    collectWhiteholeBindings(desiredBindings);
    container->syncPeerWhiteholeBindingEntries(desiredBindings);
  }

  void syncContainerSwitchboardRuntime(Container *container) override
  {
    if (switchboard == nullptr || container == nullptr || container->plan.useHostNetworkNamespace ||
        container->peer_program == nullptr || container->primary_program == nullptr)
    {
      return;
    }

    switchboard->syncContainerProgramRuntimeState(container->peer_program, container->primary_program);
  }

  // Keeps a BGP configuration that uses this machine's own addresses in step
  // with them. Applying an unchanged one does nothing.
  void followBGPAddresses(NeuronBGPConfigurationRetry retry)
  {
    bgpFollowsOwnAddresses = retry == NeuronBGPConfigurationRetry::followOwnAddresses;
    if (!bgpFollowsOwnAddresses || bgpAddressTickQueued) return;
    bgpAddressTick.clear();
    bgpAddressTick.originator = this;
    bgpAddressTick.setTimeoutMs(bgpAddressTickMs);
    bgpAddressTickQueued = true;
    Ring::queueTimeout(&bgpAddressTick);
  }

  NeuronBGPRuntime *ensureBGP(void)
  {
    if (!bgp)
    {
      bgp = std::make_unique<NeuronBGPRuntime>();

      NeuronBGPConfig config = {};
      const NeuronBGPConfigurationRetry retry = iaas->gatherBGPConfig(config, eth, private4);
      bgp->configure(config);
      followBGPAddresses(retry);
    }

    return bgp.get();
  }

  bool retainExactHostTCXForUnexpectedRestart(EthDevice& device,
                                               SwitchboardHostTCXRetentionPair& retained,
                                               bool& retainedPresent,
                                               String *failureReport,
                                               bool *created = nullptr)
  {
    if (created) *created = false;
    SwitchboardHostTCXRetentionPair candidate = {};
    bool present = false;
    if (switchboardHostTCXReadRetainedPair(device, "/sys/fs/bpf"_ctv, candidate, present) == false ||
        (present && switchboardHostTCXVerifyRetainedPair(device, "/sys/fs/bpf"_ctv, candidate) == false))
    {
      if (failureReport) failureReport->assign("invalid retained host TCX pins"_ctv);
      return false;
    }
    if (present == false && switchboardHostTCXRetainCurrentPair(device, "/sys/fs/bpf"_ctv, candidate) == false)
    {
      if (failureReport) failureReport->assign("cannot retain exact host TCX pair"_ctv);
      return false;
    }
    if (switchboardHostTCXVerifyRetainedPair(device, "/sys/fs/bpf"_ctv, candidate) == false)
    {
      // This Neuron created the candidate only after observing no pair. Exact
      // release cannot remove a replacement's pin, and avoids leaving a
      // failed startup's pair to be mistaken for a recovery witness.
      if (present == false)
      {
        (void)switchboardHostTCXReleaseExact("/sys/fs/bpf"_ctv, candidate.ingress);
        (void)switchboardHostTCXReleaseExact("/sys/fs/bpf"_ctv, candidate.egress);
      }
      if (failureReport) failureReport->assign("retained host TCX identity changed"_ctv);
      return false;
    }
    retained = candidate;
    retainedPresent = true;
    if (created) *created = present == false;
    return true;
  }

  void releaseExactHostTCXForGracefulShutdown(SwitchboardHostTCXRetentionPair& retained,
                                               bool& retainedPresent,
                                               const char *scope)
  {
    if (retainedPresent == false) return;
    if (switchboardHostTCXVerifyRetainedPair(retained.ingress.interfaceIndex, "/sys/fs/bpf"_ctv, retained) == false)
    {
      basics_log("neuron graceful shutdown retained %s TCX release rejected ifidx=%u\n", scope,
                 retained.ingress.interfaceIndex);
      return;
    }
    const bool ingressReleased = switchboardHostTCXReleaseExact("/sys/fs/bpf"_ctv, retained.ingress);
    const bool egressReleased = switchboardHostTCXReleaseExact("/sys/fs/bpf"_ctv, retained.egress);
    if (ingressReleased == false || egressReleased == false)
    {
      basics_log("neuron graceful shutdown retained %s TCX release failed ifidx=%u ingress=%d egress=%d\n", scope,
                 retained.ingress.interfaceIndex, int(ingressReleased), int(egressReleased));
      return;
    }
    retained = {};
    retainedPresent = false;
  }

  bool retainHostTCXForUnexpectedRestart(String *failureReport)
  {
    bool primaryCreated = false;
    if (retainExactHostTCXForUnexpectedRestart(eth, retainedPrimaryHostTCX,
                                                retainedPrimaryHostTCXPresent, failureReport, &primaryCreated) == false)
      return false;
    if (privateOverlayEth &&
        retainExactHostTCXForUnexpectedRestart(*privateOverlayEth, retainedPrivateOverlayHostTCX,
                                                retainedPrivateOverlayHostTCXPresent, failureReport) == false)
    {
      if (primaryCreated)
        releaseExactHostTCXForGracefulShutdown(retainedPrimaryHostTCX, retainedPrimaryHostTCXPresent, "primary");
      return false;
    }
    return true;
  }

  bool primaryBalancerHandoffReconciled = false;

  uint128_t runtimeBPFCluster() const
  {
    return controlTransportCredentials.enabled ? controlTransportCredentials.self.clusterUUID : persistedOwnerClusterUUID();
  }

  bool recoverPrimaryBalancerHandoffOnStart(String& failure)
  {
    using Journal = ProdigyPrimaryBalancerHandoffJournal;
    using Phase = Switchboard::PrimaryBalancerHandoffReceipt::Phase;
    if (primaryBalancerHandoffReconciled) return true;
    String path = Journal::path();
    Journal journal;
    const auto state = Journal::load(path, journal, failure);
    if (state == Journal::LoadResult::invalid) return false;
    if (!prodigySweepOrphanPrimaryBalancerHandoffPins(
            "/sys/fs/bpf"_ctv, state == Journal::LoadResult::valid ? journal.receipt.operationID : 0, failure))
      return false;
    if (!ProdigyRuntimeBPFUpgrade::recover(runtimeBPFCluster(), state == Journal::LoadResult::valid,
        [this]() { return ensureSwitchboard(); }, failure)) return false;
    if (state == Journal::LoadResult::absent)
    {
      primaryBalancerHandoffReconciled = true;
      return true;
    }

    String root, bundle, installedDigest;
    if (!prodigyResolveCurrentInstallRoot(root, &failure)) return false;
    prodigyResolveInstalledBundlePathForRoot(root, bundle);
    if (!prodigyComputeFileSHA256Hex(bundle, installedDigest, &failure)) return false;
    const bool useTarget = installedDigest == journal.targetBundleSHA256;
    if (!useTarget && installedDigest != journal.sourceBundleSHA256)
    {
      failure.assign("installed bundle differs from the durable primary balancer handoff"_ctv);
      return false;
    }
    String object;
    object.assign(root);
    object.append("/balancer.ebpf.o"_ctv);
    String objectDigest;
    if (!prodigyComputeFileSHA256Hex(object, objectDigest, &failure) ||
        objectDigest != (useTarget ? journal.receipt.targetObjectSHA256 : journal.sourceObjectSHA256))
    {
      if (failure.empty()) failure.assign("installed primary balancer object differs from the handoff"_ctv);
      return false;
    }
    Switchboard *owner = ensureSwitchboard();
    if (journal.receipt.phase == Phase::committed)
    {
      if (!useTarget)
      {
        failure.assign("installed bundle differs from committed primary balancer successor"_ctv);
        return false;
      }
      // Pins may already be gone after a crash during retirement. The live
      // attachment IDs must still match the durable terminal decision.
      if (!journal.retire(*owner, path, failure)) return false;
    }
    else
    {
      if (journal.receipt.phase != Phase::rolledBack || useTarget)
      {
        if (!owner->reconcilePrimaryBalancerHandoff(journal.receipt, useTarget, object, &failure) ||
            !journal.persist(path, failure)) return false;
      }
      if (!useTarget && !journal.retire(*owner, path, failure)) return false;
    }
    primaryBalancerHandoffReconciled = true;
    return true;
  }

  bool retirePrimaryBalancerForNextAdmission(const String& sourceDigest, uint128_t operationID, String& failure) override
  {
    if (!ProdigyRuntimeBPFUpgrade::retire(runtimeBPFCluster(), readyInstalledBundleDigest(),
                                         sourceDigest, operationID, failure)) return false;
    using Journal = ProdigyPrimaryBalancerHandoffJournal;
    Journal journal;
    String path = Journal::path();
    const auto state = Journal::load(path, journal, failure);
    if (state == Journal::LoadResult::absent) return true;
    if (state == Journal::LoadResult::invalid) return false;
    if (journal.receipt.operationID == operationID) return true;
    const String *installed = readyInstalledBundleDigest();
    if (!installed || *installed != sourceDigest || !switchboard)
    {
      failure.assign("cannot retire prior primary balancer without the admitted installed source"_ctv);
      return false;
    }
    return journal.commitForNextAdmission(*switchboard, path, sourceDigest, operationID, failure);
  }

  bool applyApprovedPrimaryBalancerHandoff(const ProdigyPreparedPrimaryRuntimeBPFHandoff& prepared,
                                           String& failure, bool exchangeNow) override
  {
    using Journal = ProdigyPrimaryBalancerHandoffJournal;
    using Phase = Switchboard::PrimaryBalancerHandoffReceipt::Phase;
    const String *installed = readyInstalledBundleDigest();
    if (!installed || *installed != prepared.sourceBundleSHA256 || !switchboard)
    {
      failure.assign("runtime BPF handoff lacks the running source bundle or Switchboard owner"_ctv);
      return false;
    }
    String path = Journal::path();
    Journal journal;
    const auto state = Journal::load(path, journal, failure);
    if (state == Journal::LoadResult::invalid) return false;
    if (!prepared.objects.empty())
    {
      if (state != Journal::LoadResult::absent || !quarantinedContainerNetworks.empty() ||
          !pendingContainerLaunchPlans.empty() || (runtimeBPFCluster() && runtimeBPFCluster() != prepared.clusterUUID))
      {
        failure.assign("runtime BPF handoff requires stable local hook ownership"_ctv);
        return false;
      }
      return ProdigyRuntimeBPFUpgrade::apply(*switchboard, containers, prepared, exchangeNow, failure);
    }
    if (state == Journal::LoadResult::valid)
    {
      if (journal.receipt.operationID != prepared.operationID ||
          journal.receipt.operationBindingSHA256 != prepared.bindingSHA256 ||
          journal.sourceBundleSHA256 != prepared.sourceBundleSHA256 || journal.targetBundleSHA256 != prepared.targetBundleSHA256)
      {
        failure.assign("another primary balancer handoff owns the durable journal"_ctv);
        return false;
      }
    }
    else
    {
      journal.sourceBundleSHA256 = prepared.sourceBundleSHA256;
      journal.targetBundleSHA256 = prepared.targetBundleSHA256;
      journal.sourceObjectSHA256 = prepared.sourceObjectSHA256;
      if (!switchboard->preparePrimaryBalancerHandoff(prepared.operationID, prepared.bindingSHA256,
          prepared.sourceObjectPath, prepared.sourceObjectSHA256, prepared.targetObjectPath,
          prepared.targetObjectSHA256, journal.receipt, &failure)) return false;
      if (!journal.persist(path, failure))
      {
        // A persist can fail after its rename, on the directory fsync, and
        // leave a journal naming these pins. Release them only once no
        // journal can survive to name them; otherwise recovery needs them.
        String withdrawFailure = {};
        if (!ProdigyHandoffJournalBoot::remove(path, withdrawFailure))
        {
          basics_log("primary balancer handoff journal not withdrawn; keeping its pins reason=%s\n",
                     withdrawFailure.c_str());
          return false;
        }
        journal.receipt.phase = Phase::rolledBack;
        (void)switchboard->releasePrimaryBalancerHandoff(journal.receipt);
        return false;
      }
    }
    if (!exchangeNow) return true;
    if (switchboard->reconcilePrimaryBalancerHandoff(journal.receipt, true, prepared.targetObjectPath, &failure) &&
        journal.persist(path, failure)) return true;

    String rollbackFailure;
    if (!switchboard->reconcilePrimaryBalancerHandoff(journal.receipt, false, prepared.sourceObjectPath, &rollbackFailure) ||
        !journal.persist(path, rollbackFailure))
      basics_log("primary balancer handoff rollback was unverified: %s\n", rollbackFailure.c_str());
    return false;
  }

  // we don't run this until after the brain sends us our fragment and any container plans, because we use
  // haveFragments as a test of whether it was a spurious connection break or a neuron crash/update or machine crash/update
  // True only once host networking is fully set up. Every early return
  // fails closed, possibly with programs from an earlier call still loaded.
  virtual bool setupNetworking(String *failureReport = nullptr)
  {
    String balancerRecoveryFailure;
    if (!recoverPrimaryBalancerHandoffOnStart(balancerRecoveryFailure))
    {
      if (failureReport) failureReport->assign(balancerRecoveryFailure);
      basics_log("runtime BPF handoff recovery blocked networking: %s\n", balancerRecoveryFailure.c_str());
      return false;
    }
    IPPrefix containerSubnet6 = generateAddress(container_network_subnet6, 0, 120);
    Vector<IPPrefix> localPrefixes;
    localPrefixes.push_back(containerSubnet6);

    // and obviously we can't install this twice
    String hostIngressPath = {};
    String hostEgressPath = {};
    String hostRouterFailure = {};
    bool hostRouterBPFEnabled = resolveOptionalHostRouterBPFPaths(hostIngressPath, hostEgressPath, &hostRouterFailure);
    SwitchboardHostTCXRetentionPair retainedHostTCX = {};
    bool retainedHostTCXPresent = false;
    if (hostRouterFailure.size() > 0)
    {
      basics_log("setupNetworking invalid host router bpf configuration reason=%s ifidx=%d\n",
                 hostRouterFailure.c_str(),
                 eth.ifidx);
      std::fprintf(stderr, "setupNetworking invalid host router bpf configuration reason=%s ifidx=%d\n",
                   hostRouterFailure.c_str(), eth.ifidx);
    }
    else if (hostRouterBPFEnabled)
    {
      if (switchboardHostTCXReadRetainedPair(eth, "/sys/fs/bpf"_ctv, retainedHostTCX, retainedHostTCXPresent) == false ||
          (retainedHostTCXPresent && switchboardHostTCXVerifyRetainedPair(eth, "/sys/fs/bpf"_ctv, retainedHostTCX) == false))
      {
        std::fprintf(stderr, "setupNetworking rejected invalid retained host TCX pins ifidx=%d\n", eth.ifidx);
        if (failureReport) failureReport->assign("invalid retained host TCX pins"_ctv);
        return false;
      }
      if (retainedHostTCXPresent)
        basics_log("setupNetworking retained TCX admitted ifidx=%d ingressLink=%u egressLink=%u\n",
                     eth.ifidx, retainedHostTCX.ingress.linkID, retainedHostTCX.egress.linkID);
      bool reuseWormholeFlowMaps = switchboardPinnedWormholeFlowMapsCompatible(eth.ifidx);
      String whiteholeReplyPinPath = {};
      switchboardWhiteholeReplyFlowPinPath(whiteholeReplyPinPath, eth.ifidx);
      int whiteholeReplyFD = bpf_obj_get(whiteholeReplyPinPath.c_str());
      const bool reuseWhiteholeReplyMap = whiteholeReplyFD >= 0;
      if (whiteholeReplyFD >= 0) ::close(whiteholeReplyFD);
      else if (errno != ENOENT) {
        if (failureReport) failureReport->assign("cannot open pinned whitehole reply flow map"_ctv);
        std::fprintf(stderr, "setupNetworking cannot open pinned whitehole reply flow map ifidx=%d errno=%d\n", eth.ifidx, errno);
        return false;
      }
      tcx_egress_program = eth.loadPreattachedProgram(BPF_TCX_EGRESS, hostEgressPath);
      if (tcx_egress_program)
      {
        // A host egress from before portal resolution has no portal maps.
        bool hasPortalMaps = false;
        tcx_egress_program->openMap("ext_portals"_ctv, [&](int mapFD) -> void {
          hasPortalMaps = mapFD >= 0;
        });
        if (hasPortalMaps == false || !switchboardPinHostAffinity(tcx_egress_program, eth.ifidx) ||
            (reuseWhiteholeReplyMap && !switchboardProgramUsesPinnedWhiteholeReplyFlowMap(tcx_egress_program, eth.ifidx)) ||
            switchboardProgramHasCompatibleWormholeFlowMaps(tcx_egress_program) == false ||
            (reuseWormholeFlowMaps &&
             switchboardProgramUsesPinnedWormholeFlowMaps(tcx_egress_program, eth.ifidx) == false))
        {
          basics_log("setupNetworking detaching stale host egress without authoritative wormhole flow maps path=%s ifidx=%d\n",
                     hostEgressPath.c_str(), eth.ifidx);
          if (retainedHostTCXPresent)
          {
            std::fprintf(stderr, "setupNetworking retained host egress TCX link is stale ifidx=%d errno=%d\n", eth.ifidx, errno);
            if (failureReport) failureReport->assign("retained host egress TCX link is stale"_ctv);
            return false;
          }
          eth.detachBPF(BPF_TCX_EGRESS);
          tcx_egress_program = nullptr;
        }
      }

      if (tcx_egress_program == nullptr)
      {
        if (retainedHostTCXPresent)
        {
          std::fprintf(stderr, "setupNetworking retained host egress TCX link could not be adopted ifidx=%d errno=%d\n",
                       eth.ifidx, errno);
          if (failureReport) failureReport->assign("retained host egress TCX link could not be adopted"_ctv);
          return false;
        }
        bool mapsReused = reuseWormholeFlowMaps == false;
        bool whiteholeMapReused = !reuseWhiteholeReplyMap;
        bool affinityReused = false;
        tcx_egress_program = eth.attachBPF(BPF_TCX_EGRESS, hostEgressPath, "host_egress"_ctv,
                                           [&](struct bpf_object *obj, Vector<int>& inner_map_fds) -> void {
                                             switchboardConfigureDevelopmentWhiteholeMapAllocation(obj);
                                             affinityReused = switchboardReusePinnedHostAffinity(obj, eth.ifidx, inner_map_fds);
                                             switchboardProvideQuicFlowMap(obj, eth.ifidx, inner_map_fds);
                                             if (reuseWhiteholeReplyMap)
                                               whiteholeMapReused = switchboardReusePinnedWhiteholeReplyFlowMap(obj, eth.ifidx, inner_map_fds);
                                             if (reuseWormholeFlowMaps)
                                             {
                                               mapsReused = switchboardReusePinnedWormholeFlowMaps(obj, eth.ifidx, inner_map_fds);
                                             }
                                           });
        if (tcx_egress_program &&
            (mapsReused == false || whiteholeMapReused == false || affinityReused == false ||
             !switchboardPinHostAffinity(tcx_egress_program, eth.ifidx) ||
             (reuseWhiteholeReplyMap && !switchboardProgramUsesPinnedWhiteholeReplyFlowMap(tcx_egress_program, eth.ifidx)) ||
             (reuseWormholeFlowMaps &&
              switchboardProgramUsesPinnedWormholeFlowMaps(tcx_egress_program, eth.ifidx) == false)))
        {
          basics_log("setupNetworking detaching host egress that failed authoritative wormhole map reuse path=%s ifidx=%d\n",
                     hostEgressPath.c_str(), eth.ifidx);
          eth.detachBPF(BPF_TCX_EGRESS);
          tcx_egress_program = nullptr;
        }
        if (tcx_egress_program)
        {
          basics_log("setupNetworking attached host egress path=%s ifidx=%d\n",
                     hostEgressPath.c_str(), eth.ifidx);
        }
        else
        {
          if (failureReport)
          {
            failureReport->snprintf<"failed to attach host egress router interface={} ifidx={itoa} errno={itoa}({})"_ctv>(
                eth.name, uint32_t(eth.ifidx), uint32_t(errno), String(strerror(errno)));
          }
          basics_log("setupNetworking failed to attach host egress path=%s ifidx=%d\n",
                     hostEgressPath.c_str(), eth.ifidx);
        }
      }
      else
      {
        basics_log("setupNetworking loaded preattached host egress path=%s ifidx=%d\n",
                   hostEgressPath.c_str(), eth.ifidx);
      }

      bool whiteholeReplyFlowPinned = false;
      bool wormholeFlowPinned = false;
      if (tcx_egress_program)
      {
        whiteholeReplyFlowPinned = switchboardPinWhiteholeReplyFlowMap(tcx_egress_program, eth.ifidx);
        wormholeFlowPinned = switchboardPinWormholeFlowMaps(tcx_egress_program, eth.ifidx);
        if (whiteholeReplyFlowPinned == false)
        {
          basics_log("setupNetworking failed to pin host whitehole reply flow map ifidx=%d\n",
                     eth.ifidx);
        }
        if (wormholeFlowPinned == false)
        {
          basics_log("setupNetworking failed to pin host wormhole flow map ifidx=%d\n",
                     eth.ifidx);
        }
      }

      if (whiteholeReplyFlowPinned == false || wormholeFlowPinned == false)
      {
        basics_log("setupNetworking skipping host ingress attach because shared flow map pinning failed ifidx=%d\n",
                   eth.ifidx);
        std::fprintf(stderr, "setupNetworking shared flow map pinning failed ifidx=%d whiteholeReply=%d wormhole=%d\n",
                     eth.ifidx, int(whiteholeReplyFlowPinned), int(wormholeFlowPinned));
        if (failureReport) failureReport->assign("host router shared flow map pinning failed"_ctv);
        return false;
      }
      else
      {
        tcx_ingress_program = eth.loadPreattachedProgram(BPF_TCX_INGRESS, hostIngressPath);
        if (tcx_ingress_program)
        {
          bool hasPortalMaps = false;
          tcx_ingress_program->openMap("ext_portals"_ctv, [&](int mapFD) -> void {
            hasPortalMaps = mapFD >= 0;
          });
          if (hasPortalMaps == false ||
              !switchboardProgramUsesPinnedHostAffinity(tcx_ingress_program, eth.ifidx) ||
              !switchboardProgramUsesPinnedWhiteholeReplyFlowMap(tcx_ingress_program, eth.ifidx) ||
              switchboardProgramUsesPinnedWormholeFlowMaps(tcx_ingress_program, eth.ifidx) == false)
          {
            basics_log("setupNetworking detaching stale host ingress with incompatible maps path=%s ifidx=%d\n",
                       hostIngressPath.c_str(), eth.ifidx);
            if (retainedHostTCXPresent)
            {
              std::fprintf(stderr, "setupNetworking retained host ingress TCX link is stale ifidx=%d errno=%d\n", eth.ifidx, errno);
              if (failureReport) failureReport->assign("retained host ingress TCX link is stale"_ctv);
              return false;
            }
            eth.detachBPF(BPF_TCX_INGRESS);
            tcx_ingress_program = nullptr;
          }
        }

        if (tcx_ingress_program)
        {
          basics_log("setupNetworking loaded preattached host ingress path=%s ifidx=%d\n",
                     hostIngressPath.c_str(), eth.ifidx);
          // so we could gather our fragment this way but we don't need to
          // tcx_ingress_program->getArrayElement("lc_subnet"_ctv, 0, lcsubnet6);

          // if we used the getULA(IPAddress& ula) on EthDevice with systemd network config files
          // to make subnets and fragments persist across operating system reboots.. but...
        }
        else
        {
          if (retainedHostTCXPresent)
          {
            std::fprintf(stderr, "setupNetworking retained host ingress TCX link could not be adopted ifidx=%d errno=%d\n", eth.ifidx, errno);
            if (failureReport) failureReport->assign("retained host ingress TCX link could not be adopted"_ctv);
            return false;
          }
          eth.addIP(containerSubnet6);

          // load and setup tcx ingress program
          tcx_ingress_program = eth.attachBPF(BPF_TCX_INGRESS, hostIngressPath, "host_ingress"_ctv,
                                              [&](struct bpf_object *obj, Vector<int>& inner_map_fds) -> void {
                                                switchboardConfigureDevelopmentWhiteholeMapAllocation(obj);
                                                (void)switchboardReusePinnedHostAffinity(obj, eth.ifidx, inner_map_fds);
                                                switchboardProvideQuicFlowMap(obj, eth.ifidx, inner_map_fds);
                                                (void)switchboardReusePinnedWhiteholeReplyFlowMap(obj, eth.ifidx, inner_map_fds);
                                                (void)switchboardReusePinnedWormholeFlowMaps(obj, eth.ifidx, inner_map_fds);
                                              });
          if (tcx_ingress_program &&
              (!switchboardProgramUsesPinnedHostAffinity(tcx_ingress_program, eth.ifidx) ||
               !switchboardProgramUsesPinnedWhiteholeReplyFlowMap(tcx_ingress_program, eth.ifidx) ||
               switchboardProgramUsesPinnedWormholeFlowMaps(tcx_ingress_program, eth.ifidx) == false))
          {
            basics_log("setupNetworking detaching host ingress without shared wormhole flow map path=%s ifidx=%d\n",
                       hostIngressPath.c_str(), eth.ifidx);
            if (retainedHostTCXPresent)
            {
              std::fprintf(stderr, "setupNetworking retained host ingress TCX link is stale ifidx=%d errno=%d\n", eth.ifidx, errno);
              if (failureReport) failureReport->assign("retained host ingress TCX link is stale"_ctv);
              return false;
            }
            eth.detachBPF(BPF_TCX_INGRESS);
            tcx_ingress_program = nullptr;
          }
          if (tcx_ingress_program)
          {
            basics_log("setupNetworking attached host ingress path=%s ifidx=%d\n",
                       hostIngressPath.c_str(), eth.ifidx);
            (void)switchboardPinQuicFlowMap(tcx_ingress_program, eth.ifidx);
            tcx_ingress_program->setArrayElement("lc_subnet"_ctv, 0, lcsubnet6);
          }
          else
          {
            if (failureReport)
            {
              failureReport->snprintf<"failed to attach host ingress router interface={} ifidx={itoa} errno={itoa}({})"_ctv>(
                  eth.name, uint32_t(eth.ifidx), uint32_t(errno), String(strerror(errno)));
            }
            basics_log("setupNetworking failed to attach host ingress path=%s ifidx=%d\n",
                       hostIngressPath.c_str(), eth.ifidx);
          }
        }
      }
    }
    else
    {
      eth.addIP(containerSubnet6);
      basics_log("setupNetworking skipping host router bpf attach because PRODIGY_HOST_{INGRESS,EGRESS}_EBPF are unset ifidx=%d\n",
                 eth.ifidx);
    }

    // Hosted ingress refuses what its envelope would push past this MTU.
    uint32_t deviceMTU = uint32_t(eth.mtu);

    if (tcx_ingress_program)
    {
      tcx_ingress_program->setArrayElement("lc_subnet"_ctv, 0, lcsubnet6);
      tcx_ingress_program->setArrayElement("mac_map"_ctv, 0, eth.mac);
      switchboardSyncGatewayMAC(tcx_ingress_program, eth.gateway_mac);
      tcx_ingress_program->setArrayElement("sb_dev_mtu"_ctv, 0, deviceMTU);
    }

    if (tcx_egress_program)
    {
      // Host egress resolves wormhole portals and must tell a container on
      // this machine from one on another.
      tcx_egress_program->setArrayElement("lc_subnet"_ctv, 0, lcsubnet6);
      tcx_egress_program->setArrayElement("mac_map"_ctv, 0, eth.mac);
      switchboardSyncGatewayMAC(tcx_egress_program, eth.gateway_mac);
      tcx_egress_program->setArrayElement("sb_dev_mtu"_ctv, 0, deviceMTU);
      (void)switchboardPinWhiteholeReplyFlowMap(tcx_egress_program, eth.ifidx);
      (void)switchboardPinWormholeFlowMaps(tcx_egress_program, eth.ifidx);
      ensureWormholeFlowGCTickQueued();
      ensureGatewayMACRefresh();
    }

    // Only adopt a retention operation already established by the lifecycle
    // owner. Ordinary runtime startup must not create persistent link pins.
    if (retainedHostTCXPresent &&
        switchboardHostTCXVerifyRetainedPair(eth, "/sys/fs/bpf"_ctv, retainedHostTCX) == false)
    {
      std::fprintf(stderr, "setupNetworking retained host TCX identity changed ifidx=%d\n", eth.ifidx);
      if (failureReport) failureReport->assign("retained host TCX identity changed"_ctv);
      return false;
    }

    if (retainedHostTCXPresent)
      basics_log("setupNetworking retained TCX adopted ifidx=%d ingress=%d egress=%d\n",
                   eth.ifidx, int(tcx_ingress_program != nullptr), int(tcx_egress_program != nullptr));
    iaas->setLocalContainerPrefixes(localPrefixes);
    ensureBGP()->setMachinePrefixes(localPrefixes);

    if (switchboard)
    {
      switchboard->setHostIngressRouter(tcx_ingress_program);
      switchboard->setHostEgressRouter(tcx_egress_program);
      switchboard->setLocalContainerSubnet(lcsubnet6);
    }

    syncWhiteholeBindingsProgram();
    syncOverlayRoutingPrograms();

    String privateOverlayFailure = {};
    if (ensurePrivateOverlayHostRoutingReady(&privateOverlayFailure) == false)
    {
      if (failureReport && failureReport->empty()) failureReport->assign(privateOverlayFailure);
      std::fprintf(stderr, "neuron private overlay host routing setup failed reason=%s\n", privateOverlayFailure.c_str());
      return false;
    }

    // Retained recovery invokes setupNetworking directly before it restores any
    // container network. Consume the optional, root-owned ingress selection
    // here too, rather than relying on a later container setup to attach it.
    String additionalIngressFailure = {};
    const bool additionalIngressReady = ensureAdditionalIngressReady(&additionalIngressFailure);
    if (additionalIngressReady == false)
    {
      if (failureReport && failureReport->empty())
      {
        failureReport->assign(additionalIngressFailure);
      }
      std::fprintf(stderr, "neuron additional ingress setup failed reason=%s\n",
                   additionalIngressFailure.c_str());
      std::fflush(stderr);
    }

    if (hostRouterBPFEnabled && additionalIngressReady &&
        retainHostTCXForUnexpectedRestart(failureReport) == false)
    {
      std::fprintf(stderr, "neuron host TCX retention setup failed reason=%s ifidx=%d\n",
                   failureReport ? failureReport->c_str() : "retention rejected", eth.ifidx);
      return false;
    }
    return additionalIngressReady;
  }

  virtual void publishOrdinaryPublicForwardingPrefixes(void)
  {
    if (!bgp) return;
    Vector<IPPrefix> confirmed;
    if (switchboard) switchboard->confirmedOrdinaryRoutableSubnets(confirmed);
    bgp->setOrdinaryPublicForwardingPrefixes(confirmed);
  }

  void armFleetAnnounceTick(void)
  {
    if (fleetAnnounceTickQueued || !fleetAnnouncer.active(bgp.get())) return;
    fleetAnnounceTick.clear();
    fleetAnnounceTick.originator = this;
    fleetAnnounceTick.setTimeoutMs(NeuronFleetAnnouncer::tickMs);
    fleetAnnounceTickQueued = true;
    Ring::queueTimeout(&fleetAnnounceTick);
  }

  // Tells the master what this machine announces once that changed.
  void reportFleetAnnouncing(void)
  {
    ProdigyFleetAnnouncing announcing = {};
    if (brain == nullptr || !streamIsActive(brain) || !fleetAnnouncer.report(bgp.get(), announcing)) return;
    String serialized = {};
    BitseryEngine::serialize(serialized, announcing);
    Message::construct(brain->wBuffer, NeuronTopic::fleetAnnouncing, serialized);
    Ring::queueSend(brain);
  }

  // The master's fleet state, once the gateway programs follow it.
  // `gatewayForwarding`: they do, and unwrap for the cluster's own slice.
  void applyFleetRoutingToBGP(const ProdigyFleetRouting& routing, bool gatewayForwarding)
  {
    ensureBGP()->setFleetRouting(routing, gatewayForwarding);
    fleetAnnouncer.routingReceived();
    reportFleetAnnouncing();
    armFleetAnnounceTick();
  }

  uint32_t withdrawFleetSharedForRestart(void) override
  {
    const uint32_t waitMs = fleetAnnouncer.prepareRestart(bgp.get(), int64_t(monotonicNowNs() / 1'000'000ULL));
    reportFleetAnnouncing();
    armFleetAnnounceTick();
    return waitMs;
  }

  void announceFleetSharedAgain(void) override
  {
    fleetAnnouncer.restartCancelled(bgp.get());
    reportFleetAnnouncing();
  }

  bool ensurePrivateOverlayHostRoutingReady(String *failureReport = nullptr)
  {
    privateOverlayHostRoutingReady = false;
    String device = {};
    if (prodigyResolveOptionalPrivateOverlayDevice(device, failureReport) == false) return false;
    if (device.empty())
    {
      if (privateOverlayEth)
      {
        if (failureReport) failureReport->assign("private overlay selection removed while attached"_ctv);
        return false;
      }
      IPAddress linkLocal;
      const auto *nic = prodigyFleetPrivateOverlayNIC(hardwareProfile, linkLocal);
      if (!nic) return true;
      device.assign(nic->name);
      const unsigned int privateIndex = ::if_nametoindex(device.c_str());
      if (!privateIndex || privateIndex == eth.ifidx) return true;
      if (!prodigyInstallFleetPrivateOverlayDevice("/etc/prodigy", nic->name))
      {
        if (failureReport) failureReport->assign("could not enroll the private overlay interface"_ctv);
        return false;
      }
    }
    if (tcx_ingress_program == nullptr || tcx_egress_program == nullptr)
    {
      if (failureReport) failureReport->assign("private overlay requires host routing programs"_ctv);
      return false;
    }
    if (!privateOverlayEth) privateOverlayEth = std::make_unique<EthDevice>();
    privateOverlayEth->setDevice(device);
    if (device == "lo"_ctv || privateOverlayEth->ifidx == 0 || privateOverlayEth->ifidx == eth.ifidx)
    {
      if (failureReport) failureReport->assign("private overlay is not a distinct physical interface"_ctv);
      return false;
    }
    auto readDecimal = [&](const char *suffix, unsigned long& value) -> bool {
      String path = {}; path.assign("/sys/class/net/"_ctv); path.append(device); path.append(suffix);
      char text[32] = {}; int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
      const ssize_t bytes = fd >= 0 ? ::read(fd, text, sizeof(text) - 1) : -1;
      if (fd >= 0) ::close(fd);
      char *end = nullptr; value = bytes > 0 ? ::strtoul(text, &end, 10) : 0;
      return bytes > 0 && end != text && (*end == '\n' || *end == '\0');
    };
    unsigned long type = 0, iflink = 0;
    if (!readDecimal("/type", type) || !readDecimal("/iflink", iflink) || type != 1 || iflink != privateOverlayEth->ifidx)
    {
      if (failureReport) failureReport->assign("private overlay does not prove a physical Ethernet interface"_ctv);
      return false;
    }
    SwitchboardHostTCXRetentionPair retained = {}; bool retainedPresent = false;
    if (switchboardHostTCXReadRetainedPair(*privateOverlayEth, "/sys/fs/bpf"_ctv, retained, retainedPresent) == false ||
        (retainedPresent && (!switchboardHostTCXVerifyRetainedPair(*privateOverlayEth, "/sys/fs/bpf"_ctv, retained) ||
                             retained.ingress.programID != Switchboard::kernelProgramID(tcx_ingress_program) ||
                             retained.egress.programID != Switchboard::kernelProgramID(tcx_egress_program))))
    {
      if (failureReport) failureReport->assign("private overlay retained TCX identity invalid"_ctv);
      return false;
    }
    if (!switchboardPinWhiteholeReplyFlowMap(tcx_egress_program, privateOverlayEth->ifidx) ||
        !switchboardAliasPinnedWormholeFlowMaps(eth.ifidx, privateOverlayEth->ifidx) ||
        !ensureSwitchboard()->configurePrivateOverlayHostRouting(*privateOverlayEth, tcx_ingress_program, tcx_egress_program, failureReport))
      return false;
    if (retainedPresent && !switchboardHostTCXVerifyRetainedPair(*privateOverlayEth, "/sys/fs/bpf"_ctv, retained))
    {
      if (failureReport) failureReport->assign("private overlay retained TCX identity changed"_ctv);
      return false;
    }
    privateOverlayHostRoutingReady = true;
    return true;
  }

  bool ensureAdditionalIngressReady(String *failureReport = nullptr)
  {
    String device = {};
    if (resolveOptionalAdditionalIngressDevice(device, failureReport) == false)
    {
      std::fprintf(stderr, "ensureAdditionalIngressReady failed reason=%s primaryIfidx=%d\n",
                   failureReport ? failureReport->c_str() : "additional ingress configuration invalid", eth.ifidx);
      return false;
    }
    if (device.size() == 0)
    {
      if (switchboard) switchboard->detachAdditionalIngress();
      additionalIngressEth.reset();
      return true;
    }
    if (tcx_ingress_program == nullptr)
    {
      if (failureReport) failureReport->assign("additional ingress requires host ingress router"_ctv);
      std::fprintf(stderr, "ensureAdditionalIngressReady failed reason=missing-host-ingress-router primaryIfidx=%d device=%s\n",
                   eth.ifidx, device.c_str());
      return false;
    }
    if (!additionalIngressEth) additionalIngressEth = std::make_unique<EthDevice>();
    additionalIngressEth->setDevice(device);
    if (additionalIngressEth->ifidx == 0 || additionalIngressEth->ifidx == eth.ifidx)
    {
      if (failureReport) failureReport->assign("additional ingress is not a distinct veth"_ctv);
      std::fprintf(stderr, "ensureAdditionalIngressReady failed reason=not-distinct-veth primaryIfidx=%d additionalIfidx=%d device=%s\n",
                   eth.ifidx, additionalIngressEth->ifidx, device.c_str());
      return false;
    }
    String iflinkPath = {};
    iflinkPath.assign("/sys/class/net/"_ctv);
    iflinkPath.append(device);
    iflinkPath.append("/iflink"_ctv);
    char iflink[32] = {};
    int iflinkFD = ::open(iflinkPath.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    const ssize_t iflinkBytes = iflinkFD >= 0 ? ::read(iflinkFD, iflink, sizeof(iflink) - 1) : -1;
    if (iflinkFD >= 0) ::close(iflinkFD);
    char *end = nullptr;
    const unsigned long peerIfidx = iflinkBytes > 0 ? ::strtoul(iflink, &end, 10) : 0;
    if (peerIfidx == 0 || end == iflink || peerIfidx == additionalIngressEth->ifidx)
    {
      if (failureReport) failureReport->assign("additional ingress does not prove a veth peer"_ctv);
      std::fprintf(stderr, "ensureAdditionalIngressReady failed reason=unproven-veth-peer primaryIfidx=%d additionalIfidx=%d peerIfidx=%lu device=%s\n",
                   eth.ifidx, additionalIngressEth->ifidx, peerIfidx, device.c_str());
      return false;
    }
    const bool configured = ensureSwitchboard()->configureAdditionalIngress(*additionalIngressEth, tcx_ingress_program, failureReport);
    if (configured)
    {
      // configureAdditionalIngress can create or replace the boundary XDP
      // program after the earlier setupNetworking overlay sync. Populate the
      // new program before it can receive traffic from the tunnel veth.
      syncSwitchboardBalancerOverlayRoutingProgram();
    }
    if (configured == false)
    {
      std::fprintf(stderr, "ensureAdditionalIngressReady failed reason=%s primaryIfidx=%d additionalIfidx=%d peerIfidx=%lu device=%s\n",
                   failureReport ? failureReport->c_str() : "switchboard additional ingress rejected",
                   eth.ifidx, additionalIngressEth->ifidx, peerIfidx, device.c_str());
    }
    return configured;
  }

  virtual bool ensureHostNetworkingReady(String *failureReport = nullptr) override
  {
    // Linux evaluates rp_filter as the maximum of conf/all and the ingress
    // interface value. Keep the global floor disabled so the explicit
    // per-netkit rp_filter=0 policy can apply to addressless L3 peers; physical
    // interfaces retain their own distro-provided setting.
    if (writeProcSysctlValue("/proc/sys/net/ipv4/conf/all/rp_filter", "0") == false)
    {
      if (failureReport)
      {
        failureReport->assign("failed to enable per-interface IPv4 source validation"_ctv);
      }
      return false;
    }

    if (writeProcSysctlValue("/proc/sys/net/ipv4/ip_forward", "1") == false)
    {
      if (failureReport)
      {
        failureReport->assign("failed to enable IPv4 container routing"_ctv);
      }
      return false;
    }

    if (writeProcSysctlValue("/proc/sys/net/ipv6/conf/all/forwarding", "1") == false)
    {
      if (failureReport)
      {
        failureReport->assign("failed to enable IPv6 container routing"_ctv);
      }
      return false;
    }

    if (tcx_ingress_program && tcx_egress_program)
    {
      return ensurePrivateOverlayHostRoutingReady(failureReport) && ensureAdditionalIngressReady(failureReport);
    }

    if (haveFragments() == false)
    {
      if (failureReport)
      {
        failureReport->assign("neuron has no assigned fragment yet"_ctv);
      }
      basics_log("ensureHostNetworkingReady failed reason=no-fragment ifidx=%d dpfx=%u mpfx=%u.%u.%u brainPresent=%d brainActive=%d fd=%d fslot=%d\n",
                 eth.ifidx,
                 unsigned(lcsubnet6.dpfx),
                 unsigned(lcsubnet6.mpfx[0]),
                 unsigned(lcsubnet6.mpfx[1]),
                 unsigned(lcsubnet6.mpfx[2]),
                 int(brain != nullptr),
                 int(brain && streamIsActive(brain)),
                 (brain ? brain->fd : -1),
                 (brain ? brain->fslot : -1));
      return false;
    }

    String hostIngressPath = {};
    String hostEgressPath = {};
    String hostRouterFailure = {};
    bool hostRouterBPFEnabled = resolveOptionalHostRouterBPFPaths(hostIngressPath, hostEgressPath, &hostRouterFailure);
    if (hostRouterFailure.size() > 0)
    {
      if (failureReport)
      {
        failureReport->assign(hostRouterFailure);
      }

      basics_log("ensureHostNetworkingReady failed reason=%s ifidx=%d\n",
                 hostRouterFailure.c_str(),
                 eth.ifidx);
      return false;
    }

    if (setupNetworking(failureReport) == false)
    {
      // setupNetworking failed closed. Programs loaded by an earlier call may
      // still be present, so their presence below does not prove readiness.
      if (failureReport && failureReport->size() == 0)
      {
        failureReport->assign("host networking setup failed"_ctv);
      }
      basics_log("ensureHostNetworkingReady failed reason=setup ifidx=%d\n", eth.ifidx);
      return false;
    }

    if (hostRouterBPFEnabled == false)
    {
      return true;
    }

    if (tcx_ingress_program == nullptr || tcx_egress_program == nullptr)
    {
      if (failureReport && failureReport->size() == 0)
      {
        failureReport->snprintf<"host networking programs unavailable ingress={} egress={}"_ctv>(
            String(tcx_ingress_program ? "ready" : "missing"),
            String(tcx_egress_program ? "ready" : "missing"));
      }

      basics_log("ensureHostNetworkingReady failed ingress=%d egress=%d ifidx=%d\n",
                 int(tcx_ingress_program != nullptr), int(tcx_egress_program != nullptr), eth.ifidx);
      return false;
    }

    return ensurePrivateOverlayHostRoutingReady(failureReport) && ensureAdditionalIngressReady(failureReport) &&
           retainHostTCXForUnexpectedRestart(failureReport);
  }

public:

  void planStorageMount(const String& path) override
  {
    plannedStorageMounts.insert(path);
  }

  bool storageChecksRunning(void) const { return !storageChecks.empty(); }

  // Guardian shutdown does not rely on C++ destruction. Release the exact
  // runtime-owned restart pins, then the optional ingress, while this Neuron
  // still owns the corresponding attachment identities. Unexpected death and
  // bundle exec deliberately do not call this path.
  void detachAdditionalIngressForShutdown(void)
  {
    releaseExactHostTCXForGracefulShutdown(retainedPrivateOverlayHostTCX,
                                           retainedPrivateOverlayHostTCXPresent, "private-overlay");
    releaseExactHostTCXForGracefulShutdown(retainedPrimaryHostTCX,
                                           retainedPrimaryHostTCXPresent, "primary");
    if (switchboard) switchboard->detachAdditionalIngress();
    additionalIngressEth.reset();
  }

  static bool claimInheritedWorkerBundleExecCarrier()
  {
    claimInheritedContainerControls();
    return ProdigyWorkerBundleExecCarrier::takeInherited(pendingInheritedWorkerExecCarrier);
  }

  // Before any child exists that could inherit the sockets. Without a readable
  // carrier no connection can be told from another, so all are closed: the
  // containers see that and take a new one, as from an older predecessor.
  static void claimInheritedContainerControls()
  {
    if (!ProdigyContainerControlExecCarrier::selected()) return;
    String encoded;
    uint64_t startTime = 0;
    ProdigyContainerControlHandover handover;
    if (ProdigyContainerControlExecCarrier::takeInherited(encoded) && processStartTime(::getpid(), startTime) &&
        prodigyDecodeContainerControlHandover(encoded, ::getpid(), startTime, handover))
    {
      bool cloaked = true;
      for (const auto& record : handover.records)
        if (record.fd >= 0 && ::fcntl(record.fd, F_SETFD, FD_CLOEXEC) != 0) cloaked = false;
      if (cloaked)
      {
        for (auto& record : handover.records)
          inheritedContainerControls.insert_or_assign(record.containerUUID, std::move(record));
        return;
      }
    }
    std::fprintf(stderr, "neuron could not read the container control connections of its predecessor; reconnecting\n");
    closeInheritedSockets();
  }

  // The predecessor's exec closed every descriptor but the ones it passed on.
  static void closeInheritedSockets()
  {
    DIR *descriptors = ::opendir("/proc/self/fd");
    if (descriptors == nullptr) return;
    Vector<int> sockets;
    while (const struct dirent *entry = ::readdir(descriptors))
    {
      int fd = -1;
      const char *end = entry->d_name + std::strlen(entry->d_name);
      const auto parsed = std::from_chars(entry->d_name, end, fd);
      struct stat info = {};
      if (parsed.ec == std::errc{} && parsed.ptr == end && fd >= 3 && ::fstat(fd, &info) == 0 && S_ISSOCK(info.st_mode))
        sockets.push_back(fd);
    }
    ::closedir(descriptors);
    for (const int fd : sockets) ::close(fd);
  }

  bool verifyInheritedWorkerBundleExecCarrier()
  {
    String encoded = std::exchange(pendingInheritedWorkerExecCarrier, String{});
    if (encoded.empty()) return true;

    WorkerExecSnapshot snapshot;
    String currentBootID, executable, installRoot, actualExecutableSHA256, actualBundleSHA256;
    ProcessPeerIdentity worker;
    if (!BitseryEngine::deserializeSafe(encoded, snapshot) ||
        (snapshot.protocolVersion != WorkerExecSnapshot::legacyVersion &&
         snapshot.protocolVersion != WorkerExecSnapshot::version) ||
        !prodigyWorkerBundleTransitionBindingValid(snapshot.binding) ||
        !controlTransportCredentials.enabled ||
        snapshot.binding.clusterUUID != controlTransportCredentials.self.clusterUUID ||
        !snapshot.workerUUID || snapshot.workerUUID != controlTransportCredentials.self.nodeUUID ||
        (persistedOwnerClusterUUID() && persistedOwnerClusterUUID() != snapshot.binding.clusterUUID) ||
        snapshot.pid != ::getpid() ||
        !ProcessPeerIdentity::captureFromProc(snapshot.pid, worker) ||
        worker.startTime != snapshot.startTime ||
        !ProdigyWorkerBundleExecCarrier::readKernelBootID(currentBootID) || snapshot.bootID != currentBootID ||
        !workerExecSnapshotRowsValid(snapshot) ||
        !prodigyResolveCurrentExecutablePath(executable) ||
        !prodigyResolveInstallRootForExecutable(executable, installRoot) ||
        !prodigyResolveInstalledBundleDigestForExecutable(executable, actualBundleSHA256) ||
        !prodigyComputeFileSHA256Hex("/proc/self/exe"_ctv, actualExecutableSHA256)) return false;

    const bool target = actualBundleSHA256 == snapshot.binding.targetBundleSHA256 &&
        actualExecutableSHA256 == snapshot.targetExecutableSHA256;
    const bool source = actualBundleSHA256 == snapshot.binding.sourceBundleSHA256 &&
        actualExecutableSHA256 == snapshot.sourceExecutableSHA256;
    if (!target && !source) return false;
    if (snapshot.protocolVersion == WorkerExecSnapshot::version)
    {
      if (!prodigyPreparedBundleInstallPredecessorRecordValid(installRoot,
              snapshot.predecessorStageRoot, snapshot.predecessorDevice, snapshot.predecessorInode)) return false;
      if (target)
      {
        if (!prodigyPreparedBundleInstallPredecessorCurrent(installRoot,
                snapshot.predecessorStageRoot, snapshot.predecessorDevice, snapshot.predecessorInode)) return false;
      }
      else
      {
        struct stat sourceRoot = {};
        if (::lstat(installRoot.c_str(), &sourceRoot) != 0 || !S_ISDIR(sourceRoot.st_mode) ||
            uint64_t(sourceRoot.st_dev) != snapshot.predecessorDevice ||
            uint64_t(sourceRoot.st_ino) != snapshot.predecessorInode) return false;
      }
    }
    inheritedWorkerExecResumedSource = source;

    // The existing registration owner can reuse the verified archive readback.
    installedBundleDigest = std::move(actualBundleSHA256);
    installedBundleDigestReady = true;
    inheritedWorkerExecSnapshot = std::move(snapshot);
    return true;
  }

  const ProdigyWorkerBundleTransitionBinding *inheritedWorkerBundleResetBinding() const
  {
    // Both images can prove which live endpoint rows they inherited. The
    // verified installed archive tells Brain whether this is a rollback.
    return inheritedWorkerExecSnapshot ? &inheritedWorkerExecSnapshot->binding : nullptr;
  }

  const ProdigyWorkerBundleTransitionBinding *inheritedBrainMachineCarrier() const override
  {
    return isBrain ? inheritedWorkerBundleResetBinding() : nullptr;
  }

  const ProdigyWorkerBundleTransitionBinding *inheritedWorkerBundleTransitionBinding() const
  {
    return inheritedWorkerExecResumedSource ? nullptr : inheritedWorkerBundleResetBinding();
  }

  static Vector<uint128_t> inheritedEndpointUUIDs(const WorkerExecSnapshot& snapshot)
  {
    Vector<uint128_t> owners;
    for (const auto& proof : snapshot.endpoints)
      if (owners.empty() || owners.back() != proof.endpoint.containerUUID)
        owners.push_back(proof.endpoint.containerUUID);
    return owners;
  }

  bool inheritedEndpointProcessStillMatches(uint128_t containerUUID, const WorkerExecSnapshot *snapshot = nullptr) const
  {
    if (!snapshot && inheritedWorkerExecSnapshot) snapshot = &*inheritedWorkerExecSnapshot;
    if (!snapshot) return false;
    const auto found = containers.find(containerUUID);
    if (found == containers.end() || !found->second || found->second->pendingDestroy) return false;
    const auto& container = *found->second;
    const auto currentPIDOwner = containerByPid.find(container.pid);
    if (currentPIDOwner == containerByPid.end() || currentPIDOwner->second != &container) return false;

    ProcessPeerIdentity identity;
    uint64_t cgroupDevice = 0, cgroupInode = 0;
    if (!readWorkerExecEndpointProcess(container, identity, cgroupDevice, cgroupInode)) return false;
    bool matched = false;
    for (const auto& proof : snapshot->endpoints)
    {
      const auto& row = proof.endpoint;
      if (row.containerUUID != containerUUID) continue;
      if (row.containerID != generateLocalContainerID(container.plan.fragment) ||
          row.datacenterFragment != lcsubnet6.dpfx ||
          proof.deploymentID != container.plan.config.deploymentID() ||
          proof.containerArtifactSHA256 != container.plan.config.containerBlobSHA256 ||
          proof.process != identity || proof.cgroupDevice != cgroupDevice ||
          proof.cgroupInode != cgroupInode) return false;
      matched = true;
    }
    return matched;
  }

  SwitchboardWormholeOperationStatus openWorkerWormholes(
      Switchboard& board, uint32_t containerID, const SwitchboardWormholeDesiredState& desired,
      Container *container)
  {
    // Reopening a drain must keep the inherited endpoint proof and exclude
    // new flows from the first publication.
    auto publish = [&](const SwitchboardLocalWormholeOwner& owner,
                       const Vector<Switchboard::RetainedWormholeEndpoint> *retained = nullptr) {
      return desired.retirement == SwitchboardWormholeRetirement::drain
          ? board.openRetiringWormholes(containerID, desired, owner, retained)
          : board.openWormholes(containerID, desired, owner, retained);
    };
    Vector<Switchboard::RetainedWormholeEndpoint> rows;
    if (inheritedWorkerExecSnapshot)
      for (const auto& proof : inheritedWorkerExecSnapshot->endpoints)
        if (proof.endpoint.containerID == containerID) rows.push_back(proof.endpoint);

    if (!rows.empty())
    {
      if (!container || container->plan.uuid != rows.front().containerUUID ||
          !inheritedEndpointProcessStillMatches(container->plan.uuid))
        return SwitchboardWormholeOperationStatus::rejected;

      const auto status = publish(localSwitchboardWormholeOwner(container, true),
          inheritedWorkerExecEndpointsTaken.contains(container->plan.uuid) ? nullptr : &rows);
      if (status == SwitchboardWormholeOperationStatus::applied)
        inheritedWorkerExecEndpointsTaken.insert(container->plan.uuid);
      return status;
    }

    if (inheritedWorkerExecSnapshot && !inheritedWorkerReplicatedOwnersTaken.contains(containerID))
      for (const auto& row : inheritedWorkerExecSnapshot->replicatedEndpoints)
        if (row.containerID == containerID) rows.push_back(row);
    if (!rows.empty())
    {
      if (container || !workerBundleResetCarrierCurrent(inheritedWorkerExecSnapshot->binding))
        return SwitchboardWormholeOperationStatus::rejected;
      const auto status = publish({}, &rows);
      if (status == SwitchboardWormholeOperationStatus::applied)
        inheritedWorkerReplicatedOwnersTaken.insert(containerID);
      return status;
    }
    return publish(localSwitchboardWormholeOwner(container, true));
  }

  void retireInheritedWorkerBundleTransitionBinding()
  {
    inheritedWorkerExecSnapshot.reset();
    inheritedWorkerExecEndpointsTaken.clear();
    inheritedWorkerReplicatedOwnersTaken.clear();
  }

  // The Brain's terminal close of a replica on another machine also ends its
  // place in the sealed set. Kept there, a row nobody will re-open would hold
  // every later route and the carrier's retirement.
  void releaseInheritedReplicatedOwner(uint32_t containerID)
  {
    if (!inheritedWorkerExecSnapshot) return;
    auto& rows = inheritedWorkerExecSnapshot->replicatedEndpoints;
    const auto kept = std::remove_if(rows.begin(), rows.end(),
        [containerID](const auto& row) { return row.containerID == containerID; });
    if (kept == rows.end()) return;
    rows.erase(kept, rows.end());
    inheritedWorkerReplicatedOwnersTaken.erase(containerID);
    if (switchboard) switchboard->releaseRetainedWorkerWormholeOwner(containerID);
  }

  // A process that ended before the Brain re-opened its endpoints ends their
  // place in the sealed set too, for the same reason.
  void retireInheritedEndpointProcess(uint128_t containerUUID)
  {
    uint32_t containerID = 0;
    if (inheritedWorkerExecSnapshot)
    {
      auto& endpoints = inheritedWorkerExecSnapshot->endpoints;
      endpoints.erase(std::remove_if(endpoints.begin(), endpoints.end(), [&](const auto& proof) {
        if (proof.endpoint.containerUUID != containerUUID) return false;
        containerID = proof.endpoint.containerID;
        return true;
      }), endpoints.end());
    }
    inheritedWorkerExecEndpointsTaken.erase(containerUUID);
    if (containerID && switchboard) switchboard->releaseRetainedWorkerWormholeOwner(containerID);
  }

  const String *readyInstalledBundleDigest(void) const override
  {
    return installedBundleDigestReady ? &installedBundleDigest : nullptr;
  }

  bool observeContainerStorageEnforcement(uint32_t& declared, uint32_t& unenforceable) const override
  {
    declared = 0;
    unenforceable = 0;
    if (!ContainerManager::containerQuotaFilesystem) return false;
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container == nullptr) continue;
      ++declared;
      // A retained legacy process stays supervised, but cannot be certified.
      if (!container->artifactQuotaVerified || (container->plan.config.storageMB && !container->storageUsesLoopFilesystem))
        ++unenforceable;
    }
    return true;
  }

  bool isBrain;
  TCPSocket brainListener;
  NeuronBrainControlStream *brain = nullptr;
  ProdigyTransportCredentialBootstrap controlTransportCredentials;

  virtual uint128_t persistedOwnerClusterUUID() const { return 0; }

  bool statefulPreparationClusterMatches(uint128_t clusterUUID) const
  {
    const auto owner = persistedOwnerClusterUUID();
    if (controlTransportCredentials.enabled)
      return controlTransportCredentials.self.clusterUUID == clusterUUID &&
          (owner == 0 || owner == clusterUUID);
    // Legacy mutual TLS authenticates the Brain but has no credential
    // bootstrap projection. Bind this read-only query to the boot owner.
    return brain && brain->tlsPeerVerified && owner != 0 && owner == clusterUUID;
  }
  ProdigyTransportCredentialLifecycleProjection controlTransportCredentialLifecycleProjection;
  bool tryStagedTransportCredentialOnNextAccept = false;
  bool transportPeerProjectionPersistencePending = false;
  struct DrainedReplacementReceipt {
    uint128_t containerUUID = 0;
    uint64_t deploymentID = 0;
    uint32_t containerID = 0;
    uint64_t successorID = 0;
  };
  // A completed graceful replacement can outlive the container/control socket
  // that proved it.  Retain only the bounded exact terminal identity so an
  // authenticated Brain retry can obtain the same positive receipt.
  Vector<DrainedReplacementReceipt> drainedReplacementReceipts = {};

  bool statefulStoreProofControlCurrent(NeuronBrainControlStream *stream, bool localSourceCut) const
  {
    // A proof stays on the authenticated Neuron control path. Only a
    // same-cluster source cut exists; any other proof fails closed.
    return localSourceCut && controlPeerCurrentlyAuthorized(stream->tlsPeerUUID) &&
        transportPeerProjectionControlCurrent(stream, stream->ioGeneration, stream->tlsPeerUUID);
  }

  // Brain tells one local stateful member that another member of its
  // application is permanently retired. Neuron delivers a notice once per
  // container incarnation and stream, and only after the member's startup
  // pairings reached it, so a replacement's pairing always precedes the
  // notice. A dropped notice is not acknowledged; Brain resends it. Returns
  // nullptr once the notice was delivered or its recorded acknowledgement
  // re-sent, otherwise the reason it was held.
  const char *relayStatefulMemberRetirement(Container *container, const ProdigyStatefulMemberRetirementControl& control,
                                            const String& payload)
  {
    const ProdigyStatefulMemberRetirementNotice& notice = control.notice;
    if (!container->plan.isStateful || container->plan.config.applicationID != control.applicationID ||
        container->plan.uuid == notice.containerUUID) return "not-a-recipient";
    if (container->pendingDestroy || container->pid <= 0 || !streamIsActive(container) ||
        !container->plan.runtimeReady || hasPendingStartupPairings(container->plan.uuid)) return "recipient-not-ready";
    if (container->statefulRetirementIncarnationPid != container->pid)
    {
      container->statefulRetirementIncarnationPid = container->pid;
      container->statefulRetirementNotices.clear();
    }
    auto seen = container->statefulRetirementNotices.find(notice.sequence);
    if (seen != container->statefulRetirementNotices.end())
    {
      if (seen->second.retiredContainerUUID != notice.containerUUID) return "sequence-conflict";
      if (seen->second.acknowledged)
      {
        ProdigyStatefulMemberRetirementAck ack = {};
        ack.sequence = notice.sequence;
        ack.containerUUID = notice.containerUUID;
        return forwardStatefulMemberRetirementAck(container, ack) ? nullptr : "no-active-brain";
      }
      if (seen->second.streamGeneration == container->ioGeneration) return "awaiting-acknowledgement";
    }
    if (!ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::statefulMemberRetired, payload))
      return "frame-failed";
    container->statefulRetirementNotices.insert_or_assign(notice.sequence,
        Container::StatefulRetirementNotice{notice.containerUUID, container->ioGeneration, false});
    Ring::queueSend(container);
    return nullptr;
  }

  bool forwardStatefulMemberRetirementAck(Container *container, const ProdigyStatefulMemberRetirementAck& ack)
  {
    String payload;
    if (!brain || !ProdigyWire::serializeStatefulMemberRetirementAckPayload(payload, ack)) return false;
    Message::construct(brain->wBuffer, NeuronTopic::statefulMemberRetired, container->plan.uuid, payload);
    if (!streamIsActive(brain)) return false;
    Ring::queueSend(brain);
    return true;
  }

  // A member acknowledges a notice this incarnation received. Anything else
  // is ignored: Brain only ever learns of notices Neuron delivered.
  const char *relayStatefulMemberRetirementAck(Container *container, const ProdigyStatefulMemberRetirementAck& ack)
  {
    if (container->statefulRetirementIncarnationPid != container->pid) return "unknown-incarnation";
    auto seen = container->statefulRetirementNotices.find(ack.sequence);
    if (seen == container->statefulRetirementNotices.end() ||
        seen->second.retiredContainerUUID != ack.containerUUID) return "unknown-notice";
    seen->second.acknowledged = true;
    return forwardStatefulMemberRetirementAck(container, ack) ? nullptr : "no-active-brain";
  }

  // A quarantined local member reports that it needs a reseed. Neuron relays
  // the report only over the current AEGIS-authenticated master stream and
  // stamps its own enrolled cluster. Returns nullptr once the report is queued
  // to the master, otherwise the reason it was dropped. Every drop is logged:
  // Mothership only ever sees the master's "no authenticated quarantine".
  const char *relayStatefulStoreReseed(Container *container, const String& encoded, bool framed)
  {
    ProdigyStatefulStoreReseed report;
    NeuronBrainControlStream *stream = brain;
    const char *reason = nullptr;
    if (!container) reason = "no-container";
    else if (!framed || !BitseryEngine::deserializeSafe(encoded, report) ||
             !prodigyStatefulStoreReseedValid(report, true)) reason = "invalid-report";
    else if (report.targetContainerUUID != container->plan.uuid) reason = "report-names-another-container";
    else if (report.targetDeploymentID != container->plan.config.deploymentID())
      reason = (container->inPlaceReplacedDeploymentID != 0 &&
                report.targetDeploymentID == container->inPlaceReplacedDeploymentID)
                   ? "stale-predecessor-identity-after-in-place-swap"
                   : "report-deployment-does-not-match-container";
    else if (report.applicationID != container->plan.config.applicationID ||
             report.shardGroup != container->plan.shardGroup || report.nShardGroups != container->plan.nShardGroups)
      reason = "report-shard-does-not-match-container";
    else if (!stream) reason = "no-master-stream";
    // The relay is authenticated only by the AEGIS transport credential. A
    // cluster on any other internal transport has none and must fail closed.
    else if (!controlTransportCredentials.enabled) reason = "control-transport-not-aegis";
    else if (!controlPeerCurrentlyAuthorized(stream->tlsPeerUUID)) reason = "master-peer-not-authorized";
    else if (!transportPeerProjectionControlCurrent(stream, stream->ioGeneration, stream->tlsPeerUUID))
      reason = "master-stream-not-authenticated";
    else
    {
      report.targetClusterUUID = controlTransportCredentials.self.clusterUUID;
      String forwarded;
      if (!prodigyStatefulStoreReseedValid(report) || !BitseryEngine::serialize(forwarded, report))
        reason = "no-enrolled-cluster";
      else
      {
        Message::construct(stream->wBuffer, NeuronTopic::statefulStoreReseed, forwarded);
        if (streamIsActive(stream)) Ring::queueSend(stream);
      }
    }
    String uuidText;
    uuidText.assignItoh(container ? container->plan.uuid : uint128_t(0));
    // basics_log compiled out of release builds; keep this rare boundary in
    // the production log.
    if (reason)
      std::fprintf(stderr, "neuron statefulStoreReseed dropped container=%s deploymentID=%llu shardGroup=%u/%u reason=%s "
                 "brainStream=%d aegis=%d credentials=%d\n",
                 uuidText.c_str(), (unsigned long long)report.targetDeploymentID,
                 unsigned(report.shardGroup), unsigned(report.nShardGroups), reason,
                 int(stream != nullptr), int(stream != nullptr && stream->transportAEGISEnabled()),
                 int(controlTransportCredentials.enabled));
    else
      std::fprintf(stderr, "neuron statefulStoreReseed relayed container=%s deploymentID=%llu shardGroup=%u/%u generation=%llu\n",
                 uuidText.c_str(), (unsigned long long)report.targetDeploymentID,
                 unsigned(report.shardGroup), unsigned(report.nShardGroups),
                 (unsigned long long)stream->ioGeneration);
    std::fflush(stderr);
    return reason;
  }

  bool controlPeerAuthorizedByBootstrap(uint128_t peerUUID, const ProdigyTransportCredentialBootstrap& bootstrap) const
  {
    const bool hasBrain = brain != nullptr;
    const bool tlsPeerMatchesStream = hasBrain && brain->tlsPeerUUID == peerUUID;
    const bool enrollmentAuthorized = tlsPeerMatchesStream &&
        bootstrap.currentlyAuthorizes(peerUUID, ProdigyTransportCredentialNodeRole::brain);
    if (!enrollmentAuthorized)
    {
      PRODIGY_DEBUG_LOG(
          "neuron brain credential-authorize reject reason=stream-or-enrollment hasBrain=%d peerMatchesStream=%d bootstrapEnabled=%d selfValid=%d enrollmentAuthorized=%d peerCount=%u\n",
          int(hasBrain), int(tlsPeerMatchesStream), int(bootstrap.enabled), int(bootstrap.self.valid()),
          int(enrollmentAuthorized), unsigned(bootstrap.authorizedPeers.size()));
      PRODIGY_DEBUG_FLUSH();
      return false;
    }
    const String *localBytes = nullptr, *peerBytes = nullptr;
    ProdigyTransportCredentialPrelude local, peer;
    const auto& self = bootstrap.self;
    const bool authenticatedPreludes = brain->authenticatedTransportAEGISPreludes(localBytes, peerBytes);
    const bool localParsed = authenticatedPreludes && localBytes != nullptr &&
        prodigyParseTransportCredentialPrelude(*localBytes, local);
    const bool localMatchesSelf = localParsed && local.operationUUID == self.operationUUID &&
        local.nodeUUID == self.nodeUUID && local.role == self.role &&
        local.authorityEpoch == self.authorityEpoch && local.keyEpoch == self.keyEpoch &&
        local.authorityGeneration == self.authorityGeneration;
    const bool peerParsed = authenticatedPreludes && peerBytes != nullptr &&
        prodigyParseTransportCredentialPrelude(*peerBytes, peer);
    const bool preludePeerMatchesStream = peerParsed && peer.nodeUUID == peerUUID &&
        peer.role == ProdigyTransportCredentialNodeRole::brain;
    const uint32_t peerEnrollmentMatches = localMatchesSelf && preludePeerMatchesStream ? uint32_t(std::count_if(bootstrap.authorizedPeers.begin(),
        bootstrap.authorizedPeers.end(), [&](const auto& entry) {
          return prodigyTransportCredentialPreludeMatches(peer, entry);
        })) : 0;
    const bool authorized = localMatchesSelf && preludePeerMatchesStream && peerEnrollmentMatches == 1;
    if (!authorized)
    {
      PRODIGY_DEBUG_LOG(
          "neuron brain credential-authorize reject reason=prelude authenticated=%d localBytes=%d peerBytes=%d localParsed=%d localMatchesSelf=%d peerParsed=%d peerMatchesStream=%d peerEnrollmentMatches=%u selfRole=%u localRole=%u peerRole=%u selfAuthorityEpoch=%llu localAuthorityEpoch=%llu selfKeyEpoch=%llu localKeyEpoch=%llu selfAuthorityGeneration=%llu localAuthorityGeneration=%llu\n",
          int(authenticatedPreludes), int(localBytes != nullptr), int(peerBytes != nullptr), int(localParsed),
          int(localMatchesSelf), int(peerParsed), int(preludePeerMatchesStream), unsigned(peerEnrollmentMatches),
          unsigned(self.role), unsigned(local.role), unsigned(peer.role),
          (unsigned long long)self.authorityEpoch, (unsigned long long)local.authorityEpoch,
          (unsigned long long)self.keyEpoch, (unsigned long long)local.keyEpoch,
          (unsigned long long)self.authorityGeneration, (unsigned long long)local.authorityGeneration);
      PRODIGY_DEBUG_FLUSH();
    }
    return authorized;
  }

  bool controlPeerCurrentlyAuthorized(uint128_t peerUUID) const
  {
    return controlPeerAuthorizedByBootstrap(peerUUID, controlTransportCredentials);
  }

  bool transportLifecycleControlAuthorized(uint128_t peerUUID) const
  {
    return controlPeerCurrentlyAuthorized(peerUUID) ||
        (brain && brain->transportLifecycleCandidate &&
         controlTransportCredentialLifecycleProjection.protocolVersion == 1 &&
         (controlTransportCredentialLifecycleProjection.operation.lifecycleKind == ProdigyTransportCredentialLifecycleKind::rotate ||
          controlTransportCredentialLifecycleProjection.operation.predecessor.role == ProdigyTransportCredentialNodeRole::brain) &&
         uint8_t(controlTransportCredentialLifecycleProjection.operation.lifecyclePhase) < uint8_t(ProdigyTransportCredentialLifecyclePhase::active) &&
         controlPeerAuthorizedByBootstrap(peerUUID, controlTransportCredentialLifecycleProjection.target));
  }

  virtual bool persistTransportCredentialPeerProjection(
      const ProdigyTransportCredentialBootstrap&, std::function<void(bool)> completion)
  {
    (void)completion;
    return false;
  }

  bool transportPeerProjectionControlCurrent(NeuronBrainControlStream *stream, uint64_t generation,
                                             uint128_t peerUUID) const
  {
    return brain == stream && stream != nullptr && stream->ioGeneration == generation &&
        streamIsActive(stream) && stream->transportAEGISEnabled() && stream->isTransportNegotiated() &&
        stream->tlsPeerVerified && stream->tlsPeerUUID == peerUUID;
  }

  void receiveTransportCredentialPeerProjection(uint128_t nonce,
                                                const ProdigyTransportCredentialBootstrap& projection)
  {
    NeuronBrainControlStream *stream = brain;
    const uint64_t generation = stream ? stream->ioGeneration : 0;
    const uint128_t peerUUID = stream ? stream->tlsPeerUUID : 0;
    if (nonce == 0 || !controlTransportCredentials.enabled || !controlPeerCurrentlyAuthorized(peerUUID) ||
        !transportPeerProjectionControlCurrent(stream, generation, peerUUID)) return;
    ProdigyTransportCredentialBootstrap updated = {};
    if (!prodigyApplyTransportCredentialPeerProjection(controlTransportCredentials, projection, updated) ||
        std::none_of(projection.authorizedPeers.begin(), projection.authorizedPeers.end(), [&](const auto& peer) {
          return peer.nodeUUID == peerUUID && peer.role == ProdigyTransportCredentialNodeRole::brain;
        }))
    { queueCloseIfActive(stream); return; }
    auto reply = [this, stream, nonce, revision = projection.committedAuthorityGeneration](bool ready) {
      Message::construct(stream->wBuffer, NeuronTopic::transportCredentialPeersAck, nonce, revision, uint8_t(ready));
      Ring::queueSend(stream);
    };
    if (transportPeerProjectionPersistencePending) { reply(false); return; }
    transportPeerProjectionPersistencePending = true;
    const std::weak_ptr<uint8_t> lifetime = asyncOperationLifetime;
    const std::weak_ptr<uint8_t> connectionLifetime = stream->connectionLifetime;
    const bool admitted = persistTransportCredentialPeerProjection(projection,
        [this, lifetime, connectionLifetime, stream, generation, peerUUID, updated = std::move(updated), reply](bool durable) mutable {
          if (lifetime.expired()) return;
          transportPeerProjectionPersistencePending = false;
          if (connectionLifetime.expired() || !transportPeerProjectionControlCurrent(stream, generation, peerUUID) ||
              !controlPeerCurrentlyAuthorized(peerUUID)) return;
          if (!durable) { reply(false); return; }
          // The live receiver still owns this exact stream and credential
          // identity. Publish only after the sole local-record owner commits.
          controlTransportCredentials = std::move(updated);
          std::fprintf(stderr, "neuron transport peer projection durable uuid=%llu generation=%llu peers=%zu\n",
                     (unsigned long long)controlTransportCredentials.self.nodeUUID,
                     (unsigned long long)controlTransportCredentials.committedAuthorityGeneration,
                     size_t(controlTransportCredentials.authorizedPeers.size()));
          std::fflush(stderr);
          reply(true);
        });
    if (!admitted) { transportPeerProjectionPersistencePending = false; reply(false); }
  }

  virtual bool persistTransportCredentialLifecycleProjection(
      const ProdigyTransportCredentialLifecycleProjection&, std::function<void(bool)> completion)
  {
    (void)completion;
    return false;
  }

  bool prepareTransportCredentialLifecycleProjection(
      const ProdigyTransportCredentialLifecycleProjection& projection,
      ProdigyTransportCredentialBootstrap& updated, bool& revoked) const
  {
    ProdigyPersistentLocalBrainState local;
    local.uuid = controlTransportCredentials.self.nodeUUID;
    local.ownerClusterUUID = controlTransportCredentials.self.clusterUUID;
    local.transportCredentials = controlTransportCredentials;
    local.transportCredentialLifecycleProjection = controlTransportCredentialLifecycleProjection;
    return prodigyApplyLocalTransportCredentialLifecycleProjection(local, projection, updated, revoked);
  }

  void receiveTransportCredentialLifecycleProjection(uint128_t nonce,
      const ProdigyTransportCredentialLifecycleProjection& projection)
  {
    auto *stream = brain;
    const uint64_t generation = stream ? stream->ioGeneration : 0;
    const uint128_t peerUUID = stream ? stream->tlsPeerUUID : 0;
    if (nonce == 0 || !controlTransportCredentials.enabled ||
        !transportPeerProjectionControlCurrent(stream, generation, peerUUID) ||
        !transportLifecycleControlAuthorized(peerUUID)) return;
    ProdigyTransportCredentialBootstrap updated;
    bool revoked = false;
    if (!prepareTransportCredentialLifecycleProjection(projection, updated, revoked))
    { queueCloseIfActive(stream); return; }
    auto reply = [this, stream, nonce, revision = projection.committedAuthorityGeneration](bool accepted) {
      Message::construct(stream->wBuffer, NeuronTopic::transportCredentialLifecycleAck, nonce, revision, uint8_t(accepted));
      Ring::queueSend(stream);
    };
    if (transportPeerProjectionPersistencePending) { reply(false); return; }
    transportPeerProjectionPersistencePending = true;
    const std::weak_ptr<uint8_t> lifetime = asyncOperationLifetime;
    const std::weak_ptr<uint8_t> connectionLifetime = stream->connectionLifetime;
    const bool admitted = persistTransportCredentialLifecycleProjection(projection,
        [this, lifetime, connectionLifetime, stream, generation, peerUUID, projection, reply](bool durable) mutable {
          if (lifetime.expired()) return;
          transportPeerProjectionPersistencePending = false;
          if (connectionLifetime.expired() || !transportPeerProjectionControlCurrent(stream, generation, peerUUID) ||
              !transportLifecycleControlAuthorized(peerUUID)) return;
          ProdigyTransportCredentialBootstrap updated;
          bool revoked = false;
          if (!durable || !prepareTransportCredentialLifecycleProjection(projection, updated, revoked))
          { reply(false); return; }
          controlTransportCredentialLifecycleProjection = projection;
          if (revoked)
          {
            OPENSSL_cleanse(controlTransportCredentials.self.secret, sizeof(controlTransportCredentials.self.secret));
            controlTransportCredentials.committedAuthorityGeneration = projection.committedAuthorityGeneration;
          }
          else controlTransportCredentials = std::move(updated);
          const bool activated = uint8_t(projection.operation.lifecyclePhase) >= uint8_t(ProdigyTransportCredentialLifecyclePhase::active);
          if (activated)
          {
            // Flush this exact receipt before retiring its old session.
            stream->closeAfterTransportLifecycleAck = revoked || !controlPeerCurrentlyAuthorized(peerUUID);
            if (!stream->closeAfterTransportLifecycleAck) stream->transportLifecycleCandidate = false;
            tryStagedTransportCredentialOnNextAccept = false;
          }
          std::fprintf(stderr, "transport lifecycle local-durable node=%016llx%016llx operation=%016llx%016llx phase=%u generation=%llu revoked=%u\n",
              (unsigned long long)(uuid >> 64), (unsigned long long)uuid,
              (unsigned long long)(projection.operation.lifecycleOperationUUID >> 64),
              (unsigned long long)projection.operation.lifecycleOperationUUID,
              unsigned(projection.operation.lifecyclePhase), (unsigned long long)projection.committedAuthorityGeneration,
              unsigned(revoked));
          reply(true);
          // A candidate stream's first frames ask for no image.
          if (!stream->transportLifecycleCandidate && !stream->closeAfterTransportLifecycleAck) requestContainerDownloads();
        });
    if (!admitted) { transportPeerProjectionPersistencePending = false; reply(false); }
  }

  bytell_hash_set<NeuronBrainControlStream *> closingBrainControls;
  // Accepted control streams that have not yet authenticated their peer.
  // Only an authenticated stream may displace the current Brain stream; an
  // arbitrary TCP connection to the control port must not preempt it.
  Vector<NeuronBrainControlStream *> pendingBrainControls;
  constexpr static uint32_t pendingBrainControlLimit = 4;

  virtual bool brainControlRequiresAuthentication(void) const
  {
    return controlTransportCredentials.enabled || ProdigyTransportTLSRuntime::configured();
  }

  int32_t pendingBrainControlIndex(const void *socket) const
  {
    for (uint32_t index = 0; index < pendingBrainControls.size(); ++index)
      if ((const void *)pendingBrainControls[index] == socket) return int32_t(index);
    return -1;
  }

  void discardPendingBrainControl(NeuronBrainControlStream *stream, const char *reason)
  {
    const int32_t index = pendingBrainControlIndex(stream);
    if (index < 0) return;
    pendingBrainControls.erase(pendingBrainControls.begin() + index);
    basics_log("neuron discard unauthenticated brain control stream=%p reason=%s fd=%d fslot=%d\n",
               static_cast<void *>(stream), reason, stream->fd, stream->fslot);
    if (Ring::socketIsClosing(stream) || rawStreamIsActive(stream) || stream->pendingSend || stream->pendingRecv)
    {
      queueCloseIfActive(stream);
      closingBrainControls.insert(stream);
      return;
    }
    destroyRetiredBrainControlStream(stream);
  }

  // An unproven stream must authenticate within this deadline.
  uint64_t brainControlHandshakeDeadlineMs = 10'000;
  uint64_t nextPendingBrainControlID = 0;

  // The current stream is still within its handshake: an arrival must not
  // displace it, only a stream that has proven its own peer.
  bool brainControlHandshaking(void) const
  {
    return brain != nullptr && brain->tlsPeerVerified == false && brain->acceptedAtMs > 0 &&
           Time::now<TimeResolution::ms>() - brain->acceptedAtMs < int64_t(brainControlHandshakeDeadlineMs);
  }

  // Addresses from which a Brain has authenticated to this Neuron process.
  // Nothing configures them on a Neuron: they are learned, so they are empty
  // after a Neuron start until the first Brain stream authenticates, and a
  // Brain machine that never controlled this Neuron process is not in them.
  // Bounded; the oldest is forgotten first.
  Vector<std::array<uint8_t, 16>> authenticatedBrainSources;
  constexpr static uint32_t authenticatedBrainSourceLimit = 16;

  void noteAuthenticatedBrainSource(const NeuronBrainControlStream *stream)
  {
    if (stream == nullptr || stream->sourceKnown == false || stream->tlsPeerVerified == false) return;
    std::array<uint8_t, 16> address = {};
    memcpy(address.data(), stream->sourceAddress, address.size());
    for (const auto& known : authenticatedBrainSources) if (known == address) return;
    if (authenticatedBrainSources.size() >= authenticatedBrainSourceLimit)
      authenticatedBrainSources.erase(authenticatedBrainSources.begin());
    authenticatedBrainSources.push_back(address);
  }

  bool fromKnownBrainSource(const NeuronBrainControlStream *stream) const
  {
    if (stream == nullptr || stream->sourceKnown == false) return false;
    for (const auto& known : authenticatedBrainSources)
      if (memcmp(known.data(), stream->sourceAddress, known.size()) == 0) return true;
    return false;
  }

  static bool sameBrainControlSource(const NeuronBrainControlStream *a, const NeuronBrainControlStream *b)
  {
    return a->sourceKnown && b->sourceKnown && memcmp(a->sourceAddress, b->sourceAddress, sizeof(a->sourceAddress)) == 0;
  }

  // Holds an accepted stream until it authenticates, for at most the
  // handshake deadline. At most one stream per source address is held: a
  // newer one from the same address replaces the older. At the bound, a
  // held stream from an address no Brain has authenticated from yields
  // first, the least progressed and then the oldest; a stream from a known
  // Brain address is never displaced by one from an unknown address, which
  // is refused instead (returns false; the caller discards it once its
  // socket is set up). Until a Brain has authenticated to this Neuron
  // process every address is unknown, and the rule is least progress, then
  // oldest.
  bool admitPendingBrainControl(NeuronBrainControlStream *stream)
  {
    for (NeuronBrainControlStream *held : pendingBrainControls)
    {
      if (sameBrainControlSource(held, stream))
      {
        discardPendingBrainControl(held, "pending-replaced-same-source");
        break;
      }
    }
    if (pendingBrainControls.size() >= pendingBrainControlLimit)
    {
      // The list is in admission order, so the first of the least
      // progressed is the oldest of them.
      auto leastProgressed = [&](bool knownSource) -> NeuronBrainControlStream * {
        NeuronBrainControlStream *yielding = nullptr;
        for (NeuronBrainControlStream *held : pendingBrainControls)
          if (fromKnownBrainSource(held) == knownSource &&
              (yielding == nullptr || held->serverHandshakeStage() < yielding->serverHandshakeStage()))
            yielding = held;
        return yielding;
      };
      NeuronBrainControlStream *yielding = leastProgressed(false);
      if (yielding == nullptr && fromKnownBrainSource(stream)) yielding = leastProgressed(true);
      if (yielding == nullptr)
      {
        stream->pendingControlID = ++nextPendingBrainControlID;
        pendingBrainControls.push_back(stream);
        return false;
      }
      discardPendingBrainControl(yielding, "pending-limit");
    }
    stream->pendingControlID = ++nextPendingBrainControlID;
    pendingBrainControls.push_back(stream);
    TimeoutPacket *deadline = new TimeoutPacket();
    deadline->identifier = stream->pendingControlID;
    deadline->flags = uint64_t(NeuronTimeoutFlags::brainControlHandshakeDeadline);
    deadline->originator = this;
    deadline->setTimeoutMs(brainControlHandshakeDeadlineMs);
    Ring::queueTimeout(deadline);
    return true;
  }

  // The handshake deadline of a held stream: one still unproven is closed.
  void expirePendingBrainControl(uint64_t pendingControlID)
  {
    for (NeuronBrainControlStream *held : pendingBrainControls)
    {
      if (held->pendingControlID != pendingControlID) continue;
      if (promotePendingBrainControlIfAuthenticated(held) == false)
        discardPendingBrainControl(held, "handshake-deadline");
      return;
    }
  }

  // Makes an authenticated pending stream the Brain stream, retiring the one
  // it displaces. Returns false while the stream is still unproven.
  bool promotePendingBrainControlIfAuthenticated(NeuronBrainControlStream *stream)
  {
    const int32_t index = pendingBrainControlIndex(stream);
    if (index < 0 || stream->tlsPeerVerified == false || Ring::socketIsClosing(stream)) return false;
    pendingBrainControls.erase(pendingBrainControls.begin() + index);
    if (brain != nullptr)
    {
      // A promoted master must be able to displace a stale live stream left
      // behind by the old master during handoff/failover.
      retireBrainControlStream(brain, streamIsActive(brain) ? "accept-preempt-active" : "accept-replace");
    }
    brain = stream;
    noteAuthenticatedBrainSource(stream);
    basics_log("neuron brain control authenticated stream=%p fd=%d fslot=%d\n",
               static_cast<void *>(brain), brain->fd, brain->fslot);
    queueInstalledBundleDigestAttestation(brain);
    if (!brain->transportLifecycleCandidate)
      (void)queueMachineHardwareProfileToBrainIfReady("brain-control-authenticated");
    return true;
  }
  OSUpdateProcess osUpdateProcess;
  // Where an update command logs and holds its lock. A unit uses its own.
  const char *osUpdateDirectory = "/var/log/prodigy";

  ~Neuron()
  {
    stopStorageTelemetry.store(true, std::memory_order_relaxed);
    resetDeferredHardwareInventoryRetry();
    abandonNeuronWake(&Neuron::internetBenchmarkWake);
    abandonNeuronWake(&Neuron::diskWearWake);
    abandonNeuronWake(&Neuron::storageCheckWake);
    asyncOperationLifetime.reset();
    bgpConfigurationRefresh.reset();
    // Cancel HostTask awaiters before their retained containers or this Ring
    // owner can be destroyed. Late Netlink/command callbacks then observe a
    // detached operation instead of this Neuron.
    pendingStateUploadRestores.clear();
    storageTelemetryIO.reset();
    artifactIO.reset();
    if (wormholeFlowGC)
    {
      WormholeFlowGC *gc = wormholeFlowGC;
      wormholeFlowGC = nullptr;
      gc->stop();
    }
    if (gatewayMACRefresh)
    {
      GatewayMACRefresh *refresh = gatewayMACRefresh;
      gatewayMACRefresh = nullptr;
      refresh->stop();
    }
    if (fleetRoutingRefresh)
    {
      FleetRoutingRefresh *refresh = fleetRoutingRefresh;
      fleetRoutingRefresh = nullptr;
      refresh->stop();
    }
    detachAdditionalIngressForShutdown();
  }

  static int64_t registrationBootTimeMs(void)
  {
    return Time::now<TimeResolution::ms>();
  }

  // Which Prodigy this is: systemd's INVOCATION_ID for the unit's current
  // start, or pid:<pid>:<start time in clock ticks> outside systemd.
  static String currentProcessInstance(void)
  {
    String instance = {};
    if (const char *invocation = std::getenv("INVOCATION_ID"); invocation != nullptr)
    {
      instance.assign(invocation);
      if (prodigyProcessInstanceValid(instance)) return instance;
    }
    uint64_t startTime = 0;
    String stat = {};
    Filesystem::openReadAtClose(-1, "/proc/self/stat"_ctv, stat);
    std::string_view view(reinterpret_cast<const char *>(stat.data()), stat.size());
    // starttime is field 22; fields 3 onward follow the ") " that closes the
    // command name, so it is the 20th token after it.
    if (size_t close = view.rfind(')'); close != std::string_view::npos)
    {
      view.remove_prefix(close + 1);
      uint32_t token = 0;
      size_t at = 0;
      while (at < view.size())
      {
        while (at < view.size() && view[at] == ' ') at += 1;
        const size_t begin = at;
        while (at < view.size() && view[at] != ' ' && view[at] != '\n') at += 1;
        if (at == begin) break;
        if (++token == 20)
        {
          for (size_t index = begin; index < at && view[index] >= '0' && view[index] <= '9'; ++index)
            startTime = startTime * 10 + uint64_t(view[index] - '0');
          break;
        }
      }
    }
    instance.snprintf<"pid:{itoa}:{itoa}"_ctv>(uint64_t(::getpid()), startTime);
    return instance;
  }

  static void resetSignalForOSUpdateChild(int signal)
  {
    struct sigaction action = {};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    (void)sigaction(signal, &action, nullptr);
  }

  // The update command's copy of its lock.
  constexpr static int osUpdateChildLockFD = 3;

  static void closeOSUpdateChildFDs(void)
  {
#ifdef SYS_close_range
    if (syscall(SYS_close_range, unsigned(osUpdateChildLockFD + 1), ~0u, 0u) == 0)
    {
      return;
    }
#endif
    for (int fd = osUpdateChildLockFD + 1; fd < 4096; ++fd)
    {
      (void)syscall(SYS_close, fd);
    }
  }

  static int openOSUpdateChildFile(const char *path, int flags, mode_t mode = 0)
  {
    return int(syscall(SYS_openat, AT_FDCWD, path, flags, mode));
  }

  static void execOSUpdateChild(
      const char *shellPath,
      char *const *argv,
      char *const *envp,
      const char *logPath,
      int lockFD)
  {
    sigset_t emptyMask = {};
    sigemptyset(&emptyMask);
    (void)sigprocmask(SIG_SETMASK, &emptyMask, nullptr);
    resetSignalForOSUpdateChild(SIGCHLD);
    resetSignalForOSUpdateChild(SIGTERM);
    resetSignalForOSUpdateChild(SIGINT);
    resetSignalForOSUpdateChild(SIGHUP);

    int nullFD = openOSUpdateChildFile("/dev/null", O_RDONLY | O_CLOEXEC);
    if (nullFD >= 0)
    {
      (void)::dup2(nullFD, STDIN_FILENO);
      if (nullFD > STDERR_FILENO)
      {
        (void)syscall(SYS_close, nullFD);
      }
    }

    int logFD = openOSUpdateChildFile(logPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (logFD >= 0)
    {
      (void)::dup2(logFD, STDOUT_FILENO);
      (void)::dup2(logFD, STDERR_FILENO);
      if (logFD > STDERR_FILENO)
      {
        (void)syscall(SYS_close, logFD);
      }
    }

    // The one descriptor that stays open across the exec.
    if (lockFD == osUpdateChildLockFD)
    {
      (void)::fcntl(lockFD, F_SETFD, 0);
    }
    else
    {
      (void)::dup2(lockFD, osUpdateChildLockFD);
    }

    closeOSUpdateChildFDs();
    (void)syscall(SYS_execve, shellPath, argv, envp);
    (void)syscall(SYS_exit, 127);
    __builtin_unreachable();
  }

  constexpr static int osUpdateLauncherForkFailedStatus = 126;

  static pid_t forkOSUpdateLauncher(
      const char *shellPath,
      char *const *argv,
      char *const *envp,
      const char *logPath,
      int lockFD)
  {
    pid_t launcher = fork();
    if (launcher != 0)
    {
      return launcher;
    }

    pid_t command = fork();
    if (command < 0)
    {
      (void)syscall(SYS_exit, osUpdateLauncherForkFailedStatus);
    }

    if (command > 0)
    {
      (void)syscall(SYS_exit, 0);
    }

    (void)setsid();
    execOSUpdateChild(shellPath, argv, envp, logPath, lockFD);
    __builtin_unreachable();
  }

  // Takes the lock that an update command holds until it and everything it
  // started have ended. The launcher exits at once and this process can be
  // replaced meanwhile, so neither can tell whether a command still runs.
  int lockOSUpdate(bool& running) const
  {
    running = false;
    String path = {};
    path.snprintf<"{}/os-update.lock"_ctv>(String(osUpdateDirectory));
    const int fd = ::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0 || ::flock(fd, LOCK_EX | LOCK_NB) == 0)
    {
      return fd;
    }
    running = errno == EWOULDBLOCK;
    (void)::close(fd);
    return -1;
  }

  bool operatingSystemUpdateRunning(void) const
  {
    bool running = false;
    const int lock = lockOSUpdate(running);
    if (lock >= 0) (void)::close(lock);
    return running || osUpdateProcess.active;
  }

  virtual int openOSUpdateLauncher(pid_t pid)
  {
    return int(syscall(SYS_pidfd_open, pid, 0));
  }

  void clearOSUpdateProcess(void)
  {
    if (osUpdateProcess.fd >= 0)
    {
      (void)::close(osUpdateProcess.fd);
    }

    osUpdateProcess.fd = -1;
    osUpdateProcess.pid = -1;
    osUpdateProcess.active = false;
    osUpdateProcess.pollQueued = false;
    osUpdateProcess.targetOSID.clear();
    osUpdateProcess.targetOSVersionID.clear();
    osUpdateProcess.requestStream = nullptr;
    osUpdateProcess.requestGeneration = 0;
  }

  // The launcher ended without starting the command.
  virtual void operatingSystemUpdateLaunchFailed(void) {}

  // No command ran, so the machine is as it was. The report belongs to the
  // request's authenticated control stream, never to a replacement.
  void reportOSUpdateNotStarted(NeuronBrainControlStream *requestStream, uint64_t requestGeneration, const String& reason)
  {
    PRODIGY_DEBUG_LOG("neuron updateOS not started reason=%.*s\n", int(reason.size()), reinterpret_cast<const char *>(reason.data()));
    PRODIGY_DEBUG_FLUSH();
    basics_log("neuron updateOS not started reason=%.*s\n", int(reason.size()), reinterpret_cast<const char *>(reason.data()));
    if (brain != requestStream || requestStream == nullptr ||
        requestStream->ioGeneration != requestGeneration || streamIsActive(requestStream) == false)
    {
      return;
    }
    String report = {};
    prodigyOSUpdateNotStartedReport(reason, report);
    Message::construct(requestStream->wBuffer, NeuronTopic::hardwareFailure, report);
    Ring::queueSend(requestStream);
  }

  virtual void startOperatingSystemUpdateAsync(String targetOSID, String targetOSVersionID,
                                               String updateCommand,
                                               std::function<void(bool, String)> completion)
  {
    String failure;
    const bool started = startOperatingSystemUpdate(targetOSID, targetOSVersionID, updateCommand, &failure);
    completion(started, std::move(failure));
  }

  virtual bool startOperatingSystemUpdate(const String& targetOSID, const String& targetOSVersionID, const String& updateCommand, String *failure = nullptr)
  {
    if (failure)
    {
      failure->clear();
    }

    if (targetOSID.size() == 0)
    {
      if (failure)
      {
        failure->assign("target OS ID is empty"_ctv);
      }
      return false;
    }

    if (targetOSVersionID.size() == 0)
    {
      if (failure)
      {
        failure->assign("target OS VERSION_ID is empty"_ctv);
      }
      return false;
    }

    if (updateCommand.size() == 0)
    {
      if (failure)
      {
        failure->assign("OS update command is empty"_ctv);
      }
      return false;
    }

    String targetOSIDText = {};
    String targetOSVersionIDText = {};
    String updateCommandText = {};
    targetOSIDText.assign(targetOSID);
    targetOSVersionIDText.assign(targetOSVersionID);
    updateCommandText.assign(updateCommand);

    String createLogDirFailure = {};
    if (prodigyEnsureDirectoryTree(String(osUpdateDirectory), 0755, &createLogDirFailure) == false)
    {
      if (failure)
      {
        failure->snprintf<"OS update log directory unavailable: {}"_ctv>(createLogDirFailure);
      }
      return false;
    }

    // A newly promoted Brain asks again for the update its predecessor began.
    // Join that command: a second one would run beside it, and a refusal
    // reports this machine as failed. Brain still waits for the machine to
    // report the target version.
    bool running = false;
    ProdigyBundleArtifactFD lock = {};
    lock = lockOSUpdate(running);
    if (running || osUpdateProcess.active)
    {
      basics_log("neuron updateOS joined the running command targetOSID=%s targetOSVersionID=%s\n",
                 targetOSIDText.c_str(), targetOSVersionIDText.c_str());
      return true;
    }
    if (lock < 0)
    {
      if (failure)
      {
        failure->snprintf<"OS update lock unavailable: {}"_ctv>(String(strerror(errno)));
      }
      return false;
    }

    String command = {};
    command.assign(updateCommandText);
    const char *shellPath = "/bin/sh";
    if (access(shellPath, X_OK) != 0)
    {
      shellPath = "/usr/bin/sh";
    }
    if (access(shellPath, X_OK) != 0)
    {
      if (failure)
      {
        failure->assign("missing executable /bin/sh or /usr/bin/sh for OS update command"_ctv);
      }
      return false;
    }

    char *argv[] = {
        const_cast<char *>("sh"),
        const_cast<char *>("-c"),
        const_cast<char *>(command.c_str()),
        nullptr};
    extern char **environ;
    std::vector<std::string> envStorage = {};
    for (char **entry = environ; entry != nullptr && *entry != nullptr; ++entry)
    {
      if (strncmp(*entry, "PRODIGY_TARGET_OS_ID=", 21) == 0 || strncmp(*entry, "PRODIGY_TARGET_OS_VERSION_ID=", 29) == 0 || strncmp(*entry, "PRODIGY_CURRENT_OS_ID=", 22) == 0 || strncmp(*entry, "PRODIGY_CURRENT_OS_VERSION_ID=", 30) == 0)
      {
        continue;
      }

      envStorage.emplace_back(*entry);
    }
    envStorage.emplace_back(std::string("PRODIGY_TARGET_OS_ID=") + targetOSIDText.c_str());
    envStorage.emplace_back(std::string("PRODIGY_TARGET_OS_VERSION_ID=") + targetOSVersionIDText.c_str());
    envStorage.emplace_back(std::string("PRODIGY_CURRENT_OS_ID=") + osID.c_str());
    envStorage.emplace_back(std::string("PRODIGY_CURRENT_OS_VERSION_ID=") + osVersionID.c_str());
    std::vector<char *> envp = {};
    envp.reserve(envStorage.size() + 1);
    for (std::string& value : envStorage)
    {
      envp.push_back(value.data());
    }
    envp.push_back(nullptr);

    String logPath = {};
    logPath.snprintf<"{}/os-update.log"_ctv>(String(osUpdateDirectory));
    pid_t pid = forkOSUpdateLauncher(shellPath, argv, envp.data(), logPath.c_str(), lock);

    if (pid < 0)
    {
      if (failure)
      {
        failure->snprintf<"failed to start OS update command errno={itoa}({})"_ctv>(uint32_t(errno), String(strerror(errno)));
      }
      return false;
    }

    const int processFD = openOSUpdateLauncher(pid);
    if (processFD < 0)
    {
      // Nothing would report the launcher's end. It only forks the command,
      // so wait for it here: the command itself holds the lock.
      int status = 0;
      while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
      if (WIFEXITED(status) && WEXITSTATUS(status) == osUpdateLauncherForkFailedStatus)
      {
        if (failure) failure->assign("OS update command could not be forked"_ctv);
        return false;
      }
    }
    else
    {
      osUpdateProcess.pid = pid;
      osUpdateProcess.active = true;
      osUpdateProcess.fd = processFD;
      osUpdateProcess.setNonBlocking();
      osUpdateProcess.targetOSID.assign(targetOSIDText);
      osUpdateProcess.targetOSVersionID.assign(targetOSVersionIDText);
      Ring::queuePollProcessFD(&osUpdateProcess, osUpdateProcess.fd, false, POLLIN);
      osUpdateProcess.pollQueued = true;
    }

    PRODIGY_DEBUG_LOG(
                 "neuron updateOS started targetOSID=%s targetOSVersionID=%s launcherPid=%lld pidfd=%d\n",
                 targetOSIDText.c_str(),
                 targetOSVersionIDText.c_str(),
                 (long long)pid,
                 processFD);
    PRODIGY_DEBUG_FLUSH();
    basics_log("neuron updateOS started targetOSID=%s targetOSVersionID=%s launcherPid=%lld pidfd=%d\n",
               targetOSIDText.c_str(),
               targetOSVersionIDText.c_str(),
               (long long)pid,
               processFD);
    return true;
  }

  virtual void boot(CoroutineStack *coro)
  {
    loadKernelVersion();
    loadOSReleaseMetadata();
    loadTaskAttemptJournal();
    if (!ContainerManager::bootContainerStorage())
      std::fprintf(stderr, "Neuron container admission unavailable: /containers requires Btrfs with simple quotas, set by the installer\n");
    if (const uint32_t removed = ContainerStore::removeUnfinishedFilesAtStartup(); removed > 0)
      basics_log("neuron removed %u unfinished container store files\n", removed);
    bootTimeMs = registrationBootTimeMs();
    processInstance = currentProcessInstance();

    private4.is6 = false;

    if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
          iaas->gatherSelfData(coro, uuid, metro, isBrain, eth, private4);
        }))
    {
      co_await coro->suspendAtIndex(suspendIndex);
    }

    gateway4.is6 = false;
    gateway4.v4 = eth.getPrivate4Gateway(private4.v4);
    bool gatewayMacResolved = eth.getGatewayMac(private4.v4, gateway4.v4);
    if (!gatewayMacResolved)
    {
      basics_log("Neuron::boot gateway mac unresolved netdev=%s ifidx=%d private4=%u gateway4=%u\n",
                 eth.name.c_str(), eth.ifidx, ntohl(private4.v4), ntohl(gateway4.v4));
    }

    hardwareProfile = {};
    serializedHardwareProfile.clear();

    if (isBrain == false)
    {
      ContainerStore::autoDestroy = true;
    }

    if (const char *devMode = getenv("PRODIGY_DEV_MODE"); devMode && devMode[0] == '1' && devMode[1] == '\0')
    {
      brainControlKeepaliveSeconds = 6;
    }
    else
    {
      brainControlKeepaliveSeconds = 15;
    }

    brainListener.setIPVersion(AF_INET6);
    if (uint32_t maxSegmentSize = controlPlaneTCPMaxSegmentSize(AF_INET6); maxSegmentSize > 0)
    {
      (void)prodigySetTCPMaxSegmentSize(brainListener.fd, maxSegmentSize);
    }
    setsockopt(brainListener.fd, IPPROTO_IPV6, IPV6_V6ONLY, (const int[]) {0}, sizeof(int));
    brainListener.setKeepaliveTimeoutSeconds(brainControlKeepaliveSeconds);
    brainListener.setSaddr("::"_ctv, uint16_t(ReservedPorts::neuron));
    brainListener.bindThenListen();

    RingDispatcher::installMultiplexee(&brainListener, this);
    RingDispatcher::installMultiplexee(this, this);
    artifactIO = ProdigyArtifactIO::startOwned();
    if (artifactIO == nullptr)
    {
      std::fprintf(stderr, "neuron artifact I/O worker unavailable\n");
    }
    Ring::installFDIntoFixedFileSlot(&brainListener);
    deferredHardwareInventoryWake.fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (deferredHardwareInventoryWake.fd < 0)
    {
      PRODIGY_DEBUG_LOG( "prodigy deferred hardware wake eventfd failed errno=%d(%s)\n", errno, strerror(errno));
      std::abort();
    }
    deferredHardwareInventoryWake.setNonBlocking();
    // The detached collector thread signals this eventfd via process-fd write(),
    // so it must retain a live process fd instead of being relinquished into a
    // fixed-file-only slot.
    RingDispatcher::installMultiplexee(&deferredHardwareInventoryWake, this);
    armDeferredHardwareInventoryWakePoll();
    queueBrainAccept();
    removeUnownedEmptyContainerCgroups();
    cleanupExpiredFailedContainerArtifacts();
    ensureFailedContainerArtifactGCTickQueued();
    prodigyLoadInternetBenchmarkPolicyFromEnvironment(internetBenchmarkSchedule.policy);
    internetBenchmarkTimersEnabled = true;
    // Test machines share their host's drives.
    const char *devMode = std::getenv("PRODIGY_DEV_MODE");
    diskWearEnabled = devMode == nullptr || std::strcmp(devMode, "1") != 0;
    beginDeferredHardwareInventoryCollection();
    driveStorageCheck();
  }

  void sendOrQueue(NeuronTopic topic, const String& payload)
  {
    if (brain)
    {
      Message::construct(brain->wBuffer, topic, payload);
      if (streamIsActive(brain))
      {
        Ring::queueSend(brain);
      }
    }
  }

  void hardwareFailureOccured(void) // we have 1 second to report the failure
  {
    // prodigy will auto shutdown

    if (brain)
    {
      String report;
      Filesystem::openReadAtClose(-1, "/run/hardwarefailure.txt"_ctv, report);

      // Brain's validator and handler require the report{4} payload; a bare
      // frame is rejected and the failure is never recorded.
      Message::construct(brain->wBuffer, NeuronTopic::hardwareFailure, report);
      if (streamIsActive(brain))
      {
        Ring::queueSend(brain);
      }
    }
  }

  void reportContainerUpdatedInPlace(uint128_t containerUUID, uint64_t deploymentID,
                                     ContainerInPlaceUpdateResult result, const String& report) override
  {
    if (brain == nullptr)
    {
      return;
    }

    String bounded = {};
    bounded.assign(report.data(), std::min<uint64_t>(report.size(), prodigyContainerInPlaceUpdateReportMaximumBytes));
    Message::construct(brain->wBuffer, NeuronTopic::updateContainerInPlace, containerUUID, deploymentID, uint8_t(result), bounded);
    if (streamIsActive(brain))
    {
      Ring::queueSend(brain);
    }
  }

  virtual void updateContainerInPlaceFromBrain(uint128_t containerUUID, ContainerPlan plan, NeuronContainerMetricPolicy metricPolicy)
  {
    ContainerManager::updateContainerInPlace(containerUUID, std::move(plan), metricPolicy);
  }

  void queueContainerKillAck(uint128_t containerUUID) override
  {
    if (brain == nullptr)
    {
      return;
    }

    Message::construct(brain->wBuffer, NeuronTopic::killContainer, containerUUID);
    if (streamIsActive(brain))
    {
      Ring::queueSend(brain);
    }
  }

  void queueDrainedReplacementAck(Container *container)
  {
    if (container == nullptr || !container->replacementTCPDrainPublished ||
        container->replacementTCPSuccessorDeploymentID == 0)
    {
      return;
    }

    const uint32_t containerID = generateLocalContainerID(container->plan.fragment);
    const DrainedReplacementReceipt receipt = {
        container->plan.uuid, container->plan.config.deploymentID(), containerID,
        container->replacementTCPSuccessorDeploymentID};
    const bool known = std::any_of(drainedReplacementReceipts.begin(), drainedReplacementReceipts.end(),
        [&](const DrainedReplacementReceipt& current) {
          return current.containerUUID == receipt.containerUUID && current.deploymentID == receipt.deploymentID &&
                 current.containerID == receipt.containerID && current.successorID == receipt.successorID;
        });
    if (!known)
    {
      drainedReplacementReceipts.push_back(receipt);
    }
    if (brain == nullptr || !streamIsActive(brain))
    {
      return;
    }
    Message::construct(brain->wBuffer, NeuronTopic::stopDrainedReplacement,
                       receipt.containerUUID, receipt.deploymentID, receipt.containerID,
                       receipt.successorID, uint8_t(1));
    Ring::queueSend(brain);
  }

  void rawFDPollHandler(void *owner, uint64_t generation, uint64_t ticket, int result) override
  {
    Container *container = reinterpret_cast<Container *>(owner);
    if (ContainerManager::completeNonChildPidfdPoll(container, generation, ticket, result) == false)
    {
      return;
    }
    waitidHandler(container);
  }

  // The Neuron answers a container's frames on its connection and passes others
  // to the Brain. A container that writes and never reads, or that writes
  // faster than the Brain takes, would otherwise fill this Neuron's memory.
  bool containerReadsMustWait(const Container *container) const
  {
    constexpr uint64_t maximumQueuedBytes = ProdigyContainerControlQueue::maximumUndeliveredBytes;
    return container->wBuffer.outstandingBytes() > maximumQueuedBytes ||
        (brain != nullptr && brain->queuedSendOutstandingBytes() > maximumQueuedBytes);
  }

  // Reads on, or leaves the rest in the socket until the queues have drained.
  // An exited process adds nothing to what its socket holds.
  void receiveContainerControl(Container *container)
  {
    container->controlReadHeld = container->exitAwaitsControl == false && containerReadsMustWait(container);
    if (container->controlReadHeld) containerReadsHeld = true;
    else Ring::queueRecv(container);
  }

  // Called when a queue has shrunk or the Brain's is gone.
  void resumeHeldContainerReads(void)
  {
    if (containerReadsHeld == false || bundleExecQuiescing) return;
    containerReadsHeld = false;
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container == nullptr || container->controlReadHeld == false) continue;
      container->controlReadHeld = false;
      if (container->pendingDestroy == false && streamIsActive(container) && Ring::socketIsClosing(container) == false)
        receiveContainerControl(container);
    }
  }

  // A task may exit right after it wrote its result, and its exit can be seen
  // before the last bytes are. They are in the socket, followed by its end.
  bool deferTaskExitUntilControlIsRead(Container *container)
  {
    if (container->plan.config.type != ApplicationType::task || container->pendingDestroy ||
        container->killedOnPurpose || bundleExecQuiescing ||
        (container->pendingRecv == false && container->controlReadHeld == false) ||
        streamIsActive(container) == false || Ring::socketIsClosing(container)) return false;
    container->exitAwaitsControl = true;
    receiveContainerControl(container);
#ifdef __linux__
    // Ends the stream after what it holds, whoever else has the other side.
    if (container->isFixedFile == false) (void)::shutdown(container->fd, SHUT_RD);
#endif
    return true;
  }

  // Returns true when the exit was handled; the container may be gone then.
  bool resumeDeferredTaskExit(Container *container)
  {
    if (container->exitAwaitsControl == false) return false;
    container->exitAwaitsControl = false;
    waitidHandler(container);
    return true;
  }

  void waitidHandler(void *waiter) override
  {
    // typedef struct {
    // 	int      si_signo;    /* Signal number */
    // 	int      si_errno;    /* An errno value */
    // 	int      si_code;     /* Signal code */
    // 	int      si_trapno;   /* Trap number that caused hardware-generated signal */
    // 	pid_t    si_pid;      /* Sending process ID */
    // 	uid_t    si_uid;      /* Real user ID of sending process */
    // 	int      si_status;   /* Exit value or signal */
    // 	clock_t  si_utime;    /* User time consumed */
    // 	clock_t  si_stime;    /* System time consumed */
    // 	sigval_t si_value;    /* Signal value */
    // 	int      si_int;      /* POSIX.1b signal */
    // 	void    *si_ptr;      /* POSIX.1b signal */
    // 	int      si_overrun;  /* Timer overrun count; POSIX.1b timers */
    // 	int      si_timerid;  /* Timer ID; POSIX.1b timers */
    // 	void    *si_addr;     /* Memory location which caused fault */
    // 	long     si_band;     /* Band event */
    // 	int      si_fd;       /* File descriptor */
    // 	short    si_addr_lsb; /* Least significant bit of address */
    // } siginfo_t;

    uint128_t containerUUID;
    bool killedOnPurpose;
    bool destroyAfterWait = false;
    bool pendingDestroyBeforeWait = false;

    CoroutineStack *resumeAfterShutdown = nullptr;

    Container *container = reinterpret_cast<Container *>(waiter);
    readExitedAdoptedContainerControl(container);
    if (deferTaskExitUntilControlIsRead(container)) return;
    siginfo_t infop = container->infop;
    bool pidfdExitStatusUnknown = container->pidfdExitStatusUnknown;
    bool nonRestartableStartupFailure = (pidfdExitStatusUnknown == false && infop.si_code == CLD_EXITED && infop.si_status == containerStartupFailureExitCode);
    // A child that exited 125 failed before exec: its startup failure packet
    // names the step and errno. The channel belongs to this incarnation only.
    const bool childStartupFailure = nonRestartableStartupFailure;
    String startupFailureReason = {};
    if (childStartupFailure)
    {
      ContainerManager::containerStartupFailureReason(container, startupFailureReason);
    }
    ContainerManager::closeContainerStartupFailureChannel(container);
    // A process that never accepted on a declared TCP port was killed for it;
    // restarting the same artifact would only repeat that.
    String listenerFailureReport = std::move(container->tcpListenerFailureReport);
    container->tcpListenerFailureReport.clear();
    if (listenerFailureReport.size() > 0) nonRestartableStartupFailure = true;
    String containerName = container->name;
    {
      containerUUID = container->plan.uuid;
      pendingDestroyBeforeWait = container->pendingDestroy;
      container->switchboardRuntimeIncarnation = 0;
      container->waitidPending = false;
      container->pidfdExitStatusUnknown = false;
      if (container->pidfd > 0)
      {
        close(container->pidfd);
        container->pidfd = -1;
      }
      container->disableKillSwitch();
      container->cancelHealthDeadline();
      killedOnPurpose = container->killedOnPurpose;

      resumeAfterShutdown = container->resumeAfterShutdown;
      destroyAfterWait = (killedOnPurpose || container->plan.restartOnFailure == false || nonRestartableStartupFailure);
    }
    // An exited process serves nothing new. A restart is admitted again only
    // once its new process is accepted healthy.
    withdrawLocalIngress(container);

    bool restart = (destroyAfterWait == false);
    if (restart)
    {
      (void)retireContainerControlBeforeRestart(container);
    }
    else
    {
      container->closeSocket();
    }

    PRODIGY_DEBUG_LOG(
                 "neuron waitid debug uuid=%llu pid=%d code=%d status=%d killedOnPurpose=%d pendingDestroyBefore=%d destroyAfter=%d restart=%d deploymentID=%llu lifetime=%u\n",
                 (unsigned long long)containerUUID,
                 int(infop.si_pid),
                 int(infop.si_code),
                 int(infop.si_status),
                 int(killedOnPurpose),
                 int(pendingDestroyBeforeWait),
                 int(destroyAfterWait),
                 int(restart),
                 (unsigned long long)container->plan.config.deploymentID(),
                 unsigned(container->plan.lifetime));
    PRODIGY_DEBUG_FLUSH();

    if (childStartupFailure)
    {
      // Always compiled: the machine log's record of a pre-exec failure.
      String startupFailureUUID = {};
      startupFailureUUID.assignItoh(containerUUID);
      std::fprintf(stderr, "neuron container launch failed uuid=%s pid=%d reason=%s\n",
                   startupFailureUUID.c_str(), int(infop.si_pid), startupFailureReason.c_str());
      std::fflush(stderr);
    }

    basics_log("neuron waitid uuid=%llu pid=%d code=%d status=%d killedOnPurpose=%d restart=%d startupFailure=%d\n",
               (unsigned long long)containerUUID,
               int(infop.si_pid),
               int(infop.si_code),
               int(infop.si_status),
               int(killedOnPurpose),
               int(restart),
               int(nonRestartableStartupFailure));

    verboseNeuronSocketLog("neuron waitid uuid=%llu pid=%d code=%d status=%d killedOnPurpose=%d restart=%d startupFailure=%d\n",
                           (unsigned long long)containerUUID,
                           int(infop.si_pid),
                           int(infop.si_code),
                           int(infop.si_status),
                           int(killedOnPurpose),
                           int(restart),
                           int(nonRestartableStartupFailure));

    // The replacement receipt is deliberately later than the routing ACK:
    // only the observed process exit (on its own after the drain stop, at the
    // kill deadline, or a crash that will not restart) permits Brain to
    // withdraw the old target. A lost Brain connection retains the exact
    // receipt for replay.
    if (destroyAfterWait && container->replacementTCPDrainPublished)
    {
      queueDrainedReplacementAck(container);
    }

    int64_t failureTimeMs = Time::now<TimeResolution::ms>();
    if (killedOnPurpose == false)
    {
      if (container->failedArtifactsObservedAtMs <= 0)
      {
        container->failedArtifactsObservedAtMs = failureTimeMs;
      }
      failureTimeMs = container->failedArtifactsObservedAtMs;
    }

    if (container->plan.config.type == ApplicationType::task)
    {
      TaskTermination termination = {};
      termination.observedAtMs = failureTimeMs;
      termination.result = container->taskResult;

      if (killedOnPurpose)
      {
        termination.kind = TaskTerminationKind::cancelled;
        termination.summary.assign("cancelled"_ctv);
      }
      else if (nonRestartableStartupFailure)
      {
        termination.kind = TaskTerminationKind::startupFailed;
        termination.exitCode = infop.si_status;
        if (childStartupFailure && startupFailureReason.size() > 0)
        {
          termination.summary.assign(startupFailureReason);
        }
        else if (listenerFailureReport.size() > 0)
        {
          termination.summary.assign(listenerFailureReport);
        }
        else
        {
          termination.summary.assign("startup failed before exec"_ctv);
        }
      }
      else if (pidfdExitStatusUnknown)
      {
        termination.kind = TaskTerminationKind::lost;
        termination.summary.assign("retained process exited; exit status unavailable"_ctv);
      }
      else if (infop.si_code == CLD_EXITED)
      {
        termination.kind = TaskTerminationKind::exited;
        termination.exitCode = infop.si_status;
        termination.summary.snprintf<"exited with code {itoa}"_ctv>(termination.exitCode);
      }
      else
      {
        termination.kind = TaskTerminationKind::signaled;
        termination.signal = ContainerManager::terminalSignalForFailedContainer(infop);
        termination.summary.snprintf<"terminated by signal {itoa}"_ctv>(termination.signal);
      }

      (void)noteTaskAttemptTerminal(container->plan, termination);
      if (destroyAfterWait)
      {
        ContainerManager::destroyContainer(container);
      }
      if (pendingDestroyBeforeWait)
      {
        ContainerManager::finalizeContainerDestroyIfReady(container);
      }
      return;
    }

    if (killedOnPurpose == false)
    {
      statefulCrashed.insert(containerUUID);

      String crashReport;
      int terminalSignal = ContainerManager::terminalSignalForFailedContainer(infop);

      String retainedBundlePath = {};
      String retainedBundleFailure = {};
      if (ContainerManager::preserveFailedContainerArtifactsIfNeeded(
              container,
              failureTimeMs,
              &retainedBundlePath,
              &retainedBundleFailure) == false)
      {
        basics_log("neuron failed-container artifact retention failed uuid=%llu reason=%s\n",
                   (unsigned long long)containerUUID,
                   retainedBundleFailure.c_str());
      }
      else
      {
        basics_log("neuron failed-container artifacts retained uuid=%llu path=%s\n",
                   (unsigned long long)containerUUID,
                   retainedBundlePath.c_str());
      }

      if (listenerFailureReport.size() > 0)
      {
        crashReport = std::move(listenerFailureReport);
      }
      else if (pidfdExitStatusUnknown)
      {
        crashReport.assign("retained process exited; exit status unavailable"_ctv);
      }
      else if (infop.si_code != CLD_EXITED) // child DID NOT exit via exit()... but by some crash
      {

        // for stack traces
        // The best practice is to compile the binary with -O2 (or whatever optimization you are using) and -g together, then strip -g a.out -o a.out.release and
        // ship the a.out.release binary, while keeping the full-debug a.out for future debugging.
        // That way you guarantee that all the symbol addresses are identical between the released executable and your full-debug copy.

        String path;
        (void)ContainerStoreRoot::containersEntry(containerName, path, "crash report", "/crashreport.txt");

        prodigyReadContainerReportFile(path, crashReport);
        Filesystem::eraseFile(path);

        if (crashReport.size() == 0)
        {
          String stagePath;
          (void)ContainerStoreRoot::containersEntry(containerName, stagePath, "boot stage", "/bootstage.txt");

          String bootStage;
          prodigyReadContainerReportFile(stagePath, bootStage);
          Filesystem::eraseFile(stagePath);

          if (bootStage.size() > 0)
          {
            crashReport.assign("bootstage="_ctv);
            crashReport.append(bootStage);
          }
        }

        // If denied by seccomp (SIGSYS), include syscall number (Linux x86_64)
        if (terminalSignal == SIGSYS)
        {
#ifdef __linux__
#ifdef __x86_64__
          int sysno = 0;
#ifdef si_syscall
          sysno = infop.si_syscall;
#else
          // glibc private layout; acceptable given our platform constraints
          sysno = infop._sifields._sigsys._syscall;
#endif
          crashReport.snprintf_add<"\n(denied syscall by seccomp: id={itoa})"_ctv>(sysno);
#else
          crashReport.append("\n(denied syscall by seccomp)"_ctv);
#endif
#else
          crashReport.append("\n(denied syscall by seccomp)"_ctv);
#endif
        }
      }
      else
      {
        String path;
        (void)ContainerStoreRoot::containersEntry(containerName, path, "crash report", "/crashreport.txt");
        prodigyReadContainerReportFile(path, crashReport);
        if (crashReport.size() > 0)
        {
          Filesystem::eraseFile(path);
        }
        else if (container->rootfsPath.size() > 0)
        {
          path.assign(container->rootfsPath);
          path.append("/crashreport.txt"_ctv);
          prodigyReadContainerReportFile(path, crashReport);
          if (crashReport.size() > 0)
          {
            Filesystem::eraseFile(path);
          }
        }
        if (childStartupFailure && startupFailureReason.size() > 0)
        {
          // The named reason replaces the child's crash report copy of it.
          crashReport.assign(startupFailureReason);
        }
        else if (crashReport.size() == 0 && infop.si_status == containerStartupFailureExitCode)
        {
          crashReport.assign("startup failed before exec"_ctv);
        }
        else if (crashReport.size() == 0)
        {
          crashReport.assign("exited with code "_ctv);
          String exitCode;
          exitCode.assignItoa(infop.si_status);
          crashReport.append(exitCode);
        }
      }

      ContainerLogsOperation outputLogs = {};
      outputLogs.applicationID = container->plan.config.applicationID;
      outputLogs.containerUUID = containerUUID;
      outputLogs.maximumBytes = 8192;
      outputLogs.includeFailed = false;
      String stderrTail = {};
      if (ContainerManager::collectContainerLogs(outputLogs) && outputLogs.entries.size() == 1)
      {
        stderrTail.assign(outputLogs.entries.front().standardError);
      }

      if (childStartupFailure && startupFailureReason.size() > 0)
      {
        // Already bounded to the report's 256 bytes; the step, detail and
        // errno are the whole report (stderr holds the same line).
        crashReport.assign(startupFailureReason);
      }
      else
      {
        crashReport = ContainerManager::boundedFailureReport(infop, terminalSignal, crashReport, stderrTail);
      }

      uint64_t previewBytes = (crashReport.size() < 1024) ? crashReport.size() : 1024;
      String preview;
      preview.reserve(previewBytes + 1);
      for (uint64_t idx = 0; idx < previewBytes; ++idx)
      {
        char c = crashReport[idx];
        if (c < 32 || c > 126)
        {
          c = '.';
        }
        preview.append(&c, 1);
      }
      char terminalNull = '\0';
      preview.append(&terminalNull, 1);
      basics_log("neuron crashReport uuid=%llu signal=%d reportBytes=%u preview=%s\n",
                 (unsigned long long)containerUUID,
                 terminalSignal,
                 unsigned(crashReport.size()),
                 (previewBytes > 0 ? preview.c_str() : "<empty>"));

      if (container->recoveryStallRelaunchKillPending)
      {
        // This Neuron killed the process for its one in-place relaunch.
        container->recoveryStallRelaunchKillPending = false;
        if (restart)
        {
          crashReport = container->recoveryStallReport;
          crashReport.append("; relaunched in place"_ctv);
          container->recoveryStallRelaunchedAtMs = failureTimeMs;
          container->recoveryStallRelaunchSignal = terminalSignal;
          container->recoveryStallReport = crashReport;
        }
      }

      reportContainerFailed(containerUUID, failureTimeMs, terminalSignal, crashReport, restart);

      if (restart)
      {
        scheduleFailedContainerRestart(container, failureTimeMs);
      }
      else
      {
        ContainerManager::destroyContainer(container, ContainerManager::DestroyCause::processFailure);
      }
    }
    else if (resumeAfterShutdown)
    {
      // The replacement coroutine owns quiesced storage capture before resource
      // teardown can unmount storage or delete the original artifact root.
      container->resumeAfterShutdown = nullptr;
      resumeAfterShutdown->co_consume();
      return; // The resumed owner may already have destroyed this container.
    }
    else if (destroyAfterWait)
    {
      ContainerManager::destroyContainer(container);
    }

    if (pendingDestroyBeforeWait)
    {
      ContainerManager::finalizeContainerDestroyIfReady(container);
    }
  }

  // The container reported healthy and every declared TCP port accepts.
  void acceptContainerHealthy(Container *container)
  {
    if (container->plan.state != ContainerState::healthy)
      prodigyTraceContainerStage("neuron-healthy", container->plan.config.deploymentID(), container->plan.uuid);
    container->plan.state = ContainerState::healthy;
    // Every later launch of this member, including an in-place restart,
    // must recover rather than start empty.
    container->plan.initialEmptyStoreAuthorized = false;
    // A new shard group's member keeps its feeders from scheduled from now
    // on; this plan is what a new master reads from this machine's inventory.
    if (container->plan.isStateful)
      prodigyStatefulSeedingSubscribesFromScheduled(container->plan.subscriptions, container->plan.statefulMeshRoles.seeding);
    // Only now may this machine's Switchboard route new public flows to it;
    // its egress bindings have been installed since launch.
    admitLocalIngress(container);
    // Serving healthy from storage whose ownership was converted for it
    // proves the converted copy; the original it kept can go.
    ContainerManager::retireStorageOwnershipSourceAsync(container);
    basics_log("neuron containerHealthy uuid=%llu deploymentID=%llu appID=%u\n",
               (unsigned long long)container->plan.uuid,
               (unsigned long long)container->plan.config.deploymentID(),
               unsigned(container->plan.config.applicationID));
    PRODIGY_DEBUG_LOG(
                 "neuron containerHealthy dispatch uuid=%llu deploymentID=%llu appID=%u thisBrain=%p canControl=%d brainPresent=%d brainActive=%d fd=%d fslot=%d pendingSend=%d pendingRecv=%d\n",
                 (unsigned long long)container->plan.uuid,
                 (unsigned long long)container->plan.config.deploymentID(),
                 unsigned(container->plan.config.applicationID),
                 static_cast<void *>(thisBrain),
                 int(thisBrain != nullptr && thisBrain->canControlNeurons()),
                 int(brain != nullptr),
                 int(brain != nullptr && streamIsActive(brain)),
                 brain ? brain->fd : -1,
                 brain ? brain->fslot : -1,
                 int(brain ? brain->pendingSend : 0),
                 int(brain ? brain->pendingRecv : 0));
    PRODIGY_DEBUG_FLUSH();

    bool controllingBrainActive = (brain != nullptr && streamIsActive(brain));
    if (thisBrain != nullptr && (thisBrain->canControlNeurons() || controllingBrainActive == false))
    {
      thisBrain->noteLocalContainerHealthy(container->plan.uuid);
    }
#if PRODIGY_DEBUG
    basics_log("neuron containerHealthy brain-state uuid=%llu brainPresent=%d brainConnected=%d brainActive=%d pendingSend=%d pendingRecv=%d fd=%d fslot=%d\n",
               (unsigned long long)container->plan.uuid,
               int(brain != nullptr),
               int(brain ? brain->connected : 0),
               int(controllingBrainActive),
               int(brain ? brain->pendingSend : 0),
               int(brain ? brain->pendingRecv : 0),
               brain ? brain->fd : -1,
               brain ? brain->fslot : -1);
#endif

    // Explicitly notify brain that this container passed startup.
    // Deployment scheduling waits on this signal.
    if (brain)
    {
      if (verboseNeuronSocketLogsEnabled())
      {
        PRODIGY_DEBUG_LOG(
                     "neuron containerHealthy forward-begin uuid=%llu brain=%p active=%d pendingSend=%d pendingRecv=%d wbytes=%u queued=%llu fd=%d fslot=%d\n",
                     (unsigned long long)container->plan.uuid,
                     static_cast<void *>(brain),
                     int(controllingBrainActive),
                     int(brain->pendingSend),
                     int(brain->pendingRecv),
                     unsigned(brain->wBuffer.outstandingBytes()),
                     (unsigned long long)brain->queuedSendOutstandingBytes(),
                     brain->fd,
                     brain->fslot);
        PRODIGY_DEBUG_FLUSH();
      }
      Message::construct(brain->wBuffer, NeuronTopic::containerHealthy, container->plan.uuid);
      if (verboseNeuronSocketLogsEnabled())
      {
        PRODIGY_DEBUG_LOG(
                     "neuron containerHealthy forward-constructed uuid=%llu pendingSend=%d wbytes=%u queued=%llu fd=%d fslot=%d\n",
                     (unsigned long long)container->plan.uuid,
                     int(brain->pendingSend),
                     unsigned(brain->wBuffer.outstandingBytes()),
                     (unsigned long long)brain->queuedSendOutstandingBytes(),
                     brain->fd,
                     brain->fslot);
        PRODIGY_DEBUG_FLUSH();
      }
      if (controllingBrainActive)
      {
        Ring::queueSend(brain);
        if (verboseNeuronSocketLogsEnabled())
        {
          PRODIGY_DEBUG_LOG(
                       "neuron containerHealthy forward-queued uuid=%llu pendingSend=%d pendingSendBytes=%u wbytes=%u queued=%llu fd=%d fslot=%d\n",
                       (unsigned long long)container->plan.uuid,
                       int(brain->pendingSend),
                       unsigned(brain->pendingSendBytes),
                       unsigned(brain->wBuffer.outstandingBytes()),
                       (unsigned long long)brain->queuedSendOutstandingBytes(),
                       brain->fd,
                       brain->fslot);
          PRODIGY_DEBUG_FLUSH();
        }
      }
      else if (verboseNeuronSocketLogsEnabled())
      {
        PRODIGY_DEBUG_LOG(
                     "neuron containerHealthy forward-buffered uuid=%llu pendingSend=%d wbytes=%u queued=%llu fd=%d fslot=%d\n",
                     (unsigned long long)container->plan.uuid,
                     int(brain->pendingSend),
                     unsigned(brain->wBuffer.outstandingBytes()),
                     (unsigned long long)brain->queuedSendOutstandingBytes(),
                     brain->fd,
                     brain->fslot);
        PRODIGY_DEBUG_FLUSH();
      }
    }
  }

  // Healthy is held until each declared TCP container port accepts (see
  // prodigyContainerTCPListenerProofTimeoutMs). True once this process has
  // proven it; otherwise a probe starts or continues and acceptContainerHealthy
  // runs when it passes.
  bool containerTCPListenersProven(Container *container)
  {
    if (!ContainerManager::containerDeclaresTCPListener(container) || container->tcpListenersProvenPid == container->pid)
      return true;
    if (container->tcpListenerProbePid != container->pid)
    {
      container->tcpListenerProbePid = container->pid;
      // Time sync can step the wall clock while a rebooted machine's
      // containers start. That must not use up their bound.
      container->tcpListenerProbeStartedAtMs = Time::msSinceBoot();
    }
    return probeContainerTCPListenersNow(container);
  }

  bool probeContainerTCPListenersNow(Container *container)
  {
    uint16_t port = 0;
    if (ContainerManager::probeContainerTCPListeners(container, port) == ContainerManager::TCPListenerProbe::accepting)
    {
      container->tcpListenersProvenPid = container->pid;
      basics_log("neuron container TCP listeners accept uuid=%llu deploymentID=%llu\n",
                 (unsigned long long)container->plan.uuid, (unsigned long long)container->plan.config.deploymentID());
      return true;
    }
    const int64_t waitedMs = Time::msSinceBoot() - container->tcpListenerProbeStartedAtMs;
    if (waitedMs >= int64_t(prodigyContainerTCPListenerProofTimeoutMs))
    {
      container->tcpListenerFailureReport.snprintf<"container reported healthy but did not accept TCP on its declared container port {itoa} within {itoa} ms"_ctv>(
          uint64_t(port), uint64_t(prodigyContainerTCPListenerProofTimeoutMs));
      std::fprintf(stderr, "neuron container TCP listener proof expired uuid=%llu deploymentID=%llu port=%u: failing it without restart\n",
                   (unsigned long long)container->plan.uuid, (unsigned long long)container->plan.config.deploymentID(), unsigned(port));
      ContainerManager::signalLiveContainerProcess(container, SIGKILL);
      ContainerManager::killContainer(container);
      return false;
    }
    if (container->tcpListenerProbeTimer == nullptr)
    {
      TimeoutPacket *timer = new TimeoutPacket();
      timer->identifier = container->plan.uuid;
      timer->flags = uint64_t(NeuronTimeoutFlags::probeContainerTCPListeners);
      timer->originator = this;
      timer->setTimeoutMs(prodigyContainerTCPListenerProbeIntervalMs);
      container->tcpListenerProbeTimer = timer;
      Ring::queueTimeout(timer);
    }
    return false;
  }

  // Resize adoption (prodigy/neuron/resize.adoption.h decides; this
  // performs). One resize per container at a time; the newest different
  // request waits behind it, and the same deltaID is the same resize.
  static ProdigyResizeGrant currentResizeGrant(const Container *container)
  {
    return {uint16_t(applicationSharedCPUCoreHint(container->plan.config)),
            uint32_t(applicationRequestedCPUMillis(container->plan.config)),
            container->plan.config.memoryMB, container->plan.config.storageMB};
  }

  void resizeContainerFromBrain(Container *container, const BrainContainerResize& resize)
  {
    ApplicationConfig target = container->plan.config;
    applicationApplyCPUCoreTarget(target, resize.cores);
    ProdigyWire::ResourceDelta request = {};
    // A Brain that assigns no deltaID gets a Neuron-local one.
    request.deltaID = resize.deltaID != 0 ? resize.deltaID : (uint64_t(1) << 63) | ++container->resizeLocalDeltaSequence;
    request.cpuMode = applicationUsesSharedCPUs(target) ? ProdigyWire::ResourceDeltaCPUMode::shared
                                                       : ProdigyWire::ResourceDeltaCPUMode::dedicated;
    request.nLogicalCores = resize.cores;
    request.cpuMillis = uint32_t(applicationRequestedCPUMillis(target));
    request.memoryMB = resize.memoryMB;
    // The request states the real target of every dimension; the
    // Neuron's own step never shrinks a storage partition.
    request.storageMB = resize.storageMB;
    if (request.cpuMode == ProdigyWire::ResourceDeltaCPUMode::dedicated && container->plan.config.nLogicalCores > 0)
    {
      // A dedicated range always grows or shrinks from its low core
      // (applyContainerCPUCoreTarget), so the target range is known
      // before the container is asked.
      request.lowCPU = container->lcores[0];
      request.highCPU = uint16_t(container->lcores[0] + resize.cores - 1);
    }
    request.isDownscale = resize.isDownscale;
    request.graceSeconds = resize.graceSeconds;
    admitContainerResize(container, request, resize.observationVersion);
  }

  void pendingContainerLaunchSettled(uint128_t uuid, ApplicationLifetime lifetime) override
  {
    auto live = containers.find(uuid);
    // The launch started from its own copy of the plan.
    if (live != containers.end()) relabelContainerPlan(live->second->plan, lifetime);
    auto pending = pendingContainerResizes.find(uuid);
    if (pending == pendingContainerResizes.end()) return;
    const BrainContainerResize resize = pending->second;
    pendingContainerResizes.erase(pending);
    // A launch that failed or was killed has nothing to resize.
    if (live != containers.end() && !live->second->pendingDestroy && !isContainerLaunchRetired(uuid))
      resizeContainerFromBrain(live->second, resize);
  }

  void admitContainerResize(Container *container, const ProdigyWire::ResourceDelta& request, uint8_t observationVersion)
  {
    switch (container->resize.admit(request, observationVersion))
    {
      case ProdigyResizeAdoptionQueue::Admission::start:
        {
          performContainerResizeAction(container,
              container->resize.current.begin(request, currentResizeGrant(container), container->resizeDeclaration,
                                             container->resizeDeclarationSeen, container->plan.config.backgroundChildMemoryPercent));
          break;
        }
      case ProdigyResizeAdoptionQueue::Admission::coalesced:
        {
          // A re-send of the resize being asked asks the container again;
          // the hub repeats its latest answer. Nothing is applied twice.
          if (container->resize.current.request.deltaID == request.deltaID &&
              container->resize.current.stage == ProdigyResizeAdoption::Stage::asking)
            sendContainerResizeRequest(container);
          break;
        }
      case ProdigyResizeAdoptionQueue::Admission::queued:
        {
          break;
        }
      case ProdigyResizeAdoptionQueue::Admission::finished:
        {
          replyContainerResize(container, container->resize.finishedReply, container->resize.finishedDeltaID);
          break;
        }
    }
  }

  void sendContainerResizeRequest(Container *container)
  {
    String payload;
    if (ProdigyWire::serializeResourceDelta(payload, container->resize.current.request) &&
        ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::resourceDelta, payload) &&
        streamIsActive(container))
    {
      Ring::queueSend(container);
    }
  }

  void armContainerResizeTimer(Container *container, uint16_t seconds)
  {
    cancelContainerResizeTimer(container);
    TimeoutPacket *timer = new TimeoutPacket();
    timer->identifier = container->plan.uuid;
    timer->flags = uint64_t(NeuronTimeoutFlags::resizeAdoptionTimeout);
    timer->originator = this;
    timer->setTimeoutMs(int64_t(seconds) * 1000);
    container->resourceDeltaTimer = timer;
    Ring::queueTimeout(timer);
  }

  static void cancelContainerResizeTimer(Container *container)
  {
    if (container->resourceDeltaTimer)
    {
      Ring::queueCancelTimeout(container->resourceDeltaTimer);
      container->resourceDeltaTimer = nullptr;
    }
  }

  void performContainerResizeAction(Container *container, ProdigyResizeAdoption::Action action)
  {
    ProdigyResizeAdoption& resize = container->resize.current;
    if (action.cancelTimer) cancelContainerResizeTimer(container);
    if (action.revert)
    {
      String failure;
      if (!ContainerManager::revertContainerResizeGrant(container, resize.previous.cores, resize.previous.memoryMB, &failure))
        basics_log("neuron resize revert failed uuid=%llu deltaID=%llu reason=%s\n",
                   (unsigned long long)container->plan.uuid, (unsigned long long)resize.request.deltaID, failure.c_str());
    }
    if (action.send) sendContainerResizeRequest(container);
    if (action.armTimer) armContainerResizeTimer(container, resize.timeoutSeconds);
    if (action.reply) replyContainerResize(container, action, resize.request.deltaID);
    if (action.apply)
    {
      const ProdigyResizeGrant target = resize.target();
      const uint128_t uuid = container->plan.uuid;
      const uint64_t deltaID = resize.request.deltaID;
      ContainerManager::applyContainerResizeGrant(container, target.cores, target.memoryMB,
          std::max(target.storageMB, container->plan.config.storageMB),
          [this, uuid, deltaID](bool ok, const String& failure) {
            auto it = containers.find(uuid);
            if (it == containers.end() || !it->second->resize.active ||
                it->second->resize.current.request.deltaID != deltaID) return;
            if (!ok)
            {
              String text = failure;
              basics_log("neuron adjustContainerResources failed uuid=%llu deltaID=%llu reason=%s\n",
                         (unsigned long long)uuid, (unsigned long long)deltaID,
                         text.size() ? text.c_str() : "unknown");
            }
            performContainerResizeAction(it->second, it->second->resize.current.applied(ok, failure));
          });
    }
    if (action.finished)
    {
      ProdigyResizeAdoptionQueue::Queued next = {};
      if (container->resize.finish(action, next))
        performContainerResizeAction(container,
            container->resize.current.begin(next.request, currentResizeGrant(container), container->resizeDeclaration,
                                             container->resizeDeclarationSeen, container->plan.config.backgroundChildMemoryPercent));
    }
  }

  // The reply carries what the cgroup and backing hold. Version 1 (an older
  // Brain) hears only the final result.
  void replyContainerResize(Container *container, const ProdigyResizeAdoption::Action& action, uint64_t deltaID)
  {
    const uint8_t version = container->resize.currentObservationVersion;
    if (version == 0 || brain == nullptr) return;
    if (version == 1 && action.outcome == ProdigyResizeOutcome::deferred) return;
    const ProdigyResizeGrant held = currentResizeGrant(container);
    if (version == 1)
      Message::construct(brain->wBuffer, NeuronTopic::adjustContainerResources, uint8_t(1),
          container->plan.uuid, held.cores, held.memoryMB, held.storageMB, uint8_t(action.granted));
    else
    {
      String reason = {};
      reason.assign(action.reason.substr(0, std::min<uint64_t>(action.reason.size(),
          ProdigyIngressValidation::containerResourceObservationReasonMaxBytes), Copy::yes));
      Message::construct(brain->wBuffer, NeuronTopic::adjustContainerResources,
          ProdigyIngressValidation::containerResourceObservationResizeAdoptionVersion,
          container->plan.uuid, held.cores, held.memoryMB, held.storageMB, uint8_t(action.granted),
          deltaID, uint8_t(action.outcome), uint8_t(action.reasonCode), reason);
    }
    if (streamIsActive(brain)) Ring::queueSend(brain);
  }

  static constexpr uint64_t containerControlCapabilities = ProdigyNeuronCapabilityCredentialFailing |
      ProdigyNeuronCapabilityApplicationMetrics | ProdigyNeuronCapabilityPairingHandover | ProdigyNeuronCapabilityClientHandover;

  static void appendContainerControlPong(Container *container)
  {
    String capabilities = {};
    ProdigyWire::Writer(capabilities).u64(containerControlCapabilities);
    (void)ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::pong, capabilities);
    container->controlCapabilitiesTold = containerControlCapabilities;
  }

  void containerHandler(Container *container, Message *message)
  {
    uint8_t *args = message->args;
    uint8_t *terminal = message->terminal();

    if (ProdigyIngressValidation::validateContainerPayloadForNeuron(message->topic, args, terminal) == false)
    {
      noteContainerControlAbsent(container, ProdigyContainerControlAbsence::refusedFrame, 0);
      queueCloseIfActive(container);
      return;
    }

    ContainerTopic topic = (ContainerTopic)message->topic;
    verboseNeuronSocketLog("neuron containerHandler uuid=%llu topic=%u size=%u\n",
                           (unsigned long long)container->plan.uuid,
                           unsigned(message->topic),
                           unsigned(message->size));

    switch (topic)
    {
      case ContainerTopic::ping:
        {
          appendContainerControlPong(container);
          if (streamIsActive(container))
          {
            Ring::queueSend(container);
          }

          break;
        }
      case ContainerTopic::pong:
        {

          break;
        }
      case ContainerTopic::recoveryProgress:
        {
          ProdigyRecoveryProgress frame = {};
          if (!ProdigyWire::deserializeRecoveryProgressPayload(args, uint64_t(terminal - args), frame)) break;
          noteContainerRecoveryProgress(container, frame, Time::now<TimeResolution::ms>());
          break;
        }
      case ContainerTopic::credentialFailing:
        {
          ProdigyCredentialFailure failure = {};
          if (ProdigyWire::deserializeCredentialFailurePayload(args, uint64_t(terminal - args), failure))
            noteContainerCredentialFailure(container, std::move(failure));
          break;
        }
      case ContainerTopic::applicationMetrics:
        {
          // Validated above: empty, or requestID(8) and well-formed metrics.
          if (args == terminal)
          {
            container->offersApplicationMetrics = true;
            break;
          }
          uint64_t requestID = 0;
          (void)ProdigyWire::Reader(args, sizeof(requestID)).u64(requestID);
          if (requestID == 0 || requestID != container->applicationMetricsRequestID) break;
          container->applicationMetricsRequestID = 0;
          String metrics = {};
          metrics.setInvariant(args + sizeof(requestID), uint64_t(terminal - args) - sizeof(requestID));
          queueApplicationMetricsToBrain(container->plan.uuid, requestID, metrics);
          break;
        }
      case ContainerTopic::pairingHandover:
        {
          // Validated above: empty, or the retiring secret.
          if (args == terminal) container->takesPairingHandovers = true;
          else queuePairingHandoverAnswerToBrain(container->plan.uuid, prodigyReadPairingHandoverField<uint128_t>(args), true);
          break;
        }
      case ContainerTopic::cousinProgress:
        {
          // Validated above. The container repeats it, so nothing is kept.
          String body = {};
          body.setInvariant(args, uint64_t(terminal - args));
          queueCousinProgressToBrain(container->plan.uuid, body);
          break;
        }
      case ContainerTopic::clientHandover:
        {
          // Validated above: empty, or the clients that are left.
          ProdigyContainerClientHandover& handover = container->clientHandover;
          const int64_t nowMs = containerControlNowMs();
          if (args == terminal)
          {
            // Said once per connection: the last one may have ended before
            // the request was read.
            handover.declared = true;
            if (handover.startedAtMs != 0 && handover.state(nowMs) == ProdigyClientHandover::State::running)
              sendClientHandover(container, handover.perSecond, handover.leftMs(nowMs));
            break;
          }
          uint32_t remaining = 0;
          (void)ProdigyWire::Reader(args, sizeof(remaining)).u32(remaining);
          if (handover.startedAtMs == 0 || remaining == handover.remaining) break;
          handover.remaining = remaining;
          queueClientHandoverStateToBrain(container->plan.uuid, handover.state(nowMs), remaining);
          break;
        }
      case ContainerTopic::panel:
        {
          // Validated above: requestID(8) and a well-formed answer.
          uint64_t requestID = 0;
          (void)ProdigyWire::Reader(args, sizeof(requestID)).u64(requestID);
          auto& asked = container->panelRequestIDs;
          const auto it = std::find(asked.begin(), asked.end(), requestID);
          if (it == asked.end()) break;
          asked.erase(it);
          String answer = {};
          answer.setInvariant(args + sizeof(requestID), uint64_t(terminal - args) - sizeof(requestID));
          queuePanelAnswerToBrain(container->plan.uuid, requestID, answer);
          break;
        }
      case ContainerTopic::healthy:
        {
          // Validated above: empty, or the resize adoption declaration.
          (void)ProdigyWire::deserializeResizeAdoptionDeclaration(args, uint64_t(terminal - args), container->resizeDeclaration);
          container->resizeDeclarationSeen = true;
          // A pending resize is asked again, with its deltaID, after the
          // ready frame of every new container connection; one that waited
          // for the first ready frame starts now.
          if (container->resize.active)
            performContainerResizeAction(container, container->resize.current.containerReady(container->resizeDeclaration));
          container->noteHealthyReported();
          if (!containerTCPListenersProven(container)) break;
          acceptContainerHealthy(container);
          break;
        }
      case ContainerTopic::runtimeReady:
        {
          if (!container->plan.runtimeReady)
            prodigyTraceContainerStage("neuron-runtime-ready", container->plan.config.deploymentID(), container->plan.uuid);
          container->plan.runtimeReady = true;

          bool controllingBrainActive = (brain != nullptr && streamIsActive(brain));
          if (thisBrain != nullptr && (thisBrain->canControlNeurons() || controllingBrainActive == false))
          {
            thisBrain->noteLocalContainerRuntimeReady(container->plan.uuid);
          }

          if (brain)
          {
            Message::construct(brain->wBuffer, NeuronTopic::containerRuntimeReady, container->plan.uuid);
            if (controllingBrainActive)
            {
              Ring::queueSend(brain);
            }
          }

          break;
        }
      case ContainerTopic::statefulMemberRetired:
        {
          ProdigyStatefulMemberRetirementAck ack = {};
          if (ProdigyWire::deserializeStatefulMemberRetirementAckPayload(args, uint64_t(terminal - args), ack))
            (void)relayStatefulMemberRetirementAck(container, ack);
          break;
        }
      case ContainerTopic::taskResult:
        {
          if (container->plan.config.type != ApplicationType::task)
          {
            queueCloseIfActive(container);
            break;
          }
          if (uint64_t(terminal - args) > prodigyTaskResultMaxBytes)
          {
            queueCloseIfActive(container);
            break;
          }
          container->taskResult.assign(reinterpret_cast<const char *>(args), uint64_t(terminal - args));
          break;
        }
      case ContainerTopic::statistics:
        {
          // [metricKey(8) metricValue(8)]...
          // Forward container runtime metrics to the controlling brain with identity metadata.
          // Capture local opt-in even when the Brain has yet to reconnect.
          uint32_t headerOffset = 0;
          if (brain)
          {
            headerOffset = Message::appendHeader(brain->wBuffer, NeuronTopic::containerStatistics);
            Message::append(brain->wBuffer, container->plan.config.deploymentID());
            Message::append(brain->wBuffer, container->plan.uuid);
            Message::append(brain->wBuffer, Time::now<TimeResolution::ms>());
          }

          while (args < terminal)
          {
            if (size_t(terminal - args) < (sizeof(uint64_t) * 2))
            {
              break;
            }

            uint64_t metricKey = 0;
            uint64_t metricValue = 0;

            Message::extractArg<ArgumentNature::fixed>(args, metricKey);
            Message::extractArg<ArgumentNature::fixed>(args, metricValue);

            if (!brain) continue;
            Message::append(brain->wBuffer, metricKey);
            Message::append(brain->wBuffer, metricValue);
          }

          if (!brain) break;
          Message::finish(brain->wBuffer, headerOffset);
          if (streamIsActive(brain))
          {
            Ring::queueSend(brain);
          }

          break;
        }
      case ContainerTopic::statefulStoreReseed:
        {
          String encoded; Message::extractToStringView(args, encoded);
          (void)relayStatefulStoreReseed(container, encoded, args == terminal);
          break;
        }
      case ContainerTopic::statefulStoreSourceCut:
        {
          String encoded = {}; Message::extractToStringView(args, encoded);
          ProdigyStatefulStoreSourceCut cut = {};
          NeuronBrainControlStream *stream = brain;
          if (args != terminal || !stream || !BitseryEngine::deserializeSafe(encoded, cut) ||
              !cut.response || !prodigyStatefulStoreSourceCutValid(cut) ||
              cut.sourceContainerUUID != container->plan.uuid ||
              cut.sourceDeploymentID != container->plan.config.deploymentID() ||
              cut.applicationID != container->plan.config.applicationID ||
              cut.shardGroup != container->plan.shardGroup || cut.nShardGroups != container->plan.nShardGroups ||
              cut.sourceClusterUUID != controlTransportCredentials.self.clusterUUID ||
              !controlPeerCurrentlyAuthorized(stream->tlsPeerUUID) ||
              !transportPeerProjectionControlCurrent(stream, stream->ioGeneration, stream->tlsPeerUUID)) break;
          Message::construct(stream->wBuffer, NeuronTopic::statefulStoreSourceCut, container->plan.uuid, encoded);
          Ring::queueSend(stream);
          break;
        }
      case ContainerTopic::resourceDelta:
        {
          // The container's answer; ingress refused a request phase.
          ProdigyWire::ResourceDelta answer = {};
          if (ProdigyWire::deserializeResourceDelta(args, uint64_t(terminal - args), answer) && container->resize.active &&
              !container->resizeHeldByUpdate())
            performContainerResizeAction(container, container->resize.current.answer(answer));
          break;
        }
      case ContainerTopic::credentialsRefresh:
        {
          CredentialApplyAck result;
          const bool hasTypedAck = args < terminal &&
                                   ProdigyWire::deserializeCredentialApplyAckFramePayload(args, uint64_t(terminal - args), result);
          if (args < terminal && hasTypedAck == false)
          {
            break;
          }

          const bool controllingBrainActive = brain != nullptr && streamIsActive(brain);
          if (hasTypedAck && thisBrain != nullptr && thisBrain->canControlNeurons())
          {
            // The local master owns this receipt. Keep the one-shot container
            // ACK independent from the replaceable loopback control stream.
            thisBrain->noteLocalContainerCredentialApplyAck(container->plan.uuid, result);
            break;
          }

          if (brain)
          {
            if (hasTypedAck)
            {
              String serializedAck;
              serializedAck.setInvariant(args, uint64_t(terminal - args));
              Message::construct(brain->wBuffer, NeuronTopic::refreshContainerCredentials, container->plan.uuid, serializedAck);
            }
            else
            {
              Message::construct(brain->wBuffer, NeuronTopic::refreshContainerCredentials, container->plan.uuid);
            }
            if (controllingBrainActive)
            {
              Ring::queueSend(brain);
            }
          }

          break;
        }
      // case ContainerTopic::flag: // container changes its flag values (these only need to reside locally, because if the machine failed it'd start from scratch)
      // {
      // 	// flagIndex(8) flagValue(8)

      // 	uint64_t index;
      // 	Message::extractArg<ArgumentNature::fixed>(args, index);

      // 	uint64_t value;
      // 	Message::extractArg<ArgumentNature::fixed>(args, value);

      // 	if (index < container->plan.flags.size()) container->plan.flags[index] = value;

      // 	break;
      // }
      case ContainerTopic::statefulStoreProofRecovery:
        {
          String encoded = {}; Message::extractToStringView(args, encoded);
          ProdigyStatefulStoreProofRecovery response = {};
          NeuronBrainControlStream *stream = brain;
          if (args != terminal || !stream || !BitseryEngine::deserializeSafe(encoded, response) ||
              !response.response || !prodigyStatefulStoreProofRecoveryValid(response) ||
              response.authority.targetContainerUUID != container->plan.uuid ||
              response.authority.targetDeploymentID != container->plan.config.deploymentID() ||
              response.authority.targetClusterUUID != controlTransportCredentials.self.clusterUUID ||
              !statefulStoreProofControlCurrent(stream,
                  prodigyStatefulStoreSeedPrimaryIsLocal(response.authority))) break;
          Message::construct(stream->wBuffer, NeuronTopic::statefulStoreProofRecovery, encoded);
          Ring::queueSend(stream);
          break;
        }
      case ContainerTopic::statefulStoreReceipt:
        {
          String encoded = {}; Message::extractToStringView(args, encoded);
          ProdigyStatefulStoreReceipt receipt = {};
          NeuronBrainControlStream *stream = brain;
          // Bind the observation to the local control socket.  The Brain
          // independently fences its cache to this Neuron incarnation.
          if (args != terminal || !stream || !BitseryEngine::deserializeSafe(encoded, receipt) ||
              !prodigyStatefulStoreReceiptValid(receipt) || receipt.localContainerUUID != container->plan.uuid ||
              receipt.deploymentID != container->plan.config.deploymentID() ||
              receipt.localClusterUUID != controlTransportCredentials.self.clusterUUID ||
              !statefulStoreProofControlCurrent(stream, receipt.usesLocalSeedPairing())) break;
          Message::construct(stream->wBuffer, NeuronTopic::statefulStoreReceipt, encoded);
          Ring::queueSend(stream);
          break;
        }
      default:
        break;
    }
  }

  void armInventoryRetry()
  {
    if (!streamIsActive(brain) || inventoryRetryTickQueued) return;
    inventoryRetryTick.clear();
    inventoryRetryTick.originator = this;
    inventoryRetryTick.setTimeoutMs(5'000);
    inventoryRetryTickQueued = true;
    Ring::queueTimeout(&inventoryRetryTick);
  }

  bool appendContainerDownloadRequests(String& outbound)
  {
    bool appended = false;
    while (requestedContainerDownloads < std::min<size_t>(maximumRequestedContainerDownloads, containerDownloadOrder.size()))
    {
      Message::construct(outbound, NeuronTopic::requestContainerBlob, containerDownloadOrder[requestedContainerDownloads]);
      requestedContainerDownloads += 1;
      appended = true;
    }
    return appended;
  }

  // Without an active stream, the next one's first frames ask.
  void requestContainerDownloads(void)
  {
    if (brain != nullptr && streamIsActive(brain) && appendContainerDownloadRequests(brain->wBuffer))
    {
      Ring::queueSend(brain);
    }
  }

  void downloadContainer(CoroutineStack *coro, uint64_t deploymentID) override
  {
    bool alreadyPending = pendingContainerDownloads.contains(deploymentID);

    if (pendingContainerDownloads.hasEntryFor(deploymentID, coro) == false)
    {
      pendingContainerDownloads.insert(deploymentID, coro);
    }

    if (alreadyPending == false)
    {
      PRODIGY_DEBUG_LOG("neuron downloadContainer request deploymentID=%llu brainPresent=%d brainActive=%d pendingCount=%llu pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d fd=%d fslot=%d\n",
                   (unsigned long long)deploymentID,
                   int(brain != nullptr),
                   int(streamIsActive(brain)),
                   (unsigned long long)pendingContainerDownloads.size(),
                   int(brain ? brain->pendingSend : 0),
                   int(brain ? brain->pendingRecv : 0),
                   int(brain ? brain->isTransportNegotiated() : 0),
                   int(brain ? brain->tlsPeerVerified : 0),
                   (brain ? brain->fd : -1),
                   (brain ? brain->fslot : -1));
      PRODIGY_DEBUG_FLUSH();
      containerDownloadOrder.push_back(deploymentID);
      requestContainerDownloads();
    }
  }

  // A container-download waiter is embedded in the suspended spinContainer
  // coroutine frame. Resuming its sole continuation may complete and destroy
  // that frame, so the wake path must not read the waiter again afterward.
  static void resumeContainerDownloadWaiter(CoroutineStack *waiter)
  {
    if (waiter == nullptr || waiter->suspended.empty())
    {
      return;
    }
    coroutine_handle<> continuation = waiter->suspended.back();
    waiter->suspended.pop_back();
    continuation.resume();
  }

  void resumeStoredContainerDownload(uint64_t deploymentID)
  {
    auto pendingIt = pendingContainerDownloads.find(deploymentID);
    if (pendingIt == pendingContainerDownloads.end())
    {
      return;
    }

    Vector<CoroutineStack *> toResume = std::move(pendingIt->second);
    pendingContainerDownloads.erase(pendingIt);
    if (auto turn = std::find(containerDownloadOrder.begin(), containerDownloadOrder.end(), deploymentID);
        turn != containerDownloadOrder.end())
    {
      if (size_t(turn - containerDownloadOrder.begin()) < requestedContainerDownloads) requestedContainerDownloads -= 1;
      containerDownloadOrder.erase(turn);
    }
    requestContainerDownloads();
    bytell_hash_set<CoroutineStack *> resumed;
    for (CoroutineStack *coro : toResume)
    {
      if (coro != nullptr && resumed.contains(coro) == false)
      {
        resumed.emplace(coro);
        resumeContainerDownloadWaiter(coro);
      }
    }
  }

  struct PendingReceivedContainerArtifact {
    NeuronBrainControlStream *stream = nullptr;
    uint64_t streamGeneration = 0;
    uint128_t peerUUID = 0;
    uint64_t deploymentID = 0;
    String blob = {};
    String failure = {};
    ContainerStore::PreparedAppArtifact prepared = {};
  };

  bool receivedArtifactSourceIsCurrent(const PendingReceivedContainerArtifact& operation) const
  {
    NeuronBrainControlStream *stream = operation.stream;
    if (brain != stream || stream == nullptr || stream->ioGeneration != operation.streamGeneration ||
        streamIsActive(stream) == false || stream->tlsPeerUUID != operation.peerUUID)
    {
      return false;
    }
    return stream->transportEncryptionEnabled() == false ||
           (stream->isTransportNegotiated() && stream->tlsPeerVerified);
  }

  // The default deliberately has no policy effect.  The focused artifact unit
  // uses this terminal Ring callback to distinguish a completed stale worker
  // from a merely queued one while keeping its store outside /containers.
  virtual void receivedContainerArtifactFinished(uint64_t, bool, bool) {}

  void finishReceivedContainerArtifact(const PendingReceivedContainerArtifact& operation, bool adopted)
  {
    receivedContainerArtifactFinished(operation.deploymentID, adopted, receivedArtifactSourceIsCurrent(operation));
  }

  // The image arrived, but this machine cannot keep it: no room, a store that
  // turned read-only, or bytes that are no image. The next copy would meet
  // the same, and closing the stream for it would take every other command to
  // this machine down each time. So every waiter resumes without the image,
  // and its launch or update reports the failure to the Brain.
  void settleContainerDownloadAfterArtifactFailure(const PendingReceivedContainerArtifact& operation)
  {
    if (receivedArtifactSourceIsCurrent(operation) == false) return;
    String reason = operation.failure;
    std::fprintf(stderr, "neuron requestContainerBlob image not stored deploymentID=%llu noSpaceForBytes=%llu reason=%s\n",
                 (unsigned long long)operation.deploymentID,
                 (unsigned long long)(operation.prepared.downloadBlocked ? operation.prepared.retrySpace : 0),
                 reason.c_str());
    resumeStoredContainerDownload(operation.deploymentID);
  }

  // Images that arrived while other artifacts held the whole worker: at most
  // one per deployment, and only while a launch waits for it. Each came in
  // one control frame, so what is held never exceeds
  // maximumRequestedContainerDownloads times ProdigyWire::maxControlFrameBytes.
  bytell_hash_map<uint64_t, std::shared_ptr<PendingReceivedContainerArtifact>> receivedArtifactsAwaitingAdmission;

  // Closing the stream would cost the Brain every launch on this machine, and
  // the next stream would meet the same full worker.
  void holdReceivedArtifactUntilAdmitted(const std::shared_ptr<PendingReceivedContainerArtifact>& operation)
  {
    if (pendingContainerDownloads.contains(operation->deploymentID) == false) return;
    auto held = receivedArtifactsAwaitingAdmission.find(operation->deploymentID);
    if (held != receivedArtifactsAwaitingAdmission.end() && receivedArtifactSourceIsCurrent(*held->second)) return;
    receivedArtifactsAwaitingAdmission.insert_or_assign(operation->deploymentID, operation);
    artifactIO->whenAdmissionMayChange(
        [this, lifetime = std::weak_ptr(asyncOperationLifetime), waiting = std::weak_ptr(operation)](bool available) {
          const auto operation = waiting.lock();
          if (lifetime.expired() || operation == nullptr) return;
          receivedArtifactsAwaitingAdmission.erase(operation->deploymentID);
          // The next stream asks for the image again.
          if (receivedArtifactSourceIsCurrent(*operation) == false) return;
          if (!available || submitReceivedContainerArtifact(operation) == false) queueCloseIfActive(operation->stream);
        });
  }

  bool queueReceivedContainerArtifact(NeuronBrainControlStream *stream, uint64_t deploymentID, String&& blob)
  {
    if (artifactIO == nullptr || stream == nullptr || streamIsActive(stream) == false ||
        blob.size() == 0 || blob.size() > ProdigyArtifactIO::maximumBytes)
    {
      return false;
    }

    auto operation = std::make_shared<PendingReceivedContainerArtifact>();
    operation->stream = stream;
    operation->streamGeneration = stream->ioGeneration;
    operation->peerUUID = stream->tlsPeerUUID;
    operation->deploymentID = deploymentID;
    operation->blob = std::move(blob);
    return submitReceivedContainerArtifact(operation);
  }

  bool submitReceivedContainerArtifact(const std::shared_ptr<PendingReceivedContainerArtifact>& operation)
  {
    const uint64_t bytes = operation->blob.size();
    const ProdigyArtifactIO::Admission admission = artifactIO->admission(bytes);
    if (admission == ProdigyArtifactIO::Admission::jobCapacity || admission == ProdigyArtifactIO::Admission::byteCapacity)
    {
      holdReceivedArtifactUntilAdmitted(operation);
      return true;
    }
    return artifactIO->submit(
        bytes,
        [operation] {
          String digest = {};
          if (!prodigyComputeSHA256Hex(operation->blob, digest, &operation->failure) ||
              !ContainerStore::prepareDownloadedAppArtifact(operation->prepared, operation->deploymentID,
                  ".neuron-incoming.XXXXXX"_ctv, operation->blob, digest, operation->blob.size(),
                  operation->failure)) return;
          operation->blob.reset();
        },
        [this, operation] {
          if (operation->prepared.prepared == false || receivedArtifactSourceIsCurrent(*operation) == false)
          {
            finishReceivedContainerArtifact(*operation, false);
            settleContainerDownloadAfterArtifactFailure(*operation);
            (void)artifactIO->continueWith(
                [operation] { ContainerStore::discardPreparedAppArtifact(operation->prepared); },
                [] {},
                [operation](std::exception_ptr) {});
            return;
          }

          // The first worker has only written a verified stage. Publication
          // receives a second, current-stream authorization on the Ring.
          const bool queued = artifactIO->continueWith(
              [operation] {
                if (ContainerStore::publishPreparedAppArtifact(operation->prepared, &operation->failure) == false)
                {
                  const bool blocked = operation->prepared.downloadBlocked;
                  const uint64_t threshold = operation->prepared.retrySpace;
                  ContainerStore::discardPreparedAppArtifact(operation->prepared);
                  operation->prepared.downloadBlocked = blocked;
                  operation->prepared.retrySpace = threshold;
                  return;
                }
              },
              [this, operation] {
                if (operation->prepared.published == false || receivedArtifactSourceIsCurrent(*operation) == false ||
                    ContainerStore::adoptPreparedAppArtifact(operation->prepared) == false)
                {
                  std::fprintf(stderr, "neuron requestContainerBlob publish not adopted deploymentID=%llu\n",
                             (unsigned long long)operation->deploymentID);
                  if (operation->prepared.published)
                  {
                    (void)artifactIO->continueWith(
                        [operation] { ContainerStore::discardPreparedAppArtifact(operation->prepared); },
                        [] {},
                        [operation](std::exception_ptr) {});
                  }
                  if (operation->prepared.published) ContainerRegistry::destroyUnreferencedImage(operation->deploymentID);
                  finishReceivedContainerArtifact(*operation, false);
                  settleContainerDownloadAfterArtifactFailure(*operation);
                  return;
                }
                resumeStoredContainerDownload(operation->deploymentID);
                ContainerRegistry::destroyUnreferencedImage(operation->deploymentID);
                finishReceivedContainerArtifact(*operation, true);
              },
              [this, operation](std::exception_ptr) {
                std::fprintf(stderr, "neuron requestContainerBlob publish worker failed deploymentID=%llu\n",
                           (unsigned long long)operation->deploymentID);
                finishReceivedContainerArtifact(*operation, false);
                settleContainerDownloadAfterArtifactFailure(*operation);
              });
          if (queued == false)
          {
            std::fprintf(stderr, "neuron requestContainerBlob publish continuation rejected deploymentID=%llu\n",
                       (unsigned long long)operation->deploymentID);
            // The worker is stopping for the next Neuron, which asks again.
            if (receivedArtifactSourceIsCurrent(*operation)) queueCloseIfActive(operation->stream);
          }
        },
        [this, operation](std::exception_ptr) {
          std::fprintf(stderr, "neuron requestContainerBlob worker failed deploymentID=%llu\n",
                     (unsigned long long)operation->deploymentID);
          finishReceivedContainerArtifact(*operation, false);
          settleContainerDownloadAfterArtifactFailure(*operation);
          (void)artifactIO->continueWith(
              [operation] { ContainerStore::discardPreparedAppArtifact(operation->prepared); },
              [] {},
              [operation](std::exception_ptr) {});
        });
  }

  // Keep live container processes and their mounts intact.  The replacement
  // Neuron re-registers and stateUpload re-adopts them before scheduling any
  // new work; this is deliberately an exec, not a Neuron restart/teardown.
  virtual bool quiesceProcessForBundleExec(void)
  {
    return true;
  }

  ProdigyArtifactIO *containerArtifactIO(void) override
  {
    return artifactIO.get();
  }

  bool prepareStorageForBundleExec(String& failure) override
  {
    // No new grant or walk may start after the last successful probe. A walk
    // that runs is cut short, because every storage step waits for it now.
    // Keep probing a running worker until it finishes or a mount goes silent.
    storageSteps.pauseDispatch(true);
    if (storageTelemetryIO) storageTelemetryIO->pauseDispatch(true);
    stopStorageTelemetry.store(true, std::memory_order_relaxed);
    storageChecksPaused = !storageSteps.running() && (!storageTelemetryIO || !storageTelemetryIO->running());
    if (storageChecksPaused && storageChecksRunning()) driveStorageCheck();
    String mount = storageSteps.blockedMount();
    if (mount.empty() && storageTelemetryIO) mount = storageTelemetryIO->blockedMount();
    failure.clear();
    if (!mount.empty())
    {
      failure.snprintf<"storage work has not returned on {}"_ctv>(mount);
      return false;
    }
    return storageChecksPaused && !storageChecksRunning();
  }

  void resumeStorageChecksAfterCancelledExec() override
  {
    storageChecksPaused = false;
    // Before the queues resume, or the next walk ends at once.
    stopStorageTelemetry.store(false, std::memory_order_relaxed);
    storageSteps.pauseDispatch(false);
    if (storageTelemetryIO) storageTelemetryIO->pauseDispatch(false);
  }

  bool quiesceArtifactIOForBundleExec(void) override
  {
    storageChecksPaused = true;
    const bool storageReady = storageSteps.quiesceForExec();
    if (storageChecksRunning()) driveStorageCheck();
    stopStorageTelemetry.store(true, std::memory_order_relaxed);
    const bool artifactsReady = !artifactIO || artifactIO->quiesceForExec();
    const bool storageTelemetryReady = !storageTelemetryIO || storageTelemetryIO->quiesceForExec();
    const bool ringsReady = !switchboard || switchboard->quiesceRingPreparationForExec();
    return storageReady && !storageChecksRunning() && artifactsReady && storageTelemetryReady && ringsReady;
  }

  // The successor adopts the connections when it reads what this image writes:
  // then only the ring operations end here, and the sockets and their bytes
  // stay. Otherwise the connections close and the successor dials again.
  bool quiesceContainerControlSocketsForBundleExec(bool successorAdopts) override
  {
    bundleExecQuiescing = true;
    bundleExecKeepsContainerControls = successorAdopts;
    bool drained = true;
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container == nullptr)
      {
        continue;
      }
      if (Ring::socketIsClosing(container))
      {
        drained = false;
        continue;
      }
      if (rawStreamIsActive(container) == false)
      {
        continue;
      }
      // A slot of this ring ends with it; only a descriptor can be passed on.
      if (successorAdopts && container->isFixedFile == false && container->pendingDestroy == false)
      {
        // Every operation completes with the bytes it moved, or with
        // -ECANCELED and none. A send queued meanwhile is cancelled again.
        if (Ring::socketHasLifetimeOperations(dynamic_cast<void *>(container)))
        {
          drained = false;
          Ring::queueCancelAll(container);
        }
        continue;
      }
      drained = false;
      // The successor learns nothing of what is queued here. The process reads
      // what its socket takes now before it sees the end of the connection.
      if (container->isFixedFile == false && container->pendingDestroy == false && container->wBuffer.outstandingBytes() > 0)
      {
        if (Ring::socketHasLifetimeOperations(dynamic_cast<void *>(container)))
        {
          Ring::queueCancelAll(container);
          continue;
        }
        writeQueuedContainerControl(container);
      }
      Ring::queueCancelAll(container);
      Ring::queueClose(container);
    }
    return drained;
  }

  // No operation of the ring is outstanding, so the head of the queue is exact.
  static void writeQueuedContainerControl(Container *container)
  {
    while (container->wBuffer.outstandingBytes() > 0)
    {
      const ssize_t count = ::send(container->fd, container->wBuffer.pHead(), size_t(container->wBuffer.outstandingBytes()),
                                   MSG_DONTWAIT | MSG_NOSIGNAL);
      if (count < 0 && errno == EINTR) continue;
      if (count <= 0) return;
      container->consumeSentBytes(uint32_t(count), false);
    }
  }

  // The exec ends what this image knows of its containers, and a successor
  // that adopts nothing cannot be told.
  void reportUndeliveredContainerControls()
  {
    for (const auto& [uuid, container] : containers)
    {
      if (container == nullptr || container->pendingDestroy || container->pid <= 0) continue;
      deliverMissedContainerState(container);
      // The Brain tells the successor the holder status, the shard groups and
      // the resize again.
      const ProdigyUndeliveredContainerControl left(container->takeUndeliveredControlFrames());
      if (left.changes.empty() && left.wormholes.empty()) continue;
      std::fprintf(stderr, "neuron container %s uuid=%016llx%016llx did not take its latest pairings, credentials or wormholes before the update; restart it to renew them\n",
                   container->name.c_str(), (unsigned long long)(uuid >> 64), (unsigned long long)uuid);
    }
  }

  // After quiescence, in the turn that execs: seals what the successor needs
  // to continue every control connection and names the descriptors the exec
  // must keep, the carrier first. Nothing is passed on failure, and the
  // successor then dials every container.
  bool passContainerControlsForBundleExec(Vector<int>& descriptors)
  {
    descriptors.clear();
    descriptors.push_back(-1);
    ProdigyContainerControlHandover handover;
    handover.pid = ::getpid();
    if (!bundleExecKeepsContainerControls || !processStartTime(handover.pid, handover.startTime))
    {
      descriptors.clear();
      reportUndeliveredContainerControls();
      return false;
    }
    // Leaves room for the fixed part of every record.
    uint64_t room = ProdigyContainerControlExecCarrier::maximumBytes / 2;
    auto add = [&](ProdigyContainerControlRecord&& record) {
      const uint64_t bytes = record.received.size() + record.unsent.size() + record.sentPart.size() + 256;
      if (bytes > room || handover.records.size() >= ProdigyContainerControlHandover::maximumRecords) return;
      room -= bytes;
      if (record.fd >= 0) descriptors.push_back(record.fd);
      handover.records.push_back(std::move(record));
    };
    for (const auto& [uuid, container] : containers)
    {
      ProdigyContainerControlRecord record;
      if (container == nullptr || container->pendingDestroy) continue;
      if (!rawStreamIsActive(container)) deliverMissedContainerState(container);
      if (describeContainerControl(*container, record)) add(std::move(record));
    }
    // A container this image never adopted keeps its connection as well.
    for (const auto& [uuid, inherited] : inheritedContainerControls)
    {
      uint64_t startTime = 0;
      if (!containers.contains(uuid) && processStartTime(inherited.pid, startTime) && startTime == inherited.startTime)
        add(ProdigyContainerControlRecord(inherited));
    }

    String encoded;
    int carrier = -1;
    bool inheritable = !handover.records.empty() && BitseryEngine::serialize(encoded, handover) &&
        (carrier = ProdigyContainerControlExecCarrier::create(encoded)) >= 0 &&
        ProdigyContainerControlExecCarrier::makeInheritable(carrier);
    descriptors[0] = carrier;
    for (const int fd : descriptors)
    {
      const int flags = inheritable ? ::fcntl(fd, F_GETFD) : -1;
      if (inheritable && (flags < 0 || ::fcntl(fd, F_SETFD, flags & ~FD_CLOEXEC) != 0)) inheritable = false;
    }
    if (!inheritable)
    {
      if (!handover.records.empty())
        std::fprintf(stderr, "neuron could not pass on its container control connections; the successor reconnects\n");
      descriptors.clear();
      if (carrier >= 0) ::close(carrier);
      return false;
    }
    return true;
  }

  void exposeContainerControlsForBundleExec(Vector<int>& descriptors) override
  {
    if (passContainerControlsForBundleExec(descriptors) && !ProdigyContainerControlExecCarrier::exposeForExec(descriptors[0]))
      descriptors.clear();
  }

  static bool describeContainerControl(Container& container, ProdigyContainerControlRecord& record)
  {
    record.containerUUID = container.plan.uuid;
    record.pid = container.pid;
    if (!processStartTime(container.pid, record.startTime)) return false;
    prodigyAppendContainerControlAnnouncements(container, record.received);
    record.received.append(container.controlAdoptedBytes);
    record.received.append(container.rBuffer.pHead(), container.rBuffer.outstandingBytes());
    record.absence = container.controlAbsence;
    record.error = container.controlError;
    record.absentSinceMs = container.controlAbsentSinceMs;
    record.reportedReason.assign(container.controlReportedReason);
    record.capabilitiesTold = container.controlCapabilitiesTold;
    record.clientHandover = container.clientHandover;
    if (rawStreamIsActive(&container) == false)
    {
      record.unsent = container.takeUndeliveredControlFrames();
      return true;
    }
    record.unsent.append(container.wBuffer.pHead(), container.wBuffer.outstandingBytes());
    record.sentPart.assign(container.controlQueue.sentPart);
    struct stat info = {};
    if (container.isFixedFile || ::fstat(container.fd, &info) != 0) return false;
    record.fd = container.fd;
    record.socketInode = uint64_t(info.st_ino);
    return true;
  }

  void queueBundleExecRetry(uint32_t delayMs = 10)
  {
    if (bundleExecRetryTickQueued)
    {
      return;
    }
    bundleExecRetryTick.clear();
    bundleExecRetryTick.originator = this;
    bundleExecRetryTick.setTimeoutMs(delayMs);
    Ring::queueTimeout(&bundleExecRetryTick);
    bundleExecRetryTickQueued = true;
  }

  // Whether this Neuron did its part for the container's control connection:
  // it receives on one, there was none before the exec, or the process itself
  // refuses it. A fault of this Neuron or of the machine settles nothing.
  static bool containerControlSettled(Container *container)
  {
    return (streamIsActive(container) && (container->pendingRecv || container->controlReadHeld)) || container->controlAbsentBeforeExec ||
        prodigyContainerControlAbsenceIsTheProcess(container->controlAbsence);
  }

  Container *unsettledWorkerExecContainerControl() const
  {
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container && container->pid > 0 && !container->pendingDestroy && !containerControlSettled(container))
        return container;
    }
    return nullptr;
  }

  bool workerExecContainerControlsReady() const
  {
    return unsettledWorkerExecContainerControl() == nullptr;
  }

  bool retainBoundWorkerWormholes(const ProdigyBoundWorkerSwitchboardReset& proof)
  {
    const bool retired = !inheritedWorkerExecSnapshot;
    const auto& snapshot = retired ? retiredWorkerExecEvidence : inheritedWorkerExecSnapshot;
    if (!snapshot || snapshot->binding != proof.binding || !workerExecContainerControlsReady()) return false;
    const auto& expected = snapshot->endpoints;
    const auto& replicated = snapshot->replicatedEndpoints;
    if (expected.empty() && replicated.empty())
    {
      if (!proof.owners.owners.empty() || !proof.replicatedOwners.empty()) return false;
      Vector<Switchboard::RetainedWormholeEndpoint> local, remote;
      return !retired || !switchboard ||
          (switchboard->captureRetainedWormholeEndpoints(local, remote) && local.empty() && remote.empty());
    }
    if (!switchboard || (!retired && proof.replicatedOwners.size() != inheritedWorkerReplicatedOwnersTaken.size()))
      return false;

    const auto expectedOwners = inheritedEndpointUUIDs(*snapshot);
    if (proof.owners.owners.size() != expectedOwners.size()) return false;
    for (const auto& owner : proof.owners.owners)
    {
      const auto match = std::find_if(expected.begin(), expected.end(), [&](const WorkerExecEndpointProof& row) {
        return row.endpoint.containerUUID == owner.containerUUID &&
            row.endpoint.containerID == owner.containerID && row.endpoint.revision == owner.revision;
      });
      if (match == expected.end() || (!retired && !inheritedWorkerExecEndpointsTaken.contains(owner.containerUUID))) return false;
    }
    for (const auto& owner : proof.replicatedOwners)
    {
      const auto match = std::find_if(replicated.begin(), replicated.end(), [&](const auto& row) {
        return row.containerID == owner.containerID && row.revision == owner.revision;
      });
      if (match == replicated.end() || (!retired && !inheritedWorkerReplicatedOwnersTaken.contains(owner.containerID))) return false;
    }
    for (const auto& row : replicated)
      if (retired ? std::none_of(proof.replicatedOwners.begin(), proof.replicatedOwners.end(),
              [&](const auto& owner) { return owner.containerID == row.containerID; })
          : !inheritedWorkerReplicatedOwnersTaken.contains(row.containerID)) return false;
    auto rows = replicated;
    rows.reserve(expected.size() + replicated.size());
    for (const auto& row : expected) rows.push_back(row.endpoint);
    return switchboard->canRetainLocalWormholes(proof.owners, [this, &snapshot](const auto& owner) {
      return localSwitchboardWormholeOwner(findTrackedContainerByLocalID(owner.containerID), false, &*snapshot);
    }, proof.replicatedOwners, &rows, retired);
  }

  bool workerBundleResetCarrierCurrent(const ProdigyWorkerBundleTransitionBinding& binding) const
  {
    const auto *inherited = inheritedWorkerBundleResetBinding();
    const String& expected = inheritedWorkerExecResumedSource
        ? binding.sourceBundleSHA256 : binding.targetBundleSHA256;
    return inherited && *inherited == binding &&
        brain && controlTransportCredentials.enabled && !brain->transportLifecycleCandidate &&
        !brain->commandsRejected && !Ring::socketIsClosing(brain) &&
        transportPeerProjectionControlCurrent(brain, brain->ioGeneration, binding.masterUUID) &&
        controlPeerCurrentlyAuthorized(binding.masterUUID) &&
        binding.clusterUUID == controlTransportCredentials.self.clusterUUID &&
        installedBundleDigestReady && installedBundleDigest == expected;
  }

  bool workerBundleRetirementTombstoneProcessMatches(const ProdigyWorkerBundleTransitionBinding& binding,
                                                     uint64_t sequence) const
  {
    if (retiredWorkerBundleSequence != sequence || sequence == 0 ||
        retiredWorkerBundleBinding != binding || retiredWorkerBundlePID != ::getpid()) return false;
    ProcessPeerIdentity identity;
    String bootID;
    return ProcessPeerIdentity::captureFromProc(::getpid(), identity) &&
        ProdigyWorkerBundleExecCarrier::readKernelBootID(bootID) &&
        identity.startTime == retiredWorkerBundleStartTime && bootID == retiredWorkerBundleBootID;
  }

  bool workerBundleRetirementTombstoneCurrent(const ProdigyWorkerBundleTransitionBinding& binding,
                                              uint64_t sequence) const
  {
    const String& expected = retiredWorkerBundleResumedSource
        ? binding.sourceBundleSHA256 : binding.targetBundleSHA256;
    return workerBundleRetirementTombstoneProcessMatches(binding, sequence) &&
        brain && controlTransportCredentials.enabled && !brain->transportLifecycleCandidate &&
        !brain->commandsRejected && !Ring::socketIsClosing(brain) &&
        transportPeerProjectionControlCurrent(brain, brain->ioGeneration, binding.masterUUID) &&
        controlPeerCurrentlyAuthorized(binding.masterUUID) &&
        binding.clusterUUID == controlTransportCredentials.self.clusterUUID &&
        installedBundleDigestReady && installedBundleDigest == expected;
  }

  bool queueWorkerBundleResetReceipt(const ProdigyWorkerBundleTransitionBinding& binding,
                                    uint64_t sequence = 0, bool applied = false)
  {
    auto wireBinding = binding;
    String encoded;
    if (!BitseryEngine::serialize(encoded, wireBinding)) return false;
    if (sequence)
      Message::construct(brain->wBuffer, NeuronTopic::transitionToNewBundle,
                         ProdigyIngressValidation::workerBundleResetResult, encoded, sequence, uint8_t(applied));
    else
      Message::construct(brain->wBuffer, NeuronTopic::transitionToNewBundle,
                         ProdigyIngressValidation::solicitWorkerBundleResetReceipt, encoded);
    Ring::queueSend(brain);
    return true;
  }

  bool queueWorkerBundleRetirementReceipt(const ProdigyWorkerBundleTransitionBinding& binding,
                                          uint64_t sequence, bool retired)
  {
    if (!brain || sequence == 0) return false;
    String encoded;
    auto wireBinding = binding;
    if (!BitseryEngine::serialize(encoded, wireBinding)) return false;
    Message::construct(brain->wBuffer, NeuronTopic::transitionToNewBundle,
                       ProdigyIngressValidation::workerBundleResetRetirementResult,
                       encoded, sequence, uint8_t(retired));
    Ring::queueSend(brain);
    return true;
  }

  const ProdigyWorkerBundleTransitionBinding *currentWorkerBundleResetEvidence() const
  {
    if (const auto *binding = inheritedWorkerBundleResetBinding())
      return workerBundleResetCarrierCurrent(*binding) ? binding : nullptr;
    if (retiredWorkerExecEvidence && retiredWorkerExecEvidence->binding == retiredWorkerBundleBinding &&
        workerBundleRetirementTombstoneCurrent(retiredWorkerBundleBinding, retiredWorkerBundleSequence))
      return &retiredWorkerBundleBinding;
    return nullptr;
  }

  void receiveWorkerBundleResetSolicitation(void)
  {
    if (reportRefusedWorkerBundlePreparation(refusedWorkerBundlePreparation)) return;
    const auto *binding = currentWorkerBundleResetEvidence();
    if (!binding || brain->workerBundleResetSolicitationAnswered) return;
    if (queueWorkerBundleResetReceipt(*binding)) brain->workerBundleResetSolicitationAnswered = true;
  }

  void rejectWorkerBundleReset(const ProdigyBoundWorkerSwitchboardReset *proof)
  {
    std::fprintf(stderr, "neuron rejected bound Switchboard reset proof\n");
    if (!brain) return;
    // Prevent every already-queued route replay frame on this stream from
    // reopening fresh endpoints after an unaccepted retaining reset.
    brain->commandsRejected = true;
    if (proof && queueWorkerBundleResetReceipt(proof->binding, proof->sequence, false))
      brain->closeAfterWorkerBundleResetFailure = true;
    else
      queueCloseIfActive(brain);
  }

  bool workerBundleCarrierRetirementContextCurrent(
      NeuronBrainControlStream *stream, uint64_t generation,
      const ProdigyWorkerBundleTransitionBinding& binding, uint64_t sequence,
      const ProdigyBoundWorkerSwitchboardReset& proof) const
  {
    const auto *current = currentWorkerBundleResetEvidence();
    return brain == stream && stream && stream->ioGeneration == generation &&
        stream->pendingWorkerBundleRetirementSequence == sequence &&
        stream->acceptedWorkerBundleResetSequence == sequence &&
        stream->acceptedWorkerBundleResetProof.binding == binding &&
        stream->acceptedWorkerBundleResetProof.sequence == sequence &&
        proof.binding == binding && proof.sequence == sequence &&
        current && *current == binding;
  }

  void completeWorkerBundleCarrierRetirement(
      NeuronBrainControlStream *stream, uint64_t generation,
      const ProdigyWorkerBundleTransitionBinding& binding, uint64_t sequence,
      const ProdigyBoundWorkerSwitchboardReset& proof, bool ready)
  {
    if (!workerBundleCarrierRetirementContextCurrent(stream, generation, binding, sequence, proof)) return;
    stream->pendingWorkerBundleRetirementSequence = 0;
    if (!ready || !retainBoundWorkerWormholes(proof))
    {
      (void)queueWorkerBundleRetirementReceipt(binding, sequence, false);
      return;
    }
    const auto& snapshot = inheritedWorkerExecSnapshot ? inheritedWorkerExecSnapshot : retiredWorkerExecEvidence;
    if (snapshot && snapshot->protocolVersion == WorkerExecSnapshot::version && !inheritedWorkerExecResumedSource)
    {
      String root;
      if (!prodigyResolveCurrentInstallRoot(root) ||
          !prodigyPreparedBundleInstallPredecessorCurrent(root,
              snapshot->predecessorStageRoot, snapshot->predecessorDevice, snapshot->predecessorInode))
      {
        (void)queueWorkerBundleRetirementReceipt(binding, sequence, false);
        return;
      }
    }
    ProcessPeerIdentity identity;
    String bootID;
    if (!ProcessPeerIdentity::captureFromProc(::getpid(), identity) ||
        !ProdigyWorkerBundleExecCarrier::readKernelBootID(bootID))
    {
      (void)queueWorkerBundleRetirementReceipt(binding, sequence, false);
      return;
    }
    retiredWorkerBundleBinding = binding;
    retiredWorkerBundleSequence = sequence;
    retiredWorkerBundleResumedSource = inheritedWorkerExecResumedSource;
    retiredWorkerBundlePID = ::getpid();
    retiredWorkerBundleStartTime = identity.startTime;
    retiredWorkerBundleBootID = std::move(bootID);
    if (inheritedWorkerExecSnapshot)
    {
      retiredWorkerExecEvidence = std::move(inheritedWorkerExecSnapshot);
      retireInheritedWorkerBundleTransitionBinding();
    }
    // Keep this stream's proof for lost-receipt retries. Observation of
    // the retired rows can re-prove living owners but cannot adopt them.
    if (!queueWorkerBundleRetirementReceipt(binding, sequence, true))
    {
      // The acknowledgement is part of retirement authority. Close this
      // control generation so Brain obtains a fresh inventory.
      queueCloseIfActive(stream);
    }
  }

  // A bound reset only proves that the existing endpoint map can survive the
  // reset.  Retiring its carrier is a later, separately authenticated action:
  // re-check the same exact owner rows after the asynchronous ring barrier so
  // a disconnect or route revocation leaves the carrier fence in place.
  void receiveWorkerBundleCarrierRetirement(
      const ProdigyWorkerBundleTransitionBinding& binding, uint64_t sequence)
  {
    NeuronBrainControlStream *stream = brain;
    const auto *inherited = currentWorkerBundleResetEvidence();
    const bool acceptable = stream && inherited && *inherited == binding && sequence != 0 &&
        stream->acceptedWorkerBundleResetSequence == sequence &&
        stream->acceptedWorkerBundleResetProof.binding == binding &&
        stream->acceptedWorkerBundleResetProof.sequence == sequence &&
        stream->pendingWorkerBundleResetSequence == 0 &&
        stream->pendingWorkerBundleRetirementSequence == 0;
    if (!acceptable)
    {
      if (stream && streamIsActive(stream) && workerBundleResetCarrierCurrent(binding))
        (void)queueWorkerBundleRetirementReceipt(binding, sequence, false);
      return;
    }
    stream->pendingWorkerBundleRetirementSequence = sequence;
    const uint64_t generation = stream->ioGeneration;
    const std::weak_ptr<uint8_t> lifetime = asyncOperationLifetime;
    const auto proof = stream->acceptedWorkerBundleResetProof;
    const uint32_t firstOwner = !proof.owners.owners.empty() ? proof.owners.owners.front().containerID :
        proof.replicatedOwners.empty() ? 0 : proof.replicatedOwners.front().containerID;
    auto finish = [this, lifetime, stream, generation, binding, sequence, proof](bool ready) {
      if (lifetime.expired() ||
          !workerBundleCarrierRetirementContextCurrent(stream, generation, binding, sequence, proof)) return;
      // Brain uses this receipt as an input to its terminal decision. It
      // retires endpoint adoption authority, never the predecessor on disk.
      completeWorkerBundleCarrierRetirement(stream, generation, binding, sequence, proof, ready);
    };
    if (firstOwner && switchboard)
      switchboard->whenRingsReady(firstOwner, std::move(finish), Switchboard::RingConsumer::workerReset);
    else
      finish(firstOwner == 0);
  }

  // A worker that exec'd under a master that has since failed holds that
  // master's carrier binding, and every reset or replay from its successor is
  // refused. The successor may take over exactly that carrier: the same
  // operation, cluster and source and target bundles, offered by the
  // currently authenticated master under a newer authority generation, before
  // any reset was accepted on this stream. Returns the refusal, or nullptr.
  const char *workerBundleCarrierRebindRefusal(const ProdigyWorkerBundleTransitionBinding& offered) const
  {
    const auto *inherited = inheritedWorkerBundleResetBinding();
    if (!inherited) return "no inherited exec carrier";
    if (!brain) return "no control stream";
    if (brain->commandsRejected) return "control stream rejected its commands";
    if (brain->transportLifecycleCandidate) return "control stream is a credential lifecycle candidate";
    if (Ring::socketIsClosing(brain)) return "control stream closing";
    if (brain->acceptedWorkerBundleResetSequence != 0 || brain->pendingWorkerBundleResetSequence != 0 ||
        brain->workerBundleResetSolicitationAnswered)
      return "carrier already engaged on this stream";
    if (offered.operationID != inherited->operationID) return "different operation";
    if (offered.clusterUUID != inherited->clusterUUID ||
        offered.clusterUUID != controlTransportCredentials.self.clusterUUID) return "different cluster";
    if (offered.sourceBundleSHA256 != inherited->sourceBundleSHA256 ||
        offered.targetBundleSHA256 != inherited->targetBundleSHA256) return "different source or target bundle";
    if (offered.authorityGeneration <= inherited->authorityGeneration) return "authority generation not newer";
    if (!controlTransportCredentials.enabled ||
        !transportPeerProjectionControlCurrent(brain, brain->ioGeneration, offered.masterUUID) ||
        !controlPeerCurrentlyAuthorized(offered.masterUUID)) return "not the currently authenticated master";
    const String& expected = inheritedWorkerExecResumedSource
        ? offered.sourceBundleSHA256 : offered.targetBundleSHA256;
    if (!installedBundleDigestReady || installedBundleDigest != expected) return "installed bundle not the carrier's";
    return nullptr;
  }

  void receiveWorkerBundleCarrierRebind(const ProdigyWorkerBundleTransitionBinding& offered)
  {
    if (const char *refusal = workerBundleCarrierRebindRefusal(offered))
    {
      std::fprintf(stderr, "neuron refused worker carrier re-bind operation=%s: %s\n",
                   String::toHex(offered.operationID).c_str(), refusal);
      // A Brain machine is asked from the rollout record, which cannot say
      // whether its carrier already retired. Answer, so its reset need not
      // wait out the solicitation.
      const auto *evidence = currentWorkerBundleResetEvidence();
      if (isBrain && !inheritedWorkerExecSnapshot && !(evidence && *evidence == offered) && brain &&
          !brain->commandsRejected && !brain->transportLifecycleCandidate && !Ring::socketIsClosing(brain) &&
          controlTransportCredentials.enabled &&
          transportPeerProjectionControlCurrent(brain, brain->ioGeneration, offered.masterUUID) &&
          controlPeerCurrentlyAuthorized(offered.masterUUID))
      {
        const String status = ProdigyIngressValidation::workerBundlePreparationRefusal(offered.operationID);
        Message::construct(brain->wBuffer, NeuronTopic::updateBundle, false, offered.targetBundleSHA256, status);
        Ring::queueSend(brain);
      }
      return;
    }
    // The endpoint proofs stay exactly those the predecessor process sealed;
    // only the master entitled to reset and retire them changes.
    inheritedWorkerExecSnapshot->binding = offered;
    std::fprintf(stderr, "neuron re-bound worker carrier operation=%s to the promoted master\n",
                 String::toHex(offered.operationID).c_str());
  }

  void armUnclaimedRouteTick(void)
  {
    if (unclaimedRouteTickQueued || (unclaimedWormholes.empty() && unclaimedWhiteholes.empty())) return;
    unclaimedRouteTick.clear();
    unclaimedRouteTick.originator = this;
    unclaimedRouteTick.setTimeoutMs(uint64_t(unclaimedRouteTickMs));
    unclaimedRouteTickQueued = true;
    Ring::queueTimeout(&unclaimedRouteTick);
  }

  bool localContainerID(uint32_t containerID) const
  {
    return containerID != 0 && generateLocalContainerID(uint8_t(containerID >> 24)) == containerID;
  }

  void closeRoutes(const Vector<uint32_t>& wormholes, const Vector<uint32_t>& whiteholes)
  {
    for (uint32_t containerID : whiteholes) closeLocalWhiteholesToContainer(containerID);
    if (wormholes.empty()) return;
    for (uint32_t containerID : wormholes)
    {
      unclaimedWormholes.erase(containerID);
      namedWormholes.erase(containerID);
      if (switchboard) switchboard->closeWormholesToContainer(containerID);
    }
    if (switchboard) syncSwitchboardBalancerOverlayRoutingProgram();
    syncWhiteholeContainerWormholeRoutes();
    for (uint32_t containerID : wormholes)
      if (Container *container = findTrackedContainerByLocalID(containerID)) syncContainerSwitchboardRuntime(container);
  }

  // Whether the rows of a container ID still belong to the container that the
  // master means. Rows of another machine's container that no master named by
  // its UUID do not say.
  bool wormholesBelongTo(uint32_t containerID, uint128_t containerUUID, bool whenUnknown) const
  {
    if (localContainerID(containerID))
    {
      const Container *container = findTrackedContainerByLocalID(containerID);
      return container != nullptr && container->plan.uuid == containerUUID;
    }
    const uint128_t owner = switchboard ? switchboard->wormholeOwner(containerID) : uint128_t(0);
    return owner == 0 ? whenUnknown : owner == containerUUID;
  }

  void receiveSwitchboardReplay(SwitchboardReplayStep step, const Vector<SwitchboardReplayOwner>& owners)
  {
    Vector<uint32_t> closingWormholes = {}, closingWhiteholes = {};
    bytell_hash_map<uint32_t, const SwitchboardReplayOwner *> ownerByID;
    for (const SwitchboardReplayOwner& owner : owners) ownerByID.insert_or_assign(owner.containerID, &owner);
    const auto named = [&](uint32_t containerID, uint8_t route, bool whenUnknown) {
      const auto owner = ownerByID.find(containerID);
      return owner != ownerByID.end() && (owner->second->routes & route) &&
             (route == SwitchboardReplayOwner::whiteholes || wormholesBelongTo(containerID, owner->second->containerUUID, whenUnknown));
    };
    if (step == SwitchboardReplayStep::end)
    {
      for (const auto& [containerID, remaining] : unclaimedWormholes)
        if (named(containerID, SwitchboardReplayOwner::wormholes, false)) namedWormholes.insert(containerID);
        else closingWormholes.push_back(containerID);
      for (const auto& [containerID, remaining] : unclaimedWhiteholes)
        if (!named(containerID, SwitchboardReplayOwner::whiteholes, false)) closingWhiteholes.push_back(containerID);
      closeRoutes(closingWormholes, closingWhiteholes);
      unclaimedWormholes.clear();
      unclaimedWhiteholes.clear();
      return;
    }

    syncOverlayRoutingPrograms();
    Switchboard *routing = ensureSwitchboard();
    routing->setLocalContainerSubnet(lcsubnet6);
    // Check the programs' maps again, and try again what failed before.
    routing->resetState(true);
    namedWormholes.clear();
    routing->forEachWormholeContainer([&](uint32_t containerID) { unclaimedWormholes.emplace(containerID, unclaimedRouteBoundMs); });
    for (const auto& [containerID, bindings] : whiteholeBindingsByContainer) unclaimedWhiteholes.emplace(containerID, unclaimedRouteBoundMs);
    const bool complete = step == SwitchboardReplayStep::beginComplete;
    const auto closes = [&](uint32_t containerID, uint8_t route) {
      if (localContainerID(containerID) && findTrackedContainerByLocalID(containerID) == nullptr) return true;
      return named(containerID, route, true) != complete;
    };
    for (const auto& [containerID, remaining] : unclaimedWormholes)
      if (closes(containerID, SwitchboardReplayOwner::wormholes)) closingWormholes.push_back(containerID);
    for (const auto& [containerID, remaining] : unclaimedWhiteholes)
      if (closes(containerID, SwitchboardReplayOwner::whiteholes)) closingWhiteholes.push_back(containerID);
    closeRoutes(closingWormholes, closingWhiteholes);
    armUnclaimedRouteTick();
  }

  void ageUnclaimedRoutes(void)
  {
    if (brain != nullptr && streamIsActive(brain))
    {
      Vector<uint32_t> expired[2] = {};
      size_t index = 0;
      for (auto *unclaimed : {&unclaimedWormholes, &unclaimedWhiteholes})
      {
        for (auto& [containerID, remaining] : *unclaimed)
          if ((remaining -= unclaimedRouteTickMs) <= 0) expired[index].push_back(containerID);
        ++index;
      }
      if (!expired[0].empty() || !expired[1].empty())
        basics_log("neuron closes public routing that no replay claimed in time wormholes=%u whiteholes=%u\n",
                   unsigned(expired[0].size()), unsigned(expired[1].size()));
      closeRoutes(expired[0], expired[1]);
    }
    armUnclaimedRouteTick();
  }

  // The master opens a container's wormholes. Rows of an earlier stream serve
  // on, with their owner generation, only where they are this container's:
  // established flows must not reach another one. Returns whether this is the
  // first open of the rows on this stream.
  bool claimWormholes(uint32_t containerID, uint128_t containerUUID, bool retiring)
  {
    const bool waiting = unclaimedWormholes.erase(containerID) != 0;
    const bool unclaimed = namedWormholes.erase(containerID) != 0 || waiting;
    if (!switchboard || !switchboard->servesWormholesOf(containerID)) return unclaimed;
    bool keep = true;
    if (!unclaimed) keep = localContainerID(containerID) || containerUUID == 0 || wormholesBelongTo(containerID, containerUUID, true);
    else if (localContainerID(containerID))
    {
      const Container *container = findTrackedContainerByLocalID(containerID);
      keep = container != nullptr && switchboard->wormholesOfProcess(containerID, container->switchboardRuntimeIncarnation);
    }
    else keep = containerUUID != 0 && wormholesBelongTo(containerID, containerUUID, false);
    // This master may not know the drain that an earlier one began.
    if (unclaimed && !retiring && switchboard->wormholesDraining(containerID)) keep = false;
    if (!keep) switchboard->closeWormholesToContainer(containerID);
    return unclaimed;
  }

  // A bundle transition's carrier admits only the reset bound to it.
  bool unboundSwitchboardResetRefused(void) const
  {
    return brain != nullptr && brain->acceptedWorkerBundleResetSequence == 0 &&
           (inheritedWorkerBundleResetBinding() != nullptr || brain->workerBundleResetSolicitationAnswered);
  }

  void applySwitchboardStateReset(bool retainLocalWormholes)
  {
    unclaimedWormholes.clear();
    unclaimedWhiteholes.clear();
    namedWormholes.clear();
    if (!retainLocalWormholes)
    {
      // The private overlay's links stay attached, and nothing before the next
      // container launch would prove them again: it remains ready.
      if (bgp) bgp->resetPublicRoutablePrefixes();
      armFleetAnnounceTick();
      // The overlay config is not part of the reset. Only the master's next
      // configureSwitchboardOverlayRoutes replaces it: a promoted master
      // withholds that until it has accounted for every machine, and serving
      // containers need their machine routes until then.
      syncOverlayRoutingPrograms();
    }
    whiteholeBindingsByContainer.clear();
    syncWhiteholeBindingsProgram();

    Switchboard *routing = ensureSwitchboard();
    routing->setLocalContainerSubnet(lcsubnet6);
    routing->resetState(retainLocalWormholes);
    syncWhiteholeContainerWormholeRoutes();
  }

  void applyBoundWorkerSwitchboardReset(ProdigyBoundWorkerSwitchboardReset proof)
  {
    NeuronBrainControlStream *stream = brain;
    const uint64_t generation = stream->ioGeneration;
    const std::weak_ptr<uint8_t> lifetime = asyncOperationLifetime;
    const uint32_t firstOwner = !proof.owners.owners.empty() ? proof.owners.owners.front().containerID :
        proof.replicatedOwners.empty() ? 0 : proof.replicatedOwners.front().containerID;
    stream->pendingWorkerBundleResetSequence = proof.sequence;
    auto finish = [this, lifetime, stream, generation, proof = std::move(proof)](bool ready) {
      if (lifetime.expired() || brain != stream || stream->ioGeneration != generation ||
          stream->pendingWorkerBundleResetSequence != proof.sequence) return;
      const auto *binding = currentWorkerBundleResetEvidence();
      if (!binding || *binding != proof.binding) return;
      stream->pendingWorkerBundleResetSequence = 0;
      if (!ready || !retainBoundWorkerWormholes(proof))
      {
        rejectWorkerBundleReset(&proof);
        return;
      }
      const bool retainLocalWormholes = !proof.owners.owners.empty() || !proof.replicatedOwners.empty();
      PRODIGY_DEBUG_LOG("neuron switchboard reset localOwnerProof=1 retainedLocalWormholes=%d\n",
                        int(retainLocalWormholes));
      applySwitchboardStateReset(retainLocalWormholes);
      stream->acceptedWorkerBundleResetSequence = proof.sequence;
      stream->acceptedWorkerBundleResetProof = proof;
      if (!queueWorkerBundleResetReceipt(proof.binding, proof.sequence, true))
        rejectWorkerBundleReset(nullptr);
    };
    // Reuse the ordered routing barrier for asynchronous ring and map work.
    // It drains its waiters before validating the exact live owner proof.
    if (firstOwner && switchboard)
      switchboard->whenRingsReady(firstOwner, std::move(finish), Switchboard::RingConsumer::workerReset);
    else
      finish(firstOwner == 0);
  }

  bool workerBundleTransitionSourceCurrent(const ProdigyWorkerBundleTransitionBinding& binding,
                                          uint64_t streamGeneration) const
  {
    const bool requiresRuntimeBPFProof = workerStageRequiresRuntimeBPFProof();
    return ProdigyBinaryVersion >= ProdigyWorkerBundleTransitionBindingMinimumVersion &&
        controlTransportCredentials.enabled && brain && !brain->commandsRejected &&
        !brain->transportLifecycleCandidate && !Ring::socketIsClosing(brain) &&
        transportPeerProjectionControlCurrent(brain, streamGeneration, binding.masterUUID) &&
        controlPeerCurrentlyAuthorized(binding.masterUUID) &&
        binding.clusterUUID == controlTransportCredentials.self.clusterUUID &&
        installedBundleDigestReady && binding.sourceBundleSHA256 == installedBundleDigest &&
        pendingBundleArtifact == nullptr && brain->workerBundleTransitionAdvertised &&
        binding.targetBundleSHA256 == brain->durableWorkerBundleStageSHA256 &&
        (requiresRuntimeBPFProof ?
         (brain->durableWorkerStagedRuntimeBPF.sourceBundleSHA256 == binding.sourceBundleSHA256 &&
          prodigyIsSHA256HexDigest(brain->durableWorkerStagedRuntimeBPF.targetContractSHA256)) :
         brain->durableWorkerStagedRuntimeBPF.sourceBundleSHA256.empty()) &&
        prodigyIsSHA256HexDigest(brain->durableWorkerBundleStageExecutableSHA256);
  }

  bool workerBundleTransitionBindingCurrent(void) const
  {
    return !validatedWorkerBundleTransition.empty() &&
        acceptedWorkerBundleTransitionOperationID == validatedWorkerBundleTransition.operationID &&
        workerBundleTransitionSourceCurrent(validatedWorkerBundleTransition,
                                            validatedWorkerBundleTransitionIOGeneration);
  }

  // The Brain machine counterpart of workerBundleTransitionSourceCurrent. Its
  // bundle is staged and verified by the local Brain, whose prepared install
  // the seal binds; this Neuron proves the authority and the source archive.
  virtual bool brainMachineBundleTransitionBindingCurrent(void) const
  {
    const auto& binding = brainMachineBundleTransition;
    return isBrain && !binding.empty() && prodigyWorkerBundleTransitionBindingValid(binding) &&
        ProdigyBinaryVersion >= ProdigyWorkerBundleTransitionBindingMinimumVersion &&
        controlTransportCredentials.enabled && brain && !brain->commandsRejected &&
        !brain->transportLifecycleCandidate && !Ring::socketIsClosing(brain) &&
        transportPeerProjectionControlCurrent(brain, brainMachineBundleTransitionIOGeneration, binding.masterUUID) &&
        controlPeerCurrentlyAuthorized(binding.masterUUID) &&
        binding.clusterUUID == controlTransportCredentials.self.clusterUUID &&
        installedBundleDigestReady && binding.sourceBundleSHA256 == installedBundleDigest;
  }

  // Store-only receipt of a master-issued binding on a Brain machine. The
  // master sends this machine's Brain its exec only after this receipt, so
  // the seal cannot race the binding across the two streams. A carrier that
  // is sealed or still inherited keeps its own binding until it retires.
  void receiveBrainMachineBundleTransition(ProdigyWorkerBundleTransitionBinding offered)
  {
    // The same binding again re-acknowledges what is held: the master
    // re-issues on every resend of its Brain's exec, and the exec may have
    // sealed or already inherited it.
    const auto *inherited = inheritedWorkerBundleResetBinding();
    if ((inherited && *inherited == offered && workerBundleResetCarrierCurrent(offered)) ||
        (workerExecCarrierFD >= 0 && brainMachineBundleTransition == offered &&
         brainMachineBundleTransitionBindingCurrent()))
    {
      (void)queueWorkerBundleResetReceipt(offered);
      return;
    }
    const char *refusal = nullptr;
    if (inheritedWorkerExecSnapshot) refusal = "an inherited exec carrier has not retired";
    else if (workerExecCarrierFD >= 0) refusal = "an exec carrier is already sealed";
    else if (!brain) refusal = "no control stream";
    if (refusal == nullptr)
    {
      auto previous = std::move(brainMachineBundleTransition);
      const uint64_t previousGeneration = brainMachineBundleTransitionIOGeneration;
      brainMachineBundleTransition = offered;
      brainMachineBundleTransitionIOGeneration = brain->ioGeneration;
      if (!brainMachineBundleTransitionBindingCurrent())
      {
        brainMachineBundleTransition = std::move(previous);
        brainMachineBundleTransitionIOGeneration = previousGeneration;
        refusal = "not current for this machine's source bundle and master";
      }
    }
    if (refusal)
    {
      std::fprintf(stderr, "neuron refused Brain machine bundle transition operation=%s: %s\n",
                   String::toHex(offered.operationID).c_str(), refusal);
      return;
    }
    (void)queueWorkerBundleResetReceipt(brainMachineBundleTransition);
  }

  void cancelBrainMachineBundleExecCarrier(const char *reason) override
  {
    const bool held = workerExecCarrierFD >= 0 || !brainMachineBundleTransition.empty();
    workerExecCarrierFD = -1;
    workerExecCarrierMemo.clear();
    workerExecSourceExecutableSHA256.clear();
    brainMachineBundleTransition = {};
    brainMachineBundleTransitionIOGeneration = 0;
    if (held) std::fprintf(stderr, "neuron Brain machine exec carrier dropped: %s\n", reason);
  }

  BundleExecCarrierSeal sealBrainMachineBundleExecCarrier(const ProdigyPreparedBundleInstall& install) override
  {
    if (!isBrain || brainMachineBundleTransition.empty()) return BundleExecCarrierSeal::unbound;
    if (workerExecCarrierFD >= 0 && !workerExecCarrierMemo.empty()) return BundleExecCarrierSeal::sealed;
    if (install.bundleDigest != brainMachineBundleTransition.targetBundleSHA256 ||
        !prodigyComputeFileSHA256Hex("/proc/self/exe"_ctv, workerExecSourceExecutableSHA256) ||
        !captureWorkerExecSnapshot(workerExecCarrierMemo, &install) ||
        (workerExecCarrierFD = ProdigyWorkerBundleExecCarrier::create(workerExecCarrierMemo)) < 0)
    {
      cancelBrainMachineBundleExecCarrier("cannot seal the bound Brain machine transition");
      return BundleExecCarrierSeal::refused;
    }
    return BundleExecCarrierSeal::sealed;
  }

  bool brainMachineBundleExecCarrierStillMatches(const ProdigyPreparedBundleInstall& install) override
  {
    String current;
    return workerExecCarrierFD >= 0 && !workerExecCarrierMemo.empty() &&
        captureWorkerExecSnapshot(current, &install) && current == workerExecCarrierMemo;
  }

  int exposeBrainMachineBundleExecCarrier(void) override
  {
    if (workerExecCarrierFD < 0 || workerExecCarrierMemo.empty() ||
        !ProdigyWorkerBundleExecCarrier::exposeForExec(workerExecCarrierFD)) return -1;
    return workerExecCarrierFD;
  }

  static bool readWorkerExecEndpointProcess(
      const Container& container, ProcessPeerIdentity& identity,
      uint64_t& cgroupDevice, uint64_t& cgroupInode)
  {
    String expectedLeaf, path;
    prodigyContainerCgroupProcLeafSuffix(container.name, expectedLeaf);
    if (!ProcessPeerIdentity::captureFromProc(container.pid, identity) ||
        identity.cgroupLeaf != expectedLeaf) return false;
    path.assign("/sys/fs/cgroup"_ctv);
    path.append(expectedLeaf);
    const int fd = ::open(path.c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct statfs filesystem = {};
    struct stat cgroup = {};
    const bool observed = ::fstat(fd, &cgroup) == 0 && ::fstatfs(fd, &filesystem) == 0 &&
        filesystem.f_type == CGROUP2_SUPER_MAGIC && cgroup.st_dev != 0 && cgroup.st_ino != 0;
    ::close(fd);
    ProcessPeerIdentity confirmed;
    if (!observed ||
        !ProcessPeerIdentity::captureFromProc(container.pid, confirmed) ||
        confirmed != identity) return false;
    cgroupDevice = uint64_t(cgroup.st_dev);
    cgroupInode = uint64_t(cgroup.st_ino);
    return true;
  }

  static bool workerExecSnapshotRowsValid(const WorkerExecSnapshot& snapshot)
  {
    bytell_hash_map<uint32_t, uint128_t> ownersByContainerID;
    uint128_t previousUUID = 0;
    uint32_t previousID = 0;
    std::pair<uint16_t, uint8_t> previousEndpoint = {};
    auto validEndpoint = [](const Switchboard::RetainedWormholeEndpoint& row) {
      if (!row.containerID || !row.containerPort || !row.externalPort || !row.ownerGeneration ||
          !prodigyIsSHA256HexDigest(row.revision) || !row.mapIDs[0] || !row.mapIDs[1] ||
          !row.mapIDs[2] || !row.mapIDs[4] || !row.mapIDs[5] || bool(row.mapIDs[3]) != bool(row.containerUUID))
        return false;
      const auto& decryptMaps = row.quicDecryptMapIDs;
      if (row.protocol == IPPROTO_TCP) return decryptMaps.empty();
      return row.protocol == IPPROTO_UDP && !decryptMaps.empty() && decryptMaps.front() != 0 &&
          std::adjacent_find(decryptMaps.begin(), decryptMaps.end(), std::greater_equal<uint32_t>{}) == decryptMaps.end();
    };
    for (const auto& proof : snapshot.endpoints)
    {
      const auto& row = proof.endpoint;
      const std::pair endpoint{row.containerPort, row.protocol};
      if (!row.containerUUID || !validEndpoint(row) ||
          proof.process.pid <= 0 || !proof.process.startTime || !proof.process.netnsDevice ||
          !proof.process.netnsInode || proof.process.cgroupLeaf.empty() || !proof.cgroupDevice ||
          !proof.cgroupInode || !proof.deploymentID || !prodigyIsSHA256HexDigest(proof.containerArtifactSHA256) ||
          row.containerUUID < previousUUID ||
          (row.containerUUID == previousUUID && (row.containerID != previousID || endpoint <= previousEndpoint))) return false;
      auto owner = ownersByContainerID.find(row.containerID);
      if (owner != ownersByContainerID.end() && owner->second != row.containerUUID) return false;
      ownersByContainerID.insert_or_assign(row.containerID, row.containerUUID);
      previousUUID = row.containerUUID;
      previousID = row.containerID;
      previousEndpoint = endpoint;
    }
    uint32_t previousReplicatedID = 0;
    previousEndpoint = {};
    if (snapshot.endpoints.size() + snapshot.replicatedEndpoints.size() > SwitchboardWormholeDesiredState::maximumWormholes)
      return false;
    for (const auto& row : snapshot.replicatedEndpoints)
    {
      const std::pair endpoint{row.containerPort, row.protocol};
      if (row.containerUUID || !validEndpoint(row) ||
          ownersByContainerID.contains(row.containerID) || row.containerID < previousReplicatedID ||
          (row.containerID == previousReplicatedID && endpoint <= previousEndpoint)) return false;
      previousReplicatedID = row.containerID;
      previousEndpoint = endpoint;
    }
    return true;
  }

  bool captureWorkerExecSnapshot(String& encoded, const ProdigyPreparedBundleInstall *install)
  {
    encoded.clear();
    if (!install || !(isBrain ? brainMachineBundleTransitionBindingCurrent() : workerBundleTransitionBindingCurrent()))
      return false;
    WorkerExecSnapshot snapshot;
    snapshot.sourceExecutableSHA256 = workerExecSourceExecutableSHA256;
    snapshot.binding = isBrain ? brainMachineBundleTransition : validatedWorkerBundleTransition;
    snapshot.workerUUID = controlTransportCredentials.self.nodeUUID;
    if (!snapshot.workerUUID || snapshot.workerUUID != uuid) return false;
    // A Brain machine stages through its Brain, whose install verified the
    // target executable against the approved contract.
    snapshot.targetExecutableSHA256 = isBrain ? install->executableDigest
                                              : brain->durableWorkerBundleStageExecutableSHA256;
    snapshot.pid = ::getpid();
    ProcessPeerIdentity worker;
    if (!ProcessPeerIdentity::captureFromProc(snapshot.pid, worker) ||
        !ProdigyWorkerBundleExecCarrier::readKernelBootID(snapshot.bootID)) return false;
    snapshot.startTime = worker.startTime;

    Vector<Switchboard::RetainedWormholeEndpoint> rows;
    if (switchboard)
    {
      if (!switchboard->captureRetainedWormholeEndpoints(rows, snapshot.replicatedEndpoints)) return false;
    }
    else
    {
      for (const auto& [containerUUID, container] : containers)
      {
        (void)containerUUID;
        if (container && !container->plan.wormholes.empty()) return false;
      }
    }
    if (rows.size() > SwitchboardWormholeDesiredState::maximumWormholes) return false;
    for (auto& row : rows)
    {
      const auto found = containers.find(row.containerUUID);
      if (found == containers.end() || !found->second || found->second->pendingDestroy) return false;
      const auto& container = *found->second;
      WorkerExecEndpointProof proof;
      if (!readWorkerExecEndpointProcess(container, proof.process, proof.cgroupDevice, proof.cgroupInode)) return false;
      proof.deploymentID = container.plan.config.deploymentID();
      proof.containerArtifactSHA256 = container.plan.config.containerBlobSHA256;
      proof.endpoint = std::move(row);
      snapshot.endpoints.push_back(std::move(proof));
    }
    if (!prodigyCapturePreparedBundleInstallPredecessor(*install,
            snapshot.predecessorStageRoot, snapshot.predecessorDevice, snapshot.predecessorInode)) return false;
    return workerExecSnapshotRowsValid(snapshot) && BitseryEngine::serialize(encoded, snapshot);
  }

  bool reportRefusedWorkerBundlePreparation(const ProdigyWorkerBundleTransitionBinding& binding)
  {
    if (binding.empty() || !brain || brain->commandsRejected || brain->transportLifecycleCandidate ||
        Ring::socketIsClosing(brain) || !controlTransportCredentials.enabled ||
        !transportPeerProjectionControlCurrent(brain, brain->ioGeneration, binding.masterUUID) ||
        !controlPeerCurrentlyAuthorized(binding.masterUUID) ||
        controlTransportCredentials.self.clusterUUID != binding.clusterUUID || !installedBundleDigestReady ||
        installedBundleDigest != binding.sourceBundleSHA256) return false;
    const String status = ProdigyIngressValidation::workerBundlePreparationRefusal(binding.operationID);
    Message::construct(brain->wBuffer, NeuronTopic::updateBundle, false, binding.targetBundleSHA256, status);
    Ring::queueSend(brain);
    return true;
  }

  void cancelPreparedWorkerExec(const char *reason)
  {
    resumeStorageChecksAfterCancelledExec();
    workerExecCarrierFD = -1;
    workerExecCarrierMemo.clear();
    workerExecSourceExecutableSHA256.clear();
    workerExecInstall.reset();
    workerExecSourceExecutable = -1;
    workerExecTargetExecutable = -1;
    workerExecBinaryPath.clear();
    workerExecArguments.clear();
    workerExecEnvironmentPointers.clear();
    workerExecEnvironment.clear();
    workerExecResumeSource = false;
    workerExecForceTargetExecFailure = false;
    refusedWorkerBundlePreparation = validatedWorkerBundleTransition;
    (void)reportRefusedWorkerBundlePreparation(refusedWorkerBundlePreparation);
    acceptedWorkerBundleTransitionOperationID = 0;
    validatedWorkerBundleTransition = {};
    validatedWorkerBundleTransitionIOGeneration = 0;
    announceFleetSharedAgain();
    std::fprintf(stderr, "neuron protected bundle exec refused before quiescence: %s\n", reason);
  }

  // A new protected transition is bound only after the previous carrier has
  // retired, so the predecessor that transition kept is released here.
  static bool prepareWorkerExecInstall(const String& installRoot, const String& expectedBundle,
      const String& expectedExecutable, ProdigyPreparedBundleInstall& install, String *failure)
  {
    if (!prodigyPrepareSelfExecBundleInstall(prodigyStagedBundlePath(), installRoot,
        expectedBundle, expectedExecutable, install, failure, "/proc/self/exe"_ctv)) return false;
    prodigyReadStagedContainerControlHandoff(install);
    return true;
  }

  void prepareProtectedWorkerExec()
  {
    String installRoot;
    if (!artifactIO || osUpdateProcess.active || !workerBundleTransitionBindingCurrent() ||
        inheritedWorkerExecSnapshot || !prodigyResolveCurrentInstallRoot(installRoot))
    {
      cancelPreparedWorkerExec("cannot resolve the serving worker");
      return;
    }

    struct Preparation {
      std::shared_ptr<ProdigyPreparedBundleInstall> install = std::make_shared<ProdigyPreparedBundleInstall>();
      String installRoot;
      String expectedBundle;
      String expectedExecutable;
      String failure;
      bool ready = false;
    };
    auto preparation = std::make_shared<Preparation>();
    preparation->installRoot = std::move(installRoot);
    preparation->expectedBundle = validatedWorkerBundleTransition.targetBundleSHA256;
    preparation->expectedExecutable = brain->durableWorkerBundleStageExecutableSHA256;
    workerExecInstall = preparation->install;
    if (!artifactIO->submitFinal(0, [preparation] {
          preparation->ready = prepareWorkerExecInstall(
              preparation->installRoot, preparation->expectedBundle,
              preparation->expectedExecutable, *preparation->install, &preparation->failure);
        },
        [this, preparation] {
          if (workerExecInstall != preparation->install) return;
          if (!preparation->ready)
          {
            cancelPreparedWorkerExec(preparation->failure.c_str());
            return;
          }
          if (!workerBundleTransitionBindingCurrent() || osUpdateProcess.active ||
              !prodigyComputeFileSHA256Hex("/proc/self/exe"_ctv, workerExecSourceExecutableSHA256) ||
              !captureWorkerExecSnapshot(workerExecCarrierMemo, preparation->install.get()) ||
              (workerExecCarrierFD = ProdigyWorkerBundleExecCarrier::create(workerExecCarrierMemo)) < 0 ||
              !prepareWorkerExecLaunch(workerExecSourceExecutableSHA256))
          {
            cancelPreparedWorkerExec("cannot seal the prepared worker transition");
            return;
          }
          transitionToNewBundle();
        },
        [this, preparation](std::exception_ptr) {
          if (workerExecInstall == preparation->install)
            cancelPreparedWorkerExec("successor installation preparation failed");
        }))
      cancelPreparedWorkerExec("successor installation preparation could not be queued");
  }

  bool workerExecSealStillMatches()
  {
    String current;
    return workerExecInstall &&
        prodigyPreparedBundleInstallExecutableCurrent(workerExecInstall->sourceRootFD, workerExecSourceExecutable) &&
        prodigyPreparedBundleInstallExecutableCurrent(workerExecInstall->stageRootFD, workerExecTargetExecutable) &&
        captureWorkerExecSnapshot(current, workerExecInstall.get()) && current == workerExecCarrierMemo;
  }

  bool prepareWorkerExecLaunch(const String& sourceExecutableSHA256)
  {
    const auto& install = *workerExecInstall;
    String selector;
    if (!ProdigyWorkerBundleExecCarrier::prepareExecSelector(workerExecCarrierFD, selector) ||
        !prodigyPinPreparedBundleInstallExecutable(install.sourceRootFD,
            sourceExecutableSHA256, workerExecSourceExecutable) ||
        !prodigyPinPreparedBundleInstallExecutable(install.stageRootFD,
            install.executableDigest, workerExecTargetExecutable)) return false;

    ProdigyInstallRootPaths paths;
    prodigyBuildInstallRootPaths(install.sourceRoot, paths);
    workerExecBinaryPath = std::move(paths.binaryPath);
    if (!BrainBase::buildLaunchArgumentsForExec(workerExecBinaryPath, workerExecArguments))
    {
      workerExecArguments.push_back(const_cast<char *>(workerExecBinaryPath.c_str()));
      workerExecArguments.push_back(nullptr);
    }

    // Leave the incumbent environment and descriptor inheritance untouched.
    // During quiescence other owners can still be completing their own execs.
    extern char **environ;
    for (char **entry = environ; entry && *entry; ++entry)
      if (std::strncmp(*entry, "LD_LIBRARY_PATH=", sizeof("LD_LIBRARY_PATH=") - 1) != 0 &&
          !ProdigyWorkerBundleExecCarrier::isExecSelector(*entry) &&
          !ProdigyContainerControlExecCarrier::isExecSelector(*entry))
        workerExecEnvironment.emplace_back(*entry);
    workerExecEnvironment.emplace_back(std::string("LD_LIBRARY_PATH=") + paths.libraryDirectory.c_str());
    workerExecEnvironment.emplace_back(selector.c_str());
    workerExecEnvironmentPointers.reserve(workerExecEnvironment.size() + 1);
    for (auto& entry : workerExecEnvironment) workerExecEnvironmentPointers.push_back(entry.data());
    workerExecEnvironmentPointers.push_back(nullptr);
    return true;
  }

  bool applyStagedWorkerRuntimeBPF(String& failure)
  {
    if (!workerStageRequiresRuntimeBPFProof()) return true;
    const auto& binding = validatedWorkerBundleTransition;
    const auto& proof = brain->durableWorkerStagedRuntimeBPF;
    if (!retirePrimaryBalancerForNextAdmission(binding.sourceBundleSHA256, binding.operationID, failure)) return false;
    if (proof.delta.empty()) return true;

    // The authenticated, durable transition binds both complete archives.
    // Stage approval derived the authorized inventory from those exact bytes.
    ProdigyAdmittedUpdateRequest request;
    request.version = 5;
    request.operationID.assignItoh(binding.operationID);
    request.sourceBundleSHA256 = binding.sourceBundleSHA256;
    request.targetBundleSHA256 = binding.targetBundleSHA256;
    request.targetContractSHA256 = proof.targetContractSHA256;
    request.runtimeBPFDelta = proof.delta;
    ProdigyPreparedPrimaryRuntimeBPFHandoff handoff;
    if (!prodigyPrimaryRuntimeBPFOperationBinding(request, binding.clusterUUID,
                                                  binding.operationID, handoff.bindingSHA256))
    {
      failure.assign("staged worker runtime BPF operation does not match the accepted transition"_ctv);
      return false;
    }
    handoff.clusterUUID = binding.clusterUUID;
    handoff.operationID = binding.operationID;
    handoff.sourceBundleSHA256 = binding.sourceBundleSHA256;
    handoff.targetBundleSHA256 = binding.targetBundleSHA256;
    if (proof.delta.kind == ProdigyRuntimeBPFDeltaClass::runtimeObjects)
    {
      return prodigyPrepareInstalledRuntimeBPFObjects(proof.delta, workerExecInstall->sourceRoot,
          workerExecInstall->stageRoot, handoff, failure) && applyApprovedPrimaryBalancerHandoff(handoff, failure, true);
    }
    handoff.sourceObjectSHA256 = proof.delta.sourceSHA256;
    handoff.targetObjectSHA256 = proof.delta.targetSHA256;
    handoff.ownsObjectPaths = false;
    handoff.sourceObjectPath = workerExecInstall->sourceRoot;
    handoff.sourceObjectPath.append("/balancer.ebpf.o"_ctv);
    handoff.targetObjectPath = workerExecInstall->stageRoot;
    handoff.targetObjectPath.append("/balancer.ebpf.o"_ctv);
    return applyApprovedPrimaryBalancerHandoff(handoff, failure, true);
  }

  [[noreturn]] void execWorkerBundle(bool useTarget)
  {
    auto& install = *workerExecInstall;
    Vector<int> controls;
    if (passContainerControlsForBundleExec(controls))
    {
      String selector;
      ProdigyContainerControlExecCarrier::describeExecSelector(controls[0], selector);
      workerExecEnvironment.emplace_back(selector.c_str());
      workerExecEnvironmentPointers.clear();
      for (auto& entry : workerExecEnvironment) workerExecEnvironmentPointers.push_back(entry.data());
      workerExecEnvironmentPointers.push_back(nullptr);
    }
    Ring::shutdownForExec();
    long maxFD = sysconf(_SC_OPEN_MAX);
    if (maxFD < 0) maxFD = 4096;
    for (int fd = 3; fd < maxFD; ++fd)
      if (fd != workerExecCarrierFD && fd != workerExecSourceExecutable && fd != workerExecTargetExecutable &&
          fd != install.sourceRootFD && fd != install.stageRootFD && fd != install.installLockFD &&
          std::find(controls.begin(), controls.end(), fd) == controls.end()) ::close(fd);

    char **argv = workerExecArguments.data();
    char **envp = workerExecEnvironmentPointers.data();
    if (useTarget)
    {
      if (workerExecForceTargetExecFailure)
        (void)::fchmod(workerExecTargetExecutable, 0644);
      ::fexecve(workerExecTargetExecutable, argv, envp);
      const int failure = errno;
      std::fprintf(stderr, "neuron successor exec failed (%s); restarting incumbent\n", std::strerror(failure));
    }

    String failure;
    bool discardStage = !install.published || prodigyRestorePreparedBundleInstall(install, &failure);
    if (!discardStage)
    {
      if (!prodigyPreparedBundleInstallSourceRestored(install))
      {
        std::fprintf(stderr, "neuron could not restore the incumbent bundle: %s\n", failure.c_str());
        _exit(EXIT_FAILURE);
      }
      // The exchange succeeded. Retry its durability fence without swapping
      // again. If the retry fails, resume serving with both roots retained.
      discardStage = prodigyRestorePreparedBundleInstall(install, &failure);
      if (!discardStage)
        std::fprintf(stderr, "neuron resumed the incumbent with both roots retained: %s\n", failure.c_str());
    }
    if (!prodigyPreparedBundleInstallIdentityMatchesPath(install.sourceRoot, install.sourceRootFD,
            install.sourceDevice, install.sourceInode) ||
        !prodigyPreparedBundleInstallExecutableCurrent(install.sourceRootFD, workerExecSourceExecutable))
    {
      std::fprintf(stderr, "neuron cannot prove the incumbent install root and executable\n");
      _exit(EXIT_FAILURE);
    }
    if (discardStage && !prodigyDiscardPreparedBundleInstall(install, &failure))
      std::fprintf(stderr, "neuron could not clean up the rejected successor: %s\n", failure.c_str());
    ::fexecve(workerExecSourceExecutable, argv, envp);
    const int error = errno;
    std::fprintf(stderr, "neuron incumbent exec failed: %s\n", std::strerror(error));
    _exit(EXIT_FAILURE);
  }

  virtual void transitionToNewBundle(void)
  {
    if (bundleExecQuiescing && workerExecEnvironmentPointers.empty()) return;
    if (!bundleExecQuiescing)
    {
      if (acceptedWorkerBundleTransitionOperationID == 0)
      {
        resumeStorageChecksAfterCancelledExec();
        std::fprintf(stderr,
            "neuron rejected unbound live bundle transition; use the protected worker transition\n");
        return;
      }
      String failure;
      if (!prepareStorageForBundleExec(failure))
      {
        if (failure.empty()) queueBundleExecRetry();
        else cancelPreparedWorkerExec(failure.c_str());
        return;
      }
      if (!workerExecInstall)
      {
        if (const uint32_t waitMs = withdrawFleetSharedForRestart(); waitMs > 0)
        {
          queueBundleExecRetry(waitMs);
          return;
        }
        prepareProtectedWorkerExec();
        return;
      }
      if (workerExecEnvironmentPointers.empty()) return;
      if (!workerExecSealStillMatches())
      {
        cancelPreparedWorkerExec("authority or retained endpoints changed during preparation");
        return;
      }
    }

    // The drain owns subsequent turns even when its transition authority is
    // revoked. Revocation chooses the source permanently for this attempt.
    if (!workerBundleTransitionBindingCurrent()) workerExecResumeSource = true;
    const bool containerControlsQuiesced =
        quiesceContainerControlSocketsForBundleExec(prodigyTargetAdoptsContainerControls(workerExecInstall->containerControlHandoffVersion));
    const bool processQuiesced = quiesceProcessForBundleExec();
    const bool artifactIOQuiesced = quiesceArtifactIOForBundleExec();
    if (!containerControlsQuiesced || !processQuiesced || !artifactIOQuiesced)
    {
      queueBundleExecRetry();
      return;
    }

    if (!workerExecResumeSource && !workerExecSealStillMatches()) workerExecResumeSource = true;

    switch (consumeWorkerExecFault()) {
      case WorkerExecFault::lateRevocation:
        acceptedWorkerBundleTransitionOperationID = 0;
        validatedWorkerBundleTransitionIOGeneration = 0;
        workerExecResumeSource = true;
        break;
      case WorkerExecFault::targetExecFailed: workerExecForceTargetExecFailure = true; break;
      case WorkerExecFault::none: break;
    }

    if (!ProdigyWorkerBundleExecCarrier::makeInheritable(workerExecCarrierFD))
    {
      if (!workerExecResumeSource)
        std::fprintf(stderr, "neuron could not pass the worker exec carrier; retrying incumbent recovery\n");
      workerExecResumeSource = true;
      queueBundleExecRetry();
      return;
    }

    String failure;
    if (!workerExecResumeSource && !applyStagedWorkerRuntimeBPF(failure))
    {
      std::fprintf(stderr, "neuron could not apply the staged runtime program: %s\n", failure.c_str());
      workerExecResumeSource = true;
    }
    if (!workerExecResumeSource && !prodigyPublishPreparedBundleInstall(*workerExecInstall, &failure))
    {
      std::fprintf(stderr, "neuron could not publish the successor: %s\n", failure.c_str());
      workerExecResumeSource = true;
    }
    // Re-observe the exact seal after the root exchange and its sync. Both
    // root descriptors remain pinned, including when the exchange succeeded
    // but publication did not report durability.
    if (!workerExecResumeSource && !workerExecSealStillMatches()) workerExecResumeSource = true;

    if (workerExecResumeSource)
      std::fprintf(stderr, "neuron restarting the incumbent after revocation or failed publication\n");
    execWorkerBundle(!workerExecResumeSource);
  }

  bool receivedBundleSourceIsCurrent(const PendingReceivedBundleArtifact& operation) const
  {
    NeuronBrainControlStream *stream = operation.stream;
    return brain == stream && stream != nullptr && stream->ioGeneration == operation.streamGeneration &&
           streamIsActive(stream) && stream->tlsPeerUUID == operation.peerUUID &&
           (stream->transportEncryptionEnabled() == false || (stream->isTransportNegotiated() && stream->tlsPeerVerified));
  }

  void clearPendingBundleArtifact(const std::shared_ptr<PendingReceivedBundleArtifact>& operation)
  {
    if (pendingBundleArtifact == operation)
    {
      pendingBundleArtifact.reset();
    }
  }

  void queueBundleArtifactResponse(const std::shared_ptr<PendingReceivedBundleArtifact>& operation, bool success)
  {
    if (receivedBundleSourceIsCurrent(*operation) == false)
    {
      return;
    }
    const bool advertiseWorkerBundleTransition =
        success && ProdigyBinaryVersion >= ProdigyWorkerBundleTransitionBindingMinimumVersion &&
        controlTransportCredentials.enabled &&
        transportPeerProjectionControlCurrent(operation->stream, operation->streamGeneration, operation->peerUUID) &&
        controlPeerCurrentlyAuthorized(operation->peerUUID) &&
        operation->actualDigest == operation->stream->durableWorkerBundleStageSHA256 &&
        prodigyIsSHA256HexDigest(operation->actualDigest) &&
        prodigyIsSHA256HexDigest(operation->stream->durableWorkerBundleStageExecutableSHA256);
    const String capability = ProdigyIngressValidation::workerBundleTransitionStageCapability;
    const String& status = advertiseWorkerBundleTransition ? capability : operation->failure;
    Message::construct(operation->stream->wBuffer, NeuronTopic::updateBundle, success, operation->actualDigest, status);
    operation->stream->workerBundleTransitionAdvertised = advertiseWorkerBundleTransition;
    Ring::queueSend(operation->stream);
  }

  bool workerStageRequiresRuntimeBPFProof() const
  {
    return !isBrain && ProdigyBinaryVersion >= ProdigyPrivateRetainedPrimaryBalancerMinimumVersion &&
        brain && brain->isolatedTestRuntime && controlTransportCredentials.enabled;
  }

  static bool verifyWorkerStageRuntimeBPF(PendingReceivedBundleArtifact& operation,
      const ProdigyApprovedUpgradeBundle& target, String& failure)
  {
    ProdigyApprovedUpgradeBundle source;
    auto& proof = operation.workerRuntimeBPF;
    if (!prodigyIsSHA256HexDigest(proof.sourceBundleSHA256) ||
        operation.workerInstalledBundlePath.empty() ||
        !prodigyApproveBundleUpgradeContract(operation.workerInstalledBundlePath, source, &failure) ||
        source.bundleSHA256 != proof.sourceBundleSHA256 ||
        !prodigyClassifySameClusterRuntimeBPFDelta(source, target, proof.delta, &failure)) return false;
    if (!proof.delta.empty() &&
        (!source.contract.supportsRuntimeBPFHandoff(proof.delta.kind) || !target.contract.supportsRuntimeBPFHandoff(proof.delta.kind) ||
         !prodigyUpgradeVersionAtLeast(target.contract.binaryVersion, ProdigyPrivateRetainedPrimaryBalancerMinimumVersion)))
    {
      failure.assign("staged private worker pair cannot read the runtime BPF handoff"_ctv);
      return false;
    }
    proof.targetContractSHA256 = target.contract.contractSHA256;
    return true;
  }

  static bool approveExactWorkerBundleStage(PendingReceivedBundleArtifact& operation)
  {
    if (operation.workerExecClusterUUID == 0) return true;
    ProdigyApprovedUpgradeBundle approved;
    String failure;
    const String architecture(machineCpuArchitectureName(prodigyCurrentBuildMachineArchitecture()));
    if (prodigyApproveBundleUpgradeContract(operation.prepared.stageBundlePath, approved, &failure) &&
        approved.bundleSHA256 == operation.actualDigest &&
        prodigyValidateSameClusterUpgradeTarget(
            approved, architecture, operation.workerExecClusterUUID, &failure) &&
        (!operation.verifyWorkerRuntimeBPF || verifyWorkerStageRuntimeBPF(operation, approved, failure)))
    {
      operation.approvedExecutableSHA256 = approved.envelope.prodigySHA256;
      return true;
    }
    operation.failure = failure.empty() ?
        String("worker bundle upgrade contract approval failed"_ctv) : std::move(failure);
    std::fprintf(stderr, "neuron worker bundle target executable approval failed: %s\n",
                 operation.failure.c_str());
    return false;
  }

  // Bundle payloads are release-sized. The worker writes only a private,
  // verified stage; publication follows a Ring-owned source/epoch check.
  [[gnu::noinline]] void handleBundleUpdateMessage(Message *message)
  {
    uint8_t *args = message->args;
    String bundle = {};
    String expectedDigest = {};
    Message::extractToStringView(args, bundle);
    Message::extractToStringView(args, expectedDigest);
    if (acceptedWorkerBundleTransitionOperationID != 0) return;
    // The Brain can send the same bundle again before this stream answered the
    // first copy, as when the operator repeats the update. One answer covers both.
    if (pendingBundleArtifact != nullptr && receivedBundleSourceIsCurrent(*pendingBundleArtifact) &&
        prodigyIsSHA256HexDigest(expectedDigest) && pendingBundleArtifact->expectedDigest == expectedDigest) return;
    if (artifactIO == nullptr || brain == nullptr || streamIsActive(brain) == false ||
        pendingBundleArtifact != nullptr || bundle.size() == 0 || bundle.size() > ProdigyArtifactIO::maximumBytes)
    {
      std::fprintf(stderr, "neuron updateBundle artifact queue rejected bytes=%llu\n", (unsigned long long)bundle.size());
      if (brain != nullptr) queueCloseIfActive(brain);
      return;
    }

    brain->durableWorkerBundleStageSHA256.clear();
    brain->durableWorkerBundleStageExecutableSHA256.clear();
    brain->durableWorkerStagedRuntimeBPF = {};
    brain->workerBundleTransitionAdvertised = false;
    auto operation = std::make_shared<PendingReceivedBundleArtifact>();
    operation->stream = brain;
    operation->streamGeneration = brain->ioGeneration;
    operation->peerUUID = brain->tlsPeerUUID;
    operation->bundle.assign(bundle);
    operation->expectedDigest.assign(expectedDigest);
    if (!isBrain && ProdigyBinaryVersion >= ProdigyWorkerBundleTransitionBindingMinimumVersion &&
        controlTransportCredentials.enabled && prodigyIsSHA256HexDigest(expectedDigest))
      operation->workerExecClusterUUID = controlTransportCredentials.self.clusterUUID;
    operation->verifyWorkerRuntimeBPF = operation->workerExecClusterUUID && workerStageRequiresRuntimeBPFProof();
    if (operation->verifyWorkerRuntimeBPF)
    {
      String installRoot;
      if (installedBundleDigestReady && prodigyResolveCurrentInstallRoot(installRoot))
      {
        operation->workerRuntimeBPF.sourceBundleSHA256 = installedBundleDigest;
        prodigyResolveInstalledBundlePathForRoot(installRoot, operation->workerInstalledBundlePath);
      }
    }
    pendingBundleArtifact = operation;
    submitReceivedBundleArtifact(operation);
  }

  void submitReceivedBundleArtifact(const std::shared_ptr<PendingReceivedBundleArtifact>& operation)
  {
    const uint64_t bytes = operation->bundle.size();
    const ProdigyArtifactIO::Admission admission = artifactIO->admission(bytes);
    if (admission == ProdigyArtifactIO::Admission::jobCapacity || admission == ProdigyArtifactIO::Admission::byteCapacity)
    {
      // Container images hold the worker. Closing the stream would cost the
      // Brain every launch on this machine and send the whole bundle again,
      // so the one pending bundle waits for them instead.
      artifactIO->whenAdmissionMayChange(
          [this, lifetime = std::weak_ptr(asyncOperationLifetime), waiting = std::weak_ptr(operation)](bool) {
            const auto operation = waiting.lock();
            if (lifetime.expired() || operation == nullptr || pendingBundleArtifact != operation) return;
            // The Brain sends the bundle again on the next stream.
            if (receivedBundleSourceIsCurrent(*operation) == false)
            {
              clearPendingBundleArtifact(operation);
              deferredBundleTransition = false;
              return;
            }
            submitReceivedBundleArtifact(operation);
          });
      return;
    }
    if (artifactIO->submit(
            bytes,
            [operation] {
              if (prodigyPrepareBundleArtifact(operation->prepared,
                                                prodigyStagedBundlePath(),
                                                operation->bundle,
                                                operation->expectedDigest,
                                                &operation->failure))
              {
                operation->actualDigest.assign(operation->prepared.sha256);
                operation->bundle.reset();
                if (operation->workerExecClusterUUID)
                  (void)approveExactWorkerBundleStage(*operation);
              }
            },
            [this, operation] {
              if (operation->prepared.prepared == false ||
                  (operation->workerExecClusterUUID && !operation->failure.empty()) ||
                  receivedBundleSourceIsCurrent(*operation) == false)
              {
                queueBundleArtifactResponse(operation, false);
                clearPendingBundleArtifact(operation);
                deferredBundleTransition = false;
                (void)artifactIO->continueWith(
                    [operation] { prodigyDiscardPreparedBundleArtifact(operation->prepared); },
                    [] {},
                    [operation](std::exception_ptr) {});
                return;
              }
              if (prodigyPublishPreparedBundleArtifact(operation->prepared, &operation->failure) == false)
              {
                queueBundleArtifactResponse(operation, false);
                clearPendingBundleArtifact(operation);
                deferredBundleTransition = false;
                (void)artifactIO->continueWith(
                    [operation] { prodigyDiscardPreparedBundleArtifact(operation->prepared); },
                    [] {},
                    [operation](std::exception_ptr) {});
                return;
              }
              if (artifactIO->continueWith(
                      [operation] {
                        operation->durable = prodigyFsyncPublishedBundleArtifact(operation->prepared, &operation->failure);
                      },
                      [this, operation] {
                        if (operation->prepared.published == false || operation->durable == false || receivedBundleSourceIsCurrent(*operation) == false)
                        {
                          queueBundleArtifactResponse(operation, false);
                          clearPendingBundleArtifact(operation);
                          deferredBundleTransition = false;
                          if (operation->prepared.published)
                          {
                            (void)artifactIO->continueWith(
                                [operation] { prodigyDiscardPreparedBundleArtifact(operation->prepared); },
                                [] {},
                                [operation](std::exception_ptr) {});
                          }
                          return;
                        }
                        if (prodigyIsSHA256HexDigest(operation->expectedDigest) &&
                            operation->actualDigest == operation->expectedDigest)
                        {
                          operation->stream->durableWorkerBundleStageSHA256.assign(operation->actualDigest);
                          operation->stream->durableWorkerBundleStageExecutableSHA256 =
                              std::move(operation->approvedExecutableSHA256);
                          operation->stream->durableWorkerStagedRuntimeBPF = std::move(operation->workerRuntimeBPF);
                        }
                        const bool transitionAfterAck = deferredBundleTransition;
                        deferredBundleTransition = false;
                        queueBundleArtifactResponse(operation, true);
                        clearPendingBundleArtifact(operation);
                        if (transitionAfterAck)
                        {
                          operation->stream->transitionAfterBundleAck = true;
                        }
                      },
                      [this, operation](std::exception_ptr) {
                        operation->failure.assign("bundle artifact worker failed"_ctv);
                        queueBundleArtifactResponse(operation, false);
                        clearPendingBundleArtifact(operation);
                        deferredBundleTransition = false;
                      }) == false)
              {
                operation->failure.assign("bundle artifact publication continuation unavailable"_ctv);
                queueBundleArtifactResponse(operation, false);
                clearPendingBundleArtifact(operation);
                deferredBundleTransition = false;
              }
            },
            [this, operation](std::exception_ptr) {
              operation->failure.assign("bundle artifact worker failed"_ctv);
              queueBundleArtifactResponse(operation, false);
              clearPendingBundleArtifact(operation);
              deferredBundleTransition = false;
              (void)artifactIO->continueWith(
                  [operation] { prodigyDiscardPreparedBundleArtifact(operation->prepared); },
                  [] {},
                  [operation](std::exception_ptr) {});
            }) == false)
    {
      pendingBundleArtifact.reset();
      deferredBundleTransition = false;
      std::fprintf(stderr, "neuron updateBundle artifact worker queue full bytes=%llu\n", (unsigned long long)bytes);
      queueCloseIfActive(brain);
    }
  }

  // The live cgroup root is virtual solely so the retained-owner regression
  // can exercise the production scanner against an isolated filesystem tree.
  virtual String containerCgroupInventoryRoot(void) const
  {
    return ContainerStoreRoot::cgroupRoot();
  }

  bool containerCgroupOwned(uint128_t containerUUID) const override
  {
    return NeuronBase::containerCgroupOwned(containerUUID) || pendingStateUploadRestores.contains(containerUUID);
  }

  // Removes unpopulated container cgroups nothing owns: trees whose removal
  // gave up while the kernel was still finishing their processes, left by an
  // earlier Neuron. A successor inheriting a worker-exec snapshot adopts its
  // predecessor's containers and leaves this to their own destroy paths.
  void removeUnownedEmptyContainerCgroups(void)
  {
    // Only the daemon's Neuron owns the machine's containers.slice; a fixture
    // touches only the private root it supplies.
    const String root = containerCgroupInventoryRoot();
    if (inheritedWorkerExecSnapshot || (!ownsMachineRootCgroup() && root == ContainerStoreRoot::productionCgroupRoot)) return;
    (void)prodigyRemoveUnownedEmptyContainerCgroups(root, [this](uint128_t uuid) {
      return containerCgroupOwned(uuid);
    });
  }

  bool liveContainerInventoryProcessOwned(const std::string& name, pid_t pid) const
  {
    const auto found = containerByPid.find(pid);
    if (found != containerByPid.end() && found->second != nullptr)
    {
      const Container *container = found->second;
      if (container->pendingDestroy == false &&
          container->name.equal(String(name.c_str())) &&
          containers.contains(container->plan.uuid)) return true;
    }

    // A start suspended between its clone and publication. The inventory names
    // its plan from the pending launch, the restart or the container itself.
    // A failed start's child outlives all three until its kill completes.
    if (const auto starting = startingContainerProcesses.find(pid);
        starting != startingContainerProcesses.end() &&
        starting->second.name.equal(String(name.c_str())) &&
        (starting->second.abandoned ||
         isPendingContainerLaunch(starting->second.uuid) || containers.contains(starting->second.uuid) ||
         containerRestartInFlight(starting->second.uuid))) return true;

    // An authenticated Brain bootstrap creates this unpublished owner before
    // asynchronous network recovery can publish it.  The pending launch and
    // live process identity own the cgroup across a Brain stream replacement:
    // requiring the restore's old stream to be current here would withhold the
    // state upload needed to admit the replacement stream.  Recovery itself
    // still requires stateUploadRestoreCurrent before it can publish a process.
    for (const auto& [uuid, operation] : pendingStateUploadRestores)
    {
      if (operation == nullptr || operation->container == nullptr ||
          operation->container->pendingDestroy ||
          operation->terminalRetirementPending ||
          uuid != operation->container->plan.uuid ||
          operation->container->pid != pid ||
          operation->container->pidfd < 0 || operation->container->cgroup < 0 ||
          operation->container->name.equal(String(name.c_str())) == false ||
          !pendingContainerLaunchIsCurrent(uuid, operation->launchAdmissionGeneration) ||
          operation->epoch != stateUploadRestoreEpoch ||
          memcmp(&operation->fragment, &lcsubnet6, sizeof(lcsubnet6)) != 0 ||
          containers.contains(uuid))
      {
        continue;
      }
      return true;
    }
    return false;
  }

  virtual bool liveContainerInventoryComplete(String& failure) const
  {
    return prodigyContainerInventoryCgroupsOwned(
        containerCgroupInventoryRoot().c_str(),
        [this](const std::string& name, pid_t pid) {
          return liveContainerInventoryProcessOwned(name, pid);
        }, failure);
  }

  // Both ordinary Brain spin commands and an authenticated fresh
  // state-upload replay enter through this boundary. Tests can observe their
  // identity without changing the production launch sequencing.
  virtual void launchContainerFromBrain(ContainerPlan plan,
                                        uint128_t replaceContainerUUID,
                                        NeuronContainerMetricPolicy metricPolicy)
  {
    ContainerManager::spinContainer(std::move(plan), replaceContainerUUID, metricPolicy);
  }

  // The production path is Container-owned; tests use this narrow Neuron
  // boundary to hold and settle a recovery completion without netns/BPF I/O.
  virtual ProdigyHostTask<bool> restoreStateUploadNetworkAsync(
      Container *container,
      CoroutineStack *coro,
      String *failure,
      std::function<bool()> current)
  {
    if (container == nullptr)
    {
      if (failure) failure->assign("state upload restore container missing"_ctv);
      co_return false;
    }
    co_return co_await container->restoreNetworkAsync(coro, failure, std::move(current));
  }

protected:

  // Errors that say the host is out of descriptors or memory, never anything
  // about the member being read.
  static bool stateUploadResourceExhausted(int error)
  {
    return error == EMFILE || error == ENFILE || error == ENOMEM || error == ENOBUFS;
  }

  // readError, when given, receives the errno of a failed open or read
  // (0 when the read failed for its content).
  static bool readStateUploadProcess(int cgroup, int lookupError, pid_t& pid, bool sole = false, int *readError = nullptr)
  {
    pid = -1;
    if (readError) *readError = 0;
    if (cgroup < 0)
    {
      if (readError && lookupError != ENOENT) *readError = lookupError;
      return lookupError == ENOENT;
    }
    ProdigyBundleArtifactFD procs;
    procs = ::openat(cgroup, "cgroup.procs", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (procs < 0)
    {
      if (readError) *readError = errno;
      return false;
    }

    // Only a successful empty read proves absence in an existing leaf.
    char buffer[32];
    ssize_t bytes;
    do { bytes = ::read(procs, buffer, sizeof(buffer)); } while (bytes < 0 && errno == EINTR);
    if (bytes < 0 && readError) *readError = errno;
    if (bytes <= 0) return bytes == 0;
    const void *newline = std::memchr(buffer, '\n', size_t(bytes));
    if (!newline) return false;
    String output;
    output.assign(buffer, uint32_t(bytes));
    if (!prodigyParseFirstCgroupPID(output, pid)) return false;
    if (!sole) return true;
    return newline == buffer + bytes - 1 && ::read(procs, buffer, 1) == 0;
  }

  // True when pid is listed in the leaf's cgroup.procs now. Read after the
  // pidfd is opened, it proves that pidfd names a member and not a process
  // that reused the PID after the first read.
  static bool stateUploadProcessIsMember(int cgroup, pid_t pid, int *readError = nullptr)
  {
    if (readError) *readError = 0;
    if (cgroup < 0 || pid <= 0) return false;
    ProdigyBundleArtifactFD procs;
    procs = ::openat(cgroup, "cgroup.procs", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (procs < 0)
    {
      if (readError) *readError = errno;
      return false;
    }
    String listed = {};
    char buffer[4096];
    while (listed.size() < 1024 * 1024)
    {
      ssize_t bytes;
      do { bytes = ::read(procs, buffer, sizeof(buffer)); } while (bytes < 0 && errno == EINTR);
      if (bytes < 0)
      {
        if (readError) *readError = errno;
        return false;
      }
      if (bytes == 0) break;
      listed.append(buffer, uint64_t(bytes));
    }
    uint64_t start = 0;
    for (uint64_t index = 0; index <= listed.size(); ++index)
    {
      if (index < listed.size() && listed[index] != '\n') continue;
      if (index > start)
      {
        pid_t member = 0;
        bool numeric = true;
        for (uint64_t digit = start; digit < index && numeric; ++digit)
        {
          const char c = char(listed[digit]);
          numeric = c >= '0' && c <= '9' && member <= (std::numeric_limits<pid_t>::max() - (c - '0')) / 10;
          if (numeric) member = member * 10 + (c - '0');
        }
        if (numeric && member == pid) return true;
      }
      start = index + 1;
    }
    return false;
  }

  // Reads the leaf's first member and pins it with a pidfd proven, by a
  // second read of cgroup.procs, to name that member rather than a process
  // that reused its PID after the member exited. A member that exits between
  // the reads is read again; an empty leaf is an absent process (pid -1).
  // A present member is never returned without its pidfd: nothing may
  // signal or wait on a bare PID. False (fail closed, pid -1) when the leaf
  // cannot be read, never holds still, or its member cannot be pinned.
  // pinError then names a cause that says nothing about the member: any
  // failure of pidfd_open but ESRCH, or the host running out of descriptors
  // or memory at any step of the path (opening the leaf, opening or reading
  // cgroup.procs). Only that member is held for it; a zero pinError means
  // the leaf itself is unreadable or never held still.
  static bool pinStateUploadProcess(int cgroup, int lookupError, pid_t& pid, int& pidfd, int *pinError = nullptr)
  {
    pidfd = -1;
    if (pinError) *pinError = 0;
    for (uint32_t attempt = 0; attempt < 8; ++attempt)
    {
      int readError = 0;
      if (!readStateUploadProcess(cgroup, lookupError, pid, false, &readError))
      {
        if (pinError && stateUploadResourceExhausted(readError)) *pinError = readError;
        break;
      }
      if (pid <= 0) return true;
      const int candidate = int(::syscall(SYS_pidfd_open, pid, 0));
      const int openError = errno;
      int memberError = 0;
      if (candidate >= 0 && stateUploadProcessIsMember(cgroup, pid, &memberError))
      {
        pidfd = candidate;
        return true;
      }
      if (candidate >= 0)
      {
        ::close(candidate);
        if (stateUploadResourceExhausted(memberError))
        {
          if (pinError) *pinError = memberError;
          break;
        }
      }
      else if (openError != ESRCH)
      {
        if (pinError) *pinError = openError;
        break;
      }
    }
    pid = -1;
    return false;
  }

  // Retained members of the latest state upload whose live process could not
  // be pinned. Each is held: not adopted, never signalled or waited on, and
  // its live cgroup withholds the state-upload reply (the inventory cannot
  // account for it) while the rest of the upload is adopted as usual. The
  // pin is retried with growing delays; once it can be taken, the Neuron
  // asks for a fresh authoritative upload, which adopts the member. A member
  // whose dedicated cores could not be read back is held the same way, until
  // they can: adopting it without them would offer its cores to others.
  struct UnpinnedStateUploadMember {
    String leafPath;
    int pinError = 0;
    uint16_t unreadCores = 0;
  };
  bytell_hash_map<uint128_t, UnpinnedStateUploadMember> unpinnedStateUploadMembers;
  uint64_t unpinnedStateUploadRetryGeneration = 0;
  uint64_t unpinnedStateUploadRetryMs = 0;
  uint64_t unpinnedStateUploadRetryInitialMs = 250;
  uint64_t unpinnedStateUploadRetryMaximumMs = 10'000;

  void armUnpinnedStateUploadRetry(void)
  {
    unpinnedStateUploadRetryMs = unpinnedStateUploadRetryMs == 0
        ? unpinnedStateUploadRetryInitialMs
        : std::min<uint64_t>(unpinnedStateUploadRetryMs * 2, unpinnedStateUploadRetryMaximumMs);
    TimeoutPacket *retry = new TimeoutPacket();
    retry->identifier = ++unpinnedStateUploadRetryGeneration;
    retry->flags = uint64_t(NeuronTimeoutFlags::unpinnedStateUploadMemberRetry);
    retry->originator = this;
    retry->setTimeoutMs(unpinnedStateUploadRetryMs);
    Ring::queueTimeout(retry);
  }

  // The cores a retained member's slice really holds; 0 when unreadable.
  static uint16_t readRestoredLogicalCores(const String& slicePath, uint16_t requested, uint16_t (&lcores)[256])
  {
    String configured = {}, effective = {}, path = {};
    path.snprintf<"{}/cpuset.cpus"_ctv>(slicePath);
    Filesystem::openReadAtClose(-1, path, configured);
    path.snprintf<"{}/cpuset.cpus.effective"_ctv>(slicePath);
    Filesystem::openReadAtClose(-1, path, effective);
    return prodigyResolveRestoredLogicalCores(configured, effective, requested, lcores, std::size(lcores));
  }

  void holdUnpinnedStateUploadMember(uint128_t containerUUID, const String& leafPath, int pinError, uint16_t unreadCores = 0)
  {
    const bool first = unpinnedStateUploadMembers.empty();
    UnpinnedStateUploadMember& held = unpinnedStateUploadMembers[containerUUID];
    held.leafPath = leafPath;
    held.pinError = pinError;
    held.unreadCores = unreadCores;
    std::fprintf(stderr,
                 "neuron stateUpload held unpinned retained member uuid=%llu errno=%d(%s); retrying its pin\n",
                 (unsigned long long)containerUUID, pinError, strerror(pinError));
    if (first)
    {
      unpinnedStateUploadRetryMs = 0;
      armUnpinnedStateUploadRetry();
    }
  }

  // Forget the held members; a new authoritative upload re-evaluates them.
  void clearUnpinnedStateUploadMembers(void)
  {
    unpinnedStateUploadMembers.clear();
    unpinnedStateUploadRetryGeneration += 1; // retires an armed retry
    unpinnedStateUploadRetryMs = 0;
  }

  void retryUnpinnedStateUploadMembers(uint64_t generation)
  {
    if (generation != unpinnedStateUploadRetryGeneration || unpinnedStateUploadMembers.empty()) return;
    bool pinnable = false;
    for (auto& [uuid, held] : unpinnedStateUploadMembers)
    {
      const int cgroup = Filesystem::openDirectoryAt(-1, held.leafPath);
      const int lookupError = cgroup < 0 ? errno : 0;
      pid_t pid = -1;
      int pidfd = -1;
      int pinError = 0;
      const bool known = pinStateUploadProcess(cgroup, lookupError, pid, pidfd, &pinError);
      if (pidfd >= 0) ::close(pidfd);
      if (cgroup >= 0) ::close(cgroup);
      uint16_t lcores[256] = {};
      const bool coresUnread = known && pid > 0 && held.unreadCores > 0 &&
          readRestoredLogicalCores(held.leafPath.substr(0, held.leafPath.size() - "/leaf"_ctv.size()), held.unreadCores, lcores) == 0;
      // Pinned, or proven gone (an empty or removed leaf): only an
      // authoritative upload may decide it now. Any failure, including the
      // host's own descriptor or memory exhaustion while reopening the
      // leaf, keeps holding it; nothing here rejects the upload.
      if (known && !coresUnread) pinnable = true;
      else if (pinError != 0) held.pinError = pinError;
    }
    if (!pinnable)
    {
      armUnpinnedStateUploadRetry();
      return;
    }
    std::fprintf(stderr, "neuron held retained member can be pinned again; requesting a fresh state upload\n");
    clearUnpinnedStateUploadMembers();
    // The reply is withheld while the member was unaccounted for; the
    // ordinary reconnect obtains the authoritative upload that adopts it.
    rejectStateUpload();
  }

  // Owns the pinned pidfd until adoption takes it.
  struct StateUploadPinnedPidfd {
    int fd = -1;
    StateUploadPinnedPidfd() = default;
    StateUploadPinnedPidfd(const StateUploadPinnedPidfd&) = delete;
    StateUploadPinnedPidfd& operator=(const StateUploadPinnedPidfd&) = delete;
    ~StateUploadPinnedPidfd() { if (fd >= 0) ::close(fd); }
    int release(void) { return std::exchange(fd, -1); }
  };

  static bool stateUploadProcessUsesRoot(int root, int cgroup, pid_t pid, int pidfd)
  {
    // The idmapped pivot and the host view have different mount IDs.
    // Pin this incarnation across both the root and sole-membership checks.
    if (root < 0 || pid <= 0 || pidfd < 0) return false;
    struct pollfd watch = {pidfd, POLLIN, 0};
    char path[64];
    std::snprintf(path, sizeof(path), "/proc/%d/root", int(pid));
    struct stat expected = {}, observed = {};
    pid_t member = -1;
    return ::poll(&watch, 1, 0) == 0 &&
           ::fstat(root, &expected) == 0 && ::stat(path, &observed) == 0 &&
           S_ISDIR(observed.st_mode) && observed.st_dev == expected.st_dev && observed.st_ino == expected.st_ino &&
           readStateUploadProcess(cgroup, 0, member, true) && member == pid &&
           ::poll(&watch, 1, 0) == 0;
  }

  void rejectStateUpload()
  {
    stateUploadRestoreReplyPending = false;
    if (!brain) return;
    // Revoke both current and requested completions before the close CQE.
    fenceStateUploadRestoresForControl(brain);
    brain->commandsRejected = true;
    brain->rBuffer.clear();
    queueCloseIfActive(brain);
  }

  void queueNeuronStateUpload(void)
  {
    sweepRetainedWhiteholesOnceSettled();
    if (brain == nullptr || brain->commandsRejected)
    {
      return;
    }

    String inventoryFailure;
    // Publishing a retained process does not read its control connection yet.
    // The turn that arms the receive releases the inventory.
    if (Container *waiting = inheritedWorkerExecSnapshot ? unsettledWorkerExecContainerControl() : nullptr)
    {
      String reason = prodigyContainerControlAbsenceReason(waiting->controlAbsence, waiting->controlError);
      if (reason.empty()) reason.assign("not tried yet"_ctv);
      inventoryFailure.snprintf<"waiting for the control connection of container {}: {}"_ctv>(waiting->name, reason);
    }
    if (!inventoryFailure.empty() || !liveContainerInventoryComplete(inventoryFailure))
    {
      // Launch completion wakes the withheld reply. A cgroup may also drain
      // independently, so revisit the inventory on the same control stream.
      const bool repeated = withheldInventoryStream == brain &&
                            withheldInventoryGeneration == brain->ioGeneration;
      withheldInventoryStream = brain;
      withheldInventoryGeneration = brain->ioGeneration;
      withheldInventoryPeer = brain->tlsPeerUUID;
      armInventoryRetry();
      if (repeated) return;
      // This is a safety boundary: an empty or partial upload would let the
      // Brain schedule alongside an unaccounted retained process.  basics_log
      // is compiled out when BASICS_DEBUG is disabled, so retain this rare
      // production diagnostic for recovery operators.
      std::fprintf(stderr,
                   "neuron stateUpload withheld reason=%s trackedContainers=%zu pendingLaunches=%zu pendingRestores=%zu\n",
                   inventoryFailure.c_str(), size_t(containers.size()), size_t(pendingContainerLaunchPlans.size()),
                   size_t(pendingStateUploadRestores.size()));
      std::fflush(stderr);
#if PRODIGY_DEBUG
      for (const auto& [uuid, container] : containers)
      {
        PRODIGY_DEBUG_LOG(
            "neuron stateUpload withheld tracked uuid=%016llx%016llx pid=%d pendingDestroy=%d\n",
            (unsigned long long)(uuid >> 64), (unsigned long long)uuid,
            container ? int(container->pid) : -1, int(container && container->pendingDestroy));
      }
      for (const auto& [uuid, plan] : pendingContainerLaunchPlans)
      {
        PRODIGY_DEBUG_LOG(
            "neuron stateUpload withheld pending uuid=%016llx%016llx deploymentID=%llu\n",
            (unsigned long long)(uuid >> 64), (unsigned long long)uuid,
            (unsigned long long)plan.config.deploymentID());
      }
      PRODIGY_DEBUG_FLUSH();
#endif
      return;
    }

    withheldInventoryStream = nullptr;
    closeEndedInheritedContainerControls();
    uint32_t headerOffset = Message::appendHeader(brain->wBuffer, NeuronTopic::stateUpload);
    Message::appendAlignedBuffer<Alignment::one>(brain->wBuffer, (uint8_t *)&lcsubnet6, sizeof(struct local_container_subnet6));
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      String serializedPlan = {};
      // An in-place update reports its requested deployment only once it has
      // been applied (prodigy/container.inplace.update.h).
      BitseryEngine::serialize(serializedPlan,
          container->inPlaceUpdateInProgress ? container->inPlaceInventoryPlan : container->plan);
      Message::appendValue(brain->wBuffer, serializedPlan);
    }
    for (const auto& [uuid, plan] : pendingContainerLaunchPlans)
    {
      if (containers.contains(uuid)) continue;
      String serializedPlan = {};
      BitseryEngine::serialize(serializedPlan, plan);
      Message::appendValue(brain->wBuffer, serializedPlan);
    }
    // A cold restart rebuilds the member's cgroup, storage and artifact before
    // it is published. Left out here, Brain would take it for lost, replay the
    // upload and, after two empty answers, replace it.
    for (auto& [uuid, restart] : framesBehindRestart)
    {
      if (!restart.unpublished || containers.contains(uuid) || pendingContainerLaunchPlans.contains(uuid) ||
          isContainerLaunchRetired(uuid)) continue;
      String serializedPlan = {};
      BitseryEngine::serialize(serializedPlan, *restart.unpublished);
      Message::appendValue(brain->wBuffer, serializedPlan);
      restart.reportedStream = brain;
      restart.reportedGeneration = brain->ioGeneration;
    }
    Message::finish(brain->wBuffer, headerOffset);
    replayRecoveryStateToBrain();
    replayCredentialFailuresToBrain();
    replayContainerControlAbsencesToBrain();
    // After the inventory, so the master already knows these containers.
    pruneRefusedPairingActivations();
    for (const auto& [containerUUID, refused] : refusedPairingActivations)
    {
      for (const auto& [service, advertisement] : refused)
      {
        Message::construct(brain->wBuffer, NeuronTopic::pairingActivationRefused, containerUUID, service, uint8_t(advertisement));
      }
    }
    if (streamIsActive(brain)) Ring::queueSend(brain);
    // A master drops an earlier storage report when it reads this inventory.
    storageFailureReportedOn = 0;
    reportStorageFailure(internetBenchmarkClockMs());
  }

  // The container may still use a generation that this Neuron has replaced,
  // perhaps before a restart, so any other generation of a credential it was
  // delivered also counts until it has as many reports as are kept. The Brain
  // checks the generation.
  static bool containerMayReportCredential(const Container *container, const ProdigyCredentialFailure& failure)
  {
    if (container->plan.hasCredentialBundle == false) return false;
    const uint32_t reported = uint32_t(std::count_if(container->credentialFailures.begin(), container->credentialFailures.end(), [&](const ProdigyCredentialFailure& other) {
      return other.kind == failure.kind && other.name.equals(failure.name);
    }));
    const CredentialBundle& bundle = container->plan.credentialBundle;
    auto holds = [&](const auto& credentials, auto nameOf) {
      for (const auto& credential : credentials)
        if (nameOf(credential).equals(failure.name) && (credential.generation == failure.generation || reported < ProdigyCredentialFailure::maxPerCredential)) return true;
      return false;
    };
    switch (failure.kind)
    {
      case ProdigyCredentialKind::api: return holds(bundle.apiCredentials, [](const auto& value) -> const String& { return value.name; });
      case ProdigyCredentialKind::tlsIdentity: return holds(bundle.tlsIdentities, [](const auto& value) -> const String& { return value.name; });
      case ProdigyCredentialKind::tlsResumption: return holds(bundle.tlsResumptionSnapshots, [](const auto& value) -> const String& { return value.wormholeName; });
    }
    return false;
  }

  // ContainerTopic::credentialFailing: the container is untrusted, so only a
  // generation it was delivered counts, and each counts once.
  void noteContainerCredentialFailure(Container *container, ProdigyCredentialFailure&& failure)
  {
    if (container->pendingDestroy || containerMayReportCredential(container, failure) == false) return;
    for (const ProdigyCredentialFailure& reported : container->credentialFailures)
      if (reported.sameCredential(failure)) return;
    if (prodigyKeepCredentialFailure(container->credentialFailures, std::move(failure)) == false)
    {
      if (container->credentialFailureRefusalLogged == false)
      {
        container->credentialFailureRefusalLogged = true;
        std::fprintf(stderr, "prodigy error: container uuid=%016llx%016llx has %u outstanding credential failure reports; more are refused\n",
                     (unsigned long long)(container->plan.uuid >> 64), (unsigned long long)container->plan.uuid, ProdigyCredentialFailure::maxPerContainer);
      }
      return;
    }
    if (brain == nullptr || brain->credentialFailuresRequested == false) return;
    appendCredentialFailureRelay(container, container->credentialFailures.back());
    if (streamIsActive(brain)) Ring::queueSend(brain);
  }

  void appendCredentialFailureRelay(Container *container, const ProdigyCredentialFailure& failure)
  {
    String payload = {};
    if (!ProdigyWire::serializeCredentialFailureRelayPayload(payload, container->plan.uuid, failure)) return;
    const uint32_t headerOffset = Message::appendHeader(brain->wBuffer, NeuronTopic::containerCredentialFailing);
    Message::appendAlignedBuffer<Alignment::one>(brain->wBuffer, payload.data(), payload.size());
    Message::finish(brain->wBuffer, headerOffset);
  }

  // Empty metrics say that the container offers none.
  void queueApplicationMetricsToBrain(uint128_t containerUUID, uint64_t requestID, const String& metrics)
  {
    if (brain == nullptr) return;
    Message::construct(brain->wBuffer, NeuronTopic::applicationMetrics, containerUUID, requestID, metrics);
    if (streamIsActive(brain)) Ring::queueSend(brain);
  }

  void queuePairingHandoverAnswerToBrain(uint128_t containerUUID, uint128_t retiring, bool confirmed)
  {
    if (brain == nullptr) return;
    Message::construct(brain->wBuffer, NeuronTopic::pairingHandover, containerUUID, retiring, uint8_t(confirmed));
    if (streamIsActive(brain)) Ring::queueSend(brain);
  }

  void queueClientHandoverStateToBrain(uint128_t containerUUID, ProdigyClientHandover::State state, uint32_t remaining)
  {
    if (brain == nullptr) return;
    Message::construct(brain->wBuffer, NeuronTopic::clientHandover, containerUUID, uint8_t(state), remaining);
    if (streamIsActive(brain)) Ring::queueSend(brain);
  }

  // The Brain tells the peer to dial only after the answer. The container's own
  // half of the pairing came first on this stream, and is applied by now.
  void answerForwardingQuestions(Container *container)
  {
    if (brain == nullptr || container == nullptr || container->pendingDestroy) return;
    auto& questions = brain->forwardingQuestions;
    bool answered = false;
    for (auto it = questions.begin(); it != questions.end();)
    {
      if (it->first != container->plan.uuid ||
          (!container->plan.useHostNetworkNamespace && !container->pairingForwardingReady(it->second)))
      {
        ++it;
        continue;
      }
      Message::construct(brain->wBuffer, NeuronTopic::pairingForwarding, it->first, it->second);
      it = questions.erase(it);
      answered = true;
    }
    if (answered && streamIsActive(brain)) Ring::queueSend(brain);
  }

  void queuePanelAnswerToBrain(uint128_t containerUUID, uint64_t requestID, const String& answer)
  {
    if (brain == nullptr) return;
    Message::construct(brain->wBuffer, NeuronTopic::panel, containerUUID, requestID, answer);
    if (streamIsActive(brain)) Ring::queueSend(brain);
  }

  void queueMachineLoadToBrain(void)
  {
    if (brain == nullptr) return;
    MachineLoadSample sample = {};
    sample.monotonicMs = Time::msSinceBoot();
    prodigySampleMachineLoad(eth.name, ContainerStoreRoot::containers(), sample);
    for (const auto& [uuid, container] : containers)
    {
      if (container == nullptr || container->pendingDestroy || sample.containers.size() >= MachineLoadSample::maximumContainers) continue;
      MachineLoadSample::Container row = {};
      row.uuid = uuid;
      row.offersMetrics = container->offersApplicationMetrics;
      // Unreadable once the process is gone; such a container uses nothing.
      if (!readContainerCpuUsageUsec(container, row.cpuUsec)) continue;
      (void)readContainerMemoryWorkingSetBytes(container, row.memoryBytes);
      sample.containers.push_back(row);
    }
    String serialized = {};
    BitseryEngine::serialize(serialized, sample);
    Message::construct(brain->wBuffer, NeuronTopic::machineLoad, serialized);
    if (streamIsActive(brain)) Ring::queueSend(brain);
  }

  // Once the Brain asks, and after every state upload to it.
  void replayCredentialFailuresToBrain(void)
  {
    if (brain == nullptr || brain->credentialFailuresRequested == false) return;
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container == nullptr || container->pendingDestroy) continue;
      for (const ProdigyCredentialFailure& failure : container->credentialFailures)
        appendCredentialFailureRelay(container, failure);
    }
  }

  // After every state upload (a reconnect or a new master): the latest
  // recovery frame of every container that has one, and the report of an
  // in-place relaunch not yet followed by healthy, so a takeover loses
  // neither.
  void replayRecoveryStateToBrain(void)
  {
    if (brain == nullptr) return;
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    for (const auto& [uuid, container] : containers)
    {
      if (container == nullptr || container->pendingDestroy) continue;
      if (container->recoveryStallRelaunchedAtMs > 0 && container->recoveryStallReport.size() > 0)
        Message::construct(brain->wBuffer, NeuronTopic::containerFailed, uuid, container->recoveryStallRelaunchedAtMs,
                           container->recoveryStallRelaunchSignal, container->recoveryStallReport, true);
      if (container->recoveryProgressReported || container->plan.recoveryHeld)
        appendRecoveryProgressRelay(container, nowMs);
    }
  }

  // The frame the Brain sees: the held frame while held, else the latest.
  void appendRecoveryProgressRelay(Container *container, int64_t nowMs)
  {
    ProdigyRecoveryProgress frame = container->recoveryProgress;
    if (container->plan.recoveryHeld)
    {
      frame = {};
      frame.phase = RecoveryPhase::held;
      frame.reason = container->plan.recoveryHeldReason;
    }
    String payload = {};
    if (!ProdigyWire::serializeRecoveryProgressRelayPayload(payload, container->plan.uuid, frame, container->recoveryLastAdvanceMs))
      return;
    const uint32_t headerOffset = Message::appendHeader(brain->wBuffer, NeuronTopic::containerRecoveryProgress);
    Message::appendAlignedBuffer<Alignment::one>(brain->wBuffer, payload.data(), payload.size());
    Message::finish(brain->wBuffer, headerOffset);
    container->recoveryRelayedAtMs = nowMs;
    container->recoveryRelayPending = false;
  }

  void relayContainerRecoveryProgress(Container *container, int64_t nowMs)
  {
    if (brain == nullptr)
    {
      // Replayed with the next state upload.
      container->recoveryRelayPending = false;
      return;
    }
    appendRecoveryProgressRelay(container, nowMs);
    if (streamIsActive(brain)) Ring::queueSend(brain);
  }

  // ContainerTopic::recoveryProgress: record by the contract's rules, then
  // relay a held frame or a phase's first frame now and anything else at
  // most once per second, always the latest.
  void noteContainerRecoveryProgress(Container *container, const ProdigyRecoveryProgress& frame, int64_t nowMs)
  {
    bool relayNow = false;
    if (!container->acceptRecoveryProgress(frame, nowMs, relayNow)) return;
    if (relayNow || nowMs - container->recoveryRelayedAtMs >= prodigyRecoveryProgressRelayIntervalMs)
    {
      container->cancelRecoveryRelay();
      relayContainerRecoveryProgress(container, nowMs);
      return;
    }
    container->recoveryRelayPending = true;
    if (container->recoveryRelayTimer == nullptr)
    {
      TimeoutPacket *timer = new TimeoutPacket();
      timer->identifier = container->plan.uuid;
      timer->flags = uint64_t(NeuronTimeoutFlags::recoveryProgressRelay);
      timer->originator = this;
      timer->setTimeoutMs(uint64_t(std::max<int64_t>(container->recoveryRelayedAtMs + prodigyRecoveryProgressRelayIntervalMs - nowMs, 1)));
      container->recoveryRelayTimer = timer;
      Ring::queueTimeout(timer);
    }
  }

  // At msTilHealthy, or at a re-armed stall bound: true when this path
  // decided the container's fate and nothing is reported now. A held member
  // is never judged. A member advancing within msRecoveryStall waits for the
  // bound from its last advance. A stalled member is relaunched in place
  // once (same container, UUID and volume); a second stall falls through to
  // the ordinary health-deadline report with the stall named.
  virtual bool judgeRecoveryAtHealthDeadline(Container *container, int64_t nowMs)
  {
    if (container->plan.recoveryHeld) return true;
    if (!container->recoveryProgressReported) return false;
    if (int64_t remaining = container->recoveryStallRemainingMs(nowMs); remaining > 0)
    {
      container->armHealthDeadlineIn(remaining);
      return true;
    }
    const ProdigyRecoveryProgress& progress = container->recoveryProgress;
    container->recoveryStallReport.snprintf<"recovery stalled in phase {} at {itoa} of {itoa} for {itoa} ms"_ctv>(
        String(prodigyRecoveryPhaseName(progress.phase)), progress.value, progress.total,
        uint64_t(nowMs - container->recoveryLastAdvanceMs));
    std::fprintf(stderr, "neuron recovery stalled uuid=%llu %s relaunches=%u\n",
                 (unsigned long long)container->plan.uuid, container->recoveryStallReport.c_str(),
                 unsigned(container->recoveryStallRelaunches));
    if (container->recoveryStallRelaunches > 0 || container->plan.restartOnFailure == false) return false;
    container->recoveryStallRelaunches += 1;
    container->recoveryStallRelaunchKillPending = true;
    relaunchStalledContainerInPlace(container);
    return true;
  }

  // The kill's exit takes the ordinary restart path (restartOnFailure, not
  // killed on purpose), reported with the stall. Tests substitute it.
  virtual void relaunchStalledContainerInPlace(Container *container)
  {
    ContainerManager::signalLiveContainerProcess(container, SIGKILL);
  }

  bool stateUploadRestoreCurrent(const StateUploadRestoreOperation& operation, uint128_t containerUUID) const
  {
    return operation.container != nullptr && operation.container->pendingDestroy == false &&
           pendingContainerLaunchIsCurrent(containerUUID, operation.launchAdmissionGeneration) &&
           operation.epoch == stateUploadRestoreEpoch &&
           memcmp(&operation.fragment, &lcsubnet6, sizeof(lcsubnet6)) == 0 &&
           brain == operation.stream && brain != nullptr &&
           brain->ioGeneration == operation.streamGeneration && streamIsActive(brain) &&
           containers.contains(containerUUID) == false;
  }

  bool publishRestoredStateUploadContainer(StateUploadRestoreOperation& operation,
                                           uint128_t containerUUID, uint64_t epoch)
  {
    if (operation.container == nullptr || operation.terminalRetirementPending || containers.contains(containerUUID) ||
        operation.epoch != epoch || operation.container->pendingDestroy) return false;
    // A resize that arrived during the restore is applied once the container
    // is published; ending the pending launch first would drop it.
    std::optional<BrainContainerResize> resize;
    if (auto pending = pendingContainerResizes.find(containerUUID); pending != pendingContainerResizes.end())
    {
      resize = pending->second;
      pendingContainerResizes.erase(pending);
    }
    finishPendingContainerLaunch(containerUUID, operation.launchAdmissionGeneration);
    Container *container = operation.container.release();
    if (container == nullptr) return false;
    container->assignNeuronListenerPath();
    if (container->neuronListenerPath.size() == 0) { const String report = "restored container has no neuron listener path"_ctv; reportContainerFailed(container->plan.uuid, 0, 0, report, false); ContainerManager::destroyContainer(container); return false; }
    container->setSocketPath(container->neuronListenerPath.c_str());
    // Only the exact incarnation that was accepted healthy keeps its ingress
    // admission. `pushContainer` remains the sole publication owner.
    restoreLocalIngressAdmission(container);
    pushContainer(container); noteTaskAttemptRunning(container->plan); noteContainerLaunched(containerUUID); queueRestoredStateUploadContainerWaitid(container);
    armAdoptedHealthDeadline(container);
    openAdoptedContainerControl(container);
    if (resize) resizeContainerFromBrain(container, *resize);
    operation.settled = true;
    if (stateUploadRestoreReplyPending && !stateUploadRestoresPending() &&
        !stateUploadReplyHeldByCandidates() && epoch == stateUploadRestoreEpoch)
    {
      stateUploadRestoreReplyPending = false;
      queueNeuronStateUpload();
    }
    sweepRetainedWhiteholesOnceSettled();
    return true;
  }

  virtual void queueRestoredStateUploadContainerWaitid(Container *container)
  {
    ContainerManager::queueContainerWaitid(container);
  }

  bool finishStateUploadRestore(uint128_t containerUUID, uint64_t epoch, bool restored, String failure)
  {
    auto it = pendingStateUploadRestores.find(containerUUID);
    if (it == pendingStateUploadRestores.end() || it->second == nullptr || it->second->epoch != epoch)
    {
      return false;
    }

    StateUploadRestoreOperation *operation = it->second.get();
    Container *container = operation->container.get();
    const bool current = stateUploadRestoreCurrent(*operation, containerUUID);
    if (!current)
    {
      // Do not publish a candidate prepared for an obsolete fragment or
      // control generation. Keep its retained process/network wrapper for a
      // later authoritative state upload; destroying it would synchronously
      // delete the adopted netkit pair.
      // A same-fragment upload on a replacement control stream is newer
      // intent. Re-run only after this attempt has settled, preserving the
      // same owned candidate and never publishing on the obsolete stream.
      if (container != nullptr && !container->pendingDestroy && !containers.contains(containerUUID) &&
          operation->requestedStream == brain && brain != nullptr && streamIsActive(brain) &&
          operation->requestedGeneration == brain->ioGeneration &&
          (operation->stream != brain || operation->streamGeneration != brain->ioGeneration) &&
          epoch == stateUploadRestoreEpoch &&
          memcmp(&operation->fragment, &lcsubnet6, sizeof(lcsubnet6)) == 0)
      {
        operation->stream = brain;
        operation->streamGeneration = brain->ioGeneration;
        operation->epoch = stateUploadRestoreEpoch;
        return true;
      }
      if (stateUploadRestoreRemaining > 0) --stateUploadRestoreRemaining;
      if (epoch == stateUploadRestoreEpoch) stateUploadRestoreReplyPending = false;
      operation->settled = true;
      return false;
    }

    if (!restored)
    {
      // A retained candidate owns an already-live process.  A network restore
      // failure says nothing about that process's liveness, so it cannot use
      // the normal failed-launch path: restartContainer clears pid/pidfd and
      // launches a second process with this UUID while the original survives.
      // Keep the wrapper and pending-launch fence until matching authoritative
      // state can retry the restore.
      operation->restoreFailures += 1;
      // The failing step decides: one on this container's own objects (its
      // namespace, interfaces, addresses or kernel configuration) is
      // specific to it however many candidates fail; one on shared host
      // state (udev, the MTU source, BPF programs) or on exhausted
      // descriptors or memory is host-wide and says nothing against it.
      // Only a failure specific to this container, persisting well past a
      // transient, may end its process.
      const int64_t failedAtMs = Time::now<TimeResolution::ms>();
      const bool containerSpecific = container != nullptr && container->networkRestoreFailureContainerSpecific;
      operation->lastFailureContainerSpecific = containerSpecific;
      if (containerSpecific == false)
      {
        if (operation->hostWideFailureSinceMs == 0) operation->hostWideFailureSinceMs = failedAtMs;
        if (lastHostWideRestoreFailureLogMs == 0 ||
            failedAtMs - lastHostWideRestoreFailureLogMs >= int64_t(hostWideRestoreFailureLogIntervalMs))
        {
          lastHostWideRestoreFailureLogMs = failedAtMs;
          std::fprintf(stderr,
                       "restoreContainer retained network restore failing host-wide reason=%s; keeping every retained candidate and retrying\n",
                       failure.c_str());
          std::fflush(stderr);
        }
        // A host-wide condition past its bound is not left silent: the
        // Brain holds the member out of service (never killing or
        // replacing it) and tells the operator, while the restore retries.
        if (operation->hostWideFailureReported == false &&
            failedAtMs - operation->hostWideFailureSinceMs >= int64_t(stateUploadRestoreHostWideReportMs))
        {
          operation->hostWideFailureReported = true;
          String report;
          report.snprintf<"recovery stalled: retained network restore failing host-wide: {}"_ctv>(failure);
          reportContainerFailed(containerUUID, failedAtMs, prodigyContainerRecoveryHeldSignal, report, false);
        }
      }
      else
      {
        operation->hostWideFailureSinceMs = 0;
        operation->hostWideFailureReported = false;
        if (operation->containerSpecificFailureSinceMs == 0) operation->containerSpecificFailureSinceMs = failedAtMs;
        operation->containerSpecificFailures += 1;
        operation->lastContainerFailedStep = container->networkRestoreFailedStep;
      }
      // This attempt passed the step at which the container last failed
      // before a host step failed: that condition has cleared.
      if (containerSpecific == false && container != nullptr &&
          operation->lastContainerFailedStep != Container::NetworkRestoreStep::none &&
          container->networkRestoreFailedStep > operation->lastContainerFailedStep)
      {
        operation->containerSpecificFailureSinceMs = 0;
        operation->containerSpecificFailures = 0;
        operation->lastContainerFailedStep = Container::NetworkRestoreStep::none;
      }
      // However failures interleave, a candidate still not restored after
      // the overall bound is reported once; it stays alive and retrying.
      if (operation->overallStallReported == false && operation->admittedAtMs != 0 &&
          failedAtMs - operation->admittedAtMs >= int64_t(stateUploadRestoreOverallReportMs))
      {
        operation->overallStallReported = true;
        String report;
        report.snprintf<"recovery stalled: retained candidate not restored after {itoa} s: {}"_ctv>(
            uint64_t((failedAtMs - operation->admittedAtMs) / 1000), failure);
        reportContainerFailed(containerUUID, failedAtMs, prodigyContainerRecoveryHeldSignal, report, false);
      }
      // Retries repeat the same failure: report the first one only. The
      // runner reports once more if it stops retrying.
      if (containerSpecific && operation->containerSpecificFailureSinceMs == failedAtMs)
      {
        String retainedIdentity;
        retainedIdentity.snprintf<"{itoh}"_ctv>(containerUUID);
        std::fprintf(stderr,
                     "restoreContainer retained network restore failed uuid=%s pid=%d reason=%s; preserving retained process and retrying\n",
                     retainedIdentity.c_str(),
                     container ? int(container->pid) : -1,
                     failure.c_str());
        std::fflush(stderr);
      }
      if (stateUploadRestoreRemaining > 0) --stateUploadRestoreRemaining;
      // The runner watches this process and retries the restore, but the
      // reply no longer waits for it: it lists the candidate as a pending
      // launch.
      operation->networkRestoreFailed = true;
      operation->settled = true;
      if (stateUploadRestoreReplyPending && !stateUploadRestoresPending() &&
          !stateUploadReplyHeldByCandidates() && epoch == stateUploadRestoreEpoch)
      {
        stateUploadRestoreReplyPending = false;
        queueNeuronStateUpload();
      }
      return false;
    }

    if (stateUploadRestoreRemaining > 0) --stateUploadRestoreRemaining;
    operation->networkRestoreFailed = false;
    operation->networkRestored = true;

    (void)publishRestoredStateUploadContainer(*operation, containerUUID, epoch);
    return false;
  }

  // A generator frame awaits host tasks, not bare completions.
  static ProdigyHostTask<ProdigyRingReadableWait::Outcome> awaitStateUploadCandidateExit(int pidfd, uint64_t timeoutMs)
  {
    co_return co_await ProdigyRingReadableWait::await(pidfd, timeoutMs);
  }

  CoroutineGenerator<uint8_t> restoreStateUploadContainer(std::weak_ptr<uint8_t> lifetime, uint128_t containerUUID, uint64_t epoch)
  {
    auto it = pendingStateUploadRestores.find(containerUUID);
    if (it == pendingStateUploadRestores.end() || it->second == nullptr || it->second->epoch != epoch) co_return;
    // The map can rehash while suspended. Its individually owned operation
    // stays at a stable address until this runner is retired.
    StateUploadRestoreOperation *operation = it->second.get();
    uint64_t backoffMs = stateUploadRestoreRetryInitialMs;
    for (;;)
    {
      String failure = {};
      auto current = [this, lifetime, containerUUID, epoch]() -> bool {
        if (lifetime.expired()) return false;
        auto found = pendingStateUploadRestores.find(containerUUID);
        return found != pendingStateUploadRestores.end() && found->second != nullptr &&
               found->second->epoch == epoch && stateUploadRestoreCurrent(*found->second, containerUUID);
      };
      const bool restored = operation->networkRestored || co_await restoreStateUploadNetworkAsync(
          operation->container.get(), &operation->coro, &failure, std::move(current));
      if (lifetime.expired()) co_return;
      if (finishStateUploadRestore(containerUUID, epoch, restored, std::move(failure)))
      {
        epoch = operation->epoch;
        continue;
      }
      if (operation->networkRestoreFailed == false || operation->container == nullptr) break;

      // The network of a live retained process could not be restored. Nothing
      // else watches this unpublished process, so watch its pidfd here: an
      // exit hands it to the ordinary waitid owner, and a quiet interval
      // retries the restore, with growing delays and a bounded number of
      // times, while the admitting upload is still current. A newer upload
      // resumes this operation itself, which destroys this frame.
      bool retry = false;
      while (retry == false)
      {
        if (stateUploadRestoreFailureIsTerminal(*operation))
        {
          // A failure specific to this container outlasted any transient:
          // end in a definite outcome.
          failUnrestoredStateUploadCandidate(containerUUID);
          break;
        }
        const bool retriesLeft = stateUploadRestoreCurrent(*operation, containerUUID);
        // A newer intent decides this candidate: the reply no longer waits here.
        if (!retriesLeft) releaseUnrestoredStateUploadCandidate(containerUUID);
        // Adoption never retains a present process without its pidfd, and
        // nothing may wait on or signal a bare PID. Should one appear, the
        // candidate stays fenced for the next authoritative upload.
        const int pidfd = operation->container->pidfd;
        if (pidfd < 0) break;
        const ProdigyRingReadableWait::Outcome outcome =
            co_await awaitStateUploadCandidateExit(pidfd, retriesLeft ? backoffMs : stateUploadRestoreRetryMaximumMs);
        if (lifetime.expired()) co_return;
        if (operation->container == nullptr || operation->settled == false) break;
        if (outcome == ProdigyRingReadableWait::Outcome::readable)
        {
          handOffExitedStateUploadCandidate(containerUUID);
          co_return;
        }
        // A wait that could not be armed proves nothing about the process,
        // and must not spin. The Ring could not take the submission, so the
        // waitid owner could not watch the process either: leave the fenced
        // candidate to the next authoritative upload, which the released
        // reply asks for by listing it as a pending launch.
        if (outcome != ProdigyRingReadableWait::Outcome::timedOut) break;
        if (!retriesLeft || stateUploadRestoreCurrent(*operation, containerUUID) == false) continue;
        backoffMs = std::min<uint64_t>(backoffMs * 2, stateUploadRestoreRetryMaximumMs);
        // Retry under the same authoritative upload.
        operation->settled = false;
        stateUploadRestoreRemaining += 1;
        epoch = operation->epoch;
        retry = true;
      }
      if (retry == false)
      {
        if (operation->container != nullptr && operation->settled) releaseUnrestoredStateUploadCandidate(containerUUID);
        break;
      }
    }
    // The owning operation retains this frame until a later Ring turn retires
    // it. A void fire-and-forget coroutine has no owner to cancel safely.
    co_yield uint8_t(0);
  }

  // Delays between restore retries double from the initial one up to the
  // maximum; the maximum is also how often a candidate left to a newer
  // upload is checked for exit. Members so tests can shorten them.
  uint64_t stateUploadRestoreRetryInitialMs = 250;
  uint64_t stateUploadRestoreRetryMaximumMs = 10'000;
  constexpr static uint32_t stateUploadRestoreRetryLimit = 6;
  // How long a failure specific to one container must persist, over at
  // least stateUploadRestoreRetryLimit retries, before its process is ended.
  uint64_t stateUploadRestoreContainerFailureMs = 300'000;
  int64_t lastHostWideRestoreFailureLogMs = 0;
  uint64_t hostWideRestoreFailureLogIntervalMs = 300'000;
  // How long a host-wide failure may persist before the Brain is told.
  uint64_t stateUploadRestoreHostWideReportMs = 300'000;
  // How long any candidate may stay unrestored before the Brain is told.
  uint64_t stateUploadRestoreOverallReportMs = 1'800'000;

  bool stateUploadRestoreFailureIsTerminal(const StateUploadRestoreOperation& operation) const
  {
    return operation.lastFailureContainerSpecific && operation.containerSpecificFailureSinceMs != 0 &&
           operation.containerSpecificFailures > stateUploadRestoreRetryLimit &&
           Time::now<TimeResolution::ms>() - operation.containerSpecificFailureSinceMs >=
               int64_t(stateUploadRestoreContainerFailureMs);
  }

  // A candidate whose restore keeps failing for a reason specific to it,
  // well past any transient (stateUploadRestoreFailureIsTerminal): its
  // process keeps no working network and nothing else would ever settle
  // it. A host-wide failure never ends here. Kill the exact
  // process by its pidfd and hand it to the ordinary waitid owner, as an exit
  // of a candidate is handed: that owner reports the failure to the Brain and
  // restarts the container with a fresh network or retires it, as its plan
  // says, and retires its cgroup and network. The hand-off also releases the
  // state-upload reply. Runs from the candidate's own runner, so the operation
  // (which owns that frame) stays; only its container leaves.
  void failUnrestoredStateUploadCandidate(uint128_t containerUUID)
  {
    auto found = pendingStateUploadRestores.find(containerUUID);
    if (found == pendingStateUploadRestores.end() || found->second == nullptr ||
        found->second->container == nullptr || containers.contains(containerUUID)) return;
    const Container *container = found->second->container.get();
    std::fprintf(stderr,
                 "restoreContainer retained network restore failed %u times uuid=%llu pid=%d; killing it for its lifecycle owner\n",
                 found->second->restoreFailures, (unsigned long long)containerUUID, int(container->pid));
    int signalResult = -1;
#ifdef SYS_pidfd_send_signal
    if (container->pidfd >= 0) signalResult = int(syscall(SYS_pidfd_send_signal, container->pidfd, SIGKILL, nullptr, 0));
    else errno = EBADF;
#else
    errno = ENOSYS;
#endif
    if (signalResult != 0 && errno != ESRCH)
      basics_log("neuron unrestored candidate kill failed uuid=%llu pid=%d errno=%d(%s); its lifecycle owner waits for its exit\n",
                 (unsigned long long)containerUUID, int(container->pid), errno, strerror(errno));
    handOffExitedStateUploadCandidate(containerUUID);
  }

  // A candidate whose admitting upload is no longer current, or whose exit
  // can no longer be watched here, stays retained for the next authoritative
  // upload (or a kill), but it no longer holds the state-upload reply: the
  // reply lists it as a pending launch.
  void releaseUnrestoredStateUploadCandidate(uint128_t containerUUID)
  {
    auto found = pendingStateUploadRestores.find(containerUUID);
    if (found == pendingStateUploadRestores.end() || found->second == nullptr ||
        found->second->container == nullptr || found->second->awaitingAuthoritativeRetry) return;
    StateUploadRestoreOperation *operation = found->second.get();
    operation->awaitingAuthoritativeRetry = true;
    std::fprintf(stderr,
                 "restoreContainer retained network restore left to a newer upload uuid=%llu pid=%d failures=%u; awaiting authoritative retry\n",
                 (unsigned long long)containerUUID, int(operation->container->pid), operation->restoreFailures);
    if (stateUploadRestoreReplyPending && !stateUploadRestoresPending() &&
        !stateUploadReplyHeldByCandidates() && operation->epoch == stateUploadRestoreEpoch)
    {
      stateUploadRestoreReplyPending = false;
      queueNeuronStateUpload();
    }
  }

  // A retained candidate's process exited, or was killed once its restore
  // retries were spent, before its network was restored. Move it under the
  // ordinary waitid/destroy owner, exactly as an explicit kill of a
  // candidate does, so its exit is reported and its resources are retired;
  // then release the state-upload reply it was holding.
  void handOffExitedStateUploadCandidate(uint128_t containerUUID)
  {
    auto found = pendingStateUploadRestores.find(containerUUID);
    if (found == pendingStateUploadRestores.end() || found->second == nullptr ||
        found->second->container == nullptr || containers.contains(containerUUID)) return;
    StateUploadRestoreOperation *operation = found->second.get();
    finishPendingContainerLaunch(containerUUID, operation->launchAdmissionGeneration);
    Container *container = operation->container.release();
    operation->settled = true;
    std::fprintf(stderr,
                 "restoreContainer retained process handed to its waitid owner before its network was restored uuid=%llu pid=%d\n",
                 (unsigned long long)containerUUID, int(container->pid));
    containers.insert_or_assign(containerUUID, container);
    bindContainerProcessID(container, container->pid);
    RingDispatcher::installMultiplexee(container, this);
    queueRestoredStateUploadContainerWaitid(container);
    if (stateUploadRestoreReplyPending && !stateUploadRestoresPending() && !stateUploadReplyHeldByCandidates())
    {
      stateUploadRestoreReplyPending = false;
      queueNeuronStateUpload();
    }
    sweepRetainedWhiteholesOnceSettled();
  }

  void resumeStateUploadRestore(StateUploadRestoreOperation& operation, uint128_t containerUUID, uint64_t epoch)
  {
    operation.coro.cancelSuspended();
    operation.runner.reset();
    operation.fragment = lcsubnet6;
    operation.stream = brain;
    operation.streamGeneration = brain ? brain->ioGeneration : 0;
    operation.requestedStream = operation.stream;
    operation.requestedGeneration = operation.streamGeneration;
    operation.epoch = epoch;
    operation.settled = false;
    operation.restoreFailures = 0;
    operation.containerSpecificFailureSinceMs = 0;
    operation.lastFailureContainerSpecific = false;
    operation.containerSpecificFailures = 0;
    operation.lastContainerFailedStep = Container::NetworkRestoreStep::none;
    operation.hostWideFailureSinceMs = 0;
    operation.hostWideFailureReported = false;
    operation.awaitingAuthoritativeRetry = false;
    stateUploadRestoreRemaining += 1;
    operation.runner = std::make_unique<CoroutineGenerator<uint8_t>>(
        restoreStateUploadContainer(asyncOperationLifetime, containerUUID, epoch));
    (void)operation.runner->advance();
  }

  // One timer serves both reasons to ask the provider again. attempts is the
  // count of that reason alone: a long provider outage must not use up the
  // finite wait for a public IPv6 address.
  void queueBGPRefreshRetry(uint64_t generation, uint32_t& attempts)
  {
    bgpIPv6ReadinessRetryPendingGeneration = generation;
    if (bgpIPv6ReadinessRetryQueued) return;
    bgpIPv6ReadinessRetryTick.clear();
    bgpIPv6ReadinessRetryTick.flags = uint64_t(NeuronTimeoutFlags::bgpIPv6ReadinessRetry);
    bgpIPv6ReadinessRetryTick.identifier = generation;
    bgpIPv6ReadinessRetryTick.originator = this;
    bgpIPv6ReadinessRetryTick.setTimeoutMs(prodigyBGPIPv6ReadinessRetryDelayMs(attempts++));
    bgpIPv6ReadinessRetryQueued = true;
    Ring::queueTimeout(&bgpIPv6ReadinessRetryTick);
  }

  CoroutineGenerator<uint8_t> refreshRuntimeEnvironmentBGP(
      std::weak_ptr<uint8_t> lifetime,
      uint64_t generation)
  {
    BGPConfigurationRefreshOperation *operation = bgpConfigurationRefresh.get();
    if (operation == nullptr || operation->generation != generation)
    {
      co_return;
    }

    const bool ready = co_await iaas->refreshBGPConfiguration(&operation->coro);
    if (lifetime.expired() || bgpConfigurationRefresh.get() != operation ||
        operation->generation != generation || runtimeEnvironmentGeneration != generation)
    {
      co_return;
    }

    if (ready)
    {
      if (bgpProviderRefreshFailures != 0)
      {
        std::fprintf(stderr, "neuron BGP provider refresh recovered generation=%llu failures=%u\n",
                     (unsigned long long)generation, unsigned(bgpProviderRefreshFailures));
        bgpProviderRefreshFailures = 0;
      }
      NeuronBGPConfig bgpConfig = {};
      const NeuronBGPConfigurationRetry configurationRetry =
          iaas->gatherBGPConfig(bgpConfig, eth, private4);
      std::fprintf(stderr, "neuron BGP provider refresh complete generation=%llu enabled=%d peers=%u\n",
                   (unsigned long long)generation, int(bgpConfig.enabled),
                   unsigned(bgpConfig.peers.size()));
      if (!bgp)
      {
        bgp = std::make_unique<NeuronBGPRuntime>();
      }
      bgp->configure(bgpConfig);
      followBGPAddresses(configurationRetry);

      if (bgpConfig.enabled)
      {
        bgpIPv6ReadinessRetryAttempts = 0;
        bgpIPv6ReadinessRetryPendingGeneration = 0;
        if (bgpIPv6ReadinessRetryQueued)
        {
          Ring::queueCancelTimeout(&bgpIPv6ReadinessRetryTick);
        }
      }
      else if (prodigyBGPIPv6ReadinessRetryEligible(
                   true, bgpConfig, configurationRetry,
                   bgpIPv6ReadinessRetryAttempts))
      {
        std::fprintf(stderr, "neuron BGP waits for a public IPv6 address generation=%llu attempt=%u\n",
                     (unsigned long long)generation, unsigned(bgpIPv6ReadinessRetryAttempts + 1));
        queueBGPRefreshRetry(generation, bgpIPv6ReadinessRetryAttempts);
      }
      else
      {
        bgpIPv6ReadinessRetryPendingGeneration = 0;
      }
    }
    else
    {
      // Nothing else asks again until the control stream or the environment
      // changes, so this goes on for as long as the provider fails.
      if (bgpProviderRefreshFailures == 0)
      {
        std::fprintf(stderr, "neuron BGP provider refresh failed generation=%llu; asking again at least once a minute until it succeeds\n",
                     (unsigned long long)generation);
      }
      queueBGPRefreshRetry(generation, bgpProviderRefreshFailures);
    }
    operation->settled = true;

    // Retain an owner for the coroutine frame until the next configuration or
    // Neuron teardown. A detached HostTask could otherwise resume after its
    // provider delegate has been replaced.
    co_yield uint8_t(0);
  }

  void beginRuntimeEnvironmentReconfiguration(void)
  {
    runtimeEnvironmentGeneration += 1;
    bgpConfigurationRefresh.reset();
    bgpProviderRefreshFailures = 0;
    bgpIPv6ReadinessRetryAttempts = 0;
    bgpIPv6ReadinessRetryPendingGeneration = 0;
    if (bgpIPv6ReadinessRetryQueued)
    {
      Ring::queueCancelTimeout(&bgpIPv6ReadinessRetryTick);
    }
  }

  void scheduleRuntimeEnvironmentBGPRefresh(void)
  {
    auto operation = std::make_unique<BGPConfigurationRefreshOperation>();
    operation->generation = runtimeEnvironmentGeneration;
    BGPConfigurationRefreshOperation *owned = operation.get();
    bgpConfigurationRefresh = std::move(operation);
    owned->runner = std::make_unique<CoroutineGenerator<uint8_t>>(
        refreshRuntimeEnvironmentBGP(asyncOperationLifetime, owned->generation));
    (void)owned->runner->advance();
  }

  void retireCompletedStateUploadRestores(void)
  {
    Vector<uint128_t> completed = {};
    for (const auto& [uuid, operation] : pendingStateUploadRestores)
    {
      if (operation != nullptr && operation->settled && operation->container == nullptr)
      {
        completed.push_back(uuid);
      }
    }
    for (uint128_t uuid : completed) pendingStateUploadRestores.erase(uuid);
  }

  bool stateUploadRestoresPending(void) const { return stateUploadRestoreRemaining != 0; }

  bool retainedStateUploadCandidatesPending(void) const
  {
    for (const auto& [uuid, operation] : pendingStateUploadRestores)
      if (operation != nullptr && operation->container != nullptr) return true;
    return false;
  }

  // Retained candidates the state-upload reply still waits for. A candidate
  // whose restore has failed, or one left to a newer upload, stays retained
  // but no longer holds it.
  bool stateUploadReplyHeldByCandidates(void) const
  {
    for (const auto& [uuid, operation] : pendingStateUploadRestores)
      if (operation != nullptr && operation->container != nullptr && !operation->awaitingAuthoritativeRetry &&
          operation->restoreFailures == 0) return true;
    return false;
  }

  uint64_t currentStateUploadRestoreRound(void)
  {
    // A pending retained restore is still the same restoration round.
    return stateUploadRestoresPending() || retainedStateUploadCandidatesPending()
        ? stateUploadRestoreEpoch : ++stateUploadRestoreEpoch;
  }

  bool admitRepeatedStateUploadRestore(const ContainerPlan& plan,
      const NeuronContainerMetricPolicy& metrics, uint64_t epoch, const char **mismatch = nullptr)
  {
    auto found = pendingStateUploadRestores.find(plan.uuid);
    if (found == pendingStateUploadRestores.end()) return true; // Existing launch owner.
    StateUploadRestoreOperation& operation = *found->second;
    ContainerPlan admitted = {};
    if (!BitseryEngine::deserializeSafe(operation.planIdentity, admitted)) return false;
    const char *differs = containerLaunchIdentityMismatch(std::move(admitted), plan);
    if (mismatch != nullptr) *mismatch = differs;
    if (!operation.container || differs != nullptr ||
        memcmp(&operation.fragment, &lcsubnet6, sizeof(lcsubnet6)) != 0) return false;
    // The process is already running with the plan first admitted, and the
    // inventory must name what it holds. The Brain compares that inventory
    // with its mesh and its outstanding resizes and sends what differs, as it
    // does for a container that is already published.
    operation.container->neuronScalingDimensionsMask = metrics.scalingDimensionsMask;
    operation.container->neuronMetricsCadenceMs = metrics.metricsCadenceMs;
    operation.requestedStream = brain;
    operation.requestedGeneration = brain ? brain->ioGeneration : 0;
    if (operation.settled) resumeStateUploadRestore(operation, plan.uuid, epoch);
    return true;
  }

  bool beginStateUploadRestore(std::unique_ptr<Container> container, uint64_t epoch)
  {
    if (container == nullptr) return false;
    const uint64_t launchAdmissionGeneration = beginPendingContainerLaunch(container->plan);
    if (pendingStateUploadRestores.size() >= maximumPendingStateUploadRestores ||
        launchAdmissionGeneration == 0)
    {
      finishPendingContainerLaunch(container->plan.uuid, launchAdmissionGeneration);
      ContainerManager::releaseIsolatedCores(container.get());
      container->abandonRetainedNetworkForNeuronReplacement();
      return false;
    }
    const uint128_t containerUUID = container->plan.uuid;
    auto operation = std::make_unique<StateUploadRestoreOperation>();
    operation->container = std::move(container);
    operation->launchAdmissionGeneration = launchAdmissionGeneration;
    // Preserve the admitting Neuron fragment so a later exact retry is not
    // mistaken for a cross-fragment stateUpload.
    operation->fragment = lcsubnet6;
    operation->epoch = epoch;
    operation->admittedAtMs = Time::now<TimeResolution::ms>();
    if (!BitseryEngine::serialize(operation->planIdentity, operation->container->plan))
    {
      finishPendingContainerLaunch(containerUUID, launchAdmissionGeneration);
      ContainerManager::releaseIsolatedCores(operation->container.get());
      return false;
    }
    // The restore owns the member from here: whichever way it ends, its
    // destruction returns this reference.
    ContainerRegistry::retain(operation->container->plan.config.deploymentID());
    pendingStateUploadRestores.insert_or_assign(containerUUID, std::move(operation));
    StateUploadRestoreOperation& retainedOperation = *pendingStateUploadRestores.find(containerUUID)->second;
    resumeStateUploadRestore(retainedOperation, containerUUID, epoch);
    return true;
  }

  // A canary is never restarted: its exit is the verdict on it. A canary that
  // the rollout keeps is restarted like any other base or surge container.
  static void relabelContainerPlan(ContainerPlan& plan, ApplicationLifetime lifetime)
  {
    if (plan.lifetime == lifetime) return;
    plan.lifetime = lifetime;
    plan.restartOnFailure = plan.config.type != ApplicationType::task && lifetime != ApplicationLifetime::canary;
  }

  // The Brain sends this once, and the inventory names what is recorded here.
  // A launch that is still pending keeps it in the plans it starts from.
  void changeContainerLifetime(uint128_t containerUUID, ApplicationLifetime lifetime)
  {
    if (auto live = containers.find(containerUUID); live != containers.end())
    {
      PRODIGY_DEBUG_LOG("neuron changeContainerLifetime uuid=%llu deploymentID=%llu old=%u\n",
                        (unsigned long long)containerUUID,
                        (unsigned long long)live->second->plan.config.deploymentID(),
                        unsigned(live->second->plan.lifetime));
      PRODIGY_DEBUG_FLUSH();
      relabelContainerPlan(live->second->plan, lifetime);
    }
    if (auto pending = pendingContainerLaunchPlans.find(containerUUID); pending != pendingContainerLaunchPlans.end())
      relabelContainerPlan(pending->second, lifetime);
    if (auto replay = pendingContainerLaunchReplays.find(containerUUID); replay != pendingContainerLaunchReplays.end())
      relabelContainerPlan(replay->second.plan, lifetime);
    if (auto restore = pendingStateUploadRestores.find(containerUUID);
        restore != pendingStateUploadRestores.end() && restore->second != nullptr && restore->second->container != nullptr)
      relabelContainerPlan(restore->second->container->plan, lifetime);
  }

  bool retirePendingStateUploadRestore(uint128_t containerUUID)
  {
    auto found = pendingStateUploadRestores.find(containerUUID);
    if (found == pendingStateUploadRestores.end() || found->second == nullptr)
    {
      return false;
    }

    StateUploadRestoreOperation *pending = found->second.get();
    if (pending->container != nullptr && pending->container->pid > 0 &&
        pending->container->pidfd < 0)
    {
      // An adopted process is not this Neuron's child and a numeric PID can be
      // recycled. Without a pidfd, retain the exact candidate and terminal
      // fence without signalling or acknowledging an unproven identity.
      if (pending->settled == false && stateUploadRestoreRemaining > 0)
      {
        --stateUploadRestoreRemaining;
      }
      pending->coro.cancelSuspended();
      pending->runner.reset();
      pending->settled = true;
      pending->terminalRetirementPending = true;
      stateUploadRestoreReplyPending = false;
      return true;
    }

    std::unique_ptr<StateUploadRestoreOperation> operation = std::move(found->second);
    pendingStateUploadRestores.erase(found);
    if (operation->settled == false && stateUploadRestoreRemaining > 0)
    {
      --stateUploadRestoreRemaining;
    }
    operation->coro.cancelSuspended();
    operation->runner.reset();
    finishPendingContainerLaunch(containerUUID, operation->launchAdmissionGeneration);

    std::unique_ptr<Container> ownedContainer = std::move(operation->container);
    if (ownedContainer == nullptr)
    {
      return false;
    }

    // The candidate owns an already-live process but has not entered the
    // published container map. Move it under the ordinary waitid/destroy owner
    // before signalling it, so a kill acknowledgement still means that the
    // exact process has exited and all runtime resources were retired.
    Container *container = ownedContainer.release();
    container->killedOnPurpose = true;
    container->pendingKillAckToBrain = true;
    containers.insert_or_assign(containerUUID, container);
    bindContainerProcessID(container, container->pid);
    RingDispatcher::installMultiplexee(container, this);

    if (container->pid > 0)
    {
      ContainerManager::queueContainerWaitid(container);
      int signalResult = -1;
#ifdef SYS_pidfd_send_signal
      signalResult = int(syscall(SYS_pidfd_send_signal, container->pidfd, SIGKILL, nullptr, 0));
#else
      errno = ENOSYS;
#endif
      if (signalResult != 0 && errno != ESRCH)
      {
        basics_log("neuron retained restore kill failed uuid=%llu pid=%d errno=%d(%s); retaining lifecycle owner\n",
                   (unsigned long long)containerUUID,
                   int(container->pid),
                   errno,
                   strerror(errno));
      }
    }
    else
    {
      ContainerManager::destroyContainer(container);
    }

    if (!stateUploadRestoresPending() && stateUploadRestoreReplyPending)
    {
      stateUploadRestoreReplyPending = false;
      queueNeuronStateUpload();
    }
    sweepRetainedWhiteholesOnceSettled();
    return true;
  }

public:

  void neuronHandler(Message *message)
  {
    if (brain != nullptr && brain->commandsRejected)
    {
      PRODIGY_DEBUG_LOG("neuron brain control reject reason=commands-rejected topic=%u\n", unsigned(message->topic));
      PRODIGY_DEBUG_FLUSH();
      return;
    }
    const NeuronTopic topic = NeuronTopic(message->topic);
    const bool permitsLifecycleBootstrap = topic == NeuronTopic::transportCredentialLifecycle ||
        topic == NeuronTopic::registration;
    const bool currentlyAuthorized = controlTransportCredentials.enabled && brain != nullptr &&
        controlPeerCurrentlyAuthorized(brain->tlsPeerUUID);
    const bool lifecycleAuthorized = controlTransportCredentials.enabled && brain != nullptr && !currentlyAuthorized && permitsLifecycleBootstrap &&
        transportLifecycleControlAuthorized(brain->tlsPeerUUID);
    if (controlTransportCredentials.enabled && (!brain || (!currentlyAuthorized && !lifecycleAuthorized)))
    {
      PRODIGY_DEBUG_LOG(
          "neuron brain control reject reason=credential-gate topic=%u hasBrain=%d permitsLifecycleBootstrap=%d currentlyAuthorized=%d lifecycleAuthorized=%d lifecycleCandidate=%d\n",
          unsigned(message->topic), int(brain != nullptr), int(permitsLifecycleBootstrap), int(currentlyAuthorized),
          int(lifecycleAuthorized), int(brain != nullptr && brain->transportLifecycleCandidate));
      PRODIGY_DEBUG_FLUSH();
      if (brain) { brain->rBuffer.clear(); queueCloseIfActive(brain); }
      return;
    }
    uint8_t *args = message->args;
    uint8_t *terminal = message->terminal();

    ProdigyWorkerBundleTransitionBinding workerBinding;
    uint8_t workerTransitionMarker = 0;
    uint64_t workerTransitionSequence = 0;
    const bool payloadValid = topic == NeuronTopic::transitionToNewBundle
        ? ProdigyIngressValidation::decodeWorkerBundleTransitionPayload(
            args, terminal, workerBinding, &workerTransitionMarker, &workerTransitionSequence)
        : ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, args, terminal);
    if (!payloadValid)
    {
      PRODIGY_DEBUG_LOG(
          "neuron brain control reject reason=invalid-payload topic=%u argsBytes=%llu emptyPayload=%d\n",
          unsigned(message->topic),
          (unsigned long long)(terminal >= args ? terminal - args : 0), int(args == terminal));
      PRODIGY_DEBUG_FLUSH();
      if (brain)
      {
        brain->rBuffer.clear();
        queueCloseIfActive(brain);
      }
      return;
    }

    if (deferFrameBehindRestart(topic, message, args, terminal)) return;

    switch (NeuronTopic(message->topic))
    {
      case NeuronTopic::transportCredentialLifecycle:
        {
          uint128_t nonce = 0;
          String serialized;
          Message::extractArg<ArgumentNature::fixed>(args, nonce);
          Message::extractToStringView(args, serialized);
          ProdigyTransportCredentialLifecycleProjection projection;
          if (!BitseryEngine::deserializeSafe(serialized, projection) ||
              !prodigyTransportCredentialLifecycleProjectionValid(projection))
          { if (brain) queueCloseIfActive(brain); break; }
          receiveTransportCredentialLifecycleProjection(nonce, projection);
          break;
        }
      case NeuronTopic::transportCredentialPeers:
        {
          uint128_t nonce = 0;
          String serialized;
          Message::extractArg<ArgumentNature::fixed>(args, nonce);
          Message::extractToStringView(args, serialized);
          ProdigyTransportCredentialBootstrap projection = {};
          if (!BitseryEngine::deserializeSafe(serialized, projection) ||
              !prodigyTransportCredentialBootstrapValid(projection, false))
          { if (brain) queueCloseIfActive(brain); break; }
          receiveTransportCredentialPeerProjection(nonce, projection);
          break;
        }
      case NeuronTopic::statefulShardGroups:
        {
          uint128_t uuid = 0;
          String encoded;
          Message::extractArg<ArgumentNature::fixed>(args, uuid);
          Message::extractToStringView(args, encoded);
          const auto live = containers.find(uuid);
          StatefulShardGroups frame;
          if (args != terminal || live == containers.end() || !live->second ||
              !BitseryEngine::deserializeSafe(encoded, frame) || !prodigyStatefulShardGroupsValid(frame)) break;
          auto *local = live->second;
          if (!local->plan.isStateful || frame.deploymentID != local->plan.config.deploymentID() ||
              frame.shardGroup != local->plan.shardGroup || frame.groups < local->plan.nShardGroups) break;
          // A restart of this member boots with the current count.
          local->plan.nShardGroups = frame.groups;
          if (local->pendingDestroy) break;
          // The member learns only its own group and the count.
          StatefulShardGroupsNotice notice;
          if (frame.version == prodigyStatefulShardGroupsWithdrawnVersion)
            notice.version = prodigyStatefulShardGroupsNoticeWithdrawnVersion;
          notice.shardGroup = frame.shardGroup;
          notice.groups = frame.groups;
          String member;
          BitseryEngine::serialize(member, notice);
          prodigyKeepStatefulShardGroupsNotice(local->statefulShardGroupsMissed, std::move(member));
          if (!streamIsActive(local)) break;
          deliverMissedContainerState(local);
          Ring::queueSend(local);
          break;
        }
      case NeuronTopic::statefulStoreSourceCut:
        {
          uint128_t uuid = 0; String encoded = {};
          Message::extractArg<ArgumentNature::fixed>(args, uuid); Message::extractToStringView(args, encoded);
          ProdigyStatefulStoreSourceCut cut = {}; auto live = containers.find(uuid);
          NeuronBrainControlStream *stream = brain;
          if (args != terminal || !stream || !controlPeerCurrentlyAuthorized(stream->tlsPeerUUID) ||
              !transportPeerProjectionControlCurrent(stream, stream->ioGeneration, stream->tlsPeerUUID) ||
              live == containers.end() || !live->second || live->second->pendingDestroy ||
              !BitseryEngine::deserializeSafe(encoded, cut) || cut.response || cut.memberRequestUUID == 0 ||
              !prodigyStatefulStoreSourceCutValid(cut) || cut.sourceContainerUUID != uuid ||
              cut.sourceClusterUUID != controlTransportCredentials.self.clusterUUID ||
              cut.sourceDeploymentID != live->second->plan.config.deploymentID() ||
              cut.applicationID != live->second->plan.config.applicationID ||
              cut.shardGroup != live->second->plan.shardGroup || cut.nShardGroups != live->second->plan.nShardGroups) break;
          Message::construct(live->second->wBuffer, ContainerTopic::statefulStoreSourceCut, encoded);
          if (streamIsActive(live->second)) Ring::queueSend(live->second);
          break;
        }
      case NeuronTopic::statefulStoreProofRecovery:
        {
          uint128_t uuid = 0; String encoded = {};
          Message::extractArg<ArgumentNature::fixed>(args, uuid);
          Message::extractToStringView(args, encoded);
          ProdigyStatefulStoreProofRecovery request = {};
          auto live = containers.find(uuid);
          if (args != terminal || live == containers.end() || !live->second ||
              !BitseryEngine::deserializeSafe(encoded, request) || request.response ||
              !prodigyStatefulStoreProofRecoveryValid(request) || request.authority.targetContainerUUID != uuid ||
              request.authority.targetClusterUUID != controlTransportCredentials.self.clusterUUID ||
              request.authority.targetDeploymentID != live->second->plan.config.deploymentID() ||
              request.authority.applicationID != live->second->plan.config.applicationID ||
              request.authority.shardGroup != live->second->plan.shardGroup ||
              request.authority.nShardGroups != live->second->plan.nShardGroups) break;
          Message::construct(live->second->wBuffer, ContainerTopic::statefulStoreProofRecovery, encoded);
          Ring::queueSend(live->second);
          break;
        }
      case NeuronTopic::statefulMemberRetired:
        {
          // recipientUUID(16) control(variable): the recipient's application
          // and deployment, then the notice the container receives as is.
          uint128_t uuid = 0; String encoded = {};
          Message::extractArg<ArgumentNature::fixed>(args, uuid);
          Message::extractToStringView(args, encoded);
          ProdigyStatefulMemberRetirementControl control = {};
          auto live = containers.find(uuid);
          if (args != terminal || live == containers.end() || !live->second ||
              !ProdigyWire::deserializeStatefulMemberRetirementControlPayload(
                  reinterpret_cast<const uint8_t *>(encoded.data()), encoded.size(), control)) break;
          String notice = {};
          notice.setInvariant(encoded.data() + (prodigyStatefulMemberRetirementControlBytes - prodigyStatefulMemberRetirementNoticeBytes),
                              prodigyStatefulMemberRetirementNoticeBytes);
          (void)relayStatefulMemberRetirement(live->second, control, notice);
          break;
        }
      case NeuronTopic::statefulStoreSeedAuthority:
        {
          uint128_t uuid = 0; String encoded = {};
          Message::extractArg<ArgumentNature::fixed>(args, uuid);
          Message::extractToStringView(args, encoded);
          ProdigyStatefulStoreSeedAuthority authority = {};
          auto live = containers.find(uuid);
          if (args != terminal || live == containers.end() || !live->second ||
              !BitseryEngine::deserializeSafe(encoded, authority) || !prodigyStatefulStoreSeedAuthorityValid(authority)) break;
          const bool target = authority.targetContainerUUID == uuid &&
              authority.targetClusterUUID == controlTransportCredentials.self.clusterUUID &&
              authority.targetDeploymentID == live->second->plan.config.deploymentID();
          const bool donor = prodigyStatefulStoreSeedAuthorityHasCandidates(authority.protocolVersion) &&
              std::any_of(authority.candidateAuthorizations.begin(), authority.candidateAuthorizations.end(), [&](const auto& candidate) {
                return candidate.sourceContainerUUID == uuid && candidate.sourceClusterUUID == controlTransportCredentials.self.clusterUUID &&
                    candidate.sourceDeploymentID == live->second->plan.config.deploymentID() && candidate.pairingID != 0;
              });
          if ((!target && !donor) || authority.applicationID != live->second->plan.config.applicationID ||
              authority.shardGroup != live->second->plan.shardGroup || authority.nShardGroups != live->second->plan.nShardGroups) break;
          Message::construct(live->second->wBuffer, ContainerTopic::statefulStoreSeedAuthority, encoded);
          Ring::queueSend(live->second);
          break;
        }
      case NeuronTopic::registration:
        {
          if (brain && brain->transportLifecycleCandidate)
          {
            queueAttestedInitialBrainControlFrames(brain);
            break;
          }
          // requiresState(1)

          bool requiresState;
          Message::extractArg<ArgumentNature::fixed>(args, requiresState);

          if (requiresState)
          {
            queueNeuronStateUpload();
          }
          replayTerminalTaskAttemptJournal();

          break;
        }
      case NeuronTopic::machineHardwareInventoryFailure:
        {
          if (brain != nullptr)
          {
            brain->hardwareInventoryFailureRequested = true;
            (void)queueMachineHardwareInventoryFailureToBrainIfReady();
          }
          break;
        }
      case NeuronTopic::containerCredentialFailing:
        {
          if (brain != nullptr)
          {
            brain->credentialFailuresRequested = true;
            replayCredentialFailuresToBrain();
            if (brain->wBuffer.outstandingBytes() > 0 && streamIsActive(brain)) Ring::queueSend(brain);
          }
          break;
        }
      case NeuronTopic::containerControlAbsent:
        {
          if (brain != nullptr)
          {
            brain->controlAbsencesRequested = true;
            replayContainerControlAbsencesToBrain();
            if (brain->wBuffer.outstandingBytes() > 0 && streamIsActive(brain)) Ring::queueSend(brain);
          }
          break;
        }
      case NeuronTopic::machineLoad:
        {
          queueMachineLoadToBrain();
          break;
        }
      case NeuronTopic::applicationMetrics:
        {
          // containerUUID(16) requestID(8)
          uint128_t containerUUID = 0;
          uint64_t requestID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          Message::extractArg<ArgumentNature::fixed>(args, requestID);
          const auto it = containers.find(containerUUID);
          Container *container = it == containers.end() ? nullptr : it->second;
          if (container == nullptr || container->pendingDestroy || !container->offersApplicationMetrics || !streamIsActive(container))
          {
            queueApplicationMetricsToBrain(containerUUID, requestID, {});
            break;
          }
          container->applicationMetricsRequestID = requestID;
          String payload = {};
          ProdigyWire::Writer(payload).u64(requestID);
          (void)ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::applicationMetrics, payload);
          Ring::queueSend(container);
          break;
        }
      case NeuronTopic::pairingForwarding:
        {
          // containerUUID(16) peerAddress(16)
          uint128_t containerUUID = 0, address = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          Message::extractArg<ArgumentNature::fixed>(args, address);
          if (brain == nullptr) break;
          const std::pair<uint128_t, uint128_t> question(containerUUID, address);
          auto& questions = brain->forwardingQuestions;
          if (std::find(questions.begin(), questions.end(), question) == questions.end()) questions.push_back(question);
          if (const auto it = containers.find(containerUUID); it != containers.end()) answerForwardingQuestions(it->second);
          break;
        }
      case NeuronTopic::pairingHandover:
        {
          // containerUUID(16) then the notice, relayed unchanged.
          uint128_t containerUUID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          ProdigyPairingHandover notice = {};
          if (prodigyDecodePairingHandover(args, uint64_t(terminal - args), notice) == false) break;
          const auto it = containers.find(containerUUID);
          Container *container = it == containers.end() ? nullptr : it->second;
          if (container == nullptr || container->pendingDestroy || !container->takesPairingHandovers || !streamIsActive(container))
            queuePairingHandoverAnswerToBrain(containerUUID, notice.retiring, false);
          else if (subscriptionActivationWaits(containerUUID, notice.replacement))
            container->waitingPairingHandovers.push_back(notice);
          else
          {
            sendPairingHandover(container, notice);
            Ring::queueSend(container);
          }
          break;
        }
      case NeuronTopic::clientHandover:
        {
          // containerUUID(16) perSecond(4) limitMs(4)
          uint128_t containerUUID = 0;
          uint32_t perSecond = 0, limitMs = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          Message::extractArg<ArgumentNature::fixed>(args, perSecond);
          Message::extractArg<ArgumentNature::fixed>(args, limitMs);
          answerClientHandover(containerUUID, perSecond, limitMs);
          break;
        }
      case NeuronTopic::panel:
        {
          // containerUUID(16) requestID(8) request{4}
          uint128_t containerUUID = 0;
          uint64_t requestID = 0;
          String request = {};
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          Message::extractArg<ArgumentNature::fixed>(args, requestID);
          Message::extractToStringView(args, request);
          const auto it = containers.find(containerUUID);
          Container *container = it == containers.end() ? nullptr : it->second;
          if (container == nullptr || container->pendingDestroy || !streamIsActive(container))
          {
            ProdigyPanelAnswer absent = {};
            absent.status = 503;
            String answer = {};
            (void)ProdigyWire::serializePanelAnswer(answer, absent);
            queuePanelAnswerToBrain(containerUUID, requestID, answer);
            break;
          }
          // The Brain gives up on a read long before this many wait.
          auto& asked = container->panelRequestIDs;
          if (asked.size() >= Container::maximumPanelRequests) asked.erase(asked.begin());
          asked.push_back(requestID);
          String payload = {};
          ProdigyWire::Writer(payload).u64(requestID);
          payload.append(request);
          (void)ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::panel, payload);
          Ring::queueSend(container);
          break;
        }
      case NeuronTopic::stateUpload:
        {
          // Even a rejected replacement batch supersedes an unsent reply.
          withheldInventoryStream = nullptr;
          stateUploadRestoreReplyPending = false;
          stateUploadPlansAdmitted = false;
          firstAddressAssigned = false;
          heldWhiteholeUpload += 1;
          clearUnpinnedStateUploadMembers();
          retireCompletedStateUploadRestores();
          // fragment(4, 1) containerPlan{4}...
          struct local_container_subnet6 uploadedFragment = {};
          Message::extractBytes<Alignment::one>(args, (uint8_t *)&uploadedFragment, sizeof(struct local_container_subnet6));
          const bool hadFragments = haveFragments();
          const bool fragmentChanged = (memcmp(&lcsubnet6, &uploadedFragment, sizeof(uploadedFragment)) != 0);
          if ((stateUploadRestoreRemaining != 0 || retainedStateUploadCandidatesPending()) && fragmentChanged)
          {
            // A pending restore is bound to its assigned fragment. Let the
            // normal reconnect path obtain a fresh authoritative upload
            // rather than publishing either generation under the other.
            std::fprintf(stderr,
                         "neuron stateUpload rejected reason=pending-restore-fragment-changed\n");
            std::fflush(stderr);
            rejectStateUpload();
            break;
          }
          const uint64_t restoreEpoch = currentStateUploadRestoreRound();
          lcsubnet6 = uploadedFragment;
          basics_log("neuron apply stateUpload dpfx=%u mpfx=%u.%u.%u brainPresent=%d brainActive=%d fd=%d fslot=%d\n",
                     unsigned(lcsubnet6.dpfx),
                     unsigned(lcsubnet6.mpfx[0]),
                     unsigned(lcsubnet6.mpfx[1]),
                     unsigned(lcsubnet6.mpfx[2]),
                     int(brain != nullptr),
                     int(brain && streamIsActive(brain)),
                     (brain ? brain->fd : -1),
                     (brain ? brain->fslot : -1));
          if (hadFragments == false || fragmentChanged)
          {
            setupNetworking();
          }
          else
          {
            basics_log("neuron stateUpload networking already configured dpfx=%u mpfx=%u.%u.%u\n",
                       unsigned(lcsubnet6.dpfx),
                       unsigned(lcsubnet6.mpfx[0]),
                       unsigned(lcsubnet6.mpfx[1]),
                       unsigned(lcsubnet6.mpfx[2]));
          }

          // Container re-adoption carries several large domain values. Keep
          // them in a separate non-inlined frame so the bounded control
          // dispatcher does not reserve that storage for every Neuron topic.
          const char *stateUploadRejection = "unknown";
          const char *stateUploadMismatch = nullptr;
          auto applyStateUploadPlans = [this, &args, terminal, restoreEpoch, &stateUploadRejection, &stateUploadMismatch]() __attribute__((noinline)) -> bool {
            bool malformedStateUpload = false;
            // Members whose process is gone. Restarting one allocates cores,
            // so it waits until every running member of this upload has
            // booked the cores it already holds.
            struct AbsentMember {
              Container *container = nullptr;
              int cgroupLookupErrno = 0;
              NeuronContainerMetricPolicy metricPolicy;
            };
            std::vector<AbsentMember> absentMembers;
            while (args < terminal) // it's possible that some of these containers died right?
            {
            String buffer;
            Message::extractToStringView(args, buffer);
            if (buffer.data() > terminal || buffer.size() > uint64_t(terminal - buffer.data()))
            {
              stateUploadRejection = "plan-frame-bounds";
              malformedStateUpload = true;
              break;
            }

            NeuronContainerBootstrap bootstrap;
            NeuronContainerMetricPolicy metricPolicy;
            ContainerPlan restoredPlan;
            if (BitseryEngine::deserializeSafe(buffer, bootstrap))
            {
              restoredPlan = std::move(bootstrap.plan);
              metricPolicy = bootstrap.metricPolicy;
            }
            else if (BitseryEngine::deserializeSafe(buffer, restoredPlan) == false)
            {
              stateUploadRejection = "plan-decode";
              malformedStateUpload = true;
              break;
            }

            if (isContainerLaunchRetired(restoredPlan.uuid))
            {
              if (containers.contains(restoredPlan.uuid) ||
                  pendingStateUploadRestores.contains(restoredPlan.uuid))
              {
                // An explicit kill can still be draining the live owner. Its
                // normal close/waitid path owns the terminal acknowledgement.
                continue;
              }
              // Re-acknowledge the terminal decision after a repeated upload.
              // A queued spin carrying this UUID is stale and must stay fenced.
              String empty = {};
              reportContainerFailed(restoredPlan.uuid, 0, 0, empty, false);
              continue;
            }
            if (isPendingContainerLaunch(restoredPlan.uuid))
            {
              if (pendingContainerLaunchIsCurrent(restoredPlan.uuid,
                                                  containerLaunchControlGeneration) == false)
              {
                // The previous worker may still own cgroup/rootfs cleanup.
                // Retain this exact authenticated replay until its final
                // pending-launch callback marks the UUID drained; no second
                // worker may materialize the same UUID concurrently.
                const uint128_t replayUUID = restoredPlan.uuid;
                if (!queuePendingContainerLaunchReplay(std::move(restoredPlan), metricPolicy, &stateUploadMismatch))
                {
                  stateUploadRejection = "pending-replay-identity";
                  malformedStateUpload = true;
                  break;
                }
                if (pendingContainerLaunchIsDrained(replayUUID))
                {
                  resumeDrainedPendingContainerLaunchReplay(replayUUID);
                }
                continue;
              }
              if (!admitRepeatedStateUploadRestore(restoredPlan, metricPolicy, restoreEpoch, &stateUploadMismatch))
              {
                stateUploadRejection = "repeat-restore-admission";
                malformedStateUpload = true;
                break;
              }
              // The same UUID is still owned by a suspended spin coroutine.
              // Re-adoption is idempotent: wait for that launch rather than
              // manufacturing an absent-launch failure.
              continue;
            }
            if (auto existing = containers.find(restoredPlan.uuid); existing != containers.end() && existing->second != nullptr)
            {
              Container *liveContainer = existing->second;
              if (liveContainer->pendingDestroy == false)
              {
                liveContainer->neuronScalingDimensionsMask = metricPolicy.scalingDimensionsMask;
                liveContainer->neuronMetricsCadenceMs = metricPolicy.metricsCadenceMs;
                // The Brain states an ordinary plan once the repair that built
                // this member is over. The process goes on as it is; a restart
                // in place must not ask for that repair's seed again.
                if (liveContainer->plan.state == ContainerState::healthy &&
                    restoredPlan.statefulTopology.servingMode == StatefulTopologyServingMode::serve)
                  (void)endSeedBootstrap(liveContainer->plan);
                // A fresh host router has no static Whitehole bindings. Rehydrate
                // them from the locally owned live plan before skipping this
                // idempotent state-upload entry.
                if (liveContainer->plan.whiteholes.empty() == false)
                {
                  openWhiteholesForLocalContainer(liveContainer->plan.fragment,
                                                  liveContainer->plan.whiteholes);
                }
                basics_log("neuron stateUpload skipped existing live container uuid=%llu pid=%d state=%u\n",
                           (unsigned long long)liveContainer->plan.uuid,
                           int(liveContainer->pid),
                           unsigned(liveContainer->plan.state));
                continue;
              }
            }
            if (containerRestartInFlight(restoredPlan.uuid))
            {
              // The cold restart an earlier upload began still owns this UUID
              // and reports its own outcome. A second one would book more
              // cores, fail on the first one's cgroup and, cleaning up after
              // itself, kill the process the first had just started.
              continue;
            }
            if (std::any_of(absentMembers.begin(), absentMembers.end(), [&](const AbsentMember& absent) {
                  return absent.container->plan.uuid == restoredPlan.uuid;
                }))
            {
              // Repeated within this upload; its first entry settles it.
              continue;
            }
            if (auto quarantined = quarantinedContainerNetworks.find(restoredPlan.uuid);
                quarantined != quarantinedContainerNetworks.end())
            {
              Container *retained = quarantined->second;
              if (retained == nullptr || retained->plan.uuid != restoredPlan.uuid ||
                  retained->networkQuarantineRetained == false)
              {
                stateUploadRejection = "quarantined-owner-invalid";
                malformedStateUpload = true;
                break;
              }
              basics_log("neuron stateUpload skipped quarantined container network uuid=%llu state=%u\n",
                         (unsigned long long)retained->plan.uuid,
                         unsigned(retained->plan.state));
              continue;
            }

            uint32_t userID = 0;
            uint32_t executionHostID = 0;
            if (prodigyDeriveContainerHostIDs(restoredPlan, userID, executionHostID) == false)
            {
              stateUploadRejection = "container-host-id-derivation";
              malformedStateUpload = true;
              break;
            }

            Container *container = new Container();
            container->plan = std::move(restoredPlan);
            container->neuronScalingDimensionsMask = metricPolicy.scalingDimensionsMask;
            container->neuronMetricsCadenceMs = metricPolicy.metricsCadenceMs;

            container->name.assignItoa(container->plan.uuid);
            container->userID = userID;
            container->executionHostID = executionHostID;

            String path;
            const String cgroupRoot = containerCgroupInventoryRoot();
            path.snprintf<"{}/{}.slice/leaf"_ctv>(cgroupRoot, container->name);

            container->cgroup = Filesystem::openDirectoryAt(-1, path);
            const int cgroupLookupErrno = container->cgroup < 0 ? errno : 0;
            pid_t restoredPID = -1;
            // The pidfd pins the exact member read here: a PID reused after
            // the member exited is never adopted, signalled or waited on.
            StateUploadPinnedPidfd observedPID;
            int pinError = 0;
            const bool known = pinStateUploadProcess(container->cgroup, cgroupLookupErrno, restoredPID, observedPID.fd, &pinError);
            const bool processPresent = restoredPID > 0;
            if (!known && pinError != 0)
            {
              // Only this member is held; the rest of the upload proceeds.
              const uint128_t heldUUID = container->plan.uuid;
              holdUnpinnedStateUploadMember(heldUUID, path, pinError);
              // Its process could not be pinned, so it may be live.
              keepHeldMemberWhiteholes(container->plan, path);
              if (container->cgroup >= 0) ::close(std::exchange(container->cgroup, -1));
              delete container;
              String report;
              report.snprintf<"retained process could not be pinned: {}"_ctv>(String(strerror(pinError)));
              reportContainerFailed(heldUUID, Time::now<TimeResolution::ms>(), prodigyContainerRecoveryHeldSignal, report, false);
              continue;
            }
            if (!known)
            {
              stateUploadRejection = "restore-cgroup-read";
              if (container->cgroup >= 0) ::close(std::exchange(container->cgroup, -1));
              delete container;
              malformedStateUpload = true;
              break;
            }
            String heldReason;
            if (resolveStateUploadInPlaceStaging(
                    container->plan, processPresent,
                    [&](int liveArtifactFD) {
                      ProdigyBundleArtifactFD root;
                      root = ::openat(liveArtifactFD, "rootfs", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                      return stateUploadProcessUsesRoot(root, container->cgroup, restoredPID, observedPID.fd);
                    }, heldReason) == ContainerManager::InPlaceRecovery::hold)
            {
              // Only this member is held: no lifecycle owner is adopted and
              // both roots and any process stay untouched. The Brain learns
              // why; the next authoritative upload re-evaluates it.
              const uint128_t heldUUID = container->plan.uuid;
              if (processPresent && (!container->plan.whiteholes.empty() || heldWhiteholeMembers.contains(heldUUID)))
                keepHeldMemberWhiteholes(container->plan, path, observedPID.release());
              if (container->cgroup >= 0) ::close(std::exchange(container->cgroup, -1));
              delete container;
              String report;
              report.snprintf<"in-place recovery held: {}"_ctv>(heldReason);
              reportContainerFailed(heldUUID, Time::now<TimeResolution::ms>(), prodigyContainerRecoveryHeldSignal, report, false);
              continue;
            }

            if (processPresent)
            {
              // Nothing leaves a running container frozen on purpose: only a
              // dedicated-core move freezes its slice, and it thaws before it
              // returns. A slice or leaf found frozen here was left by a
              // Neuron that died during that move, so thaw it before the
              // container is adopted.
              path.snprintf<"{}/{}.slice"_ctv>(cgroupRoot, container->name);
              const int sliceFD = Filesystem::openDirectoryAt(-1, path);
              for (int fd : {sliceFD, container->cgroup})
              {
                bool thawed = false;
                if (const char *thawFailure = prodigyThawCgroupAt(fd, thawed); thawFailure != nullptr)
                  std::fprintf(stderr, "restoreContainer cannot thaw container uuid=%llu reason=%s\n",
                               (unsigned long long)container->plan.uuid, thawFailure);
                else if (thawed)
                  std::fprintf(stderr, "restoreContainer thawed a container left frozen uuid=%llu\n",
                               (unsigned long long)container->plan.uuid);
              }
              if (sliceFD >= 0) ::close(sliceFD);

              // Only a launch opens these beside the leaf. An adopted member
              // must reopen them too, or every later resize fails on the
              // missing background child and the memory scaler counts the
              // child's transient charge as the container's own.
              String childFailure = {};
              if (!ContainerManager::ensureIsolatedChildCgroupDescriptors(container, &childFailure) ||
                  !ContainerManager::ensureBackgroundChildCgroupDescriptor(container, &childFailure))
                std::fprintf(stderr, "restoreContainer child cgroup not reopened uuid=%llu reason=%s\n",
                             (unsigned long long)container->plan.uuid, childFailure.c_str());
            }

            memset(container->lcores, 0, sizeof(container->lcores));
            // A launch that never reached Neuron has no cpuset to recover.
            // Let the existing missing-process failure path resolve its UUID.
            if (processPresent && container->plan.usesIsolatedCPUs())
            {
              path.snprintf<"{}/{}.slice"_ctv>(cgroupRoot, container->name);
              const uint16_t plannedCores = container->plan.logicalCores();
              const uint16_t heldCores = readRestoredLogicalCores(path, plannedCores, container->lcores);
              if (heldCores == 0)
              {
                // Only this member is held; the rest of the upload proceeds.
                const uint128_t heldUUID = container->plan.uuid;
                path.append("/leaf"_ctv);
                holdUnpinnedStateUploadMember(heldUUID, path, EIO, plannedCores);
                keepHeldMemberWhiteholes(container->plan, path);
                if (container->cgroup >= 0) ::close(std::exchange(container->cgroup, -1));
                for (int fd : container->isolatedChildCgroups) ::close(fd);
                container->isolatedChildCgroups.clear();
                if (container->backgroundChildCgroup >= 0) ::close(std::exchange(container->backgroundChildCgroup, -1));
                delete container;
                const String report = "retained process's dedicated cores could not be read"_ctv;
                reportContainerFailed(heldUUID, Time::now<TimeResolution::ms>(), prodigyContainerRecoveryHeldSignal, report, false);
                continue;
              }
              // The plan carries what the Brain wants, which a resize not yet
              // applied, or refused, leaves different from what the process
              // holds. Adopt what it holds: the inventory then tells the
              // Brain the truth, and the resize it sends again really applies.
              if (heldCores != plannedCores)
              {
                std::fprintf(stderr, "restoreContainer adopted the held dedicated cores uuid=%llu held=%u planned=%u\n",
                             (unsigned long long)container->plan.uuid, unsigned(heldCores), unsigned(plannedCores));
                applicationApplyCPUCoreTarget(container->plan.config, heldCores);
              }
              ContainerManager::adoptIsolatedCoreSpan(container);
            }

            if (processPresent && container->plan.usesSharedCPUs())
            {
              // A container created by an older Neuron may carry another
              // quota period and no cpu.weight. Reapply the grant it was
              // admitted with so the adopted slice has today's ceiling and
              // floor. A failure leaves the process running under its old
              // settings; it is reported, not fatal.
              path.snprintf<"{}/{}.slice"_ctv>(cgroupRoot, container->name);
              const int sliceFD = Filesystem::openDirectoryAt(-1, path);
              const char *grantFailure = prodigyApplySharedCPUQuotaAt(sliceFD, applicationRequestedCPUMillis(container->plan.config));
              if (sliceFD >= 0) ::close(sliceFD);
              if (grantFailure != nullptr)
                std::fprintf(stderr, "restoreContainer shared CPU grant not reapplied uuid=%llu reason=%s\n",
                             (unsigned long long)container->plan.uuid, grantFailure);
            }

            if (processPresent)
            {
              // in the future if we ever need to run multiple processes inside a container,
              // then we'd need to check /proc/{pid}/status and line NSpid: 12345 1 to get the pid mapping to select pid 1
              container->pid = restoredPID;
              String observedArtifact;
              (void)ContainerStoreRoot::containersEntry(container->name, observedArtifact, "restored artifact");
              container->artifactQuotaVerified = ContainerManager::enforceArtifactQuota(
                  observedArtifact, container->plan.filesystemMB(), false, nullptr);
              if (!container->artifactQuotaVerified)
                std::fprintf(stderr, "restoreContainer retained rootfs simple quota unavailable uuid=%llu\n",
                             (unsigned long long)container->plan.uuid);
              // As with the cores: the inventory names the grant the disk
              // holds, so a storage resize that never finished is seen as such.
              if (container->plan.config.storageMB > 0)
                if (const uint32_t heldMB = ContainerManager::observedStorageGrantMB(container->name))
                  container->plan.config.storageMB = heldMB;
              // Proving the retained storage waits on the member's dirty data,
              // so it runs on the artifact worker. It holds the container's
              // storage turn until done; the backend stays empty meanwhile.
              ContainerManager::hydrateObservedContainerStorageBackendAsync(container);
              // The member pinned when the leaf was read, not a fresh open of
              // a PID that may have been reused since.
              container->pidfd = observedPID.release();
              container->nonChildPidfdLiveness = false;
              if (container->pidfd >= 0)
              {
                // A self-upgrade can retain a direct child. Preserve normal
                // waitid reaping there; only an adopted process reports ECHILD.
                siginfo_t waitability = {};
                int waitabilityResult = -1;
                do
                {
                  waitabilityResult = ::waitid(static_cast<idtype_t>(3), id_t(container->pidfd), &waitability, WEXITED | WNOHANG | WNOWAIT);
                } while (waitabilityResult < 0 && errno == EINTR);
                if (waitabilityResult < 0 && errno == ECHILD)
                {
                  container->nonChildPidfdLiveness = true;
                }
                else if (waitabilityResult < 0)
                {
                  container->retainedPidfdWaitabilityFailed = true;
                  std::fprintf(stderr, "restoreContainer retained pidfd waitability probe failed uuid=%llu pid=%d pidfd=%d errno=%d; retaining lifecycle owner\n",
                             (unsigned long long)container->plan.uuid,
                             int(container->pid),
                             container->pidfd,
                             errno);
                }
              }

              if (container->plan.useHostNetworkNamespace == false)
              {
                std::unique_ptr<Container> candidate(container);
                if (beginStateUploadRestore(std::move(candidate), restoreEpoch) == false)
                {
                  // A duplicate UUID was filtered above. Reaching this path
                  // therefore means the bounded restore queue could not own
                  // the candidate, so reject this malformed/overfull round.
                  stateUploadRejection = "restore-queue-admission";
                  malformedStateUpload = true;
                  break;
                }
                continue;
              }
              else
              {
                for (const IPPrefix& prefix : container->plan.addresses)
                {
                  eth.addIP(prefix);
                }

                installContainerMeshRoutes(eth);
              }

              container->assignNeuronListenerPath();
              if (container->neuronListenerPath.size() == 0)
              {
                const String report = "restored container has no neuron listener path"_ctv;
                reportContainerFailed(container->plan.uuid, 0, 0, report, false);
                continue;
              }
              container->setSocketPath(container->neuronListenerPath.c_str());
              restoreLocalIngressAdmission(container);
              ContainerRegistry::retain(container->plan.config.deploymentID());
              pushContainer(container);
              ContainerManager::adoptContainerInPlaceRetirement(container);
              noteTaskAttemptRunning(container->plan);
              noteContainerLaunched(container->plan.uuid);
              ContainerManager::queueContainerWaitid(container);
              armAdoptedHealthDeadline(container);
              openAdoptedContainerControl(container);
            }
            else
            {
              absentMembers.push_back({container, cgroupLookupErrno, metricPolicy});
            }
            }

            for (AbsentMember& absent : absentMembers)
            {
              Container *container = absent.container;
              if (container->plan.config.type == ApplicationType::task)
              {
                TaskTermination termination = {};
                termination.kind = TaskTerminationKind::lost;
                termination.observedAtMs = Time::now<TimeResolution::ms>();
                termination.summary.assign("task process missing during neuron restore"_ctv);
                (void)noteTaskAttemptTerminal(container->plan, termination);
                ContainerRegistry::retain(container->plan.config.deploymentID());
                ContainerManager::noteUnobservedMemberStorage(container);
                ContainerManager::destroyContainer(container);
              }
              else
              {
                const auto ownerProof = ContainerManager::proveMissingScheduledStateUploadOwner(
                    container->plan, container->cgroup, absent.cgroupLookupErrno);
                if (container->plan.restartOnFailure &&
                    ContainerManager::canFreshLaunchMissingScheduledStateUpload(container->plan, ownerProof))
                {
                  // This is a never-launched scheduled bootstrap.  It has no
                  // process, cgroup, artifact, or storage owner, so resume
                  // the ordinary spin instead of reporting a failed cold
                  // restart.  spinContainer owns its UUID deduplication.
                  ContainerPlan freshPlan = std::move(container->plan);
                  delete container;
                  launchContainerFromBrain(std::move(freshPlan), 0, absent.metricPolicy);
                  continue;
                }

                ContainerRegistry::retain(container->plan.config.deploymentID());
                bool restarted = false;
                uint128_t restoredUUID = container->plan.uuid;
                String restartFailure = {};
                if (container->plan.restartOnFailure)
                {
                  // This wrapper was reconstructed from state upload, but its
                  // cgroup had no process to re-adopt.  It is not a warm
                  // restart owner: discard the observed descriptor so the
                  // cold restart owner rebuilds the cgroup and hydrates storage.
                  if (container->cgroup >= 0)
                  {
                    close(container->cgroup);
                    container->cgroup = -1;
                  }
                  // The cold restart awaits the artifact worker. An outcome
                  // known before it suspends is handled below as before; a
                  // later one is retired and reported when it settles.
                  struct RestartOutcome {
                    bool settled = false;
                    bool restarted = false;
                    bool restoring = true;
                    String failure;
                  };
                  auto outcome = std::make_shared<RestartOutcome>();
                  ContainerManager::restartContainer(container,
                      [this, restoredUUID, outcome](bool started, String failure) {
                        outcome->settled = true;
                        outcome->restarted = started;
                        outcome->failure = std::move(failure);
                        if (!outcome->restoring) finishRestoredContainerRestart(restoredUUID, started, std::move(outcome->failure));
                      });
                  outcome->restoring = false;
                  if (!outcome->settled) continue;
                  restarted = outcome->restarted;
                  restartFailure = std::move(outcome->failure);
                }
                else
                {
                  ContainerManager::noteUnobservedMemberStorage(container);
                  ContainerManager::destroyContainer(container, ContainerManager::DestroyCause::processFailure);
                }

                if (restarted == false)
                {
                  // The terminal failure can be followed by a spin frame that
                  // Brain queued before this upload completed. Retire the exact
                  // UUID before reporting failure so that frame cannot create an
                  // owner which Brain will no longer track.
                  if (retireContainerLaunch(restoredUUID) == false)
                  {
                    // The rejected upload is sent again; the members after
                    // this one still settle now, as each owns a Container.
                    stateUploadRejection = "terminal-launch-retirement";
                    malformedStateUpload = true;
                    continue;
                  }
                }
                if (restarted == false && restartFailure.size() == 0)
                {
                  restartFailure.assign("container process missing during neuron restore"_ctv);
                }
                reportContainerFailed(restoredUUID, 0, 0, restartFailure, restarted);
              }
            }
            return malformedStateUpload == false;
          };
          const bool malformedStateUpload = applyStateUploadPlans() == false;

          if (malformedStateUpload)
          {
            basics_log("neuron stateUpload malformed plan payload\n");
            std::fprintf(stderr,
                         "neuron stateUpload rejected reason=%s field=%s\n",
                         stateUploadRejection, stateUploadMismatch ? stateUploadMismatch : "none");
            std::fflush(stderr);
            rejectStateUpload();
          }
          else
          {
            // Every container this Neuron owns is now known; a staged
            // in-place root of any other UUID is an orphan.
            ContainerManager::sweepOrphanContainerInPlaceStaging();
            stateUploadPlansAdmitted = true;
            releaseHeldMemberWhiteholes([&](const HeldWhiteholeMember& held) {
              return held.upload != heldWhiteholeUpload;
            });
            stateUploadRestoreReplyPending = true;
            if (!stateUploadRestoresPending() && !stateUploadReplyHeldByCandidates() &&
                stateUploadRestoreReplyPending)
            {
              stateUploadRestoreReplyPending = false;
              queueNeuronStateUpload();
            }
            sweepRetainedWhiteholesOnceSettled();
          }

          break;
        }
      case NeuronTopic::updateBundle:
        {
          handleBundleUpdateMessage(message);
          break;
        }
      case NeuronTopic::transitionToNewBundle:
        {
          if (workerTransitionMarker == ProdigyIngressValidation::solicitWorkerBundleResetReceipt)
          {
            receiveWorkerBundleResetSolicitation();
            break;
          }
          if (workerTransitionMarker == ProdigyIngressValidation::retireWorkerBundleResetCarrier)
          {
            receiveWorkerBundleCarrierRetirement(workerBinding, workerTransitionSequence);
            break;
          }
          if (workerTransitionMarker == ProdigyIngressValidation::rebindWorkerBundleResetCarrier)
          {
            receiveWorkerBundleCarrierRebind(workerBinding);
            break;
          }
          // A Brain machine's bundle arrives over the Brain peer stream and
          // its exec is the local Brain's. Its Neuron only stores the
          // binding that exec's carrier is sealed under; it never runs the
          // worker preparation or exec itself.
          if (isBrain && workerTransitionMarker == ProdigyIngressValidation::boundWorkerBundleTransition)
          {
            receiveBrainMachineBundleTransition(std::move(workerBinding));
            break;
          }
          // Drain and recovery ownership survive a revoked command and a
          // control-stream replacement. The same rollback operation cannot
          // start a second drain in the resumed process.
          if (bundleExecQuiescing || acceptedWorkerBundleTransitionOperationID != 0 ||
              inheritedWorkerExecSnapshot) break;
          if (!workerBinding.empty())
          {
            if (refusedWorkerBundlePreparation.operationID == workerBinding.operationID ||
                (retiredWorkerBundleResumedSource &&
                 retiredWorkerBundleBinding.operationID == workerBinding.operationID))
            {
              (void)reportRefusedWorkerBundlePreparation(workerBinding);
              break;
            }
            const uint64_t streamGeneration = brain ? brain->ioGeneration : 0;
            if (!workerBundleTransitionSourceCurrent(workerBinding, streamGeneration))
            {
              basics_log("neuron rejected bound bundle transition without a current source and durable stage\n");
              // Only the current enrolled master on the exact source archive
              // can receive a refusal. A stale command cannot displace the
              // retained refusal for another operation.
              if ((refusedWorkerBundlePreparation.empty() || refusedWorkerBundlePreparation == workerBinding) &&
                  reportRefusedWorkerBundlePreparation(workerBinding))
                refusedWorkerBundlePreparation = workerBinding;
              break;
            }
            acceptedWorkerBundleTransitionOperationID = workerBinding.operationID;
            refusedWorkerBundlePreparation = {};
            validatedWorkerBundleTransitionIOGeneration = streamGeneration;
            validatedWorkerBundleTransition = std::move(workerBinding);
            transitionToNewBundle();
          }
          else if (pendingBundleArtifact != nullptr)
          {
            deferredBundleTransition = true;
          }
          else
          {
            transitionToNewBundle();
          }
          break;
        }
      case NeuronTopic::updateOS:
        {
          String targetOSID = {};
          String targetOSVersionID = {};
          String updateCommand = {};
          Message::extractToStringView(args, targetOSID);
          Message::extractToStringView(args, targetOSVersionID);
          Message::extractToStringView(args, updateCommand);

          String targetOSIDText = {};
          String targetOSVersionIDText = {};
          String updateCommandText = {};
          targetOSIDText.assign(targetOSID);
          targetOSVersionIDText.assign(targetOSVersionID);
          updateCommandText.assign(updateCommand);

          NeuronBrainControlStream *requestStream = brain;
          const uint64_t requestGeneration = requestStream ? requestStream->ioGeneration : 0;
          const std::weak_ptr<uint8_t> lifetime = asyncOperationLifetime;
          startOperatingSystemUpdateAsync(std::move(targetOSIDText), std::move(targetOSVersionIDText),
                                          std::move(updateCommandText),
              [this, requestStream, requestGeneration, lifetime](bool started, String failure) mutable {
                if (lifetime.expired()) return;
                if (started)
                {
                  osUpdateProcess.requestStream = requestStream;
                  osUpdateProcess.requestGeneration = requestGeneration;
                  fleetAnnouncer.updateStarted(bgp.get(), int64_t(monotonicNowNs() / 1'000'000ULL));
                  reportFleetAnnouncing();
                  armFleetAnnounceTick();
                  return;
                }
                if (failure.empty()) failure.assign("OS update persistence failed"_ctv);
                reportOSUpdateNotStarted(requestStream, requestGeneration, failure);
              });

          break;
        }
      case NeuronTopic::assignFragment:
        {
          // fragment(4, 1)

          if (haveFragments() == false) firstAddressAssigned = true;
          Message::extractBytes<Alignment::one>(args, (uint8_t *)&lcsubnet6, sizeof(struct local_container_subnet6));
          basics_log("neuron assignFragment dpfx=%u mpfx=%u.%u.%u brainPresent=%d brainActive=%d fd=%d fslot=%d\n",
                     unsigned(lcsubnet6.dpfx),
                     unsigned(lcsubnet6.mpfx[0]),
                     unsigned(lcsubnet6.mpfx[1]),
                     unsigned(lcsubnet6.mpfx[2]),
                     int(brain != nullptr),
                     int(brain && streamIsActive(brain)),
                     (brain ? brain->fd : -1),
                     (brain ? brain->fslot : -1));
          setupNetworking();
          queueNeuronStateUpload();

          break;
        }
      case NeuronTopic::configureRuntimeEnvironment:
        {
          String serialized;
          Message::extractToStringView(args, serialized);

          ProdigyRuntimeEnvironmentConfig config = {};
          if (BitseryEngine::deserializeSafe(serialized, config))
          {
            prodigyApplyInternalRuntimeEnvironmentDefaults(config);
            configuredInterContainerMTU = config.test.enabled ? config.test.interContainerMTU : 0;
            configuredFakeIpv4Boundary = config.test.enabled && config.test.enableFakeIpv4Boundary;
            if (brain) brain->isolatedTestRuntime = config.test.enabled && !config.test.enableFakeIpv4Boundary;
            if (uint32_t maxSegmentSize = controlPlaneTCPMaxSegmentSize(AF_INET6); maxSegmentSize > 0)
            {
              if (brainListener.isFixedFile && brainListener.fslot >= 0)
              {
                Ring::queueSetSockOptInt(&brainListener, SOL_TCP, TCP_MAXSEG, int(maxSegmentSize), "neuron brain listener tcp maxseg");
              }
              else
              {
                (void)prodigySetTCPMaxSegmentSize(brainListener.fd, maxSegmentSize);
              }
              if (brain && brain->isFixedFile && brain->fslot >= 0)
              {
                Ring::queueSetSockOptInt(brain, SOL_TCP, TCP_MAXSEG, int(maxSegmentSize), "neuron brain control tcp maxseg");
              }
              else if (brain && brain->fd >= 0)
              {
                (void)prodigySetTCPMaxSegmentSize(brain->fd, maxSegmentSize);
              }
            }
            // Cancel an older provider-bound HTTP operation before replacing
            // its delegate. A late completion is then detached from this
            // Neuron and the new generation owns the only admissible result.
            beginRuntimeEnvironmentReconfiguration();
            iaas->configureRuntimeEnvironment(config);
            scheduleRuntimeEnvironmentBGPRefresh();
          }

          break;
        }
      case NeuronTopic::pullContainerLogs:
        {
          String serialized = {};
          Message::extractToStringView(args, serialized);
          ContainerLogsOperation operation = {};
          if (serialized.size() > containerLogsMaximumWireBytes ||
              BitseryEngine::deserializeSafe(serialized, operation) == false || operation.requestID == 0)
          {
            break;
          }
          (void)ContainerManager::collectContainerLogs(operation);
          String response = {};
          BitseryEngine::serialize(response, operation);
          if (brain != nullptr && streamIsActive(brain))
          {
            Message::construct(brain->wBuffer, NeuronTopic::pullContainerLogs, response);
            Ring::queueSend(brain);
          }
          break;
        }
      case NeuronTopic::requestContainerBlob:
        {
          // deploymentID(8) containerBlob{4}

          uint64_t deploymentID;
          Message::extractArg<ArgumentNature::fixed>(args, deploymentID);

          String containerBlob;
          Message::extractToStringView(args, containerBlob);
          PRODIGY_DEBUG_LOG("neuron requestContainerBlob response deploymentID=%llu bytes=%u pendingWaiters=%llu\n",
                       (unsigned long long)deploymentID,
                       unsigned(containerBlob.size()),
                       (unsigned long long)(pendingContainerDownloads.contains(deploymentID) ? pendingContainerDownloads.countEntriesFor(deploymentID) : 0));
          PRODIGY_DEBUG_FLUSH();

          if (containerBlob.size() == 0 && pendingContainerDownloads.contains(deploymentID))
          {
            // The Brain no longer has this image: its deployment was culled
            // while the request was on its way. Every waiter resumes without
            // it and its launch or update reports the failure.
            std::fprintf(stderr, "neuron requestContainerBlob image unavailable at the Brain deploymentID=%llu\n",
                         (unsigned long long)deploymentID);
            resumeStoredContainerDownload(deploymentID);
            break;
          }

          String ownedBlob = containerBlob.substr(0, containerBlob.size(), Copy::yes);
          if (queueReceivedContainerArtifact(brain, deploymentID, std::move(ownedBlob)) == false)
          {
            std::fprintf(stderr, "neuron requestContainerBlob artifact queue rejected deploymentID=%llu\n",
                       (unsigned long long)deploymentID);
            if (brain != nullptr)
            {
              queueCloseIfActive(brain);
            }
          }

          break;
        }
      case NeuronTopic::spinContainer:
        {
          // The optional initial operation belongs to the spin, outside the bootstrap.

          String inventoryFailure;
          if (!liveContainerInventoryComplete(inventoryFailure))
          {
            // Closing the stream costs the Brain every launch on it.
            std::fprintf(stderr, "neuron spinContainer withheld: %s\n", inventoryFailure.c_str());
            queueCloseIfActive(brain);
            break;
          }

          uint128_t replaceContainerUUID = 0;
          uint64_t operationID = 0;
          String buffer;
          if (!ProdigyIngressValidation::decodeSpinContainer(args, terminal, replaceContainerUUID, buffer, operationID))
          {
            basics_log("neuron spinContainer malformed plan payload\n");
            break;
          }

          ContainerPlan plan;
          NeuronContainerMetricPolicy metricPolicy;
          NeuronContainerBootstrap bootstrap;
          if (BitseryEngine::deserializeSafe(buffer, bootstrap))
          {
            plan = std::move(bootstrap.plan);
            metricPolicy = bootstrap.metricPolicy;
          }
          else if (operationID || BitseryEngine::deserializeSafe(buffer, plan) == false)
          {
            basics_log("neuron spinContainer plan deserialize failed\n");
            break;
          }
          PRODIGY_DEBUG_LOG("neuron spinContainer deploymentID=%llu appID=%u replaceUUID=%llu blobBytes=%llu blobSHA=%s\n",
                       (unsigned long long)plan.config.deploymentID(),
                       unsigned(plan.config.applicationID),
                       (unsigned long long)replaceContainerUUID,
                       (unsigned long long)plan.config.containerBlobBytes,
                       plan.config.containerBlobSHA256.c_str());
          PRODIGY_DEBUG_FLUSH();

          if (operationID && (!plan.uuid || !plan.isStateful || !plan.initialEmptyStoreAuthorized ||
                              plan.statefulTopology.operationID))
          {
            basics_log("neuron spinContainer initial operation requires a fresh stateful member\n");
            break;
          }
          plan.initialLaunchOperationID = operationID;
          launchContainerFromBrain(std::move(plan), replaceContainerUUID, metricPolicy);
          // Replacement is asynchronous and can reject before stopping the old
          // owner. Its destruction finalizer, not dispatch, acknowledges removal.

          break;
        }
      case NeuronTopic::containerLaunched:
        {
          ProdigyWire::ContainerLaunched request = {};
          if (ProdigyIngressValidation::decodeContainerLaunched(args, terminal, request))
            requestContainerLaunchConfirmation(request.containerUUID, request.operationID);
          break;
        }
      case NeuronTopic::taskAttemptTerminalAck:
        {
          uint64_t deploymentID = 0;
          uint32_t attemptNumber = 0;
          Message::extractArg<ArgumentNature::fixed>(args, deploymentID);
          Message::extractArg<ArgumentNature::fixed>(args, attemptNumber);
          acknowledgeTaskAttemptTerminal(deploymentID, attemptNumber);
          break;
        }
      case NeuronTopic::adjustContainerResources:
        {
          if (!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, args, terminal)) break;
          // containerUUID(16) nLogicalCores(2) memoryMB(4) storageMB(4) [isDownscale(1)] [graceSeconds(4)] [observationVersion(1)]

          uint128_t containerUUID = 0;
          uint16_t targetCores = 0;
          uint32_t targetMemoryMB = 0;
          uint32_t targetStorageMB = 0;
          bool isDownscale = false;
          uint32_t graceSeconds = 0;
          uint8_t observationVersion = 0;

          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          Message::extractArg<ArgumentNature::fixed>(args, targetCores);
          Message::extractArg<ArgumentNature::fixed>(args, targetMemoryMB);
          Message::extractArg<ArgumentNature::fixed>(args, targetStorageMB);

          if (terminal - args >= ptrdiff_t(sizeof(bool)))
          {
            Message::extractArg<ArgumentNature::fixed>(args, isDownscale);
          }

          if (terminal - args >= ptrdiff_t(sizeof(uint32_t)))
          {
            Message::extractArg<ArgumentNature::fixed>(args, graceSeconds);
          }
          if (args < terminal) Message::extractArg<ArgumentNature::fixed>(args, observationVersion);
          uint64_t deltaID = 0;
          if (observationVersion == ProdigyIngressValidation::containerResourceObservationResizeAdoptionVersion && args < terminal)
            Message::extractArg<ArgumentNature::fixed>(args, deltaID);
          if (args != terminal || observationVersion > ProdigyIngressValidation::containerResourceObservationResizeAdoptionVersion) break;

          const BrainContainerResize resize = {targetCores, targetMemoryMB, targetStorageMB, isDownscale,
                                               graceSeconds, observationVersion, deltaID};
          if (auto it = containers.find(containerUUID); it != containers.end())
          {
            // This one is newer than any the launch still holds.
            pendingContainerResizes.erase(containerUUID);
            resizeContainerFromBrain(it->second, resize);
          }
          else if (isPendingContainerLaunch(containerUUID) && !isContainerLaunchRetired(containerUUID))
          {
            // The Brain sends a resize once per control stream, and this
            // launch started at the old size.
            pendingContainerResizes.insert_or_assign(containerUUID, resize);
          }

          break;
        }
      case NeuronTopic::changeContainerLifetime:
        {
          // containerUUID(16) lifetime(1)

          uint128_t containerUUID;
          ApplicationLifetime lifetime = ApplicationLifetime::base;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          Message::extractArg<ArgumentNature::fixed>(args, lifetime);
          changeContainerLifetime(containerUUID, lifetime);

          break;
        }
      case NeuronTopic::stopDrainedReplacement:
        {
          uint128_t containerUUID = 0;
          uint64_t deploymentID = 0;
          uint32_t containerID = 0;
          uint64_t successorID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          Message::extractArg<ArgumentNature::fixed>(args, deploymentID);
          Message::extractArg<ArgumentNature::fixed>(args, containerID);
          Message::extractArg<ArgumentNature::fixed>(args, successorID);

          auto current = containers.find(containerUUID);
          if (current == containers.end() || !current->second)
          {
            const bool completed = std::any_of(drainedReplacementReceipts.begin(), drainedReplacementReceipts.end(),
                [&](const DrainedReplacementReceipt& receipt) {
                  return receipt.containerUUID == containerUUID && receipt.deploymentID == deploymentID &&
                         receipt.containerID == containerID && receipt.successorID == successorID;
                });
            if (completed && brain != nullptr && streamIsActive(brain))
            {
              Message::construct(brain->wBuffer, NeuronTopic::stopDrainedReplacement,
                                 containerUUID, deploymentID, containerID, successorID, uint8_t(1));
              Ring::queueSend(brain);
            }
            break;
          }
          Container *container = current->second;
          // Whatever the application does, this must end in a receipt: the
          // drain never waits on the application's own cooperation.
          if (args != terminal || container->pendingDestroy ||
              container->plan.config.type != ApplicationType::stateless ||
              container->plan.config.deploymentID() != deploymentID ||
              generateLocalContainerID(container->plan.fragment) != containerID ||
              !container->replacementTCPDrainPublished ||
              container->replacementTCPSuccessorDeploymentID != successorID)
          {
            break;
          }
          if (retireContainerLaunch(containerUUID) == false)
          {
            // The fence is full, as for killContainer below: without a new
            // stream the Brain would repeat this stop forever.
            if (brain != nullptr)
            {
              brain->commandsRejected = true;
              queueCloseIfActive(brain);
            }
            break;
          }

          if (containerBetweenRestarts(container))
          {
            stopDrainedReplacement(container);
            break;
          }

          // Every router has withdrawn new admissions. First retire the
          // source's UDP targets here, where its flow rows live, so the next
          // datagram of each UDP flow passes to the successor; the source
          // still answers what it already received (reply rule iv). Then
          // stop it: the stop is the drain signal and its kill switch bounds
          // the drain at prodigyStatelessStopTimeoutSeconds. A duplicate
          // keeps the original deadline.
          ensureSwitchboard()->retireDrainedUDPTargets(containerID, [this, containerUUID](bool retired) {
            auto live = containers.find(containerUUID);
            if (live == containers.end() || !live->second || live->second->pendingDestroy) return;
            if (!retired)
              basics_log("neuron drained replacement UDP target retirement failed containerUUID=%llu: stopping anyway\n",
                         (unsigned long long)containerUUID);
            stopDrainedReplacement(live->second);
          });
          break;
        }
      case NeuronTopic::singleHolder:
        {
          // containerUUID(16) body{4}: relayed unchanged to that container.
          if (!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, args, terminal)) break;
          uint128_t containerUUID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          String body;
          Message::extractToStringView(args, body);
          ProdigySingleHolderNotice notice = {};
          if (prodigyDecodeSingleHolderNotice(body.data(), body.size(), notice) == false) break;
          auto live = containers.find(containerUUID);
          if (live == containers.end())
          {
            keepSingleHolderNoticeForLaunch(containerUUID, notice);
            break;
          }
          if (live->second == nullptr || live->second->pendingDestroy) break;
          recordSingleHolderNotice(containerUUID, notice);
          Container *container = live->second;
          if (!streamIsActive(container)) container->singleHolderMissed = true;
          else if (sendSingleHolderNotice(container, notice)) Ring::queueSend(container);
          break;
        }
      case NeuronTopic::fleetClusters:
        {
          // containerUUID(16) body{4}: relayed unchanged to that container.
          if (!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, args, terminal)) break;
          uint128_t containerUUID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          String body;
          Message::extractToStringView(args, body);
          fleetBrain = brain;
          fleetBrainIOGeneration = brain == nullptr ? 0 : brain->ioGeneration;
          auto live = containers.find(containerUUID);
          if (live == containers.end())
          {
            keepFleetClustersForLaunch(containerUUID, body);
            break;
          }
          Container *container = live->second;
          if (container == nullptr || container->pendingDestroy) break;
          recordFleetClusters(containerUUID, body);
          if (streamIsActive(container)) replayFleetClusters(container);
          else container->fleetClustersMissed = true;
          break;
        }
      case NeuronTopic::updateContainerInPlace:
        {
          // containerUUID(16) bootstrap{4}
          if (!ProdigyIngressValidation::validateNeuronPayloadForNeuron(message->topic, args, terminal)) break;
          uint128_t containerUUID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          String buffer;
          Message::extractToStringView(args, buffer);
          NeuronContainerBootstrap bootstrap;
          if (BitseryEngine::deserializeSafe(buffer, bootstrap) == false || bootstrap.plan.uuid != containerUUID)
          {
            // Without an exact plan there is no deployment to answer for;
            // the member keeps running its current binary.
            basics_log("neuron updateContainerInPlace bootstrap deserialize failed\n");
            break;
          }
          updateContainerInPlaceFromBrain(containerUUID, std::move(bootstrap.plan), bootstrap.metricPolicy);
          break;
        }
      case NeuronTopic::killContainer:
        {
          // containerUUID(16), then keepStorage(1) if the data must stay

          uint128_t containerUUID;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);
          const bool keepStorage = args != terminal;

          forgetContainerLaunchConfirmation(containerUUID);
          // Kill is terminal for this UUID. It can overtake a queued spin whose
          // coroutine has not claimed the pending-launch map yet.
          if (retireContainerLaunch(containerUUID) == false)
          {
            // The bounded control-local fence is full. Closing this stream
            // discards all queued frames and advances the launch generation.
            if (brain != nullptr)
            {
              brain->commandsRejected = true;
              queueCloseIfActive(brain);
            }
            break;
          }
          if (!containers.contains(containerUUID)) dropPendingContainerPayloads(containerUUID);

          if (const auto pending = pendingStateUploadRestores.find(containerUUID); keepStorage && pending != pendingStateUploadRestores.end() &&
              pending->second && pending->second->container) pending->second->container->keepStorage = true;
          if (retirePendingStateUploadRestore(containerUUID))
          {
            break;
          }
          if (auto it = containers.find(containerUUID); it != containers.end())
          {
            Container *container = it->second;
            if (keepStorage) container->keepStorage = true;
            PRODIGY_DEBUG_LOG(
                         "neuron killContainer command uuid=%llu deploymentID=%llu lifetime=%u pendingDestroy=%d killedOnPurpose=%d pid=%d\n",
                         (unsigned long long)containerUUID,
                         (unsigned long long)container->plan.config.deploymentID(),
                         unsigned(container->plan.lifetime),
                         int(container->pendingDestroy),
                         int(container->killedOnPurpose),
                         int(container->pid));
            PRODIGY_DEBUG_FLUSH();
            container->pendingKillAckToBrain = true;
            // A container between restart attempts has no process that can
            // consume the cooperative stop frame.  Waiting for its normal
            // sTilKillable deadline would strand deployment destruction (and
            // an accepted operator cancellation) for the full application
            // shutdown timeout.  Cancel the pending restart and retire the
            // already-stopped container through the normal destruction owner.
            if (containerBetweenRestarts(container))
            {
              cancelContainerRestart(container);
              ContainerManager::destroyContainer(container);
            }
            else
            {
              // A stopping container takes no new public flows; established
              // flows keep their owner until it exits.
              withdrawLocalIngress(container);
              container->stop();
            }
          }
          else if (brain)
          {
            queueContainerKillAck(containerUUID);
          }

          break;
        }
      case NeuronTopic::resetSwitchboardState:
        {
          // Check the installed evidence before the reset's router setters
          // deliberately mark the data plane dirty for reconciliation.
          bool retainLocalWormholes = false;
          ProdigyBoundWorkerSwitchboardReset boundProof;
          String serialized;
          const bool hasLocalOwnerProof = args != terminal;
          if (hasLocalOwnerProof) Message::extractToStringView(args, serialized);
          const bool hasBoundProof = !serialized.empty() &&
              uint8_t(serialized[0]) == ProdigyBoundWorkerSwitchboardReset::version;
          if (!hasBoundProof && unboundSwitchboardResetRefused())
          {
            rejectWorkerBundleReset(nullptr);
            break;
          }
          if (hasBoundProof)
          {
            const auto *binding = currentWorkerBundleResetEvidence();
            if (serialized.size() > SwitchboardLocalWormholeSnapshot::maximumBytes ||
                !BitseryEngine::deserializeSafe(serialized, boundProof) ||
                !prodigyBoundWorkerSwitchboardResetValid(boundProof) || !binding || boundProof.binding != *binding ||
                boundProof.machineUUID != controlTransportCredentials.self.nodeUUID ||
                !brain->workerBundleResetSolicitationAnswered ||
                brain->pendingWorkerBundleResetSequence != 0 ||
                boundProof.sequence != brain->acceptedWorkerBundleResetSequence + 1)
            {
              rejectWorkerBundleReset(nullptr);
              break;
            }
            applyBoundWorkerSwitchboardReset(std::move(boundProof));
            break;
          }
          else if (hasLocalOwnerProof && switchboard)
          {
            SwitchboardLocalWormholeSnapshot snapshot;
            if (serialized.size() > SwitchboardLocalWormholeSnapshot::maximumBytes ||
                !BitseryEngine::deserializeSafe(serialized, snapshot))
              basics_log("neuron switchboard reset received malformed local owner proof\n");
            else
              retainLocalWormholes = switchboard->canRetainLocalWormholes(snapshot, [this](const auto& expected) {
                Container *container = findTrackedContainerByLocalID(expected.containerID);
                SwitchboardWormholeDesiredState desired;
                String encoded, revision;
                if (!container || container->plan.state != ContainerState::healthy || !container->plan.runtimeReady ||
                    !buildContainerWormholeDesiredState(container->plan.wormholes, desired) ||
                    !prodigyEncodeWormholeDesiredState(desired, encoded) ||
                    !prodigyComputeWormholeDesiredStateRevision(expected.containerID, encoded, revision) ||
                    revision != expected.revision) return SwitchboardLocalWormholeOwner{};
                return localSwitchboardWormholeOwner(container);
              });
          }
          PRODIGY_DEBUG_LOG("neuron switchboard reset localOwnerProof=%d retainedLocalWormholes=%d\n",
                            int(hasLocalOwnerProof), int(retainLocalWormholes));
          applySwitchboardStateReset(retainLocalWormholes);
          break;
        }
      case NeuronTopic::statefulCopies:
        {
          String serialized;
          Message::extractToStringView(args, serialized);
          if (ProdigyStatefulCopyRequest request = {}; BitseryEngine::deserializeSafe(serialized, request)) answerStatefulCopies(request);
          break;
        }
      case NeuronTopic::switchboardReplay:
        {
          uint8_t step = 0;
          Message::extractArg<ArgumentNature::fixed>(args, step);
          String serialized;
          Message::extractToStringView(args, serialized);
          SwitchboardReplayOwners named = {};
          // Without the list it cannot say which rows may stay.
          if (unboundSwitchboardResetRefused() || step > uint8_t(SwitchboardReplayStep::end) ||
              !BitseryEngine::deserializeSafe(serialized, named))
          {
            rejectWorkerBundleReset(nullptr);
            break;
          }
          receiveSwitchboardReplay(SwitchboardReplayStep(step), named.owners);
          break;
        }
      case NeuronTopic::configureSwitchboardRoutableSubnets:
        {
          String serialized;
          Message::extractToStringView(args, serialized);

          Vector<DistributableExternalSubnet> routableSubnets;
          if (BitseryEngine::deserializeSafe(serialized, routableSubnets) == false)
          {
            basics_log("neuron configureSwitchboardRoutableSubnets deserialize failed\n");
            break;
          }

          ensureBGP()->setPublicRoutableSubnets(routableSubnets);
          ensureSwitchboard()->setLocalContainerSubnet(lcsubnet6);
          ensureSwitchboard()->setRoutableSubnets(routableSubnets);
          break;
        }
      case NeuronTopic::configureSwitchboardHostedIngressPrefixes:
        {
          auto readPrefixes = [&](Vector<IPPrefix>& prefixes) {
            String serialized;
            return ProdigyIngressValidation::extractVariableStringView(args, terminal, serialized) &&
                   BitseryEngine::deserializeSafe(serialized, prefixes);
          };
          Vector<IPPrefix> hostedPrefixes = {}, dedicated = {};
          // A legacy sender provides no dedicated ownership information.
          if (!readPrefixes(hostedPrefixes) || (args != terminal && !readPrefixes(dedicated)) || args != terminal)
          {
            basics_log("neuron configureSwitchboardHostedIngressPrefixes deserialize failed\n");
            break;
          }

          ensureSwitchboard()->setLocalContainerSubnet(lcsubnet6);
          basics_log("neuron configureSwitchboardHostedIngressPrefixes count=%u\n", unsigned(hostedPrefixes.size()));
          ensureSwitchboard()->setHostedIngressPrefixes(hostedPrefixes, dedicated);
          break;
        }
      case NeuronTopic::configureSwitchboardOverlayRoutes:
        {
          String serialized;
          Message::extractToStringView(args, serialized);

          SwitchboardOverlayRoutingConfig config = {};
          if (BitseryEngine::deserializeSafe(serialized, config) == false)
          {
            basics_log("neuron configureSwitchboardOverlayRoutes deserialize failed\n");
            break;
          }

          overlayRoutingConfig = config;
          overlayRoutingConfigReceived = true;
          (void)syncOverlayRoutingPrograms();
          break;
        }
      case NeuronTopic::configureManagementEndpointDelivery:
        {
          String serialized;
          Message::extractToStringView(args, serialized);
          SwitchboardManagementEndpointDelivery delivery = {};
          if (BitseryEngine::deserializeSafe(serialized, delivery) == false)
          {
            basics_log("neuron configureManagementEndpointDelivery deserialize failed\n");
            break;
          }
          managementEndpointDelivery = delivery;
          managementEndpointDeliveryReceived = true;
          (void)syncManagementEndpointDelivery();
          break;
        }
      case NeuronTopic::fleetRouting:
        {
          String serialized;
          Message::extractToStringView(args, serialized);
          configureFleetRouting(serialized);
          break;
        }
      case NeuronTopic::openSwitchboardWormholes:
        {
          String serialized;
          Message::extractToStringView(args, serialized);
          uint128_t namedUUID = 0;
          if (args < terminal) Message::extractArg<ArgumentNature::fixed>(args, namedUUID);
          SwitchboardWormholeOperation operation = {};
          SwitchboardWormholeDesiredState desired = {};
          String expectedRevision = {};
          bool valid = BitseryEngine::deserializeSafe(serialized, operation) &&
                       operation.status == SwitchboardWormholeOperationStatus::request &&
                       operation.containerID != 0 && operation.revision.size() == 64 &&
                       operation.desired.size() <= SwitchboardWormholeOperation::maximumDesiredBytes &&
                       prodigyComputeWormholeDesiredStateRevision(operation.containerID, operation.desired, expectedRevision) &&
                       expectedRevision.equals(operation.revision) &&
                       prodigyDecodeWormholeDesiredState(operation.desired, desired);
          if (valid)
          {
            Container *container = findTrackedContainerByLocalID(operation.containerID);
            if (desired.retiring() && !container &&
                generateLocalContainerID(uint8_t(operation.containerID >> 24)) == operation.containerID)
              valid = false;
            if (container != nullptr)
            {
              valid = prodigyWormholeDesiredStateValid(desired);
              const bool retiring = desired.retiring();
              valid = valid && (!retiring ||
                  (container->plan.uuid == desired.replacementSourceUUID &&
                   container->plan.config.type == ApplicationType::stateless));
              // Once this incarnation has been removed from new-flow rings,
              // an unmarked refresh must not silently re-admit it.
              valid = valid && (retiring || !container->replacementTCPDrainPublished);
            }
          }
          bool opening = false;
          const bool unclaimed = operation.containerID != 0 && claimWormholes(operation.containerID, namedUUID, desired.retiring());
          if (valid == false)
          {
            basics_log("neuron openSwitchboardWormholes deserialize failed\n");
          }
          else
          {
            ensureSwitchboard()->setLocalContainerSubnet(lcsubnet6);
            // A retirement marker (drain or restore) is a transition of the
            // already-applied endpoint set.  Reopening it could rebind targets
            // or erase TCP affinity on a non-owner router.
            // A new control stream or process may have lost that set. Without
            // it this router could confirm neither marker, so apply it first.
            Container *container = findTrackedContainerByLocalID(operation.containerID);
            opening = !desired.retiring() ||
                (!ensureSwitchboard()->servesWormholesOf(operation.containerID) &&
                 (container == nullptr || !container->replacementTCPStopIssued));
            SwitchboardWormholeDesiredState endpoints = {};
            const bool restore = desired.retirement == SwitchboardWormholeRetirement::restore;
            if (opening && restore) endpoints.wormholes = desired.wormholes;
            operation.status = !opening
                ? SwitchboardWormholeOperationStatus::applied
                : openWorkerWormholes(*ensureSwitchboard(), operation.containerID,
                    restore ? endpoints : desired, container);
            if (opening)
            {
              syncSwitchboardBalancerOverlayRoutingProgram();
              syncWhiteholeContainerWormholeRoutes();
            }

            // The open topic must converge the live local peer runtime immediately
            // for the owning container, otherwise first in-cluster packets can race
            // ahead of the peer-program map update and miss the wormhole binding.
            if (opening && container != nullptr) syncContainerSwitchboardRuntime(container);
          }
          if (valid == false)
          {
            operation.status = SwitchboardWormholeOperationStatus::rejected;
          }
          const uint32_t requestContainerID = operation.containerID;
          const bool admitted = valid && operation.status == SwitchboardWormholeOperationStatus::applied;
          // The master takes a refusal on a new stream to leave nothing behind.
          if (unclaimed && !admitted) closeRoutes({requestContainerID}, {});
          else if (admitted && opening && !localContainerID(requestContainerID))
            ensureSwitchboard()->noteWormholeOwner(requestContainerID, namedUUID);
          const bool retiring = admitted && desired.retirement == SwitchboardWormholeRetirement::drain;
          const bool restoring = admitted && desired.retirement == SwitchboardWormholeRetirement::restore;
          const uint128_t retiringUUID = desired.replacementSourceUUID;
          const uint64_t successorID = desired.replacementSuccessorDeploymentID;
          const uint64_t waiterID = desired.replacementWaiterDeploymentID;
          auto respond = wormholeOperationReply(std::move(operation));
          if (restoring)
          {
            // The successor was lost before the stop: the source serves
            // again, and an unmarked refresh may follow.
            const bool localOwner = generateLocalContainerID(uint8_t(requestContainerID >> 24)) == requestContainerID;
            if (localOwner)
            {
              Container *current = findTrackedContainerByLocalID(requestContainerID);
              if (!current || current->plan.uuid != retiringUUID || current->replacementTCPStopIssued)
              {
                respond(false);
                break;
              }
              current->replacementTCPDrainPublished = false;
              current->replacementTCPSuccessorDeploymentID = 0;
              current->replacementTCPWaiterDeploymentID = 0;
              cancelClientHandover(current);
            }
            ensureSwitchboard()->restoreRetiringWormholes(requestContainerID, desired, std::move(respond));
          }
          else if (retiring)
          {
            const bool localOwner = generateLocalContainerID(uint8_t(requestContainerID >> 24)) == requestContainerID;
            ensureSwitchboard()->drainRetiringWormholes(requestContainerID, desired,
                  [this, localOwner, requestContainerID, retiringUUID, successorID, waiterID, respond = std::move(respond)](bool ready) mutable {
                    if (ready && localOwner)
                    {
                      Container *current = findTrackedContainerByLocalID(requestContainerID);
                      if (!current || current->plan.uuid != retiringUUID)
                      {
                        respond(false);
                        return;
                      }
                      current->replacementTCPDrainPublished = true;
                      current->replacementTCPSuccessorDeploymentID = successorID;
                      current->replacementTCPWaiterDeploymentID = waiterID;
                    }
                    respond(ready);
                  });
          }
          else if (admitted)
            ensureSwitchboard()->whenRingsReady(requestContainerID, std::move(respond));
          else
            respond(false);
          break;
        }
      case NeuronTopic::refreshContainerWormholes:
        {
          uint128_t containerUUID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);

          String serialized;
          Message::extractToStringView(args, serialized);

          SwitchboardWormholeDesiredState desired = {};
          if (prodigyDecodeWormholeDesiredState(serialized, desired) == false)
          {
            basics_log("neuron refreshContainerWormholes deserialize failed\n");
            break;
          }

          if (auto it = containers.find(containerUUID); it != containers.end())
          {
            Container *container = it->second;
            if (container == nullptr || container->pendingDestroy)
            {
              break;
            }

            if (prodigyWormholeDesiredStateValid(desired) == false)
            {
              basics_log("neuron refreshContainerWormholes rejected invalid desired state containerUUID=%llu\n",

                         (unsigned long long)containerUUID);
              break;
            }

            if (applyContainerSwitchboardWormholes(container, desired) == false)
            {
              break;
            }
            container->plan.wormholes = desired.wormholes;
            ensureSwitchboard()->whenRingsReady(
                generateLocalContainerID(container->plan.fragment), wormholeContainerRefresh(container),
                Switchboard::RingConsumer::containerRefresh);
          }

          break;
        }
      case NeuronTopic::switchboardWormholeContainers:
        {
          String serialized;
          Message::extractToStringView(args, serialized);
          if (serialized.size() % sizeof(uint32_t) != 0) break;
          Vector<uint32_t> containerIDs(serialized.size() / sizeof(uint32_t), 0);
          if (!containerIDs.empty()) std::memcpy(containerIDs.data(), serialized.data(), serialized.size());
          ensureSwitchboard()->noteMasterWormholeContainers(containerIDs);
          break;
        }
      case NeuronTopic::switchboardIngressWeights:
        {
          String serialized;
          Message::extractToStringView(args, serialized);
          std::vector<ProdigyIngressFactor> rows;
          bool known = false;
          if (!prodigyDecodeIngressFactors(serialized.data(), serialized.size(), rows, known) || !known)
          {
            // A newer master's format, or damage: the rings stay as they are.
            basics_log("neuron ignored ingress weights version=%u bytes=%llu\n",
                       serialized.empty() ? 0u : unsigned(serialized[0]), (unsigned long long)serialized.size());
            break;
          }
          ensureSwitchboard()->setIngressFactors(rows);
          break;
        }
      case NeuronTopic::closeSwitchboardWormholesToContainer:
        {
          uint32_t containerID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerID);

          ensureSwitchboard()->setLocalContainerSubnet(lcsubnet6);
          unclaimedWormholes.erase(containerID);
          namedWormholes.erase(containerID);
          ensureSwitchboard()->closeWormholesToContainer(containerID);
          releaseInheritedReplicatedOwner(containerID);
          syncWhiteholeContainerWormholeRoutes();
          // Brain sends terminal close after consuming the exact exit proof.
          // Ordered control delivery allows Neuron to retire its replay copy.
          for (auto it = drainedReplacementReceipts.begin(); it != drainedReplacementReceipts.end();)
            if (it->containerID == containerID) it = drainedReplacementReceipts.erase(it);
            else ++it;
          if (Container *container = findTrackedContainerByLocalID(containerID); container != nullptr)
          {
            syncContainerSwitchboardRuntime(container);
          }
          break;
        }
      case NeuronTopic::openSwitchboardWhiteholes:
        {
          uint32_t containerID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerID);

          Vector<Whitehole> whiteholes = {};
          while (args < terminal)
          {
            Whitehole whitehole = {};
            Message::extractArg<ArgumentNature::fixed>(args, whitehole.sourcePort);
            Message::extractBytes<Alignment::one>(args, whitehole.address.v6, 16);
            Message::extractArg<ArgumentNature::fixed>(args, whitehole.address.is6);
            Message::extractArg<ArgumentNature::fixed>(args, whitehole.transport);
            Message::extractArg<ArgumentNature::fixed>(args, whitehole.bindingNonce);
            whitehole.hasAddress = !whitehole.address.isNull();
            whiteholes.push_back(whitehole);
          }

          openLocalWhiteholes(containerID, whiteholes);
          break;
        }
      case NeuronTopic::closeSwitchboardWhiteholesToContainer:
        {
          uint32_t containerID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerID);

          closeLocalWhiteholesToContainer(containerID);
          break;
        }
      case NeuronTopic::advertisementPairing:
      case NeuronTopic::subscriptionPairing:
        {
          // containerUUID(16) then ProdigyWire::NeuronPairingControl
          const bool advertisement = NeuronTopic(message->topic) == NeuronTopic::advertisementPairing;
          const char *topicName = advertisement ? "advertisementPairing" : "subscriptionPairing";
          auto& pendingPairings = advertisement ? pendingAdvertisementPairings : pendingSubscriptionPairings;

          uint128_t containerUUID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);

          if (args > terminal)
          {
            basics_log("neuron %s malformed bounds args=%p terminal=%p\n", topicName, args, terminal);
            break;
          }

          uint32_t payloadBytes = uint32_t(terminal - args);
          ProdigyWire::NeuronPairingControl control = {};
          if (ProdigyWire::deserializeNeuronPairingControlPayload(args, uint64_t(terminal - args), control) == false)
          {
            basics_log("neuron %s malformed payload containerUUID=%llu payloadBytes=%u\n",
                       topicName,
                       (unsigned long long)containerUUID,
                       unsigned(payloadBytes));
            break;
          }

          if (auto it = containers.find(containerUUID); it != containers.end())
          {
            Container *container = it->second;
            if (container->pendingDestroy)
            {
              basics_log("neuron %s skip pendingDestroy containerUUID=%llu payloadBytes=%u\n",
                         topicName,
                         (unsigned long long)containerUUID,
                         unsigned(payloadBytes));
              break;
            }

            const uint16_t advertisedPort = prodigyContainerAdvertisedPort(container->plan, control.service);
            if (control.activate && !container->pairingForwardingReady(control.address))
            {
              queuePendingPairing(pendingPairings, containerUUID, args, terminal);
              break;
            }
            if (!control.activate)
            {
              cancelPendingPairingActivation(pendingPairings, containerUUID, advertisement, control.secret, control.address,
                                             control.service);
              pairingIdentityFromPlan(container->plan, advertisement, control);
            }
            if (pairingActivationRefused(container, advertisement, control, advertisedPort))
            {
              reportPairingActivationRefused(container->plan.uuid, control.service, advertisement);
              break;
            }
            bool changed = applyPairingControlToPlan(container->plan, advertisement, control);
            basics_log("neuron %s apply containerUUID=%llu payloadBytes=%u streamActive=%d\n",
                       topicName,
                       (unsigned long long)containerUUID,
                       unsigned(payloadBytes),
                       int(streamIsActive(container)));

            if (changed || control.replayRuntime)
            {
              const bool activate = control.activate;
              const uint128_t address = control.address;
              if (container->syncDeclaredNetworkPairingPolicy(activate == false, address,
                                                              advertisement ? advertisedPort : control.port,
                                                              advertisement) == false)
              {
                basics_log("neuron %s network policy sync failed containerUUID=%llu\n",
                           topicName,
                           (unsigned long long)containerUUID);
                if (container->pid > 0)
                {
                  ContainerManager::signalLiveContainerProcess(container, SIGKILL);
                }
                break;
              }
              if (streamIsActive(container))
              {
                if (framePairingForContainer(container, advertisement, control, advertisedPort))
                {
                  Ring::queueSend(container);
                }
              }
              else
              {
                // The queued control keeps the identity filled from the plan.
                String identified = {};
                if (ProdigyWire::serializeNeuronPairingControlPayload(identified, control))
                  queuePendingPairing(pendingPairings, containerUUID, identified.data(), identified.data() + identified.size());
              }
            }
            else if (control.activate && streamIsActive(container) == false)
            {
              // An authoritative replay re-sends pairings the plan already
              // holds. One whose queued frame was lost must be queued again or
              // the container is never told of it.
              String identified = {};
              if (ProdigyWire::serializeNeuronPairingControlPayload(identified, control))
                queuePendingPairing(pendingPairings, containerUUID, identified.data(), identified.data() + identified.size());
            }
            if (!control.activate && container->plan.networkAccess == ContainerNetworkAccess::declaredOnly && container->peer_program != nullptr)
              container->syncPeerOverlayRoutingProgram();
          }
          else if (!isContainerLaunchRetired(containerUUID))
          {
            if (!control.activate)
              cancelPendingPairingActivation(pendingPairings, containerUUID, advertisement, control.secret, control.address,
                                             control.service);
            queuePendingPairing(pendingPairings, containerUUID, args, terminal);
            basics_log("neuron %s missing containerUUID=%llu payloadBytes=%u\n",
                       topicName,
                       (unsigned long long)containerUUID,
                       unsigned(payloadBytes));
          }

          break;
        }
      case NeuronTopic::refreshContainerCredentials:
        {
          uint128_t containerUUID = 0;
          Message::extractArg<ArgumentNature::fixed>(args, containerUUID);

          String serializedDelta;
          Message::extractToStringView(args, serializedDelta);
          CredentialDelta delta;
          if (ProdigyWire::deserializeCredentialDelta(serializedDelta, delta) == false)
          {
            basics_log("neuron refreshContainerCredentials malformed delta containerUUID=%llu payloadBytes=%u\n",
                       (unsigned long long)containerUUID,
                       unsigned(serializedDelta.size()));
            break;
          }

          if (auto it = containers.find(containerUUID); it != containers.end())
          {
            Container *container = it->second;
            if (container->pendingDestroy)
            {
              basics_log("neuron refreshContainerCredentials skip pendingDestroy containerUUID=%llu payloadBytes=%u\n",
                         (unsigned long long)containerUUID,
                         unsigned(serializedDelta.size()));
              break;
            }

            // A delta queued while the control stream reconnected goes first:
            // replayed at a later restart, it would undo this one.
            if (streamIsActive(container)) applyPendingCredentialRefreshes(container);

            container->plan.hasCredentialBundle = true;
            applyCredentialDelta(container->plan.credentialBundle, delta);
            (void)prodigyForgetRedeliveredCredentialFailures(container->credentialFailures, delta);

            if (streamIsActive(container))
            {
              if (ProdigyWire::constructPackedFrame(container->wBuffer, ContainerTopic::credentialsRefresh, serializedDelta))
              {
                Ring::queueSend(container);
              }
            }
            else
            {
              queuePendingPayload(pendingCredentialRefreshes, containerUUID, pendingCredentialRefreshLimitPerContainer, serializedDelta);
            }
          }
          else if (!isContainerLaunchRetired(containerUUID))
          {
            queuePendingPayload(pendingCredentialRefreshes, containerUUID, pendingCredentialRefreshLimitPerContainer, serializedDelta);
            basics_log("neuron refreshContainerCredentials missing containerUUID=%llu payloadBytes=%u\n",
                       (unsigned long long)containerUUID,
                       unsigned(serializedDelta.size()));
          }

          break;
        }
      default:
        break;
    }
  }

  template <typename T, typename Dispatch>
  void recvHandler(T *stream, int result, Dispatch&& dispatch)
  {
    if constexpr (std::is_same_v<T, Container>)
    {
      ContainerManager::appendContainerTrace(stream,
                                             "neuron.recv enter result=%d pendingSend=%d pendingRecv=%d outstandingBefore=%llu fd=%d fslot=%d state=%u\n",
                                             result,
                                             int(stream->pendingSend),
                                             int(stream->pendingRecv),
                                             (unsigned long long)stream->queuedSendOutstandingBytes(),
                                             stream->fd,
                                             stream->fslot,
                                             unsigned(stream->plan.state));
    }
    if (stream->pendingRecv == false)
    {
      // Ignore stale/duplicate recv completions from prior socket generations.
      return;
    }
    stream->pendingRecv = false;
    if constexpr (std::is_same_v<T, Container>)
    {
      // The successor handles what arrives now, together with these bytes. For
      // one that adopts nothing it is handled here.
      if (bundleExecQuiescing &&
          (result == -EINTR ||
           (bundleExecKeepsContainerControls && result > 0 && uint64_t(result) <= stream->rBuffer.remainingCapacity())))
      {
        if (result > 0) stream->rBuffer.advance(result);
        return;
      }
    }

    if (result > 0)
    {
      const uint64_t remaining = stream->rBuffer.remainingCapacity();
      if (uint64_t(result) > remaining)
      {
        basics_log("neuron recv overflow stream=%p isBrain=%d result=%d remaining=%llu fd=%d fslot=%d\n",
                   stream,
                   int((void *)stream == (void *)brain),
                   result,
                   (unsigned long long)remaining,
                   stream->fd,
                   stream->fslot);
        stream->rBuffer.clear();
        queueCloseIfActive(stream);
        return;
      }

      if constexpr (requires (T *s) { s->transportEncryptionEnabled(); })
      {
        if (stream->transportEncryptionEnabled())
        {
          const bool decrypted = stream->decryptTransportTLS(uint32_t(result));
          const bool brainPeerVerified = decrypted &&
              (((void *)stream != (void *)brain && pendingBrainControlIndex((void *)stream) < 0) ||
               verifyBrainTransportTLSPeer(reinterpret_cast<NeuronBrainControlStream *>(stream)));
          if (!decrypted || !brainPeerVerified)
          {
            if constexpr (std::is_same_v<T, NeuronBrainControlStream>)
            {
              PRODIGY_DEBUG_LOG(
                  "neuron brain recv reject reason=%s result=%d tlsNegotiated=%d peerVerified=%d pendingSend=%d pendingRecv=%d fd=%d fslot=%d\n",
                  !decrypted ? "tls-decrypt" : "tls-peer-verify", result,
                  int(stream->isTransportNegotiated()), int(stream->tlsPeerVerified), int(stream->pendingSend),
                  int(stream->pendingRecv), stream->fd, stream->fslot);
              PRODIGY_DEBUG_FLUSH();
            }
            stream->rBuffer.clear();
            queueCloseIfActive(stream);
            return;
          }
        }
        else
        {
          stream->rBuffer.advance(result);
        }
      }
      else
      {
        stream->rBuffer.advance(result);
      }

      bool parseFailed = false;
      bool artifactFailed = false;
      // A container's frames are bounded by its own validator, not by
      // Brain's control-frame limit; never reserve more for one.
      constexpr uint32_t maxFrameBytes = std::is_same_v<T, Container>
          ? ProdigyIngressValidation::maxContainerControlFrameBytes
          : ProdigyWire::maxControlFrameBytes;
      stream->template extractMessages<Message>([&](Message *message, bool& stop) -> void {
        if constexpr (std::is_same_v<T, NeuronBrainControlStream>)
        {
          String artifactFailure = {};
          const ProdigyBulkTransfer::ConsumeResult artifactResult = stream->artifacts.consume(
              message,
              [&](String&& completeFrame) -> void {
                Message *completeMessage = reinterpret_cast<Message *>(completeFrame.data());
                const NeuronTopic completeTopic = NeuronTopic(completeMessage->topic);
                if (completeTopic != NeuronTopic::requestContainerBlob && completeTopic != NeuronTopic::updateBundle)
                {
                  artifactFailed = true;
                  artifactFailure.assign("bulk artifact completed with a disallowed control topic"_ctv);
                  return;
                }
                // neuronHandler remains the single owner of ordinary Neuron
                // payload validation and topic semantics after transport has
                // reassembled this owned complete Message.
                dispatch(completeMessage);
              },
              &artifactFailure);
          if (artifactResult == ProdigyBulkTransfer::ConsumeResult::invalid || artifactFailed)
          {
            std::fprintf(stderr, "neuron artifact recv invalid reason=%s fd=%d fslot=%d\n",
                       (artifactFailure.size() > 0 ? artifactFailure.c_str() : "unknown"),
                       stream->fd,
                       stream->fslot);
            artifactFailed = true;
            stop = true;
            return;
          }
          if (artifactResult != ProdigyBulkTransfer::ConsumeResult::notFragment)
          {
            return;
          }
        }
        const uint16_t dispatchedTopic = message->topic;
        if constexpr (std::is_same_v<T, NeuronBrainControlStream>)
        {
          PRODIGY_DEBUG_LOG(
              "neuron brain dispatch enter topic=%u argsBytes=%llu fd=%d fslot=%d closing=%d\n",
              unsigned(dispatchedTopic),
              (unsigned long long)(message->terminal() >= message->args ? message->terminal() - message->args : 0),
              stream->fd, stream->fslot, int(Ring::socketIsClosing(stream)));
          PRODIGY_DEBUG_FLUSH();
        }
        dispatch(message);
        if constexpr (std::is_same_v<T, NeuronBrainControlStream>)
        {
          PRODIGY_DEBUG_LOG(
              "neuron brain dispatch exit topic=%u closing=%d active=%d commandsRejected=%d pendingSend=%d pendingRecv=%d queued=%llu\n",
              unsigned(dispatchedTopic), int(Ring::socketIsClosing(stream)), int(streamIsActive(stream)),
              int(stream->commandsRejected), int(stream->pendingSend), int(stream->pendingRecv),
              (unsigned long long)stream->queuedSendOutstandingBytes());
          PRODIGY_DEBUG_FLUSH();
          if (stream->commandsRejected)
          {
            stop = true;
          }
        }
      },
                                                true, UINT32_MAX, 16, maxFrameBytes, parseFailed);
      if (parseFailed || artifactFailed)
      {
        if constexpr (std::is_same_v<T, Container>)
        {
          ContainerManager::appendContainerTrace(stream,
                                                 "neuron.recv parse-failed outstanding=%llu fd=%d fslot=%d\n",
                                                 (unsigned long long)stream->rBuffer.outstandingBytes(),
                                                 stream->fd,
                                                 stream->fslot);
          noteContainerControlAbsent(stream, ProdigyContainerControlAbsence::refusedFrame, 0);
        }
        uint64_t outstanding = stream->rBuffer.outstandingBytes();
        uint32_t peekSize = 0;
        if (outstanding >= sizeof(uint32_t))
        {
          memcpy(&peekSize, stream->rBuffer.pHead(), sizeof(uint32_t));
        }

        basics_log("neuron recv parse failure stream=%p isBrain=%d outstanding=%llu peekSize=%u fd=%d fslot=%d\n",
                   stream,
                   int((void *)stream == (void *)brain),
                   (unsigned long long)outstanding,
                   unsigned(peekSize),
                   stream->fd,
                   stream->fslot);
        if constexpr (std::is_same_v<T, NeuronBrainControlStream>)
        {
          PRODIGY_DEBUG_LOG(
              "neuron brain recv reject reason=parse-failure outstanding=%llu peekSize=%u fd=%d fslot=%d\n",
              (unsigned long long)outstanding, unsigned(peekSize), stream->fd, stream->fslot);
          PRODIGY_DEBUG_FLUSH();
        }
        stream->rBuffer.clear();
        queueCloseIfActive(stream);
        return;
      }

      if constexpr (requires (T *s) { s->transportEncryptionEnabled(); })
      {
        if (stream->transportEncryptionEnabled() && streamIsActive(stream) && stream->needsTransportTLSSendKick())
        {
          Ring::queueSend(stream);
        }
      }

      bool receives = streamIsActive(stream);
      // Nothing more is read once this image is leaving.
      if constexpr (std::is_same_v<T, Container>) receives = receives && bundleExecQuiescing == false;
      if (receives)
      {
        if constexpr (std::is_same_v<T, Container>) receiveContainerControl(stream);
        else Ring::queueRecv(stream);
      }
      if constexpr (std::is_same_v<T, Container>)
      {
        ContainerManager::appendContainerTrace(stream,
                                               "neuron.recv done outstandingAfter=%llu pendingSend=%d pendingRecv=%d fd=%d fslot=%d state=%u\n",
                                               (unsigned long long)stream->rBuffer.outstandingBytes(),
                                               int(stream->pendingSend),
                                               int(stream->pendingRecv),
                                               stream->fd,
                                               stream->fslot,
                                               unsigned(stream->plan.state));
      }
    }
    else
    {
      if constexpr (std::is_same_v<T, NeuronBrainControlStream>)
      {
        PRODIGY_DEBUG_LOG(
                     "neuron brain recv-terminal result=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d fd=%d fslot=%d queued=%llu rbytes=%llu\n",
                     result,
                     int(stream->pendingSend),
                     int(stream->pendingRecv),
                     int(stream->isTransportNegotiated()),
                     int(stream->tlsPeerVerified),
                     stream->fd,
                     stream->fslot,
                     (unsigned long long)stream->queuedSendOutstandingBytes(),
                     (unsigned long long)stream->rBuffer.outstandingBytes());
        PRODIGY_DEBUG_FLUSH();
      }
      if constexpr (std::is_same_v<T, Container>)
      {
        ContainerManager::appendContainerTrace(stream,
                                               "neuron.recv terminal result=%d pendingSend=%d pendingRecv=%d fd=%d fslot=%d state=%u\n",
                                               result,
                                               int(stream->pendingSend),
                                               int(stream->pendingRecv),
                                               stream->fd,
                                               stream->fslot,
                                               unsigned(stream->plan.state));
        basics_log("neuron recv terminal uuid=%llu deploymentID=%llu appID=%u result=%d fd=%d fslot=%d pendingSend=%d pendingRecv=%d state=%u\n",
                   (unsigned long long)stream->plan.uuid,
                   (unsigned long long)stream->plan.config.deploymentID(),
                   unsigned(stream->plan.config.applicationID),
                   result,
                   stream->fd,
                   stream->fslot,
                   int(stream->pendingSend),
                   int(stream->pendingRecv),
                   unsigned(stream->plan.state));
        noteContainerControlAbsent(stream, prodigyContainerControlStreamAbsence(result), -result);
      }
      queueCloseIfActive(stream);
    }
  }

  void recvHandler(void *socket, int result) override
  {
    verboseNeuronSocketLog("neuron recvHandler socket=%p brain=%p result=%d\n", socket, brain, result);
    if (socket == (void *)brain)
    {
      recvHandler(brain, result, [&](Message *message) -> void {
        neuronHandler(message);
      });
    }
    else if (pendingBrainControlIndex(socket) >= 0)
    {
      NeuronBrainControlStream *pending = static_cast<NeuronBrainControlStream *>(socket);
      recvHandler(pending, result, [&](Message *message) -> void {
        // No frame is acted on before its stream has displaced the current one.
        if (pending != brain && promotePendingBrainControlIfAuthenticated(pending) == false)
        {
          queueCloseIfActive(pending);
          return;
        }
        if (pending == brain) neuronHandler(message);
      });
      if (pending != brain) (void)promotePendingBrainControlIfAuthenticated(pending);
    }
    else if (closingBrainControls.contains(static_cast<NeuronBrainControlStream *>(socket)))
    {
      NeuronBrainControlStream *closingBrain = static_cast<NeuronBrainControlStream *>(socket);
      closingBrain->pendingRecv = false;
      if (rawStreamIsActive(closingBrain) && Ring::socketIsClosing(closingBrain) == false)
      {
        queueCloseIfActive(closingBrain);
      }
      destroyRetiredBrainControlStreamIfDrained(closingBrain);
      return;
    }
    else
    {
      Container *container = static_cast<Container *>(socket);
      if (isTrackedContainerSocket(socket) == false)
      {
        return;
      }
      if (container->pendingDestroy)
      {
        return;
      }

      recvHandler(container, result, [&](Message *message) -> void {
        containerHandler(container, message);
      });
      if (container->pendingRecv == false || Ring::socketIsClosing(container)) (void)resumeDeferredTaskExit(container);
    }
  }

  template <typename T>
  void sendHandler(T *stream, int result)
  {
    if constexpr (std::is_same_v<T, Container>)
    {
      ContainerManager::appendContainerTrace(stream,
                                             "neuron.send enter result=%d pendingSend=%d pendingRecv=%d pendingSendBytes=%u outstandingBefore=%llu isFixed=%d fd=%d fslot=%d registeredFD=%d state=%u\n",
                                             result,
                                             int(stream->pendingSend),
                                             int(stream->pendingRecv),
                                             unsigned(stream->pendingSendBytes),
                                             (unsigned long long)stream->queuedSendOutstandingBytes(),
                                             int(stream->isFixedFile),
                                             stream->fd,
                                             stream->fslot,
                                             (stream->isFixedFile && stream->fslot >= 0 ? Ring::getFDFromFixedFileSlot(stream->fslot) : stream->fd),
                                             unsigned(stream->plan.state));
    }
    if (stream->pendingSend == false)
    {
      // Ignore stale/duplicate send completions from prior socket generations.
      return;
    }

    stream->pendingSend = false;
    uint32_t submittedBytes = stream->pendingSendBytes;
    stream->pendingSendBytes = 0;
    if constexpr (std::is_same_v<T, Container>)
    {
      // The successor sends the rest, or the last write before the close does.
      if (bundleExecQuiescing &&
          (result == -EINTR || (result > 0 && uint32_t(result) <= submittedBytes)))
      {
        if (result > 0) stream->consumeSentBytes(uint32_t(result), false);
        stream->noteSendCompleted();
        return;
      }
    }

    if (result > 0)
    {
      if (submittedBytes == 0 || uint32_t(result) > submittedBytes)
      {
        const uint64_t outstanding = stream->queuedSendOutstandingBytes();
        basics_log("neuron send overflow stream=%p isBrain=%d result=%d outstanding=%llu fd=%d fslot=%d\n",
                   stream,
                   int((void *)stream == (void *)brain),
                   result,
                   (unsigned long long)outstanding,
                   stream->fd,
                   stream->fslot);
        if constexpr (std::is_same_v<T, Container>)
        {
          ContainerManager::appendContainerTrace(stream,
                                                 "neuron.send overflow result=%d outstanding=%llu fd=%d fslot=%d\n",
                                                 result,
                                                 (unsigned long long)outstanding,
                                                 stream->fd,
                                                 stream->fslot);
        }
        stream->noteSendCompleted();
        stream->clearQueuedSendBytes();
        queueCloseIfActive(stream);
        return;
      }

      stream->consumeSentBytes(uint32_t(result), false);
      stream->noteSendCompleted();
      if constexpr (requires (T *s) { s->prepareNextArtifactChunk(); })
      {
        stream->prepareNextArtifactChunk();
      }

      resumeHeldContainerReads();

      bool queueAnotherSend = (stream->wBuffer.outstandingBytes() > 0);
      if constexpr (requires (T *s) { s->transportEncryptionEnabled(); })
      {
        if (stream->transportEncryptionEnabled() && stream->needsTransportTLSSendKick())
        {
          queueAnotherSend = true;
        }
      }

      if (queueAnotherSend && streamIsActive(stream))
      {
        Ring::queueSend(stream);
      }

      if constexpr (std::is_same_v<T, NeuronBrainControlStream>)
      {
        if (stream->closeAfterWorkerBundleResetFailure && !queueAnotherSend &&
            stream->wBuffer.outstandingBytes() == 0 && stream == brain && streamIsActive(stream))
        {
          stream->closeAfterWorkerBundleResetFailure = false;
          queueCloseIfActive(stream);
          return;
        }
        if (stream->closeAfterTransportLifecycleAck && !queueAnotherSend && stream->wBuffer.outstandingBytes() == 0 &&
            stream == brain && streamIsActive(stream))
        {
          stream->closeAfterTransportLifecycleAck = false;
          queueCloseIfActive(stream);
          return;
        }
        if (stream->transitionAfterBundleAck && queueAnotherSend == false && stream->wBuffer.outstandingBytes() == 0 &&
            stream == brain && streamIsActive(stream))
        {
          stream->transitionAfterBundleAck = false;
          transitionToNewBundle();
          return;
        }
      }

      int tlsNegotiated = 0;
      int needsSendKick = 0;
      if constexpr (requires (T *s) { s->isTransportNegotiated(); s->needsTransportTLSSendKick(); })
      {
        tlsNegotiated = int(stream->isTransportNegotiated());
        needsSendKick = int(stream->needsTransportTLSSendKick());
      }

      verboseNeuronSocketLog("neuron send complete stream=%p isBrain=%d result=%d active=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d needsSendKick=%d wbytes=%u queued=%llu fd=%d fslot=%d\n",
                             stream,
                             int((void *)stream == (void *)brain),
                             result,
                             int(streamIsActive(stream)),
                             int(stream->pendingSend),
                             int(stream->pendingRecv),
                             tlsNegotiated,
                             needsSendKick,
                             unsigned(stream->wBuffer.size()),
                             (unsigned long long)stream->queuedSendOutstandingBytes(),
                             stream->fd,
                             stream->fslot);
      if constexpr (std::is_same_v<T, Container>)
      {
        ContainerManager::appendContainerTrace(stream,
                                               "neuron.send done result=%d pendingSend=%d pendingRecv=%d outstandingAfter=%llu isFixed=%d fd=%d fslot=%d registeredFD=%d state=%u\n",
                                               result,
                                               int(stream->pendingSend),
                                               int(stream->pendingRecv),
                                               (unsigned long long)stream->queuedSendOutstandingBytes(),
                                               int(stream->isFixedFile),
                                               stream->fd,
                                               stream->fslot,
                                               (stream->isFixedFile && stream->fslot >= 0 ? Ring::getFDFromFixedFileSlot(stream->fslot) : stream->fd),
                                               unsigned(stream->plan.state));
      }
    }
    else
    {
      if constexpr (std::is_same_v<T, NeuronBrainControlStream>)
      {
        PRODIGY_DEBUG_LOG(
                     "neuron brain send-terminal result=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d fd=%d fslot=%d queued=%llu wbytes=%u\n",
                     result,
                     int(stream->pendingSend),
                     int(stream->pendingRecv),
                     int(stream->isTransportNegotiated()),
                     int(stream->tlsPeerVerified),
                     stream->fd,
                     stream->fslot,
                     (unsigned long long)stream->queuedSendOutstandingBytes(),
                     unsigned(stream->wBuffer.size()));
        PRODIGY_DEBUG_FLUSH();
      }
      stream->noteSendCompleted();
      // Do not replay partial frame tails after reconnect. A container's next
      // connection starts the frame again.
      stream->clearQueuedSendBytes();
      // A task that exited reads no answer, but its result may still be in the
      // socket. The receive ends the connection once it is read.
      if constexpr (std::is_same_v<T, Container>)
        if (stream->plan.config.type == ApplicationType::task && (stream->pendingRecv || stream->controlReadHeld) &&
            (result == -EPIPE || result == -ECONNRESET))
        {
          resumeHeldContainerReads();
          return;
        }
      if constexpr (std::is_same_v<T, Container>)
        noteContainerControlAbsent(stream, prodigyContainerControlStreamAbsence(result), -result);
      queueCloseIfActive(stream);
    }
  }

  void sendHandler(void *socket, int result) override
  {
    if (socket == (void *)brain)
    {
      sendHandler(brain, result);
    }
    else if (pendingBrainControlIndex(socket) >= 0)
    {
      // The responder's confirmation can be the step that proves the peer.
      NeuronBrainControlStream *pending = static_cast<NeuronBrainControlStream *>(socket);
      sendHandler(pending, result);
      (void)promotePendingBrainControlIfAuthenticated(pending);
    }
    else if (closingBrainControls.contains(static_cast<NeuronBrainControlStream *>(socket)))
    {
      NeuronBrainControlStream *closingBrain = static_cast<NeuronBrainControlStream *>(socket);
      if (closingBrain->pendingSend)
      {
        closingBrain->noteSendCompleted();
      }
      closingBrain->pendingSend = false;
      closingBrain->pendingSendBytes = 0;
      closingBrain->clearQueuedSendBytes();
      if (rawStreamIsActive(closingBrain) && Ring::socketIsClosing(closingBrain) == false)
      {
        queueCloseIfActive(closingBrain);
      }
      destroyRetiredBrainControlStreamIfDrained(closingBrain);
      return;
    }
    else
    {
      Container *container = static_cast<Container *>(socket);
      if (isTrackedContainerSocket(socket) == false)
      {
        return;
      }
      if (container->pendingDestroy)
      {
        if (container->pendingSend)
        {
          container->wBuffer.noteSendCompleted();
        }
        container->pendingSend = false;
        container->pendingSendBytes = 0;
        container->wBuffer.clear();
        return;
      }

      sendHandler(container, result);
    }

  }

  void acceptHandler(void *socket, int fslot) override
  {
    verboseNeuronSocketLog("neuron acceptHandler listener=%p fslot=%d\n", socket, fslot);
    // This completion consumed the one armed accept.
    if (socket == &brainListener) brainAcceptArmed = false;
    if (fslot >= 0)
    {
      // Keep one brain-control accept armed even while a current control
      // stream is live. Reboots and master handoffs can leave the old
      // stream half-open; the next accepted stream must be able to
      // preempt it without waiting for kernel EOF on the stale socket.
      uint8_t acceptedSource[16] = {};
      const bool acceptedSourceKnown = takeBrainAcceptAddress(acceptedSource);
      queueBrainAccept();
      // Only one controlling brain stream is valid at a time. Where the
      // control transport authenticates its peer, an authenticated current
      // stream is displaced only by an accepted stream that has proven its
      // own peer; any other TCP connection must not preempt it.
      const bool authenticate = brainControlRequiresAuthentication();
      // A current stream still within its handshake deadline is protected
      // the same way, so a reconnecting Brain is not displaced mid-handshake.
      const bool holdUntilAuthenticated = authenticate && brain != nullptr &&
                                          (brain->tlsPeerVerified || brainControlHandshaking()) &&
                                          Ring::socketIsClosing(brain) == false;
      NeuronBrainControlStream *accepted = new NeuronBrainControlStream();
      accepted->acceptedAtMs = Time::now<TimeResolution::ms>();
      memcpy(accepted->sourceAddress, acceptedSource, sizeof(acceptedSource));
      accepted->sourceKnown = acceptedSourceKnown;
      bool refused = false;
      if (holdUntilAuthenticated)
      {
        refused = admitPendingBrainControl(accepted) == false;
      }
      else
      {
        if (brain != nullptr)
        {
          retireBrainControlStream(brain, streamIsActive(brain) ? "accept-preempt-active" : "accept-replace");
        }
        brain = accepted;
      }
      accepted->connected = true;
      accepted->rBuffer.reserve(8_KB);
      accepted->wBuffer.reserve(16_KB);
      basics_log("neuron accepted brain control fslot=%d tlsConfigured=%d\n",
                 fslot,
                 int(ProdigyTransportTLSRuntime::configured()));

      // Accept-direct returns a fixed-file slot. Configure accepted TCP tuning
      // through io_uring socket commands and keep the steady-state path fixed-file only.
      accepted->fslot = fslot;
      accepted->isFixedFile = true;
      accepted->isNonBlocking = true;
      Ring::queueSetSockOptRaw(accepted, SOL_TCP, TCP_CONGESTION, "dctcp", socklen_t(strlen("dctcp")), "neuron accepted brain control congestion");
      Ring::queueSetSockOptInt(accepted, SOL_SOCKET, SO_KEEPALIVE, 1, "neuron accepted brain control keepalive");
      Ring::queueSetSockOptInt(accepted, SOL_TCP, TCP_KEEPIDLE, int(std::max<uint32_t>(brainControlKeepaliveSeconds, 1u)), "neuron accepted brain control keepidle");
      Ring::queueSetSockOptInt(accepted, SOL_TCP, TCP_KEEPINTVL, int(std::max<uint32_t>(brainControlKeepaliveSeconds / 3, 1u)), "neuron accepted brain control keepintvl");
      Ring::queueSetSockOptInt(accepted, SOL_TCP, TCP_KEEPCNT, 3, "neuron accepted brain control keepcnt");
      if (uint32_t maxSegmentSize = controlPlaneTCPMaxSegmentSize(AF_INET6); maxSegmentSize > 0)
      {
        Ring::queueSetSockOptInt(accepted, SOL_TCP, TCP_MAXSEG, int(maxSegmentSize), "neuron accepted brain control tcp maxseg");
      }
      basics_log("neuron accepted brain control stream=%p fd=%d fslot=%d\n",
                 static_cast<void *>(accepted),
                 accepted->fd,
                 accepted->fslot);
      PRODIGY_DEBUG_LOG( "neuron brain control accepted-live stream=%p fd=%d fslot=%d retained=%zu\n",
                   static_cast<void *>(accepted),
                   accepted->fd,
                   accepted->fslot,
                   size_t(closingBrainControls.size()));
      PRODIGY_DEBUG_FLUSH();

      if (authenticate && beginAcceptedBrainTransportTLS(accepted) == false)
      {
        if (accepted != brain) RingDispatcher::installMultiplexee(accepted, this);
        queueCloseIfActive(accepted);
        return;
      }

      RingDispatcher::installMultiplexee(accepted, this);
      if (refused)
      {
        discardPendingBrainControl(accepted, "pending-limit-known-brains");
        return;
      }
      if (accepted->needsTransportTLSSendKick()) Ring::queueSend(accepted);
      const uint8_t recvGenerationBefore = accepted->ioGeneration;
      Ring::queueRecv(accepted);
      basics_log("neuron accepted brain control recv-arm stream=%p fd=%d fslot=%d pendingSend=%d pendingRecv=%d tagBefore=%u tagAfter=%u rcap=%llu\n",
                 static_cast<void *>(accepted),
                 accepted->fd,
                 accepted->fslot,
                 int(accepted->pendingSend),
                 int(accepted->pendingRecv),
                 unsigned(recvGenerationBefore),
                 unsigned(accepted->ioGeneration),
                 (unsigned long long)accepted->rBuffer.remainingCapacity());

      // An authenticated stream is attested when it is promoted.
      if (accepted == brain) queueInstalledBundleDigestAttestation(accepted);
    }
    else
    {
      queueBrainAccept();
    }
  }

  void pollHandler(void *socket, int result) override
  {
    if (socket == (void *)&osUpdateProcess)
    {
      osUpdateProcess.pollQueued = false;

      siginfo_t infop = {};
      if (osUpdateProcess.pid > 0)
      {
        (void)waitid(P_PID, osUpdateProcess.pid, &infop, WEXITED | WNOHANG);
      }

      basics_log("neuron updateOS launcher-poll targetOSID=%s targetOSVersionID=%s launcherPid=%lld result=%d code=%d status=%d\n",
                 osUpdateProcess.targetOSID.c_str(),
                 osUpdateProcess.targetOSVersionID.c_str(),
                 (long long)osUpdateProcess.pid,
                 result,
                 int(infop.si_code),
                 int(infop.si_status));
      PRODIGY_DEBUG_LOG(
                   "neuron updateOS launcher-poll targetOSID=%s targetOSVersionID=%s launcherPid=%lld result=%d code=%d status=%d\n",
                   osUpdateProcess.targetOSID.c_str(),
                   osUpdateProcess.targetOSVersionID.c_str(),
                   (long long)osUpdateProcess.pid,
                   result,
                   int(infop.si_code),
                   int(infop.si_status));
      PRODIGY_DEBUG_FLUSH();
      NeuronBrainControlStream *requestStream = osUpdateProcess.requestStream;
      const uint64_t requestGeneration = osUpdateProcess.requestGeneration;
      clearOSUpdateProcess();
      if (infop.si_code == CLD_EXITED && infop.si_status == osUpdateLauncherForkFailedStatus)
      {
        operatingSystemUpdateLaunchFailed();
        announceFleetSharedAgain();
        reportOSUpdateNotStarted(requestStream, requestGeneration, "OS update command could not be forked"_ctv);
      }
      return;
    }

    if (socket == (void *)&deferredHardwareInventoryWake)
    {
      deferredHardwareInventoryWakePollQueued = false;
      PRODIGY_DEBUG_LOG( "neuron deferred hardware wake result=%d fd=%d\n", result, deferredHardwareInventoryWake.fd);
      PRODIGY_DEBUG_FLUSH();
      if (result != -ECANCELED)
      {
        drainDeferredHardwareInventoryWake();
        bool completed = completeDeferredHardwareInventoryIfReady();
        PRODIGY_DEBUG_LOG( "neuron deferred hardware wake-drain-complete result=%d completed=%d\n",
                     result,
                     int(completed));
        PRODIGY_DEBUG_FLUSH();
        armDeferredHardwareInventoryWakePoll();
      }
      return;
    }
  }

  void closeHandler(void *socket) override
  {
    if (socket == (void *)brain)
    {
      // maybe the brain failed?
      // also possible we got cut off network wise?
      // it will reconnect to us
      NeuronBrainControlStream *closingBrain = brain;
      basics_log("neuron brain control closed stream=%p fd=%d fslot=%d pendingSend=%d pendingRecv=%d tlsNegotiated=%d peerVerified=%d\n",
                 static_cast<void *>(closingBrain),
                 closingBrain->fd,
                 closingBrain->fslot,
                 int(closingBrain->pendingSend),
                 int(closingBrain->pendingRecv),
                 int(closingBrain->isTransportNegotiated()),
                 int(closingBrain->tlsPeerVerified));
      PRODIGY_DEBUG_LOG( "neuron brain control close-live stream=%p fd=%d fslot=%d retained=%zu\n",
                   static_cast<void *>(closingBrain),
                   closingBrain->fd,
                   closingBrain->fslot,
                   size_t(closingBrainControls.size()));
      PRODIGY_DEBUG_FLUSH();

      retireBrainControlStream(closingBrain, "close-live-drain");
      queueBrainAccept();
    }
    else if (pendingBrainControlIndex(socket) >= 0)
    {
      discardPendingBrainControl(static_cast<NeuronBrainControlStream *>(socket), "closed-before-authentication");
    }
    else if (closingBrainControls.contains(static_cast<NeuronBrainControlStream *>(socket)))
    {
      NeuronBrainControlStream *closingBrain = static_cast<NeuronBrainControlStream *>(socket);
      basics_log("neuron retired brain control closed stream=%p pendingSend=%d pendingRecv=%d fd=%d fslot=%d retained=%zu\n",
                 static_cast<void *>(closingBrain),
                 int(closingBrain->pendingSend),
                 int(closingBrain->pendingRecv),
                 closingBrain->fd,
                 closingBrain->fslot,
                 size_t(closingBrainControls.size()));
      destroyRetiredBrainControlStream(closingBrain);
    }
    else // container
    {
      if (isTrackedContainerSocket(socket) == false)
      {
        return;
      }
      Container *container = static_cast<Container *>(socket);
      if (const bool retiring = container->pendingDestroy; resumeDeferredTaskExit(container) && retiring == false) return;
      if (container->resumeAfterControlClose != nullptr)
      {
        // A same-container update resumes once the stopped process's control
        // stream is gone; it observes a concurrent destroy itself.
        CoroutineStack *resume = container->resumeAfterControlClose;
        container->resumeAfterControlClose = nullptr;
        const bool pendingDestroy = container->pendingDestroy;
        resume->co_consume();
        if (pendingDestroy)
        {
          container->destroyCloseCompleted = true;
          ContainerManager::finalizeContainerDestroyIfReady(container);
        }
        return;
      }
      if (container->pendingDestroy)
      {
        container->destroyCloseCompleted = true;
        ContainerManager::finalizeContainerDestroyIfReady(container);
        return;
      }

      if (bundleExecQuiescing)
      {
        // Bundle exec retains the live process and its mount. The close CQE is
        // only a lifetime barrier; the replacement Neuron reopens control.
        return;
      }

      if (container->restartAfterClose)
      {
        container->restartAfterClose = false;
        container->reset();
        // A stateful replacement can claim an already-observed crash during
        // its backoff.  Its owner cancels the timer before this CQE is
        // dispatched; never let this delayed close recreate that predecessor.
        if (container->pendingDestroy == false && container->killedOnPurpose == false &&
            container->restartTimer == nullptr)
        {
          (void)restartFailedContainerOrReport(container);
        }
        return;
      }

      basics_log("neuron container socket closed uuid=%llu pid=%d fd=%d fslot=%d pendingSend=%d pendingRecv=%d\n",
                 (unsigned long long)container->plan.uuid,
                 int(container->pid),
                 container->fd,
                 container->fslot,
                 int(container->pendingSend),
                 int(container->pendingRecv));

      reconnectContainerControl(container);
    }
  }

  // The initial container control path can start as a unix socketpair, but
  // once the process is live the stable reconnect endpoint is the host-owned
  // runtime listener passed through exec. Reconnect through that addressful
  // socket for both pair-backed and non-pair streams.
  //
  // The first reconnect is immediate and the next ones are spaced: a process
  // that closed its listener, or that closes each connection at once, would
  // otherwise keep this loop busy for as long as the process lives.
  constexpr static int64_t containerControlReconnectIntervalMs = 250;
  // An absence that lasts this long is reported; a connection that lasts this
  // long ends it. A process that restarts its hub is no news.
  constexpr static int64_t containerControlReportDelayMs = 5'000;

  static int64_t containerControlNowMs()
  {
    return int64_t(monotonicNowNs() / 1'000'000ULL);
  }

  void armContainerControlTimer(Container *container, int64_t delayMs)
  {
    if (container->controlReconnectTimer != nullptr) Ring::queueCancelTimeout(container->controlReconnectTimer);
    TimeoutPacket *timer = new TimeoutPacket();
    timer->identifier = container->plan.uuid;
    timer->flags = uint64_t(NeuronTimeoutFlags::reconnectContainerControl);
    timer->originator = this;
    timer->setTimeoutMs(uint64_t(std::max<int64_t>(delayMs, 1)));
    container->controlReconnectTimer = timer;
    Ring::queueTimeout(timer);
  }

  void reconnectContainerControl(Container *container)
  {
    if (container->pid <= 0 || prodigySignalProcess(container->pid, 0) != 0)
    {
      return;
    }
    if (container->neuronListenerPath.size() == 0)
    {
      noteContainerControlAbsent(container, ProdigyContainerControlAbsence::unreachable, ENOENT);
      return;
    }
    const int64_t nowMs = containerControlNowMs();
    const int64_t elapsedMs = nowMs - container->controlReconnectAtMs;
    if (container->controlReconnectAtMs > 0 && elapsedMs < containerControlReconnectIntervalMs)
    {
      armContainerControlTimer(container, containerControlReconnectIntervalMs - elapsedMs);
      return;
    }
    container->controlReconnectAtMs = nowMs;
    // The new connection starts with a whole frame.
    container->rBuffer.clear();
    container->isPair = false;
    int connected = -1;
    const int error = prodigyConnectContainerControl(container->neuronListenerPath, connected);
    if (error == 0)
    {
      container->isFixedFile = false;
      container->fd = connected;
    }
    connectHandler(container, -error);
    if (error != 0) armContainerControlTimer(container, containerControlReconnectIntervalMs);
  }

  void noteContainerControlPresent(Container *container)
  {
    container->controlAbsence = ProdigyContainerControlAbsence::none;
    container->controlError = 0;
    container->controlAbsentBeforeExec = false;
    container->controlCapabilitiesTold = 0;
    if (container->controlAbsentSinceMs > 0) armContainerControlTimer(container, containerControlReportDelayMs);
  }

  void noteContainerControlAbsent(Container *container, ProdigyContainerControlAbsence absence, int error)
  {
    const int64_t nowMs = containerControlNowMs();
    if (container->controlAbsentSinceMs == 0) container->controlAbsentSinceMs = nowMs;
    const bool changed = absence != container->controlAbsence || error != container->controlError;
    container->controlAbsence = absence;
    container->controlError = error;
    // A process that is stopping may end its connection first. One that ends
    // every connection in turn is reported at the same pace, not each time.
    if (container->killedOnPurpose == false && nowMs - container->controlAbsentSinceMs >= containerControlReportDelayMs &&
        (container->controlReportedReason.empty() || nowMs - container->controlReportedAtMs >= containerControlReportDelayMs))
      reportContainerControl(container, prodigyContainerControlAbsenceReason(absence, error));
    if (changed && inheritedWorkerExecSnapshot && containerControlSettled(container)) pendingContainerInventorySettled();
  }

  void noteContainerControlLasted(Container *container)
  {
    container->controlAbsentSinceMs = 0;
    reportContainerControl(container, {});
  }

  // An empty reason: the container has its connection.
  void reportContainerControl(Container *container, const String& reason)
  {
    if (container->controlReportedReason == reason) return;
    container->controlReportedReason.assign(reason);
    container->controlReportedAtMs = containerControlNowMs();
    const bool absent = reason.size() > 0;
    std::fprintf(stderr, "neuron container %s uuid=%016llx%016llx %s control connection%s%s\n", container->name.c_str(),
                 (unsigned long long)(container->plan.uuid >> 64), (unsigned long long)container->plan.uuid,
                 absent ? "has no" : "has its", absent ? ": " : " again",
                 absent ? container->controlReportedReason.c_str() : "");
    if (brain == nullptr || brain->controlAbsencesRequested == false) return;
    appendContainerControlAbsenceRelay(container);
    if (streamIsActive(brain)) Ring::queueSend(brain);
  }

  void appendContainerControlAbsenceRelay(Container *container)
  {
    Message::construct(brain->wBuffer, NeuronTopic::containerControlAbsent, container->plan.uuid, container->controlReportedReason);
  }

  // Once the Brain asks, and after every state upload to it: the state of every
  // container, so the Brain drops what an earlier Neuron reported.
  void replayContainerControlAbsencesToBrain(void)
  {
    if (brain == nullptr || brain->controlAbsencesRequested == false) return;
    for (const auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container != nullptr && !container->pendingDestroy) appendContainerControlAbsenceRelay(container);
    }
  }

  // Takes over the connection the predecessor held to this very process, with
  // the bytes that belong to it. Whatever it passed on for an earlier process
  // of the container is closed.
  void adoptContainerControl(Container *container)
  {
    container->controlAdopted = false;
    container->controlAdoptedBytes.clear();
    ProdigyContainerControlRecord record;
    if (const auto found = inheritedContainerControls.find(container->plan.uuid); found != inheritedContainerControls.end())
    {
      record = std::move(found->second);
      inheritedContainerControls.erase(found);
      uint64_t startTime = 0;
      if (rawStreamIsActive(container) || record.pid != container->pid ||
          !processStartTime(container->pid, startTime) || startTime != record.startTime)
      {
        if (record.fd >= 0) ::close(record.fd);
        record = {};
      }
    }
    if (record.containerUUID == 0)
    {
      // A started process begins with its own connection.
      if (rawStreamIsActive(container))
      {
        container->controlAbsentSinceMs = 0;
        noteContainerControlPresent(container);
        noteContainerControlLasted(container);
        container->wormholesMissed = false;
        container->statefulShardGroupsMissed.clear();
      }
      return;
    }
    container->controlAdopted = true;
    container->controlAdoptedBytes = std::move(record.received);
    String queued = {};
    queued.append(container->wBuffer.pHead(), container->wBuffer.outstandingBytes());
    container->wBuffer.clear();
    container->wBuffer.append(record.unsent);
    container->wBuffer.append(queued);
    container->controlAbsentSinceMs = std::clamp<int64_t>(record.absentSinceMs, 0, containerControlNowMs());
    container->clientHandover = record.clientHandover;
    container->clientHandover.startedAtMs = std::clamp<int64_t>(record.clientHandover.startedAtMs, 0, containerControlNowMs());
    container->controlReportedReason = std::move(record.reportedReason);
    if (record.fd >= 0)
    {
      container->isPair = false;
      container->isFixedFile = false;
      container->fd = record.fd;
      container->controlQueue.sentPart = std::move(record.sentPart);
      container->controlCapabilitiesTold = record.capabilitiesTold;
      return;
    }
    container->controlAbsentBeforeExec = true;
    container->controlAbsence = record.absence;
    container->controlError = record.error;
  }

  // The connection of a process that ended before its container was adopted.
  void closeEndedInheritedContainerControls()
  {
    for (auto it = inheritedContainerControls.begin(); it != inheritedContainerControls.end();)
    {
      uint64_t startTime = 0;
      if (processStartTime(it->second.pid, startTime) && startTime == it->second.startTime)
      {
        ++it;
        continue;
      }
      if (it->second.fd >= 0) ::close(it->second.fd);
      it = inheritedContainerControls.erase(it);
    }
  }

  // On the next turn, when the adoption has settled: read the connection that
  // was passed on, or dial the process.
  void openAdoptedContainerControl(Container *container)
  {
    armContainerControlTimer(container, 1);
  }

  void startAdoptedContainerControl(Container *container)
  {
    container->controlAdopted = false;
    String bytes = std::move(container->controlAdoptedBytes);
    container->controlAdoptedBytes.clear();
    if (streamIsActive(container))
    {
      // The container asks what a Neuron accepts once per connection.
      if (container->controlCapabilitiesTold != 0 && (containerControlCapabilities & ~container->controlCapabilitiesTold) != 0)
        appendContainerControlPong(container);
      if (container->wBuffer.outstandingBytes() > 0) Ring::queueSend(container);
      if (container->controlAbsentSinceMs > 0) armContainerControlTimer(container, containerControlReportDelayMs);
    }
    container->rBuffer.clear();
    if (bytes.size() > 0 && container->rBuffer.reserve(bytes.size() + 4_KB))
    {
      // They are read like a receive that just completed.
      std::memcpy(container->rBuffer.pTail(), bytes.data(), size_t(bytes.size()));
      container->pendingRecv = true;
      recvHandler(static_cast<void *>(container), int(bytes.size()));
    }
    else if (streamIsActive(container))
    {
      Ring::queueRecv(container);
    }
    if (inheritedWorkerExecSnapshot && containerControlSettled(container)) pendingContainerInventorySettled();
  }

  // A task that exits right after the update may have left its result in a
  // connection this Neuron has not read yet. Nothing else outlives a process.
  void readExitedAdoptedContainerControl(Container *container)
  {
    if (container->controlAdopted == false) return;
    if (container->plan.config.type != ApplicationType::task || container->pendingDestroy || bundleExecQuiescing)
    {
      container->controlAdopted = false;
      container->controlAdoptedBytes.clear();
      return;
    }
    if (streamIsActive(container))
    {
      uint8_t bytes[16'384];
      ssize_t count = 0;
      while (container->controlAdoptedBytes.size() <= ProdigyIngressValidation::maxContainerControlFrameBytes &&
             ((count = ::recv(container->fd, bytes, sizeof(bytes), MSG_DONTWAIT)) > 0 || (count < 0 && errno == EINTR)))
        if (count > 0) container->controlAdoptedBytes.append(bytes, uint64_t(count));
    }
    startAdoptedContainerControl(container);
  }

  void connectHandler(void *socket, int result) override
  {
    if (socket == (void *)brain)
    {
      return;
    }

    if (isTrackedContainerSocket(socket) == false)
    {
      return;
    }

    Container *container = static_cast<Container *>(socket);
    if (container->pendingDestroy)
    {
      return;
    }
    if (bundleExecQuiescing)
    {
      return;
    }

    if (result == 0)
    {
      if (streamIsActive(container) == false)
      {
        return;
      }

      if (container->pendingRecv == false)
      {
        Ring::queueRecv(container);
      }

      if (container->pendingSend == false) resumeContainerControl(container);
      if (container->wBuffer.size() > 0 && container->pendingSend == false)
      {
        Ring::queueSend(container);
      }
      noteContainerControlPresent(container);
      if (inheritedWorkerExecSnapshot && container->pendingRecv)
        pendingContainerInventorySettled();
    }
    else
    {
      noteContainerControlAbsent(container, prodigyContainerControlConnectAbsence(-result), -result);
      queueCloseIfActive(container);
    }
  }

  void timeoutHandler(TimeoutPacket *packet, int result) override // the pointer always exists here
  {
    if (packet == nullptr)
    {
      return;
    }

    if (packet == &heldWhiteholeTick)
    {
      heldWhiteholeTickQueued = false;
      if (result != -ECANCELED) checkHeldWhiteholeExits();
      return;
    }

    if (packet == &unclaimedRouteTick)
    {
      unclaimedRouteTickQueued = false;
      if (result != -ECANCELED) ageUnclaimedRoutes();
      return;
    }

    if (packet == &inventoryRetryTick)
    {
      inventoryRetryTickQueued = false;
      if (result != -ECANCELED)
      {
        pendingContainerInventorySettled();
      }
      return;
    }

    if (packet == &postExecDigestFaultTick)
    {
      postExecDigestFaultTickQueued = false;
      if (result != -ECANCELED) servicePostExecDigestFaultTick();
      return;
    }


    if (packet == &bundleExecRetryTick)
    {
      bundleExecRetryTickQueued = false;
      if (result != -ECANCELED)
      {
        transitionToNewBundle();
      }
      return;
    }

    if (packet == &fleetAnnounceTick)
    {
      fleetAnnounceTickQueued = false;
      if (result == -ECANCELED) return;
      const int64_t nowMs = int64_t(monotonicNowNs() / 1'000'000ULL);
      if (fleetAnnouncer.awaitsUpdate() && operatingSystemUpdateRunning()) fleetAnnouncer.updateRunning(nowMs);
      fleetAnnouncer.tick(bgp.get(), nowMs);
      reportFleetAnnouncing();
      armFleetAnnounceTick();
      return;
    }

    if (packet == &bgpAddressTick)
    {
      bgpAddressTickQueued = false;
      if (result == -ECANCELED || !bgpFollowsOwnAddresses || !bgp) return;
      NeuronBGPConfig bgpConfig = {};
      const NeuronBGPConfigurationRetry retry = iaas->gatherBGPConfig(bgpConfig, eth, private4);
      bgp->configure(bgpConfig);
      followBGPAddresses(retry);
      return;
    }

    if (packet == &bgpIPv6ReadinessRetryTick)
    {
      bgpIPv6ReadinessRetryQueued = false;
      // A cancellation can race the next runtime-environment refresh.  That
      // refresh records its own generation only after it has independently
      // re-observed missing IPv6; never let the old timer's identifier alone
      // restart a superseded provider configuration.
      if (bgpIPv6ReadinessRetryPendingGeneration == runtimeEnvironmentGeneration)
      {
        scheduleRuntimeEnvironmentBGPRefresh();
      }
      return;
    }

    if (packet == &metricsTick)
    {
      metricsTickQueued = false;
    }
    else if (packet == &failedContainerArtifactGCTick)
    {
      failedContainerArtifactGCTickQueued = false;
    }
    else if (packet == &containerNetworkCleanupTick)
    {
      containerNetworkCleanupTickQueued = false;
    }

    if (result == -ECANCELED)
    {
      if (packet == &metricsTick)
      {
        return;
      }
      if (packet == &failedContainerArtifactGCTick)
      {
        return;
      }
      if (packet == &containerNetworkCleanupTick)
      {
        return;
      }

      if (NeuronTimeoutFlags(packet->flags) == NeuronTimeoutFlags::killContainer)
      {
        if (auto it = containers.find(packet->identifier); it != containers.end())
        {
          if (it->second->killSwitch == packet)
          {
            it->second->killSwitch = nullptr;
          }
        }
      }
      else if (NeuronTimeoutFlags(packet->flags) == NeuronTimeoutFlags::restartContainer)
      {
        if (auto it = containers.find(packet->identifier); it != containers.end() && it->second->restartTimer == packet)
        {
          it->second->restartTimer = nullptr;
        }
      }
      else if (NeuronTimeoutFlags(packet->flags) == NeuronTimeoutFlags::probeContainerTCPListeners)
      {
        if (auto it = containers.find(packet->identifier); it != containers.end() && it->second->tcpListenerProbeTimer == packet)
        {
          it->second->tcpListenerProbeTimer = nullptr;
        }
      }
      else if (NeuronTimeoutFlags(packet->flags) == NeuronTimeoutFlags::reconnectContainerControl)
      {
        if (auto it = containers.find(packet->identifier); it != containers.end() && it->second->controlReconnectTimer == packet)
        {
          it->second->controlReconnectTimer = nullptr;
        }
      }
      else if (NeuronTimeoutFlags(packet->flags) == NeuronTimeoutFlags::resizeAdoptionTimeout)
      {
        if (auto it = containers.find(packet->identifier); it != containers.end() && it->second->resourceDeltaTimer == packet)
        {
          it->second->resourceDeltaTimer = nullptr;
        }
      }

      delete packet;
      return;
    }

    switch (NeuronTimeoutFlags(packet->flags))

    {
      case NeuronTimeoutFlags::killContainer:
        {
          if (auto it = containers.find(packet->identifier); it != containers.end() && it->second->killSwitch == packet)
          {
            // A switch released by a completed stop (a same-container update
            // restarts the process) never signals the next process.
            Container *container = it->second;
            container->killSwitch = nullptr;
            // The stop deadline expired. Kill the main process and every
            // other process in its cgroup tree; destroy then verifies the
            // tree is empty and removes it.
            std::fprintf(stderr, "neuron container stop deadline expired uuid=%llu deploymentID=%llu stopTimeoutSeconds=%u: "
                         "killing its cgroup tree\n", (unsigned long long)container->plan.uuid,
                         (unsigned long long)container->plan.config.deploymentID(), container->plan.stopTimeoutSeconds());
            ContainerManager::signalLiveContainerProcess(container, SIGKILL);
            ContainerManager::killContainer(container);
          }

          delete packet;

          break;
        }
      case NeuronTimeoutFlags::resizeAdoptionTimeout:
        {
          if (auto it = containers.find(packet->identifier); it != containers.end() && it->second->resourceDeltaTimer == packet)
          {
            Container *container = it->second;
            container->resourceDeltaTimer = nullptr;
            if (container->resize.active && container->resizeHeldByUpdate())
              armContainerResizeTimer(container, container->resize.current.timeoutSeconds);
            else if (container->resize.active)
              performContainerResizeAction(container,
                  container->resize.current.timedOut(ContainerManager::containerMemoryCurrentMB(container)));
          }
          delete packet;
          break;
        }
      case NeuronTimeoutFlags::reconnectContainerControl:
        {
          if (auto it = containers.find(packet->identifier); it != containers.end() && it->second->controlReconnectTimer == packet)
          {
            Container *container = it->second;
            container->controlReconnectTimer = nullptr;
            // A restart, an update or a destroy may own the stream by now,
            // and bundle exec leaves the reconnect to the next Neuron.
            if (container->pendingDestroy == false && container->restartAfterClose == false &&
                container->resumeAfterControlClose == nullptr && bundleExecQuiescing == false &&
                Ring::socketIsClosing(container) == false)
            {
              if (container->controlAdopted) startAdoptedContainerControl(container);
              else if (rawStreamIsActive(container))
              {
                noteContainerControlLasted(container);
              }
              if (rawStreamIsActive(container) == false && Ring::socketIsClosing(container) == false)
                reconnectContainerControl(container);
            }
          }
          delete packet;
          break;
        }
      case NeuronTimeoutFlags::probeContainerTCPListeners:
        {
          if (auto it = containers.find(packet->identifier); it != containers.end() && it->second->tcpListenerProbeTimer == packet)
          {
            Container *container = it->second;
            container->tcpListenerProbeTimer = nullptr;
            // A restored process re-qualifying for ingress (the same timer
            // serves both proofs; each re-arms it while it still waits).
            if (container->ingressRequalifyPid > 0)
            {
              if (container->ingressRequalifyPid == container->pid) requalifyRestoredIngress(container);
              else container->ingressRequalifyPid = -1;
            }
            // Only the process that reported healthy, while it still runs
            // under its ordinary lifecycle, continues its proof.
            if (container->pendingDestroy == false && container->killedOnPurpose == false && container->pid > 0 &&
                container->tcpListenerProbePid == container->pid && container->tcpListenersProvenPid != container->pid &&
                container->tcpListenerFailureReport.size() == 0 && probeContainerTCPListenersNow(container))
            {
              acceptContainerHealthy(container);
            }
          }
          delete packet;
          break;
        }
      case NeuronTimeoutFlags::healthDeadline:
        {
          if (auto it = containers.find(packet->identifier); it != containers.end() && it->second->healthTimer == packet)
          {
            Container *container = it->second;
            container->healthTimer = nullptr;
            if (container->missedHealthDeadline() && !judgeRecoveryAtHealthDeadline(container, Time::now<TimeResolution::ms>()))
            {
              // Reported through the ordinary failure path with the process
              // left running: Brain replaces it, rolls it back or holds it
              // out of service, and a kill comes from that decision.
              String report = {};
              if (container->recoveryProgressReported && container->recoveryStallReport.size() > 0)
                report = container->recoveryStallReport;
              else
                report.snprintf<"container did not report healthy within {itoa} ms of starting deployment {itoa}"_ctv>(
                    uint64_t(container->plan.config.msTilHealthy), container->plan.config.deploymentID());
              std::fprintf(stderr, "neuron health deadline missed uuid=%llu %s\n",
                           (unsigned long long)container->plan.uuid, report.c_str());
              reportContainerFailed(container->plan.uuid, Time::now<TimeResolution::ms>(),
                                    prodigyContainerHealthDeadlineSignal, report, false);
            }
          }
          delete packet;
          break;
        }
      case NeuronTimeoutFlags::recoveryProgressRelay:
        {
          if (auto it = containers.find(packet->identifier); it != containers.end() && it->second->recoveryRelayTimer == packet)
          {
            it->second->recoveryRelayTimer = nullptr;
            if (it->second->recoveryRelayPending) relayContainerRecoveryProgress(it->second, Time::now<TimeResolution::ms>());
          }
          delete packet;
          break;
        }
      case NeuronTimeoutFlags::restartContainer:
        {
          if (auto it = containers.find(packet->identifier); it != containers.end())
          {
            Container *container = it->second;
            if (container->restartTimer == packet)
            {
              container->restartTimer = nullptr;
              if (container->pendingDestroy == false && container->killedOnPurpose == false)
              {
                // The failed process can outlive its control-stream close CQE.
                // Reuse the existing retirement owner so a delayed restart
                // never overlaps the old fixed-file/control-socket lifetime.
                (void)resumeFailedContainerRestart(container);
              }
            }
          }
          delete packet;
          break;
        }
      case NeuronTimeoutFlags::brainControlHandshakeDeadline:
        {
          expirePendingBrainControl(uint64_t(packet->identifier));
          delete packet;
          break;
        }
      case NeuronTimeoutFlags::unpinnedStateUploadMemberRetry:
        {
          retryUnpinnedStateUploadMembers(uint64_t(packet->identifier));
          delete packet;
          break;
        }
      case NeuronTimeoutFlags::metricsTick:
        {
          returnStrayContainerThreads();
          uint64_t sampleTimeNs = monotonicNowNs();
          if (sampleTimeNs > 0)
          {
            collectContainerMetricsAndForward(sampleTimeNs);
          }

          ensureMetricsTickQueued();
          break;
        }
      case NeuronTimeoutFlags::networkCleanup:
        {
          ContainerManager::retryQuarantinedContainerNetworks();
          break;
        }
      case NeuronTimeoutFlags::logGC:
        {
          cleanupExpiredFailedContainerArtifacts();
          ensureFailedContainerArtifactGCTickQueued();
          break;
        }
      default:
        break;
    }
  }

  // Brain lifecycle frames naming a container whose restart awaits the
  // artifact worker. Today's restart ran to completion on Ring, so no frame
  // could arrive mid-restart; these are handled in arrival order once it
  // settles, exactly as if they had arrived then. A replaced Brain stream
  // drops them: its successor replays authoritative state.
  struct alignas(16) DeferredFrameBlock { uint8_t bytes[16]; };
  struct DeferredContainerFrame {
    std::vector<DeferredFrameBlock> blocks;
    Message *message(void) { return reinterpret_cast<Message *>(blocks.data()); }
  };
  struct DeferredRestartFrames {
    const void *brainStream = nullptr;
    uint64_t brainGeneration = 0;
    std::deque<DeferredContainerFrame> frames;
    // A cold restart's plan, reported to Brain until its container is
    // published or its UUID is retired.
    std::optional<ContainerPlan> unpublished;
    // The control stream whose inventory already named that plan.
    const void *reportedStream = nullptr;
    uint64_t reportedGeneration = 0;
  };
  bytell_hash_map<uint128_t, DeferredRestartFrames> framesBehindRestart;

  void deferFramesBehindRestart(uint128_t containerUUID, const ContainerPlan *unpublished = nullptr) override
  {
    if (framesBehindRestart.find(containerUUID) != framesBehindRestart.end()) return;
    DeferredRestartFrames& entry = framesBehindRestart[containerUUID];
    entry.brainStream = brain;
    entry.brainGeneration = brain ? brain->ioGeneration : 0;
    if (unpublished != nullptr) entry.unpublished = *unpublished;
  }

  // Brain asks for the inventory once, usually before the storage of a
  // rebooted machine is mounted. Correct an answer it already has.
  void coldRestartHoldsStorageGrant(uint128_t containerUUID, uint32_t storageMB) override
  {
    auto restart = framesBehindRestart.find(containerUUID);
    if (restart == framesBehindRestart.end() || !restart->second.unpublished) return;
    restart->second.unpublished->config.storageMB = storageMB;
    if (brain != nullptr && restart->second.reportedStream == brain &&
        restart->second.reportedGeneration == brain->ioGeneration && !isContainerLaunchRetired(containerUUID))
      queueNeuronStateUpload();
  }

  bool containerRestartInFlight(uint128_t containerUUID) const override
  {
    return framesBehindRestart.find(containerUUID) != framesBehindRestart.end();
  }

  static bool frameNamesRestartableContainer(NeuronTopic topic)
  {
    switch (topic)
    {
      case NeuronTopic::killContainer:
      case NeuronTopic::stopDrainedReplacement:
      case NeuronTopic::updateContainerInPlace:
      case NeuronTopic::adjustContainerResources:
      case NeuronTopic::changeContainerLifetime:
      case NeuronTopic::spinContainer:
        return true;
      default:
        return false;
    }
  }

  // Each of these topics leads with the container (or predecessor) UUID,
  // read exactly as its handler reads it.
  bool deferFrameBehindRestart(NeuronTopic topic, Message *message, uint8_t *args, uint8_t *terminal)
  {
    if (framesBehindRestart.empty() || !frameNamesRestartableContainer(topic) ||
        terminal - args < ptrdiff_t(sizeof(uint128_t)))
      return false;
    uint128_t containerUUID = 0;
    uint8_t *cursor = args;
    Message::extractArg<ArgumentNature::fixed>(cursor, containerUUID);
    if (cursor > terminal) return false;
    auto deferred = framesBehindRestart.find(containerUUID);
    if (deferred == framesBehindRestart.end()) return false;
    const uint64_t generation = brain ? brain->ioGeneration : 0;
    if (deferred->second.brainStream != brain || deferred->second.brainGeneration != generation)
    {
      // Brain reconnected during this restart. The old stream's frames are
      // void; the new one's must survive the replay.
      deferred->second.frames.clear();
      deferred->second.brainStream = brain;
      deferred->second.brainGeneration = generation;
    }
    DeferredContainerFrame frame;
    frame.blocks.resize((size_t(message->size) + sizeof(DeferredFrameBlock) - 1) / sizeof(DeferredFrameBlock));
    memcpy(frame.blocks.data(), message, message->size);
    deferred->second.frames.push_back(std::move(frame));
    return true;
  }

  void replayFramesBehindRestart(uint128_t containerUUID) override
  {
    auto deferred = framesBehindRestart.find(containerUUID);
    if (deferred == framesBehindRestart.end()) return;
    DeferredRestartFrames pending = std::move(deferred->second);
    framesBehindRestart.erase(deferred);
    const uint64_t generation = brain ? brain->ioGeneration : 0;
    while (!pending.frames.empty())
    {
      DeferredContainerFrame frame = std::move(pending.frames.front());
      pending.frames.pop_front();
      if (brain == nullptr || pending.brainStream != brain || pending.brainGeneration != generation) continue;
      auto again = framesBehindRestart.find(containerUUID);
      if (again != framesBehindRestart.end())
      {
        // A replayed frame began another restart: the rest wait for it.
        again->second.frames.push_front(std::move(frame));
        while (!pending.frames.empty())
        {
          again->second.frames.push_back(std::move(pending.frames.front()));
          pending.frames.pop_front();
        }
        return;
      }
      neuronHandler(frame.message());
    }
  }

  void pushContainer(Container *container) override
  {
    containers.insert_or_assign(container->plan.uuid, container);
    bindContainerProcessID(container, container->pid);
    RingDispatcher::installMultiplexee(container, this);
    syncTrackedContainerPeerWhiteholeBindings();

    // Network setup can request runtime-map convergence before the candidate
    // is visible in containers. A wormhole refresh below requests another
    // sweep after publication; containers without wormholes need the same
    // post-publication fence for their peer and primary programs.
    if (container->plan.wormholes.empty())
    {
      syncContainerSwitchboardRuntime(container);
    }


    if (container->plan.wormholes.empty() == false)
    {
      // Wormhole egress bindings depend on the live container map so the
      // local peer egress program can be discovered on the real host. Only
      // the bindings are live at launch: new public flows reach this process
      // once it is accepted healthy (localIngressAdmission).
      refreshContainerSwitchboardWormholes(container);
    }
    // The same endpoints may already be installed from an earlier publication
    // whose revision this one matches; re-evaluate their ring eligibility.
    refreshLocalIngressAdmission(container);

    // Before anything is queued for the container: what its predecessor's
    // connection still has to send comes first.
    adoptContainerControl(container);

    replaySingleHolderNotices(container);
    replayFleetClusters(container);
    applyPendingPairings(container);
    applyPendingCredentialRefreshes(container);
    ensureMetricsTickQueued();
  }

  void popContainer(Container *container) override
  {
    retireInheritedEndpointProcess(container->plan.uuid);
    containers.erase(container->plan.uuid);
    // Its endpoints may outlive it until the Brain closes them; an untracked
    // local endpoint admits no new flows.
    refreshLocalIngressAdmission(container);
    // The master of an unfinished replay may not have known it at all.
    if (const uint32_t containerID = generateLocalContainerID(container->plan.fragment);
        unclaimedWormholes.contains(containerID) && findTrackedContainerByLocalID(containerID) == nullptr)
      closeRoutes({containerID}, {});
    forgetContainerProcessIDs(container);
    singleHolderNotices.erase(container->plan.uuid);
    fleetClustersNotices.erase(container->plan.uuid);
    dropPendingContainerPayloads(container->plan.uuid);
    metricSampleStateByContainer.erase(container->plan.uuid);
    if (storageTelemetryCursorSet && storageTelemetryCursor == container->plan.uuid)
    {
      storageTelemetryCursorSet = false;
    }

    RingDispatcher::eraseMultiplexee(container);
  }

  void reportContainerFailed(uint128_t containerUUID, int64_t failureTimeMs, int terminalSignal, const String& crashReport, bool restart) override
  {
    clearSingleHolderStatus(containerUUID);
    // A launch that failed before it had a container is over here. A repeat of
    // its spin restates every pairing and credential.
    if (!restart && terminalSignal != prodigyContainerRecoveryHeldSignal && !containers.contains(containerUUID) &&
        !pendingStateUploadRestores.contains(containerUUID))
      dropPendingContainerPayloads(containerUUID);
    if (brain == nullptr)
    {
      return;
    }
    Message::construct(brain->wBuffer, NeuronTopic::containerFailed, containerUUID, failureTimeMs, terminalSignal, crashReport, restart);
    if (streamIsActive(brain))
    {
      Ring::queueSend(brain);
    }
  }

  // Refused pairing activations by container, resent after each state upload
  // so a new master rebuilds them without replication. Bounded per container;
  // entries for containers no longer here are dropped.
  static constexpr uint32_t maxRefusedPairingActivationsPerContainer = 16;
  bytell_hash_map<uint128_t, Vector<std::pair<uint64_t, bool>>> refusedPairingActivations;

  void pruneRefusedPairingActivations(void)
  {
    for (auto it = refusedPairingActivations.begin(); it != refusedPairingActivations.end();)
    {
      if (containers.contains(it->first)) ++it;
      else it = refusedPairingActivations.erase(it);
    }
  }

  void reportPairingActivationRefused(uint128_t containerUUID, uint64_t service, bool advertisement) override
  {
    pruneRefusedPairingActivations();
    auto& refused = refusedPairingActivations[containerUUID];
    const std::pair<uint64_t, bool> entry(service, advertisement);
    if (std::find(refused.begin(), refused.end(), entry) == refused.end())
    {
      if (refused.size() >= maxRefusedPairingActivationsPerContainer) refused.erase(refused.begin());
      refused.push_back(entry);
    }
    if (brain == nullptr)
    {
      return;
    }
    Message::construct(brain->wBuffer, NeuronTopic::pairingActivationRefused, containerUUID, service, uint8_t(advertisement));
    if (streamIsActive(brain))
    {
      Ring::queueSend(brain);
    }
  }

  void reportContainerLaunched(uint128_t containerUUID, uint64_t operationID = 0) override
  {
    if (brain == nullptr)
    {
      return;
    }
    if (operationID)
      Message::construct(brain->wBuffer, NeuronTopic::containerLaunched, containerUUID, operationID);
    else
      Message::construct(brain->wBuffer, NeuronTopic::containerLaunched, containerUUID);
    if (streamIsActive(brain))
    {
      Ring::queueSend(brain);
    }
  }

  // Brain -> Neuron NeuronTopic::containerLaunched: answer now when the
  // process already runs, or when the pending launch starts it. A UUID with
  // neither has no launch here; Brain's own start deadline names that.
  void requestContainerLaunchConfirmation(uint128_t containerUUID, uint64_t operationID = 0)
  {
    if (!containerUUID) return;
    if (auto it = containers.find(containerUUID); it != containers.end())
    {
      const auto *container = it->second;
      if (!container || container->pendingDestroy || container->plan.initialLaunchOperationID != operationID) return;
      // Publication can precede startup completion. The pending spin owns its receipt until then.
      if (!operationID || !isPendingContainerLaunch(containerUUID))
      {
        reportContainerLaunched(containerUUID, container->plan.initialLaunchOperationID);
        return;
      }
    }
    auto pending = pendingContainerLaunchPlans.find(containerUUID);
    if (pending == pendingContainerLaunchPlans.end() || pending->second.initialLaunchOperationID != operationID) return;
    if (operationID ? pendingContainerLaunchIsCurrent(containerUUID, containerLaunchControlGeneration)
                    : !isContainerLaunchRetired(containerUUID))
      containerLaunchConfirmationRequests.insert_or_assign(containerUUID, operationID);
  }

  void reportTaskAttemptTerminal(uint64_t deploymentID, uint32_t attemptNumber, uint128_t containerUUID, const TaskTermination& termination) override
  {
    if (brain == nullptr)
    {
      return;
    }

    String serialized = {};
    BitseryEngine::serialize(serialized, termination);
    Message::construct(brain->wBuffer, NeuronTopic::taskAttemptTerminal, deploymentID, attemptNumber, containerUUID, serialized);
    if (streamIsActive(brain))
    {
      Ring::queueSend(brain);
    }
  }
};
