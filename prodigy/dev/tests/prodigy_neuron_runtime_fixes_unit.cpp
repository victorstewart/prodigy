// Regression tests for Neuron and container-runtime faults: each test names
// the fault it pins. Unprivileged: no namespace, cgroup, BPF or mount state is
// touched, and scratch lives under TMPDIR.
#include <includes.h>
#include <prodigy/dev/tests/test_signal.h>
#include <networking/socket.h>
#include <networking/stream.h>
#include <networking/message.h>
#include <networking/multiplexer.h>
#include <networking/ring.h>
#include <prodigy/neuron/neuron.h>
#include <prodigy/neuron/runtime.bpf.journal.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/dev/tests/test_scratch.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <cstddef>
#include <functional>
#include <iterator>
#include <string>
#include <fcntl.h>
#include <signal.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

class ContainerManagerStorageTestAccess {
public:
  static bool readContainerLogAt(int rootFD, const String& relativePath, uint32_t maximumBytes,
                                 String& output, bool& truncated, String *failure)
  {
    return ContainerManager::readContainerLogAt(rootFD, relativePath, maximumBytes, output, truncated, failure);
  }
  static bool receiveCappedImageStream(int payload, const String& workspace, uint64_t cap, int store, String *failure,
                                       int64_t idleMs, int64_t overallMs)
  {
    return ContainerManager::receiveCappedImageStream(payload, workspace, cap, store, failure, idleMs, overallMs);
  }
  static bool waitBoundedChild(pid_t pid, int& status, int64_t deadlineMs)
  {
    return ContainerManager::waitBoundedChild(pid, status, deadlineMs);
  }
  static void hydrateObservedStorage(Container *container)
  {
    ContainerManager::hydrateObservedContainerStorageBackendAsync(container);
  }
  // Whether the machine's core range counts as read; returns what it was.
  static bool setRootCgroupSeeded(bool seeded) { return std::exchange(ContainerManager::rootCgroupSeeded, seeded); }
  static bool copyFailureArtifact(const std::filesystem::path& root, const char *relative,
                                  const std::filesystem::path& destination, String *failure)
  {
    return ContainerManager::copyRegularFileIfPresent(root, relative, destination, failure);
  }
};

class TestSuite {
public:
  int failed = 0;
  int passed = 0;
  void expect(bool value, const char *name)
  {
    if (!value)
    {
      dprintf(STDERR_FILENO, "FAIL: %s\n", name);
      ++failed;
    }
    else ++passed;
  }
  bool require(bool value, const char *name)
  {
    expect(value, name);
    return value;
  }
};

class ScopedScratch {
public:
  std::string root = {};
  ScopedScratch()
  {
    std::string pattern = prodigyTestScratchTemplate("prodigy-neuron-runtime-fixes-XXXXXX");
    if (char *created = ::mkdtemp(pattern.data())) root.assign(created);
  }
  ~ScopedScratch()
  {
    if (root.empty()) return;
    std::error_code error = {};
    std::filesystem::remove_all(root, error);
  }
};

// Runs body in a child and reports whether it exited 0 within timeoutMs. A
// body that blocks forever is killed and counts as a failure.
template <typename Body>
static bool runBoundedChild(Body&& body, int timeoutMs)
{
  pid_t child = ::fork();
  if (child < 0) return false;
  if (child == 0)
  {
    ::_exit(body() ? 0 : 1);
  }
  int status = 0;
  for (int waited = 0; waited < timeoutMs; waited += 10)
  {
    pid_t done = ::waitpid(child, &status, WNOHANG);
    if (done == child) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
    ::usleep(10 * 1000);
  }
  prodigyTestKill(child, SIGKILL);
  (void)::waitpid(child, &status, 0);
  return false;
}

// A container can make logs/stdout.log a FIFO. Reading the log runs on the
// Neuron's Ring, so the open must not block waiting for a writer, and the
// non-regular file must be refused.
static void testContainerLogFifoDoesNotBlock(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "log fifo scratch created") == false) return;
  std::filesystem::create_directories(scratch.root + "/logs");
  suite.require(::mkfifo((scratch.root + "/logs/stdout.log").c_str(), 0600) == 0, "log fifo created");
  bool refused = runBoundedChild([&]() -> bool {
    int rootFD = ::open(scratch.root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (rootFD < 0) return false;
    String output = {};
    bool truncated = false;
    String failure = {};
    bool read = ContainerManagerStorageTestAccess::readContainerLogAt(rootFD, "logs/stdout.log"_ctv, 4096, output, truncated, &failure);
    ::close(rootFD);
    return read == false && failure.size() > 0;
  }, 5000);
  suite.expect(refused, "container log FIFO is refused without blocking the reader");
}

static void createFreshTestRing()
{
  if (Ring::getRingFD() > 0) Ring::shutdownForExec();
  Ring::lifecycler = nullptr;
  Ring::createRing(8, 8, 256, 64, -1, -1, 0);
}

// Runs the Ring until done() holds or guardMs elapses.
static bool runRingUntil(const std::function<bool()>& done, uint64_t guardMs)
{
  class Tick final : public TimeoutDispatcher {
  public:
    TimeoutPacket packet = {};
    std::function<bool()> done = {};
    int64_t deadlineMs = 0;
    bool met = false;
    void dispatchTimeout(TimeoutPacket *) override
    {
      if (done()) { met = true; Ring::exit = true; return; }
      if (Time::now<TimeResolution::ms>() >= deadlineMs) { Ring::exit = true; return; }
      packet.clear();
      packet.dispatcher = this;
      packet.setTimeoutMs(5);
      Ring::queueTimeout(&packet);
    }
  } tick;
  if (done()) return true;
  tick.done = done;
  tick.deadlineMs = Time::now<TimeResolution::ms>() + int64_t(guardMs);
  tick.packet.dispatcher = &tick;
  tick.packet.setTimeoutMs(5);
  Ring::exit = false;
  Ring::queueTimeout(&tick.packet);
  Ring::start();
  Ring::exit = false;
  return tick.met;
}

// A Neuron whose retained-cgroup inventory lives in a scratch directory and
// whose network restore outcome the test chooses. Nothing touches the host.
class RetainedRestoreNeuron final : public Neuron {
public:
  using Neuron::internetBenchmarkClockMs;
  using Neuron::queueNeuronStateUpload;
  using Neuron::reportStorageFailure;
  using Neuron::storageHealth;
  using Neuron::driveStorageCheck;
  using Neuron::startStorageMountCheck;
  using Neuron::storageChecks;
  using Neuron::storageChecksPaused;
  String root = {};
  bool restore = false;
  // Whether a failed restore blames the container itself (else the host).
  bool failContainerSpecific = false;
  // The step at which a failed restore stops; with interleave, even
  // attempts fail host-wide at hostWideStep and odd ones fail the
  // container's own step.
  Container::NetworkRestoreStep failStep = Container::NetworkRestoreStep::kernelConfiguration;
  bool interleave = false;
  Container::NetworkRestoreStep hostWideStep = Container::NetworkRestoreStep::udev;
  // Members the in-place staging decision holds.
  Vector<uint128_t> inPlaceHolds = {};
  uint32_t restoreAttempts = 0;
  Vector<uint128_t> waitidQueued = {};

  struct local_container_subnet6 uploadFragment = {};
  // Host networking is never set up here: record what its whitehole sync
  // would have been told instead.
  uint32_t networkingRuns = 0;
  bool settledAtNetworking = false;

  void seed(const String& cgroupRoot)
  {
    root = cgroupRoot;
    lcsubnet6 = {};
    lcsubnet6.dpfx = 1;
    lcsubnet6.mpfx[2] = 7;
    uploadFragment = lcsubnet6;
    brain = new NeuronBrainControlStream();
    brain->isFixedFile = true;
    brain->fslot = 1;
    brain->connected = true;
    brain->pendingSend = true;
  }

  void receiveUpload(const Vector<String>& bootstraps)
  {
    String frame = {};
    uint32_t header = Message::appendHeader(frame, NeuronTopic::stateUpload);
    Message::appendAlignedBuffer<Alignment::one>(frame, reinterpret_cast<const uint8_t*>(&uploadFragment), sizeof(uploadFragment));
    for (const String& bootstrap : bootstraps) Message::appendValue(frame, bootstrap);
    Message::finish(frame, header);
    neuronHandler(reinterpret_cast<Message*>(frame.data()));
  }

  void receiveFragment(void)
  {
    String frame = {};
    uint32_t header = Message::appendHeader(frame, NeuronTopic::assignFragment);
    Message::appendAlignedBuffer<Alignment::one>(frame, reinterpret_cast<const uint8_t*>(&uploadFragment), sizeof(uploadFragment));
    Message::finish(frame, header);
    neuronHandler(reinterpret_cast<Message*>(frame.data()));
  }
  bool storageOwnersKnown(void) const
  {
    String failure = {};
    return knowsStorageOwners(failure);
  }

  // A restarted Neuron has no fragment until its first state upload, which
  // then sets up host networking before admitting any plan.
  void forgetFragment(void) { lcsubnet6 = {}; }
  bool published(uint128_t uuid) const { return containers.contains(uuid); }
  bool recoverySettled(void) const { return retainedRecoverySettled(); }
  bool whiteholeSweepPending(void) const { return retainedWhiteholeSweepPending; }
  uint32_t publishedCount(void) const { return uint32_t(containers.size()); }
  bool candidateRetained(uint128_t uuid) const
  {
    auto found = pendingStateUploadRestores.find(uuid);
    return found != pendingStateUploadRestores.end() && found->second && found->second->container != nullptr;
  }
  bool replyPending(void) const { return stateUploadRestoreReplyPending; }
  bool commandsRejected(void) const { return brain == nullptr || brain->commandsRejected; }
  bool waitidQueuedFor(uint128_t uuid) const
  {
    for (uint128_t queued : waitidQueued) if (queued == uuid) return true;
    return false;
  }

  void admitIngress(Container *container)
  {
    ingressAdmissionRecordRoot.clear();
    admitLocalIngress(container);
  }

  bool inventoryComplete(void) const
  {
    String failure = {};
    return liveContainerInventoryComplete(failure);
  }

  // Counts Brain spins instead of launching them.
  bool holdSpins = false;
  uint32_t spinsHeld = 0;
  void launchContainerFromBrain(ContainerPlan plan, uint128_t replaceContainerUUID, NeuronContainerMetricPolicy metricPolicy) override
  {
    if (holdSpins) spinsHeld += 1;
    else Neuron::launchContainerFromBrain(std::move(plan), replaceContainerUUID, metricPolicy);
  }

  void receiveSpin(uint128_t uuid)
  {
    NeuronContainerBootstrap bootstrap = {};
    bootstrap.plan.uuid = uuid;
    String serialized = {}, frame = {};
    BitseryEngine::serialize(serialized, bootstrap);
    Message::construct(frame, NeuronTopic::spinContainer, uint128_t(0), serialized);
    neuronHandler(reinterpret_cast<Message*>(frame.data()));
  }

  // Resolves this machine's BGP settings from provider, as a new runtime
  // environment does.
  void refreshBGPFrom(NeuronIaaS& provider)
  {
    iaas = &provider;
    beginRuntimeEnvironmentReconfiguration();
    // The wait for a public IPv6 address is over and does not limit how long
    // a failing provider is asked.
    bgpIPv6ReadinessRetryAttempts = prodigyBGPIPv6ReadinessRetryMaximumAttempts;
    scheduleRuntimeEnvironmentBGPRefresh();
  }

  void attachIdleBrain(void) { brain = new NeuronBrainControlStream(); }
  // Connected, with a send under way, so further messages only queue.
  void attachBusyBrain(void)
  {
    attachIdleBrain();
    brain->fslot = 1;
    brain->isFixedFile = brain->connected = brain->pendingSend = true;
  }
  String brainOutput(void) const
  {
    String sent = {};
    if (brain) sent.assign(brain->wBuffer.data(), brain->wBuffer.size());
    return sent;
  }
  void detachBrain(void) { delete std::exchange(brain, nullptr); }

  // Delivers one received header that declares a frame of claimedBytes.
  void receiveContainerHeader(Container *container, uint32_t claimedBytes)
  {
    uint8_t header[16] = {};
    const uint16_t topic = uint16_t(ContainerTopic::statistics);
    memcpy(header, &claimedBytes, sizeof(claimedBytes));
    memcpy(header + 4, &topic, sizeof(topic));
    header[7] = 8; // headerSize
    container->rBuffer.reserve(sizeof(header));
    memcpy(container->rBuffer.pTail(), header, sizeof(header));
    container->pendingRecv = true;
    recvHandler(container, int(sizeof(header)), [](Message *) -> void {});
  }

  void deferPairing(uint128_t uuid, const String& payload) { deferStartupPairing(uuid, true, payload); }

  bool authenticateBrainControl = false;
  NeuronBrainControlStream *seedAuthenticatedBrain(void)
  {
    brain = new NeuronBrainControlStream();
    brain->tlsPeerVerified = true;
    return brain;
  }
  NeuronBrainControlStream *currentBrain(void) const { return brain; }
  NeuronBrainControlStream *pendingBrain(void) const
  {
    return pendingBrainControls.empty() ? nullptr : pendingBrainControls[0];
  }
  void acceptBrainControl(int fslot) { acceptHandler(&brainListener, fslot); }
  // An accept whose peer is the IPv6 address ::source.
  void acceptBrainControlFrom(int fslot, uint8_t source)
  {
    brainAcceptAddress = {};
    auto *address = reinterpret_cast<sockaddr_in6 *>(&brainAcceptAddress);
    address->sin6_family = AF_INET6;
    address->sin6_addr.s6_addr[15] = source;
    brainAcceptAddressLength = sizeof(sockaddr_in6);
    acceptHandler(&brainListener, fslot);
  }
  // A Brain at ::source authenticated to this Neuron process earlier.
  void learnBrainSource(uint8_t source)
  {
    std::array<uint8_t, 16> address = {};
    address[15] = source;
    authenticatedBrainSources.push_back(address);
  }
  static uint8_t sourceOf(const NeuronBrainControlStream *stream) { return stream->sourceAddress[15]; }
  bool promote(NeuronBrainControlStream *stream) { return promotePendingBrainControlIfAuthenticated(stream); }

  static bool leafMember(int cgroup, pid_t pid) { return stateUploadProcessIsMember(cgroup, pid); }

  // Pins the leaf's member as adoption does; pinned reports whether a pidfd
  // was held for it.
  static bool pinLeafMember(int cgroup, pid_t& pid, bool& pinned)
  {
    int pidfd = -1;
    const bool known = pinStateUploadProcess(cgroup, 0, pid, pidfd);
    pinned = pidfd >= 0;
    if (pidfd >= 0) ::close(pidfd);
    return known;
  }

  void shortenRestoreRetries(uint64_t initialMs, uint64_t maximumMs)
  {
    stateUploadRestoreRetryInitialMs = initialMs;
    stateUploadRestoreRetryMaximumMs = maximumMs;
  }
  static uint32_t restoreRetryLimit(void) { return stateUploadRestoreRetryLimit; }
  void shortenContainerFailureWindow(uint64_t ms) { stateUploadRestoreContainerFailureMs = ms; }
  void shortenHostWideReport(uint64_t ms) { stateUploadRestoreHostWideReportMs = ms; }
  void shortenOverallReport(uint64_t ms) { stateUploadRestoreOverallReportMs = ms; }
  struct FailedReport {
    uint128_t uuid = 0;
    int signal = 0;
    String report = {};
  };
  Vector<FailedReport> failedReports = {};
  bool heldReportFor(uint128_t uuid, const char *prefix) const
  {
    for (const FailedReport& failed : failedReports)
      if (failed.uuid == uuid && failed.signal == prodigyContainerRecoveryHeldSignal &&
          failed.report.size() >= strlen(prefix) && memcmp(failed.report.data(), prefix, strlen(prefix)) == 0) return true;
    return false;
  }
  void retryUnpinnedNow(void) { retryUnpinnedStateUploadMembers(unpinnedStateUploadRetryGeneration); }
  void checkHeldExits() { checkHeldWhiteholeExits(); }
  bool whiteholeWanted(uint8_t fragment) { return whiteholeBindingsByContainer.contains(generateLocalContainerID(fragment)); }
  // Accept arming, counted instead of submitted.
  uint32_t acceptSubmissions = 0;
  void fakeFixedListener(bool on)
  {
    brainListener.isFixedFile = on;
    brainListener.fslot = on ? 0 : -1;
  }
  void armBrainAccept(void) { queueBrainAccept(); }
  void completeBrainAcceptWithError(void) { acceptHandler(&brainListener, -ECANCELED); }
  bool unpinnedHeld(uint128_t uuid) const { return unpinnedStateUploadMembers.contains(uuid); }
  void holdUnpinned(uint128_t uuid, const String& leafPath, int error) { holdUnpinnedStateUploadMember(uuid, leafPath, error); }
  void shortenUnpinnedRetry(uint64_t ms) { unpinnedStateUploadRetryInitialMs = ms; }
  // Deliver this Neuron's own timers to it, as its boot does.
  void routeOwnTimers(void) { RingDispatcher::installMultiplexee(this, this); }
  bool sentStateUpload(void) const
  {
    if (brain == nullptr) return false;
    const uint8_t *cursor = brain->wBuffer.data();
    const uint8_t *end = cursor + brain->wBuffer.size();
    while (cursor + sizeof(Message) <= end)
    {
      const Message *message = reinterpret_cast<const Message *>(cursor);
      if (message->size == 0) break;
      if (NeuronTopic(message->topic) == NeuronTopic::stateUpload) return true;
      cursor += message->size;
    }
    return false;
  }

  NeuronBrainControlStream *seedHandshakingBrain(void)
  {
    brain = new NeuronBrainControlStream();
    brain->acceptedAtMs = Time::now<TimeResolution::ms>();
    return brain;
  }
  uint32_t pendingBrainCount(void) const { return uint32_t(pendingBrainControls.size()); }
  NeuronBrainControlStream *pendingBrainAt(uint32_t index) const { return pendingBrainControls[index]; }
  static uint32_t pendingBrainLimit(void) { return pendingBrainControlLimit; }
  void expirePending(uint64_t id) { expirePendingBrainControl(id); }

  uint32_t queuedAdvertisementPairings(uint128_t uuid) const
  {
    auto found = pendingAdvertisementPairings.find(uuid);
    return found == pendingAdvertisementPairings.end() ? 0u : uint32_t(found->second.size());
  }

  void forgetContainers(void)
  {
    // The published wrappers name test-owned processes; drop them without
    // any runtime teardown.
    for (auto& [uuid, container] : containers)
    {
      (void)uuid;
      if (container && container->pidfd >= 0) ::close(std::exchange(container->pidfd, -1));
      if (container && container->cgroup >= 0) ::close(std::exchange(container->cgroup, -1));
    }
    containers.clear();
    containerByPid.clear();
  }

  uint32_t downloadsRequested = 0;
  void downloadContainer(CoroutineStack *coro, uint64_t deploymentID) override
  {
    downloadsRequested += 1;
    Neuron::downloadContainer(coro, deploymentID);
  }
  void imageArrived(uint64_t deploymentID) { resumeStoredContainerDownload(deploymentID); }
  bool startArtifactWorker(void)
  {
    artifactIO = ProdigyArtifactIO::startOwned();
    return artifactIO != nullptr;
  }
  bool artifactWorkerQuiet(void) { return quiesceArtifactIOForBundleExec(); }

protected:
  String containerCgroupInventoryRoot(void) const override { return root; }

  void reportContainerFailed(uint128_t containerUUID, int64_t failureTimeMs, int terminalSignal, const String& crashReport, bool restart) override
  {
    FailedReport failed = {};
    failed.uuid = containerUUID;
    failed.signal = terminalSignal;
    failed.report.assign(crashReport);
    failedReports.push_back(std::move(failed));
    Neuron::reportContainerFailed(containerUUID, failureTimeMs, terminalSignal, crashReport, restart);
  }

  ContainerManager::InPlaceRecovery resolveStateUploadInPlaceStaging(
      const ContainerPlan& plan, bool processPresent, const std::function<bool(int)>& verifyProcessRoot, String& reason) override
  {
    for (uint128_t held : inPlaceHolds)
    {
      if (held == plan.uuid)
      {
        reason.assign("test hold"_ctv);
        return ContainerManager::InPlaceRecovery::hold;
      }
    }
    return Neuron::resolveStateUploadInPlaceStaging(plan, processPresent, verifyProcessRoot, reason);
  }

  void submitBrainAccept(void) override
  {
    if (brainListener.fslot == 0 && brainListener.isFixedFile) acceptSubmissions += 1;
    else Neuron::submitBrainAccept();
  }

  bool setupNetworking(String * = nullptr) override
  {
    networkingRuns += 1;
    settledAtNetworking = retainedRecoverySettled();
    return true;
  }

  bool brainControlRequiresAuthentication(void) const override { return authenticateBrainControl; }
  bool beginAcceptedBrainTransportTLS(NeuronBrainControlStream *) override { return true; }

  ProdigyHostTask<bool> restoreStateUploadNetworkAsync(
      Container *container, CoroutineStack *, String *, std::function<bool()> current) override
  {
    restoreAttempts += 1;
    if (container)
    {
      const bool hostTurn = interleave && restoreAttempts % 2 == 0;
      container->networkRestoreFailureContainerSpecific = hostTurn ? false : failContainerSpecific;
      container->networkRestoreFailedStep = restore ? Container::NetworkRestoreStep::none : (hostTurn ? hostWideStep : failStep);
    }
    co_return restore && current();
  }

  void queueRestoredStateUploadContainerWaitid(Container *container) override
  {
    waitidQueued.push_back(container->plan.uuid);
  }

  void pushContainer(Container *container) override
  {
    if (container == nullptr) return;
    containers.insert_or_assign(container->plan.uuid, container);
    containerByPid.insert_or_assign(container->pid, container);
  }
};

static bool writeRetainedCgroup(const std::string& root, uint128_t uuid, pid_t pid)
{
  String name = {};
  name.assignItoa(uuid);
  const auto leaf = std::filesystem::path(root) / (std::string(name.c_str()) + ".slice") / "leaf";
  std::error_code error = {};
  std::filesystem::create_directories(leaf, error);
  if (error) return false;
  std::ofstream(leaf.parent_path() / "cgroup.events") << "populated 1\nfrozen 0\n";
  std::ofstream(leaf / "cgroup.procs") << pid << "\n";
  return bool(std::ifstream(leaf / "cgroup.procs"));
}

// A retained leaf whose process is gone: an empty cgroup.procs.
static bool writeEmptyRetainedCgroup(const std::string& root, uint128_t uuid)
{
  String name = {};
  name.assignItoa(uuid);
  const auto leaf = std::filesystem::path(root) / (std::string(name.c_str()) + ".slice") / "leaf";
  std::error_code error = {};
  std::filesystem::create_directories(leaf, error);
  if (error) return false;
  std::ofstream(leaf.parent_path() / "cgroup.events") << "populated 0\nfrozen 0\n";
  std::ofstream(leaf / "cgroup.procs");
  return bool(std::ifstream(leaf / "cgroup.procs"));
}

static String retainedBootstrap(uint128_t uuid, uint8_t fragment, bool withWhitehole = false)
{
  NeuronContainerBootstrap bootstrap = {};
  if (withWhitehole)
  {
    Whitehole whitehole = {};
    whitehole.hasAddress = true;
    whitehole.address.is6 = true;
    whitehole.address.v6[0] = 0x20;
    whitehole.address.v6[1] = 0x01;
    whitehole.address.v6[15] = fragment;
    whitehole.sourcePort = 4000;
    whitehole.bindingNonce = 7;
    bootstrap.plan.whiteholes.push_back(whitehole);
  }
  bootstrap.plan.uuid = uuid;
  bootstrap.plan.config.applicationID = 0x6201;
  bootstrap.plan.config.versionID = 1;
  bootstrap.plan.config.filesystemMB = 64;
  bootstrap.plan.config.type = ApplicationType::stateless;
  bootstrap.plan.config.cpuMode = ApplicationCPUMode::shared;
  bootstrap.plan.config.nLogicalCores = 1;
  bootstrap.plan.state = ContainerState::healthy;
  bootstrap.plan.restartOnFailure = true;
  bootstrap.plan.runtimeReady = true;
  bootstrap.plan.fragment = fragment;
  String serialized = {};
  BitseryEngine::serialize(serialized, bootstrap);
  return serialized;
}

static String retainedBootstrapWith(uint128_t uuid, uint8_t fragment, const std::function<void(ContainerPlan&)>& adjust)
{
  String retained = retainedBootstrap(uuid, fragment);
  NeuronContainerBootstrap bootstrap = {};
  (void)BitseryEngine::deserializeSafe(retained, bootstrap);
  adjust(bootstrap.plan);
  String serialized = {};
  BitseryEngine::serialize(serialized, bootstrap);
  return serialized;
}

// A machine can hold one retained container per container fragment. Every
// one of them must be re-adopted from a single state upload after a Neuron
// restart; a fixed queue of 64 rejected the whole upload of a fuller machine.
static void testStateUploadAdoptsEveryRetainedContainer(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "state upload scratch created") == false) return;
  constexpr uint32_t count = 200;
  Vector<String> bootstraps = {};
  bool wrote = true;
  for (uint32_t index = 0; index < count; ++index)
  {
    const uint128_t uuid = uint128_t(0x6201'0000u + index);
    wrote = wrote && writeRetainedCgroup(scratch.root, uuid, ::getpid());
    bootstraps.push_back(retainedBootstrap(uuid, uint8_t(index + 1)));
  }
  suite.require(wrote, "state upload retained cgroups written");
  {
    RetainedRestoreNeuron neuron = {};
    neuron.seed(String(scratch.root.c_str()));
    neuron.restore = true;
    neuron.receiveUpload(bootstraps);
    suite.expect(neuron.commandsRejected() == false, "state upload of 200 retained containers is not rejected");
    suite.expect(neuron.publishedCount() == count, "state upload re-adopts all 200 retained containers");
    neuron.forgetContainers();
  }
  Ring::shutdownForExec();
}

// A retained container keeps running on its dedicated cores while the Neuron
// restarts. The new Neuron must book them, or its next launch is given the
// same cores.
static void testAdoptedIsolatedCoresAreBooked(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "adopted cores scratch created") == false) return;
  const uint128_t uuid = uint128_t(0x6210'0001u);
  String name = {};
  name.assignItoa(uuid);
  suite.require(writeRetainedCgroup(scratch.root, uuid, ::getpid()), "adopted cores cgroup written");
  const auto slice = std::filesystem::path(scratch.root) / (std::string(name.c_str()) + ".slice");
  std::ofstream(slice / "cpuset.cpus") << "2-3\n";
  std::ofstream(slice / "cpuset.cpus.effective") << "2-3\n";
  {
    RetainedRestoreNeuron neuron = {};
    NeuronBase *previousNeuron = std::exchange(thisNeuron, &neuron);
    neuron.seed(String(scratch.root.c_str()));
    neuron.restore = true;
    Vector<String> bootstraps = {};
    bootstraps.push_back(retainedBootstrapWith(uuid, 1, [](ContainerPlan& plan) {
      plan.config.cpuMode = ApplicationCPUMode::isolated;
      plan.config.nLogicalCores = 2;
    }));
    neuron.receiveUpload(bootstraps);
    auto adopted = neuron.containers.find(uuid);
    if (suite.require(adopted != neuron.containers.end() && adopted->second->lcores[0] == 2 && adopted->second->lcores[1] == 3,
                      "a retained dedicated-core container is adopted on its own cores"))
    {
      // The first launch reads the machine's CPU set: eight cores, the first
      // two reserved for the host.
      neuron.lcoreCount = 8;
      neuron.lcores[0] = neuron.lcores[1] = 0xFFFF;
      Container next = {};
      next.plan.config.nLogicalCores = 2;
      suite.expect(ContainerManager::findAvailableCoreSpan(&next) && next.lcores[0] == 4 && next.lcores[1] == 5,
                   "a launch after adoption is given cores no retained container holds");
      ContainerManager::releaseIsolatedCores(adopted->second);
      suite.expect(ContainerManager::findAvailableCoreSpan(&next) && next.lcores[0] == 2 && next.lcores[1] == 3,
                   "an adopted container's cores are free again once it releases them");
    }
    neuron.forgetContainers();
    thisNeuron = previousNeuron;
  }
  Ring::shutdownForExec();
}

static std::string readWholeFile(const std::filesystem::path& path);
static pid_t forkSleeper(void);
static void reapSleeper(pid_t child);

// A resize the Neuron had not applied when it restarted, or had refused,
// leaves a member on other cores than its plan names, in either direction. It
// is adopted on the cores it holds, so the resize the Brain sends again really
// moves it; one member whose cores cannot be read is held alone. None of them
// rejects the upload that carries every other member.
static void testMemberIsAdoptedOnTheCoresItHolds(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "held cores scratch created") == false) return;
  const uint128_t shortUUID = uint128_t(0x6212'0001u), longUUID = uint128_t(0x6212'0002u), unreadUUID = uint128_t(0x6212'0003u);
  auto slicePath = [&](uint128_t uuid) {
    String name = {};
    name.assignItoa(uuid);
    return std::filesystem::path(scratch.root) / (std::string(name.c_str()) + ".slice");
  };
  bool wrote = true;
  for (uint128_t uuid : {shortUUID, longUUID, unreadUUID}) wrote = wrote && writeRetainedCgroup(scratch.root, uuid, ::getpid());
  suite.require(wrote, "held cores cgroups written");
  std::ofstream(slicePath(shortUUID) / "cpuset.cpus") << "2-3\n";
  std::ofstream(slicePath(longUUID) / "cpuset.cpus") << "8-11\n";
  auto planned = [](uint128_t uuid, uint8_t fragment, uint32_t cores) {
    return retainedBootstrapWith(uuid, fragment, [&](ContainerPlan& plan) {
      plan.config.cpuMode = ApplicationCPUMode::isolated;
      plan.config.nLogicalCores = cores;
    });
  };
  const String savedCgroupRoot = ContainerStoreRoot::cgroupRoot();
  ContainerStoreRoot::setCgroupRoot(String(scratch.root.c_str()));
  // Plain files have no partition to read back.
  ::setenv("PRODIGY_DEV_MODE", "1", 1);
  ::setenv("PRODIGY_DEV_TEST_OVERCOMMIT_CPUS", "1", 1);
  {
    RetainedRestoreNeuron neuron = {};
    NeuronBase *previousNeuron = std::exchange(thisNeuron, &neuron);
    neuron.seed(String(scratch.root.c_str()));
    neuron.restore = true;
    Vector<String> bootstraps = {};
    bootstraps.push_back(planned(shortUUID, 1, 4));
    bootstraps.push_back(planned(longUUID, 2, 2));
    bootstraps.push_back(planned(unreadUUID, 3, 2));
    neuron.receiveUpload(bootstraps);
    suite.expect(neuron.commandsRejected() == false && neuron.unpinnedHeld(unreadUUID) && neuron.published(unreadUUID) == false,
                 "a member whose dedicated cores cannot be read is held without rejecting the upload");
    if (suite.require(neuron.published(shortUUID) && neuron.published(longUUID),
                      "members on other cores than planned are adopted beside it"))
    {
      Container *shorter = neuron.containers.find(shortUUID)->second;
      Container *longer = neuron.containers.find(longUUID)->second;
      suite.expect(shorter->plan.config.nLogicalCores == 2 && shorter->lcores[0] == 2 && shorter->lcores[1] == 3 &&
                       neuron.lcores[4] == 0,
                   "a member whose growth was not applied is adopted on the cores it holds");
      suite.expect(longer->plan.config.nLogicalCores == 4 && longer->lcores[3] == 11 && neuron.lcores[10] != 0 && neuron.lcores[11] != 0,
                   "a member whose shrink was not applied keeps every core it holds booked");

      // A restarted Neuron reads the machine's core range at its first launch.
      // A resize that comes first must have it read too, which this Neuron,
      // not the machine's owner, cannot do.
      const bool seeded = ContainerManagerStorageTestAccess::setRootCgroupSeeded(false);
      String failure = {};
      const bool grownUnread = ContainerManager::applyContainerCPUCoreTarget(shorter, 2, 4, &failure);
      suite.expect(grownUnread == false && std::strstr(failure.c_str(), "root cgroup initialization") != nullptr,
                   "growing before the first launch reads the machine's core range");
      (void)ContainerManagerStorageTestAccess::setRootCgroupSeeded(true);
      neuron.lcoreCount = 16;
      suite.expect(ContainerManager::applyContainerCPUCoreTarget(shorter, shorter->plan.logicalCores(), 4, &failure) &&
                       readWholeFile(slicePath(shortUUID) / "cpuset.cpus") == "2-5" && neuron.lcores[5] == 4,
                   "the growth sent again gives the member its planned cores");
      suite.expect(ContainerManager::applyContainerCPUCoreTarget(longer, longer->plan.logicalCores(), 2, &failure) &&
                       readWholeFile(slicePath(longUUID) / "cpuset.cpus") == "8-9" && neuron.lcores[10] == 0 && neuron.lcores[11] == 0,
                   "the shrink sent again frees the cores the plan gave up");
      (void)ContainerManagerStorageTestAccess::setRootCgroupSeeded(seeded);
    }
    neuron.forgetContainers();
    thisNeuron = previousNeuron;
  }
  ::unsetenv("PRODIGY_DEV_TEST_OVERCOMMIT_CPUS");
  ::unsetenv("PRODIGY_DEV_MODE");
  ContainerStoreRoot::setCgroupRoot(savedCgroupRoot);
  Ring::shutdownForExec();
}

// The timer of a member still starting up died with its Neuron. The next one
// arms what is left of msTilHealthy since the process started, so restarts
// never extend it, but always leaves the process a stall bound to reconnect.
static void testAdoptedStartingMemberKeepsItsHealthDeadline(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "health deadline scratch created") == false) return;
  const pid_t child = forkSleeper();
  suite.require(child > 0, "health deadline process started");
  ::usleep(300'000);
  constexpr uint32_t longDeadline = 3'600'000, shortDeadline = 1'000;
  struct Case { uint128_t uuid; ContainerState state; uint32_t msTilHealthy; };
  const Case cases[] = {{0x6213'0001u, ContainerState::scheduled, longDeadline},
                        {0x6213'0002u, ContainerState::scheduled, shortDeadline},
                        {0x6213'0003u, ContainerState::healthy, longDeadline},
                        {0x6213'0004u, ContainerState::scheduled, 0}};
  Vector<String> bootstraps = {};
  bool wrote = true;
  for (uint8_t index = 0; index < std::size(cases); ++index)
  {
    wrote = wrote && writeRetainedCgroup(scratch.root, cases[index].uuid, child);
    bootstraps.push_back(retainedBootstrapWith(cases[index].uuid, uint8_t(index + 1), [&](ContainerPlan& plan) {
      plan.state = cases[index].state;
      plan.config.msTilHealthy = cases[index].msTilHealthy;
    }));
  }
  suite.require(wrote, "health deadline cgroups written");
  {
    RetainedRestoreNeuron neuron = {};
    NeuronBase *previousNeuron = std::exchange(thisNeuron, &neuron);
    neuron.seed(String(scratch.root.c_str()));
    neuron.restore = true;
    neuron.receiveUpload(bootstraps);
    auto remainingMs = [&](uint8_t index) -> int64_t {
      auto found = neuron.containers.find(cases[index].uuid);
      if (found == neuron.containers.end()) return -1;
      return found->second->healthTimer ? int64_t(found->second->healthTimer->timeoutMs()) : 0;
    };
    const int64_t remaining = remainingMs(0);
    suite.expect(remaining > int64_t(longDeadline) - 60'000 && remaining <= int64_t(longDeadline) - 200,
                 "an adopted starting member is judged by what is left of its deadline");
    suite.expect(remainingMs(1) == int64_t(prodigyDefaultRecoveryStallMs),
                 "an adopted member past its deadline first gets a stall bound to reconnect");
    suite.expect(remainingMs(2) == 0 && remainingMs(3) == 0,
                 "a healthy member and one without a deadline are not judged after adoption");
    for (auto& [uuid, container] : neuron.containers)
    {
      (void)uuid;
      container->cancelHealthDeadline();
    }
    neuron.forgetContainers();
    thisNeuron = previousNeuron;
  }
  Ring::shutdownForExec();
  reapSleeper(child);
}

// An adopted container runs on its deployment's image like a launched one. If
// it does not count, the next launch to end deletes the image under it, and
// its own end leaves the image behind.
static void testAdoptedContainerHoldsItsImage(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "adopted image scratch created") == false) return;
  const uint128_t uuid = uint128_t(0x6211'0001u);
  suite.require(writeRetainedCgroup(scratch.root, uuid, ::getpid()), "adopted image cgroup written");
  const bool previousAutoDestroy = std::exchange(ContainerStore::autoDestroy, true);
  {
    RetainedRestoreNeuron neuron = {};
    neuron.seed(String(scratch.root.c_str()));
    neuron.restore = true;
    Vector<String> bootstraps = {};
    bootstraps.push_back(retainedBootstrapWith(uuid, 1, [](ContainerPlan& plan) { plan.config.applicationID = 0x6211; }));
    neuron.receiveUpload(bootstraps);
    auto adopted = neuron.containers.find(uuid);
    if (suite.require(adopted != neuron.containers.end(), "a retained container is adopted"))
    {
      const uint64_t deploymentID = adopted->second->plan.config.deploymentID();
      String imagePath = ContainerStore::pathForContainerImage(deploymentID);
      const std::filesystem::path image(imagePath.c_str());
      std::filesystem::create_directories(image.parent_path());
      std::ofstream(image) << "image";
      suite.require(std::filesystem::exists(image), "the deployment's image is stored");
      {
        ContainerRegistryLaunchReference launch(deploymentID);
      }
      suite.expect(std::filesystem::exists(image), "a launch that ends keeps the image an adopted container runs on");
      ContainerRegistry::pop(adopted->second);
      suite.expect(std::filesystem::exists(image) == false, "the image goes with its last container");
    }
    neuron.forgetContainers();
  }
  ContainerStore::autoDestroy = previousAutoDestroy;
  Ring::shutdownForExec();
}

static bool storeImage(uint64_t deploymentID, const char *text)
{
  const std::filesystem::path image(ContainerStore::pathForContainerImage(deploymentID).c_str());
  std::error_code error = {};
  std::filesystem::create_directories(image.parent_path(), error);
  std::ofstream(image) << text;
  return std::filesystem::exists(image);
}

static bool imageStored(uint64_t deploymentID)
{
  return std::filesystem::exists(ContainerStore::pathForContainerImage(deploymentID).c_str());
}

// A launch owns its image from before the download, so a launch that ends in
// any way leaves none behind, and an image left by an earlier deployment with
// the same ID costs it one more download.
static void testLaunchOwnsItsImageFromTheDownload(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "launch image scratch created") == false) return;
  ScopedContainerStoreRoot store(String((scratch.root + "/store").c_str()));
  const bool previousAutoDestroy = std::exchange(ContainerStore::autoDestroy, true);
  const bool previousSeeded = ContainerManagerStorageTestAccess::setRootCgroupSeeded(true);
  {
    RetainedRestoreNeuron neuron = {};
    NeuronBase *previousNeuron = std::exchange(thisNeuron, &neuron);
    neuron.seed(String((scratch.root + "/cgroup").c_str()));
    auto launch = [&](uint32_t uuid, uint16_t application) -> uint64_t {
      ContainerPlan plan = {};
      plan.uuid = uint128_t(uuid);
      plan.config.applicationID = application;
      plan.config.versionID = 1;
      plan.config.containerBlobBytes = 5;
      (void)prodigyComputeSHA256Hex("image"_ctv, plan.config.containerBlobSHA256);
      const uint64_t deploymentID = plan.config.deploymentID();
      ContainerManager::spinContainer(std::move(plan), 0, {});
      return deploymentID;
    };

    const uint64_t cancelled = launch(0x6214'0001u, 0x6214);
    suite.expect(neuron.downloadsRequested == 1 && ContainerRegistry::referenced(cancelled) &&
                     ContainerRegistry::heldByContainer(cancelled) == false,
                 "a launch holds its image while the download runs");
    suite.require(neuron.retireContainerLaunch(uint128_t(0x6214'0001u)) && storeImage(cancelled, "image"),
                  "the launch is cancelled before its image arrives");
    neuron.imageArrived(cancelled);
    suite.expect(imageStored(cancelled) == false && ContainerRegistry::referenced(cancelled) == false,
                 "a cancelled launch leaves no image behind");

    suite.require(neuron.startArtifactWorker(), "launch image worker started");
    neuron.downloadsRequested = 0;
    neuron.failedReports.clear();
    ContainerPlan named = {};
    named.config.applicationID = 0x6215;
    named.config.versionID = 1;
    const uint64_t stale = named.config.deploymentID();
    suite.require(storeImage(stale, "older build"), "an earlier deployment's image is stored");
    (void)launch(0x6215'0001u, 0x6215);
    suite.expect(runRingUntil([&] { return neuron.downloadsRequested == 1; }, 5000) && imageStored(stale) == false &&
                     neuron.failedReports.empty(),
                 "a stored image that is not the plan's is dropped and downloaded once more");
    suite.require(storeImage(stale, "still another build"), "a second wrong image arrives");
    neuron.imageArrived(stale);
    suite.expect(runRingUntil([&] { return neuron.failedReports.size() == 1; }, 5000) &&
                     neuron.downloadsRequested == 1 && imageStored(stale) == false,
                 "a downloaded image that is not the plan's fails the launch without another download");

    neuron.downloadsRequested = 0;
    neuron.failedReports.clear();
    suite.require(storeImage(stale, "older build"), "an image a container runs on is stored");
    ContainerRegistry::retain(stale);
    (void)launch(0x6215'0002u, 0x6215);
    suite.expect(runRingUntil([&] { return neuron.failedReports.size() == 1; }, 5000) &&
                     neuron.downloadsRequested == 0 && imageStored(stale),
                 "an image a container runs on is never dropped for a launch");
    ContainerRegistry::release(stale);

    // A Brain's store serves other machines too.
    ContainerStore::autoDestroy = false;
    neuron.failedReports.clear();
    suite.require(storeImage(stale, "older build"), "a Brain machine's image is stored");
    (void)launch(0x6215'0003u, 0x6215);
    suite.expect(runRingUntil([&] { return neuron.failedReports.size() == 1; }, 5000) &&
                     neuron.downloadsRequested == 0 && imageStored(stale),
                 "a launch on a Brain machine never drops the Brain's image");
    ContainerStore::autoDestroy = true;

    suite.expect(runRingUntil([&] { return neuron.artifactWorkerQuiet(); }, 5000), "launch image worker stops");
    neuron.forgetContainers();
    thisNeuron = previousNeuron;
  }
  (void)ContainerManagerStorageTestAccess::setRootCgroupSeeded(previousSeeded);
  ContainerStore::autoDestroy = previousAutoDestroy;
  Ring::shutdownForExec();
}

// The same holds for a member that is updated in place: refusing the update
// for an image left here earlier would halt its whole rollout.
static void testInPlaceUpdateReplacesARefusedStoredImage(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "in-place image scratch created") == false) return;
  ScopedContainerStoreRoot store(String((scratch.root + "/store").c_str()));
  const bool previousAutoDestroy = std::exchange(ContainerStore::autoDestroy, true);
  {
    RetainedRestoreNeuron neuron = {};
    NeuronBase *previousNeuron = std::exchange(thisNeuron, &neuron);
    neuron.seed(String((scratch.root + "/cgroup").c_str()));
    suite.require(neuron.startArtifactWorker(), "in-place image worker started");
    NeuronContainerBootstrap bootstrap = {};
    (void)BitseryEngine::deserializeSafe(retainedBootstrap(uint128_t(0x6217'0001u), 1), bootstrap);
    Container member = {};
    member.plan = bootstrap.plan;
    member.plan.config.type = ApplicationType::stateful;
    member.plan.isStateful = true;
    member.plan.config.applicationID = 0x6217;
    member.plan.config.versionID = 1;
    IPPrefix mesh = {};
    mesh.network.is6 = true;
    mesh.cidr = 128;
    memcpy(mesh.network.v6, container_network_subnet6.value, sizeof(container_network_subnet6.value));
    mesh.network.v6[11] = neuron.lcsubnet6.dpfx;
    memcpy(mesh.network.v6 + 12, neuron.lcsubnet6.mpfx, 3);
    mesh.network.v6[15] = member.plan.fragment;
    member.plan.addresses.push_back(mesh);
    member.pid = ::getpid();
    member.waitidPending = true;
    member.cgroup = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    suite.require(member.cgroup >= 0 && prodigyDeriveContainerHostIDs(member.plan, member.userID, member.executionHostID),
                  "in-place image member prepared");
    neuron.containers.insert_or_assign(member.plan.uuid, &member);

    ContainerPlan next = member.plan;
    next.config.versionID = 2;
    next.config.containerBlobBytes = 5;
    (void)prodigyComputeSHA256Hex("image"_ctv, next.config.containerBlobSHA256);
    const uint64_t deploymentID = next.config.deploymentID();
    suite.require(storeImage(deploymentID, "older build"), "an earlier deployment's image is stored for the update");
    ContainerManager::updateContainerInPlace(next.uuid, next, {});
    suite.expect(runRingUntil([&] { return neuron.downloadsRequested == 1; }, 5000) && imageStored(deploymentID) == false &&
                     member.inPlaceUpdateInProgress && member.inPlaceOutcomeRecorded == false,
                 "an in-place update downloads its image again when the stored one is not the plan's");
    suite.require(storeImage(deploymentID, "still another build"), "a second wrong image arrives for the update");
    neuron.imageArrived(deploymentID);
    suite.expect(runRingUntil([&] { return member.inPlaceOutcomeRecorded; }, 5000) && neuron.downloadsRequested == 1 &&
                     member.inPlaceOutcome == uint8_t(ContainerInPlaceUpdateResult::refused) &&
                     member.inPlaceUpdateInProgress == false && imageStored(deploymentID) == false,
                 "an in-place update whose downloaded image is not the plan's is refused");

    suite.expect(runRingUntil([&] { return neuron.artifactWorkerQuiet(); }, 5000), "in-place image worker stops");
    neuron.forgetContainers();
    thisNeuron = previousNeuron;
  }
  ContainerStore::autoDestroy = previousAutoDestroy;
  Ring::shutdownForExec();
}

// Containers that ended while the machine was down never released their
// images. They go once every container the machine still has is known.
static void testUnreferencedImagesAreSweptOnceRecoverySettles(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "image sweep scratch created") == false) return;
  ScopedContainerStoreRoot store(String((scratch.root + "/store").c_str()));
  const std::string cgroups = scratch.root + "/cgroup";
  const uint128_t uuid = uint128_t(0x6216'0001u);
  std::filesystem::create_directories(cgroups);
  suite.require(writeRetainedCgroup(cgroups, uuid, ::getpid()), "image sweep cgroup written");
  const bool previousAutoDestroy = ContainerStore::autoDestroy;
  for (const bool ownsStore : {false, true})
  {
    ContainerStore::autoDestroy = ownsStore;
    RetainedRestoreNeuron neuron = {};
    neuron.seed(String(cgroups.c_str()));
    neuron.restore = true;
    uint64_t running = 0;
    Vector<String> bootstraps = {};
    bootstraps.push_back(retainedBootstrapWith(uuid, 1, [&](ContainerPlan& plan) {
      plan.config.applicationID = 0x6216;
      running = plan.config.deploymentID();
    }));
    const uint64_t ended = running + 1;
    const std::filesystem::path foreign = scratch.root + "/store/readme.zst";
    suite.require(storeImage(running, "image") && storeImage(ended, "image"), "image sweep images stored");
    std::ofstream(foreign) << "foreign";
    neuron.receiveUpload(bootstraps);
    suite.require(neuron.recoverySettled() && neuron.published(uuid), "image sweep recovery settled");
    suite.expect(imageStored(running) && std::filesystem::exists(foreign),
                 "the sweep keeps the image of a running container and files that are no image");
    suite.expect(imageStored(ended) == !ownsStore,
                 ownsStore ? "an image no container holds is removed once recovery settles"
                           : "a Brain machine's images are left to the Brain");
    for (auto& [_, container] : neuron.containers) ContainerRegistry::pop(container);
    neuron.forgetContainers();
  }
  ContainerStore::autoDestroy = previousAutoDestroy;
  Ring::shutdownForExec();
}

// A provider can fail one account read (429, 5xx, a timeout). Nothing else
// asks it again until the control stream or the environment changes, so
// without a retry the machine never advertises its prefixes.
static void testFailedBGPProviderRefreshIsRetried(TestSuite& suite)
{
  class FailingProvider final : public NeuronIaaS {
  public:
    uint32_t reads = 0;
    void gatherSelfData(CoroutineStack *, uint128_t&, String&, bool&, EthDevice&, IPAddress&) override {}
    ProdigyHostTask<bool> refreshBGPConfiguration(CoroutineStack *) override
    {
      reads += 1;
      co_return false;
    }
  } provider;
  createFreshTestRing();
  {
    RetainedRestoreNeuron neuron = {};
    neuron.routeOwnTimers();
    neuron.refreshBGPFrom(provider);
    suite.expect(provider.reads == 1, "a new environment reads the provider account once");
    suite.expect(runRingUntil([&] { return provider.reads >= 2; }, 5000), "a failed provider account read is retried");
  }
  Ring::shutdownForExec();
}

// A retained candidate whose network restore failed is still a live process
// that only this Neuron knows about. Its exit must be observed and handed to
// the ordinary waitid owner, and the state-upload reply it was holding must
// be released; a failed restore must also be retried while still current.
static void testFailedRetainedNetworkRestoreIsWatched(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "failed restore scratch created") == false) return;
  pid_t child = ::fork();
  if (child == 0)
  {
    for (;;) ::pause();
  }
  if (suite.require(child > 0, "failed restore retained process forked") == false) return;
  const uint128_t uuid = uint128_t(0x6202'0001u);
  suite.require(writeRetainedCgroup(scratch.root, uuid, child), "failed restore retained cgroup written");
  {
    RetainedRestoreNeuron neuron = {};
    neuron.seed(String(scratch.root.c_str()));
    neuron.restore = false;
    Vector<String> bootstraps = {};
    bootstraps.push_back(retainedBootstrap(uuid, 1));
    neuron.receiveUpload(bootstraps);
    suite.expect(neuron.candidateRetained(uuid) && neuron.published(uuid) == false,
                 "failed network restore keeps the retained candidate");
    const bool retried = runRingUntil([&] { return neuron.restoreAttempts >= 2; }, 5000);
    suite.expect(retried, "failed network restore is retried under the same upload");
    prodigyTestKill(child, SIGKILL);
    const bool handedOff = runRingUntil([&] { return neuron.waitidQueuedFor(uuid) && neuron.published(uuid); }, 20000);
    suite.expect(handedOff, "exited retained candidate is handed to the ordinary waitid owner");
    suite.expect(neuron.candidateRetained(uuid) == false && neuron.replyPending() == false,
                 "exited retained candidate releases the state-upload reply");
    neuron.forgetContainers();
  }
  int status = 0;
  (void)::waitpid(child, &status, 0);
  Ring::shutdownForExec();
}

// A start that fails after clone hands its child to an asynchronous reaper, so
// the failed-create cleanup can find the cgroup tree still populated. It must
// kill and retry the removal like destroy does instead of one rmdir attempt.
static void testFailedCreateReapsPopulatedCgroupTree(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "failed create scratch created") == false) return;
  const std::filesystem::path root = std::filesystem::path(scratch.root) / "containers.slice";
  std::filesystem::create_directories(root / "63.slice" / "leaf");
  std::ofstream(root / "63.slice" / "leaf" / "still-populated") << "1";
  const String savedCgroupRoot = ContainerStoreRoot::cgroupRoot();
  ContainerStoreRoot::setCgroupRoot(String(root.c_str()));
  const uint32_t liveBefore = ContainerCgroupTreeRemoval::live();

  Container *container = new Container();
  container->plan.uuid = uint128_t(63);
  container->name.assignItoa(container->plan.uuid);
  ContainerManager::cleanupContainerAfterFailedCreate(container, true, false);
  suite.expect(ContainerCgroupTreeRemoval::live() == liveBefore + 1,
               "failed create cleanup retries removal of a still-populated cgroup tree");

  std::filesystem::remove(root / "63.slice" / "leaf" / "still-populated");
  std::filesystem::remove(root / "63.slice" / "cgroup.kill");
  const bool removed = runRingUntil([&] { return ContainerCgroupTreeRemoval::live() == liveBefore; }, 5000);
  suite.expect(removed && std::filesystem::exists(root / "63.slice") == false,
               "failed create cleanup removes the cgroup tree once it empties");
  ContainerStoreRoot::setCgroupRoot(savedCgroupRoot);
  Ring::shutdownForExec();
}

// A removal retrying an old incarnation's tree must not remove the fresh,
// empty tree a restart of the same UUID creates at the same path.
static void testCgroupTreeRemovalSparesReplacementTree(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "replacement tree scratch created") == false) return;
  const std::filesystem::path slice = std::filesystem::path(scratch.root) / "64.slice";
  std::filesystem::create_directories(slice / "leaf");
  std::ofstream(slice / "leaf" / "still-populated") << "1";
  const uint32_t liveBefore = ContainerCgroupTreeRemoval::live();
  ContainerCgroupTreeRemoval::start(String(slice.c_str()), 0, uint128_t(64));
  // The old tree empties and is removed by its owner; a restart recreates it.
  // The replacement is made while the old one exists so the two never share
  // an inode, as two cgroups never share an ID.
  const std::filesystem::path replacement = std::filesystem::path(scratch.root) / "64.slice.next";
  std::filesystem::create_directories(replacement / "leaf");
  std::filesystem::remove_all(slice);
  std::filesystem::rename(replacement, slice);
  const bool settled = runRingUntil([&] { return ContainerCgroupTreeRemoval::live() == liveBefore; }, 5000);
  suite.expect(settled, "removal of a replaced tree settles");
  suite.expect(std::filesystem::exists(slice / "leaf"), "removal leaves the replacement incarnation's tree in place");
  Ring::shutdownForExec();
}

static std::string readWholeFile(const std::filesystem::path& path)
{
  std::ifstream input(path);
  return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

// A container granted no storage must still take a CPU or memory resize. Its
// grant reaches the CPU and memory steps, and a failed memory step puts the
// CPU grant back and leaves the plan's cores as they were.
static void testZeroStorageResizeReachesCPUAndMemory(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "resize scratch created") == false) return;
  const std::filesystem::path root = std::filesystem::path(scratch.root) / "containers.slice";
  const std::filesystem::path slice = root / "65.slice";
  std::filesystem::create_directories(slice / "leaf");
  // A shared-CPU slice with CPU controls and no memory controls: the CPU step
  // succeeds and the memory step fails.
  const std::string oneCoreQuota = prodigySharedCPUQuotaString(prodigyCPUUnitsPerCore);
  std::ofstream(slice / "cpu.max") << oneCoreQuota;
  std::ofstream(slice / "cpu.weight") << prodigySharedCPUWeightString(prodigyCPUUnitsPerCore);
  const String savedCgroupRoot = ContainerStoreRoot::cgroupRoot();
  ContainerStoreRoot::setCgroupRoot(String(root.c_str()));

  Container container = {};
  container.plan.uuid = uint128_t(65);
  container.name.assignItoa(container.plan.uuid);
  container.plan.config.cpuMode = ApplicationCPUMode::shared;
  container.plan.config.nLogicalCores = 1;
  container.plan.config.memoryMB = 256;
  container.plan.config.storageMB = 0;
  bool settled = false;
  bool granted = true;
  String report = {};
  ContainerManager::applyContainerResizeGrant(&container, 2, 512, 0, [&](bool ok, const String& failure) {
    settled = true;
    granted = ok;
    report.assign(failure);
  });
  const std::string reportText(reinterpret_cast<const char *>(report.data()), report.size());
  suite.expect(settled && granted == false, "zero-storage resize settles with the failed memory step");
  suite.expect(reportText.find("storage") == std::string::npos,
               "zero-storage resize is not refused for its storage grant");
  suite.expect(readWholeFile(slice / "cpu.max").rfind(oneCoreQuota, 0) == 0 && container.plan.config.nLogicalCores == 1,
               "failed memory step restores the CPU grant and the plan's cores");
  ContainerStoreRoot::setCgroupRoot(savedCgroupRoot);
}

// A resize that waited for the container's storage while the container was
// destroyed must not grant anything: destroy has already given its cores back,
// and the cgroup can outlive it while descendants exit.
static void testResizeEndsWithItsDestroyedContainer(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "destroyed resize scratch created") == false) return;
  const std::filesystem::path root = std::filesystem::path(scratch.root) / "containers.slice";
  const std::filesystem::path slice = root / "71.slice";
  std::filesystem::create_directories(slice / "leaf");
  const std::string oneCoreQuota = prodigySharedCPUQuotaString(prodigyCPUUnitsPerCore);
  std::ofstream(slice / "cpu.max") << oneCoreQuota;
  std::ofstream(slice / "cpu.weight") << prodigySharedCPUWeightString(prodigyCPUUnitsPerCore);
  for (const char *limit : {"memory.low", "memory.high", "memory.max"})
    std::ofstream(slice / limit) << std::to_string(256ull << 20);
  const String savedCgroupRoot = ContainerStoreRoot::cgroupRoot();
  ContainerStoreRoot::setCgroupRoot(String(root.c_str()));

  // Returns the slice's quota after a resize to two cores that waited behind
  // another storage step. settled reports whether the resize was answered.
  auto resizeBehindStorageStep = [&](bool destroyed, bool& settled) {
    Container container = {};
    container.plan.uuid = uint128_t(71);
    container.name.assignItoa(container.plan.uuid);
    container.plan.config.cpuMode = ApplicationCPUMode::shared;
    container.plan.config.nLogicalCores = 1;
    container.plan.config.memoryMB = 256;
    settled = false;
    {
      ContainerManager::StorageTurn step(&container);
      suite.expect(ContainerManager::tryAcquireStorageTurn(step), "another storage step holds the container's storage");
      ContainerManager::applyContainerResizeGrant(&container, 2, 256, 0, [&](bool, const String&) { settled = true; });
      suite.expect(settled == false, "the resize waits for the container's storage");
      container.pendingDestroy = destroyed;
    }
    return std::pair<std::string, uint32_t> {readWholeFile(slice / "cpu.max"), container.plan.config.nLogicalCores};
  };

  bool settled = false;
  const auto destroyed = resizeBehindStorageStep(true, settled);
  suite.expect(destroyed.first.rfind(oneCoreQuota, 0) == 0 && destroyed.second == 1 && settled == false,
               "a resize grants nothing to a container destroyed while it waited");
  const auto live = resizeBehindStorageStep(false, settled);
  suite.expect(live.first.rfind(prodigySharedCPUQuotaString(2 * prodigyCPUUnitsPerCore), 0) == 0 && settled,
               "a resize that waited still reaches a live container");
  ContainerStoreRoot::setCgroupRoot(savedCgroupRoot);
}

// A container being stopped had its ingress withdrawn by the kill. A healthy
// frame it sends before it exits must not admit new public flows again.
static void testStoppingContainerIngressStaysWithdrawn(TestSuite& suite)
{
  RetainedRestoreNeuron neuron = {};
  Container container = {};
  container.plan.uuid = uint128_t(66);
  container.plan.fragment = 66;
  container.pid = ::getpid();
  container.ingressAdmittedPid = -1;
  container.killedOnPurpose = true;
  neuron.admitIngress(&container);
  suite.expect(container.ingressAdmittedPid == -1, "a stopping container is not re-admitted to ingress");
  container.killedOnPurpose = false;
  neuron.admitIngress(&container);
  suite.expect(container.ingressAdmittedPid == container.pid, "a serving container is admitted to ingress");
}

// seedDynamicData defers every pairing whose forwarding is not ready. The
// queue must hold all the pairings a plan may carry, or the overflow closes
// the Brain stream and the replayed snapshot overflows again.
static void testStartupPairingQueueHoldsEveryHeldPairing(TestSuite& suite)
{
  RetainedRestoreNeuron neuron = {};
  constexpr uint128_t uuid = 67;
  constexpr uint32_t pairings = 300;
  for (uint32_t index = 0; index < pairings; ++index)
  {
    String payload = {};
    payload.snprintf<"deferred-pairing-{itoa}"_ctv>(uint64_t(index));
    neuron.deferPairing(uuid, payload);
  }
  suite.expect(neuron.queuedAdvertisementPairings(uuid) == pairings,
               "every deferred startup pairing stays queued");
}

// Brain accepts a hardwareFailure frame only with its report payload.
static void testHardwareFailureReportCarriesPayload(TestSuite& suite)
{
  RetainedRestoreNeuron neuron = {};
  neuron.attachIdleBrain();
  neuron.hardwareFailureOccured();
  const String sent = neuron.brainOutput();
  Message *message = reinterpret_cast<Message *>(const_cast<uint8_t *>(sent.data()));
  const bool framed = sent.size() >= sizeof(Message) && message->topic == uint16_t(NeuronTopic::hardwareFailure);
  suite.expect(framed && ProdigyIngressValidation::validateNeuronPayloadForBrain(
                             message->topic, message->args, message->terminal()),
               "the hardware failure frame passes Brain's validator");
  neuron.detachBrain();
}

static void testOneSilentStorageMount(TestSuite& suite)
{
  ScopedScratch scratch;
  if (!suite.require(!scratch.root.empty(), "storage mount scratch created")) return;
  RetainedRestoreNeuron neuron = {};
  neuron.attachBusyBrain();

  // Hold one result back without blocking a kernel thread. The other check
  // uses a real scratch directory, including its first planned write.
  auto held = std::make_shared<ProdigyStorageCheckHandoff>();
  held->result.path.assign("held"_ctv);
  held->startedMs = neuron.internetBenchmarkClockMs() - 20'000;
  neuron.storageChecks.push_back(held);
  neuron.startStorageMountCheck(held->result.path);
  const String path(scratch.root.c_str());
  neuron.planStorageMount(path);
  neuron.startStorageMountCheck(path);
  suite.expect(neuron.storageChecks.size() == 2, "one check per mount even when a worker is stuck");
  const auto other = neuron.storageChecks.back();
  for (uint32_t waited = 0; waited < 5'000 && !other->ready.load(); ++waited) ::usleep(1000);

  neuron.storageChecksPaused = true;
  neuron.driveStorageCheck();
  neuron.driveStorageCheck();
  std::error_code error;
  suite.expect(neuron.storageChecks.size() == 1 && neuron.storageChecks.front() == held &&
                   std::filesystem::file_size(scratch.root + "/.prodigy/storage-check", error) == 4096,
               "a planned mount completes a flushed write while another check hangs");
  suite.expect(neuron.storageChecksRunning() && neuron.silentStorageMounts.size() == 1 &&
                   neuron.storageMountSilent(held->result.path) && !neuron.storageMountSilent(path) && neuron.brainOutput().empty(),
               "only the held mount falls silent at twenty seconds without reporting a failure");

  held->result.error = EIO;
  held->ready.store(true);
  neuron.driveStorageCheck();
  suite.expect(!neuron.storageChecksRunning() && neuron.silentStorageMounts.empty() && neuron.brainOutput().empty(),
               "even an error ends silence and a paused check is not restarted");
  neuron.detachBrain();

  // A read-only answer counts only after this mount has worked.
  for (uint32_t i = 0; i < prodigyStorageCheckFailures; ++i) neuron.storageHealth.note({path, EROFS});
  String failed = {};
  int reason = 0;
  suite.expect(neuron.storageHealth.failure(failed, reason) && failed.equals(path) && reason == EROFS,
               "a completed mount's success was noted independently");
}

// A failure stands after three checks in a row, and only what a filesystem
// answers after its disk failed counts.
static void testFailedContainerStorageIsReported(TestSuite& suite)
{
  const auto readOnlyAtStart = [&](const String& path, const char *volume, const char *id, bool expected) {
    ProdigyStorageHealth health;
    const bool managed = prodigyStorageVolumeMatches(path, volume, id);
    String failed;
    int error = 0;
    for (uint32_t index = 1; index < prodigyStorageCheckFailures; ++index)
      health.note({path, EROFS, managed});
    suite.expect(!health.failure(failed, error), "a read-only mount still needs three consecutive failures");
    health.note({path, ENOSPC, managed});
    for (uint32_t index = 1; index < prodigyStorageCheckFailures; ++index)
      health.note({path, EROFS, managed});
    suite.expect(!health.failure(failed, error), "a full disk interrupts a read-only streak");
    health.note({path, EROFS, managed});
    suite.expect(health.failure(failed, error) == expected && (!expected || (failed.equals(path) && error == EROFS)),
                 "only the installed logical volumes must be writable from the first check");
    health.note({path, 0, managed});
    suite.expect(!health.failure(failed, error), "successful write clears the read-only failure");
    for (uint32_t index = 0; index < prodigyStorageCheckFailures; ++index)
      health.note({path, EROFS, managed});
    suite.expect(health.failure(failed, error), "ordinary mounts still count read-only after a successful write");
  };
  readOnlyAtStart(ContainerStoreRoot::productionContainers, "prodigy-containers", "LVM-test", true);
  readOnlyAtStart(prodigyDataVolumeMountPath, "prodigy-data", "LVM-test", true);
  readOnlyAtStart(prodigyDataVolumeMountPath, "other-data", "LVM-test", false);
  readOnlyAtStart(prodigyDataVolumeMountPath, "prodigy-data", "not-lvm", false);
  readOnlyAtStart(ContainerStoreRoot::productionContainers, "prodigy-data", "LVM-test", false);
  readOnlyAtStart("/other"_ctv, "prodigy-data", "LVM-test", false);

  RetainedRestoreNeuron neuron = {};
  neuron.attachBusyBrain();
  const auto rounds = [&](int error, uint32_t count) {
    for (uint32_t index = 0; index < count; ++index) neuron.storageHealth.note({"/mnt/prodigy-data"_ctv, error});
    neuron.reportStorageFailure(1'000);
    return neuron.brainOutput();
  };
  suite.expect(rounds(ENOSPC, 5).empty() && rounds(EROFS, 5).empty(), "a full or never writable mount is not a failed disk");
  suite.expect(rounds(EIO, 2).empty() && rounds(0, 1).empty() && rounds(EIO, 2).empty(), "storage that works again is not a failed disk");
  const String sent = rounds(EIO, 1);
  Message *message = reinterpret_cast<Message *>(const_cast<uint8_t *>(sent.data()));
  String report = {};
  if (sent.size() >= sizeof(Message))
  {
    uint8_t *args = message->args;
    Message::extractToString(args, report);
  }
  suite.expect(report.size() > 0 && prodigyStorageFailed(report) && message->topic == uint16_t(NeuronTopic::hardwareFailure) &&
                   ProdigyIngressValidation::validateNeuronPayloadForBrain(message->topic, message->args, message->terminal()),
               "three storage errors in a row are reported to Brain");
  const uint64_t once = neuron.brainOutput().size();
  neuron.reportStorageFailure(2'000);
  const uint64_t again = neuron.brainOutput().size();
  neuron.reportStorageFailure(1'000 + prodigyStorageFailureRepeatMs);
  suite.expect(again == once && neuron.brainOutput().size() > once, "a storage failure is repeated every minute");
  neuron.brain->wBuffer.clear();
  neuron.queueNeuronStateUpload();
  const String upload = neuron.brainOutput();
  suite.expect(std::string_view(reinterpret_cast<const char *>(upload.data()), upload.size()).find("container storage failed: ") != std::string_view::npos,
               "a storage failure follows every inventory");
  neuron.brain->wBuffer.clear();
  neuron.reportStorageFailure(neuron.internetBenchmarkClockMs() + prodigyStorageFailureRepeatMs);
  suite.expect(!neuron.brainOutput().empty(), "a storage failure is still repeated after an inventory");
  neuron.detachBrain();

  char root[] = "/tmp/prodigy-storage-check-XXXXXX";
  if (!suite.require(mkdtemp(root) != nullptr, "storage check directory")) return;
  const std::string mount = root;
  suite.expect(prodigyCheckStorage(String(root)) == 0 && ::access((mount + "/.prodigy").c_str(), F_OK) != 0,
               "a mount without container storage is not written to");
  std::filesystem::create_directory(mount + "/.prodigy");
  suite.expect(prodigyCheckStorage(String(root)) == 0 && std::filesystem::file_size(mount + "/.prodigy/storage-check") == 4096,
               "container storage is checked with a flushed write");
  std::filesystem::remove_all(mount);
}

// In a private mount namespace the data volume is a read-only tmpfs. Its
// source is a device node that nothing opens, and a private /sys/dev/block
// gives that device the name and the UUID of an installed volume.
static bool enterReadOnlyDataVolume()
{
  const std::string volume = "/mnt/volume", names = "/sys/dev/block/4000:1/dm";
  const String data = prodigyDataVolumeMountPath;
  const std::string mountPath(reinterpret_cast<const char *>(data.data()), data.size());
  std::error_code error;
  if (::unshare(CLONE_NEWNS) != 0 || ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0 ||
      ::mount("tmpfs", "/mnt", "tmpfs", 0, nullptr) != 0 || ::mount("tmpfs", "/sys/dev/block", "tmpfs", 0, nullptr) != 0 ||
      ::mknod(volume.c_str(), S_IFBLK | 0600, makedev(4'000, 1)) != 0 || ::mkdir(mountPath.c_str(), 0755) != 0 ||
      !std::filesystem::create_directories(names, error)) return false;
  std::ofstream(names + "/name") << "prodigy-data\n";
  std::ofstream(names + "/uuid") << "LVM-test\n";
  return ::mount(volume.c_str(), mountPath.c_str(), "tmpfs", MS_RDONLY, nullptr) == 0;
}

static void testVolumeReadOnlyFromTheFirstCheckHasFailed(TestSuite& suite)
{
  if (!runBoundedChild(enterReadOnlyDataVolume, 5000))
  {
    std::puts("SKIP: the read-only volume check needs root and a private mount namespace");
    return;
  }
  const bool failed = runBoundedChild([]() -> bool {
    if (!enterReadOnlyDataVolume()) return false;
    ProdigyStorageHealth health;
    String path;
    int error = 0;
    for (uint32_t round = 0; round < prodigyStorageCheckFailures; ++round)
    {
      if (health.failure(path, error)) return false;
      ProdigyStorageCheckResult result;
      result.path.assign(prodigyDataVolumeMountPath);
      prodigyRunStorageCheck(result, false);
      health.note(result);
    }
    return health.failure(path, error) && path.equal(prodigyDataVolumeMountPath) && error == EROFS;
  }, 5000);
  suite.expect(failed, "an installed volume that is read-only from the first check has failed after three");
}

// A container frame larger than any container topic allows is refused when
// its header arrives, before Neuron reserves memory for it.
static void testOversizedContainerFrameIsRefused(TestSuite& suite)
{
  RetainedRestoreNeuron neuron = {};
  Container container = {};
  container.plan.uuid = uint128_t(68);
  constexpr uint32_t claimed = 200u * 1024u * 1024u;
  neuron.receiveContainerHeader(&container, claimed);
  suite.expect(container.rBuffer.reservedBytes() < claimed && container.rBuffer.outstandingBytes() == 0,
               "an oversized container frame is refused before it is buffered");
}

// An accepted control connection must not displace the authenticated Brain
// stream until it has authenticated its own peer.
static void testUnauthenticatedAcceptKeepsBrainStream(TestSuite& suite)
{
  createFreshTestRing();
  int pair[2] = {-1, -1};
  if (suite.require(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) == 0, "socketpair created") == false)
    return;
  const int fslot = Ring::adoptProcessFDIntoFixedFileSlot(pair[0]);
  if (suite.require(fslot >= 0, "accepted socket installed in a fixed slot") == false)
  {
    ::close(pair[0]);
    ::close(pair[1]);
    return;
  }
  RetainedRestoreNeuron neuron = {};
  neuron.authenticateBrainControl = true;
  NeuronBrainControlStream *current = neuron.seedAuthenticatedBrain();
  neuron.acceptBrainControl(fslot);
  NeuronBrainControlStream *accepted = neuron.pendingBrain();
  suite.expect(neuron.currentBrain() == current && accepted != nullptr && accepted != current,
               "an unauthenticated accept leaves the authenticated Brain stream in place");
  if (accepted != nullptr)
  {
    suite.expect(neuron.promote(accepted) == false && neuron.currentBrain() == current,
                 "an unproven accepted stream is not promoted");
    accepted->tlsPeerVerified = true;
    suite.expect(neuron.promote(accepted) && neuron.currentBrain() == accepted,
                 "an authenticated accepted stream displaces the current Brain stream");
  }
  ::close(pair[1]);
}

// A runtime BPF handoff journal names programs, hooks and pins that a reboot
// destroys. One persisted in an earlier boot must be recognised as such.
static void testRuntimeBPFJournalRecordsItsBoot(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "journal scratch created") == false) return;
  String path = {};
  path.assign((scratch.root + "/runtime-bpf-handoff").c_str());
  const String digestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
  const String digestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv;
  const String digestC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"_ctv;
  ProdigyRuntimeBPFHandoffJournal journal = {};
  journal.clusterUUID = 1;
  journal.operationID = 2;
  journal.operationBindingSHA256 = digestA;
  journal.sourceBundleSHA256 = digestB;
  journal.targetBundleSHA256 = digestC;
  ProdigyRuntimeBPFHandoffObject object = {};
  object.sourceSHA256 = digestA;
  object.targetSHA256 = digestB;
  journal.objects.push_back(object);
  String failure = {};
  if (suite.require(ProdigyRuntimeBPFJournalStore::persist(path, journal, failure), "journal persisted") == false) return;
  suite.expect(ProdigyRuntimeBPFJournalStore::recordedBeforeThisBoot(path) == false,
               "a journal persisted in this boot is current");
  std::ofstream(ProdigyRuntimeBPFJournalStore::bootPath(path).c_str(), std::ios::trunc)
      << "00000000-0000-0000-0000-000000000000";
  suite.expect(ProdigyRuntimeBPFJournalStore::recordedBeforeThisBoot(path),
               "a journal persisted in an earlier boot is recognised as stale");
  suite.expect(ProdigyRuntimeBPFJournalStore::remove(path, failure) &&
                   ::access(ProdigyRuntimeBPFJournalStore::bootPath(path).c_str(), F_OK) != 0,
               "removing the journal removes its boot record");
}

// Neuron reads bundle{4} and expectedDigest{4} from every updateBundle frame.
static void testEmptyBundleUpdateIsRefused(TestSuite& suite)
{
  uint8_t args[1] = {};
  suite.expect(ProdigyIngressValidation::validateNeuronPayloadForNeuron(
                   uint16_t(NeuronTopic::updateBundle), args, args) == false,
               "an empty updateBundle frame is refused before Neuron reads it");
}

// A failed container's retained logs are read beneath its root. A directory
// link the container planted must not lead the copy to a host file.
static void testFailureArtifactCopyRefusesDirectoryLink(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "failure artifact scratch created") == false) return;
  const std::filesystem::path root = std::filesystem::path(scratch.root) / "rootfs";
  const std::filesystem::path host = std::filesystem::path(scratch.root) / "host";
  const std::filesystem::path bundle = std::filesystem::path(scratch.root) / "bundle";
  std::filesystem::create_directories(root);
  std::filesystem::create_directories(host);
  std::ofstream(host / "stdout.log") << "host secret";
  std::filesystem::create_directory_symlink(host, root / "logs");
  String failure = {};
  (void)ContainerManagerStorageTestAccess::copyFailureArtifact(root, "logs/stdout.log", bundle / "logs/stdout.log", &failure);
  suite.expect(std::filesystem::exists(bundle / "logs/stdout.log") == false,
               "a linked log directory is not followed out of the container root");
  std::filesystem::remove(root / "logs");
  std::filesystem::create_directories(root / "logs");
  std::ofstream(root / "logs/stdout.log") << "container output";
  suite.expect(ContainerManagerStorageTestAccess::copyFailureArtifact(root, "logs/stdout.log", bundle / "logs/stdout.log", &failure) &&
                   std::filesystem::exists(bundle / "logs/stdout.log"),
               "a regular log beneath the container root is retained");
  suite.expect(ContainerManagerStorageTestAccess::copyFailureArtifact(root, "absent.log", bundle / "absent.log", &failure),
               "an absent artifact is skipped");
}

// The image relay is bounded in time. A receiver that stops reading must not
// hold a relay write past the idle bound.
static void testStalledImageReceiverHonoursTimeBound(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "image relay scratch created") == false) return;
  const std::filesystem::path bin = std::filesystem::path(scratch.root) / "bin";
  std::filesystem::create_directories(bin);
  // A decompressor that emits the payload as is, and a receiver that never reads.
  std::ofstream(bin / "zstd") << "#!/bin/sh\nexec cat\n";
  std::ofstream(bin / "btrfs") << "#!/bin/sh\nexec sleep 20\n";
  std::filesystem::permissions(bin / "zstd", std::filesystem::perms::owner_all);
  std::filesystem::permissions(bin / "btrfs", std::filesystem::perms::owner_all);
  const std::filesystem::path payloadPath = std::filesystem::path(scratch.root) / "payload";
  {
    std::ofstream payload(payloadPath, std::ios::binary);
    std::string chunk(1 << 20, 'x');
    for (int index = 0; index < 4; ++index) payload << chunk;
  }
  const std::string path = bin.string() + ":/usr/bin:/bin";
  const bool bounded = runBoundedChild([&] {
    ::setenv("PATH", path.c_str(), 1);
    const int payload = ::open(payloadPath.c_str(), O_RDONLY | O_CLOEXEC);
    const int store = ::open(scratch.root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    String workspace = {};
    workspace.assign(scratch.root.c_str());
    String failure = {};
    const bool received = ContainerManagerStorageTestAccess::receiveCappedImageStream(
        payload, workspace, 64ull << 20, store, &failure, 500, 2'000);
    return received == false;
  }, 8'000);
  suite.expect(bounded, "a stalled image receiver is stopped within the relay's time bound");
}

// A launch names its failed step with errno. The relay must report the call
// that failed rather than what reaping its pipeline left behind, and no errno
// when the pipeline merely refused the image.
static void testImageRelayReportsItsOwnErrno(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "image relay errno scratch created") == false) return;
  const std::filesystem::path bin = std::filesystem::path(scratch.root) / "bin";
  const std::filesystem::path absent = std::filesystem::path(scratch.root) / "absent";
  std::filesystem::create_directories(bin);
  std::ofstream(bin / "zstd") << "#!/bin/sh\nexec cat\n";
  std::ofstream(bin / "btrfs") << "#!/bin/sh\ncat >/dev/null\nexit 1\n";
  std::filesystem::permissions(bin / "zstd", std::filesystem::perms::owner_all);
  std::filesystem::permissions(bin / "btrfs", std::filesystem::perms::owner_all);
  const std::filesystem::path payloadPath = std::filesystem::path(scratch.root) / "payload";
  std::ofstream(payloadPath, std::ios::binary) << "image stream";
  auto failsWithErrno = [&](const std::string& path, int expected) {
    return runBoundedChild([&] {
      ::setenv("PATH", path.c_str(), 1);
      const int payload = ::open(payloadPath.c_str(), O_RDONLY | O_CLOEXEC);
      const int store = ::open(scratch.root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      String workspace = {};
      workspace.assign(scratch.root.c_str());
      String failure = {};
      errno = ENOTTY;
      const bool received = ContainerManagerStorageTestAccess::receiveCappedImageStream(
          payload, workspace, 64ull << 20, store, &failure, 5'000, 10'000);
      return received == false && errno == expected;
    }, 20'000);
  };
  suite.expect(failsWithErrno(bin.string() + ":/usr/bin:/bin", 0), "an image its receiver refuses carries no errno");
  suite.expect(failsWithErrno(absent.string(), ENOENT), "a receiver that cannot start carries its own errno");
}

// The bound of a storage command counts time since boot, so that time sync on
// a machine that just started cannot end a command that is well inside it.
static void testStorageCommandBoundIgnoresTheWallClock(TestSuite& suite)
{
  const auto wait = [](useconds_t runs, int64_t boundMs) {
    const pid_t child = ::fork();
    if (child == 0)
    {
      ::usleep(runs);
      ::_exit(0);
    }
    int status = 0;
    return child > 0 && ContainerManagerStorageTestAccess::waitBoundedChild(child, status, Time::msSinceBoot() + boundMs);
  };
  suite.expect(wait(200'000, 30'000), "a storage command inside its bound is left to finish");
  suite.expect(wait(20'000'000, 100) == false, "a storage command past its bound is ended");
}

// A member adopted before the hardware inventory names its storage mounts
// cannot prove loop storage yet; the proof must wait for the inventory
// rather than fail for good.
static void testAdoptedStorageProofAwaitsInventory(TestSuite& suite)
{
  RetainedRestoreNeuron neuron = {};
  NeuronBase *previousNeuron = std::exchange(thisNeuron, &neuron);
  Container container = {};
  container.plan.uuid = uint128_t(69);
  container.name.assignItoa(container.plan.uuid);
  container.plan.config.storageMB = 1024;
  ContainerManagerStorageTestAccess::hydrateObservedStorage(&container);
  suite.expect(container.storageHydrationAwaitsInventory && container.storageRootPath.empty(),
               "an adopted member's storage proof waits for the hardware inventory");
  // The Brain sends a pending resize again as soon as the member is adopted.
  bool settled = false;
  ContainerManager::applyContainerResizeGrant(&container, 1, 256, 2048, [&](bool, const String&) { settled = true; });
  suite.expect(settled == false && container.resizeAwaitingStorageProof != nullptr,
               "a storage resize waits for that proof instead of being refused");
  thisNeuron = previousNeuron;
}

// Adoption opens a pidfd after reading the leaf. A second read must prove the
// pidfd names a member, not a process that reused an exited member's PID.
static void testAdoptionRereadsLeafMembership(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "leaf scratch created") == false) return;
  std::ofstream(scratch.root + "/cgroup.procs") << "4100\n4200\n";
  const int leaf = ::open(scratch.root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  suite.expect(RetainedRestoreNeuron::leafMember(leaf, 4200) && RetainedRestoreNeuron::leafMember(leaf, 4100),
               "a listed process is a leaf member");
  suite.expect(RetainedRestoreNeuron::leafMember(leaf, 420) == false && RetainedRestoreNeuron::leafMember(leaf, 9999) == false,
               "an unlisted PID is not a leaf member");
  if (leaf >= 0) ::close(leaf);
}

static pid_t forkSleeper(void)
{
  pid_t child = ::fork();
  if (child == 0)
  {
    for (;;) ::pause();
  }
  return child;
}

static bool sleeperAlive(pid_t child)
{
  int status = 0;
  return ::waitpid(child, &status, WNOHANG) == 0;
}

static void reapSleeper(pid_t child)
{
  int status = 0;
  if (::waitpid(child, &status, WNOHANG) == 0)
  {
    prodigyTestKill(child, SIGKILL);
    (void)::waitpid(child, &status, 0);
  }
}

// A retained candidate whose network restore keeps failing retries with
// growing, capped delays and no longer holds the state-upload reply. The
// failing step decides the outcome, never how many candidates fail. A
// host-wide failure never ends a retained process; once it outlasts its
// bound the Brain is told, with the held signal, and the restore keeps
// retrying. A failure specific to a container, persisting well past a
// transient, ends that container: its process is killed and handed to the
// ordinary waitid owner, which reports it to the Brain, even when every
// failing candidate fails the same way.
// A container-specific blip, then host-wide failures from attempts that got
// through the container's own steps, then one more container-specific
// failure: the first condition cleared, so the container is not ended.
// Only a run of container-specific failures counts toward ending it.
static void testIsolatedContainerFailuresDoNotEnd(TestSuite& suite)
{
  constexpr uint64_t windowMs = 600;
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "isolated failure scratch created") == false) return;
  const pid_t child = forkSleeper();
  if (suite.require(child > 0, "isolated failure process forked") == false) return;
  const uint128_t uuid = uint128_t(0x620b'0001u);
  suite.require(writeRetainedCgroup(scratch.root, uuid, child), "isolated failure cgroup written");
  {
    RetainedRestoreNeuron neuron = {};
    neuron.seed(String(scratch.root.c_str()));
    neuron.shortenRestoreRetries(5, 40);
    neuron.shortenContainerFailureWindow(windowMs);
    neuron.shortenHostWideReport(60'000);
    neuron.restore = false;
    neuron.failContainerSpecific = true;
    Vector<String> bootstraps = {};
    bootstraps.push_back(retainedBootstrap(uuid, 1));
    neuron.receiveUpload(bootstraps);
    (void)runRingUntil([&] { return neuron.restoreAttempts >= 1; }, 2000);
    neuron.failContainerSpecific = false;
    neuron.failStep = Container::NetworkRestoreStep::udev; // after kernel configuration
    (void)runRingUntil([] { return false; }, 2 * windowMs);
    neuron.failContainerSpecific = true;
    neuron.failStep = Container::NetworkRestoreStep::kernelConfiguration;
    const uint32_t attempts = neuron.restoreAttempts;
    (void)runRingUntil([&] { return neuron.waitidQueuedFor(uuid); }, windowMs / 2);
    suite.expect(neuron.restoreAttempts > attempts && neuron.candidateRetained(uuid) &&
                     neuron.waitidQueuedFor(uuid) == false && sleeperAlive(child),
                 "isolated container-specific failures separated by cleared attempts do not end the container");
    prodigyTestKill(child, SIGKILL);
    (void)runRingUntil([&] { return neuron.waitidQueuedFor(uuid); }, 5000);
    neuron.forgetContainers();
  }
  reapSleeper(child);
  Ring::shutdownForExec();
}

// Steps run in a fixed order. A host-wide failure resets the container's
// own failure run only when its attempt passed the step at which the
// container last failed. Here the container keeps failing at its whitehole
// address step while udev, an earlier host step, fails in between: those
// attempts never reached the failing step, so the run continues and the
// container is ended. Independently, a candidate still unrestored after the
// overall bound is reported however its failures interleave.
static void testInterleavedRestoreFailures(TestSuite& suite)
{
  constexpr uint64_t windowMs = 600;
  {
    createFreshTestRing();
    ScopedScratch scratch;
    if (suite.require(scratch.root.empty() == false, "interleaved failure scratch created") == false) return;
    const pid_t child = forkSleeper();
    if (suite.require(child > 0, "interleaved failure process forked") == false) return;
    const uint128_t uuid = uint128_t(0x620c'0001u);
    suite.require(writeRetainedCgroup(scratch.root, uuid, child), "interleaved failure cgroup written");
    int status = 0;
    {
      RetainedRestoreNeuron neuron = {};
      neuron.seed(String(scratch.root.c_str()));
      neuron.shortenRestoreRetries(5, 40);
      neuron.shortenContainerFailureWindow(windowMs);
      neuron.shortenHostWideReport(60'000);
      neuron.restore = false;
      neuron.failContainerSpecific = true;
      neuron.failStep = Container::NetworkRestoreStep::whiteholeIPv4;
      neuron.interleave = true;
      neuron.hostWideStep = Container::NetworkRestoreStep::udev;
      Vector<String> bootstraps = {};
      bootstraps.push_back(retainedBootstrap(uuid, 1));
      neuron.receiveUpload(bootstraps);
      const bool ended = runRingUntil([&] { return neuron.waitidQueuedFor(uuid); }, 5000 + 3 * windowMs);
      pid_t reaped = 0;
      for (int waited = 0; waited < 2000 && reaped == 0; waited += 10)
      {
        reaped = ::waitpid(child, &status, WNOHANG);
        if (reaped == 0) ::usleep(10 * 1000);
      }
      suite.expect(ended && reaped == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
                   "host failures before the container's failing step do not reset its failure run");
      neuron.forgetContainers();
    }
    reapSleeper(child);
    Ring::shutdownForExec();
  }
  {
    createFreshTestRing();
    ScopedScratch scratch;
    if (suite.require(scratch.root.empty() == false, "overall bound scratch created") == false) return;
    const pid_t child = forkSleeper();
    if (suite.require(child > 0, "overall bound process forked") == false) return;
    const uint128_t uuid = uint128_t(0x620c'0002u);
    suite.require(writeRetainedCgroup(scratch.root, uuid, child), "overall bound cgroup written");
    {
      RetainedRestoreNeuron neuron = {};
      neuron.seed(String(scratch.root.c_str()));
      neuron.shortenRestoreRetries(5, 40);
      neuron.shortenContainerFailureWindow(60'000);
      neuron.shortenHostWideReport(60'000);
      neuron.shortenOverallReport(windowMs);
      neuron.restore = false;
      // Each kind of failure resets the other's run: neither bound is met.
      neuron.failContainerSpecific = true;
      neuron.failStep = Container::NetworkRestoreStep::kernelConfiguration;
      neuron.interleave = true;
      neuron.hostWideStep = Container::NetworkRestoreStep::udev;
      Vector<String> bootstraps = {};
      bootstraps.push_back(retainedBootstrap(uuid, 1));
      neuron.receiveUpload(bootstraps);
      (void)runRingUntil([] { return false; }, windowMs / 2);
      suite.expect(neuron.heldReportFor(uuid, "recovery stalled: retained candidate not restored") == false,
                   "an unrestored candidate within the overall bound is not reported");
      const bool reported = runRingUntil([&] { return neuron.heldReportFor(uuid, "recovery stalled: retained candidate not restored"); },
                                         3 * windowMs);
      suite.expect(reported && neuron.candidateRetained(uuid) && sleeperAlive(child),
                   "a candidate unrestored past the overall bound is reported and stays alive and retrying");
      prodigyTestKill(child, SIGKILL);
      (void)runRingUntil([&] { return neuron.waitidQueuedFor(uuid); }, 5000);
      neuron.forgetContainers();
    }
    reapSleeper(child);
    Ring::shutdownForExec();
  }
}

// The Brain sends a resize once per control stream. One that arrives while a
// retained member's network is still being restored is applied when the
// member is published, not dropped with its pending launch. So is a change of
// its lifetime.
static void testResizeDuringRestoreIsApplied(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "resize during restore scratch created") == false) return;
  const pid_t child = forkSleeper();
  if (suite.require(child > 0, "resize during restore process forked") == false) return;
  const uint128_t uuid = uint128_t(0x620d'0001u);
  constexpr uint64_t deltaID = 77;
  suite.require(writeRetainedCgroup(scratch.root, uuid, child), "resize during restore cgroup written");
  const String savedCgroupRoot = ContainerStoreRoot::cgroupRoot();
  ContainerStoreRoot::setCgroupRoot(String(scratch.root.c_str()));
  {
    RetainedRestoreNeuron neuron = {};
    NeuronBase *previousNeuron = std::exchange(thisNeuron, &neuron);
    neuron.seed(String(scratch.root.c_str()));
    neuron.shortenRestoreRetries(5, 40);
    neuron.restore = false;
    Vector<String> bootstraps = {};
    bootstraps.push_back(retainedBootstrapWith(uuid, 1, [](ContainerPlan& plan) { plan.config.memoryMB = 256; }));
    neuron.receiveUpload(bootstraps);
    (void)runRingUntil([&] { return neuron.restoreAttempts >= 1; }, 2000);
    String frame = {};
    Message::construct(frame, NeuronTopic::adjustContainerResources, uuid, uint16_t(1), uint32_t(512), uint32_t(0), false, uint32_t(0),
                       uint8_t(ProdigyIngressValidation::containerResourceObservationResizeAdoptionVersion), deltaID);
    const bool waited = neuron.published(uuid) == false && neuron.candidateRetained(uuid);
    neuron.neuronHandler(reinterpret_cast<Message *>(frame.data()));
    String relabel = {};
    Message::construct(relabel, NeuronTopic::changeContainerLifetime, uuid, ApplicationLifetime::surge);
    neuron.neuronHandler(reinterpret_cast<Message *>(relabel.data()));
    neuron.restore = true;
    const bool published = runRingUntil([&] { return neuron.published(uuid); }, 5000);
    if (suite.require(waited && published, "a member is published after its restore succeeds"))
    {
      const ProdigyResizeAdoptionQueue& resize = neuron.containers.find(uuid)->second->resize;
      suite.expect((resize.active && resize.current.request.deltaID == deltaID && resize.current.request.memoryMB == 512) ||
                       resize.finishedDeltaID == deltaID,
                   "a resize received during the restore reaches the published member");
      suite.expect(neuron.containers.find(uuid)->second->plan.lifetime == ApplicationLifetime::surge,
                   "a lifetime received during the restore reaches the published member");
    }
    neuron.forgetContainers();
    thisNeuron = previousNeuron;
  }
  ContainerStoreRoot::setCgroupRoot(savedCgroupRoot);
  reapSleeper(child);
  Ring::shutdownForExec();
}

// A member held for in-place recovery keeps its whitehole bindings while
// its process is present and keeps nothing without one; recovery settles,
// and a later upload that no longer holds it releases them.
static void testInPlaceHeldMemberWhiteholes(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "in-place hold scratch created") == false) return;
  const pid_t live = forkSleeper();
  if (suite.require(live > 0, "in-place hold process forked") == false) return;
  const uint128_t liveUUID = uint128_t(0x620d'0001u);
  const uint128_t goneUUID = uint128_t(0x620d'0002u);
  suite.require(writeRetainedCgroup(scratch.root, liveUUID, live) && writeEmptyRetainedCgroup(scratch.root, goneUUID),
                "in-place hold cgroups written");
  {
    RetainedRestoreNeuron neuron = {};
    neuron.seed(String(scratch.root.c_str()));
    neuron.routeOwnTimers();
    neuron.inPlaceHolds.push_back(liveUUID);
    neuron.inPlaceHolds.push_back(goneUUID);
    Vector<String> bootstraps = {};
    bootstraps.push_back(retainedBootstrap(liveUUID, 1, true));
    bootstraps.push_back(retainedBootstrap(goneUUID, 3, true));
    neuron.receiveUpload(bootstraps);
    suite.expect(neuron.commandsRejected() == false && neuron.published(liveUUID) == false &&
                     neuron.candidateRetained(liveUUID) == false && neuron.recoverySettled() &&
                     neuron.whiteholeSweepPending() == false,
                 "in-place held members let recovery settle and sweep");
    suite.expect(neuron.whiteholeWanted(1), "an in-place held member with its process present keeps its whiteholes");
    suite.expect(neuron.whiteholeWanted(3) == false, "an in-place held member without a process keeps none");
    Vector<String> later = {};
    neuron.receiveUpload(later);
    suite.expect(neuron.whiteholeWanted(1) == false, "a later upload that no longer holds it releases its whiteholes");
    neuron.receiveUpload(bootstraps);
    suite.require(writeEmptyRetainedCgroup(scratch.root, liveUUID), "simulate empty leaf with pin still live");
    neuron.checkHeldExits();
    suite.expect(neuron.whiteholeWanted(1), "a live pin prevents release even on an empty leaf");
    reapSleeper(live);
    suite.require(writeRetainedCgroup(scratch.root, liveUUID, ::getpid()), "simulate another task in held leaf");
    neuron.checkHeldExits();
    suite.expect(neuron.whiteholeWanted(1), "exit of one task does not release a populated leaf");
    suite.require(writeEmptyRetainedCgroup(scratch.root, liveUUID), "held leaf drained");
    suite.expect(runRingUntil([&] { return !neuron.whiteholeWanted(1); }, 5000),
                 "the exit watch releases a drained held member without another upload");
    neuron.forgetContainers();
  }
  Ring::shutdownForExec();
}

static void testUnrestoredCandidateOutcomeByFailureScope(TestSuite& suite)
{
  constexpr uint64_t windowMs = 600;
  // Host-wide failure: kept and retried, the reply released.
  {
    createFreshTestRing();
    ScopedScratch scratch;
    if (suite.require(scratch.root.empty() == false, "host-wide failure scratch created") == false) return;
    const pid_t child = forkSleeper();
    if (suite.require(child > 0, "host-wide failure process forked") == false) return;
    const uint128_t uuid = uint128_t(0x6203'0001u);
    suite.require(writeRetainedCgroup(scratch.root, uuid, child), "host-wide failure cgroup written");
    {
      RetainedRestoreNeuron neuron = {};
      neuron.seed(String(scratch.root.c_str()));
      neuron.shortenRestoreRetries(5, 40);
      neuron.shortenContainerFailureWindow(windowMs);
      neuron.shortenHostWideReport(windowMs);
      neuron.restore = false;
      Vector<String> bootstraps = {};
      bootstraps.push_back(retainedBootstrap(uuid, 1));
      neuron.receiveUpload(bootstraps);
      suite.expect(neuron.replyPending() == false && neuron.sentStateUpload(),
                   "a failed restore releases the state-upload reply");
      (void)runRingUntil([] { return false; }, windowMs / 2);
      suite.expect(neuron.heldReportFor(uuid, "recovery stalled") == false,
                   "a host-wide failure within its bound is not reported to the Brain");
      (void)runRingUntil([] { return false; }, 3 * windowMs);
      suite.expect(neuron.heldReportFor(uuid, "recovery stalled"),
                   "a host-wide failure past its bound is reported to the Brain as held");
      suite.expect(neuron.restoreAttempts > 2 + RetainedRestoreNeuron::restoreRetryLimit() &&
                       neuron.candidateRetained(uuid) && neuron.waitidQueuedFor(uuid) == false && sleeperAlive(child),
                   "a host-wide restore failure keeps the retained process and keeps retrying");
      // Retire the candidate's exit watch before the Ring shuts down.
      prodigyTestKill(child, SIGKILL);
      (void)runRingUntil([&] { return neuron.waitidQueuedFor(uuid); }, 5000);
      neuron.forgetContainers();
    }
    reapSleeper(child);
    Ring::shutdownForExec();
  }

  // Every failing candidate fails in its own namespace: each is ended.
  {
    createFreshTestRing();
    ScopedScratch scratch;
    if (suite.require(scratch.root.empty() == false, "shared failure scratch created") == false) return;
    const pid_t first = forkSleeper();
    const pid_t second = forkSleeper();
    if (suite.require(first > 0 && second > 0, "shared failure processes forked") == false) return;
    const uint128_t firstUUID = uint128_t(0x6206'0001u);
    const uint128_t secondUUID = uint128_t(0x6206'0002u);
    suite.require(writeRetainedCgroup(scratch.root, firstUUID, first) && writeRetainedCgroup(scratch.root, secondUUID, second),
                  "shared failure cgroups written");
    {
      RetainedRestoreNeuron neuron = {};
      neuron.seed(String(scratch.root.c_str()));
      neuron.shortenRestoreRetries(5, 40);
      neuron.shortenContainerFailureWindow(windowMs);
      neuron.restore = false;
      neuron.failContainerSpecific = true;
      Vector<String> bootstraps = {};
      bootstraps.push_back(retainedBootstrap(firstUUID, 1));
      bootstraps.push_back(retainedBootstrap(secondUUID, 2));
      neuron.receiveUpload(bootstraps);
      const bool ended = runRingUntil([&] { return neuron.waitidQueuedFor(firstUUID) && neuron.waitidQueuedFor(secondUUID); },
                                      5000 + 3 * windowMs);
      suite.expect(ended && neuron.candidateRetained(firstUUID) == false && neuron.candidateRetained(secondUUID) == false,
                   "container-specific failures end each candidate however many fail");
      int status = 0;
      bool killed = true;
      for (pid_t child : {first, second})
      {
        pid_t reaped = 0;
        for (int waited = 0; waited < 2000 && reaped == 0; waited += 10)
        {
          reaped = ::waitpid(child, &status, WNOHANG);
          if (reaped == 0) ::usleep(10 * 1000);
        }
        killed = killed && reaped == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
      }
      suite.expect(killed, "every persistently failing candidate's process is killed");
      neuron.forgetContainers();
    }
    reapSleeper(first);
    reapSleeper(second);
    Ring::shutdownForExec();
  }

  // A failure specific to one container: ended only after the window.
  {
    createFreshTestRing();
    ScopedScratch scratch;
    if (suite.require(scratch.root.empty() == false, "container failure scratch created") == false) return;
    const pid_t child = forkSleeper();
    if (suite.require(child > 0, "container failure process forked") == false) return;
    const uint128_t uuid = uint128_t(0x6207'0001u);
    suite.require(writeRetainedCgroup(scratch.root, uuid, child), "container failure cgroup written");
    int status = 0;
    {
      RetainedRestoreNeuron neuron = {};
      neuron.seed(String(scratch.root.c_str()));
      neuron.shortenRestoreRetries(5, 40);
      neuron.shortenContainerFailureWindow(windowMs);
      neuron.restore = false;
      neuron.failContainerSpecific = true;
      Vector<String> bootstraps = {};
      bootstraps.push_back(retainedBootstrap(uuid, 1));
      neuron.receiveUpload(bootstraps);
      (void)runRingUntil([] { return false; }, windowMs / 2);
      suite.expect(neuron.restoreAttempts > 1 + RetainedRestoreNeuron::restoreRetryLimit() &&
                       neuron.candidateRetained(uuid) && sleeperAlive(child),
                   "a container's own failure is retried, not ended, before it outlasts a transient");
      const bool ended = runRingUntil([&] { return neuron.waitidQueuedFor(uuid); }, 5000);
      suite.expect(ended && neuron.candidateRetained(uuid) == false && neuron.published(uuid),
                   "a persistent container failure hands the candidate to its waitid owner");
      pid_t reaped = 0;
      for (int waited = 0; waited < 2000 && reaped == 0; waited += 10)
      {
        reaped = ::waitpid(child, &status, WNOHANG);
        if (reaped == 0) ::usleep(10 * 1000);
      }
      suite.expect(reaped == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL,
                   "the persistently failing candidate's process is killed");
      const uint32_t attempts = neuron.restoreAttempts;
      (void)runRingUntil([] { return false; }, 200);
      suite.expect(neuron.restoreAttempts == attempts, "no restore is attempted once the candidate is ended");
      neuron.forgetContainers();
    }
    reapSleeper(child);
    Ring::shutdownForExec();
  }
}

// A value map retained from a previous Neuron holds entries of retained
// containers that this Neuron does not desire yet. Its first sync must leave
// them; only entries this Neuron installed, or may have installed in a failed
// sync, are deleted once no longer desired.
static void testOverlayValueSyncDeletesOnlyItsOwnEntries(TestSuite& suite)
{
  using Entry = std::pair<uint32_t, uint32_t>;
  auto less = [](uint32_t left, uint32_t right) { return left < right; };
  auto equals = [](uint32_t left, uint32_t right) { return left == right; };
  Vector<uint32_t> deletes = {};
  Vector<Entry> updates = {};

  Vector<Entry> mirror = {};
  Vector<Entry> desired = {};
  desired.push_back({2, 20});
  prodigyPlanOverlayValueSync(mirror, desired, false, less, equals, deletes, updates);
  suite.expect(deletes.empty() && updates.size() == 1 && updates[0].first == 2,
               "a first sync installs what it desires and deletes nothing it did not install");

  // A failed sync remembers what it tried to install beside what it held.
  mirror.push_back({1, 10});
  prodigyMergeOverlayValueCandidates(mirror, desired, less);
  suite.expect(mirror.size() == 2 && mirror[0].first == 1 && mirror[1].first == 2,
               "a failed sync keeps every entry it may have installed");
  desired.clear();
  desired.push_back({3, 30});
  prodigyPlanOverlayValueSync(mirror, desired, false, less, equals, deletes, updates);
  suite.expect(deletes.size() == 2 && deletes[0] == 1 && deletes[1] == 2 && updates.size() == 1 && updates[0].first == 3,
               "the next sync deletes what a failed sync may have left");

  Vector<Entry> trusted = {};
  trusted.push_back({3, 30});
  trusted.push_back({4, 40});
  desired.clear();
  desired.push_back({3, 31});
  prodigyPlanOverlayValueSync(trusted, desired, true, less, equals, deletes, updates);
  suite.expect(deletes.size() == 1 && deletes[0] == 4 && updates.size() == 1 && updates[0].second == 31,
               "a trusted mirror deletes its stale entry and rewrites only a changed value");

  // A sweep also deletes keys the map holds that this Neuron never
  // installed: entries of containers that died while no Neuron ran.
  Vector<Entry> candidates = {};
  candidates.push_back({5, 50});
  Vector<uint32_t> present = {};
  present.push_back(1);
  present.push_back(3);
  present.push_back(7);
  desired.clear();
  desired.push_back({3, 30});
  prodigyPlanOverlayValueSweep(candidates, present, desired, less, equals, deletes, updates);
  suite.expect(deletes.size() == 3 && deletes[0] == 1 && deletes[1] == 5 && deletes[2] == 7 &&
                   updates.size() == 1 && updates[0].first == 3 && updates[0].second == 30,
               "a sweep deletes every undesired key the map holds and rewrites what is desired");
}

// A retained member whose live process cannot be pinned (pidfd_open fails
// with EMFILE for it alone) is held by itself: the rest of the upload is
// adopted and the Brain stream stays open. Its pin is retried; once it can
// be taken the Neuron asks for a fresh authoritative upload.
static void testUnpinnableMemberIsHeldAlone(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "unpinnable member scratch created") == false) return;
  const pid_t unpinnable = forkSleeper();
  const pid_t pinnable = forkSleeper();
  if (suite.require(unpinnable > 0 && pinnable > 0, "unpinnable member processes forked") == false) return;
  const uint128_t heldUUID = uint128_t(0x6208'0001u);
  const uint128_t adoptedUUID = uint128_t(0x6208'0002u);
  suite.require(writeRetainedCgroup(scratch.root, heldUUID, unpinnable) &&
                    writeRetainedCgroup(scratch.root, adoptedUUID, pinnable),
                "unpinnable member cgroups written");
  const bool heldAlone = runBoundedChild([&] {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_pidfd_open, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, uint32_t(unpinnable), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EMFILE & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {uint16_t(sizeof(filter) / sizeof(filter[0])), filter};
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0) return false;
    createFreshTestRing();
    bool ok = false;
    {
      RetainedRestoreNeuron neuron = {};
      neuron.seed(String(scratch.root.c_str()));
      neuron.restore = false;
      Vector<String> bootstraps = {};
      bootstraps.push_back(retainedBootstrap(heldUUID, 1));
      bootstraps.push_back(retainedBootstrap(adoptedUUID, 2));
      neuron.receiveUpload(bootstraps);
      ok = neuron.commandsRejected() == false && neuron.candidateRetained(adoptedUUID) &&
           neuron.unpinnedHeld(heldUUID) && neuron.published(heldUUID) == false &&
           neuron.candidateRetained(heldUUID) == false;
      neuron.forgetContainers();
    }
    return ok;
  }, 10000);
  suite.expect(heldAlone, "an unpinnable member is held alone and the rest of the upload is adopted");

  createFreshTestRing();
  {
    RetainedRestoreNeuron neuron = {};
    neuron.seed(String(scratch.root.c_str()));
    neuron.shortenUnpinnedRetry(10);
    neuron.routeOwnTimers();
    String name = {};
    name.assignItoa(heldUUID);
    String leaf = {};
    leaf.snprintf<"{}/{}.slice/leaf"_ctv>(String(scratch.root.c_str()), name);
    neuron.holdUnpinned(heldUUID, leaf, EMFILE);
    const bool requested = runRingUntil([&] { return neuron.commandsRejected(); }, 2000);
    suite.expect(requested && neuron.unpinnedHeld(heldUUID) == false,
                 "once the member can be pinned a fresh authoritative upload is requested");
  }
  Ring::shutdownForExec();
  reapSleeper(unpinnable);
  reapSleeper(pinnable);
}

// Leaves this process unable to open another descriptor: EMFILE for every
// open until the returned descriptors are closed.
static Vector<int> exhaustDescriptors(void)
{
  Vector<int> held = {};
  struct rlimit limit = {};
  if (::getrlimit(RLIMIT_NOFILE, &limit) != 0) return held;
  limit.rlim_cur = std::min<rlim_t>(limit.rlim_max, 1024);
  if (::setrlimit(RLIMIT_NOFILE, &limit) != 0) return held;
  for (;;)
  {
    const int fd = ::open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (fd < 0) break;
    held.push_back(fd);
  }
  return held;
}

// Descriptor exhaustion anywhere on the pin path (opening the leaf, opening
// or reading cgroup.procs) holds that one member and retries; it never
// rejects the upload, neither at adoption nor when the held pin is retried.
static void testPinPathExhaustionHoldsTheMember(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "exhausted pin scratch created") == false) return;
  const pid_t sleeper = forkSleeper();
  if (suite.require(sleeper > 0, "exhausted pin process forked") == false) return;
  const uint128_t uuid = uint128_t(0x6209'0001u);
  suite.require(writeRetainedCgroup(scratch.root, uuid, sleeper), "exhausted pin cgroup written");
  const bool adoptionHeld = runBoundedChild([&] {
    createFreshTestRing();
    bool ok = false;
    {
      RetainedRestoreNeuron neuron = {};
      neuron.seed(String(scratch.root.c_str()));
      neuron.restore = false;
      Vector<String> bootstraps = {};
      bootstraps.push_back(retainedBootstrap(uuid, 1));
      Vector<int> exhausted = exhaustDescriptors();
      neuron.receiveUpload(bootstraps);
      for (int fd : exhausted) ::close(fd);
      ok = exhausted.empty() == false && neuron.commandsRejected() == false && neuron.unpinnedHeld(uuid) &&
           neuron.candidateRetained(uuid) == false;
      neuron.forgetContainers();
    }
    return ok;
  }, 10000);
  suite.expect(adoptionHeld, "descriptor exhaustion opening a member's leaf holds that member, not the upload");

  const bool retryHeld = runBoundedChild([&] {
    createFreshTestRing();
    bool ok = false;
    {
      RetainedRestoreNeuron neuron = {};
      neuron.seed(String(scratch.root.c_str()));
      String name = {};
      name.assignItoa(uuid);
      String leaf = {};
      leaf.snprintf<"{}/{}.slice/leaf"_ctv>(String(scratch.root.c_str()), name);
      neuron.holdUnpinned(uuid, leaf, EMFILE);
      Vector<int> exhausted = exhaustDescriptors();
      neuron.retryUnpinnedNow();
      for (int fd : exhausted) ::close(fd);
      ok = exhausted.empty() == false && neuron.commandsRejected() == false && neuron.unpinnedHeld(uuid);
    }
    return ok;
  }, 10000);
  suite.expect(retryHeld, "descriptor exhaustion while retrying a held pin keeps holding it");
  reapSleeper(sleeper);
}

// A held member does not keep retained recovery open (a hold may need an
// operator): recovery settles and the retained whitehole sweep runs, while
// the whitehole bindings of a held member whose process may be live stay
// wanted. A later upload that no longer holds it releases them.
static void testHeldMembersKeepTheirWhiteholes(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "held member scratch created") == false) return;
  const pid_t unpinnable = forkSleeper();
  const pid_t pinnable = forkSleeper();
  if (suite.require(unpinnable > 0 && pinnable > 0, "held member processes forked") == false) return;
  const uint128_t heldUUID = uint128_t(0x620a'0001u);
  const uint128_t adoptedUUID = uint128_t(0x620a'0002u);
  suite.require(writeRetainedCgroup(scratch.root, heldUUID, unpinnable) &&
                    writeRetainedCgroup(scratch.root, adoptedUUID, pinnable),
                "held member cgroups written");
  uint32_t outcome = 0;
  const bool ran = runBoundedChild([&] {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_pidfd_open, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, uint32_t(unpinnable), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EMFILE & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {uint16_t(sizeof(filter) / sizeof(filter[0])), filter};
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0) return false;
    createFreshTestRing();
    bool ok = false;
    {
      RetainedRestoreNeuron neuron = {};
      neuron.seed(String(scratch.root.c_str()));
      neuron.restore = true;
      Vector<String> bootstraps = {};
      bootstraps.push_back(retainedBootstrap(heldUUID, 1, true));
      bootstraps.push_back(retainedBootstrap(adoptedUUID, 2));
      neuron.receiveUpload(bootstraps);
      const bool published = runRingUntil([&] { return neuron.published(adoptedUUID); }, 2000);
      const bool settled = published && neuron.unpinnedHeld(heldUUID) && neuron.recoverySettled() &&
                           neuron.whiteholeSweepPending() == false;
      const bool kept = neuron.whiteholeWanted(1);
      // The next upload no longer carries the held member.
      Vector<String> later = {};
      later.push_back(retainedBootstrap(adoptedUUID, 2));
      neuron.receiveUpload(later);
      const bool released = neuron.whiteholeWanted(1) == false;
      ok = settled && kept && released;
      neuron.forgetContainers();
    }
    return ok;
  }, 10000);
  (void)outcome;
  suite.expect(ran, "a held member lets recovery settle and sweep, keeps its whiteholes, and a later upload releases them");
  reapSleeper(unpinnable);
  reapSleeper(pinnable);
}

// Whitehole maps retained from a previous Neuron are swept of keys nobody
// installed, but only once retained recovery has settled: before the state
// upload, while it sets up networking ahead of admitting its plans, and while
// a candidate may still be restored, its bindings must stay. The upload is
// delivered to a Neuron with no fragment, as after a restart, so the handler
// runs its real order.
static void testRetainedWhiteholesSweptOnceRecoverySettles(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "whitehole sweep scratch created") == false) return;
  pid_t child = ::fork();
  if (child == 0)
  {
    for (;;) ::pause();
  }
  if (suite.require(child > 0, "whitehole sweep candidate forked") == false) return;
  const uint128_t uuid = uint128_t(0x6205'0001u);
  suite.require(writeRetainedCgroup(scratch.root, uuid, child), "whitehole sweep candidate cgroup written");
  int status = 0;
  {
    RetainedRestoreNeuron neuron = {};
    neuron.seed(String(scratch.root.c_str()));
    neuron.restore = false;
    neuron.forgetFragment();
    suite.expect(neuron.recoverySettled() == false, "retained recovery is open before the state upload");
    Vector<String> bootstraps = {};
    bootstraps.push_back(retainedBootstrap(uuid, 1));
    neuron.receiveUpload(bootstraps);
    suite.expect(neuron.networkingRuns == 1 && neuron.settledAtNetworking == false,
                 "the upload's networking setup does not sweep retained whiteholes");
    suite.expect(neuron.recoverySettled() == false && neuron.whiteholeSweepPending(),
                 "retained whiteholes are not swept while a candidate may still be restored");
    prodigyTestKill(child, SIGKILL);
    const bool retired = runRingUntil([&] { return neuron.waitidQueuedFor(uuid); }, 5000);
    suite.expect(retired && neuron.recoverySettled() && neuron.whiteholeSweepPending() == false,
                 "retained whiteholes are swept once the last candidate is retired");
    neuron.forgetContainers();
  }
  (void)::waitpid(child, &status, 0);
  Ring::shutdownForExec();
}

// A machine that is new to its master gets an address and no state upload, so
// it knows at once who owns its storage. A process that nobody accounts for,
// and an upload with a member to restore, take that back.
static void testNewMachineKnowsItsStorageOwners(TestSuite& suite)
{
  createFreshTestRing();
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "storage owner scratch created") == false) return;
  pid_t child = ::fork();
  if (child == 0)
  {
    for (;;) ::pause();
  }
  if (suite.require(child > 0, "storage owner process forked") == false) return;
  const uint128_t uuid = uint128_t(0x6206'0001u);
  int status = 0;
  {
    RetainedRestoreNeuron neuron = {};
    neuron.seed(String(scratch.root.c_str()));
    neuron.restore = false;
    neuron.forgetFragment();
    suite.expect(neuron.storageOwnersKnown() == false, "a Neuron without a word from its master does not know its storage owners");
    neuron.receiveFragment();
    suite.expect(neuron.networkingRuns == 1 && neuron.storageOwnersKnown(), "a new machine knows its storage owners from its first address on");
    suite.expect(neuron.recoverySettled() == false && neuron.whiteholeSweepPending(), "a first address sweeps no retained whiteholes");
    suite.require(writeRetainedCgroup(scratch.root, uuid, child), "storage owner cgroup written");
    suite.expect(neuron.storageOwnersKnown() == false, "a process nobody accounts for may own storage");
    Vector<String> bootstraps = {};
    bootstraps.push_back(retainedBootstrap(uuid, 1));
    neuron.receiveUpload(bootstraps);
    suite.expect(neuron.inventoryComplete() && neuron.storageOwnersKnown() == false, "a member to restore holds the storage owners open");
    prodigyTestKill(child, SIGKILL);
    (void)runRingUntil([&] { return neuron.waitidQueuedFor(uuid); }, 5000);
    neuron.forgetContainers();
  }
  (void)::waitpid(child, &status, 0);
  Ring::shutdownForExec();
}

// Adoption pins the leaf's member with a pidfd it proves by a second read.
// A PID the leaf lists but that names no live member is never adopted.
static void testAdoptionPinsOnlyALiveMember(TestSuite& suite)
{
  ScopedScratch scratch;
  if (suite.require(scratch.root.empty() == false, "pin scratch created") == false) return;
  pid_t child = ::fork();
  if (child == 0)
  {
    for (;;) ::pause();
  }
  if (suite.require(child > 0, "pin member forked") == false) return;
  pid_t gone = ::fork();
  if (gone == 0) ::_exit(0);
  int status = 0;
  (void)::waitpid(gone, &status, 0);

  const std::string leafPath = scratch.root + "/leaf";
  std::filesystem::create_directories(leafPath);
  const int leaf = ::open(leafPath.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  pid_t pid = -1;
  bool pinned = false;

  std::ofstream(leafPath + "/cgroup.procs", std::ios::trunc) << child << "\n";
  const bool liveKnown = RetainedRestoreNeuron::pinLeafMember(leaf, pid, pinned);
  suite.expect(liveKnown && pid == child && pinned, "a live member is pinned and known");

  std::ofstream(leafPath + "/cgroup.procs", std::ios::trunc) << gone << "\n";
  pid = 1;
  pinned = true;
  const bool goneKnown = RetainedRestoreNeuron::pinLeafMember(leaf, pid, pinned);
  suite.expect(goneKnown == false && pid <= 0 && pinned == false,
               "a PID with no live member is never adopted and fails the read closed");

  // A member whose pidfd cannot be opened (here pidfd_open fails with
  // EMFILE) fails closed rather than handing back a bare PID.
  std::ofstream(leafPath + "/cgroup.procs", std::ios::trunc) << child << "\n";
  const bool exhaustedClosed = runBoundedChild([&] {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_pidfd_open, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EMFILE & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {uint16_t(sizeof(filter) / sizeof(filter[0])), filter};
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        ::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0) return false;
    pid_t probe = -1;
    bool probePinned = true;
    const bool probeKnown = RetainedRestoreNeuron::pinLeafMember(leaf, probe, probePinned);
    return probeKnown == false && probe <= 0 && probePinned == false;
  }, 5000);
  suite.expect(exhaustedClosed, "a member whose pidfd cannot be held fails closed without a bare PID");

  if (leaf >= 0) ::close(leaf);
  prodigyTestKill(child, SIGKILL);
  (void)::waitpid(child, &status, 0);
}

static int adoptSocketForAccept(int peers[2])
{
  if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, peers) != 0) return -1;
  return Ring::adoptProcessFDIntoFixedFileSlot(peers[0]);
}

// A Brain stream still within its handshake is not displaced by arrivals,
// every arrival is held (so a genuine Brain always gets a slot), at the bound
// the held stream with the least handshake progress yields, oldest first, and
// a held arrival that does not authenticate in time is closed.
static void testHandshakingBrainControlIsNotEvicted(TestSuite& suite)
{
  createFreshTestRing();
  RetainedRestoreNeuron neuron = {};
  neuron.authenticateBrainControl = true;
  NeuronBrainControlStream *current = neuron.seedHandshakingBrain();
  Vector<int> peers = {};
  bool adopted = true;
  for (uint32_t index = 0; index < RetainedRestoreNeuron::pendingBrainLimit(); ++index)
  {
    int pair[2] = {-1, -1};
    const int fslot = adoptSocketForAccept(pair);
    adopted = adopted && fslot >= 0;
    if (pair[1] >= 0) peers.push_back(pair[1]);
    if (fslot >= 0) neuron.acceptBrainControl(fslot);
  }
  suite.require(adopted, "accepted sockets installed in fixed slots");
  suite.expect(neuron.currentBrain() == current, "a Brain stream within its handshake is not displaced by an arrival");
  suite.expect(neuron.pendingBrainCount() == RetainedRestoreNeuron::pendingBrainLimit(), "arrivals are held until they authenticate");

  // The oldest held stream has proven its handshake; the others have not.
  // Bytes a peer sends prove nothing, so slots filled by any peers can never
  // refuse a later arrival.
  const bool bounded = neuron.pendingBrainCount() == RetainedRestoreNeuron::pendingBrainLimit();
  NeuronBrainControlStream *progressed = bounded ? neuron.pendingBrainAt(0) : nullptr;
  NeuronBrainControlStream *oldestIdle = bounded ? neuron.pendingBrainAt(1) : nullptr;
  if (progressed) progressed->tlsPeerVerified = true;
  for (uint32_t round = 0; round < 2; ++round)
  {
    uint64_t lastID = 0;
    for (uint32_t index = 0; index < neuron.pendingBrainCount(); ++index)
      lastID = std::max(lastID, neuron.pendingBrainAt(index)->pendingControlID);
    int pair[2] = {-1, -1};
    const int fslot = adoptSocketForAccept(pair);
    if (pair[1] >= 0) peers.push_back(pair[1]);
    if (fslot >= 0) neuron.acceptBrainControl(fslot);
    const uint32_t count = neuron.pendingBrainCount();
    bool oldestIdleHeld = false;
    for (uint32_t index = 0; index < count; ++index) oldestIdleHeld = oldestIdleHeld || neuron.pendingBrainAt(index) == oldestIdle;
    NeuronBrainControlStream *newest = count ? neuron.pendingBrainAt(count - 1) : nullptr;
    suite.expect(count == RetainedRestoreNeuron::pendingBrainLimit() && newest != nullptr && newest->pendingControlID > lastID &&
                     neuron.pendingBrainAt(0) == progressed && oldestIdleHeld == false,
                 round == 0 ? "an arrival at the bound is held and displaces the oldest least-progressed stream"
                            : "a further arrival is held too, never refused");
    oldestIdle = count > 1 ? neuron.pendingBrainAt(1) : nullptr;
  }
  if (progressed) progressed->tlsPeerVerified = false;

  if (neuron.pendingBrainCount() > 1)
  {
    NeuronBrainControlStream *expiring = neuron.pendingBrainAt(1);
    neuron.expirePending(expiring->pendingControlID);
    bool stillHeld = false;
    for (uint32_t index = 0; index < neuron.pendingBrainCount(); ++index)
      stillHeld = stillHeld || neuron.pendingBrainAt(index) == expiring;
    suite.expect(stillHeld == false, "a held stream past its handshake deadline is closed");
  }
  for (int peer : peers) ::close(peer);
}

// Held control streams are keyed by source address: a newer stream from an
// address replaces the older one, so one host cannot fill the slots. A stream
// from an address a Brain has authenticated from is never displaced by one
// from an unknown address; an unknown arrival is refused instead.
static void testKnownBrainSourcesKeepTheirSlots(TestSuite& suite)
{
  createFreshTestRing();
  Vector<int> peers = {};
  auto accept = [&](RetainedRestoreNeuron& neuron, uint8_t source) {
    int pair[2] = {-1, -1};
    const int fslot = adoptSocketForAccept(pair);
    if (pair[1] >= 0) peers.push_back(pair[1]);
    if (fslot >= 0) neuron.acceptBrainControlFrom(fslot, source);
    return fslot >= 0;
  };
  auto held = [](RetainedRestoreNeuron& neuron, uint8_t source) {
    uint32_t count = 0;
    for (uint32_t index = 0; index < neuron.pendingBrainCount(); ++index)
      if (RetainedRestoreNeuron::sourceOf(neuron.pendingBrainAt(index)) == source) count += 1;
    return count;
  };
  const uint32_t limit = RetainedRestoreNeuron::pendingBrainLimit();
  {
    RetainedRestoreNeuron neuron = {};
    neuron.authenticateBrainControl = true;
    (void)neuron.seedAuthenticatedBrain();
    bool adopted = true;
    for (uint32_t index = 0; index < limit + 2; ++index) adopted = accept(neuron, 0x20) && adopted;
    suite.require(adopted, "same-source sockets installed");
    suite.expect(neuron.pendingBrainCount() == 1 && held(neuron, 0x20) == 1,
                 "a newer stream from one address replaces the older one");
  }
  {
    RetainedRestoreNeuron neuron = {};
    neuron.authenticateBrainControl = true;
    (void)neuron.seedAuthenticatedBrain();
    neuron.learnBrainSource(0x01);
    bool adopted = accept(neuron, 0x01);
    for (uint8_t source = 0x40; source < 0x40 + limit + 3; ++source) adopted = accept(neuron, source) && adopted;
    suite.require(adopted, "mixed-source sockets installed");
    suite.expect(neuron.pendingBrainCount() == limit && held(neuron, 0x01) == 1,
                 "unknown arrivals never displace a stream from a known Brain address");
    suite.expect(held(neuron, uint8_t(0x40 + limit + 2)) == 1,
                 "unknown arrivals displace the oldest unknown stream");
  }
  {
    RetainedRestoreNeuron neuron = {};
    neuron.authenticateBrainControl = true;
    (void)neuron.seedAuthenticatedBrain();
    bool adopted = true;
    for (uint8_t source = 1; source <= limit; ++source)
    {
      neuron.learnBrainSource(source);
      adopted = accept(neuron, source) && adopted;
    }
    adopted = accept(neuron, 0x7f) && adopted;
    suite.require(adopted, "known-source sockets installed");
    bool allKnown = neuron.pendingBrainCount() == limit;
    for (uint8_t source = 1; source <= limit; ++source) allKnown = allKnown && held(neuron, source) == 1;
    suite.expect(allKnown && held(neuron, 0x7f) == 0, "an unknown arrival is refused when every held stream is from a known Brain");
    neuron.learnBrainSource(0x30);
    adopted = accept(neuron, 0x30);
    suite.expect(adopted && held(neuron, 0x30) == 1 && held(neuron, 1) == 0 && neuron.pendingBrainCount() == limit,
                 "a known arrival displaces the oldest known stream");
  }
  for (int peer : peers) ::close(peer);
}

// Exactly one Brain accept is armed at a time: every armed accept writes
// the one peer-address buffer, so a second (a live stream's close arming
// another) would hand one accept's address to the other.
static void testOneBrainAcceptArmed(TestSuite& suite)
{
  createFreshTestRing();
  RetainedRestoreNeuron neuron = {};
  neuron.fakeFixedListener(true);
  neuron.armBrainAccept();
  neuron.armBrainAccept(); // a live control stream closes meanwhile
  suite.expect(neuron.acceptSubmissions == 1, "a second accept is not armed while one is");
  neuron.completeBrainAcceptWithError();
  suite.expect(neuron.acceptSubmissions == 2, "a completed accept is replaced by exactly one");
  neuron.fakeFixedListener(false);
}

// A grant created on one device and grown in place keeps that one device.
// Its later restart, adoption or replacement must plan the devices it has,
// not a fresh device count derived from its grown size.
static void testGrownStorageKeepsItsDeviceLayout(TestSuite& suite)
{
  char first[] = "/dev/shm/prodigy-storage-a-XXXXXX";
  char second[] = "/dev/shm/prodigy-storage-b-XXXXXX";
  if (suite.require(::mkdtemp(first) != nullptr && ::mkdtemp(second) != nullptr, "storage mount scratch created") == false) return;
  std::string mounts = std::string(first) + ":" + second;
  // Configured storage mounts are read only through a live Neuron.
  RetainedRestoreNeuron neuron = {};
  NeuronBase *previousNeuron = std::exchange(thisNeuron, &neuron);
  ::setenv("PRODIGY_DEV_MODE", "1", 1);
  ::setenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS", mounts.c_str(), 1);
  const String name = "6711"_ctv;
  constexpr uint32_t grownStorageMB = 3 * prodigyContainerStorageLoopMinimumDeviceMB;
  Vector<ProdigyContainerStorageDevicePlan> fresh;
  suite.require(ContainerManager::collectEligibleStorageDevicePlans(name, grownStorageMB, fresh) && fresh.size() == 2,
                "a fresh grant of this size is planned on two devices");
  // The existing grant was created on the first device only.
  String backing;
  prodigyContainerStorageBackingFilePathForMount(String(first), name, backing);
  std::filesystem::create_directories(std::filesystem::path(backing.c_str()).parent_path());
  std::ofstream(backing.c_str()) << "";
  Vector<ProdigyContainerStorageDevicePlan> existing;
  const bool planned = ContainerManager::collectEligibleStorageDevicePlans(name, grownStorageMB, existing);
  suite.expect(planned && existing.size() == 1 && existing[0].backingFilePath.equals(backing) &&
                   existing[0].sizeMB == prodigyContainerStorageBackingMB(grownStorageMB),
               "an existing grant is planned on exactly the devices it has");
  ::unsetenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS");
  ::unsetenv("PRODIGY_DEV_MODE");
  thisNeuron = previousNeuron;
  std::error_code error = {};
  std::filesystem::remove_all(first, error);
  std::filesystem::remove_all(second, error);
}

// A start suspends between cloning its process and publishing its container.
// Another spin on the machine must not find that process unaccounted for: the
// Neuron would close the Brain stream and lose the suspended launch.
static void testSpinDuringAnotherStartKeepsTheBrainStream(TestSuite& suite)
{
  createFreshTestRing();
  char scratch[] = "/dev/shm/prodigy-starting-process-XXXXXX";
  if (suite.require(::mkdtemp(scratch) != nullptr, "starting process scratch created") == false) return;
  constexpr uint128_t uuid = 7301;
  const auto leaf = std::filesystem::path(scratch) / "7301.slice" / "leaf";
  std::filesystem::create_directories(leaf);
  std::ofstream(leaf.parent_path() / "cgroup.events") << "populated 1\nfrozen 0\n";
  std::ofstream(leaf / "cgroup.procs") << ::getpid() << "\n";
  RetainedRestoreNeuron neuron = {};
  neuron.seed(String(scratch));
  neuron.holdSpins = true;
  ContainerPlan plan = {};
  plan.uuid = uuid;
  const uint64_t admission = neuron.beginPendingContainerLaunch(plan);
  // Written so that this case also runs on a Neuron without the record.
  auto note = [](auto& target, pid_t pid, uint128_t owner, const String& name) {
    if constexpr (requires { target.noteStartingContainerProcess(pid, owner, name); })
      target.noteStartingContainerProcess(pid, owner, name);
  };
  auto forget = [](auto& target, pid_t pid) {
    if constexpr (requires { target.forgetStartingContainerProcess(pid); }) target.forgetStartingContainerProcess(pid);
  };
  suite.expect(admission != 0 && !neuron.inventoryComplete(), "a pending launch alone does not vouch for a process");
  note(neuron, ::getpid(), uuid, "7302"_ctv);
  suite.expect(!neuron.inventoryComplete(), "a starting process vouches only for its own cgroup");
  note(neuron, ::getpid(), uuid, "7301"_ctv);
  neuron.receiveSpin(7303);
  suite.expect(neuron.spinsHeld == 1 && !Ring::socketIsClosing(neuron.currentBrain()),
               "a spin during another container's start is launched and keeps the Brain stream");
  neuron.finishPendingContainerLaunch(uuid, admission);
  suite.expect(!neuron.inventoryComplete(), "a starting process no launch owns is not accounted for");
  neuron.abandonStartingContainerProcess(::getpid());
  neuron.forgetStartingContainerProcess(::getpid());
  suite.expect(neuron.inventoryComplete(), "a failed start's dying child is accounted for until it is reaped");
  neuron.reapedStartingContainerProcess(::getpid());
  suite.expect(!neuron.inventoryComplete(), "a reaped child accounts for nothing");
  note(neuron, ::getpid(), uuid, "7301"_ctv);
  suite.require(neuron.beginPendingContainerLaunch(plan) != 0, "the launch is admitted again");
  forget(neuron, ::getpid());
  neuron.receiveSpin(7304);
  suite.expect(neuron.spinsHeld == 1 && Ring::socketIsClosing(neuron.currentBrain()),
               "a spin beside a process no start or container owns still closes the Brain stream");
  std::error_code error = {};
  std::filesystem::remove_all(scratch, error);
}

// The machine gets another DHCP lease, loses its lease for a while, and starts
// before its first one.
static void testNeuronFollowsItsPrivateAddress(TestSuite& suite)
{
  class LeaseNeuron final : public Neuron {
  public:
    Vector<uint32_t> held;
    bool elsewhere = false;
    uint32_t gateway = 0;

    bool readInterfacePrivate4(bool& present, Vector<uint32_t>& addresses) override
    {
      addresses = held;
      present = elsewhere || std::find(held.begin(), held.end(), private4.v4) != held.end();
      return true;
    }
    uint32_t readPrivate4Gateway(uint32_t) override { return gateway; }
    void checkGateway(void)
    {
      eth.ifidx = INT_MAX; // no such interface, so nothing is sent
      ensureGatewayMACRefresh();
      gatewayMACRefresh->dispatchTimeout(&gatewayMACRefresh->tick);
    }
    void stopCheckingGateway(void) { std::exchange(gatewayMACRefresh, nullptr)->stop(); }
  };
  const uint32_t first = htonl(0xc0a80014), second = htonl(0xc0a80114), firstGateway = htonl(0xc0a80001), secondGateway = htonl(0xc0a80101);
  createFreshTestRing();
  LeaseNeuron neuron;
  const auto becomes = [&](std::initializer_list<uint32_t> held, uint32_t gateway, uint32_t address, uint32_t expectedGateway) {
    neuron.held.clear();
    for (uint32_t value : held) neuron.held.push_back(value);
    neuron.gateway = gateway;
    neuron.checkGateway();
    return neuron.private4.v4 == address && neuron.gateway4.v4 == expectedGateway;
  };
  suite.expect(becomes({}, 0, 0, 0) && becomes({first}, firstGateway, first, firstGateway), "neuron_adopts_an_address_that_arrives_after_boot");
  suite.expect(becomes({first, second}, firstGateway, first, firstGateway), "neuron_keeps_an_address_that_its_machine_holds");
  suite.expect(becomes({}, 0, first, firstGateway), "neuron_keeps_its_address_while_it_has_no_lease");
  suite.expect(becomes({second}, 0, second, firstGateway) && becomes({second}, secondGateway, second, secondGateway),
               "neuron_follows_a_new_address_and_gateway");
  neuron.elsewhere = true;
  suite.expect(becomes({first}, secondGateway, second, secondGateway), "neuron_keeps_an_address_on_another_interface");
  neuron.stopCheckingGateway();
}

// The master learns a new address from the inventory that this Neuron sends.
static void testNeuronReportsItsInterfaceAddresses(TestSuite& suite)
{
  class RehousedNeuron final : public Neuron {
  public:
    using Neuron::completeDeferredHardwareInventoryIfReady;
    using Neuron::hardwareProfile;
    Vector<ProdigyInterfaceAddress> held;
    bool readable = true;

    bool collectInterfaceAddresses(Vector<ProdigyInterfaceAddress>& addresses) override
    {
      addresses = held;
      return readable;
    }
    bool readInterfacePrivate4(bool&, Vector<uint32_t>&) override { return false; }
    void hold(std::initializer_list<const char *> addresses)
    {
      held.clear();
      for (const char *text : addresses)
      {
        ProdigyInterfaceAddress entry = {};
        entry.interface.assign("eth0"_ctv);
        entry.index = 2;
        entry.address = IPAddress(text, std::strchr(text, ':') != nullptr);
        entry.prefix = entry.address.is6 ? 64 : 24;
        held.push_back(entry);
      }
    }
    // The addresses in the profile that a Brain would get now.
    std::string reported(void)
    {
      serializedHardwareProfile.clear();
      refreshInventoryAddresses();
      return published();
    }
    std::string published(void)
    {
      MachineHardwareProfile profile = {};
      if (serializedHardwareProfile.size() == 0 || BitseryEngine::deserializeSafe(serializedHardwareProfile, profile) == false) return "nothing";
      std::string text;
      for (const MachineNicSubnetHardwareProfile& entry : profile.network.nics[0].subnets)
      {
        String address = {};
        (void)ClusterMachine::renderIPAddressLiteral(entry.address, address);
        text += std::string(address.c_str()) + " ";
      }
      return text;
    }
  };
  // The worker that reads the routes can outlive this function.
  static RehousedNeuron *kept = new RehousedNeuron;
  RehousedNeuron& neuron = *kept;
  neuron.hold({"192.168.0.20", "fe80::20"});
  suite.expect(neuron.reported() == "nothing", "neuron_without_an_inventory_reports_no_addresses");
  neuron.hardwareProfile.inventoryComplete = true;
  MachineNicHardwareProfile nic = {};
  nic.name.assign("eth0"_ctv);
  nic.mac.assign("02:00:00:00:00:20"_ctv);
  neuron.hardwareProfile.network.nics.push_back(nic);
  suite.expect(neuron.reported() == "192.168.0.20 fe80::20 " && neuron.reported() == "nothing", "neuron_reports_its_addresses_once");
  neuron.hold({"192.168.0.77", "fe80::20"});
  suite.expect(neuron.reported() == "fe80::20 192.168.0.77 ", "neuron_reports_a_new_lease");
  neuron.hold({"192.168.0.77", "fe80::20", "2001:db8::7"});
  suite.expect(neuron.reported() == "nothing", "neuron_does_not_report_an_added_public_address");
  neuron.hold({});
  suite.expect(neuron.reported() == "nothing", "neuron_without_a_lease_keeps_its_last_addresses");
  neuron.hold({"192.168.0.78", "fe80::20"});
  neuron.readable = false;
  suite.expect(neuron.reported() == "nothing", "neuron_that_cannot_read_its_interfaces_reports_nothing");

  // Addresses in a new IPv6 prefix come together with the routes to it.
  neuron.readable = true;
  (void)neuron.reported();
  MachineToolCapture routes = {};
  routes.tool.assign("ip"_ctv);
  routes.phase.assign("route-show-ipv6"_ctv);
  routes.output.assign("earlier"_ctv);
  routes.succeeded = true;
  neuron.hardwareProfile.network.captures.push_back(routes);
  const MachineHardwareProfile earlier = neuron.hardwareProfile;
  neuron.hold({"192.168.0.78", "fe80::20", "fd00::20"});
  suite.expect(neuron.reported() == "nothing" && neuron.hardwareProfile == earlier, "neuron_shows_no_reader_new_addresses_with_earlier_routes");
  neuron.hold({"192.168.0.79", "fe80::20", "fd00::20"});
  suite.expect(neuron.reported() == "nothing" && neuron.hardwareProfile == earlier, "neuron_waits_for_the_routes");
  for (uint32_t waited = 0; waited < 30'000 && neuron.completeDeferredHardwareInventoryIfReady() == false; ++waited) usleep(1000);
  const Vector<MachineToolCapture>& captures = neuron.hardwareProfile.network.captures;
  suite.expect(neuron.published() == "fe80::20 192.168.0.78 fd00::20 " &&
                   std::none_of(captures.begin(), captures.end(), [](const MachineToolCapture& capture) { return capture.output.equal("earlier"_ctv); }),
               "neuron_reports_a_new_prefix_with_its_routes");
  suite.expect(neuron.reported() == "fe80::20 fd00::20 192.168.0.79 ", "neuron_reports_what_changed_meanwhile");
}

int main()
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  TestSuite suite = {};
  testContainerLogFifoDoesNotBlock(suite);
  testStateUploadAdoptsEveryRetainedContainer(suite);
  testAdoptedIsolatedCoresAreBooked(suite);
  testMemberIsAdoptedOnTheCoresItHolds(suite);
  testAdoptedStartingMemberKeepsItsHealthDeadline(suite);
  testAdoptedContainerHoldsItsImage(suite);
  testLaunchOwnsItsImageFromTheDownload(suite);
  testInPlaceUpdateReplacesARefusedStoredImage(suite);
  testUnreferencedImagesAreSweptOnceRecoverySettles(suite);
  testFailedBGPProviderRefreshIsRetried(suite);
  testFailedRetainedNetworkRestoreIsWatched(suite);
  testFailedCreateReapsPopulatedCgroupTree(suite);
  testCgroupTreeRemovalSparesReplacementTree(suite);
  testZeroStorageResizeReachesCPUAndMemory(suite);
  testResizeEndsWithItsDestroyedContainer(suite);
  testStoppingContainerIngressStaysWithdrawn(suite);
  testSpinDuringAnotherStartKeepsTheBrainStream(suite);
  testGrownStorageKeepsItsDeviceLayout(suite);
  testStartupPairingQueueHoldsEveryHeldPairing(suite);
  testHardwareFailureReportCarriesPayload(suite);
  testOneSilentStorageMount(suite);
  testFailedContainerStorageIsReported(suite);
  testVolumeReadOnlyFromTheFirstCheckHasFailed(suite);
  testOversizedContainerFrameIsRefused(suite);
  testUnauthenticatedAcceptKeepsBrainStream(suite);
  testRuntimeBPFJournalRecordsItsBoot(suite);
  testEmptyBundleUpdateIsRefused(suite);
  testFailureArtifactCopyRefusesDirectoryLink(suite);
  testStalledImageReceiverHonoursTimeBound(suite);
  testImageRelayReportsItsOwnErrno(suite);
  testStorageCommandBoundIgnoresTheWallClock(suite);
  testAdoptedStorageProofAwaitsInventory(suite);
  testAdoptionRereadsLeafMembership(suite);
  testUnrestoredCandidateOutcomeByFailureScope(suite);
  testIsolatedContainerFailuresDoNotEnd(suite);
  testInterleavedRestoreFailures(suite);
  testResizeDuringRestoreIsApplied(suite);
  testInPlaceHeldMemberWhiteholes(suite);
  testOverlayValueSyncDeletesOnlyItsOwnEntries(suite);
  testAdoptionPinsOnlyALiveMember(suite);
  testUnpinnableMemberIsHeldAlone(suite);
  testPinPathExhaustionHoldsTheMember(suite);
  testHeldMembersKeepTheirWhiteholes(suite);
  testHandshakingBrainControlIsNotEvicted(suite);
  testKnownBrainSourcesKeepTheirSlots(suite);
  testOneBrainAcceptArmed(suite);
  testNeuronFollowsItsPrivateAddress(suite);
  testNeuronReportsItsInterfaceAddresses(suite);
  testRetainedWhiteholesSweptOnceRecoverySettles(suite);
  testNewMachineKnowsItsStorageOwners(suite);
  dprintf(STDOUT_FILENO, "passed=%d failed=%d\n", suite.passed, suite.failed);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
