#include <atomic>
#include <prodigy/dev/tests/test_signal.h>
#include <cerrno>
#include <csignal>
#include <poll.h>
#include <thread>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <prodigy/iaas/vultr/vultr.http.h>
#include <prodigy/mothership/mothership.gcp.host.operations.h>
#include <prodigy/mothership/mothership.ring.runtime.h>

class TestSuite
{
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    std::printf("%s: %s\n", condition ? "PASS" : "FAIL", name);
    failed += condition ? 0 : 1;
  }
};

class ScriptedJob final : public MothershipHostRuntimeJobBase
{
public:

  enum class Mode : uint8_t
  {
    inlineSuccess,
    deferredSuccess,
    error
  };

  Mode mode;
  CoroutineStack *invocationStack = nullptr;
  bool succeeded = false;
  int *destructions = nullptr;

  ScriptedJob(Mode requestedMode, int *requestedDestructions = nullptr)
      : mode(requestedMode),
        destructions(requestedDestructions)
  {}

  ~ScriptedJob()
  {
    if (destructions)
    {
      ++*destructions;
    }
  }

private:

  void invoke(ProdigyProviderServices, CoroutineStack *coro) override
  {
    invocationStack = coro;
    if (mode == Mode::deferredSuccess)
    {
      co_await coro->suspend();
    }
    succeeded = mode != Mode::error;
  }
};

class DeferredRingWake final : public TimeoutDispatcher
{
public:

  TimeoutPacket timeout;
  CoroutineStack *stack = nullptr;
  std::thread::id callbackThread;
  bool fired = false;

  void begin(CoroutineStack *requestedStack)
  {
    stack = requestedStack;
    timeout.setTimeoutUs(1000);
    timeout.dispatcher = this;
    Ring::queueTimeout(&timeout);
    co_await stack->suspend();
  }

  void dispatchTimeout(TimeoutPacket *packet) override
  {
    if (packet != &timeout)
    {
      std::abort();
    }
    fired = true;
    callbackThread = std::this_thread::get_id();
    stack->co_consume();
  }
};

static int ringSupport(void)
{
  struct io_uring probe = {};
  int result = io_uring_queue_init(2, &probe, 0);
  if (result == 0)
  {
    io_uring_queue_exit(&probe);
    return 1;
  }
  return (result == -ENOSYS || result == -EPERM || result == -EACCES) ? 0 : -1;
}

static bool waitForChild(pid_t child)
{
  int pidfd = int(syscall(SYS_pidfd_open, child, 0));
  if (pidfd < 0)
  {
    prodigyTestKill(child, SIGKILL);
    (void)waitpid(child, nullptr, 0);
    return false;
  }

  struct pollfd readiness = {.fd = pidfd, .events = POLLIN};
  int ready = 0;
  do
  {
    ready = poll(&readiness, 1, 5000);
  } while (ready < 0 && errno == EINTR);
  close(pidfd);
  if (ready <= 0)
  {
    prodigyTestKill(child, SIGKILL);
  }
  int status = 0;
  (void)waitpid(child, &status, 0);
  return ready > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool runActualRuntimeScenario(void)
{
  pid_t child = fork();
  if (child == 0)
  {
    const std::thread::id mainThread = std::this_thread::get_id();
    bool inlineRan = false;
    bool inlineOnWorker = false;
    bool servicesInjected = false;
    bool vultrTransportAvailable = false;
    DeferredRingWake deferred = {};
    DeferredRingWake adapterFirst = {};
    DeferredRingWake adapterSecond = {};
    bool adapterFinishedFirst = false;
    bool adapterFinishedSecond = false;
    {
      MothershipHostRingRuntime runtime;
      inlineRan = runtime.run([&](ProdigyProviderServices services, CoroutineStack *) -> void {
        servicesInjected = bool(services.http);
        inlineOnWorker = std::this_thread::get_id() != mainThread;
      });
      const String credential = "unit-test-vultr-credential"_ctv;
      bool vultrRan = runtime.run([&](ProdigyProviderServices services, CoroutineStack *coro) -> void {
        VultrHttpTransport transport(services.http, services.delay,
                                     MultiCurlClient::Clock::now() + std::chrono::seconds(1), credential);
        vultrTransportAvailable = coro != nullptr && transport.available();
      });
      ProdigyRuntimeEnvironmentConfig vultrEnvironment = {};
      vultrEnvironment.kind = ProdigyEnvironmentKind::vultr;
      vultrEnvironment.providerCredentialMaterial.assign(credential);
      String adapterFailure = {};
      bool adapterRan = mothershipRunProviderHostJob(
          runtime,
          vultrEnvironment,
          MultiCurlClient::Clock::now() + std::chrono::seconds(1),
          "deferred adapter sequence",
          adapterFailure,
          [&](CoroutineStack *coro, BrainIaaS&, bool& completed, String&) -> void {
            if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
                  adapterFirst.begin(coro);
                }))
            {
              co_await coro->suspendAtIndex(suspendIndex);
            }
            adapterFinishedFirst = adapterFirst.fired;
            if (uint32_t suspendIndex = coro->nextSuspendIndex(); coro->didSuspend([&](void) -> void {
                  adapterSecond.begin(coro);
                }))
            {
              co_await coro->suspendAtIndex(suspendIndex);
            }
            adapterFinishedSecond = adapterSecond.fired;
            completed = adapterFinishedFirst && adapterFinishedSecond;
          });
      bool deferredRan = runtime.run([&](ProdigyProviderServices services, CoroutineStack *coro) -> void {
        servicesInjected = servicesInjected && bool(services.http);
        deferred.begin(coro);
      });
      if (inlineRan == false || vultrRan == false || adapterRan == false || deferredRan == false)
      {
        _exit(3);
      }
    }
    _exit(inlineOnWorker && servicesInjected && vultrTransportAvailable &&
                  adapterFinishedFirst && adapterFinishedSecond && deferred.fired &&
                  deferred.callbackThread != mainThread
              ? 0
              : 4);
  }
  if (child < 0)
  {
    return false;
  }
  return waitForChild(child);
}

// Complete scripted requests inline and fail any extra request without the network.
class RecordingHostRuntime final
{
public:

  Vector<String> urls;
  Vector<String> replies;
  uint64_t nextTicket = 0;

  static MultiCurlClient::Ticket submit(void *context, MultiCurlClient::Request&& request, MultiCurlClient::Callback callback)
  {
    RecordingHostRuntime *runtime = static_cast<RecordingHostRuntime *>(context);
    runtime->urls.push_back(request.url);
    MultiCurlClient::Ticket ticket = {};
    ticket.identifier = ++runtime->nextTicket;
    ticket.generation = 1;
    MultiCurlClient::Result result = {};
    if (ticket.identifier <= runtime->replies.size())
    {
      result.status = MultiCurlClient::Status::success;
      result.statusCode = 200;
      result.body = runtime->replies[ticket.identifier - 1];
    }
    else result.status = MultiCurlClient::Status::transportFailure;
    callback.function(callback.context, ticket, std::move(result));
    return ticket;
  }

  static bool cancel(void *, MultiCurlClient::Ticket)
  {
    return false;
  }

  template <typename Function>
  bool run(Function&& function)
  {
    ProdigyProviderServices services = {};
    services.http = {this, submit, cancel};
    CoroutineStack coro;
    function(services, &coro);
    // Every request completes inline, so nothing may stay suspended.
    return coro.hasSuspendedCoroutines() == false;
  }
};

static ProdigyRuntimeEnvironmentConfig awsUnitEnvironment(void)
{
  ProdigyRuntimeEnvironmentConfig environment = {};
  environment.kind = ProdigyEnvironmentKind::aws;
  environment.providerScope.assign("123456789012/us-east-1"_ctv);
  environment.providerCredentialMaterial.assign(R"({"accessKeyId":"AKIDUNITTEST","secretAccessKey":"unit-test-secret"})"_ctv);
  return environment;
}

// Cluster removal's exact destroy and tag sweep give every provider the
// host Ring's services.  An AWS provider built without them cannot send a
// request, so its destroy failed before reaching AWS.
static void testProviderJobsCarryHostServices(TestSuite& suite)
{
  const MothershipProviderCredential credential = {};
  {
    RecordingHostRuntime runtime;
    Vector<String> cloudIDs;
    cloudIDs.push_back("i-0123456789abcdef0"_ctv);
    String failure = {};
    suite.expect(!mothershipRunProviderMachineDestroyJob(
                     runtime, credential, awsUnitEnvironment(), 0, cloudIDs, failure,
                     MultiCurlClient::Clock::now() + std::chrono::seconds(5)) &&
                     runtime.urls.empty() && !failure.empty(),
                 "cluster_exact_destroy_rejects_missing_identity_before_api");
    const bool destroyed = mothershipRunProviderMachineDestroyJob(
        runtime, credential, awsUnitEnvironment(), 0x1234, cloudIDs, failure,
        MultiCurlClient::Clock::now() + std::chrono::seconds(5));
    std::printf("AWS exact destroy requests=%u destroyed=%d failure=%s\n",
                unsigned(runtime.urls.size()), int(destroyed), failure.c_str());
    suite.expect(runtime.urls.empty() == false && destroyed == false,
                 "aws_exact_destroy_reaches_the_provider_api_through_host_services");
  }
  {
    RecordingHostRuntime runtime;
    uint32_t destroyed = 7;
    String failure = {};
    const bool swept = mothershipRunProviderClusterSweepJob(
        runtime, credential, awsUnitEnvironment(), "0x1234"_ctv, destroyed, failure,
        MultiCurlClient::Clock::now() + std::chrono::seconds(5));
    std::printf("AWS sweep requests=%u swept=%d failure=%s\n",
                unsigned(runtime.urls.size()), int(swept), failure.c_str());
    suite.expect(runtime.urls.empty() == false && swept == false && destroyed == 0,
                 "aws_cluster_sweep_reaches_the_provider_api_through_host_services");
  }
  {
    RecordingHostRuntime runtime;
    String failure = {};
    const bool destroyed = mothershipRunProviderMachineDestroyJob(
        runtime, credential, awsUnitEnvironment(), 0x1234, Vector<String>(), failure,
        MultiCurlClient::Clock::now() + std::chrono::seconds(5));
    suite.expect(destroyed && runtime.urls.empty() && failure.empty(),
                 "exact_destroy_of_no_machines_sends_nothing");
  }
}

// Only protected machines are listed. A lost exclusion would trigger an
// extra request for ownership, deletion, verification or VPC cleanup.
static void testClusterSweepExclusions(TestSuite& suite)
{
  auto check = [&](const ProdigyRuntimeEnvironmentConfig& environment, const Vector<String>& skipCloudIDs,
                   const Vector<String>& replies, const char *name) {
    RecordingHostRuntime runtime;
    runtime.replies = replies;
    MothershipProviderCredential credential = {};
    if (environment.kind == ProdigyEnvironmentKind::gcp)
    {
      credential.provider = MothershipClusterProvider::gcp;
      credential.material = "unit-test-token"_ctv;
    }
    uint32_t destroyed = 7;
    String failure = {};
    const bool swept = mothershipRunProviderClusterSweepJob(
        runtime, credential, environment, "0x1234"_ctv, destroyed, failure,
        MultiCurlClient::Clock::now() + std::chrono::seconds(5), skipCloudIDs);
    if (!swept) std::fprintf(stderr, "%s requests=%u failure=%s\n", name, unsigned(runtime.urls.size()), failure.c_str());
    suite.expect(swept && failure.empty() && destroyed == 0 && runtime.urls.size() == replies.size(), name);
  };
  check(awsUnitEnvironment(), {"i-kept"_ctv},
        {"<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-kept</instanceId>"
         "<instanceState><name>running</name></instanceState><tagSet><item><key>app</key><value>prodigy</value></item>"
         "<item><key>prodigy_cluster_uuid</key><value>0x1234</value></item></tagSet></item></instancesSet>"
         "</item></reservationSet></DescribeInstancesResponse>"_ctv},
        "aws_host_sweep_skips_instance_id");

  ProdigyRuntimeEnvironmentConfig azure = {};
  azure.kind = ProdigyEnvironmentKind::azure;
  azure.providerScope = "subscriptions/sub/resourceGroups/rg/locations/eastus"_ctv;
  azure.providerCredentialMaterial = "unit-test-token"_ctv;
  check(azure, {"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-kept"_ctv},
        {R"({"value":[{"id":"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-kept","tags":{"app":"prodigy","prodigy_cluster_uuid":"0x1234"}}]})"_ctv},
        "azure_host_sweep_skips_arm_id");

  ProdigyRuntimeEnvironmentConfig gcp = {};
  gcp.kind = ProdigyEnvironmentKind::gcp;
  gcp.providerScope = "projects/test-project/zones/us-central1-a"_ctv;
  check(gcp, {"1000"_ctv, "machine-1"_ctv},
        {R"({"items":[{"id":"1000","name":"machine-0","labels":{"app":"prodigy","prodigy_cluster_uuid":"0x1234"}},{"id":"1001","name":"machine-1","labels":{"app":"prodigy","prodigy_cluster_uuid":"0x1234"}}]})"_ctv},
        "gcp_host_sweep_skips_numeric_id_and_name");

  ProdigyRuntimeEnvironmentConfig vultr = {};
  vultr.kind = ProdigyEnvironmentKind::vultr;
  vultr.providerScope = "ewr"_ctv;
  vultr.providerCredentialMaterial = "unit-test-token"_ctv;
  check(vultr, {"vm-kept"_ctv},
        {R"({"instances":[{"id":"vm-kept","tags":["prodigy","prodigy-cluster-0x1234"]}],"meta":{"links":{"next":""}}})"_ctv,
         R"({"bare_metals":[],"meta":{"links":{"next":""}}})"_ctv},
        "vultr_host_sweep_skips_vm_and_leaves_vpc");
}

// Adopted machines may already carry the cluster tag when a create fails, so
// the seed's rollback must then delete the exact seed and never list the tag.
static void testCreatedSeedDestroySweepsOnlyWhenAllowed(TestSuite& suite)
{
  ProdigyRuntimeEnvironmentConfig azure = {};
  azure.kind = ProdigyEnvironmentKind::azure;
  azure.providerScope = "subscriptions/sub/resourceGroups/rg/locations/eastus"_ctv;
  azure.providerCredentialMaterial = "unit-test-token"_ctv;
  for (bool sweep : {false, true})
  {
    RecordingHostRuntime runtime;
    String failure = {};
    const bool destroyed = mothershipRunCreatedSeedDestroyJob(
        runtime, MothershipProviderCredential {}, azure, 0x1234,
        "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-seed"_ctv, sweep, failure,
        MultiCurlClient::Clock::now() + std::chrono::minutes(10));
    uint32_t listings = 0, exact = 0;
    for (String& url : runtime.urls)
    {
      if (std::strstr(url.c_str(), "/virtualMachines?")) listings += 1;
      if (std::strstr(url.c_str(), "/virtualMachines/vm-seed?")) exact += 1;
    }
    suite.expect(!destroyed && !failure.empty() && exact > 0 && (listings > 0) == sweep,
                 sweep ? "created_seed_destroy_sweeps_an_all_created_cluster"
                       : "created_seed_destroy_never_sweeps_a_cluster_with_adopted_machines");
  }
}

int main(void)
{
  TestSuite suite = {};
  testCreatedSeedDestroySweepsOnlyWhenAllowed(suite);
  testProviderJobsCarryHostServices(suite);
  testClusterSweepExclusions(suite);

  {
    ScriptedJob job(ScriptedJob::Mode::inlineSuccess);
    job.start({});
    suite.expect(job.completed() && job.succeeded,
                 "inline_job_completes_without_suspension");
  }

  {
    ScriptedJob job(ScriptedJob::Mode::deferredSuccess);
    job.start({});
    suite.expect(job.completed() == false && job.invocationStack != nullptr &&
                     job.invocationStack->hasSuspendedCoroutines(),
                 "deferred_job_keeps_stable_stack_until_resume");
    job.invocationStack->co_consume();
    suite.expect(job.completed() && job.succeeded &&
                     job.invocationStack->hasSuspendedCoroutines() == false,
                 "deferred_job_completes_after_resume");
  }

  {
    ScriptedJob job(ScriptedJob::Mode::error);
    job.start({});
    suite.expect(job.completed() && job.succeeded == false,
                 "error_job_retires_normally");
  }

  {
    MothershipHostRuntimeQueue queue;
    ScriptedJob first(ScriptedJob::Mode::deferredSuccess);
    ScriptedJob second(ScriptedJob::Mode::inlineSuccess);
    bool shouldStop = false;
    suite.expect(queue.submit(first), "single_slot_accepts_first_job");
    suite.expect(queue.submit(second) == false,
                 "single_slot_rejects_concurrent_job");
    suite.expect(queue.take(shouldStop) == &first && shouldStop == false,
                 "worker_takes_only_admitted_job");
    suite.expect(queue.complete() == false && queue.submit(second),
                 "single_slot_reopens_only_after_completion_boundary");
  }

  {
    MothershipHostRuntimeQueue queue;
    queue.stop();
    bool shouldStop = false;
    suite.expect(queue.take(shouldStop) == nullptr && shouldStop,
                 "idle_shutdown_stops_worker_without_job");
  }

  {
    int destructions = 0;
    {
      ScriptedJob job(ScriptedJob::Mode::inlineSuccess, &destructions);
      MothershipHostRuntimeQueue queue;
      suite.expect(queue.submit(job), "lifetime_job_admitted");
      bool shouldStop = false;
      ScriptedJob *active = static_cast<ScriptedJob *>(queue.take(shouldStop));
      active->start({});
      suite.expect(active->completed() && destructions == 0,
                   "job_remains_alive_through_dispatch");

      std::atomic<bool> waitReturned = false;
      std::thread waiter([&](void) -> void {
        active->wait();
        waitReturned = true;
      });
      std::this_thread::yield();
      suite.expect(waitReturned == false,
                   "job_waiter_blocks_before_retirement_boundary");
      queue.complete();
      active->retire();
      waiter.join();
      suite.expect(waitReturned && destructions == 0,
                   "job_waiter_wakes_at_retirement_boundary");
    }
    suite.expect(destructions == 1,
                 "job_destroys_only_after_retirement_and_waiter_return");
  }

  const int support = ringSupport();
  if (support == 0)
  {
    std::printf("SKIP: io_uring unavailable (ENOSYS/EPERM/EACCES)\n");
    return suite.failed == 0 ? 77 : 1;
  }
  suite.expect(support > 0, "io_uring_probe_has_no_unexpected_failure");
  suite.expect(support > 0 && runActualRuntimeScenario(),
               "real_runtime_runs_inline_and_ring_deferred_jobs_then_drains_network");

  return suite.failed == 0 ? 0 : 1;
}
