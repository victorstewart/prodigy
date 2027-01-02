#include <prodigy/machine.hardware.h>
#include <services/debug.h>
#include <prodigy/cluster.machine.helpers.h>
#include <prodigy/types.h>
#include <prodigy/disk.wear.reader.h>
#include <prodigy/neuron/container.storage.layout.h>

#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <map>
#include <sstream>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <utility>
#include <prodigy/dev/tests/test_scratch.h>
#include <prodigy/dev/tests/test_signal.h>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static bool stringContains(const String& haystack, const char *needle)
{
  String text = {};
  text.assign(haystack);
  return std::strstr(text.c_str(), needle) != nullptr;
}

static bool stringContains(const String& haystack, const String& needle)
{
  String ownedNeedle = {};
  ownedNeedle.assign(needle);
  return stringContains(haystack, ownedNeedle.c_str());
}

class ScopedEnvironmentValue {
  String name = {};
  String value = {};
  bool wasSet = false;

public:
  ScopedEnvironmentValue(const char *environmentName, const char *replacement)
  {
    name.assign(environmentName);
    if (const char *existing = std::getenv(environmentName); existing != nullptr)
    {
      wasSet = true;
      value.assign(existing);
    }
    ::setenv(environmentName, replacement, 1);
  }

  ~ScopedEnvironmentValue()
  {
    if (wasSet) ::setenv(name.c_str(), value.c_str(), 1);
    else ::unsetenv(name.c_str());
  }
};

// Ookla CLI stand-in. It answers --version like the official tool and prints
// one recorded JSON result (latency 5 ms, download 498 Mbps, upload 512 Mbps).
static constexpr const char *fakeSpeedtestResultJSON =
    "{\"type\":\"result\",\"ping\":{\"jitter\":0.127,\"latency\":4.788},\"download\":{\"bandwidth\":62286607,\"bytes\":906883468,\"elapsed\":15004},"
    "\"upload\":{\"bandwidth\":63986117,\"bytes\":406138155,\"elapsed\":6302},\"interface\":{\"internalIp\":\"192.0.2.10\",\"name\":\"eth0\"},"
    "\"server\":{\"id\":56485,\"name\":\"Frontier\",\"location\":\"Secaucus, NJ\"}}";

static bool writeFakeSpeedtest(String& directory, String& toolPath, const char *body)
{
  std::string patternTemplate = prodigyTestScratchTemplate("prodigy-inetbench-XXXXXX");
  char *pattern = patternTemplate.data();
  if (::mkdtemp(pattern) == nullptr)
  {
    return false;
  }
  directory.assign(pattern);
  toolPath.assign(directory);
  toolPath.append("/speedtest"_ctv);

  FILE *file = std::fopen(toolPath.c_str(), "w");
  if (file == nullptr)
  {
    return false;
  }
  std::fprintf(file, "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'Speedtest by Ookla 1.2.0.84 (prodigy unit)'; exit 0; fi\n%s\n", body);
  std::fclose(file);
  return ::chmod(toolPath.c_str(), 0700) == 0;
}

static void removeFakeSpeedtest(String& directory, String& toolPath)
{
  if (toolPath.size() > 0) (void)::unlink(toolPath.c_str());
  if (directory.size() > 0) (void)::rmdir(directory.c_str());
}

static void testInternetBenchmarkPolicyEnvironment(TestSuite& suite)
{
  auto load = [](std::initializer_list<std::pair<const char *, const char *>> values) {
    ProdigyInternetBenchmarkPolicy policy = {};
    prodigyLoadInternetBenchmarkPolicy(policy, [&](const char *name) -> const char * {
      for (const auto& [key, value] : values)
      {
        if (std::strcmp(key, name) == 0) return value;
      }
      return nullptr;
    });
    return policy;
  };

  ProdigyInternetBenchmarkPolicy policy = load({});
  suite.expect(policy.enabled, "internet_benchmark_policy_enabled_by_default_in_production");
  suite.expect(policy.refreshIntervalMs >= 60LL * 60LL * 1000LL, "internet_benchmark_policy_refresh_is_hours_apart");
  suite.expect(policy.refreshJitterMs > 0, "internet_benchmark_policy_refresh_has_jitter");
  suite.expect(policy.maxBytes > 0 && policy.timeoutSeconds > 0, "internet_benchmark_policy_has_byte_and_duration_caps");
  suite.expect(policy.serverID.size() == 0 && policy.host.size() == 0, "internet_benchmark_policy_default_endpoint_is_cli_selection");

  suite.expect(load({{"PRODIGY_INTERNET_BENCHMARK", "0"}}).enabled == false, "internet_benchmark_policy_env_disables");
  suite.expect(load({{"PRODIGY_DEV_MODE", "1"}}).enabled == false, "internet_benchmark_policy_dev_mode_disables");
  suite.expect(load({{"PRODIGY_DEV_MODE", "1"}, {"PRODIGY_INTERNET_BENCHMARK", "1"}}).enabled, "internet_benchmark_policy_env_forces_enable");

  policy = load({{"PRODIGY_INTERNET_BENCHMARK_SERVER_ID", "56485"}, {"PRODIGY_INTERNET_BENCHMARK_HOST", "speed.example.net:8080"}});
  suite.expect(policy.serverID == "56485"_ctv, "internet_benchmark_policy_env_server_id");
  suite.expect(policy.host == "speed.example.net:8080"_ctv, "internet_benchmark_policy_env_host");

  policy = load({{"PRODIGY_INTERNET_BENCHMARK_SERVER_ID", "56485; reboot"}, {"PRODIGY_INTERNET_BENCHMARK_HOST", "x' && rm -rf /"}});
  suite.expect(policy.serverID.size() == 0 && policy.host.size() == 0, "internet_benchmark_policy_env_rejects_unsafe_endpoint");

  policy = load({{"PRODIGY_INTERNET_BENCHMARK_INTERVAL_SECONDS", "60"}, {"PRODIGY_INTERNET_BENCHMARK_MAX_BYTES", "12"}});
  suite.expect(policy.refreshIntervalMs == ProdigyInternetBenchmarkPolicy {}.refreshIntervalMs, "internet_benchmark_policy_env_rejects_sub_hour_interval");
  suite.expect(policy.maxBytes == ProdigyInternetBenchmarkPolicy {}.maxBytes, "internet_benchmark_policy_env_rejects_tiny_byte_cap");

  ProdigyInternetBenchmarkPolicy endpoint = {};
  endpoint.serverID.assign("56485");
  String command = {};
  prodigyAppendInternetBenchmarkCommand(command, "/opt/prodigy/tools/speedtest"_ctv, endpoint);
  suite.expect(stringContains(command, "--server-id=56485"), "internet_benchmark_command_pins_configured_server");
  suite.expect(stringContains(command, "--format=json"), "internet_benchmark_command_requests_json");
}

static void testInternetBenchmarkSchedule(TestSuite& suite)
{
  ProdigyInternetBenchmarkSchedule schedule = {};
  schedule.seedJitter(7);
  const ProdigyInternetBenchmarkPolicy& policy = schedule.policy;
  const int64_t joinMs = 1'000'000;

  suite.expect(schedule.poll(joinMs, false) == ProdigyInternetBenchmarkDecision::idle, "internet_benchmark_schedule_idle_before_join");
  schedule.noteJoined(joinMs);
  suite.expect(schedule.armed && schedule.nextDueMs == joinMs + policy.joinDelayMs, "internet_benchmark_schedule_join_arms_first_measurement");
  suite.expect(schedule.wakeDelayMs(joinMs) == policy.joinDelayMs, "internet_benchmark_schedule_join_wakes_after_settle_delay");
  suite.expect(schedule.poll(joinMs, false) == ProdigyInternetBenchmarkDecision::wait, "internet_benchmark_schedule_waits_for_join_delay");

  int64_t nowMs = schedule.nextDueMs;
  suite.expect(schedule.poll(nowMs, false) == ProdigyInternetBenchmarkDecision::start, "internet_benchmark_schedule_starts_at_join");
  suite.expect(schedule.poll(nowMs, false) == ProdigyInternetBenchmarkDecision::wait, "internet_benchmark_schedule_one_run_at_a_time");
  schedule.noteJoined(nowMs);
  suite.expect(schedule.inFlight, "internet_benchmark_schedule_rejoin_does_not_disturb_run");

  const int64_t finishMs = nowMs + 30'000;
  schedule.noteFinished(finishMs, ProdigyInternetBenchmarkOutcome::measured);
  suite.expect(schedule.runs == 1, "internet_benchmark_schedule_counts_run");
  suite.expect(schedule.nextDueMs >= finishMs + policy.refreshIntervalMs &&
                   schedule.nextDueMs < finishMs + policy.refreshIntervalMs + policy.refreshJitterMs,
               "internet_benchmark_schedule_refresh_hours_apart_with_jitter");
  suite.expect(schedule.poll(finishMs + 60'000, false) == ProdigyInternetBenchmarkDecision::wait, "internet_benchmark_schedule_no_refresh_before_due");

  // Refresh happens.
  nowMs = schedule.nextDueMs;
  suite.expect(schedule.poll(nowMs, false) == ProdigyInternetBenchmarkDecision::start, "internet_benchmark_schedule_refresh_starts_when_due");
  schedule.noteFinished(nowMs + 1'000, ProdigyInternetBenchmarkOutcome::minimum);
  suite.expect(schedule.runs == 2, "internet_benchmark_schedule_refresh_counts_run");

  // Jitter differs between cycles and machines.
  ProdigyInternetBenchmarkSchedule other = {};
  other.seedJitter(8);
  suite.expect(other.nextJitterMs() != schedule.nextJitterMs(), "internet_benchmark_schedule_jitter_differs_by_seed");

  // Rate limit: a failure retry or a fresh join never starts a run closer than minimumSpacingMs.
  ProdigyInternetBenchmarkSchedule limited = {};
  limited.policy.failureRetryMs = 1'000;
  limited.policy.joinDelayMs = 0;
  limited.noteJoined(0);
  suite.expect(limited.poll(0, false) == ProdigyInternetBenchmarkDecision::start, "internet_benchmark_rate_limit_first_run_starts");
  limited.noteFinished(5'000, ProdigyInternetBenchmarkOutcome::failed);
  suite.expect(limited.nextDueMs == limited.policy.minimumSpacingMs, "internet_benchmark_rate_limit_failure_retry_respects_spacing");
  suite.expect(limited.poll(limited.policy.minimumSpacingMs - 1, false) == ProdigyInternetBenchmarkDecision::wait, "internet_benchmark_rate_limit_blocks_early_retry");
  suite.expect(limited.poll(limited.policy.minimumSpacingMs, false) == ProdigyInternetBenchmarkDecision::start, "internet_benchmark_rate_limit_allows_retry_after_spacing");

  // Busy: postpone, then skip the cycle after the postponement budget.
  ProdigyInternetBenchmarkSchedule busy = {};
  busy.policy.joinDelayMs = 0;
  busy.noteJoined(0);
  int64_t busyNow = 0;
  for (uint32_t i = 0; i < busy.policy.maxBusyPostponements; ++i)
  {
    suite.expect(busy.poll(busyNow, true) == ProdigyInternetBenchmarkDecision::postponeBusy, "internet_benchmark_busy_link_postpones");
    suite.expect(busy.nextDueMs == busyNow + busy.policy.busyPostponeMs, "internet_benchmark_busy_postpone_delay");
    busyNow = busy.nextDueMs;
  }
  suite.expect(busy.poll(busyNow, true) == ProdigyInternetBenchmarkDecision::skipBusy, "internet_benchmark_busy_link_skips_cycle");
  suite.expect(busy.nextDueMs >= busyNow + busy.policy.refreshIntervalMs, "internet_benchmark_busy_skip_waits_full_interval");
  suite.expect(busy.runs == 0, "internet_benchmark_busy_never_counts_as_run");

  // A worker that found the link busy sent nothing: postpone without counting a run.
  ProdigyInternetBenchmarkSchedule workerBusy = {};
  workerBusy.policy.joinDelayMs = 0;
  workerBusy.noteJoined(0);
  (void)workerBusy.poll(0, false);
  suite.expect(workerBusy.noteFinished(2'000, ProdigyInternetBenchmarkOutcome::busy) == ProdigyInternetBenchmarkDecision::postponeBusy &&
                   workerBusy.runs == 0 && workerBusy.inFlight == false,
               "internet_benchmark_worker_busy_postpones_without_run");

  ProdigyInternetBenchmarkSchedule disabled = {};
  disabled.policy.enabled = false;
  disabled.noteJoined(0);
  suite.expect(disabled.poll(1LL << 40, false) == ProdigyInternetBenchmarkDecision::idle && disabled.wakeDelayMs(0) == -1,
               "internet_benchmark_disabled_never_runs");
}

static void testInternetBenchmarkMeasurement(TestSuite& suite)
{
  const String procNetDev =
      "Inter-|   Receive                                                |  Transmit\n"
      " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
      "    lo: 5000 10 0 0 0 0 0 0 5000 10 0 0 0 0 0 0\n"
      "  eth0: 1000 10 0 0 0 0 0 0 200 3 0 0 0 0 0 0\n"
      "  eth1: 30 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0\n"_ctv;
  uint64_t bytes = 0;
  Vector<String> eth0Only = {};
  eth0Only.push_back("eth0"_ctv);
  suite.expect(prodigyParseProcNetDevBytes(procNetDev, eth0Only, bytes) && bytes == 1200, "internet_benchmark_proc_net_dev_selected_interface");
  suite.expect(prodigyParseProcNetDevBytes(procNetDev, {}, bytes) && bytes == 1237, "internet_benchmark_proc_net_dev_all_but_loopback");
  suite.expect(prodigyNetworkRateMbps(250'000'000, 1'000) == 2000, "internet_benchmark_rate_mbps");

  // Duration cap.
  {
    String output = {};
    String failure = {};
    const int64_t startNs = prodigyMonotonicNs();
    const bool ok = prodigyRunBoundedLocalCommandCaptureStdout("sleep 5"_ctv, 300, UINT64_MAX, {}, output, failure);
    const int64_t elapsedMs = (prodigyMonotonicNs() - startNs) / 1'000'000LL;
    suite.expect(ok == false && stringContains(failure, "duration cap"), "internet_benchmark_bounded_runner_enforces_duration_cap");
    suite.expect(elapsedMs < 2'000, "internet_benchmark_bounded_runner_kills_promptly_on_duration_cap");
  }

  // Byte cap: the counters climb past the budget while the command runs.
  {
    uint64_t counter = 0;
    ProdigyNetworkByteSampler climbing = [&](uint64_t& value) -> bool {
      value = counter;
      counter += 64ULL * 1024ULL * 1024ULL;
      return true;
    };
    String output = {};
    String failure = {};
    const int64_t startNs = prodigyMonotonicNs();
    const bool ok = prodigyRunBoundedLocalCommandCaptureStdout("sleep 5"_ctv, 10'000, 128ULL * 1024ULL * 1024ULL, climbing, output, failure);
    const int64_t elapsedMs = (prodigyMonotonicNs() - startNs) / 1'000'000LL;
    suite.expect(ok == false && stringContains(failure, "byte cap"), "internet_benchmark_bounded_runner_enforces_byte_cap");
    suite.expect(elapsedMs < 3'000, "internet_benchmark_bounded_runner_kills_promptly_on_byte_cap");
  }

  String directory = {};
  String toolPath = {};
  String body = {};
  body.assign("cat <<'JSON'\n"_ctv);
  body.append(fakeSpeedtestResultJSON, std::strlen(fakeSpeedtestResultJSON));
  body.append("\nJSON"_ctv);
  suite.expect(writeFakeSpeedtest(directory, toolPath, body.c_str()), "internet_benchmark_fake_speedtest_written");

  ProdigyInternetBenchmarkPolicy policy = {};
  policy.toolPathOverride = toolPath;
  policy.timeoutSeconds = 10;
  policy.busySampleMs = 0;

  MachineInternetBenchmarkProfile benchmark = {};
  suite.expect(prodigyMeasureInternetBenchmark(benchmark, policy, {}), "internet_benchmark_measure_succeeds");
  suite.expect(benchmark.attempted && benchmark.failure.size() == 0, "internet_benchmark_measure_records_attempt");
  suite.expect(benchmark.latencyMs == 5 && benchmark.downloadMbps == 498 && benchmark.uploadMbps == 512, "internet_benchmark_measure_produces_values");
  suite.expect(prodigyMachineInternetBenchmarkMeasured(benchmark), "internet_benchmark_measure_is_known");

  prodigySanitizeInternetBenchmarkForPublication(benchmark);
  suite.expect(benchmark.captures.empty() && benchmark.sourceAddress.isNull(), "internet_benchmark_publication_drops_captures_and_source");
  suite.expect(benchmark.downloadMbps == 498, "internet_benchmark_publication_keeps_values");

  // Busy link: the worker declines before any speedtest bytes.
  uint64_t traffic = 0;
  ProdigyNetworkByteSampler busyLink = [&](uint64_t& value) -> bool {
    value = traffic;
    traffic += 1'000'000'000ULL;
    return true;
  };
  ProdigyInternetBenchmarkPolicy busyPolicy = policy;
  busyPolicy.busySampleMs = 10;
  MachineInternetBenchmarkProfile busyBenchmark = {};
  suite.expect(prodigyRunInternetBenchmarkWorker(busyBenchmark, busyPolicy, busyLink, [](uint32_t ms) { ::usleep(ms * 1000); }) == ProdigyInternetBenchmarkOutcome::busy &&
                   busyBenchmark.attempted == false,
               "internet_benchmark_worker_declines_busy_link");

  ProdigyNetworkByteSampler idleLink = [](uint64_t& value) -> bool {
    value = 42;
    return true;
  };
  MachineInternetBenchmarkProfile idleBenchmark = {};
  suite.expect(prodigyRunInternetBenchmarkWorker(idleBenchmark, busyPolicy, idleLink, [](uint32_t ms) { ::usleep(ms * 1000); }) == ProdigyInternetBenchmarkOutcome::measured &&
                   idleBenchmark.downloadMbps == 498,
               "internet_benchmark_worker_measures_idle_link");
  removeFakeSpeedtest(directory, toolPath);

  // The byte cap stops the run mid-test. What it had proven is published as a
  // minimum: 3 GB in 2 s is 12 Gbps, although the tool already estimates more.
  const char *const start =
      "echo '{\"type\":\"testStart\",\"interface\":{\"internalIp\":\"192.0.2.10\",\"name\":\"eth0\"},\"server\":{\"id\":1,\"name\":\"Frontier\",\"location\":\"Secaucus, NJ\"}}'\n"
      "echo '{\"type\":\"ping\",\"ping\":{\"jitter\":0.1,\"latency\":4.788,\"progress\":1}}'\n";
  const char *const download =
      "echo '{\"type\":\"download\",\"download\":{\"bandwidth\":1000000000,\"bytes\":100000000,\"elapsed\":100,\"progress\":0.01}}'\n"
      "echo '{\"type\":\"download\",\"download\":{\"bandwidth\":1900000000,\"bytes\":3000000000,\"elapsed\":2000,\"progress\":0.2}}'\n";
  auto measureCapped = [&](const std::string& events, bool& minimum, ProdigyInternetBenchmarkOutcome& outcome) {
    MachineInternetBenchmarkProfile capped = {};
    const std::string script = events + "sleep 5";
    suite.expect(writeFakeSpeedtest(directory, toolPath, script.c_str()), "internet_benchmark_capped_speedtest_written");
    ProdigyInternetBenchmarkPolicy cappedPolicy = policy;
    cappedPolicy.toolPathOverride = toolPath;
    cappedPolicy.maxBytes = 1'000;
    // The counters pass the cap once the tool has had time to print.
    const int64_t startNs = prodigyMonotonicNs();
    ProdigyNetworkByteSampler sampler = [startNs](uint64_t& value) -> bool {
      value = prodigyMonotonicNs() - startNs > 1'500'000'000LL ? 1'000'000 : 0;
      return true;
    };
    outcome = prodigyRunInternetBenchmarkWorker(capped, cappedPolicy, sampler, [](uint32_t) {});
    minimum = outcome == ProdigyInternetBenchmarkOutcome::minimum;
    removeFakeSpeedtest(directory, toolPath);
    return capped;
  };
  bool minimum = false;
  ProdigyInternetBenchmarkOutcome outcome = ProdigyInternetBenchmarkOutcome::failed;
  MachineInternetBenchmarkProfile capped = measureCapped(std::string(start) + download + "printf '{\"type\":\"download\",\"downl'\n", minimum, outcome);
  suite.expect(minimum && capped.failure.size() == 0 && capped.latencyMs == 5 && capped.downloadMbps == 12'000,
               "internet_benchmark_byte_cap_publishes_proven_download");
  suite.expect(capped.uploadMbps == 0 && prodigyMachineInternetBenchmarkMeasured(capped), "internet_benchmark_byte_cap_leaves_upload_unmeasured");
  suite.expect(capped.serverName == "Frontier / Secaucus, NJ"_ctv && capped.interfaceName == "eth0"_ctv && capped.captures.size() == 1 &&
                   stringContains(capped.captures[0].output, "3000000000") && stringContains(capped.captures[0].output, "testStart") == false,
               "internet_benchmark_byte_cap_keeps_endpoint_and_last_event");

  capped = measureCapped(std::string(start) + download +
                             "echo '{\"type\":\"upload\",\"upload\":{\"bandwidth\":125000000,\"bytes\":300000000,\"elapsed\":1500,\"progress\":0.1}}'\n",
                         minimum, outcome);
  suite.expect(minimum && capped.downloadMbps == 12'000 && capped.uploadMbps == 1'000, "internet_benchmark_byte_cap_never_exceeds_the_tools_own_figure");

  // The first instants of an upload can count bytes that never left.
  capped = measureCapped(std::string(start) + download +
                             "echo '{\"type\":\"upload\",\"upload\":{\"bandwidth\":9000000000,\"bytes\":300000000,\"elapsed\":50,\"progress\":0.01}}'\n",
                         minimum, outcome);
  suite.expect(minimum && capped.uploadMbps == 0, "internet_benchmark_byte_cap_ignores_a_barely_started_upload");

  capped = measureCapped(start, minimum, outcome);
  suite.expect(minimum == false && outcome == ProdigyInternetBenchmarkOutcome::failed && stringContains(capped.failure, "byte cap") &&
                   capped.latencyMs == 0 && prodigyMachineInternetBenchmarkMeasured(capped) == false,
               "internet_benchmark_byte_cap_before_any_download_is_unknown");

  // A run that completes takes its figures from the result, not from progress.
  suite.expect(writeFakeSpeedtest(directory, toolPath, (std::string(start) + download + body.c_str()).c_str()), "internet_benchmark_progress_speedtest_written");
  policy.toolPathOverride = toolPath;
  MachineInternetBenchmarkProfile complete = {};
  suite.expect(prodigyRunInternetBenchmarkWorker(complete, policy, idleLink, [](uint32_t) {}) == ProdigyInternetBenchmarkOutcome::measured &&
                   complete.downloadMbps == 498 && complete.uploadMbps == 512 && complete.captures.size() == 1 &&
                   stringContains(complete.captures[0].output, "\"result\""),
               "internet_benchmark_progress_run_uses_the_result");
  removeFakeSpeedtest(directory, toolPath);

  // Failure is unknown, not zero.
  suite.expect(writeFakeSpeedtest(directory, toolPath, "echo 'network unreachable' >&2; exit 2"), "internet_benchmark_failing_speedtest_written");
  policy.toolPathOverride = toolPath;
  MachineInternetBenchmarkProfile failed = {};
  suite.expect(prodigyMeasureInternetBenchmark(failed, policy, {}) == false, "internet_benchmark_failed_measure_reports_failure");
  suite.expect(failed.attempted && failed.failure.size() > 0, "internet_benchmark_failed_measure_records_reason");
  suite.expect(prodigyMachineInternetBenchmarkMeasured(failed) == false, "internet_benchmark_failed_measure_is_unknown");
  removeFakeSpeedtest(directory, toolPath);

  policy.toolPathOverride.assign("/nonexistent/prodigy/speedtest");
  MachineInternetBenchmarkProfile missing = {};
  suite.expect(prodigyMeasureInternetBenchmark(missing, policy, {}) == false && missing.failure == "official speedtest unavailable"_ctv &&
                   prodigyMachineInternetBenchmarkMeasured(missing) == false,
               "internet_benchmark_missing_tool_is_unknown");
}

static MachineHardwareProfile internetBenchmarkTestHardware(void)
{
  MachineHardwareProfile hardware = {};
  hardware.inventoryComplete = true;
  hardware.collectedAtMs = 1234;
  hardware.cpu.logicalCores = 8;
  hardware.memory.totalMB = 16'384;
  MachineDiskHardwareProfile disk = {};
  disk.sizeMB = 512'000;
  hardware.disks.push_back(disk);
  MachineNicHardwareProfile nic = {};
  nic.name = "eth0"_ctv;
  nic.up = true;
  MachineNicSubnetHardwareProfile subnet = {};
  subnet.address = IPAddress("192.0.2.10", false);
  subnet.internetReachable = true;
  nic.subnets.push_back(subnet);
  hardware.network.nics.push_back(nic);
  return hardware;
}

// A plain-file copy of /sys/kernel/mm/transparent_hugepage in the state a
// stock kernel boots with: anonymous THP always, one mTHP size inheriting and
// one forced on, which a top-level never alone would leave enabled.
class TransparentHugepageFixture {
public:
  std::string root;

  bool create(void)
  {
    const char *base = std::getenv("TMPDIR");
    std::string pattern = std::string(base && base[0] ? base : "/tmp") + "/prodigy-thp-XXXXXX";
    if (::mkdtemp(pattern.data()) == nullptr) return false;
    root = pattern;
    std::error_code error;
    std::filesystem::create_directory(root + "/hugepages-64kB", error);
    std::filesystem::create_directory(root + "/hugepages-2048kB", error);
    return write("enabled", "[always] madvise never\n") &&
           write("defrag", "always defer defer+madvise [madvise] never\n") &&
           write("shmem_enabled", "always within_size advise [never] deny force\n") &&
           write("hugepages-64kB/enabled", "always [inherit] madvise never\n") &&
           write("hugepages-64kB/shmem_enabled", "always inherit within_size advise [never]\n") &&
           write("hugepages-2048kB/enabled", "[always] inherit madvise never\n");
  }

  bool write(const char *name, const char *text)
  {
    FILE *file = std::fopen((root + "/" + name).c_str(), "w");
    if (file == nullptr) return false;
    const bool ok = std::fputs(text, file) >= 0;
    return std::fclose(file) == 0 && ok;
  }

  std::string read(const char *name) const
  {
    std::string text;
    if (FILE *file = std::fopen((root + "/" + name).c_str(), "r"))
    {
      char buffer[256] = {};
      const size_t got = std::fread(buffer, 1, sizeof(buffer), file);
      text.assign(buffer, got);
      std::fclose(file);
    }
    return text;
  }

  String path(void) const
  {
    String value = {};
    value.assign(root.c_str());
    return value;
  }

  ~TransparentHugepageFixture()
  {
    std::error_code error;
    if (root.empty() == false) std::filesystem::remove_all(root, error);
  }
};

static void testTransparentHugepagePolicy(TestSuite& suite)
{
  // As root this binary runs only in a private PID namespace (the linked test
  // guard), so the Neuron's ownership test must refuse it before any knob.
  if (::geteuid() == 0)
  {
    suite.expect(prodigyProcessInInitialKernelNamespaces() == false,
                 "transparent_hugepage_owner_refused_outside_initial_namespaces");
  }

  {
    TransparentHugepageFixture fixture;
    suite.expect(fixture.create(), "transparent_hugepage_owned_fixture_created");
    MachineToolCapture capture = {};
    const bool ok = prodigyConfigureTransparentHugepages(true, fixture.path(), capture);
    suite.expect(ok && capture.attempted && capture.succeeded && capture.failure.size() == 0,
                 "transparent_hugepage_owned_machine_disables_and_verifies");
    suite.expect(fixture.read("enabled") == "never" && fixture.read("defrag") == "never" &&
                 fixture.read("hugepages-64kB/enabled") == "never" && fixture.read("hugepages-2048kB/enabled") == "never",
                 "transparent_hugepage_owned_machine_writes_never_to_every_enabled_knob");
    // A knob that already reads never is verified, not rewritten.
    suite.expect(fixture.read("shmem_enabled") == "always within_size advise [never] deny force\n" &&
                 fixture.read("hugepages-64kB/shmem_enabled") == "always inherit within_size advise [never]\n",
                 "transparent_hugepage_owned_machine_leaves_never_knobs_untouched");
    suite.expect(stringContains(capture.output, "enabled=never\ndefrag=never\nshmem_enabled=never\n") &&
                 stringContains(capture.output, "hugepages-2048kB/enabled=never\n"),
                 "transparent_hugepage_owned_machine_reports_each_knob");

    // The result survives the strip that removes raw tool dumps from the
    // Brain transport and the cluster report, and prints in the report.
    MachineHardwareProfile hardware = {};
    MachineToolCapture dmidecode = {};
    dmidecode.tool.assign("dmidecode"_ctv);
    hardware.memory.captures.push_back(dmidecode);
    hardware.memory.captures.push_back(capture);
    hardware.captures.push_back(dmidecode);
    prodigyRecordMachineHostname("localhost", hardware.captures);
    prodigyRecordMachineHostname("(none)", hardware.captures);
    suite.expect(prodigyMachineHostname(hardware).empty(), "hostname_placeholder_is_not_recorded");
    prodigyRecordMachineHostname("db-3.example.com", hardware.captures);
    prodigyStripMachineHardwareCapturesForBrainTransport(hardware);
    suite.expect(hardware.captures.size() == 1 && prodigyMachineHostname(hardware) == "db-3.example.com"_ctv,
                 "hostname_survives_report_strip");
    suite.expect(hardware.memory.captures.size() == 1 && hardware.memory.captures[0].tool == "transparent_hugepage"_ctv,
                 "transparent_hugepage_result_survives_report_strip");
    String report = {};
    prodigyStringifyMachineToolCaptures(hardware.memory.captures, report, 1);
    std::fprintf(stderr, "transparent hugepage report:\n%s", report.c_str());
    suite.expect(stringContains(report, "tool=transparent_hugepage phase=disable attempted=1 succeeded=1 exitCode=0"),
                 "transparent_hugepage_report_line");
  }

  {
    TransparentHugepageFixture fixture;
    suite.expect(fixture.create(), "transparent_hugepage_unowned_fixture_created");
    MachineToolCapture capture = {};
    const bool ok = prodigyConfigureTransparentHugepages(false, fixture.path(), capture);
    suite.expect(ok && capture.attempted == false && stringContains(capture.output, "skipped"),
                 "transparent_hugepage_unowned_machine_reports_skip");
    suite.expect(fixture.read("enabled") == "[always] madvise never\n" &&
                 fixture.read("defrag") == "always defer defer+madvise [madvise] never\n" &&
                 fixture.read("hugepages-2048kB/enabled") == "[always] inherit madvise never\n",
                 "transparent_hugepage_unowned_machine_writes_nothing");
  }

  {
    // RLIMIT_FSIZE binds root too, so every knob write fails with EFBIG.
    TransparentHugepageFixture fixture;
    suite.expect(fixture.create(), "transparent_hugepage_failure_fixture_created");
    struct rlimit previous = {};
    ::getrlimit(RLIMIT_FSIZE, &previous);
    struct rlimit zero = previous;
    zero.rlim_cur = 0;
    auto previousHandler = std::signal(SIGXFSZ, SIG_IGN);
    const bool limited = ::setrlimit(RLIMIT_FSIZE, &zero) == 0;
    MachineToolCapture capture = {};
    const bool ok = prodigyConfigureTransparentHugepages(true, fixture.path(), capture);
    ::setrlimit(RLIMIT_FSIZE, &previous);
    std::signal(SIGXFSZ, previousHandler);
    suite.expect(limited && ok == false && capture.attempted && capture.succeeded == false && capture.exitCode == 1 &&
                 stringContains(capture.failure, "enabled write failed") && stringContains(capture.failure, "was always"),
                 "transparent_hugepage_write_failure_is_reported");
    String report = {};
    Vector<MachineToolCapture> captures = {};
    captures.push_back(capture);
    prodigyStringifyMachineToolCaptures(captures, report, 1);
    std::fprintf(stderr, "transparent hugepage failure report:\n%s", report.c_str());
  }

  {
    MachineToolCapture capture = {};
    String absent = {};
    absent.assign("/nonexistent/prodigy-thp-absent"_ctv);
    suite.expect(prodigyConfigureTransparentHugepages(true, absent, capture) && capture.succeeded &&
                 stringContains(capture.output, "no transparent hugepage support"),
                 "transparent_hugepage_kernel_without_thp_is_already_disabled");
  }
}

static void testMovedMachineAddresses(TestSuite& suite)
{
  const auto address = [](const char *text) { return IPAddress(text, std::strchr(text, ':') != nullptr); };
  const auto nic = [&](const char *name, const char *mac, std::initializer_list<std::pair<const char *, uint8_t>> addresses) {
    MachineNicHardwareProfile profile = {};
    profile.name.assign(name);
    profile.mac.assign(mac);
    for (const auto& [text, prefix] : addresses)
    {
      MachineNicSubnetHardwareProfile entry = {};
      entry.address = entry.subnet.network = address(text);
      entry.subnet.cidr = prefix;
      entry.subnet = entry.subnet.canonicalized();
      profile.subnets.push_back(entry);
    }
    return profile;
  };
  const auto inventory = [](std::initializer_list<MachineNicHardwareProfile> nics) {
    MachineHardwareProfile hardware = {};
    hardware.inventoryComplete = true;
    for (const MachineNicHardwareProfile& entry : nics) hardware.network.nics.push_back(entry);
    return hardware;
  };
  const auto machineAt = [](const MachineHardwareProfile& hardware, std::initializer_list<const char *> recorded) {
    ClusterMachine machine = {};
    machine.uuid = 0x51;
    machine.hardware = hardware;
    for (const char *text : recorded)
    {
      ClusterMachinePeerAddress peer = {};
      peer.address.assign(text);
      peer.cidr = 24;
      peer.gateway.assign("10.0.0.1"_ctv);
      machine.peerAddresses.push_back(peer);
      machine.addresses.privateAddresses.push_back(ClusterMachineAddress {peer.address, peer.cidr, peer.gateway});
    }
    machine.ssh.address.assign(*recorded.begin());
    return machine;
  };
  const auto recorded = [](ClusterMachine& machine) {
    std::string text(machine.ssh.address.c_str());
    for (auto& entry : machine.peerAddresses) text += std::string(" ") + entry.address.c_str() + "/" + std::to_string(entry.cidr) + (entry.gateway.empty() ? "" : "+");
    for (auto& entry : machine.addresses.privateAddresses) text += std::string(" ") + entry.address.c_str();
    return text;
  };
  const auto follow = [&](ClusterMachine machine, const MachineHardwareProfile& live) {
    String report = {};
    const bool moved = prodigyFollowMovedMachineAddresses(machine, live, report);
    return moved ? recorded(machine) : std::string(report.empty() ? "unmoved" : "inconsistent");
  };
  const char *mac0 = "02:00:00:00:00:01", *mac1 = "02:00:00:00:00:02";
  const auto before = inventory({nic("eth0", mac0, {{"10.0.0.5", 24}, {"fe80::5", 64}})});

  suite.expect(follow(machineAt(before, {"10.0.0.5"}), inventory({nic("eth0", mac0, {{"10.0.0.9", 24}, {"fe80::5", 64}})})) == "10.0.0.9 10.0.0.9/24+ 10.0.0.9",
               "moved_address_in_the_same_subnet_keeps_its_gateway");
  suite.expect(follow(machineAt(before, {"10.0.0.5"}), inventory({nic("eth0", mac0, {{"192.168.4.9", 22}})})) == "192.168.4.9 192.168.4.9/22 192.168.4.9",
               "moved_address_in_another_subnet_drops_the_old_gateway");
  suite.expect(follow(machineAt(before, {"10.0.0.5"}), inventory({nic("enp3s0", mac0, {{"10.0.0.9", 24}})})) == "10.0.0.9 10.0.0.9/24+ 10.0.0.9",
               "moved_address_follows_a_renamed_nic");
  suite.expect(follow(machineAt(before, {"10.0.0.5"}), inventory({nic("eth0", mac0, {{"192.168.4.9", 24}, {"10.0.0.9", 24}, {"192.168.5.9", 24}})})) ==
                   "10.0.0.9 10.0.0.9/24+ 10.0.0.9",
               "moved_address_prefers_its_own_subnet");
  suite.expect(follow(machineAt(before, {"10.0.0.5"}), inventory({nic("eth0", mac0, {{"10.0.0.5", 24}, {"10.0.0.9", 24}})})) == "unmoved", "held_address_stays_recorded");
  suite.expect(follow(machineAt(before, {"10.0.0.5"}), inventory({nic("eth0", mac0, {{"203.0.113.9", 24}, {"fe80::9", 64}, {"fd00::9", 64}})})) == "unmoved",
               "public_link_local_and_other_family_addresses_are_no_successors");
  suite.expect(follow(machineAt(before, {"10.0.0.5"}), inventory({nic("eth1", mac1, {{"10.0.0.9", 24}})})) == "unmoved", "address_does_not_follow_to_another_nic");
  suite.expect(follow(machineAt(before, {"10.77.0.5"}), inventory({nic("eth0", mac0, {{"10.0.0.9", 24}})})) == "unmoved", "address_that_no_inventory_saw_stays_recorded");
  auto incomplete = inventory({nic("eth0", mac0, {{"10.0.0.9", 24}})});
  incomplete.inventoryComplete = false;
  suite.expect(follow(machineAt(before, {"10.0.0.5"}), incomplete) == "unmoved", "incomplete_inventory_moves_no_address");
  const auto two = inventory({nic("eth0", mac0, {{"10.0.0.5", 24}}), nic("eth1", mac1, {{"10.1.0.5", 24}})});
  suite.expect(follow(machineAt(two, {"10.0.0.5", "10.1.0.5"}), inventory({nic("eth0", mac0, {{"10.0.0.5", 24}}), nic("eth1", mac1, {{"10.1.0.9", 24}})})) ==
                   "10.0.0.5 10.0.0.5/24+ 10.1.0.9/24+ 10.0.0.5 10.1.0.9",
               "only_the_moved_address_of_two_changes");

  // Both addresses overlap for a while, so the new one is no longer new when
  // the old one goes.
  const auto both = inventory({nic("eth0", mac0, {{"10.0.0.5", 24}, {"10.0.0.9", 24}})});
  const auto after = inventory({nic("eth0", mac0, {{"10.0.0.9", 24}})});
  suite.expect(follow(machineAt(both, {"10.0.0.5"}), after) == "10.0.0.9 10.0.0.9/24+ 10.0.0.9", "address_held_beside_the_old_one_succeeds_it");
  suite.expect(follow(machineAt(both, {"10.0.0.5"}), inventory({nic("eth0", mac0, {{"10.0.0.9", 24}, {"10.0.0.12", 24}})})) == "10.0.0.12 10.0.0.12/24+ 10.0.0.12",
               "new_address_goes_before_one_held_beside_the_old");
  Vector<ClusterMachine> members = {};
  members.push_back(machineAt(both, {"10.0.0.5"}));
  members.push_back(machineAt(after, {"10.0.0.9"}));
  members[1].uuid = 0x52;
  String report = {};
  suite.expect(prodigyFollowMovedMachineAddresses(members[0], after, report, &members) == false && report.empty(), "address_of_another_member_is_no_successor");

  // A lease is away for a moment on a NIC that holds a second, static address.
  {
    const auto shared = inventory({nic("eth0", mac0, {{"10.0.0.5", 24}, {"192.168.50.5", 24}})});
    for (const char *returned : {"10.0.0.5", "10.0.0.9", "172.16.3.9"})
    {
      ClusterMachine machine = machineAt(shared, {"10.0.0.5"});
      const auto alone = inventory({nic("eth0", mac0, {{"192.168.50.5", 24}})});
      const std::string away = follow(machine, alone);
      machine.hardware = prodigyInventoryWithLostRecordedAddresses(machine, alone);
      const std::string back = follow(machine, inventory({nic("eth0", mac0, {{returned, 24}, {"192.168.50.5", 24}})}));
      suite.expect(away == "unmoved" && back == (std::strcmp(returned, "10.0.0.5") == 0 ? std::string("unmoved") : returned + std::string(" ") + returned + "/24" + (returned[1] == '0' ? "+ " : " ") + returned),
                   "lease_that_is_away_does_not_move_the_record_to_another_subnet");
    }
    const auto unique = inventory({nic("eth0", mac0, {{"fd00:1::5", 64}, {"fd00:2::5", 64}})});
    suite.expect(follow(machineAt(unique, {"fd00:1::5"}), inventory({nic("eth0", mac0, {{"fd00:2::5", 64}})})) == "fd00:2::5 fd00:2::5/64 fd00:2::5", "renumbered_ipv6_prefix_is_followed_to_the_other_one");
  }

  // A VLAN, a bridge and a bond have the MAC of the NIC below them.
  {
    const auto withVLAN = [&](const char *address, bool vlanAddress, const char *name = "eth0") {
      return inventory({nic(name, mac0, {{address, 24}, {"fe80::5", 64}}), vlanAddress ? nic("eth0.20", mac0, {{"192.168.20.5", 24}, {"fe80::5", 64}}) : nic("eth0.20", mac0, {{"fe80::5", 64}})});
    };
    for (const bool vlanAddress : {true, false})
      suite.expect(follow(machineAt(withVLAN("10.0.0.5", vlanAddress), {"10.0.0.5"}), withVLAN("10.0.0.9", vlanAddress)) == "10.0.0.9 10.0.0.9/24+ 10.0.0.9", "moved_address_does_not_go_to_a_vlan_interface");
    suite.expect(follow(machineAt(withVLAN("10.0.0.5", false), {"10.0.0.5"}), withVLAN("10.0.0.9", false, "enp3s0")) == "10.0.0.9 10.0.0.9/24+ 10.0.0.9", "renamed_nic_is_the_one_with_a_private_address");
    suite.expect(follow(machineAt(withVLAN("10.0.0.5", false), {"10.0.0.5"}), withVLAN("10.0.0.9", true, "enp3s0")) == "unmoved", "one_of_two_nics_with_a_mac_is_not_guessed");

    // Renamed, and up before its lease: the VLAN interface isn't it.
    {
      ClusterMachine machine = machineAt(withVLAN("10.0.0.5", true), {"10.0.0.5"});
      const auto leaseless = inventory({nic("enp3s0", mac0, {{"fe80::5", 64}}), nic("enp3s0.20", mac0, {{"192.168.20.5", 24}, {"fe80::5", 64}})});
      const std::string away = follow(machine, leaseless);
      machine.hardware = prodigyInventoryWithLostRecordedAddresses(machine, leaseless);
      const std::string back = follow(machine, inventory({nic("enp3s0", mac0, {{"172.16.3.9", 24}, {"fe80::5", 64}}), nic("enp3s0.20", mac0, {{"192.168.20.5", 24}, {"fe80::5", 64}})}));
      suite.expect(away == "unmoved" && back == "172.16.3.9 172.16.3.9/24 172.16.3.9", "renamed_nic_without_a_lease_is_not_its_vlan_interface");
    }

    // The NIC became a port of a bridge, which has its MAC or one of its own.
    for (const char *mac : {mac0, mac1})
    {
      ClusterMachine machine = machineAt(before, {"10.0.0.5"});
      const auto bridge = [&](const char *address) { return inventory({nic("eth0", mac0, {}), address ? nic("br0", mac, {{address, 24}, {"fe80::5", 64}}) : nic("br0", mac, {{"fe80::5", 64}})}); };
      const std::string away = follow(machine, bridge(nullptr));
      machine.hardware = prodigyInventoryWithLostRecordedAddresses(machine, bridge(nullptr));
      suite.expect(away == "unmoved" && follow(machine, bridge("10.0.0.9")) == "10.0.0.9 10.0.0.9/24+ 10.0.0.9" && follow(machine, bridge("192.168.4.9")) == "unmoved",
                   "address_in_its_subnet_is_followed_to_a_bridge");
    }

    const auto bond = [&](bool lease) {
      return inventory({nic("eth0", mac0, {}), lease ? nic("bond0", mac0, {{"10.0.0.5", 24}, {"fe80::5", 64}}) : nic("bond0", mac0, {{"fe80::5", 64}})});
    };
    ClusterMachine machine = machineAt(bond(true), {"10.0.0.5"});
    Vector<IPAddress> dialed = {};
    prodigyCollectMachineLinkLocalAddresses(prodigyInventoryWithLostRecordedAddresses(machine, bond(false)), dialed);
    suite.expect(dialed.size() == 1 && dialed[0].equals(address("fe80::5")), "lost_address_stays_on_the_bond_with_its_link_local_address");
  }

  // An older master stored the inventory without following the address.
  suite.expect(follow(machineAt(after, {"10.0.0.5"}), after) == "10.0.0.9 10.0.0.9/24+ 10.0.0.9", "only_address_in_the_subnet_succeeds_an_unseen_one");
  const auto crowded = inventory({nic("eth0", mac0, {{"10.0.0.9", 24}, {"10.0.0.12", 24}})});
  suite.expect(follow(machineAt(crowded, {"10.0.0.5"}), crowded) == "unmoved", "one_of_two_addresses_in_the_subnet_is_not_guessed");
  const auto elsewhere = inventory({nic("eth0", mac0, {{"192.168.4.9", 24}})});
  suite.expect(follow(machineAt(elsewhere, {"10.0.0.5"}), elsewhere) == "unmoved", "unseen_address_does_not_follow_to_another_subnet");

  // The machine rebooted without its lease, which comes later.
  {
    ClusterMachine machine = machineAt(before, {"10.0.0.5"});
    machine.hardware.network.nics[0].subnets[0].internetReachable = true;
    const auto leaseless = inventory({nic("eth0", mac0, {{"fe80::5", 64}})});
    const std::string kept = follow(machine, leaseless);
    machine.hardware = prodigyInventoryWithLostRecordedAddresses(machine, leaseless);
    const MachineNicSubnetHardwareProfile *lost = prodigyFindNicAddress(machine.hardware.network.nics[0], address("10.0.0.5"));
    suite.expect(kept == "unmoved" && lost != nullptr && lost->internetReachable == false && machine.hardware == prodigyInventoryWithLostRecordedAddresses(machine, leaseless),
                 "stored_inventory_keeps_a_lost_recorded_address");
    suite.expect(follow(machine, inventory({nic("eth0", mac0, {{"10.0.0.9", 24}, {"fe80::5", 64}})})) == "10.0.0.9 10.0.0.9/24+ 10.0.0.9", "address_that_was_away_for_a_moment_is_followed");
    machine = machineAt(before, {"10.0.0.5"});
    suite.expect(prodigyInventoryWithLostRecordedAddresses(machine, before) == before, "held_recorded_address_is_stored_once");
  }

  auto hardware = before;
  hardware.network.nics[0].subnets[0].internetReachable = true;
  hardware.network.nics[0].subnets[0].gateway = address("10.0.0.1");
  hardware.network.internet.sourceAddress = address("10.0.0.5");
  const auto held = [&](std::initializer_list<std::pair<const char *, uint8_t>> addresses) {
    Vector<ProdigyInterfaceAddress> entries = {};
    for (const auto& [text, prefix] : addresses)
    {
      ProdigyInterfaceAddress entry = {};
      entry.interface.assign("eth0"_ctv);
      entry.address = address(text);
      entry.prefix = prefix;
      entries.push_back(entry);
    }
    return entries;
  };
  suite.expect(prodigyRefreshInventoryAddresses(hardware, held({{"10.0.0.5", 24}, {"fe80::5", 64}, {"2001:db8::5", 64}})) == false, "unchanged_addresses_refresh_nothing");
  const auto unchanged = hardware;
  suite.expect(prodigyRefreshInventoryAddresses(hardware, held({{"fe80::5", 64}})) == false && prodigyRefreshInventoryAddresses(hardware, held({})) == false && hardware == unchanged,
               "address_away_for_a_moment_stays_listed");
  {
    auto prefixed = hardware;
    bool newPrefix6 = false;
    (void)prodigyRefreshInventoryAddresses(prefixed, held({{"10.0.0.9", 24}, {"fe80::9", 64}}), &newPrefix6);
    const bool ipv4Only = newPrefix6 == false;
    (void)prodigyRefreshInventoryAddresses(prefixed, held({{"10.0.0.9", 24}, {"fd00::9", 64}}), &newPrefix6);
    const bool first = newPrefix6;
    newPrefix6 = false;
    (void)prodigyRefreshInventoryAddresses(prefixed, held({{"10.0.0.9", 24}, {"fd00::12", 64}}), &newPrefix6);
    suite.expect(ipv4Only && first && newPrefix6 == false, "only_a_new_ipv6_prefix_asks_for_the_routes");
  }
  // The router restarts: every dynamic address is away, and they come back one
  // by one, the same or others.
  {
    auto home = inventory({nic("eth0", mac0, {{"10.0.0.5", 24}, {"192.168.50.5", 24}, {"fe80::5", 64}, {"2001:db8:1::5", 64}})});
    for (const uint32_t index : {0u, 3u}) home.network.nics[0].subnets[index].internetReachable = true;
    home.network.internet.sourceAddress = address("10.0.0.5");
    auto away = home;
    suite.expect(prodigyRefreshInventoryAddresses(away, held({{"192.168.50.5", 24}, {"fe80::5", 64}})) == false && prodigyRefreshInventoryAddresses(away, held({{"fe80::5", 64}})) == false &&
                     prodigyRefreshInventoryAddresses(away, held({{"10.0.0.5", 24}, {"192.168.50.5", 24}, {"fe80::5", 64}})) == false && away == home,
                 "addresses_that_come_back_one_by_one_were_never_unlisted");
    bool newPrefix6 = false;
    const bool renumbered = prodigyRefreshInventoryAddresses(away, held({{"10.0.0.5", 24}, {"192.168.50.5", 24}, {"fe80::5", 64}, {"2001:db8:2::5", 64}}), &newPrefix6);
    const MachineNicSubnetHardwareProfile *renewed = prodigyFindNicAddress(away.network.nics[0], address("2001:db8:2::5"));
    suite.expect(renumbered && newPrefix6 && renewed != nullptr && renewed->internetReachable && prodigyFindNicAddress(away.network.nics[0], address("2001:db8:1::5")) == nullptr,
                 "another_public_prefix_takes_the_place_of_the_old_one");
    for (const char *lease : {"10.0.0.9", "172.16.3.9"})
    {
      auto moved = home;
      const bool leased = prodigyRefreshInventoryAddresses(moved, held({{lease, 24}, {"192.168.50.5", 24}, {"fe80::5", 64}, {"2001:db8:1::5", 64}}));
      const MachineNicSubnetHardwareProfile *next = prodigyFindNicAddress(moved.network.nics[0], address(lease));
      suite.expect(leased && next != nullptr && next->internetReachable && prodigyFindNicAddress(moved.network.nics[0], address("10.0.0.5")) == nullptr &&
                       moved.network.internet.sourceAddress.equals(address(lease)),
                   "another_lease_takes_the_place_of_the_old_one");
    }
    // Both leases overlapped, so the new one is already listed.
    auto overlapped = inventory({nic("eth0", mac0, {{"10.0.0.5", 24}, {"10.0.0.9", 24}})});
    overlapped.network.nics[0].subnets[0].internetReachable = true;
    suite.expect(prodigyRefreshInventoryAddresses(overlapped, held({{"10.0.0.9", 24}})) && prodigyFindNicAddress(overlapped.network.nics[0], address("10.0.0.5")) == nullptr,
                 "old_lease_goes_when_the_new_one_is_listed");
  }
  const bool refreshed = prodigyRefreshInventoryAddresses(hardware, held({{"10.0.0.9", 24}, {"fe80::5", 64}}));
  const MachineNicSubnetHardwareProfile *entry = prodigyFindNicAddress(hardware.network.nics[0], address("10.0.0.9"));
  suite.expect(refreshed && entry != nullptr && entry->internetReachable && entry->gateway.equals(address("10.0.0.1")) && entry->subnet.equals(before.network.nics[0].subnets[0].subnet) &&
                   prodigyFindNicAddress(hardware.network.nics[0], address("10.0.0.5")) == nullptr && hardware.network.internet.sourceAddress.equals(address("10.0.0.9")),
               "refreshed_inventory_carries_the_new_address");

  // The site gateway needs exactly one public address that reaches the Internet.
  auto gateway = inventory({nic("eth0", mac0, {{"10.0.0.5", 24}, {"2001:db8:1::5", 64}})});
  gateway.network.nics[0].up = true;
  gateway.network.nics[0].busAddress.assign("0000:01:00.0"_ctv);
  gateway.network.nics[0].subnets[1].internetReachable = true;
  gateway.network.internet.sourceAddress = address("2001:db8:1::5");
  const bool rehomed = prodigyRefreshInventoryAddresses(gateway, held({{"10.0.0.5", 24}, {"fd00::7", 64}, {"2001:db8:2::7", 64}, {"2001:db8:2::8", 64}}));
  const IPAddress *worker = prodigyFleetPublicWorkerIPv6(gateway);
  suite.expect(rehomed && worker != nullptr && worker->equals(address("2001:db8:2::7")) && gateway.network.internet.sourceAddress.equals(*worker),
               "one_new_public_address_reaches_the_internet");

  Machine machine = {};
  auto capable = before;
  capable.cpu.logicalCores = 8;
  capable.memory.totalMB = 16'384;
  prodigyApplyHardwareProfileToMachine(machine, capable);
  machine.memoryMB_available -= 1024;
  const int32_t heldMemory = machine.memoryMB_available;
  (void)prodigyRefreshInventoryAddresses(capable, held({{"10.0.0.9", 24}}));
  prodigyApplyHardwareProfileToMachine(machine, capable);
  suite.expect(machine.memoryMB_available == heldMemory && prodigyFindNicAddress(machine.hardware.network.nics[0], address("10.0.0.9")) != nullptr,
               "new_addresses_preserve_live_accounting");

  Vector<IPAddress> linkLocal = {};
  prodigyCollectMachineLinkLocalAddresses(inventory({nic("eth0", mac0, {{"10.0.0.5", 24}, {"fe80::5", 64}}), nic("eth1", mac1, {{"203.0.113.5", 24}, {"fe80::6", 64}})}), linkLocal);
  suite.expect(linkLocal.size() == 1 && linkLocal[0].equals(address("fe80::5")), "only_private_nics_offer_their_link_local_address");
}

static void testInternetBenchmarkMachineRecord(TestSuite& suite)
{
  MachineHardwareProfile unmeasured = internetBenchmarkTestHardware();
  Machine machine = {};
  prodigyApplyHardwareProfileToMachine(machine, unmeasured);
  suite.expect(machine.memoryMB_available == int32_t(machine.ownedMemoryMB), "internet_benchmark_record_initial_capacity");

  // A container holds resources on the machine.
  machine.memoryMB_available -= 4096;
  machine.storageMB_available -= 1024;
  const int32_t heldMemory = machine.memoryMB_available;
  const int32_t heldStorage = machine.storageMB_available;

  MachineHardwareProfile measured = unmeasured;
  measured.network.internet.attempted = true;
  measured.network.internet.latencyMs = 12;
  measured.network.internet.downloadMbps = 940;
  measured.network.internet.uploadMbps = 880;
  suite.expect(prodigyMachineHardwareDiffersOnlyInNetwork(machine.hardware, measured), "internet_benchmark_record_detects_benchmark_only_refresh");
  prodigyApplyHardwareProfileToMachine(machine, measured);
  suite.expect(machine.hardware.network.internet.downloadMbps == 940, "internet_benchmark_record_applies_refresh");
  suite.expect(machine.memoryMB_available == heldMemory && machine.storageMB_available == heldStorage,
               "internet_benchmark_record_refresh_preserves_live_accounting");

  // A restarted Neuron reports inventory before it re-measures.
  MachineHardwareProfile restarted = unmeasured;
  restarted.collectedAtMs = 5678;
  prodigyApplyHardwareProfileToMachine(machine, restarted);
  suite.expect(machine.hardware.collectedAtMs == 5678 && machine.hardware.network.internet.downloadMbps == 940,
               "internet_benchmark_record_retains_measurement_across_neuron_restart");

  // A newer failed attempt replaces it as unknown.
  MachineHardwareProfile failed = machine.hardware;
  failed.network.internet = {};
  failed.network.internet.attempted = true;
  failed.network.internet.failure.assign("speedtest failed");
  prodigyApplyHardwareProfileToMachine(machine, failed);
  suite.expect(prodigyMachineInternetBenchmarkMeasured(machine.hardware.network.internet) == false, "internet_benchmark_record_failed_refresh_is_unknown");

  // Brain failover: the authoritative topology round-trips the measurement and
  // a restoring Brain seeds it before the Neuron reports.
  ClusterTopology topology = {};
  ClusterMachine& clusterMachine = topology.machines.emplace_back();
  prodigyApplyHardwareProfileToClusterMachine(clusterMachine, measured);
  prodigyStripMachineHardwareCapturesFromClusterTopology(topology);
  String serialized = {};
  BitseryEngine::serialize(serialized, topology);
  ClusterTopology restored = {};
  suite.expect(BitseryEngine::deserializeSafe(serialized, restored) && restored.machines.size() == 1, "internet_benchmark_topology_roundtrip");
  suite.expect(restored.machines[0].hardware.network.internet.downloadMbps == 940 &&
                   prodigyMachineInternetBenchmarkMeasured(restored.machines[0].hardware.network.internet),
               "internet_benchmark_topology_persists_measurement");

  Machine failoverMachine = {};
  prodigySeedMachineHardwareFromClusterMachine(failoverMachine, restored.machines[0]);
  prodigyApplyHardwareProfileToMachine(failoverMachine, unmeasured);
  suite.expect(failoverMachine.hardware.inventoryComplete && failoverMachine.hardware.network.internet.downloadMbps == 940 &&
                   failoverMachine.hasInternetAccess,
               "internet_benchmark_failover_keeps_measurement_until_neuron_remeasures");
}

// Answers like a drive: each command by the page or table it names.
class RecordedDrive final : public ProdigyDriveCommands {
public:

  using Block = std::array<uint8_t, 512>;
  std::map<uint32_t, Block> blocks; // ATA: command << 16 | log << 8 | page. SAS and NVMe: the page.
  uint32_t commands = 0;

  static void put(Block& block, size_t at, uint64_t value, size_t bytes)
  {
    for (size_t index = 0; index < bytes; ++index) block[at + index] = uint8_t(value >> (8 * index));
  }

  // statistics: the pages of the Device Statistics log.
  void identify(std::string model, bool logs, std::initializer_list<uint8_t> statistics = {}, bool smart = true, std::string firmware = "")
  {
    blocks.clear();
    Block& block = blocks[0xEC << 16];
    firmware.resize(8, ' ');
    model.resize(40, ' ');
    const std::string text = firmware + model;
    for (size_t at = 0; at < text.size(); at += 2)
    {
      block[46 + at] = uint8_t(text[at + 1]);
      block[47 + at] = uint8_t(text[at]);
    }
    put(block, 168, logs ? 0x4063 : 0x4043, 2);
    put(block, 170, smart ? 0x7469 : 0x7468, 2);
    if (smart) attributes({});
    if (logs) put(blocks[0x2F << 16], 8, statistics.size() == 0 ? 0 : 8, 2);
    if (statistics.size() == 0) return;
    Block& list = blocks[0x2F << 16 | 0x0400];
    list[0] = 1;
    list[8] = uint8_t(statistics.size());
    std::copy(statistics.begin(), statistics.end(), list.begin() + 9);
  }

  void statistic(uint8_t page, size_t at, uint64_t value, uint8_t flags = 0xC0)
  {
    Block& block = blocks[0x2F << 16 | 0x0400 | page];
    block[0] = 1;
    block[2] = page;
    put(block, at, value, 6);
    block[at + 7] = flags;
  }

  struct Attribute {
    uint8_t id, normalized;
    uint32_t raw = 0;
  };

  // SMART READ DATA
  void attributes(std::initializer_list<Attribute> values, uint8_t checksumError = 0)
  {
    Block& block = blocks[0xB0 << 16];
    block = {};
    size_t at = 2;
    for (const auto& [id, normalized, raw] : values)
    {
      block[at] = id;
      block[at + 3] = normalized;
      put(block, at + 5, raw, 4);
      at += 12;
    }
    uint8_t sum = 0;
    for (uint8_t byte : block) sum = uint8_t(sum + byte);
    block[511] = uint8_t(0 - sum + checksumError);
  }

  bool nvmeLog(uint8_t page, std::span<uint8_t> data) override
  {
    return answer(page, data) > 0;
  }

  int scsi(std::span<const uint8_t> command, std::span<uint8_t> data) override
  {
    commands += 1;
    if (command[0] == 0x4D) return answer(command[2] & 0x3F, data);
    // Only reads: PIO data-in, one block of 512 bytes, from the drive.
    if (command.size() != 16 || command[0] != 0x85 || (command[1] >> 1) != 4 || command[2] != 0x0E || command[6] != 1) return -1;
    switch (command[14])
    {
      case 0xEC: return answer(0xEC << 16, data);
      case 0x2F: return (command[1] & 1) == 1 ? answer(0x2F << 16 | uint32_t(command[8]) << 8 | command[10], data) : -1;
      case 0xB0: return command[4] == 0xD0 && command[10] == 0x4F && command[12] == 0xC2 ? answer(0xB0 << 16, data) : -1;
      default: return -1;
    }
  }

private:

  int answer(uint32_t key, std::span<uint8_t> data) const
  {
    const auto block = blocks.find(key);
    if (block == blocks.end()) return -1;
    std::copy_n(block->second.begin(), data.size(), data.begin());
    return int(data.size());
  }
};

static void testDiskWearReading(TestSuite& suite)
{
  constexpr uint64_t terabyte = 1'000'000'000'000ULL;
  RecordedDrive drive;
  MachineDiskWear wear;
  {
    suite.expect(prodigyReadNVMeWear(drive, wear) == MachineDiskWear::silent, "disk_wear_nvme_refusal_is_unknown");
    RecordedDrive::Block& log = drive.blocks[0x02];
    log = {};
    suite.expect(prodigyReadNVMeWear(drive, wear) == prodigyDriveTellsNoWear, "disk_wear_nvme_empty_log_is_unknown");
    log[3] = 100;
    log[4] = 10;
    log[5] = 104;
    RecordedDrive::put(log, 48, 1'953'125'000, 8);
    RecordedDrive::put(log, 128, 9000, 8);
    suite.expect(prodigyReadNVMeWear(drive, wear).empty() && wear.usedPercent == 104 && wear.writtenBytes == 1000 * terabyte && !wear.spareLow && !wear.failing(),
                 "disk_wear_nvme_reads_percent_and_bytes");
    log[0] = 0x0F;
    suite.expect(prodigyReadNVMeWear(drive, wear).empty() && wear.spareLow && wear.unreliable && wear.readOnly, "disk_wear_nvme_reads_warnings");
    log[0] = 0x02;
    suite.expect(prodigyReadNVMeWear(drive, wear).empty() && !wear.spareLow && !wear.failing(), "disk_wear_nvme_ignores_temperature");
  }

  // Reads the drive afresh. -1 when it gives no figure.
  std::string_view reason;
  const auto used = [&](uint32_t sectorBytes = 512) {
    wear = {};
    reason = prodigyReadATAWear(drive, sectorBytes, wear);
    return reason.empty() ? int(wear.usedPercent) : -1;
  };
  const auto silent = [&] { return used() == -1 && reason == MachineDiskWear::silent; };
  const auto tellsNothing = [&] { return used() == -1 && reason == prodigyDriveTellsNoWear; };
  {
    // A data center SATA drive: the standard's own statistics.
    drive.blocks.clear();
    suite.expect(silent(), "disk_wear_sata_refusal_is_unknown");
    drive.identify("Micron_5300_MTFDDAK960TDS", true, {0, 1, 7});
    drive.statistic(7, 8, 37);
    drive.statistic(1, 16, 20'000);
    drive.statistic(1, 24, 976'562'500'000);
    drive.attributes({{9, 99}, {202, 63}});
    suite.expect(used() == 37 && wear.writtenBytes == 500 * terabyte, "disk_wear_sata_reads_device_statistics");
    suite.expect(used(4096) == 37 && wear.writtenBytes == 4000 * terabyte, "disk_wear_sata_counts_logical_sectors");
    // What was refused is asked again, and never made up from another figure.
    for (const uint32_t refused : {0xEC << 16, 0x2F << 16, 0x2F << 16 | 0x0400, 0x2F << 16 | 0x0407, 0xB0 << 16})
    {
      const auto kept = drive.blocks;
      drive.blocks.erase(refused);
      suite.expect(silent(), "disk_wear_sata_one_refused_command_is_unknown");
      drive.blocks = kept;
    }
    drive.blocks.erase(0x2F << 16 | 0x0401);
    suite.expect(used() == 37 && wear.writtenBytes == 0, "disk_wear_sata_total_can_be_missing");
    // Some drives tell their hours only in the maker's table.
    drive.statistic(1, 16, 0, 0);
    suite.expect(used() == 37 && wear.writtenBytes == 0, "disk_wear_sata_total_without_hours_is_not_told");
    drive.statistic(1, 24, 976'562'500'000);
    drive.attributes({{9, 99, 20'000}, {202, 63}});
    suite.expect(used() == 37 && wear.writtenBytes == 500 * terabyte, "disk_wear_sata_reads_the_hours_from_the_attributes");
    drive.attributes({{9, 99, 200}, {202, 63}});
    suite.expect(used() == 37 && wear.writtenBytes == 0, "disk_wear_sata_checks_the_total_against_those_hours");
    // Supported but without a valid value: the maker's attribute is left.
    drive.statistic(7, 8, 0, 0x80);
    drive.attributes({{202, 81}});
    suite.expect(used() == 19, "disk_wear_sata_falls_back_to_the_makers_attribute");
    drive.attributes({{9, 99}});
    suite.expect(tellsNothing(), "disk_wear_sata_invalid_statistic_is_unknown");
  }
  {
    // Totals that are none, from real drives.
    drive.identify("CT1000MX500SSD4", true, {1, 7});
    drive.statistic(7, 8, 11);
    drive.attributes({{202, 89}});
    drive.statistic(1, 16, 21'000);
    drive.statistic(1, 24, 1'491'510'045);
    suite.expect(used() == 11 && wear.writtenBytes == 0, "disk_wear_sata_total_that_starts_over_is_not_told");
    drive.statistic(1, 24, 0xFFFFFFFFFFFF);
    suite.expect(used() == 11 && wear.writtenBytes == 0, "disk_wear_sata_total_of_all_ones_is_not_told");
    drive.statistic(1, 16, 9'000);
    drive.statistic(1, 24, 67'865'000'000'000);
    suite.expect(used() == 11 && wear.writtenBytes == 0, "disk_wear_sata_total_faster_than_sata_is_not_told");
  }
  {
    // Micron's older drives: only the attribute tells, and it goes on below 0
    // past the rated life.
    drive.identify("Micron_M500_MTFDDAK960MAV", true, {1, 7});
    drive.statistic(7, 8, 2);
    drive.attributes({{202, 193}});
    suite.expect(used() == 163, "disk_wear_sata_micron_past_its_life");
    drive.identify("M4-CT064M4SSD2", true, {1, 7});
    drive.statistic(7, 8, 40);
    drive.attributes({{202, 99}});
    suite.expect(used() == 1, "disk_wear_sata_micron_statistic_too_high");
    drive.identify("MTFDDAK256MAY-1AH1ZABHA", true, {1, 7});
    drive.statistic(7, 8, 12);
    drive.attributes({{173, 49}});
    suite.expect(used() == 51, "disk_wear_sata_micron_by_its_erases");
    drive.identify("Micron_M550_MTFDDAK256MAY", true, {1, 7});
    drive.statistic(7, 8, 12);
    drive.attributes({{9, 99}});
    suite.expect(tellsNothing(), "disk_wear_sata_micron_statistic_alone_is_unknown");
    drive.identify("ADATA SP920SS", true, {1, 7}, true, "MU02");
    drive.statistic(7, 8, 3);
    drive.attributes({{202, 61}});
    suite.expect(used() == 39, "disk_wear_sata_micron_under_another_name");
    // Micron's drives for Dell: 202 counts spare blocks.
    drive.identify("MTFDDAK960TDS", true, {1, 7});
    drive.statistic(7, 8, 4);
    drive.attributes({{202, 15}, {245, 96}});
    suite.expect(used() == 4, "disk_wear_sata_micron_for_dell");
    // SandForce: the statistic is always 255. Elsewhere it is the most there is.
    drive.identify("INTEL SSDSC2CW240A3", true, {1, 7});
    drive.statistic(7, 8, 255);
    drive.attributes({{233, 97}});
    suite.expect(used() == 3, "disk_wear_sata_statistic_of_255_is_none");
    drive.identify("KINGSTON SKC300S37A240G", true, {1, 7});
    drive.statistic(7, 8, 255);
    drive.attributes({{231, 97}});
    suite.expect(tellsNothing(), "disk_wear_sata_statistic_of_255_alone_is_unknown");
    drive.identify("SanDisk SSD U110 16GB", true, {7});
    drive.statistic(7, 8, 255);
    suite.expect(used() == 255, "disk_wear_sata_statistic_of_255_past_the_life");
    // Statistics that count down, or tell something else.
    for (const auto& [model, firmware] : std::initializer_list<std::pair<const char *, const char *>> {{"SSSTC CVB-8D128-HP", "FG2110A"}, {"2.5\" SATA SSD 3TG6-P", "A19307"}, {"Patriot P220 256GB", "HDFE1234"}})
    {
      drive.identify(model, true, {7}, true, firmware);
      drive.statistic(7, 8, 99);
      suite.expect(tellsNothing(), "disk_wear_sata_unsound_statistic_is_unknown");
    }
    // The wear of the most used block alone. The attribute has the drive's.
    drive.identify("P4-960", true, {7}, true, "SN3060");
    drive.statistic(7, 8, 163);
    drive.attributes({{206, 200, 11}, {207, 200, 1226}, {208, 200, 79}, {231, 91, 2309}});
    suite.expect(used() == 9, "disk_wear_sata_statistic_of_one_block_is_none");
    drive.attributes({{206, 200, 11}, {207, 200, 1226}, {208, 200, 79}});
    suite.expect(used() == 163, "disk_wear_sata_statistic_of_one_block_alone_is_kept");
    drive.attributes({{206, 1, 11}, {207, 1, 1226}, {208, 1, 79}, {231, 91, 2309}});
    suite.expect(used() == 163, "disk_wear_sata_other_makers_use_those_attributes_too");
    drive.blocks.erase(0xB0 << 16);
    suite.expect(silent(), "disk_wear_sata_refused_table_of_any_maker_is_unknown");
    drive.identify("KINGSTON SA400S37480G", true, {7}, true, "S3401103");
    drive.statistic(7, 8, 105);
    drive.attributes({{231, 54, 54}});
    suite.expect(used() == 46, "disk_wear_sata_kingston_statistic_of_one_block_is_none");
    // The same model with another controller: 0 again after the end.
    drive.identify("KINGSTON SA400S37120G", true, {7}, true, "SBFK61K1");
    drive.statistic(7, 8, 92);
    drive.attributes({{231, 100, 7}}, 1);
    suite.expect(used() == 92, "disk_wear_sata_kingston_near_its_end");
    drive.statistic(7, 8, 0);
    drive.attributes({{231, 100, 0}});
    suite.expect(used() == 100, "disk_wear_sata_kingston_past_its_end");
    drive.attributes({{231, 100, 99}});
    suite.expect(used() == 0, "disk_wear_sata_kingston_that_is_new");
    drive.identify("KINGSTON SUV500120G", true, {7}, true, "003056RI");
    drive.statistic(7, 8, 0);
    drive.attributes({{231, 100, 0}});
    suite.expect(used() == 0, "disk_wear_sata_other_kingston_that_is_new");
    drive.identify("LITEON CV1-8B128-HP", true, {7}, true, "4835T04");
    drive.statistic(7, 8, 11);
    suite.expect(used() == 11, "disk_wear_sata_sound_statistic_of_the_same_maker");
    // Intel's drives for Dell: 233 counts writes and stays at 100.
    drive.identify("INTEL SSDSC2BB160G4T", true);
    drive.attributes({{233, 100}, {245, 27}});
    suite.expect(used() == 73, "disk_wear_sata_intel_for_dell");
  }
  {
    drive.identify("SAMSUNG MZ7LM960HCHP-00003", false);
    drive.statistic(7, 8, 99); // must not be asked for: IDENTIFY says there are no logs
    drive.attributes({{177, 88}});
    suite.expect(used() == 12 && wear.writtenBytes == 0, "disk_wear_sata_without_logs_uses_the_attribute");
    drive.attributes({{177, 88}}, 1);
    suite.expect(silent(), "disk_wear_sata_damaged_table_is_unknown");
    drive.attributes({{177, 200}});
    suite.expect(tellsNothing(), "disk_wear_sata_impossible_value_is_unknown");
    drive.identify("SAMSUNG MZ7LM960HCHP-00003", false, {}, false);
    suite.expect(tellsNothing(), "disk_wear_sata_smart_switched_off_is_unknown");
    drive.identify("SAMSUNG MZ7LM960HCHP-00003", true, {7});
    drive.statistic(7, 8, 0);
    drive.attributes({{177, 86}});
    suite.expect(used() == 14, "disk_wear_sata_the_higher_figure_counts");
    // Samsung's drives for IBM and Lenovo have 177 for something else.
    drive.identify("MZ7LM960HCHP-000M3   00LY411 00LY407IBM", true, {7});
    drive.statistic(7, 8, 1);
    drive.attributes({{173, 98}, {177, 50}, {231, 98}});
    suite.expect(used() == 2, "disk_wear_sata_samsung_for_ibm");
    // Another maker's 177 is something else.
    drive.identify("TOSHIBA THNSN8960PCSE", false);
    drive.attributes({{177, 88}});
    suite.expect(tellsNothing(), "disk_wear_sata_unlisted_maker_is_unknown");
  }
  {
    drive.blocks.clear();
    wear = {};
    suite.expect(prodigyReadSCSIWear(drive, wear) == MachineDiskWear::silent, "disk_wear_sas_refusal_is_unknown");
    drive.blocks[0] = {0, 0, 0, 3, 0, 0x0D, 0x2F};
    suite.expect(prodigyReadSCSIWear(drive, wear) == prodigyDriveTellsNoWear, "disk_wear_sas_without_the_page_is_unknown");
    drive.blocks[0] = {0, 0, 0, 4, 0, 0x0D, 0x11, 0x2F};
    suite.expect(prodigyReadSCSIWear(drive, wear) == MachineDiskWear::silent, "disk_wear_sas_refused_page_is_unknown");
    drive.blocks[0x11] = {0x11, 0, 0, 8, 0, 1, 3, 4, 0, 0, 0, 42};
    suite.expect(prodigyReadSCSIWear(drive, wear).empty() && wear.usedPercent == 42, "disk_wear_sas_reads_percent");
  }
}

static void testDiskWearOfWhichDisks(TestSuite& suite)
{
  using Kind = MachineDiskKind;
  using Bus = MachineDiskBus;
  enum class Told { asked, unknown, untracked };
  struct Attached {
    std::string vendor, driver;
    uint32_t channel = 0;
    bool device = true, present = true;
  };
  const auto told = [](std::string name, Attached to, std::string model, Kind kind, Bus bus) {
    ProdigyDiskWearReading disk = {};
    disk.name = name;
    disk.model = model;
    disk.kind = kind;
    disk.bus = bus;
    const bool asked = prodigyDiskTellsWear(disk, {to.present, to.device, to.vendor, to.driver, to.channel, ""});
    return asked && disk.wear.reason.size() == 0 ? Told::asked : disk.wear.applies ? Told::unknown : Told::untracked;
  };
  suite.expect(told("sda", {"ATA     ", "ahci"}, "Micron_5300_MTFDDAK960TDS", Kind::ssd, Bus::sata) == Told::asked, "disk_wear_asks_sata");
  suite.expect(told("nvme0n1", {}, "SAMSUNG MZQL21T9HCJR-00A07", Kind::nvme, Bus::pcie) == Told::asked, "disk_wear_asks_nvme");
  suite.expect(told("sda", {"SEAGATE ", "mpt3sas"}, "XS960SE70045", Kind::ssd, Bus::scsi) == Told::asked, "disk_wear_asks_sas");
  suite.expect(told("sda", {"HP      ", "smartpqi"}, "MO000400JWDKU", Kind::ssd, Bus::scsi) == Told::asked, "disk_wear_asks_a_server_makers_drive");
  suite.expect(told("sdb", {"ATA     ", "megaraid_sas", 0}, "SAMSUNG MZ7LM960HCHP", Kind::ssd, Bus::scsi) == Told::asked, "disk_wear_asks_a_drive_passed_through");
  suite.expect(told("vda", {"0x1af4"}, "", Kind::hdd, Bus::virtio) == Told::untracked, "disk_wear_skips_virtio");
  suite.expect(told("zram0", {"", "", 0, false}, "", Kind::ssd, Bus::unknown) == Told::untracked, "disk_wear_skips_disks_without_a_device");
  suite.expect(told("sda", {"Google  "}, "PersistentDisk", Kind::ssd, Bus::scsi) == Told::untracked, "disk_wear_skips_cloud_scsi_disks");
  suite.expect(told("sda", {"Msft    "}, "Virtual Disk", Kind::ssd, Bus::scsi) == Told::untracked, "disk_wear_skips_hyper_v_disks");
  suite.expect(told("sda", {"QEMU    ", "megaraid_sas", 2}, "QEMU HARDDISK", Kind::ssd, Bus::scsi) == Told::untracked, "disk_wear_skips_disks_behind_an_emulated_controller");
  suite.expect(told("nvme0n1", {}, "Amazon Elastic Block Store", Kind::nvme, Bus::pcie) == Told::untracked, "disk_wear_skips_cloud_nvme_disks");
  suite.expect(told("sdb", {"ATA     ", "ahci"}, "ST4000NM000A", Kind::hdd, Bus::sata) == Told::untracked, "disk_wear_skips_rotating_disks");
  suite.expect(told("sdb", {"HP      ", "hpsa"}, "MM1000FBFVR", Kind::hdd, Bus::scsi) == Told::untracked, "disk_wear_skips_a_server_makers_rotating_disk");
  suite.expect(told("sdc", {"Samsung ", "uas"}, "PSSD T7", Kind::ssd, Bus::usb) == Told::unknown, "disk_wear_behind_usb_is_unknown");
  // A controller often calls its volume a rotating disk.
  for (const auto& [to, model] : std::initializer_list<std::pair<Attached, const char *>> {
           {{"DELL    ", "megaraid_sas", 2}, "PERC H730P Mini"}, {{"Lenovo  ", "megaraid_sas", 2}, "RAID 930-8i-2GB"}, {{"Cisco   ", "megaraid_sas", 2}, "UCSC-MRAID12G"},
           {{"HPE     ", "smartpqi"}, "LOGICAL VOLUME"}, {{"LSI     ", "mpt3sas"}, "Logical Volume"}, {{"Dell    ", "mpt3sas"}, "Virtual Disk"}, {{"ASR8405 ", "aacraid"}, "data"},
           {{"Areca   ", "arcmsr"}, "ARC-1883-VOL#000"}, {{"3ware   ", "(null)"}, "Logical Disk 0"}})
    suite.expect(told("sda", to, model, Kind::hdd, Bus::scsi) == Told::unknown, "disk_wear_behind_a_raid_controller_is_unknown");
}

// Stands in for the process that asks one drive.
static int diskWearTestDrive(int argc, char *argv[])
{
  const std::string_view path = argc > 2 ? argv[2] : "";
  if (!path.starts_with("/dev/test-")) return ProdigyDiskWearReader::answer(argc, argv);
  if (argc != 6 || !ProdigyDiskWearReader::detach(uint32_t(std::atoi(argv[5])))) return EXIT_FAILURE;
  if (path == "/dev/test-hangs") ::pause();
  if (path == "/dev/test-cut-short") return ::write(STDOUT_FILENO, "\nreadAtMs=0 usedPerc", 20) == 20 ? EXIT_SUCCESS : EXIT_FAILURE;
  const char *libraries = std::getenv("LD_LIBRARY_PATH");
  MachineDiskWear wear;
  wear.usedPercent = 41;
  wear.writtenBytes = 5'000'000'000'000'000;
  wear.readOnly = std::string_view(argv[3]) == "scsi" && std::string_view(argv[4]) == "4096" && ::fcntl(3, F_GETFD) < 0;
  wear.unreliable = libraries != nullptr && std::string_view(libraries) == "/a/bundle/lib";
  String figures = {};
  prodigyEncodeDiskWear(wear, figures);
  figures.append("\n"_ctv);
  std::printf("\n%s", figures.c_str());
  return EXIT_SUCCESS;
}

static void testDiskWearProcess(TestSuite& suite)
{
  const auto disk = [](const char *path) {
    ProdigyDiskWearReading out = {};
    out.name = path + 5;
    out.path = path;
    out.sectorBytes = 4096;
    out.kind = MachineDiskKind::ssd;
    return out;
  };
  const char *libraries = std::getenv("LD_LIBRARY_PATH");
  const std::string before = libraries != nullptr ? libraries : "";
  (void)::setenv("LD_LIBRARY_PATH", "/a/bundle/lib", 1);
  ProdigyDiskWearReader reader;
  if (libraries != nullptr) (void)::setenv("LD_LIBRARY_PATH", before.c_str(), 1);
  else (void)::unsetenv("LD_LIBRARY_PATH");
  const auto ask = [&](const char *path) {
    ProdigyDiskWearReading asked = disk(path);
    reader.ask(asked, "scsi");
    return asked.wear;
  };
  const String silent = String(MachineDiskWear::silent);
  const MachineDiskWear told = ask("/dev/test-tells");
  suite.expect(told.measured() && told.usedPercent == 41 && told.writtenBytes == 5'000'000'000'000'000, "disk_wear_process_hands_back_the_figures");
  suite.expect(told.readOnly, "disk_wear_process_gets_its_arguments_and_no_descriptors");
  suite.expect(told.unreliable, "disk_wear_process_finds_the_bundles_libraries");
  suite.expect(ask("/dev/null").reason.equal(silent), "disk_wear_process_of_no_drive_is_unknown");
  suite.expect(ask("/dev/is-not-there").reason.equal(silent), "disk_wear_process_of_a_missing_drive_is_unknown");
  suite.expect(!ask("/dev/test-cut-short").measured(), "disk_wear_process_that_dies_is_unknown");

  using Clock = std::chrono::steady_clock;
  reader.patience = std::chrono::milliseconds(200);
  suite.expect(ask("/dev/test-hangs").reason.equal(silent) && ::waitpid(-1, nullptr, WNOHANG) < 0 && errno == ECHILD, "disk_wear_process_that_hangs_is_no_child");
  Clock::time_point start = Clock::now();
  suite.expect(ask("/dev/test-hangs").reason.equal(silent) && Clock::now() - start < std::chrono::milliseconds(150), "disk_wear_drive_that_hangs_is_asked_once");
  // The process ends itself. Then the drive is asked again.
  ::usleep(1'500'000);
  start = Clock::now();
  suite.expect(ask("/dev/test-hangs").reason.equal(silent) && Clock::now() - start > std::chrono::milliseconds(190), "disk_wear_drive_that_hung_is_asked_again");
  reader.patience = std::chrono::seconds(60);

  // What became of a drive since Prodigy started.
  const ProdigyDiskAttachment first = {true, true, "SEAGATE ", "mpt3sas", 0, "7"};
  ProdigyDiskAttachment now = first;
  const auto read = [&] {
    ProdigyDiskWearReading out = disk("/dev/test-swapped");
    reader.read(out, now);
    return out.wear;
  };
  const MachineDiskWear worn = read();
  suite.expect(worn.measured() && worn.usedPercent == 41, "disk_wear_reads_an_attached_drive");
  now.sequence = "8";
  MachineDiskWear after = read();
  suite.expect(after.applies && !after.measured() && !worn.outlasts(after), "disk_wear_of_a_swapped_drive_is_unknown");
  now = {};
  after = read();
  suite.expect(after.applies && !after.measured() && !worn.outlasts(after), "disk_wear_of_a_drive_that_is_gone_is_unknown");
  now = first;
  suite.expect(read().measured(), "disk_wear_reads_the_first_drive_again");
  ProdigyDiskWearReading made = disk("/dev/test-made-up");
  reader.read(made, {true, false, "", "", 0, "9"});
  suite.expect(!made.wear.applies, "disk_wear_of_a_made_up_disk_is_not_tracked");
  made = disk("/dev/test-made-up");
  reader.read(made, {});
  suite.expect(!made.wear.applies, "disk_wear_of_a_made_up_disk_that_is_gone_is_not_tracked");
}

static void testDiskWearForecast(TestSuite& suite)
{
  constexpr uint64_t terabyte = 1'000'000'000'000ULL;
  constexpr int64_t dayMs = ProdigyDiskWearHistory::dayMs, startMs = 1'800'000'000'000;
  const std::string id = "Micron_5300_MTFDDAK960TDS 2103ABCDEF";
  ProdigyDiskWearHistory history;
  MachineDiskWear wear;
  // Answers whether the file is out of date.
  const auto read = [&](double day, uint64_t terabytes, uint32_t usedPercent) {
    wear = {};
    wear.readAtMs = startMs + int64_t(day * double(dayMs));
    wear.writtenBytes = terabytes * terabyte;
    wear.usedPercent = usedPercent;
    return history.observe(id, wear);
  };
  const auto tells = [&](uint64_t dailyBytes, uint32_t daysLeft) { return wear.dailyBytes == dailyBytes && wear.daysLeft == daysLeft; };

  // A rented server whose former tenant wrote half of it.
  suite.expect(read(0, 505, 50) && tells(0, 0), "disk_wear_first_reading_starts_history");
  suite.expect(!read(1, 508, 52) && tells(0, 0), "disk_wear_one_day_is_no_forecast");
  suite.expect(!read(10, 510, 51) && tells(terabyte / 2, 0), "disk_wear_one_point_is_no_forecast");
  suite.expect(!read(20, 525, 52) && tells(terabyte, 480) && !wear.worn(), "disk_wear_forecasts_from_this_machines_writes");
  suite.expect(read(20, 710, 70) && wear.daysLeft == 30 && wear.worn(), "disk_wear_soon_worn_out_is_worn");

  // The file keeps two readings and reads back what it wrote.
  suite.expect(read(31, 520, 53) && history.drives.size() == 1 && history.drives[0].second.atMs == startMs + 31 * dayMs, "disk_wear_history_keeps_a_second_reading");
  suite.expect(read(61, 580, 59) && history.drives[0].first.atMs == startMs + 31 * dayMs && history.drives[0].second.atMs == startMs + 61 * dayMs, "disk_wear_history_moves_on");
  ProdigyDiskWearHistory restored;
  std::istringstream file(history.text());
  restored.load(file);
  suite.expect(restored.text() == history.text() && restored.drives.size() == 1 && restored.drives[0].id == id, "disk_wear_history_round_trips");
  std::istringstream damaged("12 nonsense\n");
  restored.load(damaged);
  suite.expect(restored.drives.empty(), "disk_wear_history_ignores_a_damaged_file");
  suite.expect(!read(63, 584, 61) && tells(2 * terabyte, 156), "disk_wear_rate_follows_the_last_window");

  // The total only fills in the rate: without it, or with one that went back,
  // the percentage still tells.
  suite.expect(!read(63, 0, 61) && tells(0, 156), "disk_wear_lost_total_keeps_the_forecast");
  suite.expect(!read(63, 1, 61) && tells(0, 156), "disk_wear_total_that_went_back_is_no_rate");
  // Two devices can be one drive.
  suite.expect(read(91, 610, 65) && !read(91, 610, 65) && tells(terabyte, 175), "disk_wear_one_drive_twice_keeps_the_forecast");
  // Another drive, or a clock that was wrong.
  suite.expect(read(92, 611, 12) && tells(0, 0), "disk_wear_percentage_that_went_back_starts_over");
  suite.expect(read(80, 611, 12) && tells(0, 0), "disk_wear_clock_that_went_back_starts_over");
  // Months off, or a clock that was far behind, are no days of few writes.
  suite.expect(read(280, 700, 70) && tells(0, 0), "disk_wear_long_time_off_starts_over");
  suite.expect(!read(284, 740, 74) && tells(10 * terabyte, 26) && !wear.worn(), "disk_wear_forecasts_again_after_a_long_time_off");
  suite.expect(read(312, 1000, 90) && tells(300 * terabyte / 32, 16), "disk_wear_two_days_off_start_nothing_over");

  // The days left jump with each whole point. The warning does not.
  history.drives.clear();
  const auto changes = [&](double days, auto percent) {
    uint32_t count = 0;
    bool worn = false;
    history.drives.clear();
    for (double day = 0; day <= days; day += 0.25)
    {
      (void)read(day, 100, uint32_t(percent(day)));
      count += std::exchange(worn, wear.worn()) != wear.worn();
      std::istringstream saved(history.text()); // Prodigy restarts all the time
      history.load(saved);
    }
    return worn ? int(count) : -int(count);
  };
  suite.expect(changes(20, [](double day) { return 60 + day; }) == 1, "disk_wear_warning_stays");
  suite.expect(changes(20, [](double day) { return 55 + 1.2 * day; }) == 1, "disk_wear_warning_stays_at_another_rate");
  suite.expect(changes(29, [](double day) { return day < 1 ? 60 + 5 * day : 65; }) == 0, "disk_wear_one_busy_day_is_no_warning");

  // One drive on two paths wears 2.5 points a day. Both paths tell the same.
  std::vector<ProdigyDiskWearReading> disks(2);
  for (ProdigyDiskWearReading& disk : disks) disk.model = "SAMSUNG MZILT960HBHQ", disk.serial = "S5G1NE0N";
  const auto days = [&](uint32_t firstPercent, uint32_t secondPercent) {
    history.drives.clear();
    for (int day = 0; day <= 8; day += 2)
    {
      for (ProdigyDiskWearReading& disk : disks)
      {
        disk.wear = {};
        disk.wear.readAtMs = startMs + day * dayMs;
        disk.wear.writtenBytes = uint64_t(100 + day) * terabyte;
      }
      disks[0].wear.usedPercent = firstPercent + uint32_t(day * 5 / 2);
      disks[1].wear.usedPercent = secondPercent + uint32_t(day * 5 / 2);
      disks[1].wear.writtenBytes += 1'000'000'000; // read a little later
      (void)prodigyForecastDiskWear(disks, history);
    }
  };
  days(40, 40);
  suite.expect(history.drives.size() == 1 && disks[0].wear.daysLeft == 16 && disks[0].wear.soon && disks[1].wear.daysLeft == 16 && disks[1].wear.soon && disks[1].wear.dailyBytes == terabyte,
               "disk_wear_forecasts_a_drive_on_two_paths");
  days(40, 41);
  suite.expect(disks[0].wear.soon && disks[1].wear.soon, "disk_wear_forecasts_a_drive_that_moves_on_between_its_paths");
  // One path that is gone takes nothing from the other.
  disks[0].wear = {};
  disks[0].wear.reason.assign(MachineDiskWear::silent);
  disks[1].wear.soon = false;
  (void)prodigyForecastDiskWear(disks, history);
  suite.expect(disks[1].wear.soon && !disks[0].wear.measured() && !disks[0].wear.soon, "disk_wear_forecasts_a_drive_on_the_path_that_is_left");
  // Two drives that share a serial number tell different figures.
  days(40, 10);
  suite.expect(history.drives.empty() && disks[0].wear.daysLeft == 0 && disks[1].wear.daysLeft == 0, "disk_wear_forecasts_no_drives_with_a_shared_serial");
}

static MachineHardwareProfile diskWearTestHardware(uint32_t disks = 2)
{
  MachineHardwareProfile hardware = internetBenchmarkTestHardware();
  hardware.disks.clear();
  for (uint32_t index = 0; index < disks; ++index)
  {
    MachineDiskHardwareProfile& disk = hardware.disks.emplace_back();
    disk.name.assign(std::string("sd") + char('a' + index));
    disk.path.snprintf<"/dev/{}"_ctv>(disk.name);
    disk.model.assign("Micron_5300_MTFDDAK960TDS"_ctv);
    disk.serial.snprintf<"serial-{}"_ctv>(disk.name);
    disk.sizeMB = 915'715;
    disk.captures.push_back(MachineToolCapture {.tool = "smartctl"_ctv, .phase = "inventory"_ctv, .output = "raw"_ctv, .attempted = true, .succeeded = true});
  }
  return hardware;
}

static void testDiskWearMachineRecord(TestSuite& suite)
{
  constexpr uint64_t terabyte = 1'000'000'000'000ULL;
  constexpr uint32_t limit = 512;
  MachineHardwareProfile hardware = diskWearTestHardware();
  MachineDiskWear read, wear;
  suite.expect(!prodigyDiskWearRead(hardware) && prodigyDisksOfUnknownWear("m"_ctv, hardware).empty() && prodigyDescribeWornDisks(hardware, limit).size() == 0,
               "disk_wear_not_read_yet_raises_nothing");

  read.usedPercent = 81;
  read.writtenBytes = 1234 * terabyte + 560'000'000'000;
  read.dailyBytes = 640'000'000'000;
  read.daysLeft = 456;
  read.readAtMs = 1'800'000'000'000;
  prodigySetDiskWear(hardware.disks[0], read);
  MachineDiskWear silent;
  silent.reason.assign(MachineDiskWear::silent);
  prodigySetDiskWear(hardware.disks[1], silent);
  suite.expect(prodigyDiskWearRead(hardware) && prodigyDiskWear(hardware.disks[0], wear) && wear.measured() && wear.usedPercent == 81 && wear.writtenBytes == read.writtenBytes &&
                   wear.dailyBytes == read.dailyBytes && wear.daysLeft == 456 && wear.readAtMs == read.readAtMs && wear.sameFinding(read),
               "disk_wear_capture_round_trips");
  suite.expect(prodigyDescribeWornDisks(hardware, limit).equals("Nearly worn out: sda has 81% of its rated writes used, 1234.5 TB written, 640 GB a day, about 456 days left. Replace the machine"_ctv),
               "disk_wear_names_the_worn_drive");
  suite.expect(prodigyDisksOfUnknownWear("10.0.0.5"_ctv, hardware) == "10.0.0.5 sdb", "disk_wear_names_the_silent_drive");

  // It reaches the Brain and the cluster report, unlike the raw captures.
  MachineHardwareProfile sent = hardware;
  prodigyStripMachineHardwareCapturesForBrainTransport(sent);
  prodigyStripMachineHardwareCapturesForClusterReport(sent);
  suite.expect(sent.disks[0].captures.size() == 1 && prodigyDiskWear(sent.disks[0], wear) && wear.usedPercent == 81, "disk_wear_survives_report_strip");
  String text = {};
  prodigyStringifyMachineHardwareProfile(sent, text, 0);
  suite.expect(stringContains(text, "wear: 81% of its rated writes used, 1234.5 TB written, 640 GB a day, about 456 days left"), "disk_wear_report_shows_the_figures");
  suite.expect(stringContains(text, "wear: unknown, the drive did not answer"), "disk_wear_report_says_when_it_cannot_tell");
  suite.expect(!stringContains(text, "usedPercent="), "disk_wear_report_hides_the_raw_capture");

  // The durable topology never holds it.
  ClusterTopology topology = {};
  topology.machines.emplace_back().hardware = hardware;
  prodigyStripMachineHardwareCapturesFromClusterTopology(topology);
  suite.expect(topology.machines[0].hardware.disks.size() == 2 && topology.machines[0].hardware.disks[0].captures.empty(), "disk_wear_stays_out_of_the_topology");

  // A drive keeps its reading when its device name changes, not when it is another.
  MachineHardwareProfile renamed = diskWearTestHardware();
  std::swap(renamed.disks[0].serial, renamed.disks[1].serial);
  renamed.disks[0].serial.assign("replacement"_ctv);
  suite.expect(prodigyCopyDiskWear(hardware, renamed, false) && !prodigyDiskWear(renamed.disks[0], wear) && prodigyDiskWear(renamed.disks[1], wear) && wear.usedPercent == 81,
               "disk_wear_follows_the_drive");

  // Two disks can have one serial number. Each keeps what it told.
  MachineHardwareProfile twins = diskWearTestHardware(), same = {};
  twins.disks[1].serial = twins.disks[0].serial;
  read.usedPercent = 95;
  prodigySetDiskWear(twins.disks[1], read);
  read.usedPercent = 5;
  prodigySetDiskWear(twins.disks[0], read);
  same = twins;
  suite.expect(prodigyCopyDiskWear(twins, same, true) && same == twins && prodigyDiskWear(same.disks[1], wear) && wear.usedPercent == 95, "disk_wear_of_twins_stays_apart");
  read.usedPercent = 81;

  // Silence hides a reading only once it lasts. Any other finding counts at once.
  constexpr int64_t hourMs = 60LL * 60 * 1000;
  silent.readAtMs = read.readAtMs + 47 * hourMs;
  suite.expect(read.outlasts(silent), "disk_wear_outlasts_a_silent_day");
  silent.readAtMs += 2 * hourMs;
  suite.expect(!read.outlasts(silent), "disk_wear_lasting_silence_is_unknown");
  silent.readAtMs = read.readAtMs - hourMs;
  suite.expect(!read.outlasts(silent), "disk_wear_reading_from_the_future_does_not_stay");
  silent.readAtMs = read.readAtMs + hourMs;
  suite.expect(!silent.outlasts(silent) && !read.outlasts(read), "disk_wear_only_silence_is_waited_out");
  silent.reason.assign("another drive is in its place"_ctv);
  suite.expect(!read.outlasts(silent), "disk_wear_of_another_drive_does_not_stay");

  read.usedPercent = 12;
  read.daysLeft = 0;
  suite.expect(!read.worn() && !read.failing(), "disk_wear_young_drive_is_fine");
  read.spareLow = true;
  suite.expect(read.worn() && !read.failing(), "disk_wear_low_spare_is_worn");
  read.spareLow = false;
  read.readOnly = true;
  prodigySetDiskWear(hardware.disks[0], read);
  suite.expect(prodigyDescribeWornDisks(hardware, limit).size() == 0 &&
                   prodigyDescribeFailingDisks(hardware, limit).equals("Failing: sda has 12% of its rated writes used, 1234.5 TB written, 640 GB a day, the drive no longer accepts writes. Replace the machine"_ctv),
               "disk_wear_failing_drive_is_not_called_worn");
  silent.applies = false;
  silent.reason.assign("a virtual disk has no write limit of its own"_ctv);
  suite.expect(prodigyDescribeDiskWear(silent).equals("not tracked, a virtual disk has no write limit of its own"_ctv), "disk_wear_virtual_disk_is_not_tracked");
  prodigySetDiskWear(hardware.disks[1], silent);
  suite.expect(prodigyDisksOfUnknownWear("m"_ctv, hardware).empty(), "disk_wear_virtual_disk_is_not_unknown");

  // An issue holds 512 bytes. What doesn't fit is counted, not cut.
  MachineHardwareProfile many = diskWearTestHardware(8);
  read = {};
  read.usedPercent = 88;
  read.writtenBytes = 4321 * terabyte;
  read.dailyBytes = 3 * terabyte;
  read.daysLeft = 44;
  for (MachineDiskHardwareProfile& disk : many.disks) prodigySetDiskWear(disk, read);
  const String worn = prodigyDescribeWornDisks(many, limit);
  suite.expect(worn.size() <= limit && stringContains(worn, "Nearly worn out: sda has 88%") && stringContains(worn, "; and 4 more drives, see clusterReport. Replace the machine"),
               "disk_wear_counts_the_worn_drives_that_do_not_fit");
  std::vector<std::string> machines;
  for (uint32_t index = 0; index < 40; ++index) machines.push_back("10.128.15." + std::to_string(200 - index) + " sda, sdb");
  const String unknown = prodigyDescribeUnknownWear(machines, limit);
  suite.expect(unknown.size() <= limit && unknown.size() > limit - 40 && stringContains(unknown, "Unknown wear: 10.128.15.161 sda, sdb; 10.128.15.162") &&
                   stringContains(unknown, " more machines, see clusterReport. Prodigy can't warn before these drives wear out"),
               "disk_wear_counts_the_machines_that_do_not_fit");
  suite.expect(prodigyUnknownWearOf("10.128.15.162"_ctv, unknown) == "10.128.15.162 sda, sdb" && prodigyUnknownWearOf("10.128.15.161"_ctv, unknown) == "10.128.15.161 sda, sdb" &&
                   prodigyUnknownWearOf("10.128.15.16"_ctv, unknown).empty() && prodigyUnknownWearLeavesOut(unknown),
               "disk_wear_finds_a_machine_in_an_earlier_issue");
  machines.assign(1, "10.0.0.5 sdb");
  const String one = prodigyDescribeUnknownWear(machines, limit);
  suite.expect(prodigyUnknownWearOf("10.0.0.5"_ctv, one) == "10.0.0.5 sdb" && !prodigyUnknownWearLeavesOut(one), "disk_wear_finds_the_only_machine_in_an_earlier_issue");
  machines.assign(1, "10.0.0.5 " + std::string(limit, 'x'));
  suite.expect(prodigyDescribeUnknownWear(machines, limit).equals("Unknown wear: 1 machine, see clusterReport. Prodigy can't warn before these drives wear out"_ctv),
               "disk_wear_names_none_when_none_fits");
}

static void testLspciGpuInventory(TestSuite& suite)
{
  // A server's management chip, two graphics cards and a network controller,
  // as "lspci -D -mm" prints them.
  const String output =
      "0000:02:00.0 \"VGA compatible controller\" \"ASPEED Technology, Inc.\" \"ASPEED Graphics Family\" -r41 \"Super Micro Computer Inc\" \"Device 1b0a\"\n"
      "0000:03:00.0 \"VGA compatible controller\" \"Advanced Micro Devices, Inc. [AMD/ATI]\" \"Navi 21 [Radeon RX 6800]\" -rc3 \"\" \"\"\n"
      "0000:41:00.0 \"3D controller\" \"NVIDIA Corporation\" \"GA102GL [A10]\" -ra1 \"NVIDIA Corporation\" \"Device 1482\"\n"
      "0000:c1:00.0 \"Ethernet controller\" \"Broadcom Inc.\" \"BCM57414\" -r01 \"\" \"\"\n"_ctv;

  Vector<MachineGpuHardwareProfile> gpus = {};
  prodigyParseLspciGpuInventory(output, [](const String& busAddress) -> bool { return busAddress != "0000:02:00.0"_ctv; }, gpus);
  suite.expect(gpus.size() == 1 && gpus[0].busAddress == "0000:03:00.0"_ctv &&
                   gpus[0].vendor == "Advanced Micro Devices, Inc. [AMD/ATI]"_ctv &&
                   gpus[0].model == "Navi 21 [Radeon RX 6800]"_ctv,
               "gpu_inventory_lspci_keeps_only_adapters_a_container_can_be_given");

  gpus.clear();
  prodigyParseLspciGpuInventory(output, [](const String&) -> bool { return false; }, gpus);
  suite.expect(gpus.empty(), "gpu_inventory_lspci_ignores_adapters_without_a_render_node");
}

static void testNvidiaInventoryCreatesUnifiedMemoryDevice(TestSuite& suite)
{
  if (::access("/dev/nvidia-uvm", F_OK) == 0) return;

  // Stand-ins for the driver's two tools, found through the login profile.
  namespace fs = std::filesystem;
  std::string directory = prodigyTestScratchTemplate("prodigy-nvidia-inventory-XXXXXX");
  const bool created = ::mkdtemp(directory.data()) != nullptr;
  suite.expect(created, "gpu_inventory_nvidia_fixture_created");
  if (created == false) return;
  const auto write = [&](const char *name, const std::string& text) {
    const std::string path = directory + "/" + name;
    std::ofstream(path) << text;
    fs::permissions(path, fs::perms::owner_all);
  };
  write(".profile", "PATH=" + directory + ":$PATH\nexport PATH\n");
  write("nvidia-smi", "#!/bin/sh\necho '00000000:41:00.0, NVIDIA A10, 23028'\n");
  write("nvidia-modprobe", "#!/bin/sh\necho \"$@\" > " + directory + "/asked\n");

  const char *savedHome = std::getenv("HOME");
  const std::string home = savedHome ? savedHome : "";
  ::setenv("HOME", directory.c_str(), 1);
  ProdigyMachineHardwareCollectorOptions options = {};
  options.allowLocalCommands = true;
  Vector<MachineGpuHardwareProfile> gpus = {};
  prodigyCollectGpuInventory(gpus, options);
  if (savedHome) ::setenv("HOME", home.c_str(), 1);
  else ::unsetenv("HOME");

  std::string asked;
  std::getline(std::ifstream(directory + "/asked"), asked);
  suite.expect(gpus.size() == 1 && gpus[0].memoryMB == 23028, "gpu_inventory_nvidia_smi_reports_the_card");
  suite.expect(asked == "--unified-memory --create-nvidia-device-file=0", "gpu_inventory_creates_the_device_cuda_needs");
  std::error_code ignored;
  fs::remove_all(directory, ignored);
}

static void testHardwareProbeDeadline(TestSuite& suite)
{
  String output, failure;
  int status = 0;
  constexpr uint32_t deadlineMs = 250;
  const int64_t start = prodigyMonotonicNs();
  // The sleeper holds stdout and inherits ignored TERM. Its own limit
  // keeps a regression from wedging the test runner.
  const bool ok = prodigyRunBlockingLocalCommandCaptureStdout(
      "trap '' TERM; sleep 4 & printf %s $!; wait"_ctv, output, &status, &failure, deadlineMs);
  suite.expect(prodigyMonotonicNs() - start < (deadlineMs + 2000LL) * 1'000'000,
               "hardware_probe_bounds_wait_for_inherited_stdout");
  suite.expect(!ok && status == -1 && stringContains(failure, "timed out"),
               "hardware_probe_reports_timeout");
  const pid_t child = std::atoi(output.c_str());
  for (int i = 0; i < 50 && !prodigyProcessFinished(child); ++i) ::usleep(10'000);
  suite.expect(child > 1 && prodigyProcessFinished(child), "hardware_probe_kills_pipe_holder");

  suite.expect(prodigyRunBlockingLocalCommandCaptureStdout("printf next"_ctv, output, &status, &failure) &&
                   output == "next"_ctv && status == 0 && failure.size() == 0,
               "hardware_probe_runs_again_after_timeout");
  const int64_t closed = prodigyMonotonicNs();
  suite.expect(!prodigyRunBlockingLocalCommandCaptureStdout("exec 1>&-; sleep 4"_ctv, output, &status, &failure, deadlineMs) &&
                   stringContains(failure, "timed out") && prodigyMonotonicNs() - closed < (deadlineMs + 2000LL) * 1'000'000,
               "hardware_probe_bounds_wait_after_eof");
  suite.expect(prodigyRunBlockingLocalCommandCaptureStdout("head -c 262144 /dev/zero"_ctv, output) &&
                   output.size() == 262144, "hardware_probe_drains_more_than_pipe_capacity");
  suite.expect(prodigyRunBlockingLocalCommandCaptureStdout(":"_ctv, output) && output.size() == 0,
               "hardware_probe_accepts_empty_output");

  MachineHardwareProfile hardware = {};
  hardware.cpu.logicalCores = 1;
  hardware.memory.totalMB = 1024;
  prodigyRecordMachineToolCapture(hardware.captures, "lsblk"_ctv, "inventory"_ctv, {}, {}, true, false, -1, failure);
  prodigyRecordMachineToolCapture(hardware.network.captures, "ip"_ctv, "addr-show"_ctv, {}, {}, true, false, -1, failure);
  prodigyDescribeIncompleteHardwareInventory(hardware, false, false);
  suite.expect(hardware.inventoryFailure == "hardware inventory incomplete: storage unknown network addressing unknown"_ctv,
               "hardware_probe_failure_reports_unknown_inventory");
}

static void testLateHardwareProbeReaping(TestSuite& suite)
{
  prodigyEnsureMachineHardwareCommandSigchldWaitable();
  for (unsigned run = 0; run < 2; ++run)
  {
    const pid_t child = ::fork();
    if (!child)
    {
      ::usleep(300'000);
      ::_exit(0);
    }
    suite.expect(child > 0, "late_probe_child_started");
    if (child < 0) return;
    prodigyReapHardwareCommandLater(child);
    const int64_t deadline = prodigyMonotonicNs() + 2'000'000'000;
    while (prodigyTestKill(child, 0) == 0 && prodigyMonotonicNs() < deadline) ::usleep(10'000);
    // A zombie still answers signal zero.
    const bool gone = prodigyTestKill(child, 0) < 0 && errno == ESRCH;
    suite.expect(gone, run == 0 ? "late_probe_is_reaped" : "late_probe_reaper_restarts");
    if (!gone)
    {
      (void)::waitpid(child, nullptr, WNOHANG);
      return;
    }
  }
}

static void testUnansweredProbeKeepsInventoryIncomplete(TestSuite& suite)
{
  namespace fs = std::filesystem;
  std::string directory = prodigyTestScratchTemplate("prodigy-slow-inventory-XXXXXX");
  const bool created = ::mkdtemp(directory.data()) != nullptr;
  suite.expect(created, "slow_inventory_fixture_created");
  if (created == false) return;
  const auto write = [&](const char *name, const std::string& text) {
    const std::string path = directory + "/" + name;
    std::ofstream(path) << text;
    fs::permissions(path, fs::perms::owner_all);
  };
  write(".profile", "PATH=" + directory + ":$PATH\nexport PATH\n");
  write("ip", "#!/bin/sh\n"
              "case \"$*\" in\n"
              "*link*) echo '[{\"ifname\":\"eth0\",\"flags\":[\"UP\"],\"address\":\"02:00:00:00:00:01\"}]';;\n"
              "*address*) echo '[{\"ifname\":\"eth0\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"192.0.2.10\",\"prefixlen\":24}]}]';;\n"
              "*) exit 2;;\n"
              "esac\n");
  write("nvidia-smi", "#!/bin/sh\nexit 9\n");
  write("lspci", "#!/bin/sh\nexit 1\n");

  // The machine offers some storage even without what lsblk would list.
  ScopedEnvironmentValue home("HOME", directory.c_str());
  ScopedEnvironmentValue devMode("PRODIGY_DEV_MODE", "1");
  ScopedEnvironmentValue devStorage("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS", directory.c_str());
  ProdigyMachineHardwareCollectorOptions options = {};
  options.collectOptionalBenchmarks = false;

  MachineHardwareProfile hardware = {};
  write("lsblk", "#!/bin/sh\nexec sleep 30\n");
  prodigyCollectMachineHardwareProfile(hardware, options);
  suite.expect(hardware.inventoryComplete == false && stringContains(hardware.inventoryFailure, "no answer from lsblk (inventory)"),
               "inventory_with_an_unanswered_disk_probe_is_incomplete");

  options.acceptUnansweredProbes = true;
  prodigyCollectMachineHardwareProfile(hardware, options);
  suite.expect(hardware.inventoryComplete, "inventory_with_an_unanswered_disk_probe_can_be_accepted");

  options.acceptUnansweredProbes = false;
  write("lsblk", "#!/bin/sh\nexit 1\n");
  prodigyCollectMachineHardwareProfile(hardware, options);
  suite.expect(hardware.inventoryComplete, "inventory_accepts_a_disk_probe_that_refuses");
  suite.expect(prodigyUnansweredToolRun(hardware.captures, "nvidia-smi"_ctv) == nullptr, "gpu_probe_that_refuses_is_an_answer");

  // A driver that first has to initialize a few GPUs.
  write("nvidia-smi", "#!/bin/sh\nsleep 6\necho '00000000:41:00.0, NVIDIA A10, 23028'\n");
  write("nvidia-modprobe", "#!/bin/sh\nexit 0\n");
  prodigyCollectMachineHardwareProfile(hardware, options);
  suite.expect(hardware.inventoryComplete && hardware.gpus.empty() &&
                   prodigyUnansweredToolRun(hardware.captures, "nvidia-smi"_ctv) != nullptr,
               "slow_gpu_probe_does_not_hold_up_the_inventory_and_is_noted");
  options.gpuProbeTimeoutSeconds = 30;
  prodigyCollectGpuInventory(hardware.gpus, options);
  suite.expect(hardware.gpus.size() == 1, "slow_gpu_probe_answers_within_its_second_limit");

  // The last retry may ignore unanswered tools, but cannot accept a
  // machine without an address or lose the reason that it is missing.
  options.acceptUnansweredProbes = true;
  write("ip", "#!/bin/sh\nexec sleep 30\n");
  prodigyCollectMachineHardwareProfile(hardware, options);
  suite.expect(!hardware.inventoryComplete && stringContains(hardware.inventoryFailure, "network addressing unknown") &&
                   stringContains(hardware.inventoryFailure, "no answer from ip (link-show)"),
               "inventory_after_the_last_try_names_the_unanswered_address_probe");

  std::error_code ignored;
  fs::remove_all(directory, ignored);
}

int main(int argc, char *argv[])
{
  if (argc > 1 && std::strcmp(argv[1], ProdigyDiskWearReader::mode) == 0) return diskWearTestDrive(argc, argv);
  TestSuite suite;

  testHardwareProbeDeadline(suite);
  testLateHardwareProbeReaping(suite);
  testInternetBenchmarkPolicyEnvironment(suite);
  testInternetBenchmarkSchedule(suite);
  testInternetBenchmarkMeasurement(suite);
  testInternetBenchmarkMachineRecord(suite);
  testDiskWearReading(suite);
  testDiskWearOfWhichDisks(suite);
  testDiskWearProcess(suite);
  testDiskWearForecast(suite);
  testDiskWearMachineRecord(suite);
  testMovedMachineAddresses(suite);
  testTransparentHugepagePolicy(suite);
  testLspciGpuInventory(suite);
  testNvidiaInventoryCreatesUnifiedMemoryDevice(suite);
  testUnansweredProbeKeepsInventoryIncomplete(suite);

  {
    String output = {};
    int exitStatus = -1;
    String failure = {};
    suite.expect(
        prodigyRunBlockingLocalCommandCaptureStdout("printf prodigy-spawn-ok"_ctv, output, &exitStatus, &failure),
        "machine_hardware_command_spawn_success");
    suite.expect(output == "prodigy-spawn-ok"_ctv, "machine_hardware_command_spawn_stdout");
    suite.expect(exitStatus == 0, "machine_hardware_command_spawn_exit_zero");
    suite.expect(failure.size() == 0, "machine_hardware_command_spawn_success_no_failure");

    output.clear();
    exitStatus = -1;
    failure.clear();
    suite.expect(
        prodigyRunBlockingLocalCommandCaptureStdout("printf prodigy-spawn-fail; exit 7"_ctv, output, &exitStatus, &failure) == false,
        "machine_hardware_command_spawn_reports_failure");
    suite.expect(output == "prodigy-spawn-fail"_ctv, "machine_hardware_command_spawn_failure_stdout");
    suite.expect(exitStatus == 7, "machine_hardware_command_spawn_failure_status");
    suite.expect(failure.size() > 0, "machine_hardware_command_spawn_failure_message");
  }

  {
    constexpr const char *sentinelName = "PRODIGY_HARDWARE_INVENTORY_SHELL_SENTINEL";
    ScopedEnvironmentValue restoreSentinel(sentinelName, "outer snapshot value with whitespace");
    ProdigyHardwareInventoryShell outer = {};
    const bool outerStarted = outer.start();
    if (outerStarted)
    {
      ::setenv(sentinelName, "parent changed after outer snapshot", 1);
      String prefix = {};
      prodigyAppendCommandPrefix(prefix, 2);
      suite.expect(stringContains(prefix, "timeout --preserve-status -k 1s 2s sh -c "),
                   "machine_hardware_inventory_shell_active_uses_nonlogin_shell");

      auto childSeesSnapshot = [] {
        String output;
        return prodigyRunBlockingLocalCommandCaptureStdout(
                   "printf '%s' \"$PRODIGY_HARDWARE_INVENTORY_SHELL_SENTINEL\""_ctv, output) &&
               output == "outer snapshot value with whitespace"_ctv;
      };
      suite.expect(childSeesSnapshot(), "machine_hardware_inventory_shell_child_sees_outer_snapshot");
      suite.expect(std::strcmp(std::getenv(sentinelName), "parent changed after outer snapshot") == 0,
                   "machine_hardware_inventory_shell_preserves_parent_mutation");
      {
        ProdigyHardwareInventoryShell inner;
        suite.expect(inner.start() && childSeesSnapshot(), "machine_hardware_inventory_shell_nested_scope_shares_outer_snapshot");
      }
      suite.expect(childSeesSnapshot(), "machine_hardware_inventory_shell_nested_scope_restores_outer_snapshot");

      String output, failure;
      int exitStatus = -1;
      suite.expect(!prodigyRunBlockingLocalCommandCaptureStdout("printf snapshot-stdout; exit 7"_ctv, output, &exitStatus, &failure) &&
                       output == "snapshot-stdout"_ctv && exitStatus == 7 && failure.size() > 0,
                   "machine_hardware_inventory_shell_failure_stdout_and_status");
    }
    else
    {
      String prefix;
      prodigyAppendCommandPrefix(prefix, 2);
      suite.expect(stringContains(prefix, "2s sh -lc "), "unsupported_inventory_environment_keeps_login_probes");
    }
  }

  {
    String prefix = {};
    prodigyAppendCommandPrefix(prefix, 2);
    suite.expect(stringContains(prefix, "timeout --preserve-status -k 1s 2s sh -lc "),
                 "machine_hardware_inventory_shell_destruction_restores_login_shell");
  }

  {
    MachineHardwareProfile hardware = {};
    ProdigyMachineHardwareCollectorOptions options = {};
    options.allowLocalCommands = false;
    options.collectOptionalBenchmarks = false;
    prodigyCollectMachineHardwareProfile(hardware, options);
    suite.expect(hardware.cpu.logicalCores > 0, "machine_hardware_commandless_inventory_cpu");
    suite.expect(hardware.memory.totalMB > 0, "machine_hardware_commandless_inventory_memory");
    suite.expect(hardware.disks.empty() == false, "machine_hardware_commandless_inventory_disk");
    suite.expect(hardware.network.nics.empty() == false, "machine_hardware_commandless_inventory_nics");
    suite.expect(hardware.inventoryComplete, "machine_hardware_commandless_inventory_complete");
  }

  {
    const char *savedHome = std::getenv("HOME");
    const char *savedConfigHome = std::getenv("XDG_CONFIG_HOME");
    String savedHomeText = {};
    String savedConfigHomeText = {};
    if (savedHome != nullptr)
    {
      savedHomeText.assign(savedHome);
    }
    if (savedConfigHome != nullptr)
    {
      savedConfigHomeText.assign(savedConfigHome);
    }

    ::setenv("HOME", "/tmp/prodigy-home", 1);
    ::setenv("XDG_CONFIG_HOME", "/tmp/prodigy-config", 1);

    String prefix = {};
    prodigyAppendCommandPrefix(prefix, 7);
    suite.expect(stringContains(prefix, "HOME='/tmp/prodigy-home'"), "command_prefix_includes_home_env");
    suite.expect(stringContains(prefix, "XDG_CONFIG_HOME='/tmp/prodigy-config'"), "command_prefix_includes_xdg_config_env");
    suite.expect(stringContains(prefix, "timeout --preserve-status -k 1s 7s sh -lc "), "command_prefix_includes_timeout");

    if (savedHome != nullptr)
    {
      ::setenv("HOME", savedHomeText.c_str(), 1);
    }
    else
    {
      ::unsetenv("HOME");
    }
    if (savedConfigHome != nullptr)
    {
      ::setenv("XDG_CONFIG_HOME", savedConfigHomeText.c_str(), 1);
    }
    else
    {
      ::unsetenv("XDG_CONFIG_HOME");
    }
  }

  {
    const char *savedHome = std::getenv("HOME");
    const char *savedConfigHome = std::getenv("XDG_CONFIG_HOME");
    String savedHomeText = {};
    String savedConfigHomeText = {};
    if (savedHome != nullptr)
    {
      savedHomeText.assign(savedHome);
    }
    if (savedConfigHome != nullptr)
    {
      savedConfigHomeText.assign(savedConfigHome);
    }

    ::unsetenv("HOME");
    ::unsetenv("XDG_CONFIG_HOME");

    struct passwd *user = ::getpwuid(::geteuid());
    suite.expect(user != nullptr && user->pw_dir != nullptr && user->pw_dir[0] != '\0', "command_prefix_passwd_home_available");

    if (user != nullptr && user->pw_dir != nullptr && user->pw_dir[0] != '\0')
    {
      String prefix = {};
      prodigyAppendCommandPrefix(prefix, 3);

      String expectedHome = {};
      expectedHome.assign(user->pw_dir);
      String expectedHomeNeedle = {};
      expectedHomeNeedle.snprintf<"HOME='{}'"_ctv>(expectedHome);
      suite.expect(stringContains(prefix, expectedHomeNeedle), "command_prefix_falls_back_to_passwd_home");

      String expectedConfigHome = {};
      expectedConfigHome.assign(expectedHome);
      if (expectedConfigHome.size() > 0 && expectedConfigHome[expectedConfigHome.size() - 1] != '/')
      {
        expectedConfigHome.append('/');
      }
      expectedConfigHome.append(".config"_ctv);
      String expectedConfigNeedle = {};
      expectedConfigNeedle.snprintf<"XDG_CONFIG_HOME='{}'"_ctv>(expectedConfigHome);
      suite.expect(stringContains(prefix, expectedConfigNeedle), "command_prefix_falls_back_to_passwd_config_home");
    }

    if (savedHome != nullptr)
    {
      ::setenv("HOME", savedHomeText.c_str(), 1);
    }
    else
    {
      ::unsetenv("HOME");
    }
    if (savedConfigHome != nullptr)
    {
      ::setenv("XDG_CONFIG_HOME", savedConfigHomeText.c_str(), 1);
    }
    else
    {
      ::unsetenv("XDG_CONFIG_HOME");
    }
  }

  {
    MachineCpuHardwareProfile cpu = {};
    prodigyPopulateCpuIdentityFromCpuinfo(
        "x86_64"_ctv,
        "vendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Xeon(R) Platinum 8488C\nflags\t\t: fpu sse sse2 ssse3 sse4_2 avx avx2 avx512f\n"_ctv,
        cpu);
    suite.expect(cpu.architecture == MachineCpuArchitecture::x86_64, "parse_cpu_arch_x86_64");
    suite.expect(cpu.architectureVersion == "x86_64"_ctv, "parse_cpu_arch_version_x86_64");
    suite.expect(cpu.vendor == "GenuineIntel"_ctv, "parse_cpu_vendor_x86");
    suite.expect(cpu.isaFeatures.size() == 8, "parse_cpu_features_x86_count");
    suite.expect(cpu.isaFeatures[6] == "avx2"_ctv, "parse_cpu_features_x86_avx2");
    suite.expect(cpu.isaFeatures[7] == "avx512f"_ctv, "parse_cpu_features_x86_avx512f");
  }

  {
    MachineCpuHardwareProfile cpu = {};
    prodigyPopulateCpuIdentityFromCpuinfo(
        "aarch64"_ctv,
        "CPU implementer\t: 0x41\nCPU architecture: 8\nFeatures\t: fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics sve\n"_ctv,
        cpu);
    suite.expect(cpu.architecture == MachineCpuArchitecture::aarch64, "parse_cpu_arch_aarch64");
    suite.expect(cpu.architectureVersion == "armv8"_ctv, "parse_cpu_arch_version_armv8");
    suite.expect(cpu.vendor == "0x41"_ctv, "parse_cpu_vendor_arm");
    suite.expect(cpu.isaFeatures.size() == 10, "parse_cpu_features_arm_count");
    suite.expect(cpu.isaFeatures[1] == "asimd"_ctv, "parse_cpu_features_arm_neon");
    suite.expect(cpu.isaFeatures[9] == "sve"_ctv, "parse_cpu_features_arm_sve");
  }

  {
    ProdigyCpuInventorySnapshot snapshot = {};
    suite.expect(
        prodigyParseLscpuJSON(
            "{\"lscpu\":[{\"field\":\"Architecture:\",\"data\":\"x86_64\"},{\"field\":\"Vendor ID:\",\"data\":\"GenuineIntel\"},{\"field\":\"Model name:\",\"data\":\"Intel(R) Xeon(R)\"},{\"field\":\"Thread(s) per core:\",\"data\":\"2\"},{\"field\":\"Socket(s):\",\"data\":\"2\"},{\"field\":\"NUMA node(s):\",\"data\":\"2\"},{\"field\":\"L3 cache:\",\"data\":\"60 MiB\"}]}"_ctv,
            snapshot),
        "parse_lscpu_json");
    suite.expect(
        prodigyParseLscpuTopologyCSV(
            "# comment\n0,yes,0,0,0\n1,yes,0,0,0\n2,yes,0,0,1\n3,yes,0,0,1\n4,yes,1,1,0\n5,yes,1,1,0\n"_ctv,
            snapshot),
        "parse_lscpu_topology_csv");
    suite.expect(snapshot.logicalCores == 6, "parse_lscpu_topology_logical_cores");
    suite.expect(snapshot.physicalCores == 3, "parse_lscpu_topology_physical_cores");
    suite.expect(snapshot.sockets == 2, "parse_lscpu_topology_sockets");
    suite.expect(snapshot.numaNodes == 2, "parse_lscpu_topology_numa_nodes");
    suite.expect(snapshot.threadsPerCore == 2, "parse_lscpu_topology_threads_per_core");
    suite.expect(snapshot.l3CacheMB == 60, "parse_lscpu_json_l3_cache");
    suite.expect(snapshot.architecture == MachineCpuArchitecture::x86_64, "parse_lscpu_json_architecture");
  }

  {
    uint64_t score = 0;
    suite.expect(
        prodigyParseSysbenchCpuOutput(
            "events per second:  4123.44\n"_ctv,
            score),
        "parse_sysbench_events_per_second");
    suite.expect(score == 4123, "parse_sysbench_events_per_second_value");

    suite.expect(
        prodigyParseSysbenchCpuOutput(
            "total number of events: 12345\n\ntotal time: 3.00s\n"_ctv,
            score),
        "parse_sysbench_total_events");
    suite.expect(score == 4115, "parse_sysbench_total_events_value");
  }

  {
    MachineMemoryHardwareProfile memory = {};
    prodigyParseDmidecodeMemoryDevices(
        "Memory Device\n"
        "\tSize: 16384 MB\n"
        "\tLocator: DIMM_A1\n"
        "\tBank Locator: BANK 0\n"
        "\tType: DDR5\n"
        "\tSpeed: 5600 MT/s\n"
        "\tManufacturer: Micron\n"
        "\tSerial Number: 12345678\n"
        "\tPart Number: MTC20F2085S1RC48BA1R\n\n"
        "Memory Device\n"
        "\tSize: No Module Installed\n"
        "\tLocator: DIMM_A2\n"_ctv,
        memory);
    suite.expect(memory.technology == MachineMemoryTechnology::ddr5, "parse_memory_modules_technology");
    suite.expect(memory.modules.size() == 1, "parse_memory_modules_count");
    suite.expect(memory.modules[0].locator == "DIMM_A1"_ctv, "parse_memory_module_locator");
    suite.expect(memory.modules[0].manufacturer == "Micron"_ctv, "parse_memory_module_manufacturer");
    suite.expect(memory.modules[0].partNumber == "MTC20F2085S1RC48BA1R"_ctv, "parse_memory_module_part_number");
    suite.expect(memory.modules[0].sizeMB == 16'384, "parse_memory_module_size_mb");
    suite.expect(memory.modules[0].speedMTps == 5600, "parse_memory_module_speed_mtps");

    uint32_t latencyNs = 0;
    suite.expect(prodigyParseLatMemRdOutput("\"stride=128\\n\"\n0.00097656 82.14\n"_ctv, latencyNs), "parse_lat_mem_rd_output");
    suite.expect(latencyNs == 82, "parse_lat_mem_rd_output_value");

    uint32_t bandwidthMBps = 0;
    suite.expect(prodigyParseBwMemOutput("0.0 182345.88\n"_ctv, bandwidthMBps), "parse_bw_mem_output");
    suite.expect(bandwidthMBps == 182'346, "parse_bw_mem_output_value");
  }

  {
    Vector<ProdigyLsblkRow> rows = {};
    suite.expect(
        prodigyParseLsblkJSON(
            "{\"blockdevices\":[{\"name\":\"nvme0n1\",\"kname\":\"nvme0n1\",\"path\":\"/dev/nvme0n1\",\"type\":\"disk\",\"size\":21474836480,\"model\":\"Amazon Elastic Block Store\",\"serial\":\"vol0123\",\"wwn\":\"eui.abc\",\"rota\":false,\"tran\":\"nvme\",\"log-sec\":512,\"phy-sec\":4096,\"mountpoints\":[null],\"children\":[{\"name\":\"nvme0n1p1\",\"path\":\"/dev/nvme0n1p1\",\"type\":\"part\",\"size\":21473787904,\"mountpoints\":[\"/\"]}]}]}"_ctv,
            rows),
        "parse_lsblk_json");
    suite.expect(rows.size() == 2, "parse_lsblk_json_rows");
    suite.expect(rows[0].name == "nvme0n1"_ctv, "parse_lsblk_json_name");
    suite.expect(rows[0].path == "/dev/nvme0n1"_ctv, "parse_lsblk_json_path");
    suite.expect(rows[0].transport == "nvme"_ctv, "parse_lsblk_json_transport");
    suite.expect(rows[0].wwn == "eui.abc"_ctv, "parse_lsblk_json_wwn");
    suite.expect(rows[0].logicalSectorBytes == 512, "parse_lsblk_json_log_sec");
    suite.expect(rows[0].physicalSectorBytes == 4096, "parse_lsblk_json_phy_sec");
    suite.expect(prodigyParseDiskBus(rows[0].transport, rows[0].name) == MachineDiskBus::pcie, "parse_disk_bus_pcie");
    suite.expect(prodigyParseDiskKind(rows[0]) == MachineDiskKind::nvme, "parse_disk_kind_nvme");
  }

  {
    Vector<ProdigyLsblkRow> rows = {};
    suite.expect(
        prodigyParseLsblkJSON(
            "{\"blockdevices\":[{\"name\":\"sda\",\"type\":\"disk\",\"size\":8001563222016,\"rota\":true,\"tran\":\"sata\"},"
            "{\"name\":\"sdb\",\"type\":\"disk\",\"size\":960197124096,\"rota\":false,\"tran\":\"sata\"}]}"_ctv,
            rows) && rows.size() == 2,
        "parse_lsblk_json_rotational_rows");
    suite.expect(rows.size() == 2 && prodigyParseDiskKind(rows[0]) == MachineDiskKind::hdd &&
                     prodigyParseDiskKind(rows[1]) == MachineDiskKind::ssd,
                 "parse_disk_kind_tells_hdd_from_ssd");
  }

  {
    // A data disk whose first partition is swap still offers its data mount.
    Vector<ProdigyLsblkRow> rows = {};
    Vector<MachineDiskHardwareProfile> disks = {};
    suite.expect(
        prodigyParseLsblkJSON(
            "{\"blockdevices\":[{\"name\":\"sda\",\"type\":\"disk\",\"size\":960197124096,\"mountpoints\":[null],\"children\":["
            "{\"name\":\"sda1\",\"type\":\"part\",\"size\":8589934592,\"mountpoints\":[\"[SWAP]\"]},"
            "{\"name\":\"sda2\",\"type\":\"part\",\"size\":951606140928,\"mountpoints\":[\"/srv/data\"]}]},"
            "{\"name\":\"sdb\",\"type\":\"disk\",\"size\":8589934592,\"mountpoints\":[\"[SWAP]\"]}]}"_ctv,
            rows),
        "parse_lsblk_json_swap_rows");
    prodigyBuildDisksFromLsblkRows(rows, disks);
    Vector<String> mounts = {};
    prodigyCollectUniqueContainerStorageMountPaths(disks, mounts);
    suite.expect(mounts.size() == 1 && mounts[0] == "/srv/data"_ctv, "swap_is_no_container_storage_mount");
  }

  {
    const char *savedDevMode = std::getenv("PRODIGY_DEV_MODE");
    const char *savedStorageMounts = std::getenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS");
    String savedDevModeText = {};
    String savedStorageMountsText = {};
    if (savedDevMode != nullptr)
    {
      savedDevModeText.assign(savedDevMode);
    }
    if (savedStorageMounts != nullptr)
    {
      savedStorageMountsText.assign(savedStorageMounts);
    }

    ::unsetenv("PRODIGY_DEV_MODE");
    ::setenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS", "/tmp:/var/tmp", 1);
    Vector<MachineDiskHardwareProfile> disks = {};
    prodigyAppendDevContainerStorageMountPaths(disks);
    suite.expect(disks.empty(), "dev_storage_mounts_ignored_without_dev_mode");

    ::setenv("PRODIGY_DEV_MODE", "1", 1);
    ::setenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS", "/tmp:/tmp:relative:/var/tmp", 1);
    prodigyAppendDevContainerStorageMountPaths(disks);
    suite.expect(disks.size() == 2, "dev_storage_mounts_append_absolute_deduped");
    suite.expect(disks.size() >= 1 && disks[0].mountPath == "/tmp"_ctv, "dev_storage_mounts_first_path");
    suite.expect(disks.size() >= 2 && disks[1].mountPath == "/var/tmp"_ctv, "dev_storage_mounts_second_path");
    suite.expect(disks.size() >= 1 && disks[0].benchmark.failure == "dev injected storage mount"_ctv, "dev_storage_mounts_mark_benchmark");

    // The disk of the machine that runs the test cluster is not storage of its machines.
    auto storageFilesystems = [](Vector<MachineDiskHardwareProfile> seen) {
      const size_t before = seen.size();
      uint64_t devices = 0;
      prodigyAppendContainerStorageFilesystems(seen, [&](const String&, uint64_t& sizeMB, uint64_t& device) {
        sizeMB = 1024;
        device = ++devices;
        return true;
      });
      String paths = {};
      for (size_t index = before; index < seen.size(); ++index)
      {
        paths.append(seen[index].mountPath);
        paths.append(" "_ctv);
      }
      return paths;
    };
    MachineDiskHardwareProfile inherited = {};
    inherited.mountPath = "/inherited"_ctv;
    disks.push_back(inherited);
    suite.expect(storageFilesystems(disks) == "/containers /tmp /var/tmp "_ctv, "dev_storage_mounts_are_the_only_storage");
    ::setenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS", "", 1);
    suite.expect(storageFilesystems(disks) == "/containers /inherited /tmp /var/tmp "_ctv, "storage_mounts_come_from_the_disks_without_a_list");

    if (savedDevMode != nullptr)
    {
      ::setenv("PRODIGY_DEV_MODE", savedDevModeText.c_str(), 1);
    }
    else
    {
      ::unsetenv("PRODIGY_DEV_MODE");
    }
    if (savedStorageMounts != nullptr)
    {
      ::setenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS", savedStorageMountsText.c_str(), 1);
    }
    else
    {
      ::unsetenv("PRODIGY_DEV_CONTAINER_STORAGE_MOUNTS");
    }
  }

  {
    MachineDiskBenchmarkProfile benchmark = {};
    suite.expect(
        prodigyParseFioBenchmarkJSON(
            "{\"jobs\":[{\"read\":{\"bw_bytes\":104857600},\"write\":{\"bw_bytes\":52428800}}]}"_ctv,
            benchmark,
            true),
        "parse_fio_sequential_output");
    suite.expect(benchmark.sequentialReadMBps == 100, "parse_fio_sequential_read_bw");
    suite.expect(benchmark.sequentialWriteMBps == 50, "parse_fio_sequential_write_bw");

    MachineDiskBenchmarkProfile randomBenchmark = {};
    suite.expect(
        prodigyParseFioBenchmarkJSON(
            "{\"jobs\":[{\"read\":{\"iops\":1024.0,\"clat_ns\":{\"percentile\":{\"50.000000\":1000,\"95.000000\":2000,\"99.000000\":3000,\"99.900000\":4000}}},\"write\":{\"iops\":512.0,\"clat_ns\":{\"percentile\":{\"50.000000\":5000,\"95.000000\":6000,\"99.000000\":7000,\"99.900000\":8000}}}}]}"_ctv,
            randomBenchmark,
            false),
        "parse_fio_random_output");
    suite.expect(randomBenchmark.randomReadIops == 1024, "parse_fio_random_read_iops");
    suite.expect(randomBenchmark.randomWriteIops == 512, "parse_fio_random_write_iops");
    suite.expect(randomBenchmark.randomReadLatencyP99Us == 3, "parse_fio_random_read_p99");
    suite.expect(randomBenchmark.randomWriteLatencyP999Us == 8, "parse_fio_random_write_p999");
  }

  {
    uint32_t sentMbps = 0;
    uint32_t receivedMbps = 0;
    suite.expect(
        prodigyParseIperf3JSON(
            "{\"end\":{\"sum_sent\":{\"bits_per_second\":1234000000.0},\"sum_received\":{\"bits_per_second\":987000000.0}}}"_ctv,
            sentMbps,
            receivedMbps),
        "parse_iperf3_json");
    suite.expect(sentMbps == 1234, "parse_iperf3_sent_mbps");
    suite.expect(receivedMbps == 987, "parse_iperf3_received_mbps");
  }

  {
    uint32_t latencyMs = 0;
    uint32_t downloadMbps = 0;
    uint32_t uploadMbps = 0;
    String serverName = {};
    String interfaceName = {};
    IPAddress sourceAddress = {};
    suite.expect(
        prodigyParseSpeedtestJSON(
            "{\"type\":\"result\",\"timestamp\":\"2026-03-11T02:05:19Z\",\"ping\":{\"jitter\":0.127,\"latency\":4.788,\"low\":4.752,\"high\":5.156},\"download\":{\"bandwidth\":62286607,\"bytes\":906883468,\"elapsed\":15004,\"latency\":{\"iqm\":131.438,\"low\":4.626,\"high\":1847.744,\"jitter\":57.964}},\"upload\":{\"bandwidth\":63986117,\"bytes\":406138155,\"elapsed\":6302,\"latency\":{\"iqm\":6.503,\"low\":4.627,\"high\":15.696,\"jitter\":1.068}},\"packetLoss\":0,\"isp\":\"Cloudflare Warp\",\"interface\":{\"internalIp\":\"2606:4700:cf1:1000::3\",\"name\":\"CloudflareWARP\",\"macAddr\":\"00:00:00:00:00:00\",\"isVpn\":false,\"externalIp\":\"2a09:bac1:7680:1378::3ed:3\"},\"server\":{\"id\":56485,\"host\":\"secaucus.nj.speedtest.frontier.com\",\"port\":8080,\"name\":\"Frontier\",\"location\":\"Secaucus, NJ\",\"country\":\"United States\",\"ip\":\"2001:1960:3780::3\"},\"result\":{\"id\":\"e98feef5-a5ec-420d-a775-e3b9a9ceabc5\",\"url\":\"https://www.speedtest.net/result/c/e98feef5-a5ec-420d-a775-e3b9a9ceabc5\",\"persisted\":true}}"_ctv,
            latencyMs,
            downloadMbps,
            uploadMbps,
            &serverName,
            &interfaceName,
            &sourceAddress),
        "parse_speedtest_json");
    suite.expect(latencyMs == 5, "parse_speedtest_latency_ms");
    suite.expect(downloadMbps == 498, "parse_speedtest_download_mbps");
    suite.expect(uploadMbps == 512, "parse_speedtest_upload_mbps");
    suite.expect(serverName == "Frontier / Secaucus, NJ"_ctv, "parse_speedtest_server_name");
    suite.expect(interfaceName == "CloudflareWARP"_ctv, "parse_speedtest_interface_name");
    suite.expect(sourceAddress.equals(IPAddress("2606:4700:cf1:1000::3", true)), "parse_speedtest_source_address");
  }

  {
    MachineHardwareProfile hardware = {};
    prodigyDeferOptionalMachineHardwareBenchmarks(hardware);
    suite.expect(hardware.benchmarksComplete == false, "defer_optional_hardware_benchmarks_marks_incomplete");
    suite.expect(hardware.benchmarkFailure == "optional hardware benchmarks deferred from boot path"_ctv, "defer_optional_hardware_benchmarks_reason");

    hardware = {};
    hardware.network.internet.attempted = true;
    hardware.network.internet.latencyMs = 7;
    hardware.network.internet.downloadMbps = 900;
    hardware.network.internet.uploadMbps = 800;
    prodigyFinalizeMachineHardwareBenchmarks(hardware);
    suite.expect(hardware.benchmarksComplete, "finalize_optional_hardware_benchmarks_success");
    suite.expect(hardware.benchmarkFailure.size() == 0, "finalize_optional_hardware_benchmarks_clears_failure");

    hardware = {};
    hardware.network.internet.attempted = true;
    hardware.network.internet.failure = "speedtest failed"_ctv;
    prodigyFinalizeMachineHardwareBenchmarks(hardware);
    suite.expect(hardware.benchmarksComplete == false, "finalize_optional_hardware_benchmarks_marks_failure");
    suite.expect(hardware.benchmarkFailure == "one or more optional hardware benchmarks were unavailable or failed"_ctv, "finalize_optional_hardware_benchmarks_reason");
  }

  {
    Vector<MachineNicHardwareProfile> nics = {};
    MachineNicHardwareProfile packetNic = {};
    struct sockaddr_ll packetAddress = {};
    packetAddress.sll_family = AF_PACKET;
    packetAddress.sll_halen = 6;
    packetAddress.sll_addr[0] = 0x0a;
    packetAddress.sll_addr[1] = 0x11;
    packetAddress.sll_addr[2] = 0x22;
    packetAddress.sll_addr[3] = 0x33;
    packetAddress.sll_addr[4] = 0x44;
    packetAddress.sll_addr[5] = 0x55;
    suite.expect(prodigyAssignNicMacFromSockaddr(reinterpret_cast<const struct sockaddr *>(&packetAddress), packetNic),
                 "assign_nic_mac_from_packet_sockaddr");
    suite.expect(packetNic.mac == "0a:11:22:33:44:55"_ctv, "assign_nic_mac_from_packet_sockaddr_value");

    suite.expect(
        prodigyPopulateNicsFromIpLinkJSON(
            nics,
            "[{\"ifname\":\"ens5\",\"address\":\"0a:11:22:33:44:55\",\"operstate\":\"UP\"},{\"ifname\":\"lo\",\"address\":\"00:00:00:00:00:00\",\"operstate\":\"UNKNOWN\"}]"_ctv),
        "populate_nics_from_ip_link_json");
    suite.expect(nics.size() == 1, "populate_nics_from_ip_link_json_count");
    suite.expect(nics[0].name == "ens5"_ctv, "populate_nics_from_ip_link_json_name");
    suite.expect(nics[0].mac == "0a:11:22:33:44:55"_ctv, "populate_nics_from_ip_link_json_mac");
    suite.expect(nics[0].up, "populate_nics_from_ip_link_json_up");

    {
      // wizard's ip -j link: operstate UNKNOWN on a carrying tun and USB NIC,
      // and an administratively up port without a cable.
      Vector<MachineNicHardwareProfile> linkNics = {};
      suite.expect(prodigyPopulateNicsFromIpLinkJSON(
                       linkNics,
                       "[{\"ifname\":\"enp173s0u6u3c2\",\"flags\":[\"BROADCAST\",\"MULTICAST\",\"UP\",\"LOWER_UP\"],\"operstate\":\"UNKNOWN\",\"address\":\"ae:41:c1:3c:28:b5\"},"
                       "{\"ifname\":\"enp211s0f0np0\",\"flags\":[\"BROADCAST\",\"MULTICAST\",\"UP\",\"LOWER_UP\"],\"operstate\":\"UP\",\"address\":\"a0:ad:9f:d0:a9:8d\"},"
                       "{\"ifname\":\"enp211s0f1np1\",\"flags\":[\"NO-CARRIER\",\"BROADCAST\",\"MULTICAST\",\"UP\"],\"operstate\":\"DOWN\",\"address\":\"a0:ad:9f:d0:a9:8e\"},"
                       "{\"ifname\":\"eno9\",\"flags\":[\"BROADCAST\",\"MULTICAST\"],\"operstate\":\"DOWN\",\"address\":\"a0:ad:9f:d0:a9:8f\"},"
                       "{\"ifname\":\"CloudflareWARP\",\"flags\":[\"POINTOPOINT\",\"MULTICAST\",\"NOARP\",\"UP\",\"LOWER_UP\"],\"operstate\":\"UNKNOWN\"}]"_ctv) &&
                       linkNics.size() == 5,
                   "ip_link_flags_parse");
      suite.expect(linkNics.size() == 5 && linkNics[0].up, "ip_link_operstate_unknown_usb_nic_with_carrier_is_up");
      suite.expect(linkNics.size() == 5 && linkNics[1].up, "ip_link_operstate_up_nic_is_up");
      suite.expect(linkNics.size() == 5 && linkNics[2].up == false, "ip_link_admin_up_without_carrier_is_down");
      suite.expect(linkNics.size() == 5 && linkNics[3].up == false, "ip_link_admin_down_is_down");
      suite.expect(linkNics.size() == 5 && linkNics[4].up, "ip_link_operstate_unknown_tun_with_carrier_is_up");

      // The same states through sysfs (flags hex, carrier), operstate only as a fallback.
      suite.expect(prodigyNicLinkUpFromSysfs("0x1091"_ctv, "1"_ctv, "unknown"_ctv), "sysfs_operstate_unknown_tun_with_carrier_is_up");
      suite.expect(prodigyNicLinkUpFromSysfs("0x1003"_ctv, "0"_ctv, "down"_ctv) == false, "sysfs_admin_up_without_carrier_is_down");
      suite.expect(prodigyNicLinkUpFromSysfs("0x1002"_ctv, "1"_ctv, "down"_ctv) == false, "sysfs_admin_down_is_down");
      suite.expect(prodigyNicLinkUpFromSysfs(""_ctv, ""_ctv, "up"_ctv), "sysfs_without_flags_falls_back_to_operstate");
    }

    prodigyParseEthtoolOutput("Speed: 10000Mb/s\nDuplex: Full\n"_ctv, nics[0]);
    suite.expect(nics[0].linkSpeedMbps == 10'000, "parse_ethtool_speed");
    prodigyParseEthtoolDriverInfoOutput("driver: ena\nversion: 1.2.3\nbus-info: 0000:00:05.0\n"_ctv, nics[0]);
    suite.expect(nics[0].driver == "ena"_ctv, "parse_ethtool_driver");
    suite.expect(nics[0].busAddress == "0000:00:05.0"_ctv, "parse_ethtool_bus_info");
    {
      // Software devices name their driver in bus-info. They have no bus.
      MachineNicHardwareProfile tun = {};
      prodigyParseEthtoolDriverInfoOutput("driver: tun\nversion: 1.6\nbus-info: tun\n"_ctv, tun);
      suite.expect(tun.driver == "tun"_ctv && tun.busAddress.empty(), "parse_ethtool_tun_has_no_bus_address");
      MachineNicHardwareProfile bridge = {};
      prodigyParseEthtoolDriverInfoOutput("driver: bridge\nversion: 2.3\nbus-info: N/A\n"_ctv, bridge);
      suite.expect(bridge.busAddress.empty(), "parse_ethtool_bridge_has_no_bus_address");
      MachineNicHardwareProfile netkit = {};
      prodigyParseEthtoolDriverInfoOutput("driver: netkit\nbus-info: \n"_ctv, netkit);
      suite.expect(netkit.busAddress.empty(), "parse_ethtool_netkit_has_no_bus_address");
      // The sysfs device link already named this USB adapter's interface.
      MachineNicHardwareProfile usb = {};
      usb.busAddress = "7-6.3:2.0"_ctv;
      prodigyParseEthtoolDriverInfoOutput("driver: cdc_ether\nbus-info: usb-0000:ad:00.0-6.3\n"_ctv, usb);
      suite.expect(usb.busAddress == "7-6.3:2.0"_ctv, "parse_ethtool_keeps_sysfs_bus_address");

      MachineHardwareProfile hardware = {};
      hardware.inventoryComplete = true;
      MachineNicHardwareProfile& uplink = hardware.network.nics.emplace_back();
      prodigyParseEthtoolDriverInfoOutput("driver: i40e\nbus-info: 0000:d3:00.0\n"_ctv, uplink);
      uplink.up = true;
      MachineNicSubnetHardwareProfile& uplinkSubnet = uplink.subnets.emplace_back();
      uplinkSubnet.address = IPAddress("fe80::1", true);
      uplinkSubnet.internetReachable = false;
      MachineNicHardwareProfile& bridgeNic = hardware.network.nics.emplace_back();
      prodigyParseEthtoolDriverInfoOutput("driver: bridge\nbus-info: N/A\n"_ctv, bridgeNic);
      bridgeNic.up = true;
      bridgeNic.subnets.emplace_back().address = IPAddress("fe80::2", true);
      IPAddress linkLocal = {};
      const MachineNicHardwareProfile *overlay = prodigyFleetPrivateOverlayNIC(hardware, linkLocal);
      suite.expect(overlay == &hardware.network.nics[0] && linkLocal.equals(IPAddress("fe80::1", true)),
                   "private_overlay_nic_ignores_bridge_with_link_local");
    }

    const String addressJSON = "[{\"ifname\":\"ens5\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"10.0.2.15\",\"prefixlen\":24},{\"family\":\"inet6\",\"local\":\"fd72:6e61:6d65:1::10\",\"prefixlen\":64},{\"family\":\"inet6\",\"local\":\"fdf8:42::10\",\"prefixlen\":120},{\"family\":\"inet6\",\"local\":\"fe80::10\",\"prefixlen\":64}]}]"_ctv;
    suite.expect(prodigyPopulateNicSubnetsFromJSON(nics, addressJSON), "populate_nic_subnets_from_json");
    suite.expect(nics[0].subnets.size() == 4, "populate_nic_subnets_count");
    suite.expect(nics[0].subnets[0].subnet.cidr == 24, "populate_nic_subnets_ipv4_cidr");
    suite.expect(nics[0].subnets[0].subnet.network.equals(IPAddress("10.0.2.0", false)), "populate_nic_subnets_ipv4_network");
    suite.expect(nics[0].subnets[0].gateway.isNull(), "populate_nic_subnets_defers_ipv4_gateway_until_source_selection");
    suite.expect(nics[0].subnets[1].subnet.cidr == 64, "populate_nic_subnets_ipv6_cidr");
    suite.expect(nics[0].subnets[1].gateway.isNull(), "populate_nic_subnets_defers_ipv6_gateway_until_source_selection");

    Vector<ProdigyNicGatewayMapping> defaultGateways = {};
    prodigyCollectNicDefaultRouteGateways("[{\"dst\":\"default\",\"gateway\":\"10.0.2.2\",\"dev\":\"ens5\"}]"_ctv, false, defaultGateways);
    prodigyCollectNicDefaultRouteGateways("[{\"dst\":\"default\",\"gateway\":\"fd72:6e61:6d65:1::1\",\"dev\":\"ens5\"}]"_ctv, true, defaultGateways);
    suite.expect(prodigyApplyNicDefaultRouteSource(nics, defaultGateways, "[{\"dst\":\"1.1.1.1\",\"gateway\":\"10.0.2.2\",\"dev\":\"ens5\",\"src\":\"10.0.2.15\"}]"_ctv, false), "apply_ipv4_default_route_selected_source");
    suite.expect(prodigyApplyNicDefaultRouteSource(nics, defaultGateways, "[{\"dst\":\"2606:4700:4700::1111\",\"gateway\":\"fd72:6e61:6d65:1::1\",\"dev\":\"ens5\",\"prefsrc\":\"fd72:6e61:6d65:1::10\"}]"_ctv, true), "apply_ipv6_default_route_selected_source");
    suite.expect(nics[0].subnets[0].gateway.equals(IPAddress("10.0.2.2", false)), "apply_ipv4_default_route_selected_gateway");
    suite.expect(nics[0].subnets[1].gateway.equals(IPAddress("fd72:6e61:6d65:1::1", true)), "apply_ipv6_default_route_selected_gateway");
    suite.expect(nics[0].subnets[2].internetReachable == false, "apply_ipv6_default_route_excludes_container_overlay_source");
    suite.expect(nics[0].subnets[3].internetReachable == false, "apply_ipv6_default_route_excludes_link_local_source");

    {
      // wizard and nuc1: a VPN steers 1.1.1.1 through its own table to an
      // interface without a default route. The uplink's default route and
      // its preferred source still carry Internet egress.
      Vector<MachineNicHardwareProfile> vpnNics = {};
      suite.expect(prodigyPopulateNicsFromIpLinkJSON(vpnNics,
                       "[{\"ifname\":\"enp211s0f0np0\",\"address\":\"a0:ad:9f:d0:a9:8d\",\"operstate\":\"UP\"},"
                       "{\"ifname\":\"CloudflareWARP\",\"operstate\":\"UNKNOWN\"}]"_ctv),
                   "populate_vpn_policy_nics");
      suite.expect(prodigyPopulateNicSubnetsFromJSON(vpnNics,
                       "[{\"ifname\":\"enp211s0f0np0\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"10.0.0.18\",\"prefixlen\":24},{\"family\":\"inet6\",\"local\":\"fe80::8b47:c710:cea3:73a3\",\"prefixlen\":64}]},"
                       "{\"ifname\":\"CloudflareWARP\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"100.96.0.2\",\"prefixlen\":32},{\"family\":\"inet6\",\"local\":\"2606:4700:cf1:1000::2\",\"prefixlen\":128}]}]"_ctv),
                   "populate_vpn_policy_subnets");
      Vector<ProdigyNicGatewayMapping> vpnDefaults = {};
      prodigyCollectNicDefaultRouteGateways(
          "[{\"dst\":\"default\",\"gateway\":\"10.0.0.1\",\"dev\":\"enp211s0f0np0\",\"protocol\":\"dhcp\",\"prefsrc\":\"10.0.0.18\",\"metric\":20100,\"flags\":[]},"
          "{\"dst\":\"0.0.0.0/1\",\"dev\":\"CloudflareWARP\",\"table\":\"65743\",\"flags\":[]}]"_ctv,
          false, vpnDefaults);
      suite.expect(prodigyApplyNicDefaultRouteSource(vpnNics, vpnDefaults,
                       "[{\"dst\":\"1.1.1.1\",\"dev\":\"CloudflareWARP\",\"table\":\"65743\",\"prefsrc\":\"100.96.0.2\",\"flags\":[],\"uid\":0,\"cache\":[]}]"_ctv,
                       false) == false,
                   "vpn_policy_route_get_selects_no_default_route");
      suite.expect(prodigyApplyNicDefaultRoutePreferredSource(vpnNics, vpnDefaults, false), "vpn_policy_default_route_source_fallback");
      suite.expect(vpnNics[0].subnets[0].internetReachable && vpnNics[0].subnets[0].gateway.equals(IPAddress("10.0.0.1", false)),
                   "vpn_policy_default_route_source_marks_uplink");
      suite.expect(vpnNics[1].subnets[0].internetReachable == false && vpnNics[1].subnets[1].internetReachable == false,
                   "vpn_policy_default_route_source_leaves_vpn_unmarked");
      suite.expect(prodigyApplyNicDefaultRoutePreferredSource(vpnNics, vpnDefaults, true) == false &&
                       vpnNics[0].subnets[1].internetReachable == false,
                   "vpn_policy_default_route_source_needs_family_default_route");
      MachineHardwareProfile vpnHardware = {};
      vpnHardware.network.nics = vpnNics;
      suite.expect(prodigyMachineHardwareHasInternetAccess(vpnHardware), "vpn_policy_default_route_grants_internet_access");

      // Without prefsrc the gateway's subnet names the source. The lower
      // metric wins, and a link-local IPv6 gateway names no source.
      Vector<MachineNicHardwareProfile> pairNics = {};
      (void)prodigyPopulateNicsFromIpLinkJSON(pairNics,
          "[{\"ifname\":\"eth0\",\"operstate\":\"UP\"},{\"ifname\":\"eth1\",\"operstate\":\"UP\"}]"_ctv);
      (void)prodigyPopulateNicSubnetsFromJSON(pairNics,
          "[{\"ifname\":\"eth0\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"192.0.2.10\",\"prefixlen\":24},{\"family\":\"inet6\",\"local\":\"2001:db8::10\",\"prefixlen\":64}]},"
          "{\"ifname\":\"eth1\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"198.51.100.10\",\"prefixlen\":24}]}]"_ctv);
      Vector<ProdigyNicGatewayMapping> pairDefaults = {};
      prodigyCollectNicDefaultRouteGateways(
          "[{\"dst\":\"default\",\"gateway\":\"192.0.2.1\",\"dev\":\"eth0\",\"metric\":200},{\"dst\":\"default\",\"gateway\":\"198.51.100.1\",\"dev\":\"eth1\",\"metric\":100}]"_ctv,
          false, pairDefaults);
      prodigyCollectNicDefaultRouteGateways("[{\"dst\":\"default\",\"gateway\":\"fe80::1\",\"dev\":\"eth0\"}]"_ctv, true, pairDefaults);
      suite.expect(prodigyApplyNicDefaultRoutePreferredSource(pairNics, pairDefaults, false) &&
                       pairNics[1].subnets[0].internetReachable && pairNics[0].subnets[0].internetReachable == false,
                   "default_route_source_fallback_prefers_lowest_metric_gateway_subnet");
      suite.expect(prodigyApplyNicDefaultRoutePreferredSource(pairNics, pairDefaults, true) == false &&
                       pairNics[0].subnets[1].internetReachable == false,
                   "default_route_source_fallback_skips_link_local_ipv6_gateway");
    }

    MachineNetworkHardwareProfile network = {};
    network.nics = nics;
    prodigyTagInternetReachableNicSubnets(network);
    suite.expect(network.nics[0].subnets[0].internetReachable, "tag_internet_reachable_nic_subnet_marks_ipv4_default_route");
    suite.expect(network.nics[0].subnets[1].internetReachable, "tag_internet_reachable_nic_subnet_marks_ipv6_default_route");
    suite.expect(network.nics[0].subnets[2].internetReachable == false, "tag_internet_reachable_nic_subnet_excludes_container_overlay_source");
    suite.expect(network.nics[0].subnets[3].internetReachable == false, "tag_internet_reachable_nic_subnet_excludes_link_local_source");

    MachineHardwareProfile defaultRouteHardware = {};
    defaultRouteHardware.network = network;
    suite.expect(prodigyMachineHardwareHasInternetAccess(defaultRouteHardware), "hardware_internet_access_accepts_default_route_without_benchmark");

    Vector<MachineNicHardwareProfile> privateOverlayNics = {};
    suite.expect(
        prodigyPopulateNicsFromIpLinkJSON(
            privateOverlayNics,
            "[{\"ifname\":\"overlay0\",\"address\":\"0a:11:22:33:44:66\",\"operstate\":\"UP\"}]"_ctv),
        "populate_private_overlay_nic");
    suite.expect(
        prodigyPopulateNicSubnetsFromJSON(
            privateOverlayNics,
            "[{\"ifname\":\"overlay0\",\"addr_info\":[{\"family\":\"inet\",\"local\":\"10.42.0.2\",\"prefixlen\":24},{\"family\":\"inet6\",\"local\":\"fd72:6e61:6d65::2\",\"prefixlen\":64}]}]"_ctv),
        "populate_private_overlay_nic_subnets_without_default_route");
    MachineNetworkHardwareProfile privateOverlayNetwork = {};
    privateOverlayNetwork.nics = privateOverlayNics;
    prodigyTagInternetReachableNicSubnets(privateOverlayNetwork);
    suite.expect(privateOverlayNetwork.nics[0].subnets[0].internetReachable == false, "tag_internet_reachable_nic_subnet_rejects_ipv4_nondefault_route");
    suite.expect(privateOverlayNetwork.nics[0].subnets[1].internetReachable == false, "tag_internet_reachable_nic_subnet_rejects_ipv6_nondefault_route");
    MachineHardwareProfile privateOverlayHardware = {};
    privateOverlayHardware.network = privateOverlayNetwork;
    suite.expect(prodigyMachineHardwareHasInternetAccess(privateOverlayHardware) == false, "hardware_internet_access_rejects_private_overlay_without_default_route");

    Vector<MachineNicHardwareProfile> onlinkNics = {};
    suite.expect(
        prodigyPopulateNicsFromIpLinkJSON(onlinkNics, "[{\"ifname\":\"onlink0\",\"address\":\"0a:11:22:33:44:77\",\"operstate\":\"UP\"}]"_ctv),
        "populate_onlink_default_nic");
    suite.expect(
        prodigyPopulateNicSubnetsFromJSON(onlinkNics, "[{\"ifname\":\"onlink0\",\"addr_info\":[{\"family\":\"inet6\",\"local\":\"2001:db8::2\",\"prefixlen\":64}]}]"_ctv),
        "populate_onlink_default_nic_subnet");
    Vector<ProdigyNicGatewayMapping> onlinkDefaults = {};
    prodigyCollectNicDefaultRouteGateways("[{\"dst\":\"default\",\"dev\":\"onlink0\"}]"_ctv, true, onlinkDefaults);
    suite.expect(prodigyApplyNicDefaultRouteSource(onlinkNics, onlinkDefaults, "[{\"dst\":\"2606:4700:4700::1111\",\"dev\":\"onlink0\",\"src\":\"2001:db8::2\"}]"_ctv, true), "apply_ipv6_onlink_default_route_selected_source");
    suite.expect(onlinkNics[0].subnets[0].internetReachable, "apply_ipv6_onlink_default_route_marks_source");
    suite.expect(onlinkNics[0].subnets[0].gateway.isNull(), "apply_ipv6_onlink_default_route_keeps_gateway_empty");
    MachineNetworkHardwareProfile onlinkNetwork = {};
    onlinkNetwork.nics = onlinkNics;
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv,
        .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64\",\"dev\":\"onlink0\",\"protocol\":\"kernel\"}]"_ctv,
        .attempted = true,
        .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::present,
        "kernel_onlink_ipv6_subnet_from_retained_kernel_route");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64\",\"dev\":\"onlink0\",\"protocol\":\"ra\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::present,
        "kernel_onlink_ipv6_subnet_accepts_ra_unicast_route");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64\",\"dev\":\"onlink0\",\"protocol\":\"static\",\"type\":\"unicast\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::present,
        "kernel_onlink_ipv6_subnet_accepts_static_unicast_route");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64\",\"dev\":\"onlink0\",\"type\":\"blackhole\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::absent,
        "kernel_onlink_ipv6_subnet_rejects_nonunicast_route");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64\",\"dev\":\"onlink0\",\"protocol\":\"kernel\",\"gateway\":\"fe80::1\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::absent,
        "kernel_onlink_ipv6_subnet_rejects_gateway_route");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::2/64\",\"dev\":\"onlink0\",\"protocol\":\"kernel\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::absent,
        "kernel_onlink_ipv6_subnet_rejects_noncanonical_prefix");
    onlinkNetwork.captures.clear();
    onlinkNetwork.captures.push_back(MachineToolCapture {
        .tool = "ip"_ctv, .phase = "route-show-ipv6"_ctv,
        .output = "[{\"dst\":\"2001:db8::/64junk\",\"dev\":\"onlink0\",\"protocol\":\"kernel\"}]"_ctv,
        .attempted = true, .succeeded = true});
    suite.expect(
        prodigyKernelOnLinkIPv6RouteForSubnet(onlinkNetwork, onlinkNetwork.nics[0], onlinkNetwork.nics[0].subnets[0]) == MachineNicSubnetKernelOnLinkRoute::absent,
        "kernel_onlink_ipv6_subnet_rejects_malformed_prefix_length");
  }

  {
    Vector<MachineNicHardwareProfile> liveNics = {};
    Vector<MachineToolCapture> captures = {};
    suite.expect(prodigyCollectNicInventoryFromProcess(liveNics), "collect_commandless_nics_before_route_collection");
    suite.expect(prodigyCollectNicSubnets(liveNics, captures), "collect_nic_subnets_records_default_route_commands");
    auto captureForPhase = [&](const String& phase) -> const MachineToolCapture * {
      for (const MachineToolCapture& capture : captures)
      {
        if (capture.phase == phase)
        {
          return &capture;
        }
      }
      return nullptr;
    };
    const MachineToolCapture *routeShow4 = captureForPhase("route-show-ipv4"_ctv);
    const MachineToolCapture *routeShow6 = captureForPhase("route-show-ipv6"_ctv);
    const MachineToolCapture *routeGet4 = captureForPhase("route-get-ipv4"_ctv);
    const MachineToolCapture *routeGet6 = captureForPhase("route-get-ipv6"_ctv);
    suite.expect(routeShow4 && routeShow4->succeeded && prodigyStringContains(routeShow4->command, "sh -lc 'ip -j -4 route show table all'"), "collect_nic_subnets_quotes_ipv4_default_route_inventory");
    suite.expect(routeShow6 && routeShow6->succeeded && prodigyStringContains(routeShow6->command, "sh -lc 'ip -j -6 route show table all'"), "collect_nic_subnets_quotes_ipv6_default_route_inventory");
    suite.expect(routeGet4 && prodigyStringContains(routeGet4->command, "sh -lc ") && prodigyStringContains(routeGet4->command, "ip -j -4 route get"), "collect_nic_subnets_quotes_ipv4_default_route_lookup");
    suite.expect(routeGet6 && prodigyStringContains(routeGet6->command, "sh -lc ") && prodigyStringContains(routeGet6->command, "ip -j -6 route get"), "collect_nic_subnets_quotes_ipv6_default_route_lookup");

    Vector<ProdigyNicGatewayMapping> liveDefaults = {};
    if (routeShow4 && routeShow4->succeeded)
    {
      prodigyCollectNicDefaultRouteGateways(routeShow4->output, false, liveDefaults);
    }
    if (routeShow6 && routeShow6->succeeded)
    {
      prodigyCollectNicDefaultRouteGateways(routeShow6->output, true, liveDefaults);
    }
    auto hasSelectedSource = [&](bool is6) -> bool {
      for (const MachineNicHardwareProfile& nic : liveNics)
      {
        for (const MachineNicSubnetHardwareProfile& subnet : nic.subnets)
        {
          if (subnet.internetReachable && subnet.address.is6 == is6)
          {
            return true;
          }
        }
      }
      return false;
    };
    // Recompute the authority on fresh subnets: the kernel-selected source of
    // a default route, else the default route's own source.
    Vector<MachineNicHardwareProfile> authorityNics = liveNics;
    for (MachineNicHardwareProfile& nic : authorityNics)
    {
      for (MachineNicSubnetHardwareProfile& subnet : nic.subnets)
      {
        subnet.internetReachable = false;
        subnet.gateway = {};
      }
    }
    auto routeAuthority = [&](const MachineToolCapture *routeGet, bool is6) -> bool {
      return (routeGet && routeGet->succeeded && prodigyApplyNicDefaultRouteSource(authorityNics, liveDefaults, routeGet->output, is6)) ||
          prodigyApplyNicDefaultRoutePreferredSource(authorityNics, liveDefaults, is6);
    };
    suite.expect(routeAuthority(routeGet4, false) == hasSelectedSource(false),
                 "collect_nic_subnets_ipv4_selected_source_matches_default_route_authority");
    suite.expect(routeAuthority(routeGet6, true) == hasSelectedSource(true),
                 "collect_nic_subnets_ipv6_selected_source_matches_default_route_authority");
  }

  {
    // wizard's layout: each boot disk carries an ESP and two md members, and
    // two data disks hold one md array under LUKS and LVM.
    const String lsblk =
        "{\"blockdevices\":["
        "{\"name\":\"nvme0n1\",\"type\":\"disk\",\"size\":2000398934016,\"mountpoints\":[null],\"children\":["
        "{\"name\":\"nvme0n1p1\",\"type\":\"part\",\"mountpoints\":[\"/boot/efi\"]},"
        "{\"name\":\"nvme0n1p2\",\"type\":\"part\",\"mountpoints\":[null],\"children\":[{\"name\":\"md127\",\"type\":\"raid1\",\"mountpoints\":[\"/boot\"]}]},"
        "{\"name\":\"nvme0n1p3\",\"type\":\"part\",\"mountpoints\":[null],\"children\":[{\"name\":\"md126\",\"type\":\"raid5\",\"mountpoints\":[\"/\"]}]}]},"
        "{\"name\":\"nvme1n1\",\"type\":\"disk\",\"size\":2000398934016,\"mountpoints\":[null],\"children\":["
        "{\"name\":\"nvme1n1p1\",\"type\":\"part\",\"mountpoints\":[null]},"
        "{\"name\":\"nvme1n1p2\",\"type\":\"part\",\"mountpoints\":[null],\"children\":[{\"name\":\"md127\",\"type\":\"raid1\",\"mountpoints\":[\"/boot\"]}]},"
        "{\"name\":\"nvme1n1p3\",\"type\":\"part\",\"mountpoints\":[null],\"children\":[{\"name\":\"md126\",\"type\":\"raid5\",\"mountpoints\":[\"/\"]}]}]},"
        "{\"name\":\"nvme2n1\",\"type\":\"disk\",\"size\":4000787030016,\"mountpoints\":[null],\"children\":["
        "{\"name\":\"md125\",\"type\":\"raid1\",\"mountpoints\":[null],\"children\":[{\"name\":\"data_crypt\",\"type\":\"crypt\",\"mountpoints\":[null],\"children\":["
        "{\"name\":\"vg-data\",\"type\":\"lvm\",\"mountpoints\":[\"/srv/data\"]}]}]}]},"
        "{\"name\":\"nvme3n1\",\"type\":\"disk\",\"size\":4000787030016,\"mountpoints\":[null],\"children\":["
        "{\"name\":\"md125\",\"type\":\"raid1\",\"mountpoints\":[null],\"children\":[{\"name\":\"data_crypt\",\"type\":\"crypt\",\"mountpoints\":[null],\"children\":["
        "{\"name\":\"vg-data\",\"type\":\"lvm\",\"mountpoints\":[\"/srv/data\"]}]}]}]},"
        "{\"name\":\"nvme4n1\",\"type\":\"disk\",\"size\":4000787030016,\"mountpoints\":[null]}"
        "]}"_ctv;
    Vector<ProdigyLsblkRow> rows = {};
    suite.expect(prodigyParseLsblkJSON(lsblk, rows), "parse_stacked_lsblk_json");
    Vector<MachineDiskHardwareProfile> disks = {};
    for (const ProdigyLsblkRow& row : rows)
    {
      if (row.type == "disk"_ctv)
      {
        disks.emplace_back().name = row.name;
      }
    }
    prodigyAssignDiskMountPathsFromLsblkRows(rows, disks);
    suite.expect(disks.size() == 5, "stacked_lsblk_disk_count");
    suite.expect(disks.size() == 5 && disks[0].mountPath == "/boot/efi"_ctv, "stacked_lsblk_direct_partition_mount");
    suite.expect(disks.size() == 5 && disks[1].mountPath == "/boot"_ctv, "stacked_lsblk_md_member_mount");
    suite.expect(disks.size() == 5 && disks[2].mountPath == "/srv/data"_ctv && disks[3].mountPath == "/srv/data"_ctv,
                 "stacked_lsblk_lvm_on_crypt_on_md_mount_reaches_every_member");
    suite.expect(disks.size() == 5 && disks[4].mountPath.empty(), "stacked_lsblk_unmounted_disk_has_no_mount");
    Vector<String> storageMounts = {};
    prodigyCollectUniqueContainerStorageMountPaths(disks, storageMounts);
    suite.expect(storageMounts.size() == 1 && storageMounts[0] == "/srv/data"_ctv, "stacked_lsblk_data_volume_offers_container_storage");
  }

  {
    // A bare metal server: one volume group over the space behind the system
    // and the whole second disk.
    const String volumes =
        "{\"name\":\"prodigy-containers\",\"type\":\"lvm\",\"mountpoints\":[\"/containers\"]},"
        "{\"name\":\"prodigy-data\",\"type\":\"lvm\",\"mountpoints\":[\"/mnt/prodigy-data\"]}"_ctv;
    String lsblk = {};
    lsblk.snprintf<
        "{\"blockdevices\":[{\"name\":\"sda\",\"type\":\"disk\",\"size\":960197124096,\"serial\":\"A\",\"mountpoints\":[],\"children\":["
        "{\"name\":\"sda1\",\"type\":\"part\",\"mountpoints\":[\"/\"]},{\"name\":\"sda2\",\"type\":\"part\",\"mountpoints\":[],\"children\":[{}]}]},"
        "{\"name\":\"sdb\",\"type\":\"disk\",\"size\":960197124096,\"serial\":\"B\",\"mountpoints\":[],\"children\":[{}]}]}"_ctv>(volumes, volumes);
    Vector<ProdigyLsblkRow> rows = {};
    Vector<MachineDiskHardwareProfile> disks = {};
    suite.expect(prodigyParseLsblkJSON(lsblk, rows), "one_volume_lsblk_parses");
    prodigyBuildDisksFromLsblkRows(rows, disks);
    Vector<String> storageMounts = {};
    prodigyCollectUniqueContainerStorageMountPaths(disks, storageMounts);
    suite.expect(disks.size() == 2 && disks[0].serial == "A"_ctv && disks[1].serial == "B"_ctv &&
                     storageMounts.size() == 1 && storageMounts[0] == prodigyDataVolumeMountPath,
                 "one_volume_offers_container_storage_and_keeps_each_physical_disk");
  }

  {
    // wizard's real lsblk and df: four SN8100 boot disks hold md127 (/boot)
    // and md126 RAID5 xfs (/, 5713079 MB), four SN7100 4 TB disks are ZFS
    // members with no imported pool, and the BMC exposes an empty 0-byte
    // virtual disk. /containers is a directory on /.
    const String lsblk =
        "{\"blockdevices\":[{\"name\":\"sda\",\"type\":\"disk\",\"size\":0,\"model\":\"Virtual HDisk0\",\"tran\":\"usb\",\"mountpo"
        "ints\":[]},{\"name\":\"sr0\",\"type\":\"rom\",\"size\":1073741312,\"model\":\"Virtual CDROM0\",\"tran\":\"usb\",\"mountp"
        "oints\":[]},{\"name\":\"nvme1n1\",\"type\":\"disk\",\"size\":2000398934016,\"model\":\"WD_BLACK SN8100 2000GB\",\"tr"
        "an\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme1n1p1\",\"type\":\"part\",\"size\":536870912,\"tran\":\"n"
        "vme\",\"mountpoints\":[]},{\"name\":\"nvme1n1p2\",\"type\":\"part\",\"size\":2147483648,\"tran\":\"nvme\",\"mountpoint"
        "s\":[],\"children\":[{\"name\":\"md127\",\"type\":\"raid1\",\"size\":2147418112,\"mountpoints\":[\"/boot\"]}]},{\"name"
        "\":\"nvme1n1p3\",\"type\":\"part\",\"size\":1997713513984,\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":"
        "\"md126\",\"type\":\"raid5\",\"size\":5992734523392,\"mountpoints\":[\"/\"]}]}]},{\"name\":\"nvme0n1\",\"type\":\"disk\""
        ",\"size\":2000398934016,\"model\":\"WD_BLACK SN8100 2000GB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\""
        "name\":\"nvme0n1p1\",\"type\":\"part\",\"size\":536870912,\"tran\":\"nvme\",\"mountpoints\":[\"/boot/efi\"]},{\"name\":"
        "\"nvme0n1p2\",\"type\":\"part\",\"size\":2147483648,\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"md12"
        "7\",\"type\":\"raid1\",\"size\":2147418112,\"mountpoints\":[\"/boot\"]}]},{\"name\":\"nvme0n1p3\",\"type\":\"part\",\"si"
        "ze\":1997713513984,\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"md126\",\"type\":\"raid5\",\"size\":5"
        "992734523392,\"mountpoints\":[\"/\"]}]}]},{\"name\":\"nvme7n1\",\"type\":\"disk\",\"size\":2000398934016,\"model\":\""
        "WD_BLACK SN8100 2000GB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme7n1p1\",\"type\":\"part\""
        ",\"size\":536870912,\"tran\":\"nvme\",\"mountpoints\":[]},{\"name\":\"nvme7n1p2\",\"type\":\"part\",\"size\":214748364"
        "8,\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"md127\",\"type\":\"raid1\",\"size\":2147418112,\"mount"
        "points\":[\"/boot\"]}]},{\"name\":\"nvme7n1p3\",\"type\":\"part\",\"size\":1997713513984,\"tran\":\"nvme\",\"mountpoin"
        "ts\":[],\"children\":[{\"name\":\"md126\",\"type\":\"raid5\",\"size\":5992734523392,\"mountpoints\":[\"/\"]}]}]},{\"na"
        "me\":\"nvme6n1\",\"type\":\"disk\",\"size\":2000398934016,\"model\":\"WD_BLACK SN8100 2000GB\",\"tran\":\"nvme\",\"mou"
        "ntpoints\":[],\"children\":[{\"name\":\"nvme6n1p1\",\"type\":\"part\",\"size\":536870912,\"tran\":\"nvme\",\"mountpoin"
        "ts\":[]},{\"name\":\"nvme6n1p2\",\"type\":\"part\",\"size\":2147483648,\"tran\":\"nvme\",\"mountpoints\":[],\"children"
        "\":[{\"name\":\"md127\",\"type\":\"raid1\",\"size\":2147418112,\"mountpoints\":[\"/boot\"]}]},{\"name\":\"nvme6n1p3\",\""
        "type\":\"part\",\"size\":1997713513984,\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"md126\",\"type\":"
        "\"raid5\",\"size\":5992734523392,\"mountpoints\":[\"/\"]}]}]},{\"name\":\"nvme2n1\",\"type\":\"disk\",\"size\":4000787"
        "030016,\"model\":\"WD_BLACK SN7100 4TB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme2n1p1\","
        "\"type\":\"part\",\"size\":4000776716288,\"tran\":\"nvme\",\"mountpoints\":[]},{\"name\":\"nvme2n1p9\",\"type\":\"part\""
        ",\"size\":8388608,\"tran\":\"nvme\",\"mountpoints\":[]}]},{\"name\":\"nvme5n1\",\"type\":\"disk\",\"size\":40007870300"
        "16,\"model\":\"WD_BLACK SN7100 4TB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme5n1p1\",\"typ"
        "e\":\"part\",\"size\":4000776716288,\"tran\":\"nvme\",\"mountpoints\":[]},{\"name\":\"nvme5n1p9\",\"type\":\"part\",\"si"
        "ze\":8388608,\"tran\":\"nvme\",\"mountpoints\":[]}]},{\"name\":\"nvme3n1\",\"type\":\"disk\",\"size\":4000787030016,\""
        "model\":\"WD_BLACK SN7100 4TB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme3n1p1\",\"type\":\""
        "part\",\"size\":4000776716288,\"tran\":\"nvme\",\"mountpoints\":[]},{\"name\":\"nvme3n1p9\",\"type\":\"part\",\"size\":"
        "8388608,\"tran\":\"nvme\",\"mountpoints\":[]}]},{\"name\":\"nvme4n1\",\"type\":\"disk\",\"size\":4000787030016,\"mode"
        "l\":\"WD_BLACK SN7100 4TB\",\"tran\":\"nvme\",\"mountpoints\":[],\"children\":[{\"name\":\"nvme4n1p1\",\"type\":\"part"
        "\",\"size\":4000776716288,\"tran\":\"nvme\",\"mountpoints\":[]},{\"name\":\"nvme4n1p9\",\"type\":\"part\",\"size\":8388"
        "608,\"tran\":\"nvme\",\"mountpoints\":[]}]}]}"_ctv;
    Vector<ProdigyLsblkRow> rows = {};
    suite.expect(prodigyParseLsblkJSON(lsblk, rows), "wizard_lsblk_parses");
    MachineHardwareProfile hardware = {};
    prodigyBuildDisksFromLsblkRows(rows, hardware.disks);
    bool sawEmptyVirtualDisk = false;
    uint64_t rawMB = 0;
    for (const MachineDiskHardwareProfile& disk : hardware.disks)
    {
      sawEmptyVirtualDisk = sawEmptyVirtualDisk || disk.name == "sda"_ctv;
      rawMB += disk.sizeMB;
    }
    suite.expect(hardware.disks.size() == 8 && sawEmptyVirtualDisk == false, "wizard_disks_exclude_empty_virtual_media");
    suite.expect(rawMB == 22'892'704, "wizard_raw_disk_sum");
    suite.expect(prodigyMachineHardwareContainerStorageMB(hardware) == 22'892'704,
                 "container_storage_falls_back_to_raw_sum_for_neuron_without_filesystem_entries");

    auto wizardStat = [](const String& path, uint64_t& sizeMB, uint64_t& deviceID) -> bool {
      if (path == "/containers"_ctv)
      {
        sizeMB = 5'713'079;
        deviceID = 2430;
        return true;
      }
      return false;
    };
    prodigyAppendContainerStorageFilesystems(hardware.disks, wizardStat);
    suite.expect(hardware.disks.size() == 9 && prodigyDiskIsContainerStorageFilesystem(hardware.disks[8]) &&
                     hardware.disks[8].mountPath == "/containers"_ctv,
                 "wizard_container_store_filesystem_entry");
    suite.expect(prodigyMachineHardwareContainerStorageMB(hardware) == 5'713'079, "wizard_container_storage_is_the_data_volume");

    hardware.inventoryComplete = true;
    hardware.cpu.logicalCores = 48;
    hardware.memory.totalMB = 257'067;
    ClusterMachine clusterMachine = {};
    prodigyApplyHardwareProfileToClusterMachine(clusterMachine, hardware);
    suite.expect(clusterMachine.totalStorageMB == 5'713'079, "wizard_brain_total_storage_is_container_capacity");
    Machine machine = {};
    prodigyApplyHardwareProfileToMachine(machine, hardware);
    suite.expect(machine.totalStorageMB == 5'713'079, "wizard_machine_total_storage_is_container_capacity");
  }

  {
    // A separate data volume adds its filesystem once; a mount on the same
    // device as /containers adds nothing.
    Vector<MachineDiskHardwareProfile> disks = {};
    MachineDiskHardwareProfile root = {};
    root.name = "nvme0n1"_ctv;
    root.sizeMB = 1'907'729;
    root.mountPath = "/"_ctv;
    disks.push_back(root);
    MachineDiskHardwareProfile dataA = {};
    dataA.name = "nvme2n1"_ctv;
    dataA.sizeMB = 3'815'447;
    dataA.mountPath = "/srv/data"_ctv;
    disks.push_back(dataA);
    MachineDiskHardwareProfile dataB = dataA;
    dataB.name = "nvme3n1"_ctv;
    disks.push_back(dataB);
    MachineDiskHardwareProfile sameDevice = {};
    sameDevice.name = "nvme4n1"_ctv;
    sameDevice.sizeMB = 3'815'447;
    sameDevice.mountPath = "/srv/scratch"_ctv;
    disks.push_back(sameDevice);
    auto stat = [](const String& path, uint64_t& sizeMB, uint64_t& deviceID) -> bool {
      if (path == "/containers"_ctv) { sizeMB = 1'800'000; deviceID = 1; return true; }
      if (path == "/srv/data"_ctv) { sizeMB = 3'700'000; deviceID = 2; return true; }
      if (path == "/srv/scratch"_ctv) { sizeMB = 1'800'000; deviceID = 1; return true; }
      return false;
    };
    prodigyAppendContainerStorageFilesystems(disks, stat);
    MachineHardwareProfile hardware = {};
    hardware.disks = disks;
    suite.expect(prodigyMachineHardwareContainerStorageMB(hardware) == 5'500'000,
                 "container_storage_counts_each_filesystem_once");

    auto verified = [](uint64_t rawMB, uint64_t device) { return rawMB == 1'800'000 && device == 1; };
    for (unsigned refresh = 0; refresh != 2; ++refresh)
    {
      Vector<MachineDiskHardwareProfile> sample = {root, dataA, dataB, sameDevice};
      prodigyAppendContainerStorageFilesystems(sample, stat, verified);
      hardware.disks = sample;
      suite.expect(sample.size() == 6 && prodigyDiskIsContainerQuotaRoot(sample[4]) &&
                       sample[4].sizeMB == 1'800'000 && sample[5].sizeMB == 3'700'000 &&
                       !prodigyDiskIsContainerQuotaRoot(sample[5]) &&
                       prodigyMachineHardwareContainerStorageMB(hardware) == 5'500'000,
                   "verified_quota_root_reports_its_whole_fresh_sample");
    }
  }

  {
    for (uint64_t physical : {4096ULL, 8192ULL, 16384ULL, 17408ULL})
    {
      auto read = [physical](const String& path, uint64_t& raw, uint64_t& device) {
        if (path != "/containers"_ctv) return false;
        raw = physical;
        device = 5;
        return true;
      };
      MachineHardwareProfile hardware = {};
      prodigyAppendContainerStorageFilesystems(hardware.disks, read,
          [](uint64_t, uint64_t device) { return device == 5; });
      suite.expect(hardware.disks.size() == 1 && prodigyDiskIsContainerQuotaRoot(hardware.disks[0]) &&
                       prodigyMachineHardwareContainerStorageMB(hardware) == physical,
                   "verified_quota_root_withholds_nothing_by_size");
      hardware.disks.clear();
      prodigyAppendContainerStorageFilesystems(hardware.disks, read,
          [](uint64_t, uint64_t device) { return device == 9; });
      suite.expect(hardware.disks.size() == 1 && !prodigyDiskIsContainerQuotaRoot(hardware.disks[0]) &&
                       hardware.disks[0].sizeMB == physical, "unverified_sample_never_publishes_artifact_grant");
    }
  }

  {
    MachineHardwareProfile hardware = {};
    hardware.cpu.logicalCores = 48;
    prodigyDescribeIncompleteHardwareInventory(hardware, false, true);
    suite.expect(hardware.inventoryFailure == "hardware inventory incomplete: no memory no storage"_ctv,
                 "incomplete_inventory_names_each_missing_part");
    hardware.memory.totalMB = 257'067;
    prodigyDescribeIncompleteHardwareInventory(hardware, true, false);
    suite.expect(hardware.inventoryFailure == "hardware inventory incomplete: no addressed network interface"_ctv,
                 "incomplete_inventory_names_missing_network_addressing");
  }

  {
    String command = {};
    prodigyBuildDiskInventoryLsblkCommand(command);
    suite.expect(prodigyStringContains(command, "lsblk -J -e7 -b"), "disk_inventory_lsblk_excludes_loop_devices");
    suite.expect(prodigyStringContains(command, "NAME,KNAME,PATH,TYPE,SIZE,MODEL,SERIAL,WWN,ROTA,TRAN,LOG-SEC,PHY-SEC,MOUNTPOINTS"), "disk_inventory_lsblk_keeps_required_columns");
  }

  {
    MachineHardwareProfile hardware = {};
    hardware.cpu.model = "Intel(R) Xeon(R)"_ctv;
    hardware.cpu.logicalCores = 8;
    hardware.memory.totalMB = 32'768;
    hardware.inventoryComplete = true;
    hardware.network.internet.attempted = true;
    hardware.network.internet.latencyMs = 12;
    hardware.network.internet.downloadMbps = 500;
    hardware.network.internet.uploadMbps = 500;
    hardware.network.internet.sourceAddress = IPAddress("10.0.0.10", false);
    hardware.captures.push_back(MachineToolCapture {
        .tool = "lsblk"_ctv,
        .phase = "inventory"_ctv,
        .command = "lsblk -J"_ctv,
        .output = "{\"blockdevices\":[]}"_ctv,
        .attempted = true,
        .succeeded = true});

    MachineDiskHardwareProfile disk = {};
    disk.name = "nvme0n1"_ctv;
    disk.sizeMB = 512'000;
    disk.benchmark.captures.push_back(MachineToolCapture {
        .tool = "fio"_ctv,
        .phase = "randread"_ctv,
        .output = "{\"jobs\":[]}"_ctv,
        .attempted = true,
        .succeeded = true});
    hardware.disks.push_back(disk);

    ClusterMachine clusterMachine = {};
    clusterMachine.ownership.mode = ClusterMachineOwnershipMode::wholeMachine;
    prodigyApplyHardwareProfileToClusterMachine(clusterMachine, hardware);

    suite.expect(prodigyMachineHardwareInventoryReady(clusterMachine.hardware), "cluster_machine_hardware_ready");
    suite.expect(clusterMachine.totalLogicalCores == 8, "cluster_machine_total_cores_from_hardware");
    suite.expect(clusterMachine.totalMemoryMB == 32'768, "cluster_machine_total_memory_from_hardware");
    suite.expect(clusterMachine.totalStorageMB == 512'000, "cluster_machine_total_storage_from_hardware");
    suite.expect(clusterMachine.ownedLogicalCores == 6, "cluster_machine_owned_cores_reserved");
    suite.expect(clusterMachine.ownedMemoryMB == (32'768 - 4096), "cluster_machine_owned_memory_reserved");
    suite.expect(clusterMachine.ownedStorageMB == (512'000 - 4096), "cluster_machine_owned_storage_reserved");
    suite.expect(clusterMachine.hardware.captures.size() == 1, "cluster_machine_preserves_global_captures");
    suite.expect(clusterMachine.hardware.disks[0].benchmark.captures.size() == 1, "cluster_machine_preserves_disk_captures");
    suite.expect(clusterMachine.hasInternetAccess, "cluster_machine_has_internet_access_from_hardware");
  }

  {
    MachineHardwareProfile hardware = {};
    hardware.cpu.logicalCores = 16;
    hardware.memory.totalMB = 65'536;
    hardware.inventoryComplete = true;

    MachineDiskHardwareProfile disk = {};
    disk.sizeMB = 1'024'000;
    hardware.disks.push_back(disk);
    hardware.network.internet.attempted = true;
    hardware.network.internet.latencyMs = 9;
    hardware.network.internet.downloadMbps = 800;
    hardware.network.internet.uploadMbps = 700;
    hardware.network.internet.sourceAddress = IPAddress("192.168.1.20", false);

    Machine machine = {};
    machine.ownershipMode = uint8_t(ClusterMachineOwnershipMode::hardCaps);
    machine.ownershipLogicalCoresCap = 4;
    machine.ownershipMemoryMBCap = 8192;
    machine.ownershipStorageMBCap = 204'800;
    prodigyApplyHardwareProfileToMachine(machine, hardware);

    suite.expect(machine.totalLogicalCores == 16, "machine_total_cores_from_hardware");
    suite.expect(machine.totalMemoryMB == 65'536, "machine_total_memory_from_hardware");
    suite.expect(machine.totalStorageMB == 1'024'000, "machine_total_storage_from_hardware");
    suite.expect(machine.ownedLogicalCores == 4, "machine_owned_cores_hardcap");
    suite.expect(machine.ownedMemoryMB == 8192, "machine_owned_memory_hardcap");
    suite.expect(machine.ownedStorageMB == 204'800, "machine_owned_storage_hardcap");
    suite.expect(machine.hasInternetAccess, "machine_has_internet_access_from_hardware");
  }

  {
    Machine machine = {};
    machine.totalLogicalCores = 2;
    machine.totalMemoryMB = 8192;
    machine.totalStorageMB = 51'200;
    machine.ownedLogicalCores = 0;
    machine.ownedMemoryMB = 4096;
    machine.ownedStorageMB = 47'104;

    suite.expect(prodigyMachineReadyResourcesAvailable(machine), "machine_ready_resources_use_total_cores_when_owned_zero");
  }

  {
    ClusterStatusReport report = {};
    MachineStatusReport& machine = report.machineReports.emplace_back();
    machine.cloud.schema = "aws-brain-vm"_ctv;
    machine.state = "healthy"_ctv;
    machine.isBrain = true;
    machine.cloud.cloudID = "i-0abc"_ctv;
    machine.ssh.address = "54.0.0.10"_ctv;
    machine.ssh.port = 22;
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.publicAddresses, "54.0.0.10"_ctv, 24, "54.0.0.1"_ctv);
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, "10.0.0.10"_ctv, 24, "10.0.0.1"_ctv);
    machine.deployedContainers.push_back("c-1"_ctv);
    machine.applicationNames.push_back("radar"_ctv);
    machine.deploymentIDs.push_back("101"_ctv);
    machine.shardGroups.push_back("7"_ctv);
    machine.activeContainers = 1;
    machine.activeIsolatedLogicalCores = 2;
    machine.activeMemoryMB = 2048;
    machine.activeStorageMB = 8192;
    machine.reservedContainers = 1;
    machine.reservedIsolatedLogicalCores = 2;
    machine.reservedSharedCPUMillis = 500;
    machine.reservedMemoryMB = 1024;
    machine.reservedStorageMB = 4096;
    machine.approvedBundleSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv;
    machine.updateStage = "idle"_ctv;
    machine.hardware.inventoryComplete = true;
    // A Unix-epoch millisecond stamp no longer fits in 32 bits.
    machine.hardware.collectedAtMs = 1'796'776'868'186;
    machine.hardware.cpu.model = "Intel(R) Xeon(R)"_ctv;
    machine.hardware.cpu.logicalCores = 8;
    machine.hardware.memory.totalMB = 32'768;
    machine.hardware.network.internet.latencyMs = 12;
    machine.hardware.network.internet.downloadMbps = 940;
    machine.hardware.network.internet.uploadMbps = 880;
    machine.hardware.network.internet.serverName = "Example Fiber / Ashburn, VA"_ctv;
    machine.hardware.network.internet.attempted = true;
    machine.hardware.network.internet.failure = "speedtest timed out"_ctv;
    machine.hardware.benchmarkFailure = "optional hardware benchmarks deferred from boot path"_ctv;
    machine.hardware.captures.push_back(MachineToolCapture {
        .tool = "lsblk"_ctv,
        .phase = "inventory"_ctv,
        .output = "{\"blockdevices\":[]}"_ctv,
        .attempted = true,
        .succeeded = true});

    String text = {};
    report.stringify(text);
    suite.expect(stringContains(text, "Machine: state=healthy role=brain cloudSchema=aws-brain-vm"), "cluster_report_includes_machine_schema");
    suite.expect(stringContains(text, "role=brain"), "cluster_report_includes_machine_role");
    suite.expect(stringContains(text, "collectedAtMs=1796776868186 inventoryComplete=1"), "cluster_report_prints_full_hardware_collection_time");
    suite.expect(stringContains(text, "benchmarksComplete=0 inventoryFailure= benchmarkFailure=optional hardware benchmarks deferred from boot path\n"),
                 "cluster_report_names_why_benchmark_figures_are_zero");
    suite.expect(stringContains(text, "attempted=1 failure=speedtest timed out\n"), "cluster_report_names_internet_benchmark_failure");
    suite.expect(stringContains(text, "placement containers=c-1 applications=radar deploymentIDs=101 shardGroups=7"), "cluster_report_includes_placement");
    suite.expect(stringContains(text, "capacity active containers=1 isolatedLogicalCores=2 sharedCPUMillis=0 memoryMB=2048 storageMB=8192 reserved containers=1 isolatedLogicalCores=2 sharedCPUMillis=500 memoryMB=1024 storageMB=4096"), "cluster_report_includes_capacity");
    suite.expect(stringContains(text, "maintenance runningProdigyVersion= approvedBundleSHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa updateStage=idle stagedBundleSHA256="), "cluster_report_includes_maintenance");
    suite.expect(stringContains(text, "tool=lsblk phase=inventory"), "cluster_report_includes_tool_capture");
    suite.expect(stringContains(text, "{\"blockdevices\":[]}"), "cluster_report_includes_tool_output");
    suite.expect(stringContains(text, "internet latencyMs=12 downloadMbps=940 uploadMbps=880 server=Example Fiber / Ashburn, VA"), "cluster_report_includes_internet_benchmark");
  }

  {
    ClusterStatusReport report = {};
    report.hasTopology = true;

    ClusterMachine& topologyMachine = report.topology.machines.emplace_back();
    topologyMachine.hardware.inventoryComplete = true;
    topologyMachine.hardware.cpu.model = "topology-cpu"_ctv;
    topologyMachine.hardware.captures.push_back(MachineToolCapture {
        .tool = "lspci"_ctv,
        .phase = "inventory"_ctv,
        .output = "topology-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    MachineDiskHardwareProfile topologyDisk = {};
    topologyDisk.name = "nvme-topology"_ctv;
    topologyDisk.benchmark.captures.push_back(MachineToolCapture {
        .tool = "fio"_ctv,
        .phase = "benchmark"_ctv,
        .output = "topology-disk-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    topologyMachine.hardware.disks.push_back(topologyDisk);

    MachineStatusReport& machine = report.machineReports.emplace_back();
    machine.hardware.inventoryComplete = true;
    machine.hardware.cpu.model = "machine-cpu"_ctv;
    machine.hardware.network.internet.downloadMbps = 1234;
    machine.hardware.captures.push_back(MachineToolCapture {
        .tool = "dmidecode"_ctv,
        .phase = "inventory"_ctv,
        .output = "machine-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    MachineDiskHardwareProfile machineDisk = {};
    machineDisk.name = "nvme-machine"_ctv;
    machineDisk.benchmark.captures.push_back(MachineToolCapture {
        .tool = "fio"_ctv,
        .phase = "benchmark"_ctv,
        .output = "machine-disk-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    machine.hardware.disks.push_back(machineDisk);

    prodigyPrepareClusterStatusReportForTransport(report);

    suite.expect(report.topology.machines[0].hardware.captures.size() == 0, "cluster_report_transport_strips_topology_global_captures");
    suite.expect(report.topology.machines[0].hardware.disks[0].benchmark.captures.size() == 0, "cluster_report_transport_strips_topology_disk_captures");
    suite.expect(report.machineReports[0].hardware.captures.size() == 0, "cluster_report_transport_strips_machine_global_captures");
    suite.expect(report.machineReports[0].hardware.disks[0].benchmark.captures.size() == 0, "cluster_report_transport_strips_machine_disk_captures");
    suite.expect(report.topology.machines[0].hardware.cpu.model == "topology-cpu"_ctv, "cluster_report_transport_keeps_topology_summary");
    suite.expect(report.machineReports[0].hardware.cpu.model == "machine-cpu"_ctv, "cluster_report_transport_keeps_machine_summary");
    suite.expect(report.machineReports[0].hardware.network.internet.downloadMbps == 1234, "cluster_report_transport_keeps_machine_internet_summary");

    String serialized = {};
    BitseryEngine::serialize(serialized, report);
    ClusterStatusReport roundtrip = {};
    suite.expect(BitseryEngine::deserializeSafe(serialized, roundtrip), "cluster_report_transport_roundtrip");
    suite.expect(roundtrip.topology.machines.size() == 1, "cluster_report_transport_roundtrip_topology_machine_count");
    suite.expect(roundtrip.machineReports.size() == 1, "cluster_report_transport_roundtrip_machine_report_count");
    suite.expect(roundtrip.topology.machines[0].hardware.captures.size() == 0, "cluster_report_transport_roundtrip_topology_captures_cleared");
    suite.expect(roundtrip.machineReports[0].hardware.captures.size() == 0, "cluster_report_transport_roundtrip_machine_captures_cleared");
  }

  {
    ClusterTopology topology = {};
    ClusterMachine& machine = topology.machines.emplace_back();
    machine.hardware.inventoryComplete = true;
    machine.hardware.cpu.model = "topology-cpu"_ctv;
    machine.hardware.cpu.logicalCores = 12;
    machine.hardware.memory.totalMB = 65'536;
    machine.hardware.network.internet.downloadMbps = 1500;
    machine.hardware.captures.push_back(MachineToolCapture {
        .tool = "dmidecode"_ctv,
        .phase = "inventory"_ctv,
        .output = "global-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    machine.hardware.cpu.captures.push_back(MachineToolCapture {
        .tool = "lscpu"_ctv,
        .phase = "inventory"_ctv,
        .output = "cpu-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    MachineDiskHardwareProfile disk = {};
    disk.name = "nvme-authoritative"_ctv;
    disk.sizeMB = 2'048'000;
    disk.benchmark.captures.push_back(MachineToolCapture {
        .tool = "fio"_ctv,
        .phase = "benchmark"_ctv,
        .output = "disk-capture"_ctv,
        .attempted = true,
        .succeeded = true});
    machine.hardware.disks.push_back(disk);

    String dirty = {};
    BitseryEngine::serialize(dirty, topology);

    prodigyStripMachineHardwareCapturesFromClusterTopology(topology);

    String clean = {};
    BitseryEngine::serialize(clean, topology);

    suite.expect(topology.machines[0].hardware.captures.empty(), "authoritative_topology_transport_strips_global_captures");
    suite.expect(topology.machines[0].hardware.cpu.captures.empty(), "authoritative_topology_transport_strips_cpu_captures");
    suite.expect(topology.machines[0].hardware.disks[0].benchmark.captures.empty(), "authoritative_topology_transport_strips_disk_captures");
    suite.expect(topology.machines[0].hardware.cpu.model == "topology-cpu"_ctv, "authoritative_topology_transport_keeps_cpu_summary");
    suite.expect(topology.machines[0].hardware.cpu.logicalCores == 12, "authoritative_topology_transport_keeps_core_summary");
    suite.expect(topology.machines[0].hardware.memory.totalMB == 65'536, "authoritative_topology_transport_keeps_memory_summary");
    suite.expect(topology.machines[0].hardware.network.internet.downloadMbps == 1500, "authoritative_topology_transport_keeps_network_summary");
    suite.expect(clean.size() < dirty.size(), "authoritative_topology_transport_shrinks_serialized_payload");
  }

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
