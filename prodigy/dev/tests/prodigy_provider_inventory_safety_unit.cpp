// Provider client regressions found by the pre-release audit: inventory
// scoping, pagination, purchase settlement and destroy idempotence. Every
// provider here runs against scripted HTTP and delay fakes; no test reaches a
// real provider API.
#include <string_view>
#include <networking/includes.h>
#include <services/debug.h>
#include <services/base64.h>
#include <prodigy/iaas/aws/aws.h>
#include <prodigy/iaas/gcp/gcp.h>
#include <prodigy/iaas/azure/azure.h>
#include <prodigy/iaas/vultr/vultr.h>
#include <prodigy/brain/machine.lifecycle.h>
#include <prodigy/mothership/mothership.provider.machine.destroy.h>

#include <cstdio>
#include <cstring>
#include <unistd.h>
#include <simdjson.h>

class TestSuite {
public:

  int failed = 0;

  // Returns the condition so a scenario stops feeding scripted replies once
  // the provider diverged from the expected request sequence.
  bool expect(bool condition, const char *name)
  {
    if (condition)
    {
      std::fprintf(stdout, "PASS: %s\n", name);
    }
    else
    {
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
    std::fflush(stdout);
    return condition;
  }
};

static bool stringContains(const String& haystack, const char *needle)
{
  std::string_view haystackView(reinterpret_cast<const char *>(haystack.data()), size_t(haystack.size()));
  return needle != nullptr && haystackView.find(needle) != std::string_view::npos;
}

// Completes outstanding requests oldest first, so batch submissions work.
class ScriptedHttp
{
public:

  struct Pending {
    MultiCurlClient::Ticket ticket = {};
    MultiCurlClient::Callback callback = {};
  };

  uint64_t nextTicket = 0;
  Vector<Pending> pending = {};
  Vector<MultiCurlClient::Request> requests = {};

  static MultiCurlClient::Ticket submit(void *context,
                                        MultiCurlClient::Request&& request,
                                        MultiCurlClient::Callback callback)
  {
    ScriptedHttp& client = *static_cast<ScriptedHttp *>(context);
    MultiCurlClient::Ticket ticket = {++client.nextTicket, 1};
    client.pending.push_back({ticket, callback});
    client.requests.push_back(std::move(request));
    return ticket;
  }

  static bool cancel(void *context, MultiCurlClient::Ticket ticket)
  {
    ScriptedHttp& client = *static_cast<ScriptedHttp *>(context);
    for (uint64_t index = 0; index < client.pending.size(); ++index)
    {
      if (client.pending[index].ticket.identifier == ticket.identifier)
      {
        client.pending.erase(client.pending.begin() + index);
        break;
      }
    }
    return true;
  }

  ProdigyHostHttpSubmission submission(void)
  {
    return {this, submit, cancel};
  }

  bool complete(MultiCurlClient::Status status, long statusCode, const String& body = {})
  {
    if (pending.empty()) return false;
    Pending next = pending[0];
    pending.erase(pending.begin());
    MultiCurlClient::Result result = {};
    result.status = status;
    result.statusCode = statusCode;
    result.body = body;
    next.callback.function(next.callback.context, next.ticket, std::move(result));
    return true;
  }

  bool ok(const String& body, long statusCode = 200)
  {
    return complete(MultiCurlClient::Status::success, statusCode, body);
  }

  const MultiCurlClient::Request& last(void) const
  {
    return requests[requests.size() - 1];
  }

  uint32_t count(MultiCurlClient::Method method) const
  {
    uint32_t total = 0;
    for (const auto& request : requests)
      if (request.method == method) total += 1;
    return total;
  }
};

class ScriptedDelay
{
public:

  TimeoutPacket *pending = nullptr;
  uint32_t scheduled = 0;

  static void queue(void *context, TimeoutPacket *packet)
  {
    auto& owner = *static_cast<ScriptedDelay *>(context);
    owner.pending = packet;
    owner.scheduled += 1;
  }

  static void cancel(void *context, TimeoutPacket *packet)
  {
    auto& owner = *static_cast<ScriptedDelay *>(context);
    if (owner.pending == packet) owner.pending = nullptr;
  }

  ProdigyHostDelayOperation::Submission submission(void)
  {
    return {this, queue, cancel};
  }

  bool complete(void)
  {
    if (pending == nullptr) return false;
    TimeoutPacket *packet = pending;
    pending = nullptr;
    packet->dispatcher->dispatchTimeout(packet);
    return true;
  }
};

// Behaves like the Brain's addMachines sink: with incremental bootstrap on,
// it journals each machine it is offered and takes ownership; with it off,
// it ignores the offer and the machine stays the provider's to roll back.
class BrainLikeProgressSink final : public BrainIaaSMachineProvisioningProgressSink {
public:

  bool incremental = false;
  Vector<String> provisioned = {};
  Vector<String> journaled = {};

  void reportMachineProvisioned(const Machine& machine) override
  {
    provisioned.push_back(machine.cloudID);
    if (incremental) journaled.push_back(machine.cloudID);
  }

  bool adoptProvisionedMachine(const Machine& machine) override
  {
    reportMachineProvisioned(machine);
    return incremental;
  }

  void reportMachineProvisioningProgress(const Vector<MachineProvisioningProgress>&) override
  {}
};

// ---------------------------------------------------------------- Vultr

static void configureVultr(VultrBrainIaaS& provider, ScriptedHttp& http, ScriptedDelay *delay = nullptr)
{
  ProdigyProviderServices services = {};
  services.http = http.submission();
  if (delay != nullptr) services.delay = delay->submission();
  services.operationDeadline = MultiCurlClient::Clock::now() + std::chrono::minutes(30);
  provider.configureProviderServices(services);
  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::vultr;
  runtime.providerCredentialMaterial.assign("unit-test-vultr-credential"_ctv);
  runtime.providerScope = "ewr"_ctv;
  provider.configureRuntimeEnvironment(runtime);
}

static const char *vultrScopedVPCPage = R"json({"vpcs":[{"id":"scoped","region":"ewr","description":"prodigy-managed-vpc-ewr-0x1234","v4_subnet":"10.214.32.0","v4_subnet_mask":20}],"meta":{"total":0,"links":{"next":""}}})json";

// One VM with a boot block, answered by URL. A machine that is gone answers
// 404, and its block stays until something deletes it.
struct VultrBootBlockAccount
{
  ScriptedHttp http = {};
  ScriptedDelay delay = {};
  String label = {};
  bool vm = false;
  bool unreadable = false;
  bool block = false;
  bool blockAttached = false;
  uint32_t blockListFailures = 0;
  uint32_t blockDeleteFailures = 0;

  void serve(CoroutineStack& stack)
  {
    const String last = R"json(],"meta":{"total":0,"links":{"next":""}}})json"_ctv;
    for (uint32_t step = 0; step < 400 && stack.hasSuspendedCoroutines(); ++step)
    {
      if (delay.complete()) continue;
      const MultiCurlClient::Request& request = http.last();
      const bool deletes = request.method == MultiCurlClient::Method::delete_;
      String body = {};
      if (stringContains(request.url, "/blocks/vm-1-block"))
      {
        if (blockDeleteFailures > 0) { blockDeleteFailures -= 1; http.ok({}, 503); continue; }
        block = false;
        http.ok({}, 204);
      }
      else if (stringContains(request.url, "/blocks?"))
      {
        if (blockListFailures > 0) { blockListFailures -= 1; http.ok({}, 503); continue; }
        body.append(R"json({"blocks":[)json"_ctv);
        if (block)
        {
          body.append(R"json({"id":"vm-1-block","label":")json"_ctv);
          body.append(label);
          body.append(R"json(-boot","attached_to_instance":")json"_ctv);
          if (blockAttached) body.append("vm-1"_ctv);
          body.append(R"json("})json"_ctv);
        }
        body.append(last);
        http.ok(body);
      }
      else if (stringContains(request.url, "/instances/vm-1"))
      {
        if (deletes) { http.ok({}, vm ? 204 : 404); vm = false; continue; }
        if (vm == false) { http.ok({}, 404); continue; }
        if (unreadable) { http.ok("null"_ctv); continue; }
        body.append(R"json({"instance":{"id":"vm-1","label":")json"_ctv);
        body.append(label);
        body.append(R"json(","tags":["prodigy","prodigy-cluster-0x1234"]}})json"_ctv);
        http.ok(body);
      }
      else if (stringContains(request.url, "/instances") && request.method == MultiCurlClient::Method::post)
      {
        // The create succeeds, but the new machine cannot be read back.
        vm = unreadable = block = true;
        label.reset();
        const std::string_view wire(reinterpret_cast<const char *>(request.body.data()), request.body.size());
        const std::string_view key = "\"label\":\"";
        if (const size_t found = wire.find(key); found != wire.npos)
        {
          const size_t begin = found + key.size();
          label.assign(wire.substr(begin, wire.find('"', begin) - begin));
        }
        http.ok(R"json({"instance":{"id":"vm-1"}})json"_ctv, 202);
      }
      else if (stringContains(request.url, "/instances?"))
      {
        body.append(R"json({"instances":[)json"_ctv);
        if (vm)
        {
          body.append(R"json({"id":"vm-1","label":")json"_ctv);
          body.append(label);
          body.append(R"json(","tags":["prodigy","prodigy-cluster-0x1234"]})json"_ctv);
        }
        body.append(last);
        http.ok(body);
      }
      else if (stringContains(request.url, "/bare-metals?")) http.ok(R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
      else if (stringContains(request.url, "/plans")) http.ok(R"json({"plans":[{"id":"vx1-g-2c-8g","type":"vx1","storage_type":"block_storage","cpu_vendor":"AMD"}],"meta":{"total":1,"links":{"next":""}}})json"_ctv);
      else if (stringContains(request.url, "/vpcs?")) http.ok(String(vultrScopedVPCPage));
      else if (deletes) http.ok({}, 204);
      else http.ok({}, 404);
    }
  }
};

// Vultr keeps a VM's boot block after the VM is gone, and only the VM's label
// leads to it. A cleanup that fails there must not lose the block.
static void testVultrBootBlocksSurviveFailedCleanup(TestSuite& suite)
{
  for (const bool deleteFails : {false, true})
  {
    VultrBootBlockAccount account = {};
    account.label.assign("node-a"_ctv);
    account.vm = account.block = true;
    account.blockListFailures = deleteFails ? 0 : 1;
    account.blockDeleteFailures = deleteFails ? 1 : 0;
    VultrBrainIaaS provider = {};
    configureVultr(provider, account.http, &account.delay);
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "vm-1"_ctv, failure);
    account.serve(stack);
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() && !account.vm && !account.block,
                 deleteFails ? "vultr_destroy_retries_failed_boot_block_delete"
                             : "vultr_destroy_retries_failed_boot_block_list");
  }

  // Without a delay service the first attempt cannot wait, so it must fail,
  // and the next destroy finds the machine already gone.
  for (const bool attached : {false, true})
  {
    VultrBootBlockAccount account = {};
    account.label.assign("node-a"_ctv);
    account.vm = account.block = true;
    account.blockAttached = attached;
    account.blockListFailures = attached ? 0 : 1;
    VultrBrainIaaS provider = {};
    configureVultr(provider, account.http);
    String failure = {};
    {
      CoroutineStack stack = {};
      provider.destroyMachine(&stack, "vm-1"_ctv, failure);
      account.serve(stack);
      suite.expect(!stack.hasSuspendedCoroutines() && !failure.empty() && !account.vm && account.block,
                   attached ? "vultr_destroy_with_attached_boot_block_is_not_success"
                            : "vultr_destroy_reports_leftover_boot_block");
    }
    account.blockAttached = false;
    failure.reset();
    {
      CoroutineStack stack = {};
      provider.destroyMachine(&stack, "vm-1"_ctv, failure);
      account.serve(stack);
      suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() && !account.block,
                   attached ? "vultr_destroy_retry_deletes_boot_block_once_detached"
                            : "vultr_destroy_retry_deletes_boot_block_of_absent_machine");
    }
    const size_t requests = account.http.requests.size();
    CoroutineStack stack = {};
    provider.destroyMachine(&stack, "vm-1"_ctv, failure);
    account.serve(stack);
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() && account.http.requests.size() == requests + 2,
                 "vultr_destroy_forgets_label_after_boot_block_cleanup");
  }

  // Vultr may report the block of a VM that is gone as attached for ever. The
  // removal waits for it a bounded number of times, never deletes it while it
  // is attached, and does not count destroys that failed for another reason.
  {
    VultrBootBlockAccount account = {};
    account.label.assign("node-a"_ctv);
    account.vm = account.block = account.blockAttached = true;
    VultrBrainIaaS provider = {};
    configureVultr(provider, account.http, &account.delay);
    uint32_t refused = 0;
    bool named = true;
    for (uint32_t destroy = 0; destroy <= vultrBootBlockDetachMaxDestroys; ++destroy)
    {
      account.blockListFailures = destroy == 0 ? 30 : 0;
      CoroutineStack stack = {};
      String failure = {};
      provider.destroyMachine(&stack, "vm-1"_ctv, failure);
      account.serve(stack);
      suite.expect(!stack.hasSuspendedCoroutines() && !account.vm && account.block, "vultr_destroy_never_deletes_an_attached_boot_block");
      if (failure.empty()) break;
      refused += 1;
      named = named && (destroy == 0 || (stringContains(failure, "vm-1-block") && stringContains(failure, "vm-1)")));
    }
    suite.expect(refused == vultrBootBlockDetachMaxDestroys && named, "vultr_destroy_gives_up_on_a_boot_block_that_stays_attached");
  }

  {
    VultrBootBlockAccount account = {};
    account.label.assign("node-a"_ctv);
    account.vm = account.block = true;
    account.blockListFailures = 1;
    VultrBrainIaaS provider = {};
    configureVultr(provider, account.http, &account.delay);
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    account.serve(stack);
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() && destroyed == 1 && !account.vm && !account.block,
                 "vultr_cluster_destroy_retries_failed_boot_block_list");
  }

  // An earlier cleanup gave up after its machine was gone. Only the block's
  // name still says which cluster it belongs to.
  for (const char *label : {"ntg-vultr-0x1234-7-ab-1-n-0-0", "ntg-vultr-0x12345-7-ab-1-n-0-0", "customer-disk"})
  {
    const bool ours = stringContains(String(label), "-0x1234-");
    VultrBootBlockAccount account = {};
    account.label.assign(label);
    account.block = true;
    VultrBrainIaaS provider = {};
    configureVultr(provider, account.http, &account.delay);
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    account.serve(stack);
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() && destroyed == 0 && account.block != ours,
                 ours ? "vultr_cluster_destroy_deletes_boot_block_of_an_earlier_failed_cleanup"
                      : "vultr_cluster_destroy_keeps_boot_blocks_it_does_not_own");
  }

  {
    VultrBootBlockAccount account = {};
    account.blockListFailures = 1;
    VultrBrainIaaS provider = {};
    configureVultr(provider, account.http, &account.delay);
    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "block-vm"_ctv;
    config.providerMachineType = "vx1-g-2c-8g"_ctv;
    config.vmImageURI = "os:387"_ctv;
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, false, machines, failure);
    account.serve(stack);
    suite.expect(!stack.hasSuspendedCoroutines() && !failure.empty() && machines.empty() &&
                     account.http.count(MultiCurlClient::Method::post) == 1 && !account.label.empty() &&
                     !account.vm && !account.block,
                 "vultr_create_rollback_retries_failed_boot_block_list");
  }
}

static void testVultrPagination(TestSuite& suite)
{
  // Cluster destroy must find tagged machines past the first page.
  {
    ScriptedHttp http = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http);
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    http.ok(R"json({"instances":[{"id":"vm-1","label":"a","tags":["prodigy","prodigy-cluster-0x1234"]}],"meta":{"links":{"next":"page-two"}}})json"_ctv);
    if (suite.expect(stack.hasSuspendedCoroutines() && http.requests.size() == 2 &&
                         http.last().method == MultiCurlClient::Method::get &&
                         stringContains(http.last().url, "/instances?") && stringContains(http.last().url, "cursor=page-two"),
                     "vultr_cluster_destroy_reads_second_machine_page"))
    {
      http.ok(R"json({"instances":[{"id":"vm-2","label":"b","tags":["prodigy","prodigy-cluster-0x1234"]}],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
      http.ok(R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
      suite.expect(destroyed == 2 && http.count(MultiCurlClient::Method::delete_) == 2,
                   "vultr_cluster_destroy_deletes_machines_from_every_page");
    }
    stack.reset();
  }

  // A tagged machine that survives on page two keeps verification pending.
  {
    ScriptedHttp http = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http);
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    http.ok(R"json({"instances":[{"id":"vm-1","label":"a","tags":["prodigy","prodigy-cluster-0x1234"]}],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
    http.ok(R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
    // Batch delete of vm-1.
    http.ok({}, 204);
    // Verification: first page empty but more pages remain.
    if (stringContains(http.last().url, "/instances?"))
      http.ok(R"json({"instances":[],"meta":{"links":{"next":"later"}}})json"_ctv);
    suite.expect(stack.hasSuspendedCoroutines() && stringContains(http.last().url, "cursor=later"),
                 "vultr_cluster_destroy_verification_reads_every_page");
    stack.reset();
  }

  // The managed VPC may sit on a later page: never create a duplicate.
  {
    ScriptedHttp http = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http);
    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::bareMetal;
    config.slug = "metal"_ctv;
    config.providerMachineType = "vbm-4c-32gb"_ctv;
    config.vmImageURI = "os:387"_ctv;
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, false, machines, failure);
    http.ok(R"json({"vpcs":[{"id":"other","region":"ewr","description":"unrelated"}],"meta":{"links":{"next":"vpc-two"}}})json"_ctv);
    if (suite.expect(stack.hasSuspendedCoroutines() && http.requests.size() == 2 &&
                         http.last().method == MultiCurlClient::Method::get &&
                         stringContains(http.last().url, "/vpcs?") && stringContains(http.last().url, "cursor=vpc-two"),
                     "vultr_managed_vpc_lookup_reads_second_page_before_create"))
    {
      http.ok(String(vultrScopedVPCPage));
      suite.expect(stack.hasSuspendedCoroutines() && http.requests.size() == 3 &&
                       http.last().method == MultiCurlClient::Method::get &&
                       stringContains(http.last().url, "/bare-metals?"),
                   "vultr_managed_vpc_found_on_later_page_is_reused");
      http.ok(R"json({"bare_metals":[]})json"_ctv);
      suite.expect(!stack.hasSuspendedCoroutines() && !failure.empty() && machines.empty() &&
                       http.count(MultiCurlClient::Method::post) == 0,
                   "vultr_missing_meta_cannot_authorize_machine_creation");
    }
    stack.reset();
  }

  // Boot blocks for a destroyed VM may sit on a later page.
  {
    ScriptedHttp http = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http);
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    http.ok(R"json({"instances":[{"id":"vm-1","label":"node-a","tags":["prodigy","prodigy-cluster-0x1234"]}],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
    http.ok(R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
    http.ok({}, 204);
    http.ok(R"json({"instances":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
    http.ok(R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
    if (suite.expect(stack.hasSuspendedCoroutines() && stringContains(http.last().url, "/blocks?"),
                     "vultr_cluster_destroy_lists_boot_blocks"))
    {
      http.ok(R"json({"blocks":[],"meta":{"links":{"next":"blocks-two"}}})json"_ctv);
      suite.expect(stack.hasSuspendedCoroutines() && stringContains(http.last().url, "/blocks?") &&
                       stringContains(http.last().url, "cursor=blocks-two"),
                   "vultr_boot_block_cleanup_reads_second_page");
    }
    stack.reset();
  }

  // A page with malformed pagination or no machine array is not the last
  // page: cluster destroy must fail instead of reporting the cluster empty.
  // Vultr always sends meta on a list page, so a page without it is
  // truncated too.
  for (const char *page : {R"json({"instances":[],"meta":{"links":null}})json",
                           R"json({"instances":[],"meta":{"total":3}})json",
                           R"json({"instances":[],"meta":{"links":{"next":null}}})json",
                           R"json({"instances":[]})json",
                           R"json({"meta":{"total":0,"links":{"next":""}}})json"})
  {
    ScriptedHttp http = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http);
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    http.ok(String(page));
    suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false && destroyed == 0 &&
                     http.requests.size() == 1,
                 "vultr_truncated_list_page_is_not_proof_of_empty_cluster");
    stack.reset();
  }

  // Earlier pages cannot authorize a delete if the final page is incomplete.
  {
    ScriptedHttp http;
    VultrBrainIaaS provider;
    configureVultr(provider, http);
    CoroutineStack stack;
    String failure;
    uint32_t destroyed = 0;
    bool completed = false;
    mothershipDestroyProviderClusterMachines(&stack, provider, "0x1234"_ctv, destroyed, completed, &failure);
    http.ok(R"json({"instances":[],"meta":{"links":{"next":""}}})json"_ctv);
    http.ok(R"json({"bare_metals":[],"meta":{"links":{"next":""}}})json"_ctv);
    http.ok(R"json({"blocks":[],"meta":{"links":{"next":""}}})json"_ctv);
    http.ok(R"json({"vpcs":[{"id":"scoped","region":"ewr","description":"prodigy-managed-vpc-ewr-0x1234","v4_subnet":"10.214.32.0","v4_subnet_mask":20}],"meta":{"links":{"next":"later"}}})json"_ctv);
    http.ok(R"json({"vpcs":[]})json"_ctv);
    suite.expect(!completed && !failure.empty() && !stack.hasSuspendedCoroutines() && !destroyed &&
                     http.requests.size() == 5 && stringContains(http.last().url, "cursor=later") &&
                     http.count(MultiCurlClient::Method::delete_) == 0,
                 "vultr_missing_meta_on_last_vpc_page_prevents_delete");
    stack.reset();
  }

  // A failed request can leave a read-only diagnostic in the caller's
  // reusable output. An incomplete retry must still report failure.
  for (bool complete : {false, true})
  {
    ScriptedHttp http;
    VultrBrainIaaS provider;
    configureVultr(provider, http);
    CoroutineStack stack;
    String failure;
    failure.assign("prior error"_ctv);
    bytell_hash_set<Machine *> machines;
    provider.getMachines(&stack, {}, machines, failure);
    http.ok(R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
    if (complete) http.ok(R"json({"instances":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
    else http.ok(R"json({"instances":[]})json"_ctv);
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() == complete && machines.empty(),
                 complete ? "vultr_explicit_empty_machine_page_completes_inventory"
                          : "vultr_missing_meta_cannot_clear_machine_inventory_error");

    uint32_t destroyed = 0;
    failure.assign("prior error"_ctv);
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    http.ok(R"json({"instances":[],"meta":{"links":{"next":""}}})json"_ctv);
    http.ok(R"json({"bare_metals":[],"meta":{"links":{"next":""}}})json"_ctv);
    http.ok(R"json({"blocks":[],"meta":{"links":{"next":""}}})json"_ctv);
    if (complete) http.ok(R"json({"vpcs":[],"meta":{"links":{"next":""}}})json"_ctv);
    else http.ok(R"json({"vpcs":[]})json"_ctv);
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() == complete && !destroyed &&
                     http.requests.size() == 6 && http.count(MultiCurlClient::Method::delete_) == 0,
                 complete ? "vultr_explicit_empty_vpc_page_completes_cleanup"
                          : "vultr_missing_meta_cannot_prove_vpc_absence");
  }

  {
    ScriptedHttp http;
    VultrBrainIaaS provider;
    configureVultr(provider, http);
    CoroutineStack stack;
    String failure;
    failure.assign("prior error"_ctv);
    MachineConfig config = {};
    config.providerMachineType = "vx1-g-2c-8g"_ctv;
    MachineSchemaCpuCapability capability = {};
    provider.inferMachineSchemaCpuCapability(&stack, config, capability, failure);
    http.ok(R"json({"plans":[{"id":"vx1-g-2c-8g","type":"vx1","cpu_vendor":"AMD"}]})json"_ctv);
    suite.expect(!stack.hasSuspendedCoroutines() && !failure.empty() && http.requests.size() == 1,
                 "vultr_plan_match_without_metadata_is_incomplete");
  }

  // Bare metal plans live in their own catalog, which names a CPU model and no
  // vendor. A model that is not known is refused by its name.
  for (const auto& [model, architecture] : {std::pair {"E3-1270v6", MachineCpuArchitecture::x86_64},
                                            std::pair {"EPYC 7443P", MachineCpuArchitecture::x86_64},
                                            std::pair {"Ampere Altra Q80-30", MachineCpuArchitecture::aarch64},
                                            std::pair {"Mystery-9", MachineCpuArchitecture::unknown}})
  {
    ScriptedHttp http;
    VultrBrainIaaS provider;
    configureVultr(provider, http);
    CoroutineStack stack;
    String failure;
    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::bareMetal;
    config.providerMachineType = "vbm-4c-32gb"_ctv;
    MachineSchemaCpuCapability capability = {};
    provider.inferMachineSchemaCpuCapability(&stack, config, capability, failure);
    const bool catalog = stringContains(http.last().url, "https://api.vultr.com/v2/plans-metal?per_page=100");
    http.ok(R"json({"plans_metal":[{"id":"vbm-other","cpu_model":"Mystery-9","type":"SSD"}],"meta":{"total":2,"links":{"next":"two"}}})json"_ctv);
    const bool paged = stringContains(http.last().url, "/v2/plans-metal?per_page=100&cursor=two");
    String page = {};
    page.snprintf<"{\"plans_metal\":[{\"id\":\"vbm-4c-32gb\",\"cpu_model\":\"{}\",\"type\":\"SSD\"}],\"meta\":{\"total\":2,\"links\":{\"next\":\"\"}}}"_ctv>(String(model));
    http.ok(page);
    const bool known = architecture != MachineCpuArchitecture::unknown;
    suite.expect(catalog && paged && !stack.hasSuspendedCoroutines() && http.requests.size() == 2 &&
                     capability.architecture == architecture && failure.empty() == known &&
                     (known || stringContains(failure, model)),
                 "vultr_bare_metal_plan_is_read_from_the_bare_metal_catalog");
  }

  // Discovery spans both machine kinds. Do not publish bare-metal peers
  // when the VM list is incomplete.
  for (bool complete : {false, true})
  {
    ScriptedHttp http;
    VultrBrainIaaS provider;
    configureVultr(provider, http);
    CoroutineStack stack;
    String failure;
    bool selfIsBrain = false;
    bytell_hash_set<BrainView *> brains;
    provider.getBrains(&stack, 0, selfIsBrain, brains, failure);
    http.ok(R"json({"bare_metals":[{"id":"bm-1","region":"ewr","plan":"vbm-4c-32gb","internal_ip":"10.214.32.5","tags":["prodigy","brain"]}],"meta":{"links":{"next":""}}})json"_ctv);
    if (stringContains(http.last().url, "/bm-1/vpcs"))
      http.ok(R"json({"vpcs":[{"ip_address":"10.214.32.5"}],"meta":{"links":{"next":""}}})json"_ctv);
    if (complete) http.ok(R"json({"instances":[],"meta":{"links":{"next":""}}})json"_ctv);
    else http.ok(R"json({"instances":[]})json"_ctv);
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() == complete && !selfIsBrain &&
                     brains.size() == (complete ? 1u : 0u) &&
                     stringContains(http.last().url, "/instances?"),
                 complete ? "vultr_complete_vm_page_releases_bare_metal_brain_inventory"
                          : "vultr_missing_meta_on_second_kind_discards_partial_brain_inventory");
    for (BrainView *brain : brains) delete brain;
    stack.reset();
  }

  // Brain discovery must report a page it could not read rather than size
  // the cluster from the brains it happened to see, but it runs once at
  // startup, so a transient failure is retried with backoff first.
  for (bool persistent : {false, true})
  {
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http, &delay);
    CoroutineStack stack = {};
    String failure = {};
    bool selfIsBrain = false;
    bytell_hash_set<BrainView *> brains = {};
    uint32_t failedPages = 0;
    provider.getBrains(&stack, 0, selfIsBrain, brains, failure);
    for (uint32_t step = 0; step < 40 && stack.hasSuspendedCoroutines(); ++step)
    {
      if (!http.pending.empty())
      {
        const MultiCurlClient::Request& request = http.requests[http.pending[0].ticket.identifier - 1];
        if (stringContains(request.url, "/bare-metals?") && (persistent || failedPages == 0))
        {
          failedPages += 1;
          http.complete(MultiCurlClient::Status::success, 503, R"json({"error":"unavailable"})json"_ctv);
        }
        else if (stringContains(request.url, "/bare-metals?"))
          http.ok(R"json({"bare_metals":[],"meta":{"links":{"next":""}}})json"_ctv);
        else
          http.ok(R"json({"instances":[],"meta":{"links":{"next":""}}})json"_ctv);
        continue;
      }
      if (!delay.complete()) break;
    }
    if (persistent)
      suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false && failedPages > 1,
                   "vultr_brain_discovery_reports_unreadable_page");
    else
      suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() && failedPages == 1,
                   "vultr_brain_discovery_retries_transient_page_failure");
    for (BrainView *brain : brains) delete brain;
    stack.reset();
  }
}

// A bare-metal row carries only the public address. When the lookup of the
// private one cannot be read, neither inventory may publish the public address
// in its place; when Vultr answers that there is none, it stands.
static void testVultrUnreadablePrivateAddress(TestSuite& suite)
{
  enum class Lookup : uint8_t { recovers, unreadable, absent };
  for (const bool discovery : {false, true})
  {
    for (const Lookup lookup : {Lookup::recovers, Lookup::unreadable, Lookup::absent})
    {
      ScriptedHttp http = {};
      ScriptedDelay delay = {};
      VultrBrainIaaS provider = {};
      configureVultr(provider, http, &delay);
      CoroutineStack stack = {};
      String failure = {};
      bool selfIsBrain = false;
      bytell_hash_set<BrainView *> brains = {};
      bytell_hash_set<Machine *> machines = {};
      uint32_t lookups = 0;
      if (discovery) provider.getBrains(&stack, 0, selfIsBrain, brains, failure);
      else provider.getMachines(&stack, "ewr"_ctv, machines, failure);
      for (uint32_t step = 0; step < 60 && stack.hasSuspendedCoroutines(); ++step)
      {
        if (http.pending.empty())
        {
          if (!delay.complete()) break;
          continue;
        }
        const String& url = http.requests[http.pending[0].ticket.identifier - 1].url;
        if (stringContains(url, "/vpcs"))
        {
          // Both URLs of the first lookup fail.
          const bool failed = lookup == Lookup::unreadable || (lookup == Lookup::recovers && lookups < 2);
          lookups += 1;
          if (lookup == Lookup::absent) http.ok({}, 404);
          else if (failed) http.ok({}, 429);
          else http.ok(R"json({"vpcs":[{"ip_address":"10.214.32.5"}],"meta":{"total":1,"links":{"next":""}}})json"_ctv);
        }
        else if (stringContains(url, "/bare-metals?"))
          http.ok(R"json({"bare_metals":[{"id":"bm-1","region":"ewr","plan":"vbm-4c-32gb","main_ip":"203.0.113.9","tags":["prodigy","brain"]}],"meta":{"total":1,"links":{"next":""}}})json"_ctv);
        else if (stringContains(url, "/instances?"))
          http.ok(R"json({"instances":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
        else
          http.ok({}, 404);
      }
      uint32_t expected = 0;
      (void)inet_pton(AF_INET, lookup == Lookup::absent ? "203.0.113.9" : "10.214.32.5", &expected);
      bool address = false;
      for (Machine *machine : machines) address = machine->private4 == expected;
      for (BrainView *brain : brains) address = brain->private4 == expected;
      const uint64_t published = machines.size() + brains.size();
      const bool finished = !stack.hasSuspendedCoroutines();
      if (lookup == Lookup::recovers)
        suite.expect(finished && failure.empty() && published == 1 && address && lookups > 2,
                     discovery ? "vultr_brain_discovery_retries_private_address_lookup"
                               : "vultr_inventory_retries_private_address_lookup");
      else if (lookup == Lookup::unreadable)
        suite.expect(finished && !failure.empty() && published == 0 && lookups > 2,
                     discovery ? "vultr_brain_discovery_reports_unreadable_private_address"
                               : "vultr_inventory_reports_unreadable_private_address");
      else
        suite.expect(finished && failure.empty() && published == 1 && address,
                     discovery ? "vultr_brain_discovery_keeps_public_address_without_vpc"
                               : "vultr_inventory_keeps_public_address_without_vpc");
      for (Machine *machine : machines) delete machine;
      for (BrainView *brain : brains) delete brain;
      stack.reset();
    }
  }
}

// ---------------------------------------------------------------- Azure

// ARM calls through sendARMRaw complete synchronously from a script; anything
// unscripted fails closed.
class ScriptedAzure : public AzureBrainIaaS {
public:

  struct Reply {
    long httpCode = 200;
    String body = {};
  };

  Vector<String> urls = {};
  Vector<MultiCurlClient::Method> methods = {};
  Vector<Reply> replies = {};
  uint32_t nextReply = 0;

  void script(const String& body, long httpCode = 200)
  {
    replies.push_back({httpCode, body});
  }

  uint32_t count(MultiCurlClient::Method method) const
  {
    uint32_t total = 0;
    for (MultiCurlClient::Method candidate : methods)
      if (candidate == method) total += 1;
    return total;
  }

protected:

  ProdigyHostTask<bool> sendARMRaw(CoroutineStack *,
                                  MultiCurlClient::Method method,
                                  const String& url,
                                  const String *,
                                  String& response,
                                  long *httpCode,
                                  String& failure) override
  {
    urls.push_back(url);
    methods.push_back(method);
    if (nextReply >= replies.size())
    {
      if (httpCode) *httpCode = 0;
      failure.assign("unscripted azure request"_ctv);
      co_return false;
    }
    const Reply& reply = replies[nextReply++];
    response = reply.body;
    if (httpCode) *httpCode = reply.httpCode;
    failure.clear();
    co_return true;
  }
};

static void configureAzure(AzureBrainIaaS& provider, ScriptedHttp *http = nullptr, ScriptedDelay *delay = nullptr,
                           const String& credential = "static-unit-token"_ctv)
{
  ProdigyProviderServices services = {};
  if (http != nullptr) services.http = http->submission();
  if (delay != nullptr) services.delay = delay->submission();
  services.operationDeadline = MultiCurlClient::Clock::now() + std::chrono::minutes(30);
  provider.configureProviderServices(services);
  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::azure;
  runtime.providerCredentialMaterial = credential;
  runtime.providerScope = "subscriptions/sub/resourceGroups/rg/locations/eastus"_ctv;
  provider.configureRuntimeEnvironment(runtime);
}

static const char *azureNextLink = "https://management.azure.com/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines?api-version=2025-04-01&$skiptoken=page2";

static String azureVM(const char *name, const char *cluster, const char *extraProperties = "")
{
  String membership = {};
  if (cluster) membership.snprintf<",\"prodigy_cluster_uuid\":\"{}\""_ctv>(String(cluster));
  String vm = {};
  vm.snprintf<"{\"id\":\"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/{}\",\"name\":\"{}\",\"location\":\"eastus\",\"tags\":{\"app\":\"prodigy\"{}},\"properties\":{\"provisioningState\":\"Succeeded\"{}}}"_ctv>(
      String(name), String(name), membership, String(extraProperties));
  return vm;
}

static String azurePage(const Vector<String>& vms, const char *nextLink = nullptr)
{
  String page = {};
  page.append("{\"value\":["_ctv);
  for (uint32_t index = 0; index < vms.size(); ++index)
  {
    if (index) page.append(","_ctv);
    page.append(vms[index]);
  }
  page.append("]"_ctv);
  if (nextLink)
  {
    page.append(",\"nextLink\":"_ctv);
    prodigyAppendEscapedJSONStringLiteral(page, String(nextLink));
  }
  page.append("}"_ctv);
  return page;
}

static void testAzurePagination(TestSuite& suite)
{
  {
    ScriptedAzure provider = {};
    configureAzure(provider);
    provider.script(azurePage({azureVM("vm-a", "0x1234")}, azureNextLink));
    provider.script(azurePage({azureVM("vm-b", "0x1234")}));
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, {}, machines, failure);
    suite.expect(failure.empty() && machines.size() == 2 && provider.urls.size() == 2 &&
                     provider.urls[1] == String(azureNextLink),
                 "azure_inventory_follows_next_link");
    for (Machine *machine : machines) delete machine;
  }

  {
    ScriptedAzure provider = {};
    configureAzure(provider);
    provider.script(azurePage({}, azureNextLink));
    provider.script("{\"error\":{\"message\":\"throttled\"}}"_ctv, 429);
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, {}, machines, failure);
    suite.expect(failure.empty() == false && machines.empty(),
                 "azure_inventory_later_page_failure_fails_whole_inventory");
  }

  {
    ScriptedAzure provider = {};
    configureAzure(provider);
    provider.script(azurePage({}, azureNextLink));
    provider.script(azurePage({azureVM("vm-b", "0x1234")}));
    provider.script({}, 202);
    provider.script(azurePage({}));
    CoroutineStack stack = {};
    uint32_t destroyed = 0;
    String failure = {};
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    suite.expect(destroyed == 1 && provider.count(MultiCurlClient::Method::delete_) == 1 &&
                     stringContains(provider.urls[2], "/virtualMachines/vm-b"),
                 "azure_cluster_destroy_deletes_machines_from_later_pages");
    suite.expect(failure.empty() && stack.hasSuspendedCoroutines() == false,
                 "azure_cluster_destroy_completes_after_paged_verification");
  }
}

// ---------------------------------------------------------------- AWS

// EC2 Query calls through sendElasticEC2Request answer from a script; anything
// unscripted fails closed. A reply may be keyed by its Action.
class ScriptedAws : public AwsBrainIaaS {
public:

  struct Reply {
    String action = {};
    long httpCode = 200;
    String body = {};
    bool transportFailure = false;
    // Send through the real EC2 client (region, credential, signing).
    bool passThrough = false;
  };

  Vector<String> bodies = {};
  Vector<Reply> replies = {};

  void script(const char *action, const String& body, long httpCode = 200, bool transportFailure = false)
  {
    replies.push_back({String(action), httpCode, body, transportFailure});
  }

  // Record an instance as launched by this provider just now. A window in
  // milliseconds shortens how long it may stay invisible.
  void markLaunched(const String& instanceID, int64_t windowMs = awsLaunchVisibilityWindowMs)
  {
    launchVisibilityWindowMs = windowMs;
    Vector<String> ids = {};
    ids.push_back(instanceID);
    noteRecentLaunches(ids);
  }

  // Launch stamp recorded for instanceID, or -1 when there is none.
  int64_t launchStampMs(const String& instanceID) const
  {
    auto it = recentLaunchMs.find(instanceID);
    return it == recentLaunchMs.end() ? -1 : it->second;
  }

  void setLaunchStampMs(const String& instanceID, int64_t stampMs) { recentLaunchMs.insert_or_assign(instanceID, stampMs); }

  bool mayStillBeInvisible(const String& instanceID) const { return launchMayStillBeInvisible(instanceID); }

  void scriptPassThrough(const char *action)
  {
    replies.push_back({String(action), 0, {}, false, true});
  }

  uint32_t count(const char *action) const
  {
    uint32_t total = 0;
    String needle = {};
    needle.snprintf<"Action={}"_ctv>(String(action));
    for (const String& body : bodies)
      if (stringContains(body, needle.c_str())) total += 1;
    return total;
  }

protected:

  ProdigyHostTask<bool> sendElasticEC2Request(CoroutineStack *coro,
                                              const String& actionBody,
                                              String& response,
                                              String& failure,
                                              long *httpCode = nullptr,
                                              const PurchaseFence *purchase = nullptr,
                                              MultiCurlClient::TimePoint deadline = MultiCurlClient::TimePoint::max()) override
  {
    bodies.push_back(actionBody);
    if (purchase && !purchase->consume(purchase->scope, purchase->region))
    {
      failure.assign("aws purchase authority changed"_ctv);
      co_return false;
    }
    for (uint64_t index = 0; index < replies.size(); ++index)
    {
      String needle = {};
      needle.snprintf<"Action={}&"_ctv>(replies[index].action);
      if (!stringContains(actionBody, needle.c_str())) continue;
      Reply reply = replies[index];
      replies.erase(replies.begin() + index);
      if (reply.passThrough)
      {
        co_return co_await AwsBrainIaaS::sendElasticEC2Request(coro, actionBody, response, failure, httpCode, purchase, deadline);
      }
      response = reply.body;
      if (httpCode) *httpCode = reply.transportFailure ? 0 : reply.httpCode;
      if (reply.transportFailure)
      {
        failure.assign("aws transport failed"_ctv);
        co_return false;
      }
      if (reply.httpCode < 200 || reply.httpCode >= 300)
      {
        String message = {};
        if (!awsExtractXMLValue(response, "Message", message)) message = response;
        AwsHttpTransport::assignHttpFailure("aws request failed"_ctv, reply.httpCode, message, failure);
        co_return false;
      }
      failure.clear();
      co_return true;
    }
    if (httpCode) *httpCode = 0;
    failure.assign("unscripted aws request"_ctv);
    co_return false;
  }
};

static void configureAws(AwsBrainIaaS& provider, ScriptedHttp *http = nullptr, ScriptedDelay *delay = nullptr,
                         std::chrono::milliseconds deadline = std::chrono::minutes(30))
{
  ProdigyProviderServices services = {};
  if (http != nullptr) services.http = http->submission();
  if (delay != nullptr) services.delay = delay->submission();
  services.operationDeadline = MultiCurlClient::Clock::now() + deadline;
  provider.configureProviderServices(services);
  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::aws;
  runtime.providerScope = "us-east-1"_ctv;
  provider.configureRuntimeEnvironment(runtime);
}

static const char *awsEmptyInventory = "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>";

static String awsError(const char *code)
{
  String body = {};
  body.snprintf<"<Response><Errors><Error><Code>{}</Code><Message>failure for {}</Message></Error></Errors><RequestID>req</RequestID></Response>"_ctv>(
      String(code), String(code));
  return body;
}

static const char *awsTerminateOK = "<TerminateInstancesResponse><requestId>req</requestId><instancesSet><item><instanceId>i-gone</instanceId></item></instancesSet></TerminateInstancesResponse>";

static String awsLaunchInventoryState(const char *instanceID, const char *state)
{
  String body = {};
  body.snprintf<"<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>{}</instanceId><instanceState><name>{}</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"_ctv>(
      String(instanceID), String(state));
  return body;
}

static String awsMembershipReplyState(const char *instanceID, const char *cluster)
{
  String body = {};
  body.snprintf<"<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>{}</instanceId><instanceState><name>pending</name></instanceState><tagSet><item><key>app</key><value>prodigy</value></item><item><key>prodigy_cluster_uuid</key><value>{}</value></item></tagSet></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"_ctv>(
      String(instanceID), String(cluster));
  return body;
}

static void testAwsDestroyNotFound(TestSuite& suite)
{
  {
    // A reclaimed instance this provider did not just launch is gone for
    // good: one NotFound ends the destroy, with no confirmation wait.
    ScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAws(provider, nullptr, &delay);
    provider.script("TerminateInstances", awsError("InvalidInstanceID.NotFound"), 400);
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "i-gone"_ctv, failure);
    suite.expect(failure.empty() && provider.count("TerminateInstances") == 1 && delay.scheduled == 0 &&
                     stack.hasSuspendedCoroutines() == false,
                 "aws_destroy_of_reclaimed_instance_is_idempotent");
  }

  {
    // A just-launched instance that never appears is accepted as gone once
    // the visibility window has passed.
    ScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAws(provider, nullptr, &delay);
    provider.markLaunched("i-gone"_ctv, 500);
    for (uint32_t i = 0; i < 4; ++i)
      provider.script("TerminateInstances", awsError("InvalidInstanceID.NotFound"), 400);
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "i-gone"_ctv, failure);
    for (uint32_t guard = 0; guard < 20 && stack.hasSuspendedCoroutines(); ++guard)
    {
      usleep(600'000);
      if (!delay.complete()) break;
    }
    suite.expect(failure.empty() && stack.hasSuspendedCoroutines() == false && provider.count("TerminateInstances") >= 2,
                 "aws_destroy_of_just_launched_instance_waits_out_visibility_window");
  }

  {
    // The launch window is measured on the boot clock, so a wall-clock step
    // can neither end it early nor keep it open.
    ScriptedAws clock;
    const int64_t before = Time::msSinceBoot();
    clock.markLaunched("i-clock"_ctv);
    const int64_t stamp = clock.launchStampMs("i-clock"_ctv);
    const int64_t after = Time::msSinceBoot();
    const bool stampedOnBootClock = stamp >= before && stamp <= after;
    clock.setLaunchStampMs("i-clock"_ctv, Time::msSinceBoot() - 10);
    const bool recentOnBootClock = clock.mayStillBeInvisible("i-clock"_ctv);
    clock.setLaunchStampMs("i-clock"_ctv, Time::msSinceBoot() - awsLaunchVisibilityWindowMs - 1);
    const bool expiredOnBootClock = clock.mayStillBeInvisible("i-clock"_ctv) == false;
    suite.expect(stampedOnBootClock && recentOnBootClock && expiredOnBootClock,
                 "aws_launch_visibility_window_uses_boot_clock");
  }

  {
    // EC2 hides a just-launched instance for a moment. The destroy must keep
    // looking and terminate it once it becomes visible.
    ScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAws(provider, nullptr, &delay);
    provider.markLaunched("i-new"_ctv);
    provider.script("TerminateInstances", awsError("InvalidInstanceID.NotFound"), 400);
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-new", "shutting-down"));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-new", "terminated"));
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "i-new"_ctv, failure);
    for (uint32_t guard = 0; guard < 20 && delay.complete(); ++guard) {}
    suite.expect(failure.empty() && provider.count("TerminateInstances") == 2 && provider.count("DescribeInstances") == 2,
                 "aws_destroy_terminates_instance_briefly_invisible_after_launch");
  }

  {
    // The same holds when cluster scoping resolves membership first.
    ScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAws(provider, nullptr, &delay);
    provider.markLaunched("i-new"_ctv);
    provider.configureClusterIdentity(0x1234);
    provider.script("DescribeInstances", awsError("InvalidInstanceID.NotFound"), 400);
    provider.script("DescribeInstances", awsMembershipReplyState("i-new", "0x1234"));
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-new", "shutting-down"));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-new", "terminated"));
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "i-new"_ctv, failure);
    for (uint32_t guard = 0; guard < 20 && delay.complete(); ++guard) {}
    suite.expect(failure.empty() && provider.count("TerminateInstances") == 1,
                 "aws_scoped_destroy_terminates_instance_briefly_invisible_after_launch");
  }

  {
    // shutting-down is not gone: the instance still holds its volumes and
    // addresses. The destroy keeps waiting until EC2 reports terminated.
    ScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAws(provider, nullptr, &delay);
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-slow", "shutting-down"));
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "i-slow"_ctv, failure);
    suite.expect(stack.hasSuspendedCoroutines() && delay.scheduled == 1,
                 "aws_destroy_waits_while_instance_is_shutting_down");
    provider.script("DescribeInstances", awsLaunchInventoryState("i-slow", "terminated"));
    for (uint32_t guard = 0; guard < 20 && delay.complete(); ++guard) {}
    suite.expect(failure.empty() && stack.hasSuspendedCoroutines() == false && provider.count("DescribeInstances") == 2,
                 "aws_destroy_completes_once_instance_is_terminated");
  }

  {
    ScriptedAws provider = {};
    configureAws(provider);
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsError("InvalidInstanceID.NotFound"), 400);
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "i-gone"_ctv, failure);
    suite.expect(failure.empty(), "aws_destroy_verification_accepts_vanished_instance");
  }

  {
    ScriptedAws provider = {};
    configureAws(provider);
    provider.script("TerminateInstances", awsError("UnauthorizedOperation"), 403);
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "i-kept"_ctv, failure);
    suite.expect(failure.empty() == false, "aws_destroy_other_rejection_still_fails");
  }
}

static void testAwsTerminationProgress(TestSuite& suite)
{
  {
    // Exercise the actual Brain coordinator and EC2 transport with independent
    // Ring callbacks. Neither HTTP nor the timer may finish a retirement early.
    using Lifecycle = ProdigyBrainMachineLifecycleCoordinator;
    ScriptedHttp http;
    ScriptedDelay delay;
    AwsBrainIaaS provider;
    configureAws(provider, &http, &delay);
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::aws;
    runtime.providerScope = "us-east-1"_ctv;
    runtime.providerCredentialMaterial = "fixture:fixture"_ctv;
    provider.configureRuntimeEnvironment(runtime);
    Vector<String> completed;
    Lifecycle lifecycle({&completed, [](void *context, Lifecycle::Action, uint128_t, const String& id, const String& error) {
      static_cast<Vector<String> *>(context)->push_back(error.empty() ? id : error);
    }});
    const auto start = MultiCurlClient::Clock::now();
    suite.expect(lifecycle.enqueue(provider, Lifecycle::Action::destroy, 1, "i-first"_ctv) &&
                     http.pending.size() == 1 && completed.empty(),
                 "aws_destroy_brain_yields_during_ec2_http");
    http.ok(String(awsTerminateOK));
    suite.expect(http.pending.size() == 1 && http.last().overallDeadline >= start + std::chrono::minutes(5) &&
                     http.last().overallDeadline <= MultiCurlClient::Clock::now() + std::chrono::minutes(5),
                 "aws_destroy_bounds_poll_http_by_five_minute_deadline");
    http.ok(awsLaunchInventoryState("i-first", "shutting-down"));
    suite.expect(delay.pending && completed.empty() && lifecycle.hasActiveOperation() &&
                     lifecycle.enqueue(provider, Lifecycle::Action::destroy, 2, "i-second"_ctv) &&
                     lifecycle.queuedOperations() == 1 && http.pending.empty(),
                 "aws_destroy_brain_accepts_work_during_termination_wait");
    delay.complete();
    http.ok(awsLaunchInventoryState("i-first", "terminated"));
    suite.expect(completed.size() == 1 && completed[0] == "i-first"_ctv && http.pending.size() == 1,
                 "aws_destroy_brain_resumes_queue_only_after_confirmation");
    http.ok(awsError("InvalidInstanceID.NotFound"), 400);
    suite.expect(completed.size() == 2 && completed[1] == "i-second"_ctv && !lifecycle.hasActiveOperation(),
                 "aws_destroy_brain_delivers_each_completion_once");
  }

  {
    ScriptedAws provider;
    ScriptedDelay delay;
    configureAws(provider, nullptr, &delay);
    provider.configureClusterIdentity(0x1234);
    Vector<String> ids = {"i-a"_ctv, "i-b"_ctv, "i-c"_ctv};
    for (String& id : ids)
    {
      provider.script("DescribeInstances", awsMembershipReplyState(id.c_str(), "0x1234"));
      provider.script("TerminateInstances", String(awsTerminateOK));
    }
    provider.script("DescribeInstances", awsLaunchInventoryState("i-a", "shutting-down"));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-b", "terminated"));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-c", "shutting-down"));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-a", "terminated"));
    provider.script("DescribeInstances", String(awsEmptyInventory));
    CoroutineStack stack;
    bool destroyed = false;
    String failure;
    mothershipDestroyProviderMachines(&stack, provider, ids, destroyed, &failure);
    suite.expect(!destroyed && stack.hasSuspendedCoroutines() && delay.scheduled == 1 &&
                     provider.count("TerminateInstances") == 3 && provider.count("DescribeInstances") == 6 &&
                     stringContains(provider.bodies[1], "InstanceId.1=i-a") &&
                     stringContains(provider.bodies[3], "InstanceId.1=i-b") &&
                     stringContains(provider.bodies[5], "InstanceId.1=i-c"),
                 "aws_removal_submits_all_scoped_terminations_before_first_wait");
    delay.complete();
    suite.expect(destroyed && failure.empty() && !stack.hasSuspendedCoroutines() && delay.scheduled == 1 &&
                     provider.bodies.size() == 11 && stringContains(provider.bodies[9], "InstanceId.1=i-a") &&
                     stringContains(provider.bodies[10], "InstanceId.1=i-c"),
                 "aws_removal_waits_together_and_rechecks_only_pending_ids");
    stack.reset();
  }

  for (const String& reply : {String("<DescribeInstancesResponse><reservationSet>"_ctv),
                              awsLaunchInventoryState("i-other", "terminated")})
  {
    ScriptedAws provider;
    configureAws(provider);
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", reply);
    CoroutineStack stack;
    String failure;
    provider.destroyMachine(&stack, "i-target"_ctv, failure);
    suite.expect(!failure.empty() && !stack.hasSuspendedCoroutines(),
                 stringContains(reply, "i-other") ? "aws_destroy_rejects_wrong_instance_confirmation"
                                                   : "aws_destroy_rejects_partial_absence");
  }

  {
    ScriptedAws provider;
    ScriptedDelay delay;
    configureAws(provider, nullptr, &delay);
    provider.markLaunched("i-new"_ctv);
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsError("InvalidInstanceID.NotFound"), 400);
    provider.script("DescribeInstances", awsLaunchInventoryState("i-new", "terminated"));
    CoroutineStack stack;
    String failure;
    provider.destroyMachine(&stack, "i-new"_ctv, failure);
    suite.expect(stack.hasSuspendedCoroutines() && delay.complete() && !stack.hasSuspendedCoroutines() &&
                     provider.count("DescribeInstances") == 2 && failure.empty(),
                 "aws_destroy_rechecks_recent_launch_absence_after_termination_request");
  }

  {
    ScriptedAws provider;
    ScriptedDelay delay;
    configureAws(provider, nullptr, &delay, std::chrono::milliseconds(500));
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-short", "shutting-down"));
    CoroutineStack stack;
    String failure;
    provider.destroyMachine(&stack, "i-short"_ctv, failure);
    suite.expect(!stack.hasSuspendedCoroutines() && !delay.scheduled && stringContains(failure, "timed out"),
                 "aws_destroy_honors_shorter_host_deadline");
  }

  {
    ScriptedAws provider;
    ScriptedDelay delay;
    configureAws(provider, nullptr, &delay);
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-cancel", "shutting-down"));
    CoroutineStack stack;
    bool destroyed = false;
    String failure;
    Vector<String> ids = {"i-cancel"_ctv};
    mothershipDestroyProviderMachines(&stack, provider, ids, destroyed, &failure);
    TimeoutPacket *late = delay.pending;
    stack.reset();
    if (late) late->dispatcher->dispatchTimeout(late);
    suite.expect(late && !delay.pending && !destroyed && !stack.hasSuspendedCoroutines() &&
                     provider.count("DescribeInstances") == 1,
                 "aws_removal_cancel_disarms_timer_and_ignores_late_callback");
  }

  {
    ScriptedAws provider;
    ScriptedDelay delay;
    configureAws(provider, nullptr, &delay);
    provider.script("TerminateInstances", String(awsTerminateOK));
    for (uint32_t i = 0; i < awsDestroyTerminationAttempts; ++i)
      provider.script("DescribeInstances", awsLaunchInventoryState("i-stuck", "shutting-down"));
    CoroutineStack stack;
    String failure;
    provider.destroyMachine(&stack, "i-stuck"_ctv, failure);
    for (uint32_t i = 0; i < awsDestroyTerminationAttempts && delay.complete(); ++i) {}
    suite.expect(!stack.hasSuspendedCoroutines() && stringContains(failure, "timed out") &&
                     provider.count("DescribeInstances") == awsDestroyTerminationAttempts &&
                     delay.scheduled + 1 == awsDestroyTerminationAttempts && !delay.pending,
                 "aws_destroy_times_out_without_waiting_after_last_poll");
  }
}

static void testAwsDestroyRoster(TestSuite& suite)
{
  {
    // EC2 lists a terminated instance for about an hour without its tags. It
    // is gone, not foreign, and no visibility window applies to it.
    ScriptedAws provider;
    configureAws(provider);
    provider.configureClusterIdentity(0x1234);
    provider.markLaunched("i-reclaimed"_ctv);
    provider.script("DescribeInstances", awsLaunchInventoryState("i-reclaimed", "terminated"));
    CoroutineStack stack;
    String failure;
    provider.destroyMachine(&stack, "i-reclaimed"_ctv, failure);
    suite.expect(failure.empty() && !stack.hasSuspendedCoroutines() && provider.count("TerminateInstances") == 0,
                 "aws_destroy_accepts_terminated_instance_without_tags");
  }

  {
    // A refused machine is reported at the end; the others still shut down,
    // and a throttled lookup is asked again instead of ending the job.
    ScriptedAws provider;
    ScriptedDelay delay;
    configureAws(provider, nullptr, &delay);
    provider.configureClusterIdentity(0x1234);
    provider.script("DescribeInstances", awsMembershipReplyState("i-peer", "0x9999"));
    provider.script("DescribeInstances", awsError("RequestLimitExceeded"), 503);
    provider.script("DescribeInstances", awsMembershipReplyState("i-own", "0x1234"));
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsError("RequestLimitExceeded"), 503);
    provider.script("DescribeInstances", awsMembershipReplyState("i-slow", "0x1234"));
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-own", "terminated"));
    provider.script("DescribeInstances", awsLaunchInventoryState("i-slow", "terminated"));
    CoroutineStack stack;
    bool destroyed = false;
    String failure;
    mothershipDestroyProviderMachines(&stack, provider, {"i-peer"_ctv, "i-slow"_ctv, "i-own"_ctv}, destroyed, &failure);
    suite.expect(stack.hasSuspendedCoroutines() && provider.count("TerminateInstances") == 1,
                 "aws_destroy_submits_other_machines_past_refused_and_throttled_ones");
    for (uint32_t guard = 0; guard < 20 && delay.complete(); ++guard) {}
    suite.expect(!stack.hasSuspendedCoroutines() && !destroyed && provider.count("TerminateInstances") == 2 && provider.replies.empty() &&
                     failure == "i-peer: aws machine is not a member of this cluster"_ctv,
                 "aws_destroy_outlives_throttling_and_reports_only_the_refused_machine");
  }

  {
    // The sweep's verification poll outlives throttling too.
    ScriptedAws provider;
    ScriptedDelay delay;
    configureAws(provider, nullptr, &delay);
    provider.script("DescribeInstances", awsLaunchInventoryState("i-swept", "shutting-down"));
    provider.script("DescribeInstances", awsError("RequestLimitExceeded"), 503);
    provider.script("DescribeInstances", String(awsEmptyInventory));
    CoroutineStack stack;
    uint32_t destroyed = 0;
    bool completed = false;
    String failure;
    mothershipDestroyProviderClusterMachines(&stack, provider, "0x1234"_ctv, destroyed, completed, &failure);
    for (uint32_t guard = 0; guard < 20 && delay.complete(); ++guard) {}
    suite.expect(completed && failure.empty() && provider.count("DescribeInstances") == 3,
                 "aws_cluster_sweep_verification_outlives_throttling");
  }
}

static void testAzureDestroyConfirmsAbsence(TestSuite& suite)
{
  auto id = [](const char *name) {
    String cloudID = {};
    cloudID.assign("/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/"_ctv);
    cloudID.append(String(name));
    return cloudID;
  };
  {
    // ARM accepted the delete, but the VM is still there: not done yet.
    ScriptedAzure provider = {};
    ScriptedDelay delay = {};
    configureAzure(provider, nullptr, &delay);
    provider.configureClusterIdentity(0x1234);
    provider.script(azureVM("vm-a", "0x1234"));
    provider.script({}, 202);
    provider.script(azureVM("vm-a", "0x1234"));
    provider.script("{\"error\":{\"message\":\"throttled\"}}"_ctv, 429);
    provider.script({}, 404);
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, id("vm-a"), failure);
    suite.expect(stack.hasSuspendedCoroutines() && delay.scheduled == 1 && provider.urls.size() == 3,
                 "azure_destroy_waits_while_the_accepted_delete_runs");
    delay.complete();
    suite.expect(stack.hasSuspendedCoroutines(), "azure_destroy_outlives_a_throttled_poll");
    delay.complete();
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() && provider.count(MultiCurlClient::Method::delete_) == 1 &&
                     provider.nextReply == provider.replies.size(),
                 "azure_destroy_completes_once_the_vm_reads_404");
  }

  {
    // Every delete goes out before the first wait. A refused VM and one whose
    // earlier delete still runs (409) keep nothing else running.
    ScriptedAzure provider = {};
    ScriptedDelay delay = {};
    configureAzure(provider, nullptr, &delay);
    provider.configureClusterIdentity(0x1234);
    provider.script(azureVM("vm-peer", "0x9999"));
    provider.script(azureVM("vm-busy", "0x1234"));
    provider.script("{\"error\":{\"message\":\"operation in progress\"}}"_ctv, 409);
    provider.script(azureVM("vm-b", "0x1234"));
    provider.script({}, 202);
    provider.script({}, 404); // vm-b is gone
    provider.script({}, 404); // vm-busy is gone when asked again
    CoroutineStack stack = {};
    bool destroyed = false;
    String failure = {};
    mothershipDestroyProviderMachines(&stack, provider, {id("vm-peer"), id("vm-busy"), id("vm-b")}, destroyed, &failure);
    suite.expect(stack.hasSuspendedCoroutines() && delay.scheduled == 1 && provider.count(MultiCurlClient::Method::delete_) == 2,
                 "azure_destroy_submits_every_delete_before_waiting");
    delay.complete();
    String expected = {};
    expected.assign(id("vm-peer"));
    expected.append(": azure machine is not a member of this cluster"_ctv);
    suite.expect(!stack.hasSuspendedCoroutines() && !destroyed && failure == expected && provider.nextReply == provider.replies.size(),
                 "azure_destroy_accepts_a_repeated_delete_and_reports_only_the_refused_vm");
  }

  {
    // An accepted delete that never finishes is a failure, not a success.
    ScriptedAzure provider = {};
    ScriptedDelay delay = {};
    ProdigyProviderServices services = {};
    configureAzure(provider, nullptr, &delay);
    services.delay = delay.submission();
    services.operationDeadline = MultiCurlClient::Clock::now() + std::chrono::milliseconds(500);
    provider.configureProviderServices(services);
    provider.script({}, 202);
    provider.script(azureVM("vm-stuck", "0x1234"));
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, id("vm-stuck"), failure);
    suite.expect(!stack.hasSuspendedCoroutines() && delay.scheduled == 0 && stringContains(failure, "timed out"),
                 "azure_destroy_never_reports_success_for_an_unfinished_delete");
  }
}

static String awsClusterInventory(const char *instanceID, const char *state, const char *nextToken = nullptr)
{
  String page;
  if (nextToken) page.snprintf<"<nextToken>{}</nextToken>"_ctv>(String(nextToken));
  String body = {};
  body.snprintf<"<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>{}</instanceId><instanceState><name>{}</name></instanceState><tagSet><item><key>app</key><value>prodigy</value></item><item><key>prodigy_cluster_uuid</key><value>0x1234</value></item></tagSet></item></instancesSet></item></reservationSet>{}</DescribeInstancesResponse>"_ctv>(
      String(instanceID), String(state), page);
  return body;
}

static void testAwsClusterSweepWaitsForShuttingDown(TestSuite& suite)
{
  // A cluster whose last instance is already shutting down is not empty yet.
  // The sweep lists shutting-down instances, sends them no second terminate,
  // and waits until they are gone.
  ScriptedAws provider = {};
  ScriptedDelay delay = {};
  configureAws(provider, nullptr, &delay);
  provider.script("DescribeInstances", awsClusterInventory("i-ending", "shutting-down"));
  provider.script("DescribeInstances", awsClusterInventory("i-ending", "shutting-down"));
  CoroutineStack stack = {};
  String failure = {};
  uint32_t destroyed = UINT32_MAX;
  bool completed = false, foundMachine = false;
  mothershipDestroyProviderClusterMachines(&stack, provider, "0x1234"_ctv, destroyed, completed, &failure, {}, &foundMachine);
  suite.expect(!completed && provider.count("TerminateInstances") == 0 && destroyed == 0 &&
                   stack.hasSuspendedCoroutines() && delay.scheduled == 1,
               "aws_cluster_sweep_waits_for_shutting_down_instances");
  provider.script("DescribeInstances", String(awsEmptyInventory));
  for (uint32_t guard = 0; guard < 20 && delay.complete(); ++guard) {}
  suite.expect(completed && foundMachine && failure.empty() && !stack.hasSuspendedCoroutines() && destroyed == 0,
               "aws_cluster_sweep_finishes_once_shutting_down_instances_are_gone");
  bool scoped = provider.bodies.size() == 3;
  for (const String& body : provider.bodies)
    scoped = scoped && stringContains(body, "Filter.1.Name=tag%3Aapp&Filter.1.Value.1=prodigy") &&
             stringContains(body, "Filter.2.Name=tag%3Aprodigy_cluster_uuid&Filter.2.Value.1=0x1234") &&
             stringContains(body, "Filter.3.Name=instance-state-name") && stringContains(body, "=shutting-down");
  suite.expect(scoped, "aws_cluster_sweep_discovers_and_rechecks_the_same_cluster_and_states");
}

static void testAwsClusterSweepInventory(TestSuite& suite)
{
  {
    ScriptedAws provider;
    ScriptedDelay delay;
    configureAws(provider, nullptr, &delay);
    provider.script("DescribeInstances", awsClusterInventory("i-live", "running", "second"));
    provider.script("DescribeInstances", awsClusterInventory("i-ending", "shutting-down"));
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsClusterInventory("i-skip", "shutting-down", "second"));
    provider.script("DescribeInstances", awsClusterInventory("i-ending", "shutting-down"));
    provider.script("DescribeInstances", awsClusterInventory("i-skip", "shutting-down"));
    CoroutineStack stack;
    String failure;
    uint32_t destroyed = 0;
    bool completed = false;
    mothershipDestroyProviderClusterMachines(&stack, provider, "0x1234"_ctv, destroyed, completed, &failure, {"i-skip"_ctv});
    suite.expect(!completed && stack.hasSuspendedCoroutines() && destroyed == 1 && delay.scheduled == 1 &&
                     provider.bodies.size() == 5 && stringContains(provider.bodies[1], "NextToken=second") &&
                     stringContains(provider.bodies[2], "Action=TerminateInstances") &&
                     stringContains(provider.bodies[2], "InstanceId.1=i-live") &&
                     !stringContains(provider.bodies[2], "InstanceId.2=") &&
                     stringContains(provider.bodies[4], "NextToken=second"),
                 "aws_cluster_sweep_waits_for_later_page_and_terminates_only_live_instances");
    delay.complete();
    suite.expect(completed && failure.empty() && !stack.hasSuspendedCoroutines() && destroyed == 1 &&
                     provider.count("TerminateInstances") == 1 && delay.scheduled == 1,
                 "aws_cluster_sweep_excluded_shutdown_does_not_block_completion");
  }

  for (bool excluded : {false, true})
  {
    ScriptedAws provider;
    configureAws(provider);
    provider.script("DescribeInstances", awsClusterInventory(excluded ? "i-skip" : "i-live", "running", "second"));
    provider.script("DescribeInstances", awsError("AccessDenied"), 403);
    CoroutineStack stack;
    String failure;
    uint32_t destroyed = 0;
    bool completed = false, foundMachine = false;
    mothershipDestroyProviderClusterMachines(&stack, provider, "0x1234"_ctv, destroyed, completed, &failure, {"i-skip"_ctv}, &foundMachine);
    suite.expect(!completed && !failure.empty() && !destroyed && foundMachine == !excluded &&
                     provider.count("DescribeInstances") == 2 && !provider.count("TerminateInstances"),
                 "aws_failed_second_page_preserves_only_non_excluded_sightings");
  }

  for (bool verification : {false, true})
  {
    ScriptedAws provider;
    configureAws(provider);
    if (verification)
      provider.script("DescribeInstances", awsClusterInventory("i-ending", "shutting-down"));
    else
      provider.script("DescribeInstances", awsClusterInventory("i-live", "running", "second"));
    provider.script("DescribeInstances", "<DescribeInstancesResponse><reservationSet>"_ctv);
    CoroutineStack stack;
    String failure;
    uint32_t destroyed = 0;
    bool completed = false;
    mothershipDestroyProviderClusterMachines(&stack, provider, "0x1234"_ctv, destroyed, completed, &failure);
    suite.expect(!completed && !failure.empty() && !stack.hasSuspendedCoroutines() && destroyed == 0 &&
                     provider.count("TerminateInstances") == 0,
                 verification ? "aws_cluster_sweep_truncated_poll_cannot_confirm_shutdown"
                              : "aws_cluster_sweep_incomplete_last_page_prevents_termination");
  }

  {
    ScriptedAws provider;
    configureAws(provider);
    provider.script("DescribeInstances", awsClusterInventory("i-unknown", ""));
    CoroutineStack stack;
    String failure;
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    suite.expect(!failure.empty() && !destroyed && !provider.count("TerminateInstances"),
                 "aws_cluster_sweep_missing_state_cannot_authorize_termination");
  }

  {
    ScriptedAws provider;
    ScriptedDelay delay;
    configureAws(provider, nullptr, &delay);
    provider.script("DescribeInstances", awsClusterInventory("i-ending", "shutting-down"));
    provider.script("DescribeInstances", awsClusterInventory("i-ending", "terminated"));
    CoroutineStack stack;
    String failure;
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    suite.expect(failure.empty() && !stack.hasSuspendedCoroutines() && destroyed == 0 &&
                     !provider.count("TerminateInstances") && !delay.scheduled,
                 "aws_cluster_sweep_terminated_record_does_not_prolong_shutdown");
    if (delay.pending) delay.complete();
  }

  for (bool shortDeadline : {true, false})
  {
    ScriptedAws provider;
    ScriptedDelay delay;
    configureAws(provider, nullptr, &delay, shortDeadline ? std::chrono::milliseconds(500) : std::chrono::minutes(10));
    const uint32_t polls = shortDeadline ? 1 : awsDestroyTerminationAttempts;
    for (uint32_t i = 0; i <= polls; ++i)
      provider.script("DescribeInstances", awsClusterInventory("i-ending", "shutting-down"));
    CoroutineStack stack;
    String failure;
    uint32_t destroyed = 0;
    bool completed = false;
    mothershipDestroyProviderClusterMachines(&stack, provider, "0x1234"_ctv, destroyed, completed, &failure);
    for (uint32_t i = 0; i < polls && delay.complete(); ++i) {}
    suite.expect(!completed && stringContains(failure, "timed out") && !stack.hasSuspendedCoroutines() &&
                     !destroyed && !provider.count("TerminateInstances") && delay.scheduled == polls - 1 &&
                     provider.count("DescribeInstances") == polls + 1,
                 shortDeadline ? "aws_cluster_sweep_honors_earlier_deadline_while_shutting_down"
                               : "aws_cluster_sweep_times_out_without_reterminating_or_waiting_after_last_poll");
  }
}

static String awsClusterInventoryPair(const char *first, const char *second)
{
  String body = {};
  body.snprintf<"<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>{}</instanceId><instanceState><name>running</name></instanceState></item><item><instanceId>{}</instanceId><instanceState><name>running</name></instanceState></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"_ctv>(
      String(first), String(second));
  return body;
}

static void testClusterSweepSurvivesARefusedMachine(TestSuite& suite)
{
  {
    // EC2 answers the joint request with one error and terminates neither.
    ScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAws(provider, nullptr, &delay);
    provider.script("DescribeInstances", awsClusterInventoryPair("i-locked", "i-live"));
    provider.script("TerminateInstances", awsError("OperationNotPermitted"), 400);
    provider.script("TerminateInstances", awsError("OperationNotPermitted"), 400);
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsClusterInventory("i-locked", "running"));
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    suite.expect(!stack.hasSuspendedCoroutines() && destroyed == 1 && provider.replies.empty() && !delay.scheduled &&
                     stringContains(failure, "i-locked: ") && !stringContains(failure, "i-live"),
                 "aws_cluster_sweep_terminates_the_rest_and_names_the_refused_instance");
  }
  {
    // An instance that EC2 forgot after the listing refuses the joint request too.
    ScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAws(provider, nullptr, &delay);
    provider.script("DescribeInstances", awsClusterInventoryPair("i-gone", "i-live"));
    provider.script("TerminateInstances", awsError("InvalidInstanceID.NotFound"), 400);
    provider.script("TerminateInstances", awsError("InvalidInstanceID.NotFound"), 400);
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsClusterInventory("i-live", "terminated"));
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() && provider.replies.empty(),
                 "aws_cluster_sweep_forgotten_instance_does_not_keep_the_rest_running");
  }
  {
    ScriptedAzure provider = {};
    configureAzure(provider);
    const String locked = azureVM("vm-locked", "0x1234");
    provider.script(azurePage({locked, azureVM("vm-gone", "0x1234"), azureVM("vm-live", "0x1234")}));
    provider.script(R"json({"error":{"code":"ScopeLocked","message":"locked"}})json"_ctv, 409);
    provider.script(R"json({"error":{"code":"ResourceNotFound","message":"gone"}})json"_ctv, 404);
    provider.script({}, 202);
    provider.script(azurePage({locked}));
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    suite.expect(!stack.hasSuspendedCoroutines() && destroyed == 2 && provider.count(MultiCurlClient::Method::delete_) == 3 &&
                     stringContains(failure, "/virtualMachines/vm-locked: ") && !stringContains(failure, "vm-live"),
                 "azure_cluster_sweep_deletes_the_rest_and_names_the_refused_machine");
  }
}

// A sweep outlives a failed listing for a while, and reports an empty cluster
// only from a complete one.
static void testClusterSweepOutlivesTransientListFailures(TestSuite& suite)
{
  const String busy = R"json({"error":{"message":"busy"}})json"_ctv;
  enum class Poll { recovers, neverRecovers, incomplete };
  for (Poll poll : {Poll::recovers, Poll::neverRecovers, Poll::incomplete})
  {
    ScriptedAzure provider = {};
    ScriptedDelay delay = {};
    configureAzure(provider, nullptr, &delay);
    provider.script(busy, 503);
    provider.script(azurePage({}, azureNextLink));
    provider.script(busy, 429);
    provider.script(azurePage({azureVM("vm-live", "0x1234")}));
    provider.script({}, 202);
    if (poll == Poll::incomplete) provider.script("{}"_ctv);
    else for (uint32_t index = 0; index < (poll == Poll::recovers ? 3 : 60); ++index) provider.script(busy, 503);
    if (poll == Poll::recovers) provider.script(azurePage({}));
    CoroutineStack stack = {};
    uint32_t destroyed = 0;
    String failure = {};
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    for (uint32_t step = 0; step < 100 && delay.complete(); ++step) {}
    suite.expect(!stack.hasSuspendedCoroutines() && destroyed == 1 && provider.count(MultiCurlClient::Method::delete_) == 1 &&
                     failure.empty() == (poll == Poll::recovers),
                 poll == Poll::recovers        ? "azure_cluster_sweep_outlives_transient_list_failures"
                 : poll == Poll::neverRecovers ? "azure_cluster_sweep_failed_polls_never_prove_an_empty_cluster"
                                               : "azure_cluster_sweep_page_without_rows_never_proves_an_empty_cluster");
  }
  for (bool transient : {true, false})
  {
    ScriptedAzure provider = {};
    ScriptedDelay delay = {};
    configureAzure(provider, nullptr, &delay);
    for (uint32_t index = 0; index < 20; ++index) provider.script(busy, transient ? 503 : 403);
    CoroutineStack stack = {};
    uint32_t destroyed = 0;
    String failure = {};
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    while (delay.complete()) {}
    suite.expect(!stack.hasSuspendedCoroutines() && !failure.empty() && provider.urls.size() == (transient ? 5 : 1),
                 transient ? "azure_cluster_sweep_list_retries_are_bounded" : "azure_cluster_sweep_refused_list_is_not_retried");
  }

  for (bool recovers : {true, false})
  {
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http, &delay);
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    uint32_t failures = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    for (uint32_t step = 0; step < 200 && stack.hasSuspendedCoroutines(); ++step)
    {
      if (delay.complete()) continue;
      const MultiCurlClient::Request& request = http.last();
      const bool deleted = http.count(MultiCurlClient::Method::delete_) != 0;
      const char *rows = stringContains(request.url, "/instances?")     ? "instances"
                         : stringContains(request.url, "/bare-metals?") ? "bare_metals"
                         : stringContains(request.url, "/blocks?")      ? "blocks"
                                                                        : "vpcs";
      if (request.method == MultiCurlClient::Method::delete_) http.ok({}, 204);
      // Every other list request fails, or every one after the deletion.
      else if (recovers ? ++failures % 2 != 0 : deleted) http.ok({}, 503);
      else
      {
        String body = {};
        body.snprintf<"{\"{}\":[{}],\"meta\":{\"total\":0,\"links\":{\"next\":\"\"}}}"_ctv>(
            String(rows), !deleted && String(rows) == "instances"_ctv ? String("{\"id\":\"vm-live\",\"label\":\"a\",\"tags\":[\"prodigy\",\"prodigy-cluster-0x1234\"]}") : String());
        http.ok(body);
      }
    }
    suite.expect(!stack.hasSuspendedCoroutines() && destroyed == 1 && http.count(MultiCurlClient::Method::delete_) == 1 &&
                     failure.empty() == recovers && (recovers || http.requests.size() < 12),
                 recovers ? "vultr_cluster_sweep_outlives_transient_list_failures"
                          : "vultr_cluster_sweep_failed_polls_never_prove_an_empty_cluster");
  }
}

static void testClusterSweepSkipsCloudIDs(TestSuite& suite)
{
  {
    ScriptedAzure provider = {};
    configureAzure(provider);
    const String kept = azureVM("vm-kept", "0x1234");
    provider.script(azurePage({kept, azureVM("vm-delete", "0x1234")}));
    provider.script({}, 202);
    provider.script(azurePage({kept}));
    CoroutineStack stack = {};
    uint32_t destroyed = 0;
    String failure = {};
    Vector<String> skip = {"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-kept"_ctv};
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure, skip);
    suite.expect(failure.empty() && destroyed == 1 && !stack.hasSuspendedCoroutines() &&
                     provider.urls.size() == 3 && provider.count(MultiCurlClient::Method::delete_) == 1 &&
                     stringContains(provider.urls[1], "/virtualMachines/vm-delete"),
                 "azure_cluster_sweep_skips_and_does_not_wait_for_skipped_instances");
  }
  {
    // ARM may return the same resource ID with different casing on a later page.
    ScriptedAzure provider = {};
    configureAzure(provider);
    provider.script(azurePage({azureVM("vm-kept-2", "0x1234")}, azureNextLink));
    provider.script(azurePage({azureVM("VM-Kept", "0x1234")}));
    provider.script({}, 202);
    provider.script(azurePage({azureVM("vm-kept", "0x1234")}));
    uint32_t destroyed = 0;
    String failure = {};
    Vector<String> skip = {"/SUBSCRIPTIONS/sub/resourceGroups/RG/providers/Microsoft.Compute/virtualMachines/vm-kept"_ctv};
    suite.expect(mothershipDestroyProviderClusterMachinesInline(provider, "0x1234"_ctv, destroyed, &failure, skip) &&
                     failure.empty() && destroyed == 1 && provider.urls.size() == 4 &&
                     provider.count(MultiCurlClient::Method::delete_) == 1 && stringContains(provider.urls[2], "/virtualMachines/vm-kept-2"),
                 "azure_cluster_sweep_skips_full_arm_id_case_insensitively_on_every_page");
  }
  {
    // AWS: a skipped instance is neither terminated nor waited for.
    ScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAws(provider, nullptr, &delay);
    provider.script("DescribeInstances", awsClusterInventoryPair("i-swept", "i-kept"));
    provider.script("TerminateInstances", String(awsTerminateOK));
    provider.script("DescribeInstances", awsClusterInventory("i-kept", "running"));
    Vector<String> skip;
    skip.push_back("i-kept"_ctv);
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure, skip);
    bool terminatedOnlySwept = false;
    for (const String& body : provider.bodies)
      if (stringContains(body, "Action=TerminateInstances"))
        terminatedOnlySwept = stringContains(body, "i-swept") && stringContains(body, "i-kept") == false;
    suite.expect(failure.empty() && destroyed == 1 && terminatedOnlySwept && stack.hasSuspendedCoroutines() == false &&
                     delay.scheduled == 0,
                 "aws_cluster_sweep_skips_and_does_not_wait_for_skipped_instances");
  }

  {
    // Vultr: the skipped machine keeps its machine, its boot block and the
    // VPC it still sits in.
    ScriptedHttp http = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http);
    Vector<String> skip;
    skip.push_back("vm-kept"_ctv);
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure, skip);
    http.ok(R"json({"instances":[{"id":"vm-swept","label":"a","tags":["prodigy","prodigy-cluster-0x1234"]},{"id":"vm-kept","label":"b","tags":["prodigy","prodigy-cluster-0x1234"]}],"meta":{"total":2,"links":{"next":""}}})json"_ctv);
    http.ok(R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
    bool deletedOnlySwept = http.last().method == MultiCurlClient::Method::delete_ &&
                            stringContains(http.last().url, "vm-swept") &&
                            http.count(MultiCurlClient::Method::delete_) == 1;
    http.ok({}, 204);
    http.ok(R"json({"instances":[{"id":"vm-kept","label":"b","tags":["prodigy","prodigy-cluster-0x1234"]}],"meta":{"total":1,"links":{"next":""}}})json"_ctv);
    http.ok(R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
    // Even a block matching the old label must not hold up removal if it
    // is now attached to the skipped machine.
    if (stringContains(http.last().url, "/blocks?"))
      http.ok(R"json({"blocks":[{"id":"blk-kept","label":"b-boot"},{"id":"blk-moved","label":"a-boot","attached_to_instance":"vm-kept"}],"meta":{"total":2,"links":{"next":""}}})json"_ctv);
    suite.expect(deletedOnlySwept && failure.empty() && destroyed == 1 && stack.hasSuspendedCoroutines() == false &&
                     http.count(MultiCurlClient::Method::delete_) == 1 &&
                     stringContains(http.last().url, "/vpcs") == false,
                 "vultr_cluster_sweep_skips_machine_its_block_and_vpc");
    stack.reset();
  }
  {
    // A protected machine can first become visible while verification is in progress.
    ScriptedHttp http = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http);
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    Vector<String> skip = {"metal-kept"_ctv};
    provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure, skip);
    skip.clear();
    const String noVMs = R"({"instances":[],"meta":{"links":{"next":""}}})"_ctv;
    http.ok(noVMs);
    http.ok(R"({"bare_metals":[{"id":"metal-swept","tags":["prodigy","prodigy-cluster-0x1234"]}],"meta":{"links":{"next":""}}})"_ctv);
    http.ok({}, 204);
    http.ok(noVMs);
    http.ok(R"({"bare_metals":[{"id":"metal-kept","tags":["prodigy","prodigy-cluster-0x1234"]}],"meta":{"links":{"next":""}}})"_ctv);
    suite.expect(failure.empty() && destroyed == 1 && !stack.hasSuspendedCoroutines() && http.requests.size() == 5 &&
                     http.count(MultiCurlClient::Method::delete_) == 1 && stringContains(http.requests[2].url, "metal-swept"),
                 "vultr_cluster_sweep_retains_vpc_for_skipped_machine_first_seen_during_verification");
    stack.reset();
  }
}

// ---------------------------------------------------------------- Cluster scoping


static String awsMembershipReply(const char *instanceID, const char *cluster, const char *state = "running")
{
  String membership = {};
  if (cluster) membership.snprintf<"<item><key>prodigy_cluster_uuid</key><value>{}</value></item>"_ctv>(String(cluster));
  String body = {};
  body.snprintf<"<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>{}</instanceId><instanceType>t3.micro</instanceType><placement><availabilityZone>us-east-1a</availabilityZone></placement><instanceLifecycle>spot</instanceLifecycle><instanceState><name>{}</name></instanceState><tagSet><item><key>app</key><value>prodigy</value></item><item><key>brain</key><value>true</value></item>{}</tagSet></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"_ctv>(
      String(instanceID), String(state), membership);
  return body;
}

static void testAwsClusterScoping(TestSuite& suite)
{
  // Old instances lack a ClientToken. Only the membership tag determines
  // cluster scope, even if the service returns a row outside the filter.
  const char *clusters[] = {"0x1234", "0x9999", nullptr};
  for (bool scoped : {false, true})
  {
    for (const char *cluster : clusters)
    {
      ScriptedAws provider = {};
      configureAws(provider);
      if (scoped) provider.configureClusterIdentity(0x1234);
      const String reply = awsMembershipReply("i-legacy", cluster);
      provider.script("DescribeInstances", reply);
      provider.script("DescribeInstances", reply);
      provider.script("DescribeInstances", awsMembershipReply("i-legacy", cluster, "terminated"));
      CoroutineStack stack = {};
      bytell_hash_set<Machine *> machines = {};
      bytell_hash_set<BrainView *> brains = {};
      bool self = false;
      Vector<String> ids = {};
      String failure = {};
      const size_t expected = !scoped || (cluster && String(cluster) == "0x1234"_ctv) ? 1 : 0;
      provider.getMachines(&stack, {}, machines, failure);
      suite.expect(failure.empty() && machines.size() == expected, "aws_legacy_inventory_respects_cluster_tag");
      provider.getBrains(&stack, 0, self, brains, failure);
      suite.expect(failure.empty() && !self && brains.size() == expected, "aws_legacy_brains_respect_cluster_tag");
      provider.checkForSpotTerminations(&stack, ids);
      // A reclaimed instance loses its tags before its record, so neither the
      // request nor a missing tag may hide it. A foreign tag still does.
      suite.expect(ids.size() == (cluster ? expected : 1) && !stringContains(provider.bodies.back(), "tag%3A"),
                   "aws_spot_reports_reclaimed_instance_without_tags");
      for (Machine *machine : machines) delete machine;
      for (BrainView *brain : brains) delete brain;
    }
  }

  {
    ScriptedAws provider = {};
    configureAws(provider);
    provider.configureClusterIdentity(0x1234);
    provider.script("DescribeInstances", String(awsEmptyInventory));
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, {}, machines, failure);
    suite.expect(provider.bodies.size() == 1 && stringContains(provider.bodies[0], "prodigy_cluster_uuid") &&
                     stringContains(provider.bodies[0], "0x1234"),
                 "aws_inventory_filters_on_cluster_membership_tag");
  }

  {
    ScriptedAws provider = {};
    configureAws(provider);
    provider.configureClusterIdentity(0x1234);
    provider.script("DescribeInstances", String(awsEmptyInventory));
    CoroutineStack stack = {};
    bool selfIsBrain = false;
    bytell_hash_set<BrainView *> brains = {};
    String failure = {};
    provider.getBrains(&stack, 0, selfIsBrain, brains, failure);
    suite.expect(provider.bodies.size() == 1 && stringContains(provider.bodies[0], "prodigy_cluster_uuid") &&
                     stringContains(provider.bodies[0], "0x1234"),
                 "aws_brain_discovery_filters_on_cluster_membership_tag");
  }

  for (bool untagged : {false, true})
  {
    for (bool destroy : {false, true})
    {
      ScriptedAws provider = {};
      configureAws(provider);
      provider.configureClusterIdentity(0x1234);
      provider.script("DescribeInstances", awsMembershipReply("i-peer", untagged ? nullptr : "0x9999"));
      CoroutineStack stack = {};
      String failure = {};
      if (destroy) provider.destroyMachine(&stack, "i-peer"_ctv, failure);
      else provider.hardRebootMachine(&stack, "i-peer"_ctv, failure);
      suite.expect(!stack.hasSuspendedCoroutines() && !failure.empty() && provider.count("DescribeInstances") == 1 &&
                       provider.count("RebootInstances") == 0 && provider.count("TerminateInstances") == 0,
                   untagged ? (destroy ? "aws_destroy_refuses_untagged_machine" : "aws_reboot_refuses_untagged_machine")
                            : (destroy ? "aws_destroy_refuses_peer_cluster_machine" : "aws_reboot_refuses_peer_cluster_machine"));
    }
  }

  {
    ScriptedAws provider = {};
    configureAws(provider);
    provider.configureClusterIdentity(0x1234);
    provider.script("DescribeInstances", awsMembershipReply("i-own", "0x1234"));
    provider.script("RebootInstances", "<RebootInstancesResponse><return>true</return></RebootInstancesResponse>"_ctv);
    CoroutineStack stack = {};
    String failure = {};
    provider.hardRebootMachine(&stack, "i-own"_ctv, failure);
    suite.expect(failure.empty() && provider.count("RebootInstances") == 1,
                 "aws_reboot_accepts_own_cluster_machine");
  }
}

static void testVultrClusterScoping(TestSuite& suite)
{
  {
    ScriptedHttp http = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http);
    provider.configureClusterIdentity(0x1234);
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, {}, machines, failure);
    http.ok(R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":"","prev":""}}})json"_ctv);
    http.ok(R"json({"instances":[{"id":"vm-peer","region":"ewr","plan":"vc2-1c-1gb","label":"peer","tags":["prodigy","prodigy-cluster-0x9999"]},{"id":"vm-legacy","region":"ewr","plan":"vc2-1c-1gb","tags":["prodigy"]}],"meta":{"total":2,"links":{"next":"","prev":""}}})json"_ctv);
    suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() && machines.empty() &&
                     http.requests.size() == 2,
                 "vultr_inventory_skips_peer_cluster_machine");
    for (Machine *machine : machines) delete machine;
    stack.reset();
  }

  {
    ScriptedHttp http = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http);
    provider.configureClusterIdentity(0x1234);
    CoroutineStack stack = {};
    bool selfIsBrain = false;
    bytell_hash_set<BrainView *> brains = {};
    String failure = {};
    provider.getBrains(&stack, 0, selfIsBrain, brains, failure);
    http.ok(R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv);
    http.ok(R"json({"instances":[{"id":"vm-peer","region":"ewr","plan":"vc2-1c-1gb","label":"peer","internal_ip":"10.0.0.9","tags":["prodigy","brain","prodigy-cluster-0x9999"]},{"id":"vm-legacy","region":"ewr","plan":"vc2-1c-1gb","internal_ip":"10.0.0.10","tags":["prodigy","brain"]}],"meta":{"total":2,"links":{"next":""}}})json"_ctv);
    suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() && brains.empty() && http.requests.size() == 2,
                 "vultr_brain_discovery_skips_peer_cluster_brain");
    for (BrainView *brain : brains) delete brain;
    stack.reset();
  }

  for (bool untagged : {false, true})
  {
    for (bool destroy : {false, true})
    {
      ScriptedHttp http = {};
      VultrBrainIaaS provider = {};
      configureVultr(provider, http);
      provider.configureClusterIdentity(0x1234);
      CoroutineStack stack = {};
      String failure = {};
      if (destroy) provider.destroyMachine(&stack, "vm-peer"_ctv, failure);
      else provider.hardRebootMachine(&stack, "vm-peer"_ctv, failure);
      http.ok(R"json({"error":"not found"})json"_ctv, 404);
      if (untagged)
        http.ok(R"json({"instance":{"id":"vm-peer","region":"ewr","plan":"vc2-1c-1gb","label":"peer","tags":["prodigy"]}})json"_ctv);
      else
        http.ok(R"json({"instance":{"id":"vm-peer","region":"ewr","plan":"vc2-1c-1gb","label":"peer","tags":["prodigy","prodigy-cluster-0x9999"]}})json"_ctv);
      suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false &&
                       http.count(MultiCurlClient::Method::post) == 0 &&
                       http.count(MultiCurlClient::Method::delete_) == 0,
                   untagged ? (destroy ? "vultr_destroy_refuses_untagged_machine" : "vultr_reboot_refuses_untagged_machine")
                            : (destroy ? "vultr_destroy_refuses_peer_cluster_machine" : "vultr_reboot_refuses_peer_cluster_machine"));
      stack.reset();
    }
  }
}

static const char *azurePeerID = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-peer";

static void testAzureClusterScoping(TestSuite& suite)
{
  {
    ScriptedAzure provider = {};
    configureAzure(provider);
    provider.configureClusterIdentity(0x1234);
    provider.script(azurePage({azureVM("vm-own", "0x1234"), azureVM("vm-peer", "0x9999"), azureVM("vm-legacy", nullptr)}));
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, {}, machines, failure);
    bool onlyOwn = machines.size() == 1;
    for (Machine *machine : machines) onlyOwn = onlyOwn && stringContains(machine->cloudID, "vm-own");
    suite.expect(failure.empty() && onlyOwn, "azure_inventory_skips_peer_cluster_machine");
    for (Machine *machine : machines) delete machine;
  }

  for (bool untagged : {false, true})
  {
    for (bool destroy : {false, true})
    {
      ScriptedAzure provider = {};
      configureAzure(provider);
      provider.configureClusterIdentity(0x1234);
      provider.script(azureVM("vm-peer", untagged ? nullptr : "0x9999"));
      provider.script({}, 202);
      CoroutineStack stack = {};
      String failure = {};
      if (destroy) provider.destroyMachine(&stack, String(azurePeerID), failure);
      else provider.hardRebootMachine(&stack, String(azurePeerID), failure);
      suite.expect(failure.empty() == false && provider.count(MultiCurlClient::Method::post) == 0 &&
                       provider.count(MultiCurlClient::Method::delete_) == 0,
                   untagged ? (destroy ? "azure_destroy_refuses_untagged_machine" : "azure_reboot_refuses_untagged_machine")
                            : (destroy ? "azure_destroy_refuses_peer_cluster_machine" : "azure_reboot_refuses_peer_cluster_machine"));
    }
  }
}

static void testGcpClusterScoping(TestSuite& suite)
{
  {
    Vector<String> ids = {};
    String nextPageToken = {};
    const String page = R"json({"items":[{"id":"1","status":"TERMINATED","scheduling":{"provisioningModel":"SPOT"},"labels":{"app":"prodigy","prodigy_cluster_uuid":"0x1234"}},{"id":"2","status":"TERMINATED","scheduling":{"provisioningModel":"SPOT"},"labels":{"app":"prodigy","prodigy_cluster_uuid":"0x9999"}},{"id":"3","status":"TERMINATED","scheduling":{"provisioningModel":"SPOT"},"labels":{"app":"prodigy"}}]})json"_ctv;
    const bool parsed = GcpBrainIaaS::parseSpotTerminationPage(page, ids, nextPageToken,
                                                               GcpBrainIaaS::spotCheckMaxDecommissionedIDs, "0x1234"_ctv);
    suite.expect(parsed && ids.size() == 1 && ids[0] == "1"_ctv, "gcp_spot_check_reports_only_own_cluster");
  }

  for (bool untagged : {false, true})
  {
    for (bool destroy : {false, true})
    {
      ScriptedHttp http = {};
      ScriptedDelay delay = {};
      GcpMachineLifecycleTransaction transaction(http.submission(), delay.submission(), "project"_ctv, "zone"_ctv,
                                                 "token"_ctv, MultiCurlClient::Clock::now() + std::chrono::minutes(1));
      transaction.requireClusterLabel("0x1234"_ctv);
      CoroutineStack stack = {};
      String failure = {};
      transaction.run(&stack,
                      destroy ? GcpMachineLifecycleTransaction::Action::destroy : GcpMachineLifecycleTransaction::Action::reset,
                      "123"_ctv, failure);
      http.ok(R"json({"items":[{"id":"123","name":"peer"}]})json"_ctv);
      http.ok(R"json({"id":"123"})json"_ctv);
      if (untagged)
        http.ok(R"json({"id":"123","labels":{"app":"prodigy"}})json"_ctv);
      else
        http.ok(R"json({"id":"123","labels":{"app":"prodigy","prodigy_cluster_uuid":"0x9999"}})json"_ctv);
      suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false &&
                       http.count(MultiCurlClient::Method::post) == 0 &&
                       http.count(MultiCurlClient::Method::delete_) == 0,
                   untagged ? (destroy ? "gcp_destroy_refuses_untagged_machine" : "gcp_reset_refuses_untagged_machine")
                            : (destroy ? "gcp_destroy_refuses_peer_cluster_machine" : "gcp_reset_refuses_peer_cluster_machine"));
      stack.reset();
    }
  }

  // The membership labels are fetched by name. If the name now belongs to a
  // different instance, its labels must not authorize mutating it; the
  // revalidated instance itself still proceeds.
  for (bool replaced : {true, false})
  {
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    GcpMachineLifecycleTransaction transaction(http.submission(), delay.submission(), "project"_ctv, "zone"_ctv,
                                               "token"_ctv, MultiCurlClient::Clock::now() + std::chrono::minutes(1));
    transaction.requireClusterLabel("0x1234"_ctv);
    CoroutineStack stack = {};
    String failure = {};
    transaction.run(&stack, GcpMachineLifecycleTransaction::Action::destroy, "123"_ctv, failure);
    http.ok(R"json({"items":[{"id":"123","name":"node"}]})json"_ctv);
    http.ok(R"json({"id":"123"})json"_ctv);
    http.ok(replaced ? String(R"json({"id":"456","labels":{"app":"prodigy","prodigy_cluster_uuid":"0x1234"}})json"_ctv)
                     : String(R"json({"id":"123","labels":{"app":"prodigy","prodigy_cluster_uuid":"0x1234"}})json"_ctv));
    if (replaced)
      suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false &&
                       http.count(MultiCurlClient::Method::delete_) == 0,
                   "gcp_destroy_refuses_labels_of_a_replaced_instance");
    else
      suite.expect(http.count(MultiCurlClient::Method::delete_) == 1 &&
                       stringContains(http.requests[2].url, "fields=id,labels"),
                   "gcp_destroy_proceeds_for_revalidated_own_instance");
    stack.reset();
  }

  // A refused labels request is reported as such, not as a changed target.
  {
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    GcpMachineLifecycleTransaction transaction(http.submission(), delay.submission(), "project"_ctv, "zone"_ctv,
                                               "token"_ctv, MultiCurlClient::Clock::now() + std::chrono::minutes(1));
    transaction.requireClusterLabel("0x1234"_ctv);
    CoroutineStack stack = {};
    String failure = {};
    transaction.run(&stack, GcpMachineLifecycleTransaction::Action::destroy, "123"_ctv, failure);
    http.ok(R"json({"items":[{"id":"123","name":"node"}]})json"_ctv);
    http.ok(R"json({"id":"123"})json"_ctv);
    http.ok(R"json({"error":{"code":403,"message":"forbidden"}})json"_ctv, 403);
    suite.expect(stack.hasSuspendedCoroutines() == false && stringContains(failure, "forbidden") &&
                     stringContains(failure, "identity changed") == false &&
                     http.count(MultiCurlClient::Method::delete_) == 0,
                 "gcp_membership_fetch_failure_reports_http_status");
    stack.reset();
  }
}

struct ScriptedReply {
  long statusCode = 200;
  String body = {};
};

// Answers every outstanding request through responder(request), completing
// delays whenever no request is pending.
static const char *azureSharedNetwork = R"json({"properties":{"provisioningState":"Succeeded","subnets":[{"name":"prodigy-subnet"}]}})json";

template <typename Responder>
static void serve(ScriptedHttp& http, ScriptedDelay& delay, Responder responder, uint32_t maximumSteps = 500)
{
  for (uint32_t step = 0; step < maximumSteps; ++step)
  {
    if (!http.pending.empty())
    {
      const MultiCurlClient::Request& request = http.requests[http.pending[0].ticket.identifier - 1];
      ScriptedReply reply = responder(request);
      if (reply.statusCode == 0) http.complete(MultiCurlClient::Status::transportFailure, 0);
      else http.complete(MultiCurlClient::Status::success, reply.statusCode, reply.body);
      continue;
    }
    if (!delay.complete()) return;
  }
}

// ---------------------------------------------------------------- AWS purchase wait

static void scriptAwsLaunchPreamble(ScriptedAws& provider)
{
  provider.script("DescribeVpcs", "<DescribeVpcsResponse><vpcSet><item><vpcId>vpc-1</vpcId><isDefault>true</isDefault></item></vpcSet></DescribeVpcsResponse>"_ctv);
  provider.script("DescribeSubnets", "<DescribeSubnetsResponse><subnetSet><item><subnetId>subnet-1</subnetId><availabilityZone>us-east-1a</availabilityZone><defaultForAz>true</defaultForAz></item></subnetSet></DescribeSubnetsResponse>"_ctv);
  provider.script("DescribeSecurityGroups", "<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-1</groupId></item></securityGroupInfo></DescribeSecurityGroupsResponse>"_ctv);
  provider.script("AuthorizeSecurityGroupIngress", {});
  provider.script("AuthorizeSecurityGroupIngress", {});
  provider.script("DescribeLaunchTemplates", "<launchTemplateSet><item><launchTemplateId>lt-1</launchTemplateId></item></launchTemplateSet>"_ctv);
}

static void configureAwsLaunch(ScriptedAws& provider, ScriptedDelay& delay)
{
  ProdigyProviderServices services = {};
  services.delay = delay.submission();
  services.operationDeadline = MultiCurlClient::Clock::now() + std::chrono::minutes(30);
  provider.configureProviderServices(services);
  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::aws;
  runtime.providerScope = "us-east-1"_ctv;
  runtime.aws.bootstrapLaunchTemplateName = "fixture"_ctv;
  runtime.aws.bootstrapLaunchTemplateVersion = "1"_ctv;
  provider.configureRuntimeEnvironment(runtime);
}

static String awsLaunchInstance(const char *id, const String& token, const char *state)
{
  String item = {};
  item.snprintf<"<item><instanceId>{}</instanceId><clientToken>{}</clientToken><instanceType>t3.micro</instanceType><instanceState><name>{}</name></instanceState><placement><availabilityZone>us-east-1a</availabilityZone></placement></item>"_ctv>(
      String(id), token, String(state));
  return item;
}

static String awsLaunchInventory(const String& items)
{
  String body = {};
  body.snprintf<"<DescribeInstancesResponse><reservationSet><item><instancesSet>{}</instancesSet></item></reservationSet></DescribeInstancesResponse>"_ctv>(items);
  return body;
}

static void testAwsPurchaseWait(TestSuite& suite)
{
  // A throttled poll, then one instance of the batch is reclaimed by EC2.
  // The wait must outlive the throttle, then compensate and settle.
  {
    ScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAwsLaunch(provider, delay);
    provider.script("DescribeInstances", String(awsEmptyInventory));
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, "us-east-1"_ctv, machines, failure);
    scriptAwsLaunchPreamble(provider);

    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    String token = {};
    call.bindPurchase(stack, [&](const auto& attempts, auto receipt) {
      token = attempts.front().requestIdentity;
      String launch = {};
      launch.append("<RunInstancesResponse><instancesSet>"_ctv);
      launch.append(awsLaunchInstance("i-a", token, "pending"));
      launch.append(awsLaunchInstance("i-b", token, "pending"));
      launch.append("</instancesSet></RunInstancesResponse>"_ctv);
      provider.script("RunInstances", launch);
      provider.script("DescribeInstances", awsError("RequestLimitExceeded"), 503);
      String reclaimed = awsLaunchInstance("i-a", token, "pending");
      reclaimed.append(awsLaunchInstance("i-b", token, "terminated"));
      provider.script("DescribeInstances", awsLaunchInventory(reclaimed));
      provider.script("TerminateInstances", "<TerminateInstancesResponse><instancesSet><item><instanceId>i-a</instanceId></item><item><instanceId>i-b</instanceId></item></instancesSet></TerminateInstancesResponse>"_ctv);
      String gone = awsLaunchInstance("i-a", token, "terminated");
      gone.append(awsLaunchInstance("i-b", token, "terminated"));
      provider.script("DescribeInstances", awsLaunchInventory(gone));
      receipt(true);
    }, [] { return true; });

    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.vmImageURI = "ami-123"_ctv;
    config.providerMachineType = "t3.micro"_ctv;
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 2, false, machines, failure);
    for (uint32_t step = 0; step < 100 && stack.hasSuspendedCoroutines(); ++step)
    {
      if (!delay.complete()) break;
    }
    suite.expect(provider.count("DescribeInstances") >= 3,
                 "aws_purchase_wait_retries_throttled_describe");
    suite.expect(stack.hasSuspendedCoroutines() == false && machines.empty() && failure.empty() == false &&
                     provider.count("TerminateInstances") == 1 && call.settled(),
                 "aws_purchase_wait_compensates_and_settles_reclaimed_batch");
    stack.reset();
  }

  // A poll that fails before any request leaves (here: the credential
  // material cannot be parsed) is not a network outage. The wait must stop
  // instead of polling the same local failure until the deadline.
  {
    ScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAwsLaunch(provider, delay);
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::aws;
    runtime.providerScope = "us-east-1"_ctv;
    runtime.providerCredentialMaterial = "not-a-credential"_ctv;
    runtime.aws.bootstrapLaunchTemplateName = "fixture"_ctv;
    runtime.aws.bootstrapLaunchTemplateVersion = "1"_ctv;
    provider.configureRuntimeEnvironment(runtime);
    provider.script("DescribeInstances", String(awsEmptyInventory));
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, "us-east-1"_ctv, machines, failure);
    scriptAwsLaunchPreamble(provider);

    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    call.bindPurchase(stack, [&](const auto& attempts, auto receipt) {
      const String token = attempts.front().requestIdentity;
      String launch = {};
      launch.append("<RunInstancesResponse><instancesSet>"_ctv);
      launch.append(awsLaunchInstance("i-a", token, "pending"));
      launch.append("</instancesSet></RunInstancesResponse>"_ctv);
      provider.script("RunInstances", launch);
      for (uint32_t i = 0; i < 50; ++i) provider.scriptPassThrough("DescribeInstances");
      receipt(true);
    }, [] { return true; });

    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.vmImageURI = "ami-123"_ctv;
    config.providerMachineType = "t3.micro"_ctv;
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, false, machines, failure);
    for (uint32_t step = 0; step < 40 && stack.hasSuspendedCoroutines(); ++step)
    {
      if (!delay.complete()) break;
    }
    suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false &&
                     provider.count("DescribeInstances") <= 3,
                 "aws_purchase_wait_stops_on_local_request_failure");
    stack.reset();
  }

  // A credential refresh that fails on the network (here: IMDS answering
  // 500) can pass. The wait must keep polling instead of compensating.
  {
    ScriptedAws provider = {};
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    ProdigyProviderServices services = {};
    services.http = http.submission();
    services.delay = delay.submission();
    services.operationDeadline = MultiCurlClient::Clock::now() + std::chrono::minutes(30);
    provider.configureProviderServices(services);
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::aws;
    runtime.providerScope = "us-east-1"_ctv;
    runtime.aws.instanceProfileName = "prodigy-controller"_ctv;
    runtime.aws.bootstrapLaunchTemplateName = "fixture"_ctv;
    runtime.aws.bootstrapLaunchTemplateVersion = "1"_ctv;
    provider.configureRuntimeEnvironment(runtime);
    provider.script("DescribeInstances", String(awsEmptyInventory));
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, "us-east-1"_ctv, machines, failure);
    scriptAwsLaunchPreamble(provider);

    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    call.bindPurchase(stack, [&](const auto& attempts, auto receipt) {
      const String token = attempts.front().requestIdentity;
      String launch = {};
      launch.append("<RunInstancesResponse><instancesSet>"_ctv);
      launch.append(awsLaunchInstance("i-a", token, "pending"));
      launch.append("</instancesSet></RunInstancesResponse>"_ctv);
      provider.script("RunInstances", launch);
      for (uint32_t i = 0; i < 50; ++i) provider.scriptPassThrough("DescribeInstances");
      receipt(true);
    }, [] { return true; });

    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.vmImageURI = "ami-123"_ctv;
    config.providerMachineType = "t3.micro"_ctv;
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, false, machines, failure);
    serve(http, delay, [](const MultiCurlClient::Request&) -> ScriptedReply { return {500, "unavailable"_ctv}; }, 3000);
    suite.expect(stack.hasSuspendedCoroutines() && provider.count("DescribeInstances") >= 4 &&
                     provider.count("TerminateInstances") == 0,
                 "aws_purchase_wait_outlives_transient_credential_refresh_failure");
    stack.reset();
  }
}

// ---------------------------------------------------------------- SSH readiness

class SSHScriptedAws : public ScriptedAws {
public:

  uint32_t sshProbes = 0;
  bool sshAccepts = true;

protected:

  ProdigyHostTask<bool> machineAcceptsSSH(CoroutineStack *, const Machine&, const AwsHttpTransport&, uint32_t) override
  {
    sshProbes += 1;
    co_return sshAccepts;
  }
};

static int loopbackListener(uint16_t& port)
{
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in address = {};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t length = sizeof(address);
  if (fd < 0 || ::bind(fd, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)) != 0 ||
      ::listen(fd, 4) != 0 || ::getsockname(fd, reinterpret_cast<struct sockaddr *>(&address), &length) != 0)
  {
    if (fd >= 0) ::close(fd);
    return -1;
  }
  port = ntohs(address.sin_port);
  return fd;
}

static void testSSHReadiness(TestSuite& suite)
{
  // The probe never blocks: begin() and check() return at once and the
  // caller waits between checks on its own asynchronous delay.
  {
    uint16_t port = 0;
    const int listener = loopbackListener(port);
    if (suite.expect(listener >= 0, "ssh_probe_loopback_listener_available"))
    {
      Machine machine = {};
      machine.sshAddress = "127.0.0.1"_ctv;
      machine.sshPort = port;
      ProdigyAsyncSSHProbe probe;
      ProdigyAsyncSSHProbe::State state = probe.begin(machine);
      for (uint32_t check = 0; check < 200 && state == ProdigyAsyncSSHProbe::State::connecting; ++check)
      {
        ::usleep(1000);
        state = probe.check();
      }
      suite.expect(state == ProdigyAsyncSSHProbe::State::accepted, "ssh_probe_accepts_listening_port");
      ::close(listener);

      ProdigyAsyncSSHProbe closedProbe;
      state = closedProbe.begin(machine);
      for (uint32_t check = 0; check < 200 && state == ProdigyAsyncSSHProbe::State::connecting; ++check)
      {
        ::usleep(1000);
        state = closedProbe.check();
      }
      suite.expect(state == ProdigyAsyncSSHProbe::State::refused, "ssh_probe_reports_closed_port");
    }
  }

  // The AWS purchase wait reaches readiness through the asynchronous probe
  // hook instead of a blocking connect on the Brain thread.
  {
    SSHScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAwsLaunch(provider, delay);
    provider.script("DescribeInstances", String(awsEmptyInventory));
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, "us-east-1"_ctv, machines, failure);
    scriptAwsLaunchPreamble(provider);

    BrainLikeProgressSink sink = {};
    BrainIaaSProvisioningCall call{0x1234, 7, 0, &sink};
    call.bindPurchase(stack, [&](const auto& attempts, auto receipt) {
      const String token = attempts.front().requestIdentity;
      String launch = {};
      launch.append("<RunInstancesResponse><instancesSet>"_ctv);
      launch.append(awsLaunchInstance("i-a", token, "pending"));
      launch.append("</instancesSet></RunInstancesResponse>"_ctv);
      provider.script("RunInstances", launch);
      String running = awsLaunchInstance("i-a", token, "running");
      String addressed = {};
      addressed.assign(running.substr(0, running.size() - 7, Copy::yes));
      addressed.append("<privateIpAddress>10.0.0.5</privateIpAddress><ipAddress>192.0.2.10</ipAddress></item>"_ctv);
      provider.script("DescribeInstances", awsLaunchInventory(addressed));
      receipt(true);
    }, [] { return true; });

    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.vmImageURI = "ami-123"_ctv;
    config.providerMachineType = "t3.micro"_ctv;
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, false, machines, failure);
    for (uint32_t step = 0; step < 100 && stack.hasSuspendedCoroutines(); ++step)
    {
      if (!delay.complete()) break;
    }
    suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() && machines.size() == 1 &&
                     provider.sshProbes == 1 && sink.provisioned.size() == 1 && call.settled(),
                 "aws_purchase_wait_probes_ssh_through_async_hook");
    for (Machine *machine : machines) delete machine;
    stack.reset();
  }
}

// ---------------------------------------------------------------- Rollback of reported machines

class SSHVultr : public VultrBrainIaaS {
protected:

  ProdigyHostTask<bool> machineAcceptsSSH(CoroutineStack *, const Machine&, uint32_t) override
  {
    co_return true;
  }
};


static void testRollbackKeepsReportedMachines(TestSuite& suite)
{
  // AWS: i-a is reported provisioned, then EC2 reclaims i-b. Compensation
  // keeps i-a only if the caller adopted it, and settles once the rest is
  // proven terminated.
  for (bool adopts : {true, false})
  {
    SSHScriptedAws provider = {};
    ScriptedDelay delay = {};
    configureAwsLaunch(provider, delay);
    provider.script("DescribeInstances", String(awsEmptyInventory));
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, "us-east-1"_ctv, machines, failure);
    scriptAwsLaunchPreamble(provider);

    BrainLikeProgressSink sink = {};
    sink.incremental = adopts;
    BrainIaaSProvisioningCall call{0x1234, 7, 0, &sink};
    call.bindPurchase(stack, [&](const auto& attempts, auto receipt) {
      const String token = attempts.front().requestIdentity;
      String launch = {};
      launch.append("<RunInstancesResponse><instancesSet>"_ctv);
      launch.append(awsLaunchInstance("i-a", token, "pending"));
      launch.append(awsLaunchInstance("i-b", token, "pending"));
      launch.append("</instancesSet></RunInstancesResponse>"_ctv);
      provider.script("RunInstances", launch);
      String running = awsLaunchInstance("i-a", token, "running");
      String addressed = {};
      addressed.assign(running.substr(0, running.size() - 7, Copy::yes));
      addressed.append("<privateIpAddress>10.0.0.5</privateIpAddress><ipAddress>192.0.2.10</ipAddress></item>"_ctv);
      String first = addressed;
      first.append(awsLaunchInstance("i-b", token, "pending"));
      provider.script("DescribeInstances", awsLaunchInventory(first));
      String second = addressed;
      second.append(awsLaunchInstance("i-b", token, "terminated"));
      provider.script("DescribeInstances", awsLaunchInventory(second));
      provider.script("TerminateInstances", "<TerminateInstancesResponse><instancesSet><item><instanceId>i-b</instanceId></item></instancesSet></TerminateInstancesResponse>"_ctv);
      String gone = awsLaunchInstance("i-b", token, "terminated");
      if (!adopts) gone.append(awsLaunchInstance("i-a", token, "terminated"));
      provider.script("DescribeInstances", awsLaunchInventory(gone));
      receipt(true);
    }, [] { return true; });

    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.vmImageURI = "ami-123"_ctv;
    config.providerMachineType = "t3.micro"_ctv;
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 2, false, machines, failure);
    for (uint32_t step = 0; step < 100 && stack.hasSuspendedCoroutines(); ++step)
    {
      if (!delay.complete()) break;
    }
    bool terminatedReported = false;
    for (const String& body : provider.bodies)
      if (stringContains(body, "Action=TerminateInstances") && stringContains(body, "=i-a")) terminatedReported = true;
    suite.expect(sink.provisioned.size() == 1 && sink.provisioned[0] == "i-a"_ctv &&
                     sink.journaled.size() == (adopts ? 1u : 0u) &&
                     provider.count("TerminateInstances") == 1 && terminatedReported == !adopts,
                 adopts ? "aws_rollback_keeps_machine_the_caller_adopted"
                        : "aws_rollback_terminates_machine_reported_but_not_adopted");
    suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false && call.settled(),
                 adopts ? "aws_rollback_with_adopted_machine_settles_once_rest_terminated"
                        : "aws_rollback_without_adoption_settles_once_all_terminated");
    for (Machine *machine : machines) delete machine;
    stack.reset();
  }

  // Vultr: bm-1 is reported provisioned, then bm-2 fails readiness. The
  // rollback keeps bm-1 only if the caller adopted it.
  for (bool adopts : {true, false})
  {
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    SSHVultr provider = {};
    configureVultr(provider, http, &delay);
    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::bareMetal;
    config.slug = "metal"_ctv;
    config.providerMachineType = "vbm-4c-32gb"_ctv;
    config.vmImageURI = "os:387"_ctv;
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    BrainLikeProgressSink sink = {};
    sink.incremental = adopts;
    call.progress.configureSink(&sink);
    uint32_t creates = 0;
    Vector<String> deleted = {};
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 2, false, machines, failure);
    serve(http, delay, [&](const MultiCurlClient::Request& request) -> ScriptedReply {
      if (request.method == MultiCurlClient::Method::post && stringContains(request.url, "/bare-metals"))
      {
        creates += 1;
        String body = {};
        body.snprintf<"{\"bare_metal\":{\"id\":\"bm-{itoa}\"}}"_ctv>(creates);
        return {202, body};
      }
      if (request.method == MultiCurlClient::Method::delete_)
      {
        deleted.push_back(request.url);
        return {204, {}};
      }
      for (const String& url : deleted)
        if (request.url.equals(url)) return {404, {}};
      if (stringContains(request.url, "/vpcs?")) return {200, String(vultrScopedVPCPage)};
      if (stringContains(request.url, "/bare-metals?"))
        return {200, R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":"","prev":""}}})json"_ctv};
      if (stringContains(request.url, "/instances?"))
        return {200, R"json({"instances":[],"meta":{"total":0,"links":{"next":"","prev":""}}})json"_ctv};
      if (stringContains(request.url, "/bare-metals/bm-1"))
        return {200, R"json({"bare_metal":{"id":"bm-1","status":"active","region":"ewr","plan":"vbm-4c-32gb","main_ip":"192.0.2.11","internal_ip":"10.214.32.5","default_gateway":"10.214.32.1","tags":["prodigy","prodigy-cluster-0x1234"]}})json"_ctv};
      if (stringContains(request.url, "/bare-metals/bm-2")) return {200, "not json"_ctv};
      std::fprintf(stderr, "unscripted vultr request %s\n", String(request.url).c_str());
      return {404, {}};
    });
    bool deletedReported = false, deletedFailed = false;
    for (const String& url : deleted)
    {
      if (stringContains(url, "/bm-1")) deletedReported = true;
      if (stringContains(url, "/bm-2")) deletedFailed = true;
    }
    suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false &&
                     sink.provisioned.size() == 1 && sink.provisioned[0] == "bm-1"_ctv,
                 "vultr_rollback_fixture_reports_first_machine");
    suite.expect(deletedReported == !adopts && deletedFailed && sink.journaled.size() == (adopts ? 1u : 0u),
                 adopts ? "vultr_rollback_keeps_machine_the_caller_adopted"
                        : "vultr_rollback_deletes_machine_reported_but_not_adopted");
    call.progress.configureSink(nullptr);
    stack.reset();
  }

  // Azure: the first VM is reported ready, then the second fails. The
  // rollback keeps the first only if the caller adopted it.
  for (bool adopts : {true, false})
  {
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    AzureBrainIaaS provider = {};
    configureAzure(provider, &http, &delay);
    BrainLikeProgressSink sink = {};
    sink.incremental = adopts;
    BrainIaaSProvisioningCall call{0x1234, 7, 0, &sink};
    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.providerMachineType = "Standard_D2s_v5"_ctv;
    config.vmImageURI = "Canonical:ubuntu:24_04-lts:latest"_ctv;
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    Vector<String> vmNames = {};
    Vector<String> deleted = {};
    auto vmNameOf = [](const String& url) -> String {
      const char *marker = "/virtualMachines/";
      String text = url;
      const char *start = std::strstr(text.c_str(), marker);
      if (start == nullptr) return {};
      start += std::strlen(marker);
      const char *end = std::strchr(start, '?');
      String name = {};
      name.assign(std::string_view(start, end ? size_t(end - start) : std::strlen(start)));
      return name;
    };
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 2, false, machines, failure);
    serve(http, delay, [&](const MultiCurlClient::Request& request) -> ScriptedReply {
      if (stringContains(request.url, "/virtualNetworks/") || stringContains(request.url, "/networkSecurityGroups/"))
        return {200, String(azureSharedNetwork)};
      if (stringContains(request.url, "/skus"))
        return {200, R"json({"value":[{"resourceType":"virtualMachines","name":"Standard_D2s_v5","capabilities":[{"name":"vCPUs","value":"2"},{"name":"MemoryGB","value":"8"}]}]})json"_ctv};
      if (stringContains(request.url, "/networkInterfaces/"))
        return {200, R"json({"properties":{"ipConfigurations":[{"properties":{"privateIPAddress":"10.250.0.4"}}]}})json"_ctv};
      if (stringContains(request.url, "/virtualMachines/"))
      {
        const String name = vmNameOf(request.url);
        if (request.method == MultiCurlClient::Method::put)
        {
          vmNames.push_back(name);
          return {201, "{}"_ctv};
        }
        if (request.method == MultiCurlClient::Method::delete_)
        {
          deleted.push_back(name);
          return {202, {}};
        }
        if (std::find(deleted.begin(), deleted.end(), name) != deleted.end()) return {404, {}};
        const bool first = vmNames.size() > 0 && name == vmNames[0];
        String vm = {};
        vm.snprintf<"{\"id\":\"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/{}\",\"name\":\"{}\",\"location\":\"eastus\",\"properties\":{\"provisioningState\":\"{}\",\"hardwareProfile\":{\"vmSize\":\"Standard_D2s_v5\"},\"networkProfile\":{\"networkInterfaces\":[{\"id\":\"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/{}-nic\"}]}}}"_ctv>(
            name, name, first ? String("Succeeded"_ctv) : String("Failed"_ctv), name);
        return {200, vm};
      }
      std::fprintf(stderr, "unscripted azure request %s\n", String(request.url).c_str());
      return {404, {}};
    });
    bool deletedReported = false, deletedFailed = false;
    for (const String& name : deleted)
    {
      if (vmNames.size() > 0 && name == vmNames[0]) deletedReported = true;
      if (vmNames.size() > 1 && name == vmNames[1]) deletedFailed = true;
    }
    suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false && vmNames.size() == 2 &&
                     sink.provisioned.size() == 1,
                 "azure_rollback_fixture_reports_first_machine");
    suite.expect(deletedReported == !adopts && deletedFailed && sink.journaled.size() == (adopts ? 1u : 0u),
                 adopts ? "azure_rollback_keeps_machine_the_caller_adopted"
                        : "azure_rollback_deletes_machine_reported_but_not_adopted");
    for (Machine *machine : machines) delete machine;
    stack.reset();
  }
}

// A failed seed create leaves no record of its VM, so a rollback that cannot
// confirm the VM is gone must name it and say why.
// The network and its security group belong to every cluster and operator of
// the resource group: they are created once and never written again.
static void testAzureSharedNetworkIsOnlyCreated(TestSuite& suite)
{
  enum class Network { missing, present, foreignShape, bare, unreadable };
  for (Network network : {Network::missing, Network::present, Network::foreignShape, Network::bare, Network::unreadable})
  {
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    AzureBrainIaaS provider = {};
    configureAzure(provider, &http, &delay);
    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.providerMachineType = "Standard_D2s_v5"_ctv;
    config.vmImageURI = "Canonical:ubuntu:24_04-lts:latest"_ctv;
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    uint32_t networkWrites = 0, groupWrites = 0;
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, true, machines, failure);
    serve(http, delay, [&](const MultiCurlClient::Request& request) -> ScriptedReply {
      const bool vnet = stringContains(request.url, "/virtualNetworks/prodigy-vnet?");
      if (vnet || stringContains(request.url, "/networkSecurityGroups/prodigy-nsg?"))
      {
        uint32_t& writes = vnet ? networkWrites : groupWrites;
        if (request.method == MultiCurlClient::Method::put) ++writes;
        else if (network == Network::missing && !writes)
          return {404, R"json({"error":{"code":"ResourceNotFound","message":"missing"}})json"_ctv};
        else if (network == Network::unreadable)
          return {403, R"json({"error":{"code":"AuthorizationFailed","message":"denied"}})json"_ctv};
        else if (network == Network::foreignShape && vnet)
          return {200, R"json({"properties":{"provisioningState":"Succeeded","subnets":[{"name":"operator-subnet"}]}})json"_ctv};
        else if (network == Network::bare && vnet)
          return {200, R"json({"properties":{"provisioningState":"Succeeded"}})json"_ctv};
        return {200, String(azureSharedNetwork)};
      }
      if (stringContains(request.url, "/skus"))
        return {200, R"json({"value":[{"resourceType":"virtualMachines","name":"Standard_D2s_v5","capabilities":[{"name":"vCPUs","value":"2"},{"name":"MemoryGB","value":"8"}]}]})json"_ctv};
      return {403, R"json({"error":{"code":"AuthorizationFailed","message":"stop here"}})json"_ctv};
    });
    const uint32_t expected = network == Network::missing ? 1 : 0;
    suite.expect(!stack.hasSuspendedCoroutines() && networkWrites == expected && groupWrites == expected,
                 "azure_shared_network_is_created_only_when_it_is_missing");
    suite.expect(network == Network::foreignShape || network == Network::bare ? stringContains(failure, "has no subnet 'prodigy-subnet'") :
                     network == Network::unreadable ? stringContains(failure, "denied") : stringContains(failure, "stop here"),
                 "azure_shared_network_problem_is_named");
  }
}

static void testAzureRollbackReportsSurvivingVM(TestSuite& suite)
{
  struct Case {
    const char *name;
    long createStatus;
    long firstDelete;
    long laterDelete;
    bool lingers;
    uint32_t deletes;
    const char *reason; // nullptr: nothing is left to report
  };
  for (const Case& scenario : {
           Case {"azure_rollback_names_a_vm_whose_delete_was_refused", 201, 401, 401, false, 1, "delete answer [http=401]"},
           Case {"azure_rollback_names_a_vm_that_outlives_its_accepted_delete", 201, 202, 202, true, 1, "timed out"},
           Case {"azure_rollback_repeats_a_busy_delete_until_the_vm_is_gone", 201, 409, 202, false, 2, nullptr},
           Case {"azure_rollback_deletes_a_vm_whose_create_had_no_clear_answer", 503, 202, 202, false, 1, nullptr},
           Case {"azure_rollback_deletes_a_vm_whose_create_had_no_answer", 0, 202, 202, false, 1, nullptr},
           Case {"azure_create_leaves_an_existing_vm_of_its_name_alone", 412, 202, 202, false, 0, nullptr},
           Case {"azure_rollback_reports_no_vm_after_a_refused_create", 403, 403, 403, false, 0, nullptr}})
  {
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    AzureBrainIaaS provider = {};
    configureAzure(provider, &http, &delay);
    if (scenario.lingers)
    {
      ProdigyProviderServices services = {};
      services.http = http.submission();
      services.delay = delay.submission();
      services.operationDeadline = MultiCurlClient::Clock::now() + std::chrono::milliseconds(1500);
      provider.configureProviderServices(services);
    }
    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.providerMachineType = "Standard_D2s_v5"_ctv;
    config.vmImageURI = "Canonical:ubuntu:24_04-lts:latest"_ctv;
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    String vmURL = {};
    bool standardAddress = false;
    bool deleting = false;
    uint32_t deletes = 0;
    uint32_t creates = 0;
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, true, machines, failure);
    serve(http, delay, [&](const MultiCurlClient::Request& request) -> ScriptedReply {
      if (stringContains(request.url, "/virtualNetworks/") || stringContains(request.url, "/networkSecurityGroups/"))
        return {200, String(azureSharedNetwork)};
      if (stringContains(request.url, "/skus"))
        return {200, R"json({"value":[{"resourceType":"virtualMachines","name":"Standard_D2s_v5","capabilities":[{"name":"vCPUs","value":"2"},{"name":"MemoryGB","value":"8"}]}]})json"_ctv};
      if (request.method == MultiCurlClient::Method::put)
      {
        vmURL.assign(request.url);
        creates += 1;
        const bool onlyCreates = std::any_of(request.headers.begin(), request.headers.end(), [](const auto& header) {
          return header.name == "If-None-Match"_ctv && header.value == "*"_ctv;
        });
        simdjson::dom::parser parser;
        simdjson::dom::element body;
        std::string_view sku = {};
        String text = request.body;
        standardAddress = !parser.parse(text.c_str(), text.size()).get(body) &&
                          !body.at_pointer("/properties/networkProfile/networkInterfaceConfigurations/0/properties/ipConfigurations/0/properties/publicIPAddressConfiguration/sku/name").get(sku) &&
                          sku == "Standard";
        // The name is taken: only the precondition keeps that VM as it is.
        if (scenario.createStatus == 412 && !onlyCreates) return {200, "{}"_ctv};
        return {scenario.createStatus, "{\"error\":{\"message\":\"create answer\"}}"_ctv};
      }
      if (request.method == MultiCurlClient::Method::delete_)
      {
        deletes += 1;
        const long status = deletes == 1 ? scenario.firstDelete : scenario.laterDelete;
        deleting = status == 202;
        return {status, "{\"error\":{\"message\":\"delete answer\"}}"_ctv};
      }
      if (deleting && !scenario.lingers) return {404, {}};
      return {200, "{\"properties\":{\"provisioningState\":\"Failed\"}}"_ctv};
    });
    String vmID = {};
    const char *resource = std::strstr(vmURL.c_str(), "/subscriptions/");
    const char *query = std::strchr(vmURL.c_str(), '?');
    if (resource && query) vmID.assign(std::string_view(resource, size_t(query - resource)));
    suite.expect(standardAddress, "azure_seed_vm_requests_a_standard_public_address");
    suite.expect(!stack.hasSuspendedCoroutines() && machines.empty() && creates == 1 && deletes == scenario.deletes && vmID.size() > 0 &&
                     (scenario.reason ? stringContains(failure, "azure VM may still exist: ") && stringContains(failure, vmID.c_str()) &&
                                            stringContains(failure, scenario.reason)
                                      : failure.empty() == false && stringContains(failure, "may still exist") == false),
                 scenario.name);
    stack.reset();
  }
}

// ---------------------------------------------------------------- Vultr create rejection

static void testVultrCreateRejection(TestSuite& suite)
{
  for (bool bound : {true, false})
  {
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    SSHVultr provider = {};
    configureVultr(provider, http, &delay);
    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    CoroutineStack stack = {};
    if (bound)
    {
      call.bindPurchase(stack, [](const auto&, auto receipt) { receipt(true); }, [] { return true; });
    }
    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::bareMetal;
    config.slug = "metal"_ctv;
    config.providerMachineType = "vbm-4c-32gb"_ctv;
    config.vmImageURI = "os:387"_ctv;
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    uint32_t creates = 0;
    uint32_t listsAfterCreate = 0;
    bool bm1Deleted = false;
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 2, false, machines, failure);
    serve(http, delay, [&](const MultiCurlClient::Request& request) -> ScriptedReply {
      if (request.method == MultiCurlClient::Method::post && stringContains(request.url, "/bare-metals"))
      {
        creates += 1;
        if (creates == 1) return {202, R"json({"bare_metal":{"id":"bm-1"}})json"_ctv};
        return {400, R"json({"error":"Plan is not available in the selected region","status":400})json"_ctv};
      }
      if (request.method == MultiCurlClient::Method::delete_ && stringContains(request.url, "/bare-metals/bm-1"))
      {
        bm1Deleted = true;
        return {204, {}};
      }
      if (stringContains(request.url, "/vpcs?")) return {200, String(vultrScopedVPCPage)};
      if (stringContains(request.url, "?per_page="))
      {
        if (creates > 0) listsAfterCreate += 1;
        if (stringContains(request.url, "/bare-metals?"))
          return {200, R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":"","prev":""}}})json"_ctv};
        return {200, R"json({"instances":[],"meta":{"total":0,"links":{"next":"","prev":""}}})json"_ctv};
      }
      if (stringContains(request.url, "/bare-metals/bm-1"))
      {
        if (bm1Deleted) return {404, R"json({"error":"not found","status":404})json"_ctv};
        return {200, R"json({"bare_metal":{"id":"bm-1","status":"pending","region":"ewr","plan":"vbm-4c-32gb","tags":["prodigy","prodigy-cluster-0x1234"]}})json"_ctv};
      }
      std::fprintf(stderr, "unscripted vultr request %s\n", String(request.url).c_str());
      return {404, {}};
    });
    suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false && machines.empty() &&
                     bm1Deleted,
                 bound ? "vultr_bound_rejection_deletes_successful_creates"
                       : "vultr_unbound_rejection_deletes_successful_creates");
    if (bound)
      suite.expect(call.settled(), "vultr_bound_rejection_settles_after_proven_rollback");
    else
      suite.expect(listsAfterCreate == 0, "vultr_rejection_skips_label_recovery");
    stack.reset();
  }
}

// ---------------------------------------------------------------- Vultr bare metal install

// SSH answers as the scripted server does.
class ScriptedBootVultr : public VultrBrainIaaS {
public:

  std::function<bool()> accepts;

protected:

  ProdigyHostTask<bool> machineAcceptsSSH(CoroutineStack *, const Machine&, uint32_t) override
  {
    co_return accepts();
  }
};

static void testVultrBareMetalInstall(TestSuite& suite)
{
  enum class Cut { slow, createSkipsVPC, attachRefused, attachAnswerLost, stuckRestart, lockedDelete };
  for (const Cut cut : {Cut::slow, Cut::createSkipsVPC, Cut::attachRefused, Cut::attachAnswerLost, Cut::stuckRestart, Cut::lockedDelete})
  {
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    ScriptedBootVultr provider = {};
    configureVultr(provider, http, &delay);
    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::bareMetal;
    config.slug = "metal"_ctv;
    config.providerMachineType = "vbm-6c-32gb"_ctv;
    config.vmImageURI = "os:2760"_ctv;
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    String create = {};
    uint32_t details = 0, attaches = 0, reboots = 0, deletes = 0, earlyVPCReads = 0;
    bool active = false, attached = false, gone = false, restarted = false;
    uint32_t downPolls = 0;
    int32_t lostPacketAfter = -1;
    provider.accepts = [&] {
      // One unanswered probe before the restart begins proves nothing.
      if (lostPacketAfter >= 0 && lostPacketAfter-- == 0) return false;
      if (lostPacketAfter >= 0 || downPolls == 0) return active;
      downPolls -= 1;
      restarted = true;
      return false;
    };
    provider.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, false, machines, failure);
    serve(http, delay, [&](const MultiCurlClient::Request& request) -> ScriptedReply {
      const bool posts = request.method == MultiCurlClient::Method::post;
      if (posts && request.url.equals("https://api.vultr.com/v2/bare-metals"_ctv))
      {
        create = request.body;
        attached = cut == Cut::slow;
        return {202, R"json({"bare_metal":{"id":"bm-1","status":"pending"}})json"_ctv};
      }
      if (posts && stringContains(request.url, "/bare-metals/bm-1/vpcs/attach"))
      {
        attaches += 1;
        if (cut == Cut::attachRefused || cut == Cut::lockedDelete) return {400, R"json({"error":"no"})json"_ctv};
        // The request can take effect although its answer never arrives.
        if (cut == Cut::attachAnswerLost)
        {
          attached = true;
          return {502, {}};
        }
        // A server that is still busy refuses for a while.
        if (attaches == 1) return {429, {}};
        if (attaches == 2) return {409, {}};
        attached = true;
        return {204, {}};
      }
      if (posts && request.url.equals("https://api.vultr.com/v2/bare-metals/reboot"_ctv))
      {
        reboots += 1;
        // The first accepted restart does nothing in one case.
        if (cut != Cut::stuckRestart || reboots > 1) downPolls = 40, lostPacketAfter = 5;
        return {204, {}};
      }
      if (request.method == MultiCurlClient::Method::delete_)
      {
        deletes += 1;
        if (cut == Cut::lockedDelete && deletes < 4) return {400, R"json({"error":"server is locked"})json"_ctv};
        gone = true;
        return {204, {}};
      }
      if (stringContains(request.url, "/vpcs?")) return {200, String(vultrScopedVPCPage)};
      if (stringContains(request.url, "/bare-metals?"))
        return {200, R"json({"bare_metals":[],"meta":{"total":0,"links":{"next":"","prev":""}}})json"_ctv};
      if (stringContains(request.url, "/bare-metals/bm-1/vpcs"))
      {
        earlyVPCReads += active == false;
        if (attached) return {200, R"json({"vpcs":[{"id":"scoped","ip_address":"10.214.32.5","mac_address":"5a:00:00:00:00:01"}],"meta":{"total":1,"links":{"next":""}}})json"_ctv};
        return {200, R"json({"vpcs":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv};
      }
      if (stringContains(request.url, "/bare-metals/bm-1"))
      {
        if (gone) return {404, {}};
        // 25 minutes of polls before the installed server is active.
        active = ++details > 300;
        if (active == false) return {200, R"json({"bare_metal":{"id":"bm-1","status":"pending","region":"ewr","plan":"vbm-6c-32gb"}})json"_ctv};
        return {200, R"json({"bare_metal":{"id":"bm-1","status":"active","region":"ewr","plan":"vbm-6c-32gb","cpu_count":6,"ram":"32768 MB","main_ip":"192.0.2.11","gateway_v4":"192.0.2.1"}})json"_ctv};
      }
      std::fprintf(stderr, "unscripted vultr request %s\n", String(request.url).c_str());
      return {404, {}};
    }, 5000);
    if (cut == Cut::slow)
      suite.expect(stringContains(create, "\"mdisk_mode\":\"none\"") && stringContains(create, "\"enable_vpc\":true,\"attach_vpc\":[\"scoped\"]"),
                   "vultr_bare_metal_create_asks_for_separate_disks_and_its_private_network");
    if (cut == Cut::attachRefused || cut == Cut::lockedDelete)
    {
      suite.expect(!stack.hasSuspendedCoroutines() && machines.empty() && stringContains(failure, "vpc attach failed id=bm-1") &&
                       attaches == vultrBareMetalVPCAttachMaxRefusals && reboots == 0,
                   "vultr_bare_metal_attach_refusals_are_bounded");
      suite.expect(gone && deletes == (cut == Cut::lockedDelete ? 4u : 1u) && !stringContains(failure, "may still exist"),
                   "vultr_bare_metal_rollback_repeats_a_refused_delete");
    }
    else
    {
      suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() && machines.size() == 1 && call.settled() && deletes == 0 &&
                       restarted == (cut != Cut::slow) && downPolls == 0,
                   "vultr_bare_metal_install_is_waited_for");
      suite.expect(earlyVPCReads == 0, "vultr_bare_metal_install_asks_for_the_private_address_once_active");
      suite.expect(attaches == (cut == Cut::slow ? 0u : cut == Cut::attachAnswerLost ? 1u : 3u) && reboots == (cut == Cut::slow ? 0u : cut == Cut::stuckRestart ? 2u : 1u),
                   "vultr_bare_metal_restarts_only_for_a_network_attached_after_its_install");
      for (Machine *machine : machines)
        suite.expect(machine->bareMetal && machine->privateAddress == "10.214.32.5"_ctv && machine->sshAddress == "192.0.2.11"_ctv &&
                         machine->totalLogicalCores == 6 && machine->totalMemoryMB == 32768,
                     "vultr_bare_metal_machine_reports_its_kind_network_and_size");
    }
    for (Machine *machine : machines) delete machine;
    stack.reset();
  }
}

// Vultr can refuse to delete a bare metal server for a while, and a deleted
// one stays listed for minutes.
static void testVultrBareMetalDeletion(TestSuite& suite)
{
  enum class Cut { sweep, sweepFindsLater, roster, rosterRefused, single };
  for (const Cut cut : {Cut::sweep, Cut::sweepFindsLater, Cut::roster, Cut::rosterRefused, Cut::single})
  {
    const bool sweep = cut == Cut::sweep || cut == Cut::sweepFindsLater;
    ScriptedHttp http = {};
    ScriptedDelay delay = {};
    VultrBrainIaaS provider = {};
    configureVultr(provider, http, &delay);
    struct Server { const char *id; uint32_t refusals, deletes, pollsLeft; };
    Vector<Server> servers = {};
    servers.push_back({"bm-1", cut == Cut::sweep || cut == Cut::rosterRefused || cut == Cut::single ? 3u : 0u, 0, 100});
    if (cut != Cut::single) servers.push_back({"bm-2", 0, 0, 100});
    uint32_t earlyPolls = 0, vpcDeletes = 0, lists = 0, reads = 0;
    const auto everyDeletionAsked = [&] {
      return std::all_of(servers.begin(), servers.end(), [](const Server& server) { return server.deletes > 0; });
    };
    CoroutineStack stack = {};
    String failure = {};
    uint32_t destroyed = 0;
    Vector<String> cloudIDs = {};
    for (const Server& server : servers) cloudIDs.push_back(String(server.id));
    if (cut == Cut::single) provider.destroyMachine(&stack, cloudIDs[0], failure);
    else if (sweep) provider.destroyClusterMachines(&stack, "0x1234"_ctv, destroyed, failure);
    else provider.destroyMachines(&stack, cloudIDs, failure);
    serve(http, delay, [&](const MultiCurlClient::Request& request) -> ScriptedReply {
      const bool deletes = request.method == MultiCurlClient::Method::delete_;
      if (stringContains(request.url, "/instances?")) return {200, R"json({"instances":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv};
      if (stringContains(request.url, "/blocks?")) return {200, R"json({"blocks":[],"meta":{"total":0,"links":{"next":""}}})json"_ctv};
      if (stringContains(request.url, "/vpcs?")) return {200, String(vultrScopedVPCPage)};
      if (deletes && stringContains(request.url, "/vpcs/"))
      {
        vpcDeletes += 1;
        return {204, {}};
      }
      if (stringContains(request.url, "/bare-metals?"))
      {
        String page = {};
        page.append(R"json({"bare_metals":[)json"_ctv);
        bool first = true;
        lists += 1;
        for (Server& server : servers)
        {
          if (server.pollsLeft == 0) continue;
          // A purchase in flight when the sweep began.
          if (cut == Cut::sweepFindsLater && lists < 3 && &server == &servers[1]) continue;
          if (server.deletes > server.refusals) server.pollsLeft -= 1;
          if (!first) page.append(',');
          first = false;
          page.snprintf_add<R"json({"id":"{}","status":"active","tags":["prodigy","prodigy-cluster-0x1234"]})json"_ctv>(String(server.id));
        }
        page.append(R"json(],"meta":{"total":2,"links":{"next":""}}})json"_ctv);
        return {200, std::move(page)};
      }
      for (Server& server : servers)
      {
        if (!stringContains(request.url, server.id)) continue;
        if (stringContains(request.url, "/instances/") || server.pollsLeft == 0) return {404, {}};
        if (deletes) return {++server.deletes > server.refusals ? 204 : 400, {}};
        if (server.deletes > server.refusals)
        {
          earlyPolls += everyDeletionAsked() == false;
          server.pollsLeft -= 1;
          // Some answers are lost in the minutes that this takes.
          if (++reads % 7 == 0) return {reads % 2 ? 503 : 0, {}};
        }
        String detail = {};
        detail.snprintf<R"json({"bare_metal":{"id":"{}","status":"active"}})json"_ctv>(String(server.id));
        return {200, std::move(detail)};
      }
      std::fprintf(stderr, "unscripted vultr request %s\n", String(request.url).c_str());
      return {404, {}};
    }, 5000);
    if (cut == Cut::single)
    {
      // The Brain repeats this call itself, and one deletion must not hold up
      // the others that wait behind it.
      suite.expect(!stack.hasSuspendedCoroutines() && failure == "vultr machine deletion failed"_ctv && servers[0].deletes == 1,
                   "vultr_single_bare_metal_delete_reports_a_refusal_at_once");
      stack.reset();
      continue;
    }
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() && servers[0].pollsLeft == 0 && servers[1].pollsLeft == 0,
                 sweep ? "vultr_sweep_waits_for_bare_metal_servers_to_disappear" : "vultr_roster_waits_for_bare_metal_servers_to_disappear");
    if (sweep)
      suite.expect(servers[0].deletes == (cut == Cut::sweep ? 4u : 1u) && servers[1].deletes == 1 && destroyed == 2 && vpcDeletes == 1,
                   cut == Cut::sweep ? "vultr_sweep_repeats_only_a_refused_bare_metal_delete" : "vultr_sweep_deletes_a_bare_metal_server_that_appears_later");
    else if (cut == Cut::rosterRefused)
      suite.expect(servers[0].deletes == 4 && servers[1].deletes == 1, "vultr_roster_repeats_a_refused_bare_metal_delete");
    else
      suite.expect(servers[0].deletes == 1 && servers[1].deletes == 1 && earlyPolls == 0, "vultr_roster_asks_for_every_bare_metal_deletion_once_before_it_waits");
    stack.reset();
  }
}

// ---------------------------------------------------------------- Azure token refresh

class AzureWaitProbe : public AzureBrainIaaS {
public:

  bool waitForOne(CoroutineStack *coro, BrainIaaSMachineProvisioningProgressReporter& progress, String& failure)
  {
    pending.clear();
    PendingMachineProvisioning& machine = pending.emplace_back();
    machine.vmName = "vm-a"_ctv;
    machine.providerMachineType = "Standard_D2s_v5"_ctv;
    waitForOneTask(coro, progress, failure);
    return true;
  }

private:

  Vector<PendingMachineProvisioning> pending = {};
  Vector<Machine *> ready = {};

  void waitForOneTask(CoroutineStack *coro, BrainIaaSMachineProvisioningProgressReporter& progress, String& failure)
  {
    (void)co_await waitForMachines(coro, progress, "schema"_ctv, MachineLifetime::ondemand, pending, ready, failure);
  }
};

static String authorizationOf(const MultiCurlClient::Request& request)
{
  for (const auto& header : request.headers)
    if (header.name == "Authorization"_ctv) return header.value;
  return {};
}

// ARM answers a VM list with the resource group in upper case and a VM read
// in its own case. Both must name one machine: the Brain would otherwise keep
// a second copy of it, and ignore the eviction of the first.
static void testAzureMachineIdentityIgnoresIDCase(TestSuite& suite)
{
  const String expected = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-Spot"_ctv;
  auto page = [](const char *resourceGroup, const char *state) -> String {
    String body = {};
    body.snprintf<"{\"value\":[{\"id\":\"/subscriptions/sub/resourceGroups/{}/providers/Microsoft.Compute/virtualMachines/vm-Spot\",\"name\":\"vm-Spot\",\"location\":\"eastus\",\"tags\":{\"app\":\"prodigy\"},\"properties\":{\"priority\":\"Spot\",\"provisioningState\":\"{}\"}}]}"_ctv>(
        String(resourceGroup), String(state));
    return body;
  };

  ScriptedAzure provider = {};
  configureAzure(provider);
  uint128_t identities[2] = {};
  bool named = true;
  const char *resourceGroups[2] = {"rg", "RG"};
  for (uint32_t index = 0; index < 2; ++index)
  {
    provider.script(page(resourceGroups[index], "Succeeded"));
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, {}, machines, failure);
    named = named && failure.empty() && machines.size() == 1;
    for (Machine *machine : machines)
    {
      identities[index] = machine->uuid;
      named = named && machine->cloudID == expected;
      delete machine;
    }
  }
  suite.expect(named, "azure_inventory_names_a_vm_in_the_configured_scope");
  suite.expect(identities[0] != 0 && identities[0] == identities[1], "azure_inventory_identity_ignores_resource_group_case");

  provider.script(page("RG", "Deleting"));
  CoroutineStack stack = {};
  Vector<String> evicted = {};
  provider.checkForSpotTerminations(&stack, evicted);
  suite.expect(evicted.size() == 1 && evicted[0] == expected, "azure_spot_eviction_names_the_known_machine");
}

static void testAzureTokenRefresh(TestSuite& suite)
{
  ScriptedHttp http = {};
  ScriptedDelay delay = {};
  AzureWaitProbe provider = {};
  configureAzure(provider, &http, &delay,
                 R"json({"tenantId":"tenant","clientId":"client","clientSecret":"secret"})json"_ctv);
  uint32_t tokens = 0;
  Vector<String> pollTokens = {};
  auto respond = [&](const MultiCurlClient::Request& request) -> ScriptedReply {
    if (stringContains(request.url, "login.microsoftonline.com"))
    {
      tokens += 1;
      String body = {};
      body.snprintf<"{\"access_token\":\"tok-{itoa}\",\"expires_in\":1}"_ctv>(tokens);
      return {200, body};
    }
    if (stringContains(request.url, "/virtualMachines/vm-a"))
    {
      pollTokens.push_back(authorizationOf(request));
      return {401, R"json({"error":{"code":"ExpiredAuthenticationToken","message":"token expired"}})json"_ctv};
    }
    if (stringContains(request.url, "/virtualMachines?"))
      return {200, R"json({"value":[]})json"_ctv};
    std::fprintf(stderr, "unscripted azure request %s\n", String(request.url).c_str());
    return {404, {}};
  };

  // Prime a short-lived token through an ordinary ARM call.
  CoroutineStack stack = {};
  bytell_hash_set<Machine *> machines = {};
  String failure = {};
  provider.getMachines(&stack, {}, machines, failure);
  serve(http, delay, respond, 20);
  suite.expect(tokens == 1 && failure.empty(), "azure_token_refresh_fixture_primes_token");
  stack.reset();

  BrainIaaSProvisioningCall call{0x1234, 7, 0};
  CoroutineStack waitStack = {};
  provider.waitForOne(&waitStack, call.progress, failure);
  serve(http, delay, respond, 20);
  bool refreshedPoll = false;
  for (const String& token : pollTokens)
    if (token == "Bearer tok-2"_ctv) refreshedPoll = true;
  suite.expect(pollTokens.size() >= 2 && refreshedPoll, "azure_vm_wait_refreshes_expiring_token");
  waitStack.reset();

  // A static access token ARM rejects cannot be renewed: the wait must stop
  // and say so instead of re-polling with it until the deadline.
  {
    ScriptedHttp staticHttp = {};
    ScriptedDelay staticDelay = {};
    AzureWaitProbe staticProvider = {};
    configureAzure(staticProvider, &staticHttp, &staticDelay, R"json({"accessToken":"static-token"})json"_ctv);
    uint32_t polls = 0;
    auto refuse = [&](const MultiCurlClient::Request& request) -> ScriptedReply {
      if (stringContains(request.url, "/virtualMachines/vm-a"))
      {
        polls += 1;
        return {401, R"json({"error":{"code":"InvalidAuthenticationToken","message":"rejected"}})json"_ctv};
      }
      std::fprintf(stderr, "unscripted azure request %s\n", String(request.url).c_str());
      return {404, {}};
    };
    BrainIaaSProvisioningCall staticCall{0x1234, 7, 0};
    CoroutineStack staticStack = {};
    String staticFailure = {};
    staticProvider.waitForOne(&staticStack, staticCall.progress, staticFailure);
    serve(staticHttp, staticDelay, refuse, 40);
    suite.expect(staticStack.hasSuspendedCoroutines() == false && polls == 1 &&
                     stringContains(staticFailure, "401"),
                 "azure_vm_wait_stops_when_static_token_is_rejected");
    staticStack.reset();
  }
}

// ---------------------------------------------------------------- Azure spot terminations

static String azureSpotVM(const char *name, const char *cluster, const char *priority, const char *state)
{
  String vm = {};
  vm.snprintf<"{\"id\":\"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/{}\",\"name\":\"{}\",\"location\":\"eastus\",\"tags\":{\"app\":\"prodigy\",\"prodigy_cluster_uuid\":\"{}\"},\"properties\":{\"priority\":\"{}\",\"provisioningState\":\"{}\"}}"_ctv>(
      String(name), String(name), String(cluster), String(priority), String(state));
  return vm;
}

static bool reportsOnly(const Vector<String>& ids, const char *name)
{
  return ids.size() == 1 && stringContains(ids[0], name);
}

static void testAzureSpotTerminations(TestSuite& suite)
{
  ScriptedAzure provider = {};
  configureAzure(provider);
  provider.configureClusterIdentity(0x1234);
  provider.script(azurePage({azureSpotVM("vm-a", "0x1234", "Spot", "Succeeded"),
                             azureSpotVM("vm-b", "0x1234", "Spot", "Deleting"),
                             azureSpotVM("vm-c", "0x1234", "Regular", "Deleting"),
                             azureSpotVM("vm-d", "0x9999", "Spot", "Deleting")}));
  provider.script(azurePage({azureSpotVM("vm-b", "0x1234", "Spot", "Deleting")}));
  CoroutineStack stack = {};
  Vector<String> first = {};
  provider.checkForSpotTerminations(&stack, first);
  suite.expect(reportsOnly(first, "/virtualMachines/vm-b"), "azure_spot_check_reports_deleting_spot_vm");
  Vector<String> second = {};
  provider.checkForSpotTerminations(&stack, second);
  suite.expect(reportsOnly(second, "/virtualMachines/vm-a"), "azure_spot_check_reports_vanished_spot_vm_once");

  // A Spot VM the Brain destroyed itself is not an eviction, while it is
  // being deleted or after it is gone.
  {
    ScriptedAzure self = {};
    configureAzure(self);
    self.configureClusterIdentity(0x1234);
    self.script(azurePage({azureSpotVM("vm-a", "0x1234", "Spot", "Succeeded")}));
    self.script(azureSpotVM("vm-a", "0x1234", "Spot", "Succeeded"));
    self.script({}, 202);
    self.script({}, 404);
    self.script(azurePage({azureSpotVM("vm-a", "0x1234", "Spot", "Deleting")}));
    self.script(azurePage({}));
    CoroutineStack selfStack = {};
    Vector<String> baseline = {};
    self.checkForSpotTerminations(&selfStack, baseline);
    String failure = {};
    self.destroyMachine(&selfStack, "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-a"_ctv, failure);
    Vector<String> deleting = {};
    self.checkForSpotTerminations(&selfStack, deleting);
    Vector<String> gone = {};
    self.checkForSpotTerminations(&selfStack, gone);
    suite.expect(failure.empty() && self.count(MultiCurlClient::Method::delete_) == 1 && baseline.empty() &&
                     deleting.empty() && gone.empty(),
                 "azure_spot_check_ignores_vm_this_brain_destroyed");
  }

  {
    ScriptedAzure scoped = {};
    configureAzure(scoped);
    scoped.configureClusterIdentity(0x1234);
    scoped.script(azurePage({azureSpotVM("vm-legacy", "0x1234", "Spot", "Succeeded"),
                             azureSpotVM("vm-moved", "0x1234", "Spot", "Succeeded"),
                             azureSpotVM("vm-gone", "0x1234", "Spot", "Succeeded")}));
    scoped.script(azurePage({azureVM("vm-legacy", nullptr, ",\"priority\":\"Spot\"")}, azureNextLink));
    scoped.script(azurePage({azureSpotVM("vm-moved", "0x9999", "Spot", "Deleting")}));
    scoped.script(azurePage({}));
    CoroutineStack scopedStack = {};
    Vector<String> baseline = {}, changed = {}, later = {};
    scoped.checkForSpotTerminations(&scopedStack, baseline);
    scoped.checkForSpotTerminations(&scopedStack, changed);
    scoped.checkForSpotTerminations(&scopedStack, later);
    suite.expect(baseline.empty() && reportsOnly(changed, "/virtualMachines/vm-gone") && later.empty(),
                 "azure_spot_tag_loss_and_reassignment_are_not_evictions");
  }

  {
    ScriptedAzure scoped = {};
    configureAzure(scoped);
    scoped.configureClusterIdentity(0x1234);
    scoped.script(azurePage({azureSpotVM("vm-a", "0x1234", "Spot", "Succeeded")}));
    scoped.script(R"json({"value":[{}]})json"_ctv);
    scoped.script(R"json({"value":null})json"_ctv);
    scoped.script(azurePage({}));
    CoroutineStack scopedStack = {};
    Vector<String> early = {}, gone = {};
    for (int i = 0; i < 3; ++i) scoped.checkForSpotTerminations(&scopedStack, early);
    scoped.checkForSpotTerminations(&scopedStack, gone);
    suite.expect(early.empty() && reportsOnly(gone, "/virtualMachines/vm-a"),
                 "azure_incomplete_spot_pages_cannot_confirm_absence");
  }

  // A baseline taken before the cluster identity was set holds every
  // cluster's Spot VMs. Their absence from the first scoped listing is not
  // an eviction.
  {
    ScriptedAzure scoped = {};
    configureAzure(scoped);
    scoped.script(azurePage({azureSpotVM("vm-own", "0x1234", "Spot", "Succeeded"),
                             azureSpotVM("vm-peer", "0x9999", "Spot", "Succeeded")}));
    scoped.script(azurePage({azureSpotVM("vm-own", "0x1234", "Spot", "Succeeded"),
                             azureSpotVM("vm-peer", "0x9999", "Spot", "Succeeded")}));
    CoroutineStack scopedStack = {};
    Vector<String> unscoped = {};
    scoped.checkForSpotTerminations(&scopedStack, unscoped);
    scoped.configureClusterIdentity(0x1234);
    Vector<String> firstScoped = {};
    scoped.checkForSpotTerminations(&scopedStack, firstScoped);
    suite.expect(unscoped.empty() && firstScoped.empty(),
                 "azure_spot_check_does_not_report_peer_vms_after_identity_is_set");
  }
}

int main(void)
{
  TestSuite suite;
  testVultrPagination(suite);
  testVultrUnreadablePrivateAddress(suite);
  testVultrBootBlocksSurviveFailedCleanup(suite);
  testAzurePagination(suite);
  testAwsDestroyNotFound(suite);
  testAwsTerminationProgress(suite);
  testAwsDestroyRoster(suite);
  testAzureDestroyConfirmsAbsence(suite);
  testAwsClusterSweepWaitsForShuttingDown(suite);
  testAwsClusterSweepInventory(suite);
  testClusterSweepOutlivesTransientListFailures(suite);
  testClusterSweepSkipsCloudIDs(suite);
  testClusterSweepSurvivesARefusedMachine(suite);
  testAwsClusterScoping(suite);
  testVultrClusterScoping(suite);
  testAzureClusterScoping(suite);
  testGcpClusterScoping(suite);
  testAwsPurchaseWait(suite);
  testSSHReadiness(suite);
  testRollbackKeepsReportedMachines(suite);
  testAzureRollbackReportsSurvivingVM(suite);
  testAzureSharedNetworkIsOnlyCreated(suite);
  testVultrCreateRejection(suite);
  testVultrBareMetalInstall(suite);
  testVultrBareMetalDeletion(suite);
  testAzureMachineIdentityIgnoresIDCase(suite);
  testAzureTokenRefresh(suite);
  testAzureSpotTerminations(suite);
  std::fprintf(stdout, "SUMMARY: failed=%d\n", suite.failed);
  return suite.failed == 0 ? 0 : 1;
}
