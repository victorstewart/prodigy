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

static const char *vultrScopedVPCPage = R"json({"vpcs":[{"id":"scoped","region":"ewr","description":"prodigy-managed-vpc-ewr-0x1234","v4_subnet":"10.214.32.0","v4_subnet_mask":20}]})json";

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
      http.ok(R"json({"instances":[{"id":"vm-2","label":"b","tags":["prodigy","prodigy-cluster-0x1234"]}]})json"_ctv);
      http.ok(R"json({"bare_metals":[]})json"_ctv);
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
    http.ok(R"json({"instances":[{"id":"vm-1","label":"a","tags":["prodigy","prodigy-cluster-0x1234"]}]})json"_ctv);
    http.ok(R"json({"bare_metals":[]})json"_ctv);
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
    http.ok(R"json({"instances":[{"id":"vm-1","label":"node-a","tags":["prodigy","prodigy-cluster-0x1234"]}]})json"_ctv);
    http.ok(R"json({"bare_metals":[]})json"_ctv);
    http.ok({}, 204);
    http.ok(R"json({"instances":[]})json"_ctv);
    http.ok(R"json({"bare_metals":[]})json"_ctv);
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
  for (const char *page : {R"json({"instances":[],"meta":{"links":null}})json",
                           R"json({"instances":[],"meta":{"total":3}})json",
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
  String vm = {};
  vm.snprintf<"{\"id\":\"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/{}\",\"name\":\"{}\",\"location\":\"eastus\",\"tags\":{\"app\":\"prodigy\",\"prodigy_cluster_uuid\":\"{}\"},\"properties\":{\"provisioningState\":\"Succeeded\"{}}}"_ctv>(
      String(name), String(name), String(cluster), String(extraProperties));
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
                                              const PurchaseFence *purchase = nullptr) override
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
        co_return co_await AwsBrainIaaS::sendElasticEC2Request(coro, actionBody, response, failure, httpCode, purchase);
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
    provider.markLaunched("i-gone"_ctv, 1);
    for (uint32_t i = 0; i < 4; ++i)
      provider.script("TerminateInstances", awsError("InvalidInstanceID.NotFound"), 400);
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "i-gone"_ctv, failure);
    for (uint32_t guard = 0; guard < 20 && stack.hasSuspendedCoroutines(); ++guard)
    {
      usleep(2'000);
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
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "i-new"_ctv, failure);
    for (uint32_t guard = 0; guard < 20 && delay.complete(); ++guard) {}
    suite.expect(failure.empty() && provider.count("TerminateInstances") == 2 && provider.count("DescribeInstances") == 1,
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
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "i-new"_ctv, failure);
    for (uint32_t guard = 0; guard < 20 && delay.complete(); ++guard) {}
    suite.expect(failure.empty() && provider.count("TerminateInstances") == 1,
                 "aws_scoped_destroy_terminates_instance_briefly_invisible_after_launch");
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

// ---------------------------------------------------------------- Cluster scoping

static const char *awsEmptyInventory = "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>";

static String awsMembershipReply(const char *instanceID, const char *cluster)
{
  String body = {};
  body.snprintf<"<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>{}</instanceId><instanceState><name>running</name></instanceState><tagSet><item><key>app</key><value>prodigy</value></item><item><key>prodigy_cluster_uuid</key><value>{}</value></item></tagSet></item></instancesSet></item></reservationSet></DescribeInstancesResponse>"_ctv>(
      String(instanceID), String(cluster));
  return body;
}

static void testAwsClusterScoping(TestSuite& suite)
{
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

  {
    ScriptedAws provider = {};
    configureAws(provider);
    provider.configureClusterIdentity(0x1234);
    provider.script("DescribeInstances", awsMembershipReply("i-peer", "0x9999"));
    provider.script("RebootInstances", "<RebootInstancesResponse><return>true</return></RebootInstancesResponse>"_ctv);
    CoroutineStack stack = {};
    String failure = {};
    provider.hardRebootMachine(&stack, "i-peer"_ctv, failure);
    suite.expect(failure.empty() == false && provider.count("RebootInstances") == 0,
                 "aws_reboot_refuses_peer_cluster_machine");
  }

  {
    ScriptedAws provider = {};
    configureAws(provider);
    provider.configureClusterIdentity(0x1234);
    provider.script("DescribeInstances", awsMembershipReply("i-peer", "0x9999"));
    provider.script("TerminateInstances", String(awsTerminateOK));
    CoroutineStack stack = {};
    String failure = {};
    provider.destroyMachine(&stack, "i-peer"_ctv, failure);
    suite.expect(failure.empty() == false && provider.count("TerminateInstances") == 0,
                 "aws_destroy_refuses_peer_cluster_machine");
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
    http.ok(R"json({"instances":[{"id":"vm-peer","region":"ewr","plan":"vc2-1c-1gb","label":"peer","tags":["prodigy","prodigy-cluster-0x9999"]}],"meta":{"total":1,"links":{"next":"","prev":""}}})json"_ctv);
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
    http.ok(R"json({"bare_metals":[]})json"_ctv);
    http.ok(R"json({"instances":[{"id":"vm-peer","region":"ewr","plan":"vc2-1c-1gb","label":"peer","internal_ip":"10.0.0.9","tags":["prodigy","brain","prodigy-cluster-0x9999"]}]})json"_ctv);
    suite.expect(stack.hasSuspendedCoroutines() == false && brains.empty() && http.requests.size() == 2,
                 "vultr_brain_discovery_skips_peer_cluster_brain");
    for (BrainView *brain : brains) delete brain;
    stack.reset();
  }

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
    http.ok(R"json({"instance":{"id":"vm-peer","region":"ewr","plan":"vc2-1c-1gb","label":"peer","tags":["prodigy","prodigy-cluster-0x9999"]}})json"_ctv);
    suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false &&
                     http.count(MultiCurlClient::Method::post) == 0 &&
                     http.count(MultiCurlClient::Method::delete_) == 0,
                 destroy ? "vultr_destroy_refuses_peer_cluster_machine" : "vultr_reboot_refuses_peer_cluster_machine");
    stack.reset();
  }
}

static const char *azurePeerID = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-peer";

static void testAzureClusterScoping(TestSuite& suite)
{
  {
    ScriptedAzure provider = {};
    configureAzure(provider);
    provider.configureClusterIdentity(0x1234);
    provider.script(azurePage({azureVM("vm-own", "0x1234"), azureVM("vm-peer", "0x9999")}));
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines = {};
    String failure = {};
    provider.getMachines(&stack, {}, machines, failure);
    bool onlyOwn = machines.size() == 1;
    for (Machine *machine : machines) onlyOwn = onlyOwn && stringContains(machine->cloudID, "vm-own");
    suite.expect(failure.empty() && onlyOwn, "azure_inventory_skips_peer_cluster_machine");
    for (Machine *machine : machines) delete machine;
  }

  for (bool destroy : {false, true})
  {
    ScriptedAzure provider = {};
    configureAzure(provider);
    provider.configureClusterIdentity(0x1234);
    provider.script(azureVM("vm-peer", "0x9999"));
    provider.script({}, 202);
    CoroutineStack stack = {};
    String failure = {};
    if (destroy) provider.destroyMachine(&stack, String(azurePeerID), failure);
    else provider.hardRebootMachine(&stack, String(azurePeerID), failure);
    suite.expect(failure.empty() == false && provider.count(MultiCurlClient::Method::post) == 0 &&
                     provider.count(MultiCurlClient::Method::delete_) == 0,
                 destroy ? "azure_destroy_refuses_peer_cluster_machine" : "azure_reboot_refuses_peer_cluster_machine");
  }
}

static void testGcpClusterScoping(TestSuite& suite)
{
  {
    Vector<String> ids = {};
    String nextPageToken = {};
    const String page = R"json({"items":[{"id":"1","status":"TERMINATED","scheduling":{"provisioningModel":"SPOT"},"labels":{"app":"prodigy","prodigy_cluster_uuid":"0x1234"}},{"id":"2","status":"TERMINATED","scheduling":{"provisioningModel":"SPOT"},"labels":{"app":"prodigy","prodigy_cluster_uuid":"0x9999"}}]})json"_ctv;
    const bool parsed = GcpBrainIaaS::parseSpotTerminationPage(page, ids, nextPageToken,
                                                               GcpBrainIaaS::spotCheckMaxDecommissionedIDs, "0x1234"_ctv);
    suite.expect(parsed && ids.size() == 1 && ids[0] == "1"_ctv, "gcp_spot_check_reports_only_own_cluster");
  }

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
    http.ok(R"json({"labels":{"app":"prodigy","prodigy_cluster_uuid":"0x9999"}})json"_ctv);
    suite.expect(stack.hasSuspendedCoroutines() == false && failure.empty() == false &&
                     http.count(MultiCurlClient::Method::post) == 0 &&
                     http.count(MultiCurlClient::Method::delete_) == 0,
                 destroy ? "gcp_destroy_refuses_peer_cluster_machine" : "gcp_reset_refuses_peer_cluster_machine");
    stack.reset();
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
template <typename Responder>
static void serve(ScriptedHttp& http, ScriptedDelay& delay, Responder responder, uint32_t maximumSteps = 500)
{
  for (uint32_t step = 0; step < maximumSteps; ++step)
  {
    if (!http.pending.empty())
    {
      const MultiCurlClient::Request& request = http.requests[http.pending[0].ticket.identifier - 1];
      ScriptedReply reply = responder(request);
      http.complete(MultiCurlClient::Status::success, reply.statusCode, reply.body);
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
        return {200, R"json({"properties":{"provisioningState":"Succeeded"}})json"_ctv};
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
  testAzurePagination(suite);
  testAwsDestroyNotFound(suite);
  testAwsClusterScoping(suite);
  testVultrClusterScoping(suite);
  testAzureClusterScoping(suite);
  testGcpClusterScoping(suite);
  testAwsPurchaseWait(suite);
  testSSHReadiness(suite);
  testRollbackKeepsReportedMachines(suite);
  testVultrCreateRejection(suite);
  testAzureTokenRefresh(suite);
  testAzureSpotTerminations(suite);
  std::fprintf(stdout, "SUMMARY: failed=%d\n", suite.failed);
  return suite.failed == 0 ? 0 : 1;
}
