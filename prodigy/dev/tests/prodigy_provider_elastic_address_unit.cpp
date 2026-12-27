#include <networking/includes.h>
#include <services/debug.h>
#include <prodigy/iaas/aws/aws.h>
#include <prodigy/iaas/gcp/gcp.h>
#include <prodigy/iaas/azure/azure.h>
#include <prodigy/dev/tests/test_selector.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition == false)
    {
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static bool stringContains(const String& haystack, const String& needle)
{
  if (needle.size() == 0)
  {
    return true;
  }

  if (haystack.size() < needle.size())
  {
    return false;
  }

  for (uint64_t index = 0; index + needle.size() <= haystack.size(); ++index)
  {
    if (memcmp(haystack.data() + index, needle.data(), needle.size()) == 0)
    {
      return true;
    }
  }

  return false;
}

static void runClusterCreatePreflight(BrainIaaS& iaas,
                                      const BrainIaaSClusterCreatePreflight& preflight,
                                      String& error)
{
  CoroutineStack coro = {};
  iaas.preflightClusterCreate(&coro, preflight, error);
  while (coro.hasSuspendedCoroutines())
  {
    coro.co_consume();
  }
}

class FakeAwsElasticIaaS : public AwsBrainIaaS {
public:

  struct ExpectedCall {
    String bodyContains;
    long httpStatus = 200;
    bool transportOk = true;
    String response;
    bool exact = false;
  };

  TestSuite *suite = nullptr;
  Vector<ExpectedCall> expected = {};
  Vector<ExpectedCall> expectedIAM = {};
  uint32_t nextExpected = 0;
  uint32_t nextExpectedIAM = 0;
  String prepared;

protected:

  ProdigyHostTask<bool> sendElasticEC2Request(CoroutineStack *,
                                              const String& actionBody,
                                              String& response,
                                              String& failure,
                                              long *httpCode = nullptr, const PurchaseFence *purchase = nullptr,
                                              MultiCurlClient::TimePoint = MultiCurlClient::TimePoint::max()) override
  {
    if (purchase && !purchase->consume("fixture/us-east-1"_ctv, "us-east-1"_ctv)) co_return false;
    response.clear();
    failure.clear();
    if (httpCode)
    {
      *httpCode = 0;
    }

    bool matched = nextExpected < expected.size();
    if (suite)
    {
      suite->expect(matched, "aws_expected_call_available");
    }
    if (matched == false)
    {
      failure.assign("unexpected aws request"_ctv);
      co_return false;
    }

    const ExpectedCall& call = expected[nextExpected++];
    String bodyText = {};
    bodyText.assign(actionBody);

    if (purchase)
    {
      // Compare the native field and its tag to the exact prepared digest.
      // Never print a launch body, even in a failed synthetic expectation.
      String native, mirror;
      native.append("&ClientToken="_ctv);
      native.append(prepared);
      native.append('&');
      mirror.append("&TagSpecification.1.Tag.3.Value="_ctv);
      mirror.append(prepared);
      suite->expect(prepared.size() == 64 && stringContains(bodyText, "Action=RunInstances&"_ctv) &&
                        stringContains(bodyText, "&LaunchTemplate.LaunchTemplateId=lt-1&"_ctv) &&
                        stringContains(bodyText, native) && stringContains(bodyText, mirror),
                    "aws_bound_submission_matches_prepared_request");
    }
    else if (suite && call.exact)
    {
      suite->expect(bodyText == call.bodyContains, "aws_observe_exact_request");
    }
    else if (suite)
    {
      const bool bodyMatches = call.bodyContains.size() == 0 || stringContains(bodyText, call.bodyContains);
      if (bodyMatches == false)
      {
        String expectedText = {};
        expectedText.assign(call.bodyContains);
        std::fprintf(stderr,
                     "AWS body mismatch: expected='%s' actual='%s'\n",
                     expectedText.c_str(),
                     bodyText.c_str());
      }
      suite->expect(bodyMatches, "aws_body_matches");
    }

    if (httpCode)
    {
      *httpCode = call.httpStatus;
    }
    response.assign(call.response);
    if (call.transportOk == false)
    {
      failure.assign("aws transport failed"_ctv);
      co_return false;
    }

    if (call.httpStatus < 200 || call.httpStatus >= 300)
    {
      if (awsExtractXMLValue(response, "Message", failure) == false)
      {
        failure.assign("aws request failed"_ctv);
      }
      co_return false;
    }

    co_return true;
  }

  ProdigyHostTask<bool> sendIAMRequest(CoroutineStack *,
                                       const String& actionBody,
                                       String& response,
                                       String& failure,
                                       long *httpCode = nullptr) override
  {
    response.clear();
    failure.clear();
    if (httpCode)
    {
      *httpCode = 0;
    }

    bool matched = nextExpectedIAM < expectedIAM.size();
    if (suite)
    {
      suite->expect(matched, "aws_expected_iam_call_available");
    }
    if (matched == false)
    {
      failure.assign("unexpected aws iam request"_ctv);
      co_return false;
    }

    const ExpectedCall& call = expectedIAM[nextExpectedIAM++];
    String bodyText = {};
    bodyText.assign(actionBody);

    if (suite)
    {
      suite->expect(call.bodyContains.size() == 0 || stringContains(bodyText, call.bodyContains), "aws_iam_body_matches");
    }

    if (httpCode)
    {
      *httpCode = call.httpStatus;
    }
    response.assign(call.response);
    if (call.transportOk == false)
    {
      failure.assign("aws iam transport failed"_ctv);
      co_return false;
    }

    if (call.httpStatus < 200 || call.httpStatus >= 300)
    {
      if (awsExtractXMLValue(response, "Message", failure) == false)
      {
        failure.assign("aws iam request failed"_ctv);
      }
      co_return false;
    }

    co_return true;
  }
};

class FakeAzureElasticIaaS : public AzureBrainIaaS {
public:

  struct ExpectedCall {
    String method;
    String urlContains;
    String bodyContains;
    long httpStatus = 200;
    bool transportOk = true;
    String response;
  };

  TestSuite *suite = nullptr;
  Vector<ExpectedCall> expected = {};
  uint32_t nextExpected = 0;

protected:

  ProdigyHostTask<bool> sendARMRaw(CoroutineStack *,
                                   MultiCurlClient::Method method,
                                   const String& url,
                                   const String *body,
                                   String& response,
                                   long *httpStatus,
                                   String& failure) override
  {
    response.clear();
    failure.clear();
    if (httpStatus)
    {
      *httpStatus = 0;
    }

    bool matched = nextExpected < expected.size();
    if (suite)
    {
      suite->expect(matched, "azure_expected_call_available");
    }
    if (matched == false)
    {
      failure.assign("unexpected azure request"_ctv);
      co_return false;
    }

    const ExpectedCall& call = expected[nextExpected++];
    String methodText = {};
    switch (method)
    {
      case MultiCurlClient::Method::get: methodText.assign("GET"_ctv); break;
      case MultiCurlClient::Method::head: methodText.assign("HEAD"_ctv); break;
      case MultiCurlClient::Method::post: methodText.assign("POST"_ctv); break;
      case MultiCurlClient::Method::put: methodText.assign("PUT"_ctv); break;
      case MultiCurlClient::Method::patch: methodText.assign("PATCH"_ctv); break;
      case MultiCurlClient::Method::delete_: methodText.assign("DELETE"_ctv); break;
    }
    String urlText = {};
    urlText.assign(url);
    String bodyText = {};
    if (body != nullptr)
    {
      bodyText.assign(*body);
    }

    if (suite)
    {
      suite->expect(methodText == call.method, "azure_method_matches");
      suite->expect(call.urlContains.size() == 0 || stringContains(urlText, call.urlContains), "azure_url_matches");
      suite->expect(call.bodyContains.size() == 0 || stringContains(bodyText, call.bodyContains), "azure_body_matches");
    }

    if (httpStatus)
    {
      *httpStatus = call.httpStatus;
    }
    response.assign(call.response);
    if (call.transportOk == false)
    {
      failure.assign("azure transport failed"_ctv);
      co_return false;
    }

    co_return true;
  }
};

// Answers each GCP request by URL, before submit returns.
class FakeGcpElasticIaaS : public GcpBrainIaaS {
private:

  uint64_t submitted = 0;

  static ProdigyHostHttpOperation::Ticket submit(void *context,
                                                 ProdigyHostHttpOperation::Request&& request,
                                                 ProdigyHostHttpOperation::Callback callback)
  {
    FakeGcpElasticIaaS& gcp = *static_cast<FakeGcpElasticIaaS *>(context);
    const ProdigyHostHttpOperation::Ticket ticket = {++gcp.submitted, 1};
    ProdigyHostHttpOperation::Result result = {};
    result.status = MultiCurlClient::Status::success;
    result.statusCode = 200;
    if (stringContains(request.url, "/computeMetadata/v1/project/project-id"_ctv))
    {
      result.body.assign("test-project"_ctv);
    }
    else if (stringContains(request.url, "/computeMetadata/v1/instance/zone"_ctv))
    {
      result.body.assign("projects/7/zones/us-central1-a"_ctv);
    }
    else if (stringContains(request.url, "filter=id%3D42"_ctv))
    {
      result.body.assign("{\"items\":[{\"id\":\"42\",\"name\":\"target\"}]}"_ctv);
    }
    else if (stringContains(request.url, "/instances/target?"_ctv))
    {
      result.body.assign("{\"id\":\"42\",\"networkInterfaces\":[{\"name\":\"nic0\"}]}"_ctv);
    }
    else if (stringContains(request.url, "/addresses/"_ctv))
    {
      result.statusCode = 404;
      result.body.assign("{}"_ctv);
    }
    else
    {
      result.body.assign("{\"items\":[]}"_ctv);
    }
    callback.function(callback.context, ticket, std::move(result));
    return ticket;
  }

  static bool cancel(void *, ProdigyHostHttpOperation::Ticket)
  {
    return true;
  }

protected:

  ProdigyHostHttpOperation::Submission hostHttpSubmission(void) override
  {
    return {this, submit, cancel};
  }
};

static void testAwsParseProcessCredentialMaterial(TestSuite& suite)
{
  AwsCredentialMaterial credential = {};
  String failure = {};
  bool ok = parseAwsCredentialMaterial(
      "{\"Version\":1,\"AccessKeyId\":\"ASIAEXAMPLE\",\"SecretAccessKey\":\"secret\",\"SessionToken\":\"session\",\"Expiration\":\"2026-03-22T22:01:11+00:00\"}"_ctv,
      credential,
      &failure);

  suite.expect(ok, "aws_parse_process_credential_material_success");
  suite.expect(failure.size() == 0, "aws_parse_process_credential_material_no_error");
  suite.expect(credential.accessKeyID() == "ASIAEXAMPLE"_ctv, "aws_parse_process_credential_material_access_key");
  suite.expect(credential.secretAccessKey() == "secret"_ctv, "aws_parse_process_credential_material_secret_key");
  suite.expect(credential.sessionToken() == "session"_ctv, "aws_parse_process_credential_material_session_token");
  suite.expect(credential.expirationMs() > 0, "aws_parse_process_credential_material_expiration");
}

static void testAwsParseMetadataCredentialMaterial(TestSuite& suite)
{
  AwsCredentialMaterial credential = {};
  String failure = {};
  bool ok = parseAwsCredentialMaterial(
      "{\"Code\":\"Success\",\"AccessKeyId\":\"ASIAEXAMPLE\",\"SecretAccessKey\":\"secret\",\"Token\":\"metadata-session\",\"Expiration\":\"2026-03-22T22:01:11Z\"}"_ctv,
      credential,
      &failure);

  suite.expect(ok, "aws_parse_metadata_credential_material_success");
  suite.expect(failure.size() == 0, "aws_parse_metadata_credential_material_no_error");
  suite.expect(credential.accessKeyID() == "ASIAEXAMPLE"_ctv, "aws_parse_metadata_credential_material_access_key");
  suite.expect(credential.secretAccessKey() == "secret"_ctv, "aws_parse_metadata_credential_material_secret_key");
  suite.expect(credential.sessionToken() == "metadata-session"_ctv, "aws_parse_metadata_credential_material_session_token");
  suite.expect(credential.expirationMs() > 0, "aws_parse_metadata_credential_material_expiration");
}

static void testAwsPreflightRequiresInstanceProfile(TestSuite& suite)
{
  FakeAwsElasticIaaS aws = {};
  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::aws;
  runtime.providerScope = "us-east-1"_ctv;
  runtime.providerCredentialMaterial = "{\"accessKeyId\":\"a\",\"secretAccessKey\":\"b\"}"_ctv;
  aws.configureRuntimeEnvironment(runtime);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "ami-123"_ctv;
  config.providerMachineType = "t3.micro"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(aws, preflight, error);
  suite.expect(error.size() > 0, "aws_preflight_requires_instance_profile_rejected");
  suite.expect(stringContains(error, "instanceProfile"_ctv), "aws_preflight_requires_instance_profile_reason");
}

static void scriptAwsBootstrapPlacement(FakeAwsElasticIaaS& aws)
{
  FakeAwsElasticIaaS::ExpectedCall call = {};
  call.bodyContains = "Action=DescribeVpcs"_ctv;
  call.response = "<DescribeVpcsResponse><vpcSet><item><vpcId>vpc-1</vpcId><isDefault>true</isDefault></item></vpcSet></DescribeVpcsResponse>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeSubnets"_ctv;
  call.response = "<DescribeSubnetsResponse><subnetSet><item><subnetId>subnet-1</subnetId><availabilityZone>us-east-1a</availabilityZone><defaultForAz>true</defaultForAz></item></subnetSet></DescribeSubnetsResponse>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeSecurityGroups"_ctv;
  call.response = "<DescribeSecurityGroupsResponse><securityGroupInfo><item><groupId>sg-1</groupId></item></securityGroupInfo></DescribeSecurityGroupsResponse>"_ctv;
  aws.expected.push_back(call);
}

static void testAwsFailedLaunchDoesNotResubmit(TestSuite& suite)
{
  for (bool transportOk : {false, true})
  {
    FakeAwsElasticIaaS aws = {};
    aws.suite = &suite;
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::aws;
    runtime.aws.bootstrapLaunchTemplateName = "fixture"_ctv;
    runtime.aws.bootstrapLaunchTemplateVersion = "1"_ctv;
    aws.configureRuntimeEnvironment(runtime);
    scriptAwsBootstrapPlacement(aws);
    aws.expected.push_back({"Action=AuthorizeSecurityGroupIngress"_ctv, 200, true, {}});
    aws.expected.push_back({"Action=AuthorizeSecurityGroupIngress"_ctv, 200, true, {}});
    aws.expected.push_back({"Action=DescribeLaunchTemplates"_ctv, 200, true,
                            "<launchTemplateSet><item><launchTemplateId>lt-1</launchTemplateId></item></launchTemplateSet>"_ctv});
    // Neither an error body nor a tag-only inventory match proves ownership.
    aws.expected.push_back({"Action=RunInstances"_ctv, 503, transportOk,
                            "<instancesSet><item><instanceId>i-unowned</instanceId></item></instancesSet>"_ctv});
    aws.expected.push_back({"Filter.1.Name=tag%3Aprodigy_launch_token"_ctv, 200, true,
                            "<instancesSet><item><instanceId>i-other</instanceId></item></instancesSet>"_ctv});

    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.vmImageURI = "ami-123"_ctv;
    config.providerMachineType = "t3.micro"_ctv;
    CoroutineStack stack = {};
    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    bytell_hash_set<Machine *> machines;
    String failure;
    aws.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, false, machines, failure);
    suite.expect(!stack.hasSuspendedCoroutines() && !call.settled() && machines.empty() &&
                     aws.nextExpected == aws.expected.size() && stringContains(failure, "reconciliation inconclusive"_ctv),
                 "aws_failed_purchase_holds_after_one_create_and_inventory_only");
  }
}

static void testAwsLaunchResizesRootVolume(TestSuite& suite)
{
  for (const char *root : {"/dev/xvda", "/dev/sda1", ""})
  {
    FakeAwsElasticIaaS aws = {};
    aws.suite = &suite;
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::aws;
    runtime.aws.bootstrapLaunchTemplateName = "fixture"_ctv;
    runtime.aws.bootstrapLaunchTemplateVersion = "1"_ctv;
    aws.configureRuntimeEnvironment(runtime);
    const bool known = root[0] != '\0';
    String image;
    image.append("<DescribeImagesResponse><imagesSet><item><imageId>ami-123</imageId><blockDeviceMapping>"
                 "<item><deviceName>/dev/sdb</deviceName><virtualName>ephemeral0</virtualName></item></blockDeviceMapping>"_ctv);
    if (known)
    {
      image.append("<rootDeviceName>"_ctv);
      image.append(root);
      image.append("</rootDeviceName>"_ctv);
    }
    image.append("</item></imagesSet></DescribeImagesResponse>"_ctv);
    aws.expected.push_back({"Action=DescribeImages&Version=2016-11-15&ImageId.1=ami-123"_ctv, 200, true, image});
    if (known)
    {
      scriptAwsBootstrapPlacement(aws);
      aws.expected.push_back({"Action=AuthorizeSecurityGroupIngress"_ctv, 200, true, {}});
      aws.expected.push_back({"Action=AuthorizeSecurityGroupIngress"_ctv, 200, true, {}});
      aws.expected.push_back({"Action=DescribeLaunchTemplates"_ctv, 200, true,
                              "<launchTemplateSet><item><launchTemplateId>lt-1</launchTemplateId></item></launchTemplateSet>"_ctv});
      String mapping;
      mapping.append("BlockDeviceMapping.1.DeviceName="_ctv);
      mapping.append(std::strcmp(root, "/dev/xvda") == 0 ? "%2Fdev%2Fxvda" : "%2Fdev%2Fsda1");
      mapping.append("&BlockDeviceMapping.1.Ebs.VolumeSize=40&"_ctv);
      aws.expected.push_back({mapping, 503, true, {}});
      aws.expected.push_back({"Filter.1.Name=tag%3Aprodigy_launch_token"_ctv, 200, true, "<instancesSet/>"_ctv});
    }

    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.vmImageURI = "ami-123"_ctv;
    config.providerMachineType = "t3.micro"_ctv;
    config.nStorageMB = 40 * 1024;
    CoroutineStack stack = {};
    BrainIaaSProvisioningCall call{0x1234, 7, 0};
    bytell_hash_set<Machine *> machines;
    String failure;
    aws.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, false, machines, failure);
    suite.expect(!stack.hasSuspendedCoroutines() && machines.empty() && !failure.empty() &&
                     aws.nextExpected == aws.expected.size(),
                 known ? "aws_launch_resizes_the_root_device_of_the_image" :
                         "aws_launch_without_a_root_device_name_creates_nothing");
  }
}

static void testAwsBoundPurchase(TestSuite& suite)
{
  // reject is a refused durable receipt. rejected and the remaining provider
  // replies cover what RunInstances returned once the request was sent.
  enum class Scenario { accept, reject, lostAuthority, rejected, capacity, hostCapacity, reservedCapacity, serverError, serverQuota, tokenMismatch, unparsed, noReply };
  for (Scenario scenario : {Scenario::accept, Scenario::reject, Scenario::lostAuthority, Scenario::rejected,
                            Scenario::capacity, Scenario::hostCapacity, Scenario::reservedCapacity, Scenario::serverError,
                            Scenario::serverQuota, Scenario::tokenMismatch, Scenario::unparsed, Scenario::noReply})
  {
    FakeAwsElasticIaaS aws;
    aws.suite = &suite;
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::aws;
    runtime.providerScope = "fixture/us-east-1"_ctv;
    runtime.aws.bootstrapLaunchTemplateName = "fixture"_ctv;
    runtime.aws.bootstrapLaunchTemplateVersion = "1"_ctv;
    aws.configureRuntimeEnvironment(runtime);
    CoroutineStack stack = {};
    bytell_hash_set<Machine *> machines;
    String failure;
    // Resolve the configured region without any metadata or credential calls.
    aws.expected.push_back({"Action=DescribeInstances"_ctv, 200, true,
                            "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"_ctv});
    aws.getMachines(&stack, "us-east-1"_ctv, machines, failure);
    suite.expect(!stack.hasSuspendedCoroutines() && failure.empty() && machines.empty() &&
                     aws.nextExpected == 1, "aws_bound_fixture_region");
    scriptAwsBootstrapPlacement(aws);
    aws.expected.push_back({"Action=AuthorizeSecurityGroupIngress"_ctv, 200, true, {}});
    aws.expected.push_back({"Action=AuthorizeSecurityGroupIngress"_ctv, 200, true, {}});
    aws.expected.push_back({"Action=DescribeLaunchTemplates"_ctv, 200, true,
                            "<launchTemplateSet><item><launchTemplateId>lt-1</launchTemplateId></item></launchTemplateSet>"_ctv});
    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.slug = "fixture"_ctv;
    config.vmImageURI = "ami-123"_ctv;
    config.providerMachineType = "t3.micro"_ctv;
    struct Progress : BrainIaaSMachineProvisioningProgressSink {
      uint32_t accepted = 0, ready = 0;
      void reportMachineProvisioningAccepted(const String& id) override { accepted += id == "i-fixture"_ctv; }
      void reportMachineProvisioned(const Machine&) override { ++ready; }
      void reportMachineProvisioningProgress(const Vector<MachineProvisioningProgress>&) override {}
    } progress;
    BrainIaaSProvisioningCall call{0x1234, 7, 0, &progress};
    unsigned saved = 0, validated = 0;
    call.bindPurchase(stack, [&](const auto& attempts, auto receipt) {
      ++saved;
      const bool shape = attempts.size() == 1 && attempts.front().ordinal == 0 && attempts.front().count == 1 &&
                         attempts.front().provider == "aws"_ctv && attempts.front().scope == runtime.providerScope &&
                         attempts.front().account.empty() && attempts.front().instruction.region == "us-east-1"_ctv &&
                         attempts.front().requestIdentity.size() == 64 && aws.nextExpected == aws.expected.size();
      suite.expect(shape, "aws_bound_single_batch_before_dispatch");
      if (!shape) { receipt(false); return; }
      aws.prepared = attempts.front().requestIdentity;
      if (scenario == Scenario::accept)
      {
        String reply;
        reply.append("<RunInstancesResponse><instancesSet><item><instanceId>i-fixture</instanceId><clientToken>"_ctv);
        reply.append(aws.prepared);
        reply.append("</clientToken></item></instancesSet></RunInstancesResponse>"_ctv);
        aws.expected.push_back({"Action=RunInstances"_ctv, 200, true, reply});
        // End before readiness checks. A conflicting inventory cannot start a machine.
        aws.expected.push_back({"Action=DescribeInstances"_ctv, 200, true,
          "<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-fixture</instanceId>"
          "<clientToken>different</clientToken><instanceType>t3.micro</instanceType><instanceState><name>pending</name></instanceState>"
          "<placement><availabilityZone>us-east-1a</availabilityZone></placement></item></instancesSet></item>"
          "</reservationSet></DescribeInstancesResponse>"_ctv});
      }
      const auto error = [](const char *code) {
        String reply;
        reply.append("<Response><Errors><Error><Code>"_ctv);
        reply.append(code);
        reply.append("</Code><Message>fixture</Message></Error></Errors></Response>"_ctv);
        return reply;
      };
      if (scenario == Scenario::rejected)
        aws.expected.push_back({"Action=RunInstances"_ctv, 400, true, error("InstanceLimitExceeded")});
      if (scenario == Scenario::capacity)
        aws.expected.push_back({"Action=RunInstances"_ctv, 500, true, error("InsufficientInstanceCapacity")});
      if (scenario == Scenario::hostCapacity)
        aws.expected.push_back({"Action=RunInstances"_ctv, 503, true, error("InsufficientHostCapacity")});
      if (scenario == Scenario::reservedCapacity)
        aws.expected.push_back({"Action=RunInstances"_ctv, 500, true, error("InsufficientReservedInstanceCapacity")});
      // A code that settles a client error settles no server error.
      if (scenario == Scenario::serverQuota)
        aws.expected.push_back({"Action=RunInstances"_ctv, 500, true, error("InstanceLimitExceeded")});
      if (scenario == Scenario::serverError)
        aws.expected.push_back({"Action=RunInstances"_ctv, 500, true, error("InternalError")});
      if (scenario == Scenario::tokenMismatch)
        aws.expected.push_back({"Action=RunInstances"_ctv, 400, true, error("IdempotentParameterMismatch")});
      if (scenario == Scenario::unparsed)
        aws.expected.push_back({"Action=RunInstances"_ctv, 400, true, "<Response><Errors>"_ctv});
      if (scenario == Scenario::noReply)
        aws.expected.push_back({"Action=RunInstances"_ctv, 0, false, {}});
      receipt(scenario != Scenario::reject);
    }, [&] { ++validated; return scenario != Scenario::lostAuthority; });
    aws.spinMachinesForCall(call, &stack, MachineLifetime::ondemand, config, 1, false, machines, failure);
    const bool sent = scenario != Scenario::reject && scenario != Scenario::lostAuthority;
    const char *rejection = scenario == Scenario::rejected ? "InstanceLimitExceeded" :
        scenario == Scenario::capacity ? "InsufficientInstanceCapacity" :
        scenario == Scenario::hostCapacity ? "InsufficientHostCapacity" :
        scenario == Scenario::reservedCapacity ? "InsufficientReservedInstanceCapacity" : nullptr;
    const bool rejected = rejection != nullptr;
    suite.expect(!stack.hasSuspendedCoroutines() && !failure.empty() && call.settled() == rejected && machines.empty() &&
                     saved == 1 && validated == unsigned(scenario != Scenario::reject) &&
                     call.purchaseIssued() == sent && call.purchaseUnsent() == !sent &&
                     progress.accepted == unsigned(scenario == Scenario::accept) && !progress.ready &&
                     aws.nextExpected == aws.expected.size() && !call.takePurchasePermit(0),
                 "aws_bound_issue_once_or_hold");
    // Only a complete client error naming a code, or a server error naming
    // missing capacity, settles the purchase. Every other reply keeps the
    // outcome unknown and names nothing it echoed.
    String expected;
    if (rejected)
    {
      expected.assign("aws RunInstances rejected code="_ctv);
      expected.append(rejection);
    }
    else expected.assign("aws RunInstances dispatch failed or unconfirmed"_ctv);
    if (scenario != Scenario::accept && sent)
      suite.expect(failure.equals(expected),
                   rejected ? "aws_bound_definitive_rejection_settles" : "aws_bound_ambiguous_reply_stays_unsettled");
  }
}

enum class Instances : uint8_t { none, foreign, prodigy };

static void testAwsPreflightChecksProfileAndDryRuns(TestSuite& suite, Instances instances)
{
  FakeAwsElasticIaaS aws = {};
  aws.suite = &suite;

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::aws;
  runtime.providerScope = "us-east-1"_ctv;
  runtime.providerCredentialMaterial = "{\"accessKeyId\":\"a\",\"secretAccessKey\":\"b\"}"_ctv;
  runtime.aws.instanceProfileName = "prodigy-controller-profile"_ctv;
  aws.configureRuntimeEnvironment(runtime);

  FakeAwsElasticIaaS::ExpectedCall call = {};
  call.bodyContains = "Action=GetInstanceProfile"_ctv;
  call.response = "<GetInstanceProfileResponse><InstanceProfile><InstanceProfileName>prodigy-controller-profile</InstanceProfileName></InstanceProfile></GetInstanceProfileResponse>"_ctv;
  aws.expectedIAM.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeInstances"_ctv;
  const char *existing = instances == Instances::none ? "" :
      instances == Instances::foreign ?
          "<item><instancesSet><item><instanceId>i-foreign</instanceId></item></instancesSet></item>" :
          "<item><instancesSet><item><instanceId>i-foreign</instanceId></item>"
          "<item><instanceId>i-ours</instanceId><tagSet><item><key>app</key><value>prodigy</value></item></tagSet></item></instancesSet></item>";
  String instancesResponse = {};
  instancesResponse.append("<DescribeInstancesResponse><reservationSet>"_ctv);
  instancesResponse.append(existing, strlen(existing));
  instancesResponse.append("</reservationSet></DescribeInstancesResponse>"_ctv);
  call.response = std::move(instancesResponse);
  aws.expected.push_back(call);

  scriptAwsBootstrapPlacement(aws);

  call = {};
  call.bodyContains = "Action=AuthorizeSecurityGroupIngress"_ctv;
  call.httpStatus = 412;
  call.response = "<Response><Errors><Error><Code>DryRunOperation</Code><Message>Request would have succeeded, but DryRun flag is set.</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "IpPermissions.1.IpProtocol=-1"_ctv;
  call.httpStatus = 412;
  call.response = "<Response><Errors><Error><Code>DryRunOperation</Code><Message>Request would have succeeded, but DryRun flag is set.</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=CreateLaunchTemplate"_ctv;
  call.httpStatus = 412;
  call.response = "<Response><Errors><Error><Code>DryRunOperation</Code><Message>Request would have succeeded, but DryRun flag is set.</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeLaunchTemplates"_ctv;
  call.response = "<DescribeLaunchTemplatesResponse><launchTemplateSet/></DescribeLaunchTemplatesResponse>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=RunInstances"_ctv;
  call.httpStatus = 412;
  call.response = "<Response><Errors><Error><Code>DryRunOperation</Code><Message>Request would have succeeded, but DryRun flag is set.</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  if (instances == Instances::prodigy)
  {
    call = {};
    call.bodyContains = "Action=TerminateInstances&Version=2016-11-15&InstanceId.1=i-ours"_ctv;
    call.httpStatus = 412;
    call.response = "<Response><Errors><Error><Code>DryRunOperation</Code><Message>Request would have succeeded, but DryRun flag is set.</Message></Error></Errors></Response>"_ctv;
    aws.expected.push_back(call);
  }

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "ami-123"_ctv;
  config.providerMachineType = "t3.micro"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.configs.push_back(config);
  String notChecked = {};
  preflight.notChecked = &notChecked;

  String error = {};
  runClusterCreatePreflight(aws, preflight, error);
  suite.expect(error.size() == 0, "aws_preflight_profile_and_dryruns_success");
  suite.expect(aws.nextExpectedIAM == aws.expectedIAM.size(), "aws_preflight_profile_and_dryruns_consumed_iam_calls");
  suite.expect(aws.nextExpected == aws.expected.size(), "aws_preflight_profile_and_dryruns_consumed_ec2_calls");
  suite.expect(stringContains(notChecked, "TerminateInstances was not checked"_ctv) == (instances != Instances::prodigy),
               "aws_preflight_says_when_termination_was_not_checked");
}

static void testAwsPreflightListsDryRunFailures(TestSuite& suite)
{
  FakeAwsElasticIaaS aws = {};
  aws.suite = &suite;

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::aws;
  runtime.providerScope = "us-east-1"_ctv;
  runtime.providerCredentialMaterial = "{\"accessKeyId\":\"a\",\"secretAccessKey\":\"b\"}"_ctv;
  runtime.aws.instanceProfileName = "prodigy-controller-profile"_ctv;
  aws.configureRuntimeEnvironment(runtime);

  FakeAwsElasticIaaS::ExpectedCall call = {};
  call.bodyContains = "Action=GetInstanceProfile"_ctv;
  call.response = "<GetInstanceProfileResponse><InstanceProfile><InstanceProfileName>prodigy-controller-profile</InstanceProfileName></InstanceProfile></GetInstanceProfileResponse>"_ctv;
  aws.expectedIAM.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeInstances"_ctv;
  call.response = "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"_ctv;
  aws.expected.push_back(call);

  scriptAwsBootstrapPlacement(aws);

  call = {};
  call.bodyContains = "Action=AuthorizeSecurityGroupIngress"_ctv;
  call.httpStatus = 403;
  call.response = "<Response><Errors><Error><Message>ssh ingress unauthorized</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "IpPermissions.1.IpProtocol=-1"_ctv;
  call.httpStatus = 403;
  call.response = "<Response><Errors><Error><Message>mesh ingress unauthorized</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=CreateLaunchTemplate"_ctv;
  call.httpStatus = 403;
  call.response = "<Response><Errors><Error><Message>template create unauthorized</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=DescribeLaunchTemplates"_ctv;
  call.response = "<DescribeLaunchTemplatesResponse><launchTemplateSet/></DescribeLaunchTemplatesResponse>"_ctv;
  aws.expected.push_back(call);

  call = {};
  call.bodyContains = "Action=RunInstances"_ctv;
  call.httpStatus = 403;
  call.response = "<Response><Errors><Error><Message>run unauthorized</Message></Error></Errors></Response>"_ctv;
  aws.expected.push_back(call);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "ami-123"_ctv;
  config.providerMachineType = "t3.micro"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(aws, preflight, error);
  suite.expect(error.size() > 0, "aws_preflight_dryrun_failures_rejected");
  suite.expect(stringContains(error, "AuthorizeSecurityGroupIngress(ssh)"_ctv), "aws_preflight_dryrun_failures_lists_ssh");
  suite.expect(stringContains(error, "AuthorizeSecurityGroupIngress(mesh)"_ctv), "aws_preflight_dryrun_failures_lists_mesh");
  suite.expect(stringContains(error, "CreateLaunchTemplate"_ctv), "aws_preflight_dryrun_failures_lists_template_create");
  suite.expect(stringContains(error, "RunInstances"_ctv), "aws_preflight_dryrun_failures_lists_run");
  suite.expect(aws.nextExpectedIAM == aws.expectedIAM.size(), "aws_preflight_dryrun_failures_consumed_iam_calls");
  suite.expect(aws.nextExpected == aws.expected.size(), "aws_preflight_dryrun_failures_consumed_ec2_calls");
}

static void testGcpPreflightRequiresServiceAccount(TestSuite& suite)
{
  GcpBrainIaaS gcp = {};

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::gcp;
  runtime.providerScope = "projects/test-project/zones/us-central1-a"_ctv;
  runtime.providerCredentialMaterial = "test-token"_ctv;
  gcp.configureRuntimeEnvironment(runtime);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "projects/debian-cloud/global/images/family/debian-12"_ctv;
  config.providerMachineType = "e2-small"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(gcp, preflight, error);
  suite.expect(error.size() > 0, "gcp_preflight_requires_service_account_rejected");
  suite.expect(stringContains(error, "serviceAccountEmail"_ctv), "gcp_preflight_requires_service_account_reason");
}

static void testAzurePreflightRequiresManagedIdentity(TestSuite& suite)
{
  FakeAzureElasticIaaS azure = {};

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::azure;
  runtime.providerScope = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/locations/eastus"_ctv;
  runtime.providerCredentialMaterial = "test-token"_ctv;
  azure.configureRuntimeEnvironment(runtime);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "Canonical:ubuntu-24_04-lts:server:latest"_ctv;
  config.providerMachineType = "Standard_B1s"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(azure, preflight, error);
  suite.expect(error.size() > 0, "azure_preflight_requires_identity_rejected");
  suite.expect(stringContains(error, "managedIdentity"_ctv), "azure_preflight_requires_identity_reason");
}

static void testAzurePreflightChecksPermissions(TestSuite& suite)
{
  FakeAzureElasticIaaS azure = {};
  azure.suite = &suite;

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::azure;
  runtime.providerScope = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/locations/eastus"_ctv;
  runtime.providerCredentialMaterial = "test-token"_ctv;
  azure.configureRuntimeEnvironment(runtime);

  FakeAzureElasticIaaS::ExpectedCall call = {};
  call.method = "GET"_ctv;
  call.urlContains = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Authorization/permissions?api-version=2022-04-01"_ctv;
  call.response = "{\"value\":[{\"actions\":[\"*\"],\"notActions\":[]}]}"_ctv;
  azure.expected.push_back(call);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "Canonical:ubuntu-24_04-lts:server:latest"_ctv;
  config.providerMachineType = "Standard_B1s"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.azureManagedIdentityResourceID = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/prodigy-controller"_ctv;
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(azure, preflight, error);
  suite.expect(error.size() == 0, "azure_preflight_permissions_success");
  suite.expect(azure.nextExpected == azure.expected.size(), "azure_preflight_permissions_consumed_calls");
}

static void testAzurePreflightHonorsNotActions(TestSuite& suite)
{
  FakeAzureElasticIaaS azure = {};
  azure.suite = &suite;

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::azure;
  runtime.providerScope = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/locations/eastus"_ctv;
  runtime.providerCredentialMaterial = "test-token"_ctv;
  azure.configureRuntimeEnvironment(runtime);

  FakeAzureElasticIaaS::ExpectedCall call = {};
  call.method = "GET"_ctv;
  call.urlContains = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Authorization/permissions?api-version=2022-04-01"_ctv;
  call.response = "{\"value\":[{\"actions\":[\"*\"],\"notActions\":[\"Microsoft.Authorization/*/write\"]}]}"_ctv;
  azure.expected.push_back(call);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "Canonical:ubuntu-24_04-lts:server:latest"_ctv;
  config.providerMachineType = "Standard_B1s"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.azureManagedIdentityResourceID = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/prodigy-controller"_ctv;
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(azure, preflight, error);
  suite.expect(error.size() > 0, "azure_preflight_not_actions_rejected");
  suite.expect(stringContains(error, "roleAssignments/write"_ctv), "azure_preflight_not_actions_reason");
  suite.expect(azure.nextExpected == azure.expected.size(), "azure_preflight_not_actions_consumed_calls");
}

static void testAzurePreflightAcceptsAbsentPermissionLists(TestSuite& suite)
{
  for (const bool grants : {true, false})
  {
    FakeAzureElasticIaaS azure = {};
    azure.suite = &suite;

    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::azure;
    runtime.providerScope = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/locations/eastus"_ctv;
    runtime.providerCredentialMaterial = "test-token"_ctv;
    azure.configureRuntimeEnvironment(runtime);

    FakeAzureElasticIaaS::ExpectedCall call = {};
    call.method = "GET"_ctv;
    call.urlContains = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Authorization/permissions?api-version=2022-04-01"_ctv;
    if (grants)
    {
      call.response = "{\"value\":[{\"actions\":[\"*\"]}]}"_ctv;
    }
    else
    {
      call.response = "{\"value\":[{\"dataActions\":[\"*\"]}]}"_ctv;
    }
    azure.expected.push_back(call);

    MachineConfig config = {};
    config.kind = MachineConfig::MachineKind::vm;
    config.vmImageURI = "Canonical:ubuntu-24_04-lts:server:latest"_ctv;
    config.providerMachineType = "Standard_B1s"_ctv;
    BrainIaaSClusterCreatePreflight preflight = {};
    preflight.azureManagedIdentityResourceID = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/prodigy-controller"_ctv;
    preflight.configs.push_back(config);

    String error = {};
    runClusterCreatePreflight(azure, preflight, error);
    suite.expect(stringContains(error, "roleAssignments/write"_ctv) != grants,
                 grants ? "azure_preflight_absent_not_actions_excludes_nothing" :
                          "azure_preflight_absent_actions_grants_nothing");
  }
}

static void testAzurePreflightListsMissingPermissions(TestSuite& suite)
{
  FakeAzureElasticIaaS azure = {};
  azure.suite = &suite;

  ProdigyRuntimeEnvironmentConfig runtime = {};
  runtime.kind = ProdigyEnvironmentKind::azure;
  runtime.providerScope = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Network/locations/eastus"_ctv;
  runtime.providerCredentialMaterial = "test-token"_ctv;
  azure.configureRuntimeEnvironment(runtime);

  FakeAzureElasticIaaS::ExpectedCall call = {};
  call.method = "GET"_ctv;
  call.urlContains = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Authorization/permissions?api-version=2022-04-01"_ctv;
  call.response = "{\"value\":[{\"actions\":[\"Microsoft.Compute/virtualMachines/read\"],\"notActions\":[]}]}"_ctv;
  azure.expected.push_back(call);

  MachineConfig config = {};
  config.kind = MachineConfig::MachineKind::vm;
  config.vmImageURI = "Canonical:ubuntu-24_04-lts:server:latest"_ctv;
  config.providerMachineType = "Standard_B1s"_ctv;
  BrainIaaSClusterCreatePreflight preflight = {};
  preflight.azureManagedIdentityResourceID = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/prodigy-controller"_ctv;
  preflight.configs.push_back(config);

  String error = {};
  runClusterCreatePreflight(azure, preflight, error);
  suite.expect(error.size() > 0, "azure_preflight_missing_permissions_rejected");
  suite.expect(stringContains(error, "Microsoft.Authorization/roleAssignments/write"_ctv), "azure_preflight_missing_permissions_lists_role_assignment_write");
  suite.expect(stringContains(error, "Microsoft.Compute/virtualMachines/write"_ctv), "azure_preflight_missing_permissions_lists_vm_write");
  suite.expect(stringContains(error, "Microsoft.Network/virtualNetworks/write"_ctv), "azure_preflight_missing_permissions_lists_vnet_write");
  suite.expect(azure.nextExpected == azure.expected.size(), "azure_preflight_missing_permissions_consumed_calls");
}

static void testUnprovenElasticProvidersFailClosed(TestSuite& suite)
{
  FakeAwsElasticIaaS aws;
  FakeAzureElasticIaaS azure;
  suite.expect(aws.supportsTransactionalElasticAddresses() == false,
               "aws_transactional_elastic_addresses_fail_closed");
  suite.expect(azure.supportsTransactionalElasticAddresses() == false,
               "azure_transactional_elastic_addresses_fail_closed");
}

// A Brain restart or master change leaves the journaled plan to a provider
// object that has run no elastic operation of its own.
static void testGcpNewMasterAcceptsJournaledElasticPlan(TestSuite& suite)
{
  for (const bool configuredScope : {true, false})
  {
    ProdigyRuntimeEnvironmentConfig runtime = {};
    runtime.kind = ProdigyEnvironmentKind::gcp;
    if (configuredScope)
    {
      runtime.providerScope = "projects/test-project/zones/us-central1-a"_ctv;
    }
    runtime.providerCredentialMaterial = "test-token"_ctv;
    FakeGcpElasticIaaS oldMaster;
    FakeGcpElasticIaaS newMaster;
    for (FakeGcpElasticIaaS *gcp : {&oldMaster, &newMaster})
    {
      ProdigyProviderServices services = {};
      services.http = {gcp, [](void *, ProdigyHostHttpOperation::Request&&, ProdigyHostHttpOperation::Callback) {
                         return ProdigyHostHttpOperation::Ticket {};
                       },
                       [](void *, ProdigyHostHttpOperation::Ticket) { return true; }};
      gcp->configureProviderServices(services);
      gcp->configureRuntimeEnvironment(runtime);
    }

    ProviderElasticAddressRequest request;
    request.cloudID.assign("42"_ctv);
    request.family = ExternalAddressFamily::ipv4;
    request.intent = ElasticPrefixIntent::create;
    request.deliveryPrefix.network = IPAddress("10.0.0.4", false);
    request.deliveryPrefix.cidr = 32;
    const uint128_t nonce = 0x1234;
    ProviderElasticAddressPlan plan;
    String failure;
    CoroutineStack prepareStack;
    oldMaster.prepareProviderElasticAddress(&prepareStack, request, nonce, plan, failure);
    suite.expect(prepareStack.hasSuspendedCoroutines() == false && failure.empty() &&
                     oldMaster.validateProviderElasticAddressPlan(plan, request, nonce),
                 "gcp_elastic_plan_validates_on_the_master_that_prepared_it");

    bytell_hash_set<Machine *> machines;
    CoroutineStack inventoryStack;
    newMaster.getMachines(&inventoryStack, {}, machines, failure);
    suite.expect(inventoryStack.hasSuspendedCoroutines() == false && machines.empty() &&
                     newMaster.validateProviderElasticAddressPlan(plan, request, nonce),
                 configuredScope ? "gcp_elastic_plan_validates_on_a_new_master" :
                                   "gcp_elastic_plan_validates_on_a_new_master_with_metadata_zone");

    CoroutineStack compensateStack;
    newMaster.compensateProviderElasticAddress(&compensateStack, plan, failure);
    suite.expect(compensateStack.hasSuspendedCoroutines() == false && failure.empty(),
                 "gcp_elastic_plan_compensates_on_a_new_master");

    runtime.providerScope = "projects/test-project/zones/europe-west1-b"_ctv;
    newMaster.configureRuntimeEnvironment(runtime);
    CoroutineStack movedStack;
    newMaster.getMachines(&movedStack, {}, machines, failure);
    suite.expect(newMaster.validateProviderElasticAddressPlan(plan, request, nonce) == false,
                 "gcp_elastic_plan_of_another_region_stays_refused");
  }
}

static void testAwsInventoryCompleteness(TestSuite& suite)
{
  const String empty = "<DescribeInstancesResponse><reservationSet/></DescribeInstancesResponse>"_ctv;
  const String row = "<item><metadata><instanceId>i-other</instanceId><instanceType>other</instanceType>"
                     "<availabilityZone>elsewhere</availabilityZone></metadata><instanceId>i-a</instanceId><instanceType>type-a</instanceType>"
                     "<instanceState><name>running</name></instanceState>"
                     "<placement><availabilityZone>test-a</availabilityZone></placement></item>"_ctv;
  auto page = [&](const String& tail, const String& continuation)
  {
    String xml;
    xml.append("<DescribeInstancesResponse><reservationSet><item><instancesSet>"_ctv);
    xml.append(row);
    xml.append(tail);
    xml.append("</instancesSet></item></reservationSet>"_ctv);
    xml.append(continuation);
    xml.append("</DescribeInstancesResponse>"_ctv);
    return xml;
  };
  auto check = [&](const String& first, const String& second, bool success, uint32_t count, const char *label)
  {
    FakeAwsElasticIaaS aws = {};
    aws.suite = &suite;
    aws.expected.push_back({"Action=DescribeInstances"_ctv, 200, true, first});
    if (!second.empty()) aws.expected.push_back({"NextToken=more"_ctv, 200, true, second});
    CoroutineStack coro = {};
    bytell_hash_set<Machine *> machines;
    String failure;
    aws.getMachines(&coro, {}, machines, failure);
    while (coro.hasSuspendedCoroutines()) coro.co_consume();
    suite.expect(failure.empty() == success && machines.size() == count &&
                     aws.nextExpected == aws.expected.size(), label);
    for (Machine *machine : machines)
    {
      suite.expect(machine->cloudID == "i-a"_ctv && machine->type == "type-a"_ctv && machine->zone == "test-a"_ctv,
                   "aws_inventory_uses_direct_identity");
      delete machine;
    }
  };
  const String expected = "fixture-native"_ctv;
  auto matches = [&](const String& echo, bool launch)
  {
    String xml;
    if (launch) xml.append("<RunInstancesResponse><instancesSet><item>"_ctv);
    else xml.append("<DescribeInstancesResponse><reservationSet><item><instancesSet><item>"_ctv);
    xml.append("<instanceId>i-a</instanceId><instanceType>type-a</instanceType><instanceState><name>running</name></instanceState>"
               "<placement><availabilityZone>test-a</availabilityZone></placement>"_ctv);
    xml.append(echo);
    if (launch) xml.append("</item></instancesSet></RunInstancesResponse>"_ctv);
    else xml.append("</item></instancesSet></item></reservationSet></DescribeInstancesResponse>"_ctv);
    AwsInstanceInventory inventory;
    inventory.launchResponse = launch;
    inventory.expectedToken = &expected;
    Vector<String> blocks;
    return awsCollectSetItemBlocks(xml, "instancesSet", blocks, &inventory) && inventory.identities.size() == 1;
  };
  for (bool launch : {false, true})
  {
    suite.expect(matches("<clientToken>fixture-native</clientToken>"_ctv, launch), "aws_native_echo");
    suite.expect(!matches("<clientToken>other</clientToken>"_ctv, launch), "aws_wrong_native_echo");
    suite.expect(!matches("<clientToken>fixture-native</clientToken><clientToken>fixture-native</clientToken>"_ctv, launch),
                 "aws_duplicate_native_echo");
    suite.expect(matches({}, launch) == launch, "aws_inventory_requires_native_echo");
  }
  suite.expect(!matches("<metadata><clientToken>fixture-native</clientToken></metadata>"_ctv, false),
               "aws_nested_echo_is_not_native");
  const String more = page({}, "<nextToken>more</nextToken>"_ctv);
  check(empty, {}, true, 0, "aws_inventory_empty");
  check(more, empty, true, 1, "aws_inventory_complete");
  check(page({}, "<nextToken>more"_ctv), {}, false, 0, "aws_inventory_truncated_token");
  check(more, page("<item>"_ctv, {}), false, 0, "aws_inventory_partial_later_page");
  check(more, page({}, {}), false, 0, "aws_inventory_duplicate_across_pages");
}

int main(void)
{
  if (prodigyTestSelectorsKnown("PRODIGY_TEST_ONLY", {"aws-failed-purchase"}) == false) return 2;
  TestSuite suite = {};

  if (const char *only = std::getenv("PRODIGY_TEST_ONLY"); only && std::strcmp(only, "aws-failed-purchase") == 0)
  {
    testAwsFailedLaunchDoesNotResubmit(suite);
    testAwsBoundPurchase(suite);
    testAwsInventoryCompleteness(suite);
    std::fprintf(stderr, "SUMMARY: failed=%d\n", suite.failed);
    return suite.failed == 0 ? 0 : 1;
  }

  testAwsParseProcessCredentialMaterial(suite);
  testAwsParseMetadataCredentialMaterial(suite);
  testAwsPreflightRequiresInstanceProfile(suite);
  testAwsFailedLaunchDoesNotResubmit(suite);
  testAwsLaunchResizesRootVolume(suite);
  testAwsBoundPurchase(suite);
  testAwsInventoryCompleteness(suite);
  for (const Instances instances : {Instances::none, Instances::foreign, Instances::prodigy})
  {
    testAwsPreflightChecksProfileAndDryRuns(suite, instances);
  }
  testAwsPreflightListsDryRunFailures(suite);
  testGcpPreflightRequiresServiceAccount(suite);
  testGcpNewMasterAcceptsJournaledElasticPlan(suite);
  testAzurePreflightRequiresManagedIdentity(suite);
  testAzurePreflightChecksPermissions(suite);
  testAzurePreflightHonorsNotActions(suite);
  testAzurePreflightAcceptsAbsentPermissionLists(suite);
  testAzurePreflightListsMissingPermissions(suite);
  testUnprovenElasticProvidersFailClosed(suite);

  std::fprintf(stderr, "SUMMARY: failed=%d\n", suite.failed);
  return suite.failed == 0 ? 0 : 1;
}
