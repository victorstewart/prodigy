#include <prodigy/iaas/vultr/vultr.h>

#include <cstdio>

class TestSuite
{
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (!condition)
    {
      std::fprintf(stderr, "FAIL: %s\n", name);
      ++failed;
    }
  }
};

class FakeHttp
{
public:

  MultiCurlClient::Request request;
  MultiCurlClient::Callback callback;
  MultiCurlClient::Ticket ticket {41, 7};

  static MultiCurlClient::Ticket submit(void *context,
                                        MultiCurlClient::Request&& request,
                                        MultiCurlClient::Callback callback)
  {
    FakeHttp& http = *static_cast<FakeHttp *>(context);
    http.request = std::move(request);
    http.callback = callback;
    return http.ticket;
  }

  static bool cancel(void *, MultiCurlClient::Ticket)
  {
    return true;
  }

  ProdigyHostHttpSubmission submission(void)
  {
    return {this, submit, cancel};
  }

  void complete(void)
  {
    MultiCurlClient::Result result;
    result.status = MultiCurlClient::Status::success;
    result.statusCode = 202;
    result.body.assign("accepted"_ctv);
    callback.function(callback.context, ticket, std::move(result));
  }
};

class FakeDelay
{
public:

  TimeoutPacket *packet = nullptr;

  static void queue(void *context, TimeoutPacket *packet)
  {
    static_cast<FakeDelay *>(context)->packet = packet;
  }

  static void cancel(void *, TimeoutPacket *)
  {}

  ProdigyHostDelayOperation::Submission submission(void)
  {
    return {this, queue, cancel};
  }

  void complete(void)
  {
    TimeoutPacket *completed = packet;
    packet = nullptr;
    completed->dispatcher->dispatchTimeout(completed);
  }
};

class Probe
{
public:

  CoroutineStack stack;
  VultrHttpTransport& transport;
  MultiCurlClient::Result result;
  bool requestComplete = false;
  bool delayComplete = false;

  explicit Probe(VultrHttpTransport& requestedTransport)
      : transport(requestedTransport)
  {}

  void request(void)
  {
    const String url = "https://api.vultr.com/v2/instances/id"_ctv;
    const String body = "{}"_ctv;
    result = co_await transport.send(
        &stack, transport.request(MultiCurlClient::Method::patch, url, &body));
    requestComplete = true;
  }

  void delay(void)
  {
    delayComplete = co_await transport.wait(&stack, std::chrono::microseconds(1234));
  }
};

static const String *header(const MultiCurlClient::Request& request, const String& name)
{
  for (const MultiCurlClient::Header& candidate : request.headers)
  {
    if (candidate.name == name)
    {
      return &candidate.value;
    }
  }
  return nullptr;
}

int main(void)
{
  TestSuite suite;
  FakeHttp http;
  FakeDelay delay;
  String credential;
  credential.assign("vultr-secret"_ctv);
  VultrHttpTransport transport(http.submission(),
                               delay.submission(),
                               MultiCurlClient::Clock::now() + std::chrono::minutes(1),
                               credential);
  Probe probe(transport);

  probe.request();
  const String *authorization = header(http.request, "Authorization"_ctv);
  suite.expect(probe.requestComplete == false &&
                   http.request.method == MultiCurlClient::Method::patch,
               "vultr_request_suspends_on_injected_http");
  suite.expect(http.request.originPolicy.requiredScheme == "https"_ctv &&
                   http.request.originPolicy.requiredHost == "api.vultr.com"_ctv &&
                   http.request.originPolicy.requiredService == "443"_ctv &&
                   http.request.responseBytes == VultrHttpTransport::maximumResponseBytes,
               "vultr_request_enforces_bounded_exact_origin");
  suite.expect(authorization && *authorization == "Bearer vultr-secret"_ctv &&
                   http.request.body == "{}"_ctv,
               "vultr_request_owns_bearer_header_and_body");
  http.complete();
  suite.expect(probe.requestComplete && VultrHttpTransport::succeeded(probe.result) &&
                   probe.result.body == "accepted"_ctv,
               "vultr_request_resumes_on_terminal_callback");

  probe.delay();
  suite.expect(probe.delayComplete == false && delay.packet,
               "vultr_wait_uses_injected_ring_delay");
  delay.complete();
  suite.expect(probe.delayComplete, "vultr_wait_resumes_on_timeout");

  const String currentClusterTag = "prodigy-cluster-0xceeb1c637962329d459ff49553b49f24"_ctv;
  Vector<String> tags = {};
  for (uint32_t i = 0; i < 48; ++i)
  {
    String historic = {};
    historic.assign("prodigy-cluster-0x00000000000000000000000000000000"_ctv);
    constexpr char hex[] = "0123456789abcdef";
    historic[18] = '1';
    historic[historic.size() - 1] = hex[i & 0xf];
    historic[historic.size() - 2] = hex[(i >> 4) & 0xf];
    tags.push_back(std::move(historic));
  }
  tags.push_back("prodigy"_ctv);
  tags.push_back("prodigy"_ctv);
  tags.push_back(currentClusterTag);
  tags.push_back(currentClusterTag);
  tags.push_back("owner=platform"_ctv);
  tags.push_back("prodigy-custom-user-tag"_ctv);
  tags.push_back("prodigy-cluster-ceeb1c637962329d459ff49553b49f24"_ctv);
  tags.push_back("prodigy-cluster-0xCEEB1C637962329D459FF49553B49F24"_ctv);
  tags.push_back("prodigy-cluster-0x00ceeb1c637962329d459ff49553b49f24"_ctv);
  tags.push_back("prodigy-cluster-0123"_ctv);
  tags.push_back("prodigy-cluster-0x00000000000000000000000000000000-extra"_ctv);

  VultrMachineTagReconciliation reconciled = vultrReconcileMachineTags(tags, currentClusterTag);
  suite.expect(reconciled.totalTagCount == 59 && reconciled.historicalProdigyClusterTagCount == 48 &&
                   reconciled.prodigyTagCount == 2 && reconciled.currentClusterTagCount == 2 &&
                   reconciled.alreadyCanonical() == false,
               "vultr_membership_reconciliation_counts_only_exact_product_history");
  suite.expect(reconciled.retainedTags.size() == 7 && reconciled.retainedTags[0] == "owner=platform"_ctv &&
                   reconciled.retainedTags[1] == "prodigy-custom-user-tag"_ctv &&
                   reconciled.retainedTags[2] == "prodigy-cluster-ceeb1c637962329d459ff49553b49f24"_ctv &&
                   reconciled.retainedTags[3] == "prodigy-cluster-0xCEEB1C637962329D459FF49553B49F24"_ctv &&
                   reconciled.retainedTags[4] == "prodigy-cluster-0x00ceeb1c637962329d459ff49553b49f24"_ctv &&
                   reconciled.retainedTags[5] == "prodigy-cluster-0123"_ctv &&
                   reconciled.retainedTags[6] == "prodigy-cluster-0x00000000000000000000000000000000-extra"_ctv,
               "vultr_membership_reconciliation_preserves_custom_and_malformed_lookalikes");
  reconciled.retainedTags.push_back("prodigy"_ctv);
  reconciled.retainedTags.push_back(currentClusterTag);
  VultrMachineTagReconciliation rerun = vultrReconcileMachineTags(reconciled.retainedTags, currentClusterTag);
  std::string_view currentClusterTagView(reinterpret_cast<const char *>(currentClusterTag.data()), currentClusterTag.size());
  suite.expect(rerun.alreadyCanonical() && rerun.retainedTags.size() == 7 &&
                   vultrIsProdigyClusterMembershipTag(currentClusterTagView) &&
                   vultrIsProdigyClusterMembershipTag("prodigy-cluster-0xCEEB1C637962329D459FF49553B49F24") == false &&
                   vultrIsProdigyClusterMembershipTag("prodigy-cluster-ceeb1c637962329d459ff49553b49f24") == false &&
                   vultrIsProdigyClusterMembershipTag("prodigy-cluster-0x00ceeb1c637962329d459ff49553b49f24") == false &&
                   rerun.prodigyTagCount == 1 && rerun.currentClusterTagCount == 1,
               "vultr_membership_reconciliation_is_idempotent_after_exact_replacement");

  {
    Vector<String> retiringInput = {};
    retiringInput.push_back("prodigy"_ctv);
    retiringInput.push_back("owner=platform"_ctv);
    retiringInput.push_back("prodigy-cluster-0x1234"_ctv);
    retiringInput.push_back("prodigy-cluster-0x5678"_ctv);
    retiringInput.push_back("prodigy-cluster-0x1234"_ctv);
    retiringInput.push_back("prodigy-cluster-1234"_ctv);
    Vector<String> retired = {};
    suite.expect(vultrRetireMachineMembershipTag(retiringInput, "prodigy-cluster-0x1234"_ctv, retired) &&
                     retired.size() == 4 && retired[0] == "prodigy"_ctv && retired[1] == "owner=platform"_ctv &&
                     retired[2] == "prodigy-cluster-0x5678"_ctv && retired[3] == "prodigy-cluster-1234"_ctv,
                 "vultr_membership_retirement_removes_only_departing_exact_canonical_tag");
    Vector<String> secondPass = {};
    suite.expect(vultrRetireMachineMembershipTag(retired, "prodigy-cluster-0x1234"_ctv, secondPass) &&
                     vultrExactMachineTagsMatch(secondPass, retired),
                 "vultr_membership_retirement_is_idempotent_when_departing_tag_already_absent");
    Vector<String> finalOwner = {};
    finalOwner.push_back("prodigy"_ctv);
    finalOwner.push_back("prodigy-cluster-0x1234"_ctv);
    finalOwner.push_back("keep"_ctv);
    suite.expect(vultrRetireMachineMembershipTag(finalOwner, "prodigy-cluster-0x1234"_ctv, secondPass) &&
                     secondPass.size() == 1 && secondPass[0] == "keep"_ctv,
                 "retiring_the_last_membership_releases_its_base_tag");
    Vector<String> noClaim = {};
    noClaim.push_back("prodigy"_ctv);
    noClaim.push_back("keep"_ctv);
    suite.expect(vultrRetireMachineMembershipTag(noClaim, "prodigy-cluster-0x1234"_ctv, secondPass) &&
                     vultrExactMachineTagsMatch(secondPass, noClaim),
                 "retirement_without_the_departing_membership_preserves_other_tags");
    suite.expect(vultrRetireMachineMembershipTag(retiringInput, "prodigy-cluster-0x0012"_ctv, secondPass) == false &&
                     vultrRetireMachineMembershipTag(retiringInput, "prodigy-cluster-1234"_ctv, secondPass) == false,
                 "vultr_membership_retirement_rejects_noncanonical_or_padded_departing_tag");
  }

  simdjson::dom::parser tagParser;
  simdjson::dom::element malformedTagDocument;
  simdjson::dom::element validEmptyTagDocument;
  Vector<String> parsedTags = {};
  std::string malformedJSON = "{\"tags\":[\"custom\",7]}";
  std::string emptyJSON = "{\"tags\":[]}";
  bool malformedParsed = tagParser.parse(malformedJSON).get(malformedTagDocument) == simdjson::SUCCESS &&
                         vultrExtractStringMachineTags(malformedTagDocument, parsedTags);
  bool emptyParsed = tagParser.parse(emptyJSON).get(validEmptyTagDocument) == simdjson::SUCCESS &&
                     vultrExtractStringMachineTags(validEmptyTagDocument, parsedTags) && parsedTags.size() == 0;
  suite.expect(malformedParsed == false && emptyParsed,
               "vultr_membership_reconciliation_fails_closed_for_nonstring_provider_tags");
  return suite.failed == 0 ? 0 : 1;
}
