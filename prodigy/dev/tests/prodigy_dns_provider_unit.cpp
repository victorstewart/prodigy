// DNS provider back ends against recorded responses. The recording providers
// answer every request synchronously, so no operation suspends and no ring is
// needed.
#include <prodigy/dns.providers.h>

#include <cstdio>
#include <string_view>

class TestSuite
{
public:

   int failed = 0;

   void expect(bool condition, const char *name)
   {
      basics_log("%s: %s\n", condition ? "PASS" : "FAIL", name);
      if (condition == false)
      {
         std::fprintf(stderr, "FAIL: %s\n", name);
      }
      failed += condition ? 0 : 1;
   }
};

static bool contains(const String& haystack, const char *needle)
{
   std::string_view view(reinterpret_cast<const char *>(haystack.data()), size_t(haystack.size()));
   return view.find(needle) != std::string_view::npos;
}

class CapturedRequest
{
public:

   MultiCurlClient::Method method = MultiCurlClient::Method::get;
   String url;
   String body;
};

template <class Provider>
class RecordingHTTPProvider final : public Provider
{
public:

   Vector<CapturedRequest> requests;
   Vector<String> responses;

protected:

   ProdigyHostTask<bool> sendHTTP(CoroutineStack *, ProdigyDNSHTTPRequest& request, String& response, long& httpCode, String& failure) override
   {
      CapturedRequest captured = {};
      captured.method = request.method;
      captured.url = request.url;
      captured.body = request.body;
      const uint64_t index = requests.size();
      requests.push_back(captured);
      response = index < responses.size() ? responses[index] : String("{}"_ctv);
      httpCode = 200;
      failure.clear();
      co_return true;
   }
};

class RecordingRoute53Provider final : public Route53DNSProvider
{
public:

   Vector<CapturedRequest> requests;
   Vector<String> responses;

protected:

   ProdigyHostTask<bool> sendAWS(CoroutineStack *,
                                 MultiCurlClient::Method method,
                                 const AwsHttpRequest::Target& target,
                                 const AwsCredentialMaterial&,
                                 const String *requestBody,
                                 String& response,
                                 long& httpCode,
                                 String& failure) override
   {
      CapturedRequest captured = {};
      captured.method = method;
      captured.url = target.path;
      captured.body = requestBody ? *requestBody : String();
      const uint64_t index = requests.size();
      requests.push_back(captured);
      response = index < responses.size() ? responses[index] : String("<ok/>"_ctv);
      httpCode = 200;
      failure.clear();
      co_return true;
   }
};

template <class Operation>
static bool runSynchronously(Operation&& operation)
{
   CoroutineStack coroutine = {};
   bool complete = false;
   bool success = false;
   [&]() -> void {
      success = co_await operation(&coroutine);
      complete = true;
   }();
   return complete && success;
}

enum class Op
{
   upsert,
   remove,
   presentTXT,
   cleanupTXT
};

template <class Provider>
static bool run(Provider& provider, Op op, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, String& failure)
{
   return runSynchronously([&](CoroutineStack *coro) {
      switch (op)
      {
         case Op::upsert:
            return provider.upsert(coro, record, credential, failure);
         case Op::remove:
            return provider.remove(coro, record, credential, failure);
         case Op::presentTXT:
            return provider.presentTXT(coro, record, credential, failure);
         case Op::cleanupTXT:
            break;
      }
      return provider.cleanupTXT(coro, record, credential, failure);
   });
}

static ProdigyDNSRecordBinding txtRecord(const char *provider, const char *zone)
{
   ProdigyDNSRecordBinding record = {};
   record.provider.assign(provider);
   record.zone.assign(zone);
   record.name = "_acme-challenge.api.example.com."_ctv;
   record.type = "TXT"_ctv;
   record.values.push_back("token-1"_ctv);
   record.ttl = 60;
   return record;
}

// Route53 deletes a record set only when the request matches it exactly, TTL
// included. A last-value cleanup of a set whose TTL differs from the binding's
// must name the live TTL, or it fails on every retry.
static void testRoute53DeleteUsesLiveTTL(TestSuite& suite)
{
   const ProdigyDNSRecordBinding record = txtRecord("route53", "/hostedzone/Z123");
   ApiCredential credential = {};
   credential.material = "AKIA:SECRET"_ctv;
   String failure;

   RecordingRoute53Provider provider = {};
   provider.responses.push_back("<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.api.example.com.</Name><Type>TXT</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>\"token-1\"</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>"_ctv);
   const bool ok = run(provider, Op::cleanupTXT, record, credential, failure);
   suite.expect(ok && provider.requests.size() == 2 &&
                    contains(provider.requests[1].body, "<Action>DELETE</Action>") &&
                    contains(provider.requests[1].body, "<TTL>300</TTL>"),
                "dns_provider_route53_txt_delete_names_live_ttl");
}

// Route53 returns record text XML-escaped. A value holding '&' must still
// match the binding and be written back escaped exactly once.
static void testRoute53DecodesXMLText(TestSuite& suite)
{
   ProdigyDNSRecordBinding record = txtRecord("route53", "/hostedzone/Z123");
   ApiCredential credential = {};
   credential.material = "AKIA:SECRET"_ctv;
   String failure;

   RecordingRoute53Provider cleanup = {};
   record.values.clear();
   record.values.push_back("a&b"_ctv);
   cleanup.responses.push_back("<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.api.example.com.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>&quot;a&amp;b&quot;</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>"_ctv);
   suite.expect(run(cleanup, Op::cleanupTXT, record, credential, failure) &&
                    cleanup.requests.size() == 2 &&
                    contains(cleanup.requests[1].body, "<Action>DELETE</Action>"),
                "dns_provider_route53_cleanup_matches_escaped_value");

   RecordingRoute53Provider present = {};
   record.values.clear();
   record.values.push_back("token-1"_ctv);
   present.responses.push_back("<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.api.example.com.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>\"x&amp;y\"</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>"_ctv);
   suite.expect(run(present, Op::presentTXT, record, credential, failure) &&
                    present.requests.size() == 2 &&
                    contains(present.requests[1].body, "<Value>&quot;x&amp;y&quot;</Value>") &&
                    contains(present.requests[1].body, "&amp;amp;") == false,
                "dns_provider_route53_present_preserves_sibling_without_double_escape");

   RecordingRoute53Provider malformed = {};
   malformed.responses.push_back("<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>_acme-challenge.api.example.com.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>\"x&bogus;\"</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>"_ctv);
   suite.expect(run(malformed, Op::presentTXT, record, credential, failure) == false &&
                    malformed.requests.size() == 1,
                "dns_provider_route53_rejects_unknown_entity");
}

// Cloud DNS applies a deletion only when it matches the live rrset exactly,
// TTL included.
static void testGcpDeletionsUseLiveTTL(TestSuite& suite)
{
   ProdigyDNSRecordBinding record = txtRecord("gcp-cloud-dns", "prod-zone");
   ApiCredential credential = {};
   credential.material = "token"_ctv;
   credential.metadata["project"_ctv] = "proj"_ctv;
   String failure;

   RecordingHTTPProvider<GcpCloudDNSProvider> present = {};
   present.responses.push_back("{\"rrsets\":[{\"name\":\"_acme-challenge.api.example.com.\",\"type\":\"TXT\",\"ttl\":300,\"rrdatas\":[\"\\\"old-token\\\"\"]}]}"_ctv);
   present.responses.push_back("{\"id\":\"change-1\"}"_ctv);
   const bool presented = run(present, Op::presentTXT, record, credential, failure);
   const String presentBody = present.requests.size() == 2 ? present.requests[1].body : String();
   suite.expect(presented && contains(presentBody, "\"deletions\":[{\"name\":\"_acme-challenge.api.example.com.\",\"type\":\"TXT\",\"ttl\":300,") &&
                    contains(presentBody, "\"additions\":[{\"name\":\"_acme-challenge.api.example.com.\",\"type\":\"TXT\",\"ttl\":60,"),
                "dns_provider_gcp_txt_deletion_names_live_ttl");

   RecordingHTTPProvider<GcpCloudDNSProvider> removeA = {};
   ProdigyDNSRecordBinding address = record;
   address.name = "api.example.com."_ctv;
   address.type = "A"_ctv;
   address.values.clear();
   address.values.push_back("203.0.113.10"_ctv);
   removeA.responses.push_back("{\"rrsets\":[{\"name\":\"api.example.com.\",\"type\":\"A\",\"ttl\":300,\"rrdatas\":[\"203.0.113.10\"]}]}"_ctv);
   removeA.responses.push_back("{\"id\":\"change-2\"}"_ctv);
   const bool removed = run(removeA, Op::remove, address, credential, failure);
   suite.expect(removed && removeA.requests.size() == 2 &&
                    contains(removeA.requests[1].body, "\"deletions\"") &&
                    contains(removeA.requests[1].body, "\"ttl\":300,"),
                "dns_provider_gcp_remove_names_live_ttl");

   RecordingHTTPProvider<GcpCloudDNSProvider> replace = {};
   replace.responses = removeA.responses;
   const bool replaced = run(replace, Op::upsert, address, credential, failure);
   const String body = replace.requests.size() == 2 ? replace.requests[1].body : String();
   suite.expect(replaced && contains(body, "\"deletions\":[{\"name\":\"api.example.com.\",\"type\":\"A\",\"ttl\":300,\"rrdatas\":[\"203.0.113.10\"]") &&
                    contains(body, "\"additions\":[{\"name\":\"api.example.com.\",\"type\":\"A\",\"ttl\":60,\"rrdatas\":[\"203.0.113.10\"]"),
                "dns_provider_gcp_upsert_replaces_live_ttl_atomically");

   RecordingHTTPProvider<GcpCloudDNSProvider> unchanged = {};
   unchanged.responses = removeA.responses;
   address.ttl = 300;
   suite.expect(run(unchanged, Op::upsert, address, credential, failure) && unchanged.requests.size() == 1,
                "dns_provider_gcp_matching_ttl_skips_write");

   // Cloud DNS refuses a name without the trailing dot, which a binding may
   // leave out.
   address.name = "api.example.com"_ctv;
   RecordingHTTPProvider<GcpCloudDNSProvider> relative = {};
   relative.responses.push_back("{\"rrsets\":[]}"_ctv);
   relative.responses.push_back("{\"id\":\"change-3\"}"_ctv);
   const bool added = run(relative, Op::upsert, address, credential, failure);
   suite.expect(added && relative.requests.size() == 2 &&
                    contains(relative.requests[0].url, "/rrsets?name=api.example.com.&type=A") &&
                    contains(relative.requests[1].body, "\"additions\":[{\"name\":\"api.example.com.\",\"type\":\"A\","),
                "dns_provider_gcp_qualifies_a_name_without_trailing_dot");
}

static void testZoneAndBearerChecks(TestSuite& suite)
{
   ApiCredential credential = {};
   credential.material = "stale"_ctv;
   credential.metadata["subscriptionID"_ctv] = "sub"_ctv;
   credential.metadata["resourceGroup"_ctv] = "group"_ctv;
   String failure;
   String relative;
   suite.expect(prodigyDNSRelativeName("Example.COM."_ctv, "example.com"_ctv, relative, failure) && relative.empty(),
                "dns_provider_zone_apex_is_relative_empty_name");

   auto record = txtRecord("azure-dns", "example.com");
   record.name = "api.notexample.com."_ctv;
   RecordingHTTPProvider<AzureDNSProvider> azure = {};
   RecordingHTTPProvider<VultrDNSProvider> vultr = {};
   suite.expect(!run(azure, Op::presentTXT, record, credential, failure) &&
                    failure == "DNS record name outside zone"_ctv && azure.requests.size() == 0,
                "dns_provider_azure_rejects_out_of_zone_before_request");
   record.provider = "vultr-dns"_ctv;
   suite.expect(!run(vultr, Op::cleanupTXT, record, credential, failure) &&
                    failure == "DNS record name outside zone"_ctv && vultr.requests.size() == 0,
                "dns_provider_vultr_rejects_out_of_zone_before_request");

   // Without a Ring, a configured refresh must fail before sending stale material.
   credential.metadata["bearerRefreshCommand"_ctv] = "printf refreshed"_ctv;
   record.name = "api.example.com."_ctv;
   suite.expect(!run(vultr, Op::presentTXT, record, credential, failure) &&
                    failure == "credential command Ring runtime unavailable"_ctv && vultr.requests.size() == 0,
                "dns_provider_vultr_refresh_failure_blocks_request");
   RecordingHTTPProvider<CloudflareDNSProvider> cloudflare = {};
   record.provider = "cloudflare"_ctv;
   suite.expect(!run(cloudflare, Op::presentTXT, record, credential, failure) &&
                    failure == "credential command Ring runtime unavailable"_ctv && cloudflare.requests.size() == 0,
                "dns_provider_cloudflare_refresh_failure_blocks_request");
}

// Vultr lists a zone's records in pages. A record on a later page is present:
// removing it must delete it, not report success after reading page one.
static void testVultrReadsEveryPage(TestSuite& suite)
{
   ProdigyDNSRecordBinding record = {};
   record.provider = "vultr-dns"_ctv;
   record.zone = "example.com"_ctv;
   record.name = "api.example.com"_ctv;
   record.type = "A"_ctv;
   record.values.push_back("203.0.113.10"_ctv);
   record.ttl = 60;
   ApiCredential credential = {};
   credential.material = "token"_ctv;
   String failure;

   RecordingHTTPProvider<VultrDNSProvider> provider = {};
   provider.responses.push_back("{\"records\":[{\"id\":\"other\",\"type\":\"A\",\"name\":\"www\",\"data\":\"203.0.113.11\"}],\"meta\":{\"total\":2,\"links\":{\"next\":\"cursor+2\",\"prev\":\"\"}}}"_ctv);
   provider.responses.push_back("{\"records\":[{\"id\":\"rec-2\",\"type\":\"A\",\"name\":\"api\",\"data\":\"203.0.113.10\"}],\"meta\":{\"total\":2,\"links\":{\"next\":\"\",\"prev\":\"cursor+1\"}}}"_ctv);
   provider.responses.push_back("{}"_ctv);
   const bool removed = run(provider, Op::remove, record, credential, failure);
   suite.expect(removed && provider.requests.size() == 3 &&
                    contains(provider.requests[1].url, "cursor=cursor%2B2") &&
                    provider.requests[2].method == MultiCurlClient::Method::delete_ &&
                    contains(provider.requests[2].url, "/rec-2"),
                "dns_provider_vultr_remove_finds_record_on_later_page");

   RecordingHTTPProvider<VultrDNSProvider> stuck = {};
   stuck.responses.push_back("{\"records\":[],\"meta\":{\"links\":{\"next\":\"same\"}}}"_ctv);
   stuck.responses.push_back("{\"records\":[],\"meta\":{\"links\":{\"next\":\"same\"}}}"_ctv);
   suite.expect(run(stuck, Op::remove, record, credential, failure) == false &&
                    stuck.requests.size() == 2,
                "dns_provider_vultr_rejects_pagination_that_does_not_advance");
}

// A record that already has the right address but another TTL is updated in
// place: one write, to that record, and never a delete.
template <class Provider>
static void testUpsertWritesChangedTTL(TestSuite& suite,
                                       const char *providerName,
                                       const char *liveRecord,
                                       MultiCurlClient::Method method,
                                       const char *writeURL,
                                       const char *writtenTTL,
                                       const char *update,
                                       const char *unchanged)
{
   ProdigyDNSRecordBinding record = {};
   record.provider.assign(providerName);
   // Cloudflare looks a domain up first; its own zones have IDs.
   record.zone.assign(record.provider.equal("cloudflare"_ctv) ? "zone-123" : "example.com");
   record.name = "api.example.com."_ctv;
   record.type = "A"_ctv;
   record.values.push_back("203.0.113.10"_ctv);
   record.ttl = 60;
   ApiCredential credential = {};
   credential.material = "token"_ctv;
   credential.metadata["subscriptionID"_ctv] = "sub"_ctv;
   credential.metadata["resourceGroup"_ctv] = "group"_ctv;
   String failure;

   RecordingHTTPProvider<Provider> changed = {};
   changed.responses.emplace_back().assign(liveRecord);
   changed.responses.emplace_back().assign("{\"success\":true}"_ctv);
   suite.expect(run(changed, Op::upsert, record, credential, failure) && changed.requests.size() == 2 &&
                    changed.requests[1].method == method &&
                    contains(changed.requests[1].url, writeURL) &&
                    contains(changed.requests[1].body, writtenTTL),
                update);

   RecordingHTTPProvider<Provider> same = {};
   same.responses = changed.responses;
   record.ttl = 300;
   suite.expect(run(same, Op::upsert, record, credential, failure) && same.requests.size() == 1, unchanged);
}

static void testUpsertTTL(TestSuite& suite)
{
   testUpsertWritesChangedTTL<CloudflareDNSProvider>(suite, "cloudflare",
                                                     "{\"success\":true,\"result\":[{\"id\":\"rec-1\",\"type\":\"A\",\"name\":\"api.example.com\",\"content\":\"203.0.113.10\",\"proxied\":false,\"ttl\":300}]}",
                                                     MultiCurlClient::Method::patch, "/dns_records/rec-1", "\"ttl\":60",
                                                     "dns_provider_cloudflare_upsert_updates_live_ttl_in_place",
                                                     "dns_provider_cloudflare_matching_ttl_skips_write");
   testUpsertWritesChangedTTL<VultrDNSProvider>(suite, "vultr-dns",
                                                "{\"records\":[{\"id\":\"rec-1\",\"type\":\"A\",\"name\":\"api\",\"data\":\"203.0.113.10\",\"priority\":0,\"ttl\":300}]}",
                                                MultiCurlClient::Method::patch, "/records/rec-1", "{\"ttl\":60}",
                                                "dns_provider_vultr_upsert_updates_live_ttl_in_place",
                                                "dns_provider_vultr_matching_ttl_skips_write");
   testUpsertWritesChangedTTL<AzureDNSProvider>(suite, "azure-dns",
                                                "{\"properties\":{\"TTL\":300,\"ARecords\":[{\"ipv4Address\":\"203.0.113.10\"}]}}",
                                                MultiCurlClient::Method::put, "/dnsZones/example.com/A/api?", "{\"properties\":{\"TTL\":60,\"ARecords\":[{\"ipv4Address\":\"203.0.113.10\"}]}}",
                                                "dns_provider_azure_upsert_updates_live_ttl_in_place",
                                                "dns_provider_azure_matching_ttl_skips_write");

   // Cloudflare reports TTL 1 for a proxied record, whatever was asked.
   ProdigyDNSRecordBinding record = {};
   record.provider = "cloudflare"_ctv;
   record.zone = "zone"_ctv;
   record.name = "api.example.com"_ctv;
   record.type = "A"_ctv;
   record.values.push_back("203.0.113.10"_ctv);
   record.ttl = 60;
   ApiCredential credential = {};
   credential.material = "token"_ctv;
   String failure;
   RecordingHTTPProvider<CloudflareDNSProvider> proxied = {};
   proxied.responses.emplace_back().assign("{\"success\":true,\"result\":[{\"id\":\"rec-1\",\"type\":\"A\",\"name\":\"api.example.com\",\"content\":\"203.0.113.10\",\"proxied\":true,\"ttl\":1}]}"_ctv);
   suite.expect(run(proxied, Op::upsert, record, credential, failure) && proxied.requests.size() == 1,
                "dns_provider_cloudflare_proxied_ttl_is_not_rewritten");
}

int main(void)
{
   TestSuite suite;
   testRoute53DeleteUsesLiveTTL(suite);
   testRoute53DecodesXMLText(suite);
   testGcpDeletionsUseLiveTTL(suite);
   testZoneAndBearerChecks(suite);
   testVultrReadsEveryPage(suite);
   testUpsertTTL(suite);
   return suite.failed == 0 ? 0 : 1;
}
