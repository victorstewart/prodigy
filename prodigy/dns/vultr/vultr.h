#pragma once

#include <prodigy/dns/provider.http.h>

// Vultr lists a zone's records in pages and returns the next page's cursor in
// meta.links.next, empty on the last page.
static inline bool prodigyDNSVultrNextCursor(const String& response, String& cursor, String& failure)
{
  cursor.clear();
  String text = {};
  text.assign(response);
  text.need(simdjson::SIMDJSON_PADDING);
  simdjson::dom::parser parser;
  simdjson::dom::element doc;
  if (parser.parse(text.data(), text.size()).get(doc))
  {
    failure.assign("vultr dns list response parse failed"_ctv);
    return false;
  }
  simdjson::dom::element nextElement;
  const simdjson::error_code error = doc["meta"]["links"]["next"].get(nextElement);
  if (error == simdjson::NO_SUCH_FIELD || (error == simdjson::SUCCESS && nextElement.is_null()))
  {
    failure.clear();
    return true;
  }
  std::string_view next = {};
  if (error != simdjson::SUCCESS || nextElement.get(next) != simdjson::SUCCESS)
  {
    failure.assign("vultr dns list response pagination invalid"_ctv);
    return false;
  }
  cursor.assign(next);
  failure.clear();
  return true;
}

class VultrDNSProvider : public ProdigyHTTPDNSProvider {
public:

  VultrDNSProvider()
      : ProdigyHTTPDNSProvider("api.vultr.com"_ctv)
  {}

  bool supportsProvider(const String& provider) const override
  {
    return routableResourceDNSPartEquals(provider, "vultr"_ctv, false) || routableResourceDNSPartEquals(provider, "vultr-dns"_ctv, false);
  }

  ProdigyHostTask<bool> upsert(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, String& failure) override
  {
    String id = {};
    String relativeName = {};
    if (!prodigyDNSRelativeName(record.name, record.zone, relativeName, failure))
    {
      co_return false;
    }
    ProdigyDNSRecordPresence presence = {};
    uint32_t liveTTL = 0;
    if (co_await findRecord(coro, record, relativeName, credential, presence, id, failure, false, &liveTTL) == false)
    {
      co_return false;
    }
    if (presence == ProdigyDNSRecordPresence::exact)
    {
      if (liveTTL == record.ttl)
      {
        failure.clear();
        co_return true;
      }
      co_return co_await updateTTL(coro, record, credential, id, failure);
    }
    co_return co_await create(coro, record, relativeName, credential, failure);
  }

  ProdigyHostTask<bool> remove(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, String& failure) override
  {
    String id = {};
    String relativeName = {};
    if (!prodigyDNSRelativeName(record.name, record.zone, relativeName, failure))
    {
      co_return false;
    }
    ProdigyDNSRecordPresence presence = {};
    if (co_await findRecord(coro, record, relativeName, credential, presence, id, failure) == false)
    {
      co_return false;
    }
    if (presence == ProdigyDNSRecordPresence::missing)
    {
      failure.clear();
      co_return true;
    }

    co_return co_await removeExact(coro, record, credential, id, failure);
  }

  ProdigyHostTask<bool> addValue(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, String& failure) override
  {
    if (!prodigyDNSRecordAddressValues(record, true, failure)) co_return false;
    co_return co_await changeValues(coro, false, record, credential, failure, true);
  }

  ProdigyHostTask<bool> removeValues(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, String& failure) override
  {
    if (!prodigyDNSRecordAddressValues(record, false, failure)) co_return false;
    co_return co_await changeValues(coro, true, record, credential, failure, true);
  }

  ProdigyHostTask<bool> presentTXT(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, String& failure) override
  {
    co_return co_await changeValues(coro, false, record, credential, failure);
  }

  ProdigyHostTask<bool> cleanupTXT(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, String& failure) override
  {
    co_return co_await changeValues(coro, true, record, credential, failure);
  }

private:

  bool vultrURL(const String& zone, const String& id, String& url, String& failure)
  {
    String zonePath = {};
    if (prodigyDNSEncodePathPart(zone, zonePath, failure) == false)
    {
      return false;
    }
    url.snprintf<"https://api.vultr.com/v2/domains/{}/records"_ctv>(zonePath);
    if (id.size() > 0)
    {
      String idPath = {};
      if (prodigyDNSEncodePathPart(id, idPath, failure) == false)
      {
        return false;
      }
      url.snprintf_add<"/{}"_ctv>(idPath);
    }
    return true;
  }

  ProdigyHostTask<bool> changeValues(CoroutineStack *coro, bool removing, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, String& failure, bool address = false)
  {
    String ignored = {};
    if (!address && prodigyDNSRecordSingleTXTValue(record, ignored, failure) == false)
    {
      co_return false;
    }
    String id = {};
    String relativeName = {};
    if (!prodigyDNSRelativeName(record.name, record.zone, relativeName, failure))
    {
      co_return false;
    }
    ProdigyDNSRecordPresence presence = {};
    Vector<String> matches;
    uint32_t liveTTL = 0;
    if (co_await findRecord(coro, record, relativeName, credential, presence, id, failure, true,
                            address && !removing ? &liveTTL : nullptr, address && removing ? &matches : nullptr) == false)
    {
      co_return false;
    }
    if (address && removing)
    {
      for (const String& match : matches)
        if (!co_await removeExact(coro, record, credential, match, failure, true)) co_return false;
      failure.clear();
      co_return true;
    }
    if (presence == ProdigyDNSRecordPresence::exact)
    {
      if (address && liveTTL != record.ttl)
        co_return co_await updateTTL(coro, record, credential, id, failure);
      co_return removing ? co_await removeExact(coro, record, credential, id, failure) : true;
    }
    if (removing)
    {
      failure.clear();
      co_return true;
    }
    co_return co_await create(coro, record, relativeName, credential, failure);
  }

  ProdigyHostTask<bool> create(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const String& relativeName, const ApiCredential& credential, String& failure)
  {
    ProdigyDNSHTTPRequest request = {};
    request.method = MultiCurlClient::Method::post;
    if (vultrURL(record.zone, {}, request.url, failure) == false)
    {
      co_return false;
    }
    request.headers.push_back({"Content-Type"_ctv, "application/json"_ctv});
    if (co_await prodigyDNSApplyBearerAuth(coro, request, credential, failure, runtime.operationDeadline) == false)
    {
      co_return false;
    }
    if (prodigyDNSAppendRecordJSON(request.body, record, "data", &relativeName, failure) == false)
    {
      co_return false;
    }
    String response = {};
    long httpCode = 0;
    co_return acceptHTTP(co_await sendHTTP(coro, request, response, httpCode, failure), httpCode, response, failure, "vultr dns upsert failed");
  }

  // Vultr keeps every attribute that the request leaves out.
  ProdigyHostTask<bool> updateTTL(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, const String& id, String& failure)
  {
    ProdigyDNSHTTPRequest request = {};
    request.method = MultiCurlClient::Method::patch;
    if (vultrURL(record.zone, id, request.url, failure) == false)
    {
      co_return false;
    }
    request.headers.push_back({"Content-Type"_ctv, "application/json"_ctv});
    if (co_await prodigyDNSApplyBearerAuth(coro, request, credential, failure, runtime.operationDeadline) == false)
    {
      co_return false;
    }
    request.body.snprintf<"{\"ttl\":{itoa}}"_ctv>(record.ttl);
    String response = {};
    long httpCode = 0;
    co_return acceptHTTP(co_await sendHTTP(coro, request, response, httpCode, failure), httpCode, response, failure, "vultr dns ttl update failed");
  }

  ProdigyHostTask<bool> removeExact(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, const String& id, String& failure, bool allowMissing = false)
  {
    ProdigyDNSHTTPRequest request = {};
    request.method = MultiCurlClient::Method::delete_;
    if (vultrURL(record.zone, id, request.url, failure) == false)
    {
      co_return false;
    }
    if (co_await prodigyDNSApplyBearerAuth(coro, request, credential, failure, runtime.operationDeadline) == false)
    {
      co_return false;
    }
    String response = {};
    long httpCode = 0;
    const bool sent = co_await sendHTTP(coro, request, response, httpCode, failure);
    // Another writer may have removed the same row since the listing.
    if (allowMissing && sent && httpCode == 404)
    {
      failure.clear();
      co_return true;
    }
    co_return acceptHTTP(sent, httpCode, response, failure, "vultr dns delete failed");
  }

  // A zone can hold more records than one page; a record on a later page is
  // still present, so every page is read before reporting it missing.
  ProdigyHostTask<bool> findRecord(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const String& relativeName, const ApiCredential& credential, ProdigyDNSRecordPresence& presence, String& id, String& failure, bool exactOnly = false, uint32_t *liveTTL = nullptr, Vector<String> *matchingIDs = nullptr)
  {
    constexpr uint32_t maximumPages = 200;
    presence = ProdigyDNSRecordPresence::missing;
    id.clear();
    String cursor = {};
    for (uint32_t page = 0; page < maximumPages; ++page)
    {
      ProdigyDNSHTTPRequest request = {};
      request.method = MultiCurlClient::Method::get;
      if (vultrURL(record.zone, {}, request.url, failure) == false)
      {
        co_return false;
      }
      request.url.append("?per_page=500"_ctv);
      if (cursor.size() > 0)
      {
        String encodedCursor = {};
        if (prodigyDNSEncodePathPart(cursor, encodedCursor, failure) == false)
        {
          co_return false;
        }
        request.url.snprintf_add<"&cursor={}"_ctv>(encodedCursor);
      }
      if (co_await prodigyDNSApplyBearerAuth(coro, request, credential, failure, runtime.operationDeadline) == false)
      {
        co_return false;
      }
      String response = {};
      long httpCode = 0;
      if (acceptHTTP(co_await sendHTTP(coro, request, response, httpCode, failure), httpCode, response, failure, "vultr dns list failed") == false)
      {
        co_return false;
      }
      if (prodigyDNSFindJSONRecord(response, "records", record, relativeName, "data", exactOnly, presence, id, failure, liveTTL, matchingIDs) == false)
      {
        co_return false;
      }
      if (presence == ProdigyDNSRecordPresence::exact)
      {
        co_return true;
      }
      String next = {};
      if (prodigyDNSVultrNextCursor(response, next, failure) == false)
      {
        co_return false;
      }
      if (next.size() == 0)
      {
        failure.clear();
        co_return true;
      }
      if (next.equals(cursor))
      {
        failure.assign("vultr dns list pagination did not advance"_ctv);
        co_return false;
      }
      cursor = std::move(next);
    }
    failure.assign("vultr dns list exceeded page limit"_ctv);
    co_return false;
  }
};
