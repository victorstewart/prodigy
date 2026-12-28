#pragma once

#include <prodigy/dns/provider.http.h>

class CloudflareDNSProvider : public ProdigyHTTPDNSProvider {
public:

  CloudflareDNSProvider()
      : ProdigyHTTPDNSProvider("api.cloudflare.com"_ctv)
  {}

  bool supportsProvider(const String& provider) const override
  {
    return routableResourceDNSPartEquals(provider, "cloudflare"_ctv, false);
  }

  ProdigyHostTask<bool> upsert(CoroutineStack *coro, const ProdigyDNSRecordBinding& declared, const ApiCredential& credential, String& failure) override
  {
    ProdigyDNSRecordBinding record = declared;
    if (co_await resolveZone(coro, record, credential, failure) == false)
    {
      co_return false;
    }
    String id = {};
    ProdigyDNSRecordPresence presence = {};
    uint32_t liveTTL = 0;
    if (co_await findRecord(coro, record, credential, presence, id, failure, false, &liveTTL) == false)
    {
      co_return false;
    }
    if (presence == ProdigyDNSRecordPresence::exact && liveTTL == record.ttl)
    {
      failure.clear();
      co_return true;
    }
    co_return co_await write(coro, record, credential, id, failure);
  }

  ProdigyHostTask<bool> remove(CoroutineStack *coro, const ProdigyDNSRecordBinding& declared, const ApiCredential& credential, String& failure) override
  {
    ProdigyDNSRecordBinding record = declared;
    if (co_await resolveZone(coro, record, credential, failure) == false)
    {
      co_return false;
    }
    String id = {};
    ProdigyDNSRecordPresence presence = {};
    if (co_await findRecord(coro, record, credential, presence, id, failure) == false)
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

  // The IDs of zones that a record names by their domain, by the credential
  // that found them and that name.
  bytell_hash_map<String, String> zoneIDs;

  // An ID is 32 hexadecimal digits and never has a dot; a domain always does.
  static bool namesDomain(const String& zone)
  {
    for (uint64_t index = 0; index < zone.size(); index += 1)
    {
      if (zone[index] == '.')
      {
        return true;
      }
    }
    return false;
  }

  // Cloudflare's own calls take only the zone's ID. A plan may name the domain
  // instead, which its token then has to be allowed to look up.
  ProdigyHostTask<bool> resolveZone(CoroutineStack *coro, ProdigyDNSRecordBinding& record, const ApiCredential& credential, String& failure)
  {
    failure.clear();
    if (namesDomain(record.zone) == false)
    {
      co_return true;
    }
    const String domain = cloudflareRecordName(record.zone);
    String key = {};
    key.snprintf<"{}\n{}"_ctv>(credential.name, domain);
    if (auto known = zoneIDs.find(key); known != zoneIDs.end())
    {
      record.zone = known->second;
      co_return true;
    }
    String encoded = {};
    if (prodigyDNSEncodePathPart(domain, encoded, failure) == false)
    {
      co_return false;
    }
    ProdigyDNSHTTPRequest request = {};
    request.method = MultiCurlClient::Method::get;
    request.url.snprintf<"https://api.cloudflare.com/client/v4/zones?name={}"_ctv>(encoded);
    if (co_await prodigyDNSApplyBearerAuth(coro, request, credential, failure, runtime.operationDeadline) == false)
    {
      co_return false;
    }
    String response = {};
    long httpCode = 0;
    if (acceptCloudflareResponse(co_await sendHTTP(coro, request, response, httpCode, failure), httpCode, response, failure,
                                 "cloudflare zone lookup failed; the token needs Zone Read, or dns.zone the zone's ID") == false)
    {
      co_return false;
    }
    String json = {};
    json.assign(response);
    json.need(simdjson::SIMDJSON_PADDING);
    simdjson::dom::parser parser;
    simdjson::dom::element document;
    simdjson::dom::array zones;
    String found = {};
    uint32_t matches = 0;
    if (parser.parse(json.data(), json.size()).get(document) == simdjson::SUCCESS && document["result"].get(zones) == simdjson::SUCCESS)
    {
      for (simdjson::dom::element zone : zones)
      {
        std::string_view name = {}, id = {};
        String zoneName = {}, zoneID = {};
        if (zone["name"].get(name) != simdjson::SUCCESS || zone["id"].get(id) != simdjson::SUCCESS)
        {
          continue;
        }
        zoneName.assign(reinterpret_cast<const uint8_t *>(name.data()), name.size());
        zoneID.assign(reinterpret_cast<const uint8_t *>(id.data()), id.size());
        if (routableResourceDNSPartEquals(zoneName, domain, true) && zoneID.size() > 0)
        {
          found = zoneID;
          matches += 1;
        }
      }
    }
    if (matches != 1)
    {
      failure.assign(matches == 0 ? "cloudflare has no zone with the name of dns.zone that the token can read" :
                                    "cloudflare has several zones with the name of dns.zone; give the zone's ID");
      co_return false;
    }
    zoneIDs.insert_or_assign(key, found);
    record.zone = found;
    co_return true;
  }

  bool cloudflareURL(const ProdigyDNSRecordBinding& record, const String& id, String& url, String& failure)
  {
    String zone = {};
    if (prodigyDNSEncodePathPart(record.zone, zone, failure) == false)
    {
      return false;
    }
    url.snprintf<"https://api.cloudflare.com/client/v4/zones/{}/dns_records"_ctv>(zone);
    if (id.size() > 0)
    {
      String encodedID = {};
      if (prodigyDNSEncodePathPart(id, encodedID, failure) == false)
      {
        return false;
      }
      url.snprintf_add<"/{}"_ctv>(encodedID);
    }
    return true;
  }

  ProdigyHostTask<bool> changeValues(CoroutineStack *coro, bool removing, const ProdigyDNSRecordBinding& declared, const ApiCredential& credential, String& failure, bool address = false)
  {
    ProdigyDNSRecordBinding record = declared;
    if (co_await resolveZone(coro, record, credential, failure) == false)
    {
      co_return false;
    }
    String ignored = {};
    if (!address && prodigyDNSRecordSingleTXTValue(record, ignored, failure) == false)
    {
      co_return false;
    }
    String id = {};
    ProdigyDNSRecordPresence presence = {};
    Vector<String> matches;
    uint32_t liveTTL = 0;
    if (co_await findRecord(coro, record, credential, presence, id, failure, true,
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
        co_return co_await write(coro, record, credential, id, failure);
      co_return removing ? co_await removeExact(coro, record, credential, id, failure) : true;
    }
    if (removing)
    {
      failure.clear();
      co_return true;
    }
    co_return co_await write(coro, record, credential, {}, failure);
  }

  // Creates the record, or updates the one with this id in place. PATCH leaves
  // the fields Prodigy does not set, such as the comment, as they are.
  ProdigyHostTask<bool> write(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, const String& id, String& failure)
  {
    ProdigyDNSHTTPRequest request = {};
    request.method = id.empty() ? MultiCurlClient::Method::post : MultiCurlClient::Method::patch;
    if (cloudflareURL(record, id, request.url, failure) == false)
    {
      co_return false;
    }
    request.headers.push_back({"Content-Type"_ctv, "application/json"_ctv});
    if (co_await prodigyDNSApplyBearerAuth(coro, request, credential, failure, runtime.operationDeadline) == false)
    {
      co_return false;
    }
    String name = cloudflareRecordName(record.name);
    if (prodigyDNSAppendRecordJSON(request.body, record, "content", &name, failure) == false)
    {
      co_return false;
    }
    String response = {};
    long httpCode = 0;
    co_return acceptCloudflareResponse(co_await sendHTTP(coro, request, response, httpCode, failure), httpCode, response, failure, "cloudflare dns upsert failed");
  }

  ProdigyHostTask<bool> removeExact(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, const String& id, String& failure, bool allowMissing = false)
  {
    ProdigyDNSHTTPRequest request = {};
    request.method = MultiCurlClient::Method::delete_;
    if (cloudflareURL(record, id, request.url, failure) == false)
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
    co_return acceptCloudflareResponse(sent, httpCode, response, failure, "cloudflare dns delete failed");
  }

  ProdigyHostTask<bool> findRecord(CoroutineStack *coro, const ProdigyDNSRecordBinding& record, const ApiCredential& credential, ProdigyDNSRecordPresence& presence, String& id, String& failure, bool exactOnly = false, uint32_t *liveTTL = nullptr, Vector<String> *matchingIDs = nullptr)
  {
    String type = {};
    String name = {};
    String normalizedName = cloudflareRecordName(record.name);
    if (prodigyDNSEncodePathPart(record.type, type, failure) == false || prodigyDNSEncodePathPart(normalizedName, name, failure) == false)
    {
      co_return false;
    }
    const bool address = exactOnly && (liveTTL || matchingIDs);
    uint64_t pages = 1;
    for (uint32_t page = 1; page <= 200; ++page)
    {
      ProdigyDNSHTTPRequest request = {};
      request.method = MultiCurlClient::Method::get;
      if (cloudflareURL(record, {}, request.url, failure) == false)
      {
        co_return false;
      }
      request.url.snprintf_add<"?type={}&name={}"_ctv>(type, name);
      if (page > 1) request.url.snprintf_add<"&page={itoa}"_ctv>(page);
      if (co_await prodigyDNSApplyBearerAuth(coro, request, credential, failure, runtime.operationDeadline) == false)
      {
        co_return false;
      }
      String response = {};
      long httpCode = 0;
      if (acceptHTTP(co_await sendHTTP(coro, request, response, httpCode, failure), httpCode, response, failure, "cloudflare dns list failed") == false)
      {
        co_return false;
      }
      if (!prodigyDNSFindJSONRecord(response, "result", record, normalizedName, "content", exactOnly,
                                    presence, id, failure, liveTTL, matchingIDs, address ? &pages : nullptr))
        co_return false;
      if (presence == ProdigyDNSRecordPresence::exact || page >= pages) co_return true;
    }
    failure.assign("cloudflare dns list exceeded page limit"_ctv);
    co_return false;
  }

  static String cloudflareRecordName(const String& name)
  {
    String value = name;
    while (value.size() > 0 && value[value.size() - 1] == '.')
    {
      value.resize(value.size() - 1);
    }
    return value;
  }

  bool acceptCloudflareResponse(bool transportSuccess,
                                long httpCode,
                                const String& response,
                                String& failure,
                                const char *context)
  {
    if (acceptHTTP(transportSuccess, httpCode, response, failure, context) == false)
    {
      return false;
    }

    String json = {};
    json.assign(response);
    json.need(simdjson::SIMDJSON_PADDING);
    simdjson::dom::parser parser;
    simdjson::dom::element document;
    bool success = false;
    if (parser.parse(json.data(), json.size()).get(document) ||
        document["success"].get(success) != simdjson::SUCCESS ||
        success == false)
    {
      failure.assign(context);
      failure.append(": response missing success=true"_ctv);
      return false;
    }
    failure.clear();
    return true;
  }
};
