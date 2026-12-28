#pragma once

#include <prodigy/dns/provider.http.h>
#include <prodigy/iaas/aws/aws.h>

// Route53 returns record text XML-escaped. Values are compared with the
// binding and written back in later changes, so they must be decoded first or
// a value holding '&', '<' or '"' never matches and is escaped twice.
static inline bool prodigyDNSDecodeRoute53XMLText(const String& text, String& decoded)
{
  decoded.clear();
  decoded.reserve(text.size());
  for (uint64_t index = 0; index < text.size(); ++index)
  {
    const uint8_t byte = text[index];
    if (byte != '&')
    {
      decoded.append(byte);
      continue;
    }
    uint64_t end = index + 1;
    while (end < text.size() && text[end] != ';' && end - index <= 10)
    {
      end += 1;
    }
    if (end >= text.size() || text[end] != ';')
    {
      return false;
    }
    const std::string_view entity(reinterpret_cast<const char *>(text.data()) + index + 1, size_t(end - index - 1));
    uint32_t codepoint = 0;
    if (entity == "amp") codepoint = '&';
    else if (entity == "lt") codepoint = '<';
    else if (entity == "gt") codepoint = '>';
    else if (entity == "quot") codepoint = '"';
    else if (entity == "apos") codepoint = '\'';
    else if (entity.size() >= 2 && entity[0] == '#')
    {
      const bool hex = entity[1] == 'x' || entity[1] == 'X';
      const std::string_view digits = entity.substr(hex ? 2 : 1);
      if (digits.empty())
      {
        return false;
      }
      for (char digit : digits)
      {
        uint32_t value = 0;
        if (digit >= '0' && digit <= '9') value = uint32_t(digit - '0');
        else if (hex && digit >= 'a' && digit <= 'f') value = uint32_t(digit - 'a' + 10);
        else if (hex && digit >= 'A' && digit <= 'F') value = uint32_t(digit - 'A' + 10);
        else return false;
        codepoint = codepoint * (hex ? 16 : 10) + value;
        if (codepoint > 0x10ffff)
        {
          return false;
        }
      }
      if (codepoint == 0 || (codepoint >= 0xd800 && codepoint <= 0xdfff))
      {
        return false;
      }
    }
    else
    {
      return false;
    }

    if (codepoint < 0x80)
    {
      decoded.append(uint8_t(codepoint));
    }
    else if (codepoint < 0x800)
    {
      decoded.append(uint8_t(0xc0 | (codepoint >> 6)));
      decoded.append(uint8_t(0x80 | (codepoint & 0x3f)));
    }
    else if (codepoint < 0x10000)
    {
      decoded.append(uint8_t(0xe0 | (codepoint >> 12)));
      decoded.append(uint8_t(0x80 | ((codepoint >> 6) & 0x3f)));
      decoded.append(uint8_t(0x80 | (codepoint & 0x3f)));
    }
    else
    {
      decoded.append(uint8_t(0xf0 | (codepoint >> 18)));
      decoded.append(uint8_t(0x80 | ((codepoint >> 12) & 0x3f)));
      decoded.append(uint8_t(0x80 | ((codepoint >> 6) & 0x3f)));
      decoded.append(uint8_t(0x80 | (codepoint & 0x3f)));
    }
    index = end;
  }
  return true;
}

// Route53 returns a name's bytes other than letters, digits, '-', '_' and '.'
// as \ooo octal escapes, so a wildcard reads back as \052.example.com.
static inline void prodigyDNSDecodeRoute53Name(const String& text, String& name)
{
  auto octal = [&](uint64_t index, uint8_t highest) -> bool {
    return index < text.size() && text[index] >= '0' && text[index] <= highest;
  };
  name.clear();
  name.reserve(text.size());
  for (uint64_t index = 0; index < text.size(); ++index)
  {
    if (text[index] == '\\' && octal(index + 1, '3') && octal(index + 2, '7') && octal(index + 3, '7'))
    {
      name.append(uint8_t(((text[index + 1] - '0') << 6) | ((text[index + 2] - '0') << 3) | (text[index + 3] - '0')));
      index += 3;
      continue;
    }
    name.append(uint8_t(text[index]));
  }
}

static inline void prodigyDNSCollectRoute53ResourceRecords(const String& row, Vector<String>& blocks)
{
  blocks.clear();
  uint64_t search = 0;
  while (true)
  {
    uint64_t open = awsFindToken(row, "<ResourceRecord>", search);
    uint64_t close = open == uint64_t(-1) ? uint64_t(-1) : awsFindToken(row, "</ResourceRecord>", open);
    if (open == uint64_t(-1) || close == uint64_t(-1))
    {
      return;
    }
    open += strlen("<ResourceRecord>");
    blocks.push_back(row.substr(open, close - open, Copy::yes));
    search = close + strlen("</ResourceRecord>");
  }
}

static inline bool prodigyDNSCollectRoute53RecordValues(const String& response,
                                                        const ProdigyDNSRecordBinding& record,
                                                        Vector<String>& values,
                                                        bool& found,
                                                        String& failure,
                                                        uint32_t *ttl = nullptr)
{
  values.clear();
  found = false;

  uint64_t open = awsFindToken(response, "<ResourceRecordSet>", 0);
  uint64_t close = open == uint64_t(-1) ? uint64_t(-1) : awsFindToken(response, "</ResourceRecordSet>", open);
  if (open == uint64_t(-1) || close == uint64_t(-1))
  {
    failure.clear();
    return true;
  }

  String row = response.substr(open, close - open, Copy::yes);
  String xmlName = {};
  String escapedName = {};
  String name = {};
  String type = {};
  if (awsExtractXMLValue(row, "Name", xmlName) == false ||
      prodigyDNSDecodeRoute53XMLText(xmlName, escapedName) == false ||
      awsExtractXMLValue(row, "Type", type) == false)
  {
    failure.assign("route53 dns list response parse failed"_ctv);
    return false;
  }
  prodigyDNSDecodeRoute53Name(escapedName, name);
  // The list starts at the wanted name, so a missing record answers with the
  // next one, which has no TTL when it is an alias.
  if (routableResourceDNSPartEquals(name, record.name, true) == false || routableResourceDNSPartEquals(type, record.type, false) == false)
  {
    failure.clear();
    return true;
  }
  if (ttl)
  {
    String ttlText;
    if (awsExtractXMLValue(row, "TTL", ttlText) == false || ttlText.empty())
    {
      failure.assign("route53 dns list response TTL missing"_ctv);
      return false;
    }
    for (uint8_t byte : ttlText)
    {
      if (byte < '0' || byte > '9')
      {
        failure.assign("route53 dns list response TTL invalid"_ctv);
        return false;
      }
    }
    *ttl = ttlText.toNumber<uint32_t>();
  }

  Vector<String> blocks = {};
  prodigyDNSCollectRoute53ResourceRecords(row, blocks);
  found = true;
  for (const String& block : blocks)
  {
    String escapedValue = {};
    String value = {};
    if (awsExtractXMLValue(block, "Value", escapedValue) == false ||
        prodigyDNSDecodeRoute53XMLText(escapedValue, value) == false)
    {
      failure.assign("route53 dns list response parse failed"_ctv);
      return false;
    }
    values.push_back(value);
  }
  failure.clear();
  return true;
}

static inline bool prodigyDNSFindRoute53Record(const String& response, const ProdigyDNSRecordBinding& record, ProdigyDNSRecordPresence& presence, uint32_t& liveTTL, String& failure)
{
  presence = ProdigyDNSRecordPresence::missing;
  liveTTL = 0;
  String recordValue = {};
  if (prodigyDNSRecordSingleValue(record, recordValue, failure) == false)
  {
    return false;
  }

  Vector<String> values = {};
  bool found = false;
  if (prodigyDNSCollectRoute53RecordValues(response, record, values, found, failure, &liveTTL) == false)
  {
    return false;
  }
  if (found == false)
  {
    failure.clear();
    return true;
  }
  if (values.size() != 1 ||
      prodigyDNSProviderValueEquals(record, values[0], recordValue) == false)
  {
    return prodigyDNSExistingRecordConflict(failure);
  }
  presence = ProdigyDNSRecordPresence::exact;
  failure.clear();
  return true;
}

static inline void prodigyDNSAppendRoute53XMLText(String& body, const String& value)
{
  for (uint64_t index = 0; index < value.size(); index += 1)
  {
    switch (value[index])
    {
      case '&':
        body.append("&amp;"_ctv);
        break;
      case '<':
        body.append("&lt;"_ctv);
        break;
      case '>':
        body.append("&gt;"_ctv);
        break;
      case '"':
        body.append("&quot;"_ctv);
        break;
      case '\'':
        body.append("&apos;"_ctv);
        break;
      default:
        body.append(value[index]);
        break;
    }
  }
}

class Route53DNSProvider : public ProdigyDNSProvider {
public:

  bool supportsProvider(const String& provider) const override
  {
    return routableResourceDNSPartEquals(provider, "route53"_ctv, false) || routableResourceDNSPartEquals(provider, "aws-route53"_ctv, false);
  }

  ProdigyHostTask<bool> upsert(CoroutineStack *coro,
                               const ProdigyDNSRecordBinding& record,
                               const ApiCredential& credential,
                               String& failure) override
  {
    co_return co_await change(coro, false, record, credential, failure);
  }

  ProdigyHostTask<bool> remove(CoroutineStack *coro,
                               const ProdigyDNSRecordBinding& record,
                               const ApiCredential& credential,
                               String& failure) override
  {
    co_return co_await change(coro, true, record, credential, failure);
  }

  ProdigyHostTask<bool> addValue(CoroutineStack *coro,
                                 const ProdigyDNSRecordBinding& record,
                                 const ApiCredential& credential,
                                 String& failure) override
  {
    co_return co_await changeValues(coro, ProdigyDNSValueChange::addValue, record, credential, failure);
  }

  ProdigyHostTask<bool> removeValues(CoroutineStack *coro,
                                     const ProdigyDNSRecordBinding& record,
                                     const ApiCredential& credential,
                                     String& failure) override
  {
    co_return co_await changeValues(coro, ProdigyDNSValueChange::removeValues, record, credential, failure);
  }

  ProdigyHostTask<bool> presentTXT(CoroutineStack *coro,
                                   const ProdigyDNSRecordBinding& record,
                                   const ApiCredential& credential,
                                   String& failure) override
  {
    co_return co_await changeValues(coro, ProdigyDNSValueChange::presentTXT, record, credential, failure);
  }

  ProdigyHostTask<bool> cleanupTXT(CoroutineStack *coro,
                                   const ProdigyDNSRecordBinding& record,
                                   const ApiCredential& credential,
                                   String& failure) override
  {
    co_return co_await changeValues(coro, ProdigyDNSValueChange::cleanupTXT, record, credential, failure);
  }

protected:

  virtual ProdigyHostTask<bool> sendAWS(CoroutineStack *coro,
                                        MultiCurlClient::Method method,
                                        const AwsHttpRequest::Target& target,
                                        const AwsCredentialMaterial& credential,
                                        const String *body,
                                        String& response,
                                        long& httpCode,
                                        String& failure)
  {
    Vector<MultiCurlClient::Header> headers;
    headers.push_back({"Content-Type"_ctv, "text/xml"_ctv});
    AwsHttpTransport transport(runtime.http, runtime.delay, runtime.operationDeadline);
    MultiCurlClient::Result result = co_await transport.sendSigned(
        coro, target, method, headers, body, credential, &failure);
    response = std::move(result.body);
    httpCode = result.statusCode;
    if (result.status != MultiCurlClient::Status::success)
    {
      AwsHttpTransport::assignTransportFailure(result, failure);
      co_return false;
    }
    co_return true;
  }

private:

  ProdigyHostTask<bool> prepare(
      CoroutineStack *coro,
      const ProdigyDNSRecordBinding& record,
      const ApiCredential& apiCredential,
      AwsCredentialMaterial& credential,
      String& zone,
      String& region,
      String& failure)
  {
    String refreshedMaterial;
    AwsSecretStringScope refreshedMaterialScope(refreshedMaterial);
    String refreshCommand;
    if (prodigyDNSCredentialMetadata(apiCredential, "awsCredentialRefreshCommand", refreshCommand))
    {
      if (co_await ProdigyCommandCapture::run(coro,
                                              refreshCommand,
                                              refreshedMaterial,
                                              runtime.operationDeadline,
                                              &failure) == false)
      {
        co_return false;
      }
    }
    const String& material = refreshCommand.empty() ? apiCredential.material : refreshedMaterial;
    if (parseAwsCredentialMaterial(material, credential, &failure) == false)
    {
      co_return false;
    }

    zone = record.zone;
    if (zone.size() >= 12 && zone.substr(0, 12).equal("/hostedzone/"_ctv))
    {
      zone = zone.substr(12, zone.size() - 12, Copy::yes);
    }
    if (prodigyDNSCredentialMetadata(apiCredential, "region", region) == false)
    {
      region.assign("us-east-1"_ctv);
    }
    co_return true;
  }

  ProdigyHostTask<bool> change(CoroutineStack *coro,
                               bool removing,
                               const ProdigyDNSRecordBinding& record,
                               const ApiCredential& apiCredential,
                               String& failure)
  {
    AwsCredentialMaterial credential = {};
    String zone = {};
    String region = {};
    if (co_await prepare(coro, record, apiCredential, credential, zone, region, failure) == false)
    {
      co_return false;
    }
    ProdigyDNSRecordPresence presence = {};
    uint32_t liveTTL = 0;
    if (co_await findRecord(coro, record, credential, zone, region, presence, liveTTL, failure) == false)
    {
      co_return false;
    }
    const bool exists = presence == ProdigyDNSRecordPresence::exact;
    if (removing ? !exists : exists && liveTTL == record.ttl)
    {
      failure.clear();
      co_return true;
    }
    String value = {};
    if (prodigyDNSRecordSingleValue(record, value, failure) == false)
    {
      co_return false;
    }
    Vector<String> values = {};
    values.push_back(value);
    // Only the TTL can differ here: UPSERT replaces it, and DELETE must name it.
    co_return co_await changeRecordSet(coro,
                                       removing ? "DELETE" : exists ? "UPSERT" : "CREATE",
                                       record,
                                       removing ? liveTTL : record.ttl,
                                       credential,
                                       zone,
                                       region,
                                       values,
                                       failure);
  }

  ProdigyHostTask<bool> changeValues(CoroutineStack *coro,
                                     ProdigyDNSValueChange change,
                                     const ProdigyDNSRecordBinding& record,
                                     const ApiCredential& apiCredential,
                                     String& failure)
  {
    if (!prodigyDNSValidateValueChange(record, change, failure))
    {
      co_return false;
    }
    AwsCredentialMaterial credential = {};
    String zone = {};
    String region = {};
    if (co_await prepare(coro, record, apiCredential, credential, zone, region, failure) == false)
    {
      co_return false;
    }
    String response = {};
    if (co_await listRecordSets(coro, record, credential, zone, region, response, failure) == false)
    {
      co_return false;
    }
    Vector<String> oldValues = {};
    bool found = false;
    uint32_t oldTTL = 0;
    if (prodigyDNSCollectRoute53RecordValues(response, record, oldValues, found, failure, &oldTTL) == false)
    {
      co_return false;
    }
    Vector<String> newValues = oldValues;
    if (!prodigyDNSChangeRecordValues(record, change, newValues, oldTTL, true))
    {
      failure.clear();
      co_return true;
    }
    if (newValues.size() == 0)
    {
      // Route53 deletes a record set only when the request matches it
      // exactly, TTL included, so name the TTL that was read back.
      co_return co_await changeRecordSet(
          coro, "DELETE", record, oldTTL, credential, zone, region, oldValues, failure);
    }
    co_return co_await changeRecordSet(
        coro, "UPSERT", record, record.ttl, credential, zone, region, newValues, failure);
  }

  ProdigyHostTask<bool> changeRecordSet(
      CoroutineStack *coro,
      const char *action,
      const ProdigyDNSRecordBinding& record,
      uint32_t ttl,
      const AwsCredentialMaterial& credential,
      const String& zone,
      const String& region,
      const Vector<String>& values,
      String& failure)
  {
    AwsHttpRequest::Target target = {};
    target.authority.assign("route53.amazonaws.com"_ctv);
    target.path.reset();
    target.path.assign("/2013-04-01/hostedzone/"_ctv);
    target.path.append(zone);
    target.path.append("/rrset"_ctv);
    target.region.assign(region);
    target.service.assign("route53"_ctv);
    String actionText = {};
    actionText.assign(action);
    String body = {};
    body.snprintf<"<ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeBatch><Changes><Change><Action>{}</Action><ResourceRecordSet><Name>"_ctv>(actionText);
    prodigyDNSAppendRoute53XMLText(body, record.name);
    body.append("</Name><Type>"_ctv);
    prodigyDNSAppendRoute53XMLText(body, record.type);
    body.snprintf_add<"</Type><TTL>{itoa}</TTL><ResourceRecords>"_ctv>(ttl);
    for (const String& value : values)
    {
      body.append("<ResourceRecord><Value>"_ctv);
      prodigyDNSAppendRoute53XMLText(body, value);
      body.append("</Value></ResourceRecord>"_ctv);
    }
    body.append("</ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"_ctv);
    String response = {};
    long httpCode = 0;
    if (co_await sendAWS(coro,
                         MultiCurlClient::Method::post,
                         target,
                         credential,
                         &body,
                         response,
                         httpCode,
                         failure) == false)
    {
      if (failure.empty())
      {
        failure.assign("route53 dns request failed"_ctv);
      }
      co_return false;
    }
    if (httpCode >= 200 && httpCode < 300)
    {
      failure.clear();
      co_return true;
    }
    AwsHttpTransport::assignHttpFailure(
        "route53 dns change failed"_ctv, httpCode, response, failure);
    co_return false;
  }

  ProdigyHostTask<bool> findRecord(CoroutineStack *coro,
                                   const ProdigyDNSRecordBinding& record,
                                   const AwsCredentialMaterial& credential,
                                   const String& zone,
                                   const String& region,
                                   ProdigyDNSRecordPresence& presence,
                                   uint32_t& liveTTL,
                                   String& failure)
  {
    String response = {};
    if (co_await listRecordSets(coro, record, credential, zone, region, response, failure) == false)
    {
      co_return false;
    }
    co_return prodigyDNSFindRoute53Record(response, record, presence, liveTTL, failure);
  }

  ProdigyHostTask<bool> listRecordSets(CoroutineStack *coro,
                                       const ProdigyDNSRecordBinding& record,
                                       const AwsCredentialMaterial& credential,
                                       const String& zone,
                                       const String& region,
                                       String& response,
                                       String& failure)
  {
    AwsHttpRequest::Target target = {};
    target.authority.assign("route53.amazonaws.com"_ctv);
    target.path.reset();
    target.path.assign("/2013-04-01/hostedzone/"_ctv);
    target.path.append(zone);
    target.path.append("/rrset"_ctv);
    target.query.push_back({"name"_ctv, record.name});
    target.query.push_back({"type"_ctv, record.type});
    target.query.push_back({"maxitems"_ctv, "1"_ctv});
    target.region.assign(region);
    target.service.assign("route53"_ctv);
    long httpCode = 0;
    if (co_await sendAWS(coro,
                         MultiCurlClient::Method::get,
                         target,
                         credential,
                         nullptr,
                         response,
                         httpCode,
                         failure) == false)
    {
      if (failure.empty())
      {
        failure.assign("route53 dns list failed"_ctv);
      }
      co_return false;
    }
    if (httpCode < 200 || httpCode >= 300)
    {
      AwsHttpTransport::assignHttpFailure(
          "route53 dns list failed"_ctv, httpCode, response, failure);
      co_return false;
    }
    co_return true;
  }
};
