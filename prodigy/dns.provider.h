#pragma once

#include <prodigy/host.async.task.h>
#include <prodigy/host.delay.operation.h>
#include <prodigy/host.http.operation.h>
#include <prodigy/types.h>

class ProdigyDNSProviderRuntime {
public:

  ProdigyHostHttpSubmission http;
  ProdigyHostDelayOperation::Submission delay;
  MultiCurlClient::TimePoint operationDeadline = MultiCurlClient::TimePoint::max();
};

class ProdigyDNSRecordBinding {
public:

  String provider;
  String credentialName;
  String zone;
  String name;
  String type;
  Vector<String> values;
  uint32_t ttl = 0;
};

static inline bool prodigyDNSRecordSingleValue(const ProdigyDNSRecordBinding& record, String& value, String& failure)
{
  if (record.values.size() != 1 || record.values[0].size() == 0)
  {
    failure.assign("DNS record requires exactly one value"_ctv);
    return false;
  }
  value = record.values[0];
  return true;
}

static inline bool prodigyDNSRecordSingleTXTValue(const ProdigyDNSRecordBinding& record, String& value, String& failure)
{
  if (routableResourceDNSPartEquals(record.type, "TXT"_ctv, false) == false)
  {
    failure.assign("DNS TXT operation requires type TXT"_ctv);
    return false;
  }
  return prodigyDNSRecordSingleValue(record, value, failure);
}

// One new address at a time. A cleanup can withdraw several old values.
static inline bool prodigyDNSRecordAddressValues(const ProdigyDNSRecordBinding& record, bool adding, String& failure)
{
  const bool ipv6 = routableResourceDNSPartEquals(record.type, "AAAA"_ctv, false);
  if ((!ipv6 && !routableResourceDNSPartEquals(record.type, "A"_ctv, false)) ||
      record.values.empty() || (adding && record.values.size() != 1))
  {
    failure.assign("DNS address operation needs A or AAAA values and one value for an addition"_ctv);
    return false;
  }
  for (const String& value : record.values)
  {
    IPAddress address = {};
    if (!ClusterMachine::parseIPAddressLiteral(value, address) || address.is6 != ipv6)
    {
      failure.assign("DNS address value does not match record type"_ctv);
      return false;
    }
  }
  return true;
}

static inline bool prodigyBuildDNSRecordBinding(const RoutableResourceLease& lease, ProdigyDNSRecordBinding& binding, String *failure = nullptr)
{
  binding = {};
  if (failure)
  {
    failure->clear();
  }
  if (lease.kind != RoutableResourceLeaseKind::dnsRecord || lease.address.isNull())
  {
    if (failure)
    {
      failure->assign("DNS binding requires a DNS record lease with a concrete address"_ctv);
    }
    return false;
  }
  String value = {};
  if (ClusterMachine::renderIPAddressLiteral(lease.address, value) == false)
  {
    if (failure)
    {
      failure->assign("DNS binding address render failed"_ctv);
    }
    return false;
  }
  binding.values.push_back(value);

  binding.provider = lease.dnsProvider;
  binding.credentialName = lease.dnsCredentialName;
  binding.zone = lease.dnsZone;
  binding.name = lease.dnsName;
  binding.type = lease.dnsType;
  binding.ttl = lease.dnsTTL;
  return true;
}

class ProdigyDNSProvider {
protected:

  ProdigyDNSProviderRuntime runtime;

public:

  virtual ~ProdigyDNSProvider() = default;

  virtual void configureRuntime(ProdigyDNSProviderRuntime requestedRuntime)
  {
    runtime = requestedRuntime;
  }

  virtual bool supportsProvider(const String& provider) const = 0;
  virtual ProdigyHostTask<bool> upsert(CoroutineStack *coro,
                                       const ProdigyDNSRecordBinding& record,
                                       const ApiCredential& credential,
                                       String& failure) = 0;
  virtual ProdigyHostTask<bool> remove(CoroutineStack *coro,
                                       const ProdigyDNSRecordBinding& record,
                                       const ApiCredential& credential,
                                       String& failure) = 0;
  virtual ProdigyHostTask<bool> addValue(CoroutineStack *, const ProdigyDNSRecordBinding&, const ApiCredential&, String& failure)
  {
    failure.assign("DNS provider does not implement adding one address"_ctv);
    co_return false;
  }
  virtual ProdigyHostTask<bool> removeValues(CoroutineStack *, const ProdigyDNSRecordBinding&, const ApiCredential&, String& failure)
  {
    failure.assign("DNS provider does not implement removing individual addresses"_ctv);
    co_return false;
  }
  virtual ProdigyHostTask<bool> presentTXT(CoroutineStack *,
                                           const ProdigyDNSRecordBinding& record,
                                           const ApiCredential& credential,
                                           String& failure)
  {
    String ignored = {};
    if (prodigyDNSRecordSingleTXTValue(record, ignored, failure) == false)
    {
      co_return false;
    }
    (void)credential;
    failure.assign("DNS provider does not implement ACME TXT present"_ctv);
    co_return false;
  }
  virtual ProdigyHostTask<bool> cleanupTXT(CoroutineStack *,
                                           const ProdigyDNSRecordBinding& record,
                                           const ApiCredential& credential,
                                           String& failure)
  {
    String ignored = {};
    if (prodigyDNSRecordSingleTXTValue(record, ignored, failure) == false)
    {
      co_return false;
    }
    (void)credential;
    failure.assign("DNS provider does not implement ACME TXT cleanup"_ctv);
    co_return false;
  }
};
