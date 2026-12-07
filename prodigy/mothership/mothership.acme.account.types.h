#pragma once

#include <cstdint>

#include <prodigy/types.h>
#include <prodigy/mothership/mothership.cluster.types.h>

// A named ACME (Let's Encrypt) account is operator state owned by
// Mothership.  Clusters reference it by name; Mothership resolves the name
// into the cluster's stored ProdigyACMEConfig, so the contact never has to be
// carried by repositories, plans, or per-cluster requests.
class MothershipACMEAccount {
public:

  String name;
  String accountEmail;
  bool termsAgreed = false;
  int64_t createdAtMs = 0;
  int64_t updatedAtMs = 0;

  // Contact identity only; timestamps are bookkeeping.
  bool sameContact(const MothershipACMEAccount& other) const
  {
    return name.equals(other.name) && accountEmail.equals(other.accountEmail) && termsAgreed == other.termsAgreed;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipACMEAccount& account)
{
  serializer.text1b(account.name, 64);
  serializer.text1b(account.accountEmail, 254);
  serializer.value1b(account.termsAgreed);
  serializer.value8b(account.createdAtMs);
  serializer.value8b(account.updatedAtMs);
}

static inline bool mothershipACMEAccountNameValid(const String& name)
{
  if (name.size() == 0 || name.size() > 64)
  {
    return false;
  }
  for (uint64_t index = 0; index < name.size(); ++index)
  {
    const unsigned char byte = static_cast<unsigned char>(name[index]);
    const bool alnum = (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') || (byte >= '0' && byte <= '9');
    if (alnum == false && byte != '-' && byte != '_' && byte != '.')
    {
      return false;
    }
  }
  return true;
}

// Owns the account invariants: a safe name, the shared contact validator, and
// explicit acceptance of the ACME terms of service.
static inline bool mothershipValidateACMEAccount(const MothershipACMEAccount& account, String *failure = nullptr)
{
  if (mothershipACMEAccountNameValid(account.name) == false)
  {
    if (failure) failure->assign("acme account name must be 1..64 characters of [A-Za-z0-9._-]"_ctv);
    return false;
  }
  if (prodigyACMEAccountEmailValid(account.accountEmail) == false)
  {
    if (failure) failure->assign("acme account accountEmail must be local@domain with a dotted DNS name"_ctv);
    return false;
  }
  if (account.termsAgreed == false)
  {
    if (failure) failure->assign("acme account requires termsAgreed=true"_ctv);
    return false;
  }
  if (failure) failure->clear();
  return true;
}

// Resolve a validated account into the cluster's ACME contact.  Certbot
// install/path/version stay owned by the cluster registry's normalization.
static inline void mothershipApplyACMEAccountContact(const MothershipACMEAccount& account, ProdigyACMEConfig& acme)
{
  acme.accountEmail = account.accountEmail;
  acme.termsAgreed = account.termsAgreed;
}

// A request enables ACME either by account reference (production) or by the
// legacy inline contact; never both.  On success the cluster records the
// reference and carries the resolved contact.
static inline bool mothershipResolveClusterACMEAccount(MothershipProdigyCluster& cluster,
                                                       bool requestHasInlineACME,
                                                       const MothershipACMEAccount& account,
                                                       String *failure = nullptr)
{
  if (requestHasInlineACME)
  {
    if (failure) failure->assign("acmeAccountName and inline acme are mutually exclusive"_ctv);
    return false;
  }
  if (account.name.equals(cluster.acmeAccountName) == false)
  {
    if (failure) failure->assign("acme account does not match acmeAccountName"_ctv);
    return false;
  }
  if (mothershipValidateACMEAccount(account, failure) == false)
  {
    return false;
  }
  cluster.acme = {};
  mothershipApplyACMEAccountContact(account, cluster.acme);
  if (failure) failure->clear();
  return true;
}
