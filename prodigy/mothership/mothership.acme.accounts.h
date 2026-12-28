#pragma once

#include <cstdint>
#include <cstdlib>

#include <networking/includes.h>
#include <services/time.h>
#include <types/types.containers.h>
#include <databases/embedded/tidesdb.h>
#include <prodigy/mothership/mothership.tidesdb.inline.store.h>
#include <prodigy/mothership/mothership.acme.account.types.h>

// Durable Mothership store of named ACME accounts.  It mirrors the provider
// credential registry: one TidesDB store beside the cluster registry, owned by
// the Mothership daemon, values kept inline.
class MothershipACMEAccountRegistry {
private:

  MothershipInlineTidesDB db;

  constexpr static auto accountsColumnFamily = "acme_accounts"_ctv;

  static void resolveDefaultDBPath(String& path)
  {
    if (const char *overridePath = getenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH"); overridePath && overridePath[0] != '\0')
    {
      path.snprintf<"{}/acme_accounts"_ctv>(String(overridePath));
      return;
    }

    if (const char *home = getenv("HOME"); home && home[0] != '\0')
    {
      path.snprintf<"{}/.prodigy/mothership/acme_accounts"_ctv>(String(home));
      return;
    }

    path.assign("/tmp/prodigy-mothership/acme_accounts"_ctv);
  }

  static bool decodeAccount(const String& serialized, MothershipACMEAccount& account)
  {
    account = {};
    return BitseryEngine::deserializeSafe(serialized, account);
  }

  bool writeAccount(const MothershipACMEAccount& account, String *failure)
  {
    String serialized = {};
    MothershipACMEAccount copy = account;
    BitseryEngine::serialize(serialized, copy);
    return db.write(accountsColumnFamily, account.name, serialized, failure);
  }

  // Missing is a distinct, non-error outcome.
  bool readAccount(const String& name, MothershipACMEAccount& account, bool& exists, String *failure)
  {
    exists = false;
    String serialized = {};
    String readFailure = {};
    if (db.read(accountsColumnFamily, name, serialized, &readFailure) == false)
    {
      if (readFailure == "record not found"_ctv)
      {
        if (failure) failure->clear();
        return true;
      }
      if (failure) *failure = readFailure;
      return false;
    }
    if (decodeAccount(serialized, account) == false)
    {
      if (failure) failure->assign("acme account decode failed"_ctv);
      return false;
    }
    exists = true;
    if (failure) failure->clear();
    return true;
  }

public:

  explicit MothershipACMEAccountRegistry(const String& path = ""_ctv)
      : db(path.size() > 0 ? path : []() -> String {
          String resolved;
          resolveDefaultDBPath(resolved);
          return resolved;
        }(),
           // Cluster records name accounts, so an answered account is on disk.
           TidesDB::Durability::full, registryColumnFamilies())
  {
  }

  static std::vector<std::string> registryColumnFamilies(void) { return {MothershipInlineTidesDBStore::text(accountsColumnFamily)}; }

  bool prepareStore(MothershipInlineTidesDBReport& report, bool forceRewrite, String *failure = nullptr)
  {
    return db.prepare(failure, forceRewrite, &report);
  }

  bool openStore(String *failure = nullptr)
  {
    return db.prepare(failure);
  }

  const String& path(void) const
  {
    return db.path();
  }

  // Creating an existing name succeeds only when the stored contact is
  // identical, so a provisioning script can rerun safely; a different
  // contact must go through updateAccount.
  bool createAccount(const MothershipACMEAccount& request, MothershipACMEAccount *storedAccount = nullptr,
                     bool *created = nullptr, String *failure = nullptr)
  {
    if (created) *created = false;
    if (mothershipValidateACMEAccount(request, failure) == false) return false;
    auto section = db.section();
    MothershipACMEAccount existing = {};
    bool exists = false;
    if (readAccount(request.name, existing, exists, failure) == false) return false;
    if (exists)
    {
      if (existing.sameContact(request) == false)
      {
        if (failure) failure->assign("acme account already exists with a different contact; use updateACMEAccount"_ctv);
        return false;
      }
      if (storedAccount) *storedAccount = existing;
      return true;
    }
    MothershipACMEAccount stored = {};
    stored.name = request.name;
    stored.accountEmail = request.accountEmail;
    stored.termsAgreed = request.termsAgreed;
    stored.createdAtMs = Time::now<TimeResolution::ms>();
    stored.updatedAtMs = stored.createdAtMs;
    if (writeAccount(stored, failure) == false) return false;
    if (created) *created = true;
    if (storedAccount) *storedAccount = stored;
    return true;
  }

  // Changes the contact of an existing account.  Rewriting the same contact
  // is an idempotent success that keeps updatedAtMs.
  bool updateAccount(const MothershipACMEAccount& request, MothershipACMEAccount *storedAccount = nullptr,
                     bool *changed = nullptr, String *failure = nullptr)
  {
    if (changed) *changed = false;
    if (mothershipValidateACMEAccount(request, failure) == false) return false;
    auto section = db.section();
    MothershipACMEAccount existing = {};
    bool exists = false;
    if (readAccount(request.name, existing, exists, failure) == false) return false;
    if (exists == false)
    {
      if (failure) failure->assign("acme account not found"_ctv);
      return false;
    }
    if (existing.sameContact(request))
    {
      if (storedAccount) *storedAccount = existing;
      return true;
    }
    MothershipACMEAccount stored = existing;
    stored.accountEmail = request.accountEmail;
    stored.termsAgreed = request.termsAgreed;
    stored.updatedAtMs = Time::now<TimeResolution::ms>();
    if (writeAccount(stored, failure) == false) return false;
    if (changed) *changed = true;
    if (storedAccount) *storedAccount = stored;
    return true;
  }

  bool getAccount(const String& name, MothershipACMEAccount& account, String *failure = nullptr)
  {
    if (mothershipACMEAccountNameValid(name) == false)
    {
      if (failure) failure->assign("acme account name is invalid"_ctv);
      return false;
    }
    bool exists = false;
    if (readAccount(name, account, exists, failure) == false) return false;
    if (exists == false)
    {
      if (failure) failure->assign("acme account not found"_ctv);
      return false;
    }
    return true;
  }

  bool listAccounts(Vector<MothershipACMEAccount>& accounts, String *failure = nullptr)
  {
    accounts.clear();
    Vector<String> serializedAccounts = {};
    if (db.listValues(accountsColumnFamily, serializedAccounts, failure) == false) return false;
    for (const String& serialized : serializedAccounts)
    {
      MothershipACMEAccount account = {};
      if (decodeAccount(serialized, account) == false)
      {
        if (failure) failure->assign("acme account decode failed"_ctv);
        return false;
      }
      accounts.push_back(std::move(account));
    }
    return true;
  }

  // Puts back a record copied out of this registry, unchanged.
  bool restoreAccountRecord(const MothershipACMEAccount& account, String *failure = nullptr)
  {
    return mothershipValidateACMEAccount(account, failure) && writeAccount(account, failure);
  }

  // The caller supplies the current cluster records; an account that any
  // cluster still references cannot be removed.
  bool removeAccount(const String& name, const Vector<MothershipProdigyCluster>& clusters, String *failure = nullptr)
  {
    auto section = db.section();
    MothershipACMEAccount existing = {};
    if (getAccount(name, existing, failure) == false) return false;
    for (const MothershipProdigyCluster& cluster : clusters)
    {
      if (cluster.acmeAccountName.equals(name))
      {
        if (failure)
        {
          failure->assign("acme account is still referenced by cluster "_ctv);
          failure->append(cluster.name);
        }
        return false;
      }
    }
    return db.remove(accountsColumnFamily, name, failure);
  }
};
