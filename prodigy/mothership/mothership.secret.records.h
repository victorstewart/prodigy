#pragma once

// Which of Mothership's records the vault keeps, and how they are read from
// and put back into its registries. Nothing that Mothership stores is left out
// silently: every record family and every file beside the registries is listed
// here with what happens to it when the machine is lost.

#include <prodigy/mothership/mothership.acme.accounts.h>
#include <prodigy/mothership/mothership.secret.store.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>

struct MothershipRecordDecision {
  std::string_view store; // the registry, or empty for a file
  std::string_view name; // the family, or what the file's name starts with
  std::string_view kinds; // the kinds of item that hold it, or empty
  std::string_view reason; // why a fresh machine can do without it
};

constexpr inline MothershipRecordDecision mothershipRecordDecisions[] = {
    {"provider_credentials", "provider_credentials", "credential", {}},
    {"acme_accounts", "acme_accounts", "acme-account", {}},
    {"clusters", "clusters", "cluster", {}},
    {"clusters", "public_ipv6_fleet_pool", "fleet", {}},
    {"clusters", "fleet", "fleet", {}},
    {"clusters", "delegated_public_ipv6_origins", "origin", {}},
    {"clusters", "local_membership_cleanup", "cleanup", {}},
    {"clusters", "remote_runtime_recovery_cohorts", "recovery", {}},
    {"clusters", "remote_runtime_recovery_handoffs", "recovery", {}},
    {"clusters", "upgrade_admissions", "recovery", "one that no unfinished recovery sealed is planned again"},
    {"clusters", "stateful_reseed", "reseed", {}},
    {"clusters", "clusters_by_uuid", {}, "it is rebuilt with each cluster"},
    {"clusters", "approved_cluster_bundles", {}, "nothing reads it"},
    {"clusters", "local_vm_boundaries", {}, "it describes virtual machines of the lost machine"},
    {"clusters", "local_vm_faults", {}, "it describes virtual machines of the lost machine"},
    {"clusters", "local_authority_recovery_cohorts", {}, "it can continue only on the machine that is a member"},
    {"fleet_releases", "fleet_entries", {}, "it is read back from the clusters, which hold the same entries"},

    {{}, "runtime-recovery", "recovery", "one of an ended recovery is a record of the past"},
    {{}, "secret_store.json", {}, "taking over writes it"},
    {{}, "daemon", {}, "it belongs to a running process"},
    {{}, "clusters.fleet-work", {}, "it is written again with the fleet"},
    {{}, "fleet_releases.", {}, "it is a lock, or says that a cluster lacks an entry, which reading the entries back finds out"},
    {{}, "clusters.", {}, "it is a lock"},
    {{}, "provider_credentials.", {}, "it is a lock"},
    {{}, "acme_accounts.", {}, "it is a lock"},
};

static inline const MothershipRecordDecision *mothershipRecordDecision(std::string_view store, std::string_view name)
{
  for (const MothershipRecordDecision& decision : mothershipRecordDecisions)
    if (decision.store == store && (store.empty() ? name.starts_with(decision.name) : name == decision.name)) return &decision;
  return nullptr;
}

class MothershipVaultFile {
public:
  String name; // <operation>/<file>, below the registry's runtime-recovery directory
  String bytes;
};

template <typename S>
static void serialize(S&& serializer, MothershipVaultFile& file)
{
  serializer.text1b(file.name, 256);
  serializer.text1b(file.bytes, UINT32_MAX);
}

class MothershipVaultBundle {
public:
  Vector<MothershipVaultRow> rows;
  Vector<MothershipVaultFile> files;
};

template <typename S>
static void serialize(S&& serializer, MothershipVaultBundle& bundle)
{
  serializer.container(bundle.rows, UINT32_MAX);
  serializer.container(bundle.files, UINT32_MAX);
}

// What a recovery keeps beside the registry and reads again when it resumes.
constexpr inline const char *mothershipRecoveryFiles[] = {"request.bin", "startup-request.bin", "startup-witnesses.bin", "abort-before-installation.bin"};

// A login or a file of this machine, which no copy of the record brings back.
// Answers what it is, or null for a credential that the vault holds whole.
static inline const char *mothershipCredentialReference(const MothershipProviderCredential& credential)
{
  switch (credential.mode)
  {
    case MothershipProviderCredentialMode::staticMaterial: return nullptr;
    case MothershipProviderCredentialMode::gcloud:
    case MothershipProviderCredentialMode::gcloudImpersonation: return "this machine's gcloud login";
    case MothershipProviderCredentialMode::externalAccountFile: return "a file on this machine";
    case MothershipProviderCredentialMode::azureCli: return "this machine's az login";
    case MothershipProviderCredentialMode::awsCli: return "this machine's aws login";
    case MothershipProviderCredentialMode::awsImds: return "the cloud identity of this machine";
  }
  return "something on this machine";
}

static inline bool mothershipACMEAccountSecretRecord(const MothershipACMEAccount& account, MothershipSecretRecord& record)
{
  record = {};
  record.key = "acme-account/" + mothershipSecretText(account.name);
  record.title = "Prodigy ACME account " + mothershipSecretText(account.name);
  MothershipACMEAccount copy = account;
  String bytes;
  BitseryEngine::serialize(bytes, copy);
  record.bytes = mothershipSecretText(bytes);
  record.plain.push_back({"account email", mothershipSecretText(account.accountEmail)});
  return account.name.size() > 0 && mothershipSecretDigest(bytes, record.digest);
}

// Every record that the vault should hold, and the way back.
class MothershipSecretRecords {
private:

  MothershipClusterRegistry& clusters;
  MothershipProviderCredentialRegistry& credentials;
  MothershipACMEAccountRegistry& accounts;

  static String stringOf(const std::string& text)
  {
    String value = {};
    value.assign(reinterpret_cast<const uint8_t *>(text.data()), text.size());
    return value;
  }

  static std::string uuidText(uint128_t uuid)
  {
    String text = {};
    text.assignItoh(uuid);
    return mothershipSecretText(text);
  }

  static std::optional<MothershipVaultRows> rowsOf(std::string_view kind)
  {
    if (kind == "fleet") return MothershipVaultRows::fleetPool;
    if (kind == "origin") return MothershipVaultRows::delegatedOrigin;
    if (kind == "cleanup") return MothershipVaultRows::membershipCleanup;
    if (kind == "recovery") return MothershipVaultRows::runtimeRecovery;
    if (kind == "reseed") return MothershipVaultRows::statefulReseed;
    return std::nullopt;
  }

  std::filesystem::path recoveryDirectory(void)
  {
    return std::filesystem::path(mothershipSecretText(clusters.path())).parent_path() / "runtime-recovery";
  }

  // Answers false only if a file exists and cannot be read.
  static bool readRecoveryFile(const std::filesystem::path& path, bool& exists, String& bytes)
  {
    struct stat info = {};
    exists = ::lstat(path.c_str(), &info) == 0;
    if (!exists) return errno == ENOENT || errno == ENOTDIR;
    std::ifstream file(path, std::ios::binary);
    std::string text((std::istreambuf_iterator<char>(file)), {});
    bytes = stringOf(text);
    OPENSSL_cleanse(text.data(), text.size());
    return S_ISREG(info.st_mode) && !file.bad() && bytes.size() == uint64_t(info.st_size);
  }

  bool readBundle(MothershipVaultRows kind, uint128_t clusterUUID, MothershipVaultBundle& bundle, String& failure)
  {
    bundle = {};
    if (!clusters.readVaultRows(kind, clusterUUID, bundle.rows, &failure)) return false;
    if (kind != MothershipVaultRows::runtimeRecovery) return true;
    for (const uint128_t operation : MothershipClusterRegistry::vaultRowRecoveryOperations(bundle.rows))
      for (const char *name : mothershipRecoveryFiles)
      {
        const std::string relative = uuidText(operation) + "/" + name;
        MothershipVaultFile file = {};
        bool exists = false;
        if (!readRecoveryFile(recoveryDirectory() / relative, exists, file.bytes))
        {
          failure.snprintf<"cannot read the recovery file {}"_ctv>(stringOf(relative));
          return false;
        }
        file.name = stringOf(relative);
        if (exists) bundle.files.push_back(std::move(file));
      }
    return true;
  }

  static bool writeRecoveryFile(const std::filesystem::path& path, const String& bytes)
  {
    std::error_code error;
    std::filesystem::create_directories(path.parent_path(), error);
    if (error || ::chmod(path.parent_path().c_str(), 0700) != 0) return false;
    const std::string temporary = path.string() + ".restored";
    const int file = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    size_t written = 0;
    while (file >= 0 && written < bytes.size())
    {
      const ssize_t count = ::write(file, bytes.data() + written, bytes.size() - written);
      if (count < 0 && errno == EINTR) continue;
      if (count <= 0) break;
      written += size_t(count);
    }
    const bool complete = file >= 0 && written == bytes.size() && ::fsync(file) == 0;
    if (file >= 0) ::close(file);
    if (complete && ::rename(temporary.c_str(), path.c_str()) == 0)
    {
      const int directory = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      const bool synced = directory >= 0 && ::fsync(directory) == 0;
      if (directory >= 0) ::close(directory);
      return synced;
    }
    ::unlink(temporary.c_str());
    return false;
  }

  bool replaceBundle(MothershipVaultRows kind, uint128_t clusterUUID, const MothershipVaultBundle& bundle, String& failure)
  {
    const auto operations = MothershipClusterRegistry::vaultRowRecoveryOperations(bundle.rows);
    // The vault does not choose where on this machine a file is written.
    for (const MothershipVaultFile& file : bundle.files)
    {
      const std::string name = mothershipSecretText(file.name);
      const bool expected = kind == MothershipVaultRows::runtimeRecovery &&
                            std::any_of(operations.begin(), operations.end(), [&](uint128_t operation) {
                              return std::any_of(std::begin(mothershipRecoveryFiles), std::end(mothershipRecoveryFiles),
                                                 [&](const char *known) { return name == uuidText(operation) + "/" + known; });
                            });
      if (expected) continue;
      failure.assign("the copy holds a file that does not belong to it"_ctv);
      return false;
    }
    // Files first: the rows are what makes the recovery visible.
    for (const uint128_t operation : operations)
      for (const char *known : mothershipRecoveryFiles)
      {
        const std::string relative = uuidText(operation) + "/" + known;
        const auto file = std::find_if(bundle.files.begin(), bundle.files.end(), [&](const auto& candidate) { return mothershipSecretText(candidate.name) == relative; });
        const std::filesystem::path path = recoveryDirectory() / relative;
        if (file != bundle.files.end() ? writeRecoveryFile(path, file->bytes) : ::unlink(path.c_str()) == 0 || errno == ENOENT || errno == ENOTDIR) continue;
        failure.snprintf<"cannot write the recovery file {}"_ctv>(stringOf(relative));
        return false;
      }
    return clusters.replaceVaultRows(kind, clusterUUID, bundle.rows, &failure);
  }

  // One record made of rows. It stays out if the registry holds none.
  void collectRows(const char *kind, uint128_t clusterUUID, const std::string& suffix, const std::string& title, std::vector<MothershipSecretRecord>& records)
  {
    MothershipSecretRecord record;
    record.key = std::string(kind) + "/" + suffix;
    record.title = title;
    record.operation = mothershipSecretKind(record.key)->operation;
    MothershipVaultBundle bundle = {};
    String bytes = {}, failure = {};
    if (!readBundle(*rowsOf(kind), clusterUUID, bundle, failure)) record.problem = "the registry cannot be read: " + mothershipSecretText(failure);
    else if (bundle.rows.empty()) return;
    else
    {
      BitseryEngine::serialize(bytes, bundle);
      record.bytes = mothershipSecretText(bytes);
      if (!mothershipSecretDigest(bytes, record.digest)) record.problem = "its digest cannot be computed";
      OPENSSL_cleanse(bytes.data(), bytes.size());
    }
    records.push_back(std::move(record));
  }

public:

  MothershipSecretRecords(MothershipClusterRegistry& clusterRegistry, MothershipProviderCredentialRegistry& credentialRegistry, MothershipACMEAccountRegistry& accountRegistry)
      : clusters(clusterRegistry), credentials(credentialRegistry), accounts(accountRegistry) {}

  // Test clusters are disposable, so they have no copy. A record that cannot
  // be read is among the records with its problem, and hides no other one.
  bool collect(std::vector<MothershipSecretRecord>& records, String& failure)
  {
    records.clear();
    Vector<MothershipProviderCredential> storedCredentials;
    if (credentials.listCredentials(storedCredentials, &failure) == false) return false;
    for (const MothershipProviderCredential& credential : storedCredentials)
      if (mothershipCredentialSecretRecord(credential, records.emplace_back()) == false) return false;
    Vector<MothershipACMEAccount> storedAccounts;
    if (accounts.listAccounts(storedAccounts, &failure) == false) return false;
    for (const MothershipACMEAccount& account : storedAccounts)
      if (mothershipACMEAccountSecretRecord(account, records.emplace_back()) == false) return false;
    collectRows("fleet", 0, "ipv6-pool", "Prodigy public IPv6 fleet prefix", records);
    MothershipFleetRecord fleet = {};
    String fleetFailure = {};
    if (clusters.loadFleet(fleet, &fleetFailure))
    {
      if (mothershipFleetSecretRecord(fleet, records.emplace_back()) == false) return false;
    }
    else if (fleetFailure.equal("record not found"_ctv) == false)
    {
      failure = fleetFailure;
      return false;
    }
    Vector<MothershipProdigyCluster> storedClusters;
    if (clusters.listClusters(storedClusters, &failure) == false) return false;
    for (const MothershipProdigyCluster& cluster : storedClusters)
    {
      if (cluster.deploymentMode == MothershipClusterDeploymentMode::test) continue;
      if (mothershipClusterSecretRecord(cluster, records.emplace_back()) == false) return false;
      const std::string uuid = uuidText(cluster.clusterUUID), name = mothershipSecretText(cluster.name);
      collectRows("origin", cluster.clusterUUID, uuid, "Prodigy delegated IPv6 origin of cluster " + name, records);
      collectRows("cleanup", cluster.clusterUUID, uuid, "Prodigy unfinished machine cleanup of cluster " + name, records);
      collectRows("recovery", cluster.clusterUUID, uuid, "Prodigy unfinished recovery of cluster " + name, records);
      collectRows("reseed", cluster.clusterUUID, uuid, "Prodigy unfinished reseed of cluster " + name, records);
    }
    return true;
  }

  // This machine's digest for a key, or empty if it has no such record.
  std::string digest(const std::string& key)
  {
    std::vector<MothershipSecretRecord> records;
    String ignored = {};
    if (collect(records, ignored) == false) return "unreadable";
    for (const auto& record : records)
      if (record.key == key) return record.problem.empty() ? record.digest : "unreadable";
    return {};
  }

  bool import(const std::string& key, const std::string& text, std::string& reason)
  {
    const std::string kind = key.substr(0, key.find('/'));
    String bytes = stringOf(text), failure = {};
    bool ok = false;
    if (kind == "cluster")
    {
      MothershipProdigyCluster cluster = {};
      ok = MothershipClusterRegistry::parseClusterRecord(bytes, cluster, &failure);
      if (ok && mothershipClusterSecretKey(cluster.clusterUUID) != key)
      {
        failure.assign("the item holds another cluster's record"_ctv);
        ok = false;
      }
      ok = ok && clusters.restoreClusterRecord(cluster, &failure);
    }
    else if (kind == "credential")
    {
      MothershipProviderCredential credential = {};
      ok = BitseryEngine::deserializeSafe(bytes, credential) && "credential/" + mothershipSecretText(credential.name) == key;
      if (ok == false) failure.assign("the item holds an unreadable credential"_ctv);
      ok = ok && credentials.restoreCredentialRecord(credential, &failure);
    }
    else if (kind == "acme-account")
    {
      MothershipACMEAccount account = {};
      ok = BitseryEngine::deserializeSafe(bytes, account) && "acme-account/" + mothershipSecretText(account.name) == key;
      if (ok == false) failure.assign("the item holds an unreadable ACME account"_ctv);
      ok = ok && accounts.restoreAccountRecord(account, &failure);
    }
    else if (kind == "fleet" && key != "fleet/ipv6-pool")
    {
      MothershipFleetRecord fleet = {};
      ok = mothershipDecodeFleetRecord(bytes, fleet, &failure);
      if (ok && mothershipFleetSecretKey(fleet.roster.fleetUUID) != key)
      {
        failure.assign("the item holds another fleet's record"_ctv);
        ok = false;
      }
      ok = ok && clusters.restoreFleet(fleet, &failure);
    }
    else if (const auto rows = rowsOf(kind))
    {
      MothershipVaultBundle bundle = {};
      ok = BitseryEngine::deserializeSafe(bytes, bundle) && bundle.rows.empty() == false;
      if (ok == false) failure.assign("the item holds unreadable records"_ctv);
      ok = ok && importRows(key, *rows, bundle, failure);
    }
    OPENSSL_cleanse(bytes.data(), bytes.size());
    if (ok == false) reason = mothershipSecretText(failure);
    return ok;
  }

  // Takes an operation that ended elsewhere out of the registry.
  bool drop(const std::string& key, std::string& reason)
  {
    const auto rows = rowsOf(key.substr(0, key.find('/')));
    String failure = {};
    if (rows && importRows(key, *rows, {}, failure)) return true;
    reason = failure.size() ? mothershipSecretText(failure) : "it is no operation";
    return false;
  }

private:

  bool importRows(const std::string& key, MothershipVaultRows kind, const MothershipVaultBundle& bundle, String& failure)
  {
    uint128_t clusterUUID = 0;
    if (kind == MothershipVaultRows::fleetPool)
    {
      MothershipPublicIPv6FleetPool pool = {}, recorded = {};
      if (key != "fleet/ipv6-pool" || bundle.rows.size() != 1 || !BitseryEngine::deserializeSafe(bundle.rows[0].value, pool))
      {
        failure.assign("the item holds an unreadable fleet prefix"_ctv);
        return false;
      }
      // Clusters that are already here get their part of it, as when it was
      // first registered. It never replaces another prefix.
      return clusters.registerPublicIPv6FleetPool(pool, recorded, &failure);
    }
    const String identity = stringOf(key.substr(key.find('/') + 1));
    MothershipProdigyCluster cluster = {};
    if (!prodigyParseCanonicalHex128(identity, clusterUUID) || !clusters.getClusterByIdentity(identity, cluster, &failure))
    {
      if (failure.empty() || failure.equal("record not found"_ctv)) failure.assign("its cluster is not registered here"_ctv);
      return false;
    }
    return replaceBundle(kind, cluster.clusterUUID, bundle, failure);
  }
};
