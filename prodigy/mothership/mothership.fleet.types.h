#pragma once

// Mothership's durable record of the fleet (prodigy/fleet.h): the roster and
// the key that signs it, what each cluster still has to be told, and the
// application IDs reserved for the whole fleet. It is one record, so a cluster
// joins together with its application IDs or not at all.
//
// The registry stores it (MothershipClusterRegistry::loadFleet, mutateFleet);
// prodigy/mothership/mothership.fleet.h acts on it.

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

#include <openssl/crypto.h>
#include <prodigy/fleet.applications.h>
#include <prodigy/fleet.h>

// When Mothership next tries a cluster that it could not reach. Every command
// may try, so a cluster that stays away costs one attempt per interval.
struct MothershipFleetRetry {
  static constexpr int64_t firstMs = 15 * 1000;
  static constexpr uint32_t failureLimit = 1024;

  uint32_t failures = 0;
  int64_t retryAtMs = 0;
  String lastFailure;

  void clear(void)
  {
    failures = 0;
    retryAtMs = 0;
    lastFailure.clear();
  }

  void fail(int64_t nowMs, int64_t longestMs, const String& failure)
  {
    if (failures < 32) ++failures;
    retryAtMs = nowMs + std::min(longestMs, firstMs << std::min(failures - 1, 20u));
    lastFailure.clear();
    lastFailure.append(failure.data(), std::min<uint64_t>(failure.size(), failureLimit));
  }

  // A clock that was set back must not postpone the next attempt for long.
  bool due(int64_t nowMs, int64_t longestMs) const
  {
    return retryAtMs <= nowMs || retryAtMs - nowMs > longestMs;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipFleetRetry& retry)
{
  serializer.value4b(retry.failures);
  serializer.value8b(retry.retryAtMs);
  serializer.text1b(retry.lastFailure, MothershipFleetRetry::failureLimit);
}

// What a removal has seen and must still see once more before it finishes.
enum class MothershipFleetRemovalEvidence : uint8_t {
  none = 0,
  drained = 1, // the others have all its writes
  gone = 2     // no reachable cluster hears it
};

class MothershipFleetMember {
public:

  static constexpr int64_t longestRetryMs = 10 * 60 * 1000;

  uint128_t clusterUUID = 0;
  // The cluster's X25519 private key, only until it acknowledged the first
  // configuration. The roster has its public half.
  std::array<uint8_t, 32> pendingPrivateKey = {};
  // The newest roster generation this cluster is known to hold.
  uint64_t heldGeneration = 0;
  MothershipFleetRetry retry;
  // The operator removed it, and it leaves the roster once it has drained.
  bool removing = false;
  MothershipFleetRemovalEvidence evidence = MothershipFleetRemovalEvidence::none;
  int64_t evidenceSinceMs = 0;

  bool keyPending(void) const
  {
    return prodigyManagementNonZero(pendingPrivateKey.data(), pendingPrivateKey.size());
  }

  void clearEvidence(void)
  {
    evidence = MothershipFleetRemovalEvidence::none;
    evidenceSinceMs = 0;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipFleetMember& member)
{
  serializer.value16b(member.clusterUUID);
  for (uint8_t& byte : member.pendingPrivateKey) serializer.value1b(byte);
  serializer.value8b(member.heldGeneration);
  serializer.object(member.retry);
  serializer.value1b(member.removing);
  serializer.value1b(member.evidence);
  serializer.value8b(member.evidenceSinceMs);
}

// A cluster that left the roster and has not confirmed that it knows. It also
// learns that from the others, so nothing depends on this.
class MothershipFleetLeaver {
public:

  static constexpr int64_t longestRetryMs = 24 * 60 * 60 * 1000;

  uint128_t clusterUUID = 0;
  uint8_t tag = 0;
  String name;
  MothershipFleetRetry retry;
};

template <typename S>
static void serialize(S&& serializer, MothershipFleetLeaver& leaver)
{
  serializer.value16b(leaver.clusterUUID);
  serializer.value1b(leaver.tag);
  serializer.text1b(leaver.name, ProdigyFleetCluster::nameLimit);
  serializer.object(leaver.retry);
}

class MothershipFleetRecord {
public:

  static constexpr uint32_t currentVersion = 1;

  uint32_t version = currentVersion;
  // Signs every roster. Losing it freezes the fleet as it is, so the secret
  // store keeps a copy.
  std::array<uint8_t, 32> signingPrivateKey = {};
  std::array<uint8_t, 32> signingPublicKey = {};
  ProdigyFleetRoster roster;
  Vector<MothershipFleetMember> members; // one for each cluster of the roster, in its order
  Vector<MothershipFleetLeaver> leavers;
  Vector<ProdigyReservedApplication> applications; // ascending by ID

  MothershipFleetRecord() = default;
  MothershipFleetRecord(const MothershipFleetRecord&) = default;
  MothershipFleetRecord& operator=(const MothershipFleetRecord&) = default;
  ~MothershipFleetRecord() { wipe(); }

  void wipe(void)
  {
    OPENSSL_cleanse(signingPrivateKey.data(), signingPrivateKey.size());
    for (MothershipFleetMember& member : members) OPENSSL_cleanse(member.pendingPrivateKey.data(), member.pendingPrivateKey.size());
  }

  MothershipFleetMember *member(uint128_t clusterUUID)
  {
    for (MothershipFleetMember& candidate : members)
      if (candidate.clusterUUID == clusterUUID && clusterUUID != 0) return &candidate;
    return nullptr;
  }

  const MothershipFleetMember *member(uint128_t clusterUUID) const
  {
    return const_cast<MothershipFleetRecord *>(this)->member(clusterUUID);
  }

  ProdigyFleetCluster *cluster(uint128_t clusterUUID)
  {
    return const_cast<ProdigyFleetCluster *>(roster.findUUID(clusterUUID));
  }

  uint16_t applicationID(const String& name) const
  {
    for (const ProdigyReservedApplication& application : applications)
      if (application.name.equals(name)) return application.applicationID;
    return 0;
  }

  const ProdigyReservedApplication *application(uint16_t applicationID) const
  {
    for (const ProdigyReservedApplication& candidate : applications)
      if (candidate.applicationID == applicationID) return &candidate;
    return nullptr;
  }

  // The lowest ID that no application of the fleet has, and none of the one
  // cluster that will reserve it, or 0.
  uint16_t nextApplicationID(const ProdigyReservedApplications& held) const
  {
    std::vector<bool> used(UINT16_MAX + 1, false);
    for (const ProdigyReservedApplication& application : applications) used[application.applicationID] = true;
    for (const ProdigyReservedApplication& application : held.applications) used[application.applicationID] = true;
    for (uint32_t next = 1; next <= UINT16_MAX; ++next)
      if (!used[next]) return uint16_t(next);
    return 0;
  }

  // Whether some cluster still has to be told something.
  bool unfinished(void) const
  {
    if (!leavers.empty()) return true;
    for (const MothershipFleetMember& member : members)
      if (member.removing || member.heldGeneration < roster.generation) return true;
    return false;
  }
};

template <typename S>
static void serialize(S&& serializer, MothershipFleetRecord& record)
{
  serializer.value4b(record.version);
  for (uint8_t& byte : record.signingPrivateKey) serializer.value1b(byte);
  for (uint8_t& byte : record.signingPublicKey) serializer.value1b(byte);
  serializer.object(record.roster);
  serializer.container(record.members, UINT8_MAX, [](auto& nested, MothershipFleetMember& member) { nested.object(member); });
  serializer.container(record.leavers, UINT8_MAX, [](auto& nested, MothershipFleetLeaver& leaver) { nested.object(leaver); });
  serializer.container(record.applications, UINT16_MAX,
                       [](auto& nested, ProdigyReservedApplication& application) { nested.object(application); });
}

static inline bool mothershipFleetRecordValid(const MothershipFleetRecord& record, String *failure = nullptr)
{
  auto fail = [&](const char *reason) {
    if (failure != nullptr) failure->assign(reason);
    return false;
  };
  if (record.version != MothershipFleetRecord::currentVersion) return fail("the fleet record was written by another version of Mothership");
  if (!prodigyFleetRosterValid(record.roster, failure)) return false;
  if (record.members.size() != record.roster.clusters.size()) return fail("the fleet record does not match its roster");
  for (uint32_t index = 0; index < record.members.size(); ++index)
  {
    const MothershipFleetMember& member = record.members[index];
    if (member.clusterUUID != record.roster.clusters[index].clusterUUID) return fail("the fleet record does not match its roster");
    if (member.heldGeneration > record.roster.generation || (member.keyPending() && member.heldGeneration != 0) ||
        member.evidence > MothershipFleetRemovalEvidence::gone) return fail("a cluster of the fleet record is inconsistent");
    if (member.removing && record.roster.clusters[index].state != ProdigyFleetClusterState::draining)
      return fail("a cluster that is being removed is not draining");
  }
  for (uint32_t index = 0; index < record.leavers.size(); ++index)
  {
    const MothershipFleetLeaver& leaver = record.leavers[index];
    if (leaver.clusterUUID == 0 || leaver.name.empty() || !record.roster.retired(leaver.tag) ||
        record.roster.findUUID(leaver.clusterUUID) != nullptr) return fail("a removed cluster of the fleet record is inconsistent");
    for (uint32_t earlier = 0; earlier < index; ++earlier)
      if (record.leavers[earlier].clusterUUID == leaver.clusterUUID) return fail("the fleet record names a removed cluster twice");
  }
  ProdigyReservedApplications applications = {};
  applications.applications = record.applications;
  if (!applications.valid()) return fail("the fleet's application IDs are inconsistent");
  return true;
}

// The signing key must be the private half of the public key that every
// cluster of the fleet was given.
static inline bool mothershipFleetSigningKeyMatches(const MothershipFleetRecord& record)
{
  ProdigySignedFleetRoster signedRoster = {};
  ProdigyFleetRoster roster = {};
  return prodigySignFleetRoster(record.roster, record.signingPrivateKey, signedRoster) &&
         prodigyVerifyFleetRoster(signedRoster, record.signingPublicKey, roster);
}

static inline bool mothershipEncodeFleetRecord(const MothershipFleetRecord& record, String& bytes)
{
  MothershipFleetRecord copy = record;
  bytes.clear();
  return BitseryEngine::serialize(bytes, copy) != 0;
}

static inline bool mothershipDecodeFleetRecord(const String& bytes, MothershipFleetRecord& record, String *failure = nullptr)
{
  record = {};
  uint32_t version = 0;
  if (bytes.size() >= sizeof(version)) std::memcpy(&version, bytes.data(), sizeof(version));
  if (version == MothershipFleetRecord::currentVersion)
  {
    if (BitseryEngine::deserializeSafe(bytes, record) && mothershipFleetRecordValid(record, failure)) return true;
    if (failure != nullptr && failure->empty()) failure->assign("the fleet record cannot be read"_ctv);
  }
  else if (failure != nullptr)
  {
    failure->assign("the fleet record was written by another version of Mothership"_ctv);
  }
  record.wipe();
  record = {};
  return false;
}

static inline bool mothershipCreateFleetRecord(const IPPrefix& aggregate, const IPPrefix& sharedIPv4, MothershipFleetRecord& record,
                                               String *failure = nullptr)
{
  record = {};
  record.roster.fleetUUID = Random::generateNumberWithNBits<128, uint128_t>();
  record.roster.generation = 1;
  record.roster.aggregate = aggregate;
  record.roster.sharedIPv4 = sharedIPv4;
  if (!prodigyFleetGenerateSigningKey(record.signingPrivateKey, record.signingPublicKey))
  {
    if (failure != nullptr) failure->assign("the fleet's signing key could not be generated"_ctv);
    return false;
  }
  return mothershipFleetRecordValid(record, failure);
}

// Whether `next` may replace `current`. The roster only moves forward, and an
// application ID is never given back or given to another application, because
// it is part of service names and stored data in every cluster.
static inline bool mothershipFleetRecordSucceeds(const MothershipFleetRecord& current, const MothershipFleetRecord& next,
                                                 String *failure = nullptr)
{
  auto fail = [&](const char *reason) {
    if (failure != nullptr) failure->assign(reason);
    return false;
  };
  if (!mothershipFleetRecordValid(next, failure)) return false;
  if (current.signingPrivateKey != next.signingPrivateKey || current.signingPublicKey != next.signingPublicKey)
    return fail("a fleet's signing key cannot change");
  ProdigyFleetRoster left = current.roster, right = next.roster;
  String leftBytes = {}, rightBytes = {};
  BitseryEngine::serialize(leftBytes, left);
  BitseryEngine::serialize(rightBytes, right);
  if (!leftBytes.equals(rightBytes) && !prodigyFleetRosterSucceeds(current.roster, next.roster, failure)) return false;
  auto after = next.applications.begin();
  for (const ProdigyReservedApplication& application : current.applications)
  {
    while (after != next.applications.end() && after->applicationID < application.applicationID) ++after;
    if (after == next.applications.end() || after->applicationID != application.applicationID || !after->name.equals(application.name))
      return fail("an application ID of the fleet cannot be given back");
  }
  return true;
}

// Reserves one pair for the fleet. False with the reason when the name or the
// ID already belongs to another.
static inline bool mothershipFleetReserveApplication(MothershipFleetRecord& record, const String& name, uint16_t applicationID,
                                                     String *failure = nullptr)
{
  if (applicationID == 0 || !prodigyApplicationNameValid(name))
  {
    if (failure != nullptr) failure->assign("the application name or ID is invalid"_ctv);
    return false;
  }
  const uint16_t held = record.applicationID(name);
  if (held == applicationID) return true;
  if (held != 0)
  {
    if (failure != nullptr) failure->snprintf<"application {} has ID {itoa} in the fleet, not {itoa}"_ctv>(name, held, applicationID);
    return false;
  }
  if (const ProdigyReservedApplication *other = record.application(applicationID); other != nullptr)
  {
    if (failure != nullptr) failure->snprintf<"ID {itoa} belongs to application {} in the fleet, not to {}"_ctv>(applicationID, other->name, name);
    return false;
  }
  ProdigyReservedApplication application = {};
  application.name.assign(name);
  application.applicationID = applicationID;
  auto at = std::lower_bound(record.applications.begin(), record.applications.end(), applicationID,
                             [](const ProdigyReservedApplication& entry, uint16_t id) { return entry.applicationID < id; });
  record.applications.insert(at, std::move(application));
  return true;
}

// Takes over every application ID that a cluster holds. A conflict changes
// nothing about the pair that the fleet has; each is reported.
static inline void mothershipFleetAdoptApplications(MothershipFleetRecord& record, const ProdigyReservedApplications& held, Vector<String>& conflicts)
{
  conflicts.clear();
  for (const ProdigyReservedApplication& application : held.applications)
  {
    String conflict = {};
    if (!mothershipFleetReserveApplication(record, application.name, application.applicationID, &conflict)) conflicts.push_back(conflict);
  }
}
