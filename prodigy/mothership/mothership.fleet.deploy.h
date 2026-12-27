#pragma once

// Deploying to a fleet: `deploy fleet <plan> <image>` for a plan with a "fleet"
// section, and the credentials and TLS authority such an application shares.
//
// Mothership decides and signs; the clusters carry out (prodigy/fleet.release.h).
// It first asks every cluster that can be reached whether it could run the plan,
// and changes nothing anywhere unless all of those that are to run it can. Then
// it writes the signed entry to its own store and hands it to them. From then on
// the clusters need nobody: a command that is interrupted, or a cluster that is
// away, changes only how soon Mothership can tell the outcome. The same command
// again takes up where the last one stopped.
//
// MothershipFleetDeploy reaches clusters and the store through
// MothershipFleetDeployHost, which tests replace.

#include <algorithm>
#include <functional>
#include <map>
#include <vector>

#include <simdjson.h>

#include <prodigy/fleet.client.h>
#include <prodigy/fleet.release.h>
#include <services/vault.h>

// The plan's "fleet" section as written.
//   "clusters": "every" | ["name", ...] | {"count": n}
//   "replicate": bool          shard groups pair with their cousins
//   "historyPercent": 1..75    only with replicate
struct MothershipFleetScopeRequest {
  bool present = false;
  DeploymentFleetScope scope = DeploymentFleetScope::cluster;
  Vector<String> names;
  uint32_t count = 0;
  bool replicate = false;
  uint8_t historyPercent = DeploymentFleet::defaultHistoryPercent;
};

static inline bool mothershipParseDeploymentPlanFleet(const simdjson::dom::element& value, MothershipFleetScopeRequest& request, String& failure)
{
  request = {};
  failure.clear();
  auto refuse = [&](const char *reason) {
    failure.assign(reason);
    request = {};
    return false;
  };
  using Type = simdjson::dom::element_type;
  if (value.type() != Type::OBJECT) return refuse("fleet requires a document");
  bool sawReplicate = false, sawHistory = false;
  for (auto field : value.get_object())
  {
    String key = {};
    key.setInvariant(field.key.data(), field.key.size());
    if (key.equal("clusters"_ctv))
    {
      if (request.scope != DeploymentFleetScope::cluster) return refuse("fleet.clusters appears twice");
      if (field.value.type() == Type::STRING)
      {
        String word = {};
        word.setInvariant(field.value.get_c_str());
        if (!word.equal("every"_ctv)) return refuse("fleet.clusters is \"every\", a list of cluster names, or {\"count\": n}");
        request.scope = DeploymentFleetScope::every;
      }
      else if (field.value.type() == Type::ARRAY)
      {
        request.scope = DeploymentFleetScope::named;
        for (auto item : field.value.get_array())
        {
          if (item.type() != Type::STRING) return refuse("fleet.clusters requires cluster names");
          String name = {};
          name.assign(item.get_c_str());
          if (name.empty()) return refuse("fleet.clusters names a cluster without a name");
          for (const String& other : request.names)
            if (other.equals(name)) return refuse("fleet.clusters names a cluster twice");
          request.names.push_back(name);
        }
        if (request.names.empty()) return refuse("fleet.clusters names no cluster");
      }
      else if (field.value.type() == Type::OBJECT)
      {
        request.scope = DeploymentFleetScope::count;
        for (auto inner : field.value.get_object())
        {
          int64_t count = 0;
          if (inner.key != "count" || inner.value.type() != Type::INT64 || inner.value.get(count) != simdjson::SUCCESS || count < 1 || count > UINT8_MAX)
            return refuse("fleet.clusters.count requires a number of clusters from 1 to 255");
          request.count = uint32_t(count);
        }
        if (request.count == 0) return refuse("fleet.clusters.count requires a number of clusters from 1 to 255");
      }
      else return refuse("fleet.clusters is \"every\", a list of cluster names, or {\"count\": n}");
    }
    else if (key.equal("replicate"_ctv))
    {
      if (sawReplicate || field.value.type() != Type::BOOL || field.value.get(request.replicate) != simdjson::SUCCESS)
        return refuse("fleet.replicate requires one bool");
      sawReplicate = true;
    }
    else if (key.equal("historyPercent"_ctv))
    {
      int64_t percent = 0;
      if (sawHistory || field.value.type() != Type::INT64 || field.value.get(percent) != simdjson::SUCCESS || percent < 1 ||
          percent > DeploymentFleet::maximumHistoryPercent) return refuse("fleet.historyPercent requires a number from 1 to 75");
      request.historyPercent = uint8_t(percent);
      sawHistory = true;
    }
    else return refuse("fleet has an unknown field; it takes clusters, replicate and historyPercent");
  }
  if (request.scope == DeploymentFleetScope::cluster) return refuse("fleet.clusters is required");
  if (sawHistory && !request.replicate) return refuse("fleet.historyPercent needs fleet.replicate");
  request.present = true;
  return true;
}

// What the section asks of the rest of the plan. Whether an application that
// keeps data replicates is never guessed.
static inline bool mothershipFleetScopeFitsPlan(const MothershipFleetScopeRequest& request, const DeploymentPlan& plan, String& failure)
{
  failure.clear();
  if (!request.present) return true;
  if (plan.config.type == ApplicationType::task) failure.assign("a task runs once, in one cluster: it cannot have a fleet section"_ctv);
  else if (request.replicate && !plan.isStateful) failure.assign("fleet.replicate is for stateful applications"_ctv);
  return failure.empty();
}

// Room for a plan in one cluster, as its master Brain measured it.
struct MothershipFleetRoom {
  uint32_t needed = 0;
  uint32_t fits = 0;

  bool enough(void) const { return fits >= needed; }
};

struct MothershipFleetIdentity {
  ProdigyFleetRoster roster;
  std::array<uint8_t, 32> signingKey = {};
  std::array<uint8_t, 32> publicKey = {};
};

class MothershipFleetDeployHost {
public:

  virtual ~MothershipFleetDeployHost() = default;

  virtual bool fleet(MothershipFleetIdentity& identity, String& failure) = 0;
  // The entries Mothership has signed. What `store` was given is durable when it
  // returns, before any cluster sees it.
  virtual bool stored(Vector<ProdigySignedFleetEntry>& entries, String& failure) = 0;
  virtual bool store(const Vector<ProdigySignedFleetEntry>& entries, String& failure) = 0;
  // Whether something was signed that no cluster has yet, remembered for later
  // commands. True before it is stored.
  virtual bool remember(bool undelivered, String& failure) = 0;
  virtual bool remembered(void) = 0;
  // False when the cluster cannot be reached or refuses; `failure` says why.
  virtual bool pull(uint8_t tag, const ProdigyFleetPull& request, ProdigyFleetPullReply& reply, String& failure) = 0;
  virtual bool publish(uint8_t tag, ProdigyFleetPublish& request, String& failure) = 0;
  // False when the cluster could not run the plan whatever room it has, or could
  // not tell.
  virtual bool measure(uint8_t tag, const DeploymentPlan& plan, MothershipFleetRoom& room, String& failure) = 0;
  virtual int64_t unixMs(void) = 0;
  virtual void sleepMs(int64_t ms) = 0;
  virtual void say(const String& line) = 0;
};

// Chooses the clusters. `rooms` holds every cluster that can be reached and
// could run the plan. A count keeps the clusters chosen before, so that nothing
// moves without a reason, and fills up with those that have the most room.
static inline bool mothershipResolveFleetScope(const MothershipFleetScopeRequest& request, const ProdigyFleetRoster& roster,
                                               const ProdigyFleetRelease *previous, const std::map<uint8_t, MothershipFleetRoom>& rooms,
                                               DeploymentFleet& fleet, String& failure)
{
  fleet = {};
  failure.clear();
  fleet.scope = request.scope;
  fleet.replicate = request.replicate;
  fleet.historyPercent = request.historyPercent;
  if (request.scope == DeploymentFleetScope::named)
    for (const String& name : request.names)
    {
      uint8_t tag = 0;
      for (const ProdigyFleetCluster& cluster : roster.clusters)
        if (cluster.name.equals(name)) tag = cluster.tag;
      if (tag == 0)
      {
        failure.snprintf<"cluster {} is not in the fleet"_ctv>(name);
        return false;
      }
      fleet.tags.push_back(tag);
    }
  if (request.scope == DeploymentFleetScope::count)
  {
    std::vector<uint8_t> kept, others;
    for (const ProdigyFleetCluster& cluster : roster.clusters)
    {
      const auto room = rooms.find(cluster.tag);
      if (previous != nullptr && previous->runsIn(cluster.tag)) kept.push_back(cluster.tag);
      else if (room != rooms.end() && room->second.enough()) others.push_back(cluster.tag);
    }
    // How many times over the plan fits, so that clusters that plan for other
    // numbers of instances compare. One that is away comes last.
    auto spare = [&](uint8_t tag) {
      const auto room = rooms.find(tag);
      return room == rooms.end() ? -1.0 : double(room->second.fits) / std::max<uint32_t>(room->second.needed, 1);
    };
    auto roomier = [&](uint8_t left, uint8_t right) { return spare(left) != spare(right) ? spare(left) > spare(right) : left < right; };
    std::stable_sort(kept.begin(), kept.end(), roomier);
    std::stable_sort(others.begin(), others.end(), roomier);
    kept.insert(kept.end(), others.begin(), others.end());
    if (kept.size() < request.count)
    {
      failure.snprintf<"the plan asks for {itoa} clusters and only {itoa} of the fleet's {itoa} can run it"_ctv>(
          request.count, uint32_t(kept.size()), uint32_t(roster.clusters.size()));
      return false;
    }
    for (uint32_t index = 0; index < request.count; ++index) fleet.tags.push_back(kept[index]);
  }
  std::sort(fleet.tags.begin(), fleet.tags.end());
  if (fleet.valid()) return true;
  failure.assign("the plan's fleet section names no valid choice of clusters"_ctv);
  return false;
}

class MothershipFleetDeploy {
public:

  struct Request {
    String applicationName;
    DeploymentPlan plan; // every name in it resolved to its fleet-wide ID
    MothershipFleetScopeRequest scope;
    String artifactSHA256;
    uint64_t artifactBytes = 0;
    std::function<bool(String& artifact, String& failure)> readArtifact;
    bool discardsData = false; // the operator gives up data that only leaving clusters have
    bool wait = true;
    int64_t waitMs = 0;
  };

  enum class Outcome : uint8_t {
    refused,   // nothing changed anywhere
    submitted, // the clusters have it, and nobody waited
    finished,  // every cluster of the scope that can be reached runs it
    failed,    // unhealthy somewhere, and stopped there
    partial,   // finished, except where a cluster refused it
    timedOut
  };

private:

  static constexpr int64_t pollMs = 2'000;

  MothershipFleetDeployHost& host;
  MothershipFleetIdentity identity;
  ProdigyFleetCatalogue catalogue;
  // The clusters that answered, and what they said.
  std::map<uint8_t, ProdigyFleetPullReply> answers;
  std::map<uint8_t, String> silent; // the others, and why
  bool owed = false; // an earlier command left something undelivered

  static bool fail(String& failure, const char *reason)
  {
    failure.assign(reason);
    return false;
  }

  String name(uint8_t tag) const
  {
    const ProdigyFleetCluster *cluster = identity.roster.find(tag);
    String text = {};
    if (cluster != nullptr) text.assign(cluster->name);
    else text.assignItoa(uint32_t(tag));
    return text;
  }

  // The next generation of an application's entries. The clock keeps it ahead
  // of what a Mothership that lost its store no longer knows, and of the
  // generations clusters count for themselves.
  uint64_t nextGeneration(uint16_t applicationID)
  {
    uint64_t highest = uint64_t(std::max<int64_t>(host.unixMs(), 1)) - 1;
    for (ProdigyFleetEntryKind kind : {ProdigyFleetEntryKind::release, ProdigyFleetEntryKind::credentials, ProdigyFleetEntryKind::authority})
      highest = std::max(highest, catalogue.generation(kind, applicationID));
    for (const auto& [tag, answer] : answers)
      for (const ProdigyFleetEntryVersion& version : answer.versions)
        if (uint16_t(version.key) == applicationID) highest = std::max(highest, version.generation);
    return highest + 1;
  }

  template <typename Payload>
  bool write(ProdigyFleetEntryKind kind, uint16_t applicationID, uint64_t generation, Payload& payload, String& failure)
  {
    ProdigySignedFleetEntry sealed = {};
    if (!prodigySignFleetEntry(identity.roster.fleetUUID, kind, applicationID, generation, payload, identity.signingKey, sealed))
      return fail(failure, "the entry for the fleet could not be signed");
    ProdigyFleetCatalogue next = catalogue;
    if (!next.take(sealed, identity.roster.fleetUUID, identity.publicKey, &failure))
    {
      if (failure.empty()) failure.assign("a newer entry for the fleet exists already"_ctv);
      return false;
    }
    Vector<ProdigySignedFleetEntry> entries;
    entries.push_back(sealed);
    if (!host.remember(true, failure) || !host.store(entries, failure)) return false;
    catalogue = std::move(next);
    return true;
  }

  // Asks every cluster what it holds and how far it is.
  void survey(uint16_t applicationID)
  {
    std::map<uint8_t, ProdigyFleetPullReply> heard;
    std::map<uint8_t, String> unheard;
    for (const ProdigyFleetCluster& cluster : identity.roster.clusters)
    {
      ProdigyFleetPull request = {};
      request.applicationID = applicationID;
      request.includeEntries = true;
      ProdigyFleetPullReply reply = {};
      String failure = {};
      if (host.pull(cluster.tag, request, reply, failure) && reply.success && reply.tag == cluster.tag) heard[cluster.tag] = std::move(reply);
      else unheard[cluster.tag] = failure.empty() ? (reply.failure.empty() ? String("no answer"_ctv) : reply.failure) : failure;
    }
    answers = std::move(heard);
    silent = std::move(unheard);
  }

  // Entries that the clusters have and this Mothership's store lost.
  bool recover(String& failure)
  {
    Vector<ProdigySignedFleetEntry> found;
    for (const auto& [tag, answer] : answers)
      for (const ProdigySignedFleetEntry& entry : answer.entries)
        if (catalogue.take(entry, identity.roster.fleetUUID, identity.publicKey)) found.push_back(entry);
    return found.empty() || host.store(found, failure);
  }

  const ProdigyFleetReleaseProgress *progress(uint8_t tag, uint16_t applicationID) const
  {
    const auto answer = answers.find(tag);
    if (answer != answers.end())
      for (const ProdigyFleetClusterReleases& cluster : answer->second.clusters)
        if (cluster.tag == tag)
          for (const ProdigyFleetReleaseProgress& row : cluster.applications)
            if (row.applicationID == applicationID) return &row;
    return nullptr;
  }

  // What another cluster last heard from one that Mothership cannot reach.
  const ProdigyFleetReleaseProgress *hearsay(uint8_t tag, uint16_t applicationID) const
  {
    const ProdigyFleetReleaseProgress *best = progress(tag, applicationID);
    for (const auto& [other, answer] : answers)
      for (const ProdigyFleetClusterReleases& cluster : answer.clusters)
        if (cluster.tag == tag && best == nullptr)
          for (const ProdigyFleetReleaseProgress& row : cluster.applications)
            if (row.applicationID == applicationID) best = &row;
    return best;
  }

  // The clusters outside the new scope that may still run the application.
  void leaving(const ProdigyFleetRelease *previous, ProdigyFleetRelease& release) const
  {
    for (const ProdigyFleetCluster& cluster : identity.roster.clusters)
    {
      if (release.runsIn(cluster.tag) || previous == nullptr || previous->withdrawn || !previous->sharedWith(cluster.tag)) continue;
      if (answers.contains(cluster.tag) && progress(cluster.tag, release.plan.config.applicationID) == nullptr) continue;
      release.leaving.push_back(cluster.tag);
    }
  }

  static bool sameContent(const ProdigyFleetRelease& left, const ProdigyFleetRelease& right)
  {
    if (left.withdrawn || right.withdrawn || !left.artifactSHA256.equals(right.artifactSHA256)) return false;
    String first = {}, second = {};
    for (const auto& [release, bytes] : {std::pair {&left, &first}, std::pair {&right, &second}})
    {
      DeploymentPlan plan = release->plan;
      plan.fleet.scope = DeploymentFleetScope::every;
      plan.fleet.tags.clear();
      BitseryEngine::serialize(*bytes, plan);
    }
    return first.equals(second);
  }

  static bool sameList(const Vector<uint8_t>& left, const Vector<uint8_t>& right)
  {
    return left.size() == right.size() && std::equal(left.begin(), left.end(), right.begin());
  }

  // Asks the clusters whether they could run the plan. Refusals of clusters that
  // answered are in `refusals`.
  void measure(const DeploymentPlan& plan, const std::function<bool(uint8_t)>& asked, std::map<uint8_t, MothershipFleetRoom>& rooms,
               std::map<uint8_t, String>& refusals)
  {
    for (const auto& [tag, answer] : answers)
    {
      if (!asked(tag)) continue;
      MothershipFleetRoom room = {};
      String failure = {};
      if (!host.measure(tag, plan, room, failure))
      {
        refusals[tag] = failure.empty() ? String("it could not measure the plan"_ctv) : failure;
        continue;
      }
      rooms[tag] = room;
      if (!room.enough()) refusals[tag].snprintf<"no room: it needs {itoa} instances and {itoa} fit"_ctv>(room.needed, room.fits);
    }
  }

  // Gives every cluster that can be reached the entries of one application, and
  // the image to the first of them that runs it. The rest copy it from there.
  bool publish(uint16_t applicationID, const std::function<bool(String&, String&)>& readArtifact, String& failure)
  {
    const ProdigyFleetRelease *release = catalogue.release(applicationID);
    if (release == nullptr) return true;
    std::vector<uint8_t> targets;
    for (const auto& [tag, answer] : answers) targets.push_back(tag);
    std::stable_sort(targets.begin(), targets.end(), [&](uint8_t left, uint8_t right) {
      const bool runsLeft = release->runsIn(left), runsRight = release->runsIn(right);
      return runsLeft != runsRight ? runsLeft : release->before(left, right);
    });
    // The others copy the image from a cluster that runs this release.
    bool delivered = false, held = !readArtifact;
    for (uint8_t tag : targets)
      if (const ProdigyFleetReleaseProgress *row = progress(tag, applicationID); row != nullptr && row->runningGeneration >= release->contentGeneration) held = true;
    String last = {};
    for (uint8_t tag : targets)
    {
      ProdigyFleetPublish request = {};
      for (ProdigyFleetEntryKind kind : {ProdigyFleetEntryKind::release, ProdigyFleetEntryKind::credentials, ProdigyFleetEntryKind::authority})
        if (const ProdigyFleetCatalogue::Shared entry = catalogue.find(kind, applicationID); entry != nullptr && catalogue.shareable(entry->entry, tag))
          request.entries.push_back(entry->sealed);
      if (!delivered && !held && !readArtifact(request.artifact, failure)) return false;
      String reason = {};
      if (host.publish(tag, request, reason))
      {
        delivered = true;
        continue;
      }
      last.snprintf<"cluster {}: {}"_ctv>(name(tag), reason);
      host.say(last);
    }
    if (delivered) return owed || host.remember(false, failure);
    failure.assign(last.empty() ? String("no cluster of the fleet can be reached"_ctv) : last);
    return false;
  }

  void line(uint8_t tag, const ProdigyFleetReleaseProgress *row, const String& unreachable)
  {
    String text = {};
    if (row == nullptr) text.snprintf<"cluster {}: {}"_ctv>(name(tag), unreachable.empty() ? String("nothing yet"_ctv) : String("out of reach; it starts by itself when it returns"_ctv));
    else
    {
      text.snprintf<"cluster {}: {}"_ctv>(name(tag), String(prodigyFleetReleaseStateName(row->state)));
      if (!row->detail.empty())
      {
        text.append(": "_ctv);
        text.append(row->detail);
      }
      if (!unreachable.empty()) text.append(" (last heard; out of reach now)"_ctv);
    }
    host.say(text);
  }

  Outcome await(uint16_t applicationID, uint64_t generation, int64_t waitMs, const std::function<bool(String&, String&)>& readArtifact, String& failure)
  {
    const int64_t deadlineMs = host.unixMs() + waitMs;
    std::map<uint8_t, std::pair<ProdigyFleetReleaseState, std::string>> told;
    for (;;)
    {
      survey(applicationID);
      const ProdigyFleetRelease& release = *catalogue.release(applicationID);
      uint32_t reachable = 0, healthy = 0, refused = 0;
      bool holdsImage = false;
      for (const ProdigyFleetCluster& cluster : identity.roster.clusters)
      {
        const uint8_t tag = cluster.tag;
        if (!release.runsIn(tag)) continue;
        const auto away = silent.find(tag);
        const ProdigyFleetReleaseProgress *row = hearsay(tag, applicationID);
        if (row != nullptr && row->generation != generation) row = nullptr;
        const std::pair<ProdigyFleetReleaseState, std::string> now =
            row == nullptr ? std::pair {ProdigyFleetReleaseState {}, std::string(away == silent.end() ? "" : "away")}
                           : std::pair {row->state, std::string(reinterpret_cast<const char *>(row->detail.data()), row->detail.size())};
        if (auto last = told.find(tag); last == told.end() || last->second != now)
        {
          line(tag, row, away == silent.end() ? String() : away->second);
          told[tag] = now;
        }
        if (row != nullptr && row->state == ProdigyFleetReleaseState::unhealthy)
        {
          failure.snprintf<"the release is unhealthy in cluster {}: {}. It starts in no other cluster"_ctv>(name(tag), row->detail);
          return Outcome::failed;
        }
        holdsImage = holdsImage || (row != nullptr && away == silent.end() &&
                                    (row->state == ProdigyFleetReleaseState::rolling || row->state == ProdigyFleetReleaseState::healthy));
        if (away != silent.end()) continue;
        ++reachable;
        healthy += row != nullptr && row->state == ProdigyFleetReleaseState::healthy;
        refused += row != nullptr && row->state == ProdigyFleetReleaseState::refused;
      }
      if (reachable != 0 && healthy == reachable) return Outcome::finished;
      if (reachable != 0 && healthy + refused == reachable)
      {
        failure.assign("not every cluster could take the release; those that could not try again by themselves"_ctv);
        return Outcome::partial;
      }
      if (host.unixMs() >= deadlineMs)
      {
        failure.assign("the release has not finished yet; the clusters go on by themselves"_ctv);
        return Outcome::timedOut;
      }
      // The one cluster that was given the image is lost with it.
      if (reachable != 0 && !holdsImage && imageHolderLost(applicationID))
      {
        String ignored = {};
        (void)publish(applicationID, readArtifact, ignored);
      }
      host.sleepMs(pollMs);
    }
  }

  // Whether a cluster that is up and has its turn finds the image nowhere.
  bool imageHolderLost(uint16_t applicationID) const
  {
    for (const auto& [tag, answer] : answers)
      if (const ProdigyFleetReleaseProgress *row = progress(tag, applicationID); row != nullptr && row->state == ProdigyFleetReleaseState::fetching) return true;
    return false;
  }

  bool sharedStateFits(const Request& request, String& failure) const
  {
    const uint16_t applicationID = request.plan.config.applicationID;
    ProdigyFleetCredentials held = {};
    if (const ProdigyFleetCatalogue::Shared entry = catalogue.find(ProdigyFleetEntryKind::credentials, applicationID); entry != nullptr)
      (void)prodigyReadFleetEntry(entry->entry, held);
    for (const String& needed : request.plan.apiCredentialPolicy.requiredCredentialNames)
    {
      if (prodigyApiCredentialNameIsPreviousGeneration(needed)) continue;
      bool found = false;
      for (const ApiCredential& credential : held.credentials) found = found || credential.name.equals(needed);
      if (found) continue;
      failure.snprintf<"the application needs the credential {}, which the fleet does not have: give it with upsertApiCredentialSet fleet"_ctv>(needed);
      return false;
    }
    if (request.plan.hasTlsIssuancePolicy && catalogue.find(ProdigyFleetEntryKind::authority, applicationID) == nullptr)
      return fail(failure, "the application's certificates need one authority in every cluster: create it with upsertTlsVaultFactory fleet");
    return true;
  }

public:

  explicit MothershipFleetDeploy(MothershipFleetDeployHost& mothership) : host(mothership) {}
  MothershipFleetDeploy(const MothershipFleetDeploy&) = delete;
  ~MothershipFleetDeploy() { OPENSSL_cleanse(identity.signingKey.data(), identity.signingKey.size()); }

  const ProdigyFleetCatalogue& entries(void) const { return catalogue; }
  const ProdigyFleetRoster& roster(void) const { return identity.roster; }

  bool open(uint16_t applicationID, String& failure)
  {
    failure.clear();
    owed = host.remembered();
    if (!host.fleet(identity, failure))
    {
      if (failure.empty()) failure.assign("there is no fleet"_ctv);
      return false;
    }
    Vector<ProdigySignedFleetEntry> kept;
    if (!host.stored(kept, failure)) return false;
    catalogue = {};
    for (const ProdigySignedFleetEntry& entry : kept) (void)catalogue.take(entry, identity.roster.fleetUUID, identity.publicKey);
    survey(applicationID);
    return recover(failure);
  }

  Outcome deploy(Request& request, String& failure)
  {
    const uint16_t applicationID = request.plan.config.applicationID;
    if (!request.scope.present)
    {
      fail(failure, "deploying to the fleet needs a plan with a fleet section");
      return Outcome::refused;
    }
    if (!mothershipFleetScopeFitsPlan(request.scope, request.plan, failure) || !open(applicationID, failure) || !sharedStateFits(request, failure))
      return Outcome::refused;
    // Each client is led to any one of the clusters. Every deployment brings the
    // whole plan, so this holds for one that narrows the scope as well.
    if (request.scope.scope != DeploymentFleetScope::every && prodigyFleetPlanUsesSharedAddress(request.plan, identity.roster))
    {
      failure.assign(prodigyFleetSharedAddressNeedsEveryCluster);
      return Outcome::refused;
    }
    if (answers.empty())
    {
      fail(failure, "no cluster of the fleet can be reached");
      return Outcome::refused;
    }
    const ProdigyFleetCatalogue::Shared before = catalogue.find(ProdigyFleetEntryKind::release, applicationID);
    const ProdigyFleetRelease *previous = before == nullptr ? nullptr : before->release.get();

    ProdigyFleetRelease release = {};
    release.applicationName.assign(request.applicationName);
    release.plan = request.plan;
    release.plan.config.versionID = 0;
    release.plan.config.containerBlobSHA256.clear();
    release.plan.config.containerBlobBytes = 0;
    release.artifactSHA256.assign(request.artifactSHA256);
    release.artifactBytes = request.artifactBytes;
    release.discardsData = request.discardsData;
    if (request.scope.scope == DeploymentFleetScope::count) release.clusterCount = uint8_t(request.scope.count);

    // Measure first with a scope that is only good for measuring: a count is
    // chosen from the answers.
    std::map<uint8_t, MothershipFleetRoom> rooms;
    std::map<uint8_t, String> refusals;
    release.plan.fleet.scope = DeploymentFleetScope::every;
    release.plan.fleet.replicate = request.scope.replicate;
    release.plan.fleet.historyPercent = request.scope.historyPercent;
    const DeploymentPlan measured = release.plan;
    const bool chosen = request.scope.scope == DeploymentFleetScope::count;
    if (chosen) measure(measured, [](uint8_t) { return true; }, rooms, refusals);
    if (!mothershipResolveFleetScope(request.scope, identity.roster, previous, rooms, release.plan.fleet, failure)) return Outcome::refused;
    if (!chosen) measure(measured, [&](uint8_t tag) { return release.runsIn(tag); }, rooms, refusals);
    bool possible = true, reachable = false;
    for (const ProdigyFleetCluster& cluster : identity.roster.clusters)
    {
      if (!release.runsIn(cluster.tag)) continue;
      String text = {};
      if (const auto refusal = refusals.find(cluster.tag); refusal != refusals.end())
      {
        text.snprintf<"cluster {} cannot run it: {}"_ctv>(name(cluster.tag), refusal->second);
        if (possible) failure.assign(text);
        possible = false;
      }
      else if (const auto away = silent.find(cluster.tag); away != silent.end())
        text.snprintf<"cluster {} is out of reach ({}); it gets the release by itself when it returns"_ctv>(name(cluster.tag), away->second);
      else
      {
        text.snprintf<"cluster {} can run it: needs {itoa} instances, {itoa} fit"_ctv>(name(cluster.tag), rooms[cluster.tag].needed, rooms[cluster.tag].fits);
        reachable = true;
      }
      host.say(text);
    }
    if (!possible) return Outcome::refused;
    if (!reachable)
    {
      fail(failure, "no cluster that is to run the application can be reached");
      return Outcome::refused;
    }

    leaving(previous, release);
    if (release.plan.isStateful && !release.discardsData && !release.leaving.empty() && (!request.scope.replicate || !previous->plan.fleet.replicate))
    {
      failure.snprintf<"cluster {} would leave with data that no other cluster has: first deploy with fleet.replicate to it and to the clusters that are to keep the data, or give the data up with --discard-data"_ctv>(
          name(release.leaving[0]));
      return Outcome::refused;
    }
    // Clusters that serve no clients go first, so that a bad release meets none.
    for (const bool serving : {false, true})
      for (const ProdigyFleetCluster& cluster : identity.roster.clusters)
        if (release.runsIn(cluster.tag) && (cluster.state == ProdigyFleetClusterState::serving) == serving) release.order.push_back(cluster.tag);
    release.credentialsGeneration = catalogue.generation(ProdigyFleetEntryKind::credentials, applicationID);
    release.authorityGeneration = catalogue.generation(ProdigyFleetEntryKind::authority, applicationID);

    bool failedBefore = false;
    for (const ProdigyFleetCluster& cluster : identity.roster.clusters)
      if (const ProdigyFleetReleaseProgress *row = hearsay(cluster.tag, applicationID); row != nullptr && previous != nullptr)
        failedBefore = failedBefore || (row->state == ProdigyFleetReleaseState::unhealthy && row->generation == before->entry.generation && release.runsIn(cluster.tag));
    const bool sameContents = previous != nullptr && !failedBefore && sameContent(*previous, release);
    const bool repeated = sameContents && previous->plan.fleet == release.plan.fleet && sameList(previous->leaving, release.leaving) &&
                          previous->discardsData == release.discardsData && previous->clusterCount == release.clusterCount;
    uint64_t generation = 0;
    if (repeated) generation = before->entry.generation; // the same command again
    else
    {
      generation = nextGeneration(applicationID);
      release.contentGeneration = sameContents ? previous->contentGeneration : generation;
      if (!write(ProdigyFleetEntryKind::release, applicationID, generation, release, failure)) return Outcome::refused;
    }
    if (!publish(applicationID, request.readArtifact, failure))
    {
      // It is signed and stored: the same command, or any later one, delivers it.
      return Outcome::timedOut;
    }
    if (!request.wait) return Outcome::submitted;
    return await(applicationID, generation, request.waitMs, request.readArtifact, failure);
  }

  // Changes the credentials every cluster of the application's scope has. Before
  // the first release they wait in Mothership's store for it.
  bool credentials(uint16_t applicationID, const Vector<ApiCredential>& upserts, const Vector<String>& removals, uint64_t& generation, String& failure)
  {
    if (applicationID == 0) return fail(failure, "applicationID required");
    if (!open(applicationID, failure)) return false;
    ProdigyFleetCredentials next = {};
    if (const ProdigyFleetCatalogue::Shared held = catalogue.find(ProdigyFleetEntryKind::credentials, applicationID); held != nullptr)
      if (!prodigyReadFleetEntry(held->entry, next)) return fail(failure, "the fleet's credentials for this application could not be read");
    generation = nextGeneration(applicationID);
    for (ApiCredential& credential : next.credentials) credential.metadata.erase(String(ProdigyApiCredentialPushNowKey));
    for (uint32_t index = 0; index < upserts.size(); ++index)
    {
      ApiCredential credential = upserts[index];
      bool distinct = !credential.name.empty() && !prodigyApiCredentialNameIsPreviousGeneration(credential.name);
      for (uint32_t earlier = 0; earlier < index; ++earlier) distinct = distinct && !upserts[earlier].name.equals(credential.name);
      if (!distinct) return fail(failure, "credential names must be distinct, nonempty and not end in @previous");
      ApiCredential *replaced = nullptr;
      for (ApiCredential& existing : next.credentials)
        if (existing.name.equals(credential.name)) replaced = &existing;
      if (credential.generation == 0) credential.generation = generation;
      else if (replaced != nullptr && credential.generation <= replaced->generation)
      {
        failure.snprintf<"credential {} has generation {itoa} in the fleet: a newer one must be higher"_ctv>(credential.name, replaced->generation);
        return false;
      }
      if (replaced != nullptr) *replaced = credential;
      else next.credentials.push_back(credential);
    }
    for (const String& name : removals)
      for (uint32_t index = 0; index < next.credentials.size(); ++index)
        if (next.credentials[index].name.equals(name))
        {
          next.credentials.erase(next.credentials.begin() + index);
          break;
        }
    // A release that runs would lose what it needs in every cluster at once.
    if (const ProdigyFleetRelease *release = catalogue.release(applicationID); release != nullptr && !release->withdrawn)
      for (const String& needed : release->plan.apiCredentialPolicy.requiredCredentialNames)
      {
        bool found = prodigyApiCredentialNameIsPreviousGeneration(needed);
        for (const ApiCredential& credential : next.credentials) found = found || credential.name.equals(needed);
        if (found) continue;
        failure.snprintf<"the application's release needs the credential {}"_ctv>(needed);
        return false;
      }
    if (next.credentials.size() > ProdigyFleetCredentials::limit) return fail(failure, "an application can have at most 1024 credentials");
    if (!write(ProdigyFleetEntryKind::credentials, applicationID, generation, next, failure)) return false;
    return catalogue.release(applicationID) == nullptr || publish(applicationID, {}, failure);
  }

  // Gives the application one authority for its certificates in every cluster.
  // With `once`, one that it has already stays.
  bool authority(uint16_t applicationID, ProdigyFleetAuthority& next, bool once, uint64_t& generation, String& failure)
  {
    if (applicationID == 0) return fail(failure, "applicationID required");
    if (next.rootCertPem.empty() || next.intermediateCertPem.empty() || next.intermediateKeyPem.empty())
      return fail(failure, "an authority needs its root certificate and its intermediate certificate and key");
    if (!open(applicationID, failure)) return false;
    generation = once ? catalogue.generation(ProdigyFleetEntryKind::authority, applicationID) : 0;
    if (generation == 0)
    {
      generation = nextGeneration(applicationID);
      if (!write(ProdigyFleetEntryKind::authority, applicationID, generation, next, failure)) return false;
    }
    return catalogue.release(applicationID) == nullptr || publish(applicationID, {}, failure);
  }

  // Stops the application in the whole fleet.
  bool withdraw(uint16_t applicationID, bool discardsData, String& failure)
  {
    if (!open(applicationID, failure)) return false;
    const ProdigyFleetRelease *held = catalogue.release(applicationID);
    if (held == nullptr) return fail(failure, "the fleet has no release of this application");
    if (!held->withdrawn)
    {
      if (held->plan.isStateful && !discardsData) return fail(failure, "this deletes the application's data in every cluster: confirm it with --discard-data");
      ProdigyFleetRelease release = {};
      release.applicationName.assign(held->applicationName);
      release.withdrawn = true;
      if (!write(ProdigyFleetEntryKind::release, applicationID, nextGeneration(applicationID), release, failure)) return false;
    }
    return publish(applicationID, {}, failure);
  }

private:

  // Delivers what an earlier command signed and could give to no cluster.
  bool deliver(String& failure)
  {
    std::vector<uint16_t> missing;
    for (const auto& [key, held] : catalogue.entries)
    {
      const uint16_t applicationID = held->entry.applicationID;
      const ProdigyFleetRelease *release = catalogue.release(applicationID);
      // Without a release, its credentials wait for one.
      if (release == nullptr || std::find(missing.begin(), missing.end(), applicationID) != missing.end()) continue;
      bool known = false, image = release->withdrawn;
      for (const auto& [tag, answer] : answers)
      {
        for (const ProdigyFleetEntryVersion& version : answer.versions)
          known = known || (version.key == key && version.generation >= held->entry.generation);
        const ProdigyFleetReleaseProgress *row = progress(tag, applicationID);
        image = image || (row != nullptr && row->runningGeneration >= release->contentGeneration);
      }
      if (known) continue;
      if (image) missing.push_back(applicationID);
      else
      {
        String text = {};
        text.snprintf<"no cluster has the last release of {} yet, nor its container image: repeat its deployment"_ctv>(release->applicationName);
        host.say(text);
      }
    }
    for (uint16_t applicationID : missing)
      if (!publish(applicationID, {}, failure)) return false;
    return true;
  }

public:

  // Goes on with what earlier commands left, and follows the fleet: releases
  // that named a cluster which has left go to the others, and one that runs in
  // a number of clusters gets another in its place. What runs everywhere needs
  // nothing.
  bool resume(String& failure)
  {
    if (!open(0, failure)) return false;
    if (answers.empty()) return fail(failure, "no cluster of the fleet can be reached");
    if (!deliver(failure)) return false;
    std::vector<uint16_t> applications;
    for (const auto& [key, held] : catalogue.entries)
      if (held->release != nullptr && !held->release->withdrawn && held->release->plan.fleet.scope != DeploymentFleetScope::every)
        applications.push_back(held->entry.applicationID);
    for (uint16_t applicationID : applications)
    {
      const ProdigyFleetCatalogue::Shared before = catalogue.find(ProdigyFleetEntryKind::release, applicationID);
      ProdigyFleetRelease next = *before->release;
      Vector<uint8_t> staying;
      for (uint8_t tag : next.plan.fleet.tags)
        if (identity.roster.find(tag) != nullptr) staying.push_back(tag);
      const uint32_t wanted = next.clusterCount;
      if (next.plan.fleet.scope == DeploymentFleetScope::count && staying.size() < wanted)
      {
        std::map<uint8_t, MothershipFleetRoom> rooms;
        std::map<uint8_t, String> refusals;
        measure(next.plan, [&](uint8_t tag) { return !next.runsIn(tag); }, rooms, refusals);
        while (staying.size() < wanted)
        {
          uint8_t best = 0;
          for (const auto& [tag, room] : rooms)
            if (room.enough() && std::find(staying.begin(), staying.end(), tag) == staying.end() &&
                (best == 0 || uint64_t(room.fits) * rooms[best].needed > uint64_t(rooms[best].fits) * room.needed)) best = tag;
          if (best == 0) break;
          staying.push_back(best);
        }
      }
      if (staying.empty())
      {
        String text = {};
        text.snprintf<"{} has no cluster left: deploy it to another one"_ctv>(next.applicationName);
        host.say(text);
        continue;
      }
      std::sort(staying.begin(), staying.end());
      if (sameList(staying, next.plan.fleet.tags)) continue;
      next.plan.fleet.tags = staying;
      next.order.clear();
      next.leaving.clear();
      leaving(before->release.get(), next);
      if (!write(ProdigyFleetEntryKind::release, applicationID, nextGeneration(applicationID), next, failure) || !publish(applicationID, {}, failure)) return false;
      String text = {};
      text.snprintf<"{} now belongs in {itoa} clusters"_ctv>(next.applicationName, uint32_t(staying.size()));
      host.say(text);
    }
    return host.remember(false, failure);
  }

  // How one application, or with 0 every one, stands in each cluster.
  bool report(uint16_t applicationID, String& failure)
  {
    if (!open(applicationID, failure)) return false;
    for (const auto& [key, held] : catalogue.entries)
    {
      if (held->release == nullptr || (applicationID != 0 && held->entry.applicationID != applicationID)) continue;
      const ProdigyFleetRelease& release = *held->release;
      String text = {};
      if (release.withdrawn) text.snprintf<"{} applicationID={itoa} withdrawn"_ctv>(release.applicationName, uint32_t(held->entry.applicationID));
      else
        text.snprintf<"{} applicationID={itoa} generation={itoa} clusters={} replicate={itoa}"_ctv>(
            release.applicationName, uint32_t(held->entry.applicationID), held->entry.generation,
            release.plan.fleet.scope == DeploymentFleetScope::every   ? String("every"_ctv)
            : release.plan.fleet.scope == DeploymentFleetScope::named ? String("named"_ctv)
                                                                      : String("count"_ctv),
            uint32_t(release.plan.fleet.replicate));
      host.say(text);
      for (const ProdigyFleetCluster& cluster : identity.roster.clusters)
      {
        const ProdigyFleetReleaseProgress *row = hearsay(cluster.tag, held->entry.applicationID);
        if (!release.runsIn(cluster.tag) && row == nullptr) continue;
        const auto away = silent.find(cluster.tag);
        line(cluster.tag, row, away == silent.end() ? String() : away->second);
      }
    }
    return true;
  }
};

// Creates the authority itself when it is not imported. Every cluster gets this
// one, so no cluster can generate it.
static inline bool mothershipGenerateFleetAuthority(uint8_t scheme, uint32_t leafValidityDays, ProdigyFleetAuthority& authority, String& failure)
{
  authority = {};
  authority.scheme = scheme;
  if (leafValidityDays != 0) authority.defaultLeafValidityDays = leafValidityDays;
  X509 *rootCert = nullptr, *intermediateCert = nullptr;
  EVP_PKEY *rootKey = nullptr, *intermediateKey = nullptr;
  VaultCertificateRequest request = {};
  request.type = CertificateType::root;
  request.scheme = CryptoScheme(scheme);
  generateCertificateAndKeys(request, nullptr, nullptr, rootCert, rootKey);
  if (rootCert != nullptr && rootKey != nullptr)
  {
    request.type = CertificateType::intermediary;
    generateCertificateAndKeys(request, rootCert, rootKey, intermediateCert, intermediateKey);
  }
  const bool ok = intermediateCert != nullptr && intermediateKey != nullptr && VaultPem::x509ToPem(rootCert, authority.rootCertPem) &&
                  VaultPem::privateKeyToPem(rootKey, authority.rootKeyPem) && VaultPem::x509ToPem(intermediateCert, authority.intermediateCertPem) &&
                  VaultPem::privateKeyToPem(intermediateKey, authority.intermediateKeyPem);
  if (rootCert != nullptr) X509_free(rootCert);
  if (rootKey != nullptr) EVP_PKEY_free(rootKey);
  if (intermediateCert != nullptr) X509_free(intermediateCert);
  if (intermediateKey != nullptr) EVP_PKEY_free(intermediateKey);
  if (!ok)
  {
    authority = {};
    failure.assign("the certificate authority could not be generated"_ctv);
  }
  return ok;
}
