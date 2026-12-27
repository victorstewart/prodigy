#pragma once

// What Mothership does with the fleet record (mothership.fleet.types.h).
// Every change is written first and then told to the clusters, so a command
// that is interrupted, or a cluster that is away, loses nothing: the next
// command goes on, and the clusters pass the newest roster on themselves.
//
// No change waits for a cluster that cannot be reached. Removal is the only
// thing that takes time, and only while the leaving cluster still has writes
// that the others lack.

#include <algorithm>
#include <functional>

#include <prodigy/fleet.applications.h>
#include <prodigy/fleet.h>
#include <prodigy/mothership/mothership.fleet.types.h>

// The registry, the clusters and the clock. A unit test replaces them all.
class MothershipFleetHooks {
public:

  virtual ~MothershipFleetHooks() = default;

  // "record not found" when there is no fleet.
  virtual bool loadFleet(MothershipFleetRecord& record, String& failure) = 0;

  // Applies one change to the newest record, atomically across every
  // Mothership process. A change to the roster gets the next generation.
  virtual bool mutateFleet(const std::function<bool(MothershipFleetRecord& record, String& failure)>& apply, MothershipFleetRecord& stored,
                           String& failure) = 0;

  // Each answers whether the cluster replied; `failure` says why not.
  virtual bool configureFleet(uint128_t clusterUUID, const ProdigyFleetConfigure& request, ProdigyFleetConfigure& reply, String& failure) = 0;
  virtual bool pullFleetStatus(uint128_t clusterUUID, ProdigyFleetStatus& status, String& failure) = 0;
  virtual bool pullApplicationIDs(uint128_t clusterUUID, ProdigyReservedApplications& reply, String& failure) = 0;
  virtual bool reserveApplicationID(uint128_t clusterUUID, const ApplicationIDReserveRequest& request, ApplicationIDReserveResponse& reply,
                                    String& failure) = 0;

  virtual int64_t nowMs(void) = 0;
  virtual void wait(int64_t ms) = 0;
  virtual void report(const String& line) = 0;
};

struct MothershipFleetJoin {
  uint128_t clusterUUID = 0;
  String name;
  uint8_t tag = 0;
  bool hold = false; // joining until serveFleetCluster, instead of serving once it has caught up
  uint16_t pathMTU = ProdigyFleetCluster::defaultPathMTU;
};

struct MothershipFleetClusterView {
  ProdigyFleetCluster cluster;
  MothershipFleetMember member; // without its key
  bool answered = false;
  ProdigyFleetStatus status;
  String failure;
};

enum class MothershipFleetRemoval : uint8_t {
  finished, // the cluster has left the roster
  waiting   // the next look may finish it
};

class MothershipFleet {
private:

  MothershipFleetHooks& hooks;

  static bool notFound(const String& failure)
  {
    return failure.equal("record not found"_ctv);
  }

  static bool insertCluster(MothershipFleetRecord& record, const MothershipFleetJoin& join, const std::array<uint8_t, 32>& privateKey,
                            const std::array<uint8_t, 32>& publicKey)
  {
    ProdigyFleetCluster cluster = {};
    cluster.tag = join.tag;
    cluster.clusterUUID = join.clusterUUID;
    cluster.name.assign(join.name);
    cluster.state = join.hold ? ProdigyFleetClusterState::joining : ProdigyFleetClusterState::serving;
    cluster.pathMTU = join.pathMTU;
    cluster.publicKey = publicKey;
    MothershipFleetMember member = {};
    member.clusterUUID = join.clusterUUID;
    member.pendingPrivateKey = privateKey;
    uint32_t at = 0;
    while (at < record.roster.clusters.size() && record.roster.clusters[at].tag < join.tag) ++at;
    if (record.members.size() != record.roster.clusters.size()) return false;
    record.roster.clusters.insert(record.roster.clusters.begin() + at, std::move(cluster));
    record.members.insert(record.members.begin() + at, std::move(member));
    return true;
  }

  static bool mayJoin(const MothershipFleetRecord& record, const MothershipFleetJoin& join, String& failure)
  {
    if (join.clusterUUID == 0 || join.tag == 0 || join.name.empty() || join.name.size() > ProdigyFleetCluster::nameLimit)
    {
      failure.assign("the cluster has no UUID, datacenter tag or usable name"_ctv);
      return false;
    }
    if (record.roster.retired(join.tag))
    {
      failure.snprintf<"datacenter tag {itoa} belonged to a cluster that left the fleet, and its addresses are never used again. Create a new cluster instead"_ctv>(uint32_t(join.tag));
      return false;
    }
    if (const ProdigyFleetCluster *other = record.roster.find(join.tag); other != nullptr)
    {
      failure.snprintf<"datacenter tag {itoa} belongs to cluster {} of the fleet"_ctv>(uint32_t(join.tag), other->name);
      return false;
    }
    return validPathMTU(join.pathMTU, failure);
  }

  static bool validPathMTU(uint32_t pathMTU, String& failure)
  {
    if (pathMTU >= ProdigyFleetCluster::minimumPathMTU && pathMTU <= maximumPathMTU) return true;
    failure.snprintf<"a path MTU must be from {itoa} to {itoa} bytes"_ctv>(uint32_t(ProdigyFleetCluster::minimumPathMTU), uint32_t(maximumPathMTU));
    return false;
  }

  static void joinConflicts(const String& name, const Vector<String>& conflicts, String& failure)
  {
    failure.snprintf<"cluster {} has application IDs that conflict with the fleet: "_ctv>(name);
    for (uint32_t index = 0; index < conflicts.size(); ++index)
    {
      if (index > 0) failure.append("; "_ctv);
      failure.append(conflicts[index]);
    }
  }

  void note(uint128_t clusterUUID, const std::function<void(MothershipFleetMember&)>& change)
  {
    MothershipFleetRecord stored = {};
    String failure = {};
    if (!hooks.mutateFleet([&](MothershipFleetRecord& record, String&) {
          if (MothershipFleetMember *member = record.member(clusterUUID); member != nullptr) change(*member);
          return true;
        }, stored, failure))
    {
      String line = {};
      line.snprintf<"the fleet record could not be updated: {}"_ctv>(failure);
      hooks.report(line);
    }
  }

  static void held(MothershipFleetMember& member, uint64_t generation)
  {
    member.heldGeneration = std::max(member.heldGeneration, generation);
    OPENSSL_cleanse(member.pendingPrivateKey.data(), member.pendingPrivateKey.size());
    member.retry.clear();
  }

  // Tells one cluster the roster. False when it does not hold it now.
  bool tell(const MothershipFleetRecord& record, const ProdigySignedFleetRoster& roster, const MothershipFleetMember& member,
            const ProdigyFleetCluster& cluster, String& failure)
  {
    ProdigyFleetConfigure request = {}, reply = {};
    request.roster = roster;
    if (member.keyPending())
    {
      request.fleetPublicKey = record.signingPublicKey;
      request.clusterPrivateKey = member.pendingPrivateKey;
    }
    const bool answered = hooks.configureFleet(member.clusterUUID, request, reply, failure);
    OPENSSL_cleanse(request.clusterPrivateKey.data(), request.clusterPrivateKey.size());
    if (answered && reply.success)
    {
      note(member.clusterUUID, [&](MothershipFleetMember& current) { held(current, record.roster.generation); });
      return true;
    }
    if (answered) failure.assign(reply.failure);
    if (answered && reply.appliedGeneration > record.roster.generation)
      failure.snprintf<"cluster {} already has roster {itoa} of the fleet, and this Mothership's is {itoa}. Take the newer record with restoreSecretStore"_ctv>(
          cluster.name, reply.appliedGeneration, record.roster.generation);
    if (failure.empty()) failure.assign("the cluster did not accept the fleet's roster"_ctv);
    note(member.clusterUUID, [&](MothershipFleetMember& current) {
      if (current.heldGeneration < record.roster.generation) current.retry.fail(hooks.nowMs(), MothershipFleetMember::longestRetryMs, failure);
    });
    return false;
  }

  // A cluster that Mothership cannot reach may have the roster from another.
  void creditPeers(const MothershipFleetRecord& record, const Vector<uint128_t>& missed, uint128_t reached)
  {
    ProdigyFleetStatus status = {};
    String failure = {};
    if (reached == 0 || missed.empty() || !hooks.pullFleetStatus(reached, status, failure)) return;
    for (const uint128_t clusterUUID : missed)
    {
      const ProdigyFleetCluster *cluster = record.roster.findUUID(clusterUUID);
      const MothershipFleetMember *member = record.member(clusterUUID);
      if (cluster == nullptr || member == nullptr || member->keyPending()) continue;
      for (const ProdigyFleetPeerStatus& peer : status.peers)
        if (peer.tag == cluster->tag && peer.rosterGeneration >= record.roster.generation)
          note(clusterUUID, [&](MothershipFleetMember& current) { held(current, record.roster.generation); });
    }
  }

  void tellLeavers(const MothershipFleetRecord& record, bool all)
  {
    for (const MothershipFleetLeaver& leaver : record.leavers)
    {
      if (!all && !leaver.retry.due(hooks.nowMs(), MothershipFleetLeaver::longestRetryMs)) continue;
      ProdigyFleetConfigure request = {}, reply = {};
      String failure = {};
      const bool left = hooks.configureFleet(leaver.clusterUUID, request, reply, failure) && reply.success;
      if (!left && failure.empty()) failure.assign(reply.failure);
      MothershipFleetRecord stored = {};
      String storeFailure = {};
      (void)hooks.mutateFleet([&](MothershipFleetRecord& current, String&) {
        for (auto it = current.leavers.begin(); it != current.leavers.end(); ++it)
        {
          if (it->clusterUUID != leaver.clusterUUID) continue;
          if (left) current.leavers.erase(it);
          else it->retry.fail(hooks.nowMs(), MothershipFleetLeaver::longestRetryMs, failure);
          break;
        }
        return true;
      }, stored, storeFailure);
    }
  }

  // Whether no cluster but this one would take clients.
  bool lastServing(const MothershipFleetRecord& record, uint128_t clusterUUID)
  {
    const ProdigyFleetCluster *cluster = record.roster.findUUID(clusterUUID);
    if (cluster == nullptr || cluster->state != ProdigyFleetClusterState::serving) return false;
    ProdigyFleetStatus status = {};
    String failure = {};
    // One that is gone or takes no clients leaves nothing to lose.
    if (!hooks.pullFleetStatus(clusterUUID, status, failure) || !status.advertisingShared) return false;
    for (const ProdigyFleetCluster& other : record.roster.clusters)
    {
      if (other.clusterUUID == clusterUUID || other.state != ProdigyFleetClusterState::serving) continue;
      ProdigyFleetStatus otherStatus = {};
      if (hooks.pullFleetStatus(other.clusterUUID, otherStatus, failure) && otherStatus.advertisingShared) return false;
    }
    return true;
  }

  bool finishRemoval(uint128_t clusterUUID, String& failure)
  {
    MothershipFleetRecord stored = {};
    if (!hooks.mutateFleet([&](MothershipFleetRecord& record, String&) {
          for (uint32_t index = 0; index < record.members.size(); ++index)
          {
            if (record.members[index].clusterUUID != clusterUUID) continue;
            MothershipFleetLeaver leaver = {};
            leaver.clusterUUID = clusterUUID;
            leaver.tag = record.roster.clusters[index].tag;
            leaver.name.assign(record.roster.clusters[index].name);
            OPENSSL_cleanse(record.members[index].pendingPrivateKey.data(), 32);
            record.roster.retire(leaver.tag);
            record.roster.clusters.erase(record.roster.clusters.begin() + index);
            record.members.erase(record.members.begin() + index);
            // The oldest one has long learned it from the others.
            if (record.leavers.size() == UINT8_MAX) record.leavers.erase(record.leavers.begin());
            record.leavers.push_back(std::move(leaver));
            break;
          }
          return true;
        }, stored, failure)) return false;
    push(true);
    return true;
  }

  // Finishes only when the same evidence has held for `holdMs`.
  bool confirmed(uint128_t clusterUUID, const MothershipFleetMember& member, MothershipFleetRemovalEvidence evidence, int64_t holdMs)
  {
    const int64_t nowMs = hooks.nowMs();
    if (member.evidence == evidence && member.evidenceSinceMs <= nowMs) return nowMs - member.evidenceSinceMs >= holdMs;
    note(clusterUUID, [&](MothershipFleetMember& current) {
      current.evidence = evidence;
      current.evidenceSinceMs = nowMs;
    });
    return false;
  }

  void discardEvidence(uint128_t clusterUUID, const MothershipFleetMember& member)
  {
    if (member.evidence == MothershipFleetRemovalEvidence::none) return;
    note(clusterUUID, [](MothershipFleetMember& current) { current.clearEvidence(); });
  }

public:

  static constexpr uint32_t maximumPathMTU = 9216;
  // Silence of this length on the link of a reachable cluster means gone.
  static constexpr int64_t goneSilenceMs = 60 * 1000;
  // A Brain that has just become master may not have heard the others yet.
  static constexpr int64_t goneHoldMs = 30 * 1000;
  // Every store repeats its progress at least every 30 seconds, so this long a
  // look leaves none out, also after a change of master. The rest is for
  // clients that were connected at the drain: their packets go on reaching the
  // cluster, and an application needs about half a minute to send them away.
  static constexpr int64_t drainedHoldMs = 65 * 1000;
  // While clients write in the other clusters, a write of theirs is always on
  // its way through the one that leaves. So no write may have waited longer
  // than this through all of the time above: then the others have everything
  // it held half a minute after it stopped taking clients.
  static constexpr uint64_t drainedWaitMs = 30 * 1000;
  static constexpr int64_t removalLookMs = 3 * 1000;

  explicit MothershipFleet(MothershipFleetHooks& hooks)
      : hooks(hooks)
  {
  }

  // Sends the newest roster to every cluster that does not have it: all of
  // them, or only those whose next attempt is due. Failures are recorded, and
  // never fail the change that was already made.
  void push(bool all)
  {
    MothershipFleetRecord record = {};
    ProdigySignedFleetRoster roster = {};
    String failure = {};
    if (!hooks.loadFleet(record, failure))
    {
      if (!notFound(failure)) hooks.report(failure);
      return;
    }
    if (!prodigySignFleetRoster(record.roster, record.signingPrivateKey, roster, &failure))
    {
      hooks.report(failure);
      return;
    }
    Vector<uint128_t> missed;
    uint128_t reached = 0;
    for (uint32_t index = 0; index < record.members.size(); ++index)
    {
      const MothershipFleetMember& member = record.members[index];
      const ProdigyFleetCluster& cluster = record.roster.clusters[index];
      if (member.heldGeneration >= record.roster.generation) reached = reached ? reached : member.clusterUUID;
      else if (all || member.retry.due(hooks.nowMs(), MothershipFleetMember::longestRetryMs))
      {
        failure.clear();
        if (tell(record, roster, member, cluster, failure))
        {
          reached = member.clusterUUID;
          continue;
        }
        missed.push_back(member.clusterUUID);
        String line = {};
        line.snprintf<"cluster {} does not have the fleet's roster {itoa} yet and is tried again later: {}"_ctv>(cluster.name, record.roster.generation, failure);
        hooks.report(line);
      }
    }
    creditPeers(record, missed, reached);
    // Last, so that the clusters that stay have already let it go.
    tellLeavers(record, all);
  }

  bool add(const MothershipFleetJoin& join, String& failure)
  {
    failure.clear();
    MothershipFleetRecord record = {};
    if (!hooks.loadFleet(record, failure))
    {
      if (notFound(failure)) failure.assign("there is no fleet yet; run createFleet first"_ctv);
      return false;
    }
    if (const MothershipFleetMember *member = record.member(join.clusterUUID); member != nullptr)
    {
      if (member->removing)
      {
        failure.assign("the cluster is being removed from the fleet; serveFleetCluster keeps it"_ctv);
        return false;
      }
      push(true);
      return true;
    }
    if (!mayJoin(record, join, failure)) return false;

    // The cluster must be able to take part before the others learn of it.
    ProdigyFleetStatus status = {};
    if (!hooks.pullFleetStatus(join.clusterUUID, status, failure))
    {
      String reason = failure;
      failure.snprintf<"cluster {} did not answer for its fleet status; it must run a Prodigy that supports fleets: {}"_ctv>(join.name, reason);
      return false;
    }
    if (status.tag != 0 || status.rosterGeneration != 0)
    {
      failure.snprintf<"cluster {} already belongs to another fleet"_ctv>(join.name);
      return false;
    }
    ProdigyReservedApplications applications = {};
    if (!readApplications(join.clusterUUID, applications, failure)) return false;

    ProdigyManagementStaticKey key = {};
    if (!prodigyManagementGenerateStaticKey(key))
    {
      failure.assign("the cluster's fleet key could not be generated"_ctv);
      return false;
    }
    MothershipFleetRecord stored = {};
    const bool added = hooks.mutateFleet([&](MothershipFleetRecord& current, String& reason) {
      Vector<String> conflicts;
      if (current.member(join.clusterUUID) != nullptr) return true;
      if (!mayJoin(current, join, reason)) return false;
      mothershipFleetAdoptApplications(current, applications, conflicts);
      if (!conflicts.empty())
      {
        joinConflicts(join.name, conflicts, reason);
        return false;
      }
      return insertCluster(current, join, key.privateKey, key.publicKey);
    }, stored, failure);
    OPENSSL_cleanse(key.privateKey.data(), key.privateKey.size());
    if (!added) return false;
    push(true);
    // Something may have been reserved there while it joined. The ID stays
    // what it is in either place, so this only tells the operator.
    String late = {};
    if (!adoptApplications(join.clusterUUID, join.name, late) && !late.empty()) hooks.report(late);
    return true;
  }

  // Takes over the IDs that a cluster of the fleet holds.
  bool adoptApplications(uint128_t clusterUUID, const String& name, String& failure)
  {
    ProdigyReservedApplications applications = {};
    if (!readApplications(clusterUUID, applications, failure)) return false;
    Vector<String> conflicts;
    MothershipFleetRecord stored = {};
    if (!hooks.mutateFleet([&](MothershipFleetRecord& record, String&) {
          mothershipFleetAdoptApplications(record, applications, conflicts);
          return true;
        }, stored, failure)) return false;
    if (conflicts.empty()) return true;
    joinConflicts(name, conflicts, failure);
    return false;
  }

  bool readApplications(uint128_t clusterUUID, ProdigyReservedApplications& applications, String& failure)
  {
    if (!hooks.pullApplicationIDs(clusterUUID, applications, failure)) return false;
    if (applications.success && applications.valid()) return true;
    if (applications.failure.empty()) failure.assign("the cluster's application IDs cannot be read"_ctv);
    else failure.assign(applications.failure);
    return false;
  }

  // Serving also takes back a removal that has not finished.
  bool serve(uint128_t clusterUUID, String& failure)
  {
    return change(clusterUUID, [](ProdigyFleetCluster& cluster, MothershipFleetMember& member, String&) {
      cluster.state = ProdigyFleetClusterState::serving;
      member.removing = false;
      member.clearEvidence();
      return true;
    }, failure);
  }

  bool drain(uint128_t clusterUUID, bool force, String& failure)
  {
    if (!mayStopServing(clusterUUID, force, failure)) return false;
    return change(clusterUUID, [](ProdigyFleetCluster& cluster, MothershipFleetMember&, String&) {
      cluster.state = ProdigyFleetClusterState::draining;
      return true;
    }, failure);
  }

  bool setPathMTU(uint128_t clusterUUID, uint32_t pathMTU, String& failure)
  {
    return change(clusterUUID, [&](ProdigyFleetCluster& cluster, MothershipFleetMember&, String& reason) {
      if (!validPathMTU(pathMTU, reason)) return false;
      cluster.pathMTU = uint16_t(pathMTU);
      return true;
    }, failure);
  }

  bool setSharedIPv4(const IPPrefix& sharedIPv4, String& failure)
  {
    MothershipFleetRecord stored = {};
    if (!hooks.mutateFleet([&](MothershipFleetRecord& record, String&) {
          record.roster.sharedIPv4 = sharedIPv4;
          return true;
        }, stored, failure)) return false;
    push(true);
    return true;
  }

  // Starts a removal, or with `now` ends it without looking at the cluster.
  bool remove(uint128_t clusterUUID, bool force, bool now, String& failure)
  {
    if (!now && !mayStopServing(clusterUUID, force, failure)) return false;
    if (!change(clusterUUID, [](ProdigyFleetCluster& cluster, MothershipFleetMember& member, String&) {
          cluster.state = ProdigyFleetClusterState::draining;
          if (!member.removing) member.clearEvidence();
          member.removing = true;
          return true;
        }, failure, !now)) return false;
    return !now || finishRemoval(clusterUUID, failure);
  }

  // One look at a removal that was started. `reason` says what it waits for.
  bool continueRemoval(uint128_t clusterUUID, MothershipFleetRemoval& removal, String& reason, String& failure)
  {
    removal = MothershipFleetRemoval::waiting;
    reason.clear();
    MothershipFleetRecord record = {};
    if (!hooks.loadFleet(record, failure)) return false;
    const MothershipFleetMember *member = record.member(clusterUUID);
    const ProdigyFleetCluster *cluster = record.roster.findUUID(clusterUUID);
    if (member == nullptr || cluster == nullptr)
    {
      removal = MothershipFleetRemoval::finished;
      return true;
    }
    if (!member->removing)
    {
      failure.assign("the cluster is no longer being removed"_ctv);
      return false;
    }
    auto finish = [&]() {
      if (!finishRemoval(clusterUUID, failure)) return false;
      removal = MothershipFleetRemoval::finished;
      return true;
    };
    // With no other cluster there is nobody to take its writes.
    if (record.roster.clusters.size() == 1) return finish();

    ProdigyFleetStatus own = {};
    String ownFailure = {}, ignored = {};
    const bool answered = hooks.pullFleetStatus(clusterUUID, own, ownFailure) && own.tag == cluster->tag;
    Vector<MothershipFleetClusterView> others;
    bool heard = false, linked = false;
    uint32_t observers = 0, silent = 0;
    for (const ProdigyFleetCluster& other : record.roster.clusters)
    {
      if (other.clusterUUID == clusterUUID) continue;
      MothershipFleetClusterView view = {};
      view.cluster = other;
      view.answered = hooks.pullFleetStatus(other.clusterUUID, view.status, ignored) && view.status.tag == other.tag;
      if (view.answered)
      {
        ++observers;
        for (const ProdigyFleetPeerStatus& peer : view.status.peers)
        {
          if (peer.tag != cluster->tag) continue;
          heard = heard || peer.linkUp || (peer.lastHeardMs >= 0 && peer.lastHeardMs < goneSilenceMs);
          linked = linked || peer.linkUp;
          silent += !peer.linkUp && peer.lastHeardMs >= goneSilenceMs;
        }
      }
      others.push_back(std::move(view));
    }

    if (!answered)
    {
      if (observers == 0)
      {
        // This Mothership may be the one that is cut off.
        discardEvidence(clusterUUID, *member);
        reason.assign("no cluster of the fleet can be reached from here"_ctv);
        return true;
      }
      if (heard)
      {
        discardEvidence(clusterUUID, *member);
        if (linked) reason.snprintf<"cluster {} cannot be reached from here, but the others still reach it: {}"_ctv>(cluster->name, ownFailure);
        else reason.snprintf<"cluster {} was heard from less than a minute ago"_ctv>(cluster->name);
        return true;
      }
      // Gone. One that every answering cluster has long missed goes at once.
      if (silent == observers || confirmed(clusterUUID, *member, MothershipFleetRemovalEvidence::gone, goneHoldMs)) return finish();
      reason.snprintf<"checking that no cluster hears from {}"_ctv>(cluster->name);
      return true;
    }

    if (!drained(*cluster, own, others, reason))
    {
      discardEvidence(clusterUUID, *member);
      if (own.state != ProdigyFleetClusterState::draining) push(true);
      return true;
    }
    if (confirmed(clusterUUID, *member, MothershipFleetRemovalEvidence::drained, drainedHoldMs)) return finish();
    reason.snprintf<"cluster {} has drained; checking that nothing is left"_ctv>(cluster->name);
    return true;
  }

  // Whether every cluster in reach has all the writes of one that is leaving.
  static bool drained(const ProdigyFleetCluster& cluster, const ProdigyFleetStatus& own, const Vector<MothershipFleetClusterView>& others,
                      String& reason)
  {
    if (own.state != ProdigyFleetClusterState::draining)
    {
      reason.snprintf<"cluster {} has not taken the order to drain yet"_ctv>(cluster.name);
      return false;
    }
    if (own.advertisingShared)
    {
      reason.snprintf<"cluster {} still takes clients"_ctv>(cluster.name);
      return false;
    }
    for (const MothershipFleetClusterView& other : others)
    {
      bool reachable = other.answered;
      for (const ProdigyFleetPeerStatus& peer : own.peers)
        if (peer.tag == other.cluster.tag && peer.linkUp) reachable = true;
      if (!reachable) continue; // a missing cluster holds up nothing
      uint32_t streams = 0;
      uint64_t bytes = 0;
      for (const ProdigyFleetReplicationProgress& progress : own.progress)
      {
        if (progress.fromTag != cluster.tag || progress.toTag != other.cluster.tag) continue;
        if (progress.confirmedUntil(drainedWaitMs)) continue;
        ++streams;
        bytes += progress.bytesBehind;
      }
      // A stream that the receiver knows and the sender has not reported.
      for (const ProdigyFleetReplicationProgress& receiving : other.status.progress)
      {
        if (receiving.fromTag != cluster.tag || receiving.toTag != other.cluster.tag) continue;
        const bool reported = std::any_of(own.progress.begin(), own.progress.end(), [&](const ProdigyFleetReplicationProgress& sending) {
          return sending.applicationID == receiving.applicationID && sending.shardGroup == receiving.shardGroup &&
                 sending.fromTag == receiving.fromTag && sending.toTag == receiving.toTag;
        });
        if (!reported) ++streams;
      }
      if (streams > 0)
      {
        reason.snprintf<"cluster {} still has writes for {}: {itoa} streams, {itoa} bytes"_ctv>(cluster.name, other.cluster.name, streams, bytes);
        return false;
      }
    }
    return true;
  }

  // Looks until the removal has finished or `longestMs` has passed. It goes on
  // with later commands either way.
  bool awaitRemoval(uint128_t clusterUUID, int64_t longestMs, MothershipFleetRemoval& removal, String& reason, String& failure)
  {
    const int64_t startedMs = hooks.nowMs();
    String shown = {};
    for (;;)
    {
      if (!continueRemoval(clusterUUID, removal, reason, failure)) return false;
      if (removal == MothershipFleetRemoval::finished) return true;
      if (!reason.equals(shown))
      {
        hooks.report(reason);
        shown.assign(reason);
      }
      if (hooks.nowMs() - startedMs >= longestMs) return true;
      hooks.wait(removalLookMs);
    }
  }

  // What any later command does for the fleet: retry the clusters that are
  // due, and take one look at each removal.
  void resume(void)
  {
    MothershipFleetRecord record = {};
    String failure = {};
    if (!hooks.loadFleet(record, failure) || !record.unfinished()) return;
    push(false);
    for (const MothershipFleetMember& member : record.members)
    {
      if (!member.removing) continue;
      MothershipFleetRemoval removal = {};
      String reason = {};
      if (!continueRemoval(member.clusterUUID, removal, reason, failure)) hooks.report(failure);
    }
  }

  bool status(MothershipFleetRecord& record, Vector<MothershipFleetClusterView>& views, String& failure)
  {
    views.clear();
    if (!hooks.loadFleet(record, failure)) return false;
    for (uint32_t index = 0; index < record.members.size(); ++index)
    {
      MothershipFleetClusterView view = {};
      view.cluster = record.roster.clusters[index];
      view.member = record.members[index];
      OPENSSL_cleanse(view.member.pendingPrivateKey.data(), view.member.pendingPrivateKey.size());
      view.answered = hooks.pullFleetStatus(view.cluster.clusterUUID, view.status, view.failure);
      views.push_back(std::move(view));
    }
    return true;
  }

  // Finds the fleet's ID for a name, or reserves the next free one without
  // naming a cluster. Each cluster takes the ID over when it is first asked for
  // the name there. A cluster out of reach holds up nothing: what it held when
  // it joined is the fleet's, and whatever was reserved through Mothership since.
  bool reserveName(const String& name, uint16_t& applicationID, String& failure)
  {
    applicationID = 0;
    MothershipFleetRecord record = {};
    if (!hooks.loadFleet(record, failure)) return false;
    if (!prodigyApplicationNameValid(name))
    {
      failure.assign("applicationName invalid"_ctv);
      return false;
    }
    applicationID = record.applicationID(name);
    if (applicationID != 0) return true;
    ProdigyReservedApplications held = {};
    for (const MothershipFleetMember& member : record.members)
    {
      ProdigyReservedApplications one = {};
      String unreachable = {};
      if (!readApplications(member.clusterUUID, one, unreachable)) continue;
      for (ProdigyReservedApplication& application : one.applications) held.applications.push_back(std::move(application));
    }
    MothershipFleetRecord stored = {};
    const bool reserved = hooks.mutateFleet([&](MothershipFleetRecord& current, String& reason) {
      Vector<String> conflicts;
      mothershipFleetAdoptApplications(current, held, conflicts);
      applicationID = current.applicationID(name);
      if (applicationID != 0) return true;
      // Held somewhere under an ID that another application of the fleet has.
      for (const ProdigyReservedApplication& application : held.applications)
        if (application.name.equals(name)) return mothershipFleetReserveApplication(current, name, application.applicationID, &reason);
      applicationID = current.nextApplicationID(held);
      if (applicationID != 0) return mothershipFleetReserveApplication(current, name, applicationID, &reason);
      reason.assign("applicationID allocation exhausted"_ctv);
      return false;
    }, stored, failure);
    if (!reserved) applicationID = 0;
    return reserved;
  }

  // Reserves an application in one cluster under the fleet's ID, and first in
  // the fleet when no cluster has had it. False only when nobody answered; a
  // refusal is in the reply, as from the cluster itself. `handled` stays false
  // for a cluster that is in no fleet.
  bool reserveApplication(uint128_t clusterUUID, const ApplicationIDReserveRequest& request, ApplicationIDReserveResponse& reply,
                          bool& handled, String& failure)
  {
    handled = false;
    reply = {};
    MothershipFleetRecord record = {};
    if (!request.createIfMissing) return true;
    if (!hooks.loadFleet(record, failure))
    {
      if (notFound(failure)) return true;
      handled = true;
      return false;
    }
    if (record.member(clusterUUID) == nullptr) return true;
    handled = true;
    auto refuse = [&](const String& reason) {
      reply.success = false;
      reply.applicationName.assign(request.applicationName);
      reply.failure.assign(reason);
      return true;
    };
    if (!prodigyApplicationNameValid(request.applicationName)) return refuse("applicationName invalid"_ctv);
    uint16_t applicationID = record.applicationID(request.applicationName);
    if (applicationID == 0)
    {
      // The cluster may hold a name that the fleet has not seen.
      ProdigyReservedApplications held = {};
      if (!readApplications(clusterUUID, held, failure)) return false;
      MothershipFleetRecord stored = {};
      if (!hooks.mutateFleet([&](MothershipFleetRecord& current, String& reason) {
            Vector<String> conflicts;
            mothershipFleetAdoptApplications(current, held, conflicts);
            applicationID = current.applicationID(request.applicationName);
            if (applicationID != 0) return true;
            // Held there under an ID that another application of the fleet has.
            for (const ProdigyReservedApplication& application : held.applications)
              if (application.name.equals(request.applicationName)) return mothershipFleetReserveApplication(current, application.name, application.applicationID, &reason);
            applicationID = request.requestedApplicationID;
            if (applicationID == 0) applicationID = current.nextApplicationID(held);
            if (applicationID == 0)
            {
              reason.assign("applicationID allocation exhausted"_ctv);
              return false;
            }
            return mothershipFleetReserveApplication(current, request.applicationName, applicationID, &reason);
          }, stored, failure))
      {
        const String reason = failure;
        return refuse(reason);
      }
    }
    if (request.requestedApplicationID != 0 && request.requestedApplicationID != applicationID)
    {
      String reason = {};
      reason.snprintf<"application {} has ID {itoa} in the fleet, not {itoa}"_ctv>(request.applicationName, applicationID, request.requestedApplicationID);
      return refuse(reason);
    }
    ApplicationIDReserveRequest fixed = {};
    fixed.applicationName.assign(request.applicationName);
    fixed.requestedApplicationID = applicationID;
    fixed.createIfMissing = true;
    return hooks.reserveApplicationID(clusterUUID, fixed, reply, failure);
  }

private:

  bool mayStopServing(uint128_t clusterUUID, bool force, String& failure)
  {
    MothershipFleetRecord record = {};
    if (!hooks.loadFleet(record, failure)) return false;
    if (force || !lastServing(record, clusterUUID)) return true;
    failure.assign("no other cluster in reach takes clients at the shared addresses now, so they would lose service; pass --force to do it anyway"_ctv);
    return false;
  }

  bool change(uint128_t clusterUUID, const std::function<bool(ProdigyFleetCluster&, MothershipFleetMember&, String&)>& apply, String& failure,
              bool send = true)
  {
    MothershipFleetRecord stored = {};
    if (!hooks.mutateFleet([&](MothershipFleetRecord& record, String& reason) {
          ProdigyFleetCluster *cluster = record.cluster(clusterUUID);
          MothershipFleetMember *member = record.member(clusterUUID);
          if (cluster != nullptr && member != nullptr) return apply(*cluster, *member, reason);
          reason.assign("the cluster is not in the fleet"_ctv);
          return false;
        }, stored, failure)) return false;
    if (send) push(true);
    return true;
  }
};
