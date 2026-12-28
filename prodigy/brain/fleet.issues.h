#pragma once

#include <array>
#include <map>
#include <tuple>
#include <prodigy/fleet.h>
#include <prodigy/operator.issues.h>

template <typename BrainType>
static void prodigyFleetIssues(BrainType& brain, const ProdigyFleetStatus& status, Vector<OperatorIssueTracker::Condition>& conditions)
{
  using Kind = OperatorIssue::Kind;
  using State = ProdigyCousinStreamState;
  constexpr int64_t minute = 60 * 1000;
  std::array<const ProdigyFleetPeerStatus *, 256> peers = {};
  for (const auto& peer : status.peers)
  {
    peers[peer.tag] = &peer;
    if (peer.linkUp) continue;
    String subject = {}, detail = {};
    subject.snprintf<"Cluster {}"_ctv>(brain.fleetGrowth->clusterName(peer.tag));
    detail.snprintf<"Out of reach: {}"_ctv>(peer.lastFailure);
    conditions.push_back({Kind::machineUnavailable, 0, subject, detail, 5 * minute});
  }

  // Keep one issue per destination and store. Losing history takes precedence
  // over any wait, but once a copy starts it can legitimately take hours.
  std::map<std::pair<uint16_t, uint8_t>, const ProdigyFleetReplicationProgress *> worst;
  for (const auto& stream : status.progress)
  {
    if (stream.fromTag != status.tag || !peers[stream.toTag]) continue;
    if (stream.state != State::behind &&
        (!peers[stream.toTag]->linkUp || (stream.state != State::streaming && stream.state != State::waiting) ||
         stream.oldestWaitingMs <= 15 * minute)) continue;
    // Progress reports outlive a deployment or a change to its scope.
    const auto app = brain.deploymentsByApp.find(stream.applicationID);
    if (app == brain.deploymentsByApp.end() || app->second == nullptr) continue;
    const auto& fleet = app->second->plan.fleet;
    if (!fleet.replicate || !fleet.includes(stream.toTag)) continue;
    auto& held = worst[{stream.applicationID, stream.toTag}];
    if (!held || stream.state == State::behind ||
        (held->state != State::behind && std::tie(stream.oldestWaitingMs, stream.bytesBehind) > std::tie(held->oldestWaitingMs, held->bytesBehind)))
      held = &stream;
  }
  for (const auto& [key, stream] : worst)
  {
    const auto [id, tag] = key;
    String subject = {}, detail = {};
    subject.snprintf<"{} to {}"_ctv>(brain.operatorApplicationName(id), brain.fleetGrowth->clusterName(tag));
    if (stream->state == State::behind) detail.assign("Behind: its history was let go, it takes a copy"_ctv);
    else detail.snprintf<"Behind: {itoa} min, {itoa} bytes"_ctv>(stream->oldestWaitingMs / minute, stream->bytesBehind);
    conditions.push_back({Kind::applicationDegraded, id, subject, detail, 5 * minute});
  }
}
