#pragma once

#include <prodigy/cousin.federation.h>

inline bool Brain::collectFederatedWorkloads(Vector<ProdigyFederatedWorkloadAdvertisement>& workloads) const
{
  workloads.clear();
  for (const auto& [applicationID, head] : deploymentsByApp) {
    if (!head) continue;
    const auto workload = head->plan.stateful.federatedWorkloadUUID;
    for (auto *deployment = head; deployment; deployment = deployment->previous) {
      const auto& plan = deployment->plan;
      if (plan.config.applicationID != applicationID || !plan.isStateful || !workload ||
          plan.stateful.federatedWorkloadUUID != workload ||
          plan.stateful.writerMode != StatefulWriterMode::allMasters ||
          deployment->state == DeploymentState::decommissioning || deployment->state == DeploymentState::failed) break;

      const auto deploymentID = plan.config.deploymentID();
      const bool hasInventory = deployment->nTarget() && deployment->nShardGroups;
      uint32_t shardGroups = hasInventory ? deployment->nShardGroups : 0;
      const ProdigyLocalCousinServicePermission *admitted = nullptr;
      for (const auto& grant : masterAuthorityRuntimeState.localCousinServicePermissions) {
        if (grant.localDeploymentID != deploymentID || grant.logicalWorkloadUUID != workload ||
            grant.state != ProdigyLocalCousinServicePermissionState::active ||
            !prodigyFederatedPermissionIsDerived(grant) || !localCousinServicePermissionMatchesCurrentLivePlan(grant)) continue;
        if (!admitted) admitted = &grant;
        if (hasInventory) break;
        // With transient inventory, only an exact grant that covers the full
        // topology can restore the group count. A cousin slot is a lower bound.
        shardGroups = std::max<uint32_t>(shardGroups, grant.destinationShardGroups ? grant.destinationShardGroups : uint32_t(plan.stateful.neverShard));
      }
      if (!shardGroups) {
        // A queued version may itself be waiting for the predecessor to finish
        // remote seeding. Keep that predecessor visible until the handover.
        if (deployment->state == DeploymentState::waitingToDeploy && !deployment->nTarget()) continue;
        break;
      }
      // A target-zero queued successor can retain a materialized predecessor
      // while recovery has not restored derived grants. The predecessor's
      // exact inventory and canonical plan must remain advertised, or
      // reconciliation cannot derive the grant that resumes seeding.
      if (deployment != head && !hasInventory) break;
      if (shardGroups >= nStatefulServiceGroupSlots - 1 || (plan.stateful.neverShard && shardGroups != 1)) return false;

      ProdigyFederatedWorkloadAdvertisement ad = {};
      ad.workloadUUID = workload;
      ad.applicationID = applicationID;
      ad.deploymentID = deploymentID;
      ad.artifactSHA256 = plan.config.containerBlobSHA256;
      ad.artifactBytes = plan.config.containerBlobBytes;
      ad.shardGroups = uint16_t(shardGroups);
      ad.seedingPrefix = plan.stateful.seedingPrefix;
      ad.siblingPrefix = plan.stateful.siblingPrefix;
      ad.cousinPrefix = plan.stateful.cousinPrefix;
      ad.neverShard = plan.stateful.neverShard;
      if (admitted) {
        // Autoscaling can change the live plan while its admitted digest remains valid.
        ad.canonicalPlanSHA256 = admitted->canonicalPlanSHA256;
      } else {
        String encoded = {};
        DeploymentPlan canonical = plan;
        if (!BitseryEngine::serialize(encoded, canonical) || !prodigyComputeSHA256Hex(encoded, ad.canonicalPlanSHA256)) return false;
      }
      if (!prodigyFederatedWorkloadAdvertisementValid(ad) || workloads.size() == ProdigyCousinDiscoveryMaximumFederatedWorkloads) return false;
      workloads.push_back(std::move(ad));
      break;
    }
  }
  std::sort(workloads.begin(), workloads.end(), [](const auto& a, const auto& b) {
    return a.workloadUUID < b.workloadUUID;
  });
  return std::adjacent_find(workloads.begin(), workloads.end(), [](const auto& a, const auto& b) {
    return a.workloadUUID == b.workloadUUID;
  }) == workloads.end();
}

inline bool Brain::appendFederatedDiscovery(ProdigyCousinDiscoverySnapshot& snapshot) const
{
  if (!collectFederatedWorkloads(snapshot.workloads)) return false;
  const auto now = Time::now<TimeResolution::ms>();
  snapshot.protocolVersion = ProdigyCousinDiscoverySnapshot::federationVersion;
  Vector<const CousinRouteRecord *> withdrawals = {};
  for (const auto& route : masterAuthorityRuntimeState.cousinRoutes) {
    if (route.pairUUID != snapshot.pairUUID || route.sourceClusterUUID != brainConfig.clusterUUID ||
        route.destinationClusterUUID != snapshot.peerClusterUUID) continue;
    const auto& permissions = masterAuthorityRuntimeState.localCousinServicePermissions;
    auto source = std::find_if(permissions.begin(), permissions.end(), [&](const auto& entry) {
      return entry.permissionUUID == route.sourcePermissionUUID;
    });
    if (source == permissions.end() || !prodigyFederatedPermissionIsDerived(*source)) continue;
    if (!cousinRouteTerminal(route) && (!localCousinServicePermissionMatchesCurrentLivePlan(*source) ||
        route.keyEpoch != snapshot.keyEpoch || route.rootGeneration != snapshot.rootGeneration)) continue;
    if (route.expiresAtMs <= now || !prodigyCousinDiscoveryRouteOfferValid(snapshot, route)) continue;
    if (cousinRouteTerminal(route)) {
      withdrawals.push_back(&route);
      continue;
    }
    if (snapshot.routeOffers.size() == ProdigyCousinDiscoveryMaximumRouteOffers) return false;
    snapshot.routeOffers.push_back(route);
  }
  return prodigyAppendCousinDiscoveryWithdrawals(snapshot, withdrawals, uint64_t(now) / 2000) &&
      prodigyCousinDiscoverySnapshotValid(snapshot);
}

// An elected Brain submits only its own half to the same durable validators
// used by explicit operations. A pending journal write ends this drive.
inline bool Brain::installFederatedPermission(const ProdigyLocalCousinServicePermission& permission)
{
  ProdigyLocalCousinServicePermissionRequest request = {};
  request.expectedAuthorityGeneration = masterAuthorityRuntimeState.generation;
  request.expectedMasterUUID = selfBrainUUID();
  request.expectedMasterBootNs = boottimens;
  request.permission = permission;
  ProdigyLocalCousinServicePermissionResponse response = {};
  return commitLocalCousinServicePermission(request, response);
}

// The peer may have renewed a lease while this Brain was disconnected. Only
// a live, authenticated destination-side snapshot may supply its full history.
// The native ledger still checks scope, the old operation, and all prior IDs.
inline bool Brain::federatedRouteHistoryCurrent(const ProdigyCousinDiscoverySnapshot *peer,
    const ProdigyLocalCousinServicePermission& owner, const CousinRouteRecord& route) const
{
  if (!peer || owner.localHalf != CousinRouteHalf::destination || !prodigyFederatedPermissionIsDerived(owner) ||
      peer->protocolVersion != ProdigyCousinDiscoverySnapshot::federationVersion ||
      route.generation != uint64_t(route.priorOperationUUIDs.size()) + 1 ||
      !prodigyCousinDiscoveryRouteOfferValid(*peer, route)) return false;
  const auto now = Time::msSinceBoot();
  const bool observed = std::any_of(cousinDiscoveryReceipts.begin(), cousinDiscoveryReceipts.end(), [&](const auto& cache) {
    return &cache.receipt.snapshot == peer && !cache.receipt.withdrawn && cousinDiscoveryReceiptCurrent(cache, now);
  });
  return observed && std::any_of(peer->routeOffers.begin(), peer->routeOffers.end(), [&](const auto& offer) {
    return offer.routeUUID == route.routeUUID && offer.priorOperationUUIDs == route.priorOperationUUIDs &&
        cousinRouteExactMatches(offer, route);
  });
}

inline bool Brain::installFederatedRoute(const CousinRouteRecord& route, CousinRouteHalf half,
                                         const ProdigyCousinDiscoverySnapshot *peer)
{
  ProdigyCousinRouteRequest request = {};
  request.expectedAuthorityGeneration = masterAuthorityRuntimeState.generation;
  request.expectedMasterUUID = selfBrainUUID();
  request.expectedMasterBootNs = boottimens;
  request.localHalf = half;
  request.route = route;
  ProdigyCousinRouteResponse response = {};
  return commitCousinRoute(request, response, peer);
}

inline void Brain::driveFederatedCousinRoutes()
{
  if (!weAreMaster || masterAuthorityPersistencePending || !cousinRouteAuthorityAcknowledged()) return;
  const auto now = Time::msSinceBoot();
  // All live carriers for a pair publish the peer master's same authority.
  // Prefer its newest generation, then the most recent authenticated observation.
  Vector<const CousinDiscoveryReceiptCache *> latest = {};
  for (const auto& cache : cousinDiscoveryReceipts) {
    if (cache.receipt.withdrawn || cache.receipt.snapshot.protocolVersion != ProdigyCousinDiscoverySnapshot::federationVersion ||
        !cousinDiscoveryReceiptCurrent(cache, now)) continue;
    auto it = std::find_if(latest.begin(), latest.end(), [&](const auto *other) {
      return other->receipt.snapshot.pairUUID == cache.receipt.snapshot.pairUUID;
    });
    if (it == latest.end()) latest.push_back(&cache);
    else if (cache.receipt.snapshot.authorityGeneration > (*it)->receipt.snapshot.authorityGeneration ||
        (cache.receipt.snapshot.authorityGeneration == (*it)->receipt.snapshot.authorityGeneration &&
         cache.observedAtMs > (*it)->observedAtMs)) *it = &cache;
  }
  Vector<const ProdigyCousinDiscoverySnapshot *> peers = {};
  for (const auto *cache : latest) peers.push_back(&cache->receipt.snapshot);
  for (const auto *snapshot : peers) {
    const auto& remote = *snapshot;
    ProdigyCousinDiscoverySnapshot local = {};
    if (buildCousinDiscoverySnapshot(remote.pairUUID, local, true) &&
        appendFederatedDiscovery(local) && reconcileFederatedPeer(local, remote, peers)) return;
  }
}

inline bool Brain::reconcileFederatedPeer(const ProdigyCousinDiscoverySnapshot& local,
                                        const ProdigyCousinDiscoverySnapshot& remote,
                                        const Vector<const ProdigyCousinDiscoverySnapshot *>& peers)
{
  if (!weAreMaster || masterAuthorityPersistencePending || !cousinRouteAuthorityAcknowledged() ||
      !localCousinServicePermissionAuthorityAcknowledged() ||
      local.protocolVersion != ProdigyCousinDiscoverySnapshot::federationVersion ||
      remote.protocolVersion != local.protocolVersion || remote.pairUUID != local.pairUUID ||
      local.sourceClusterUUID != brainConfig.clusterUUID || remote.peerClusterUUID != brainConfig.clusterUUID ||
      remote.sourceClusterUUID != local.peerClusterUUID || remote.rootGeneration != local.rootGeneration ||
      remote.keyEpoch != local.keyEpoch || local.authorityGeneration != masterAuthorityRuntimeState.generation ||
      !prodigyCousinDiscoverySnapshotValid(local) || !prodigyCousinDiscoverySnapshotValid(remote)) return false;
  const auto& routes = masterAuthorityRuntimeState.cousinRoutes;
  const auto& permissions = masterAuthorityRuntimeState.localCousinServicePermissions;
  const int64_t now = Time::now<TimeResolution::ms>();
  auto retained = [&](uint128_t uuid) -> const CousinRouteRecord * {
    auto it = std::find_if(routes.begin(), routes.end(), [&](const auto& r) { return r.routeUUID == uuid; });
    return it == routes.end() ? nullptr : &*it;
  };
  // A peer may finish revoking its own old route after either deployment has
  // disappeared. A terminal offer can only close the exact local prior record.
  for (const auto& offer : remote.routeOffers) {
    const auto *prior = retained(offer.routeUUID);
    if (!cousinRouteTerminal(offer) || !prior || cousinRouteTerminal(*prior)) continue;
    const auto owner = std::find_if(permissions.begin(), permissions.end(), [&](const auto& p) {
      return p.localHalf == CousinRouteHalf::destination && p.permissionUUID == prior->destinationPermissionUUID &&
          prodigyFederatedPermissionIsDerived(p);
    });
    if (owner != permissions.end() &&
        prodigyCousinDiscoveryRouteOfferTransitionValid(remote, *prior, offer) &&
        installFederatedRoute(offer, CousinRouteHalf::destination, &remote)) return true;
  }
  // The source may have retired a lease while the destination was offline
  // longer than its lifetime. Release only an expired local half after a
  // current full peer catalog omits it, preserving any manual grant.
  for (const auto& prior : routes) {
    if (prior.destinationClusterUUID != local.sourceClusterUUID || prior.pairUUID != local.pairUUID ||
        cousinRouteTerminal(prior) || prior.expiresAtMs > now) continue;
    const auto owner = std::find_if(permissions.begin(), permissions.end(), [&](const auto& p) {
      return p.permissionUUID == prior.destinationPermissionUUID && prodigyFederatedPermissionIsDerived(p);
    });
    if (owner == permissions.end() || std::any_of(remote.routeOffers.begin(), remote.routeOffers.end(),
        [&](const auto& offer) { return offer.routeUUID == prior.routeUUID; })) continue;
    CousinRouteRecord retired = {};
    if (prodigyFederatedDeriveCousinRouteWithdrawal(prior, now, CousinRouteState::withdrawn, retired) &&
        installFederatedRoute(retired, CousinRouteHalf::destination)) return true;
  }
  Vector<uint128_t> currentPermissions = {};
  for (const auto& ours : local.workloads) {
    auto peer = std::find_if(remote.workloads.begin(), remote.workloads.end(), [&](const auto& ad) {
      return ad.workloadUUID == ours.workloadUUID;
    });
    if (peer == remote.workloads.end()) continue;
    for (const bool source : {false, true}) {
      for (auto purpose : {ProdigyCousinServicePurpose::seeding, ours.neverShard ?
                           ProdigyCousinServicePurpose::sibling : ProdigyCousinServicePurpose::statefulCousin}) {
        for (uint16_t group = 0; group < ours.shardGroups; ++group) {
          ProdigyFederatedPermissionPair derived = {};
          if (!prodigyFederatedDeriveLocalCousinPermissions(local.pairUUID,
              source ? local.sourceClusterUUID : remote.sourceClusterUUID,
              source ? remote.sourceClusterUUID : local.sourceClusterUUID, source ? ours : *peer,
              source ? *peer : ours, purpose, group, derived)) continue;
          const auto& permission = source ? derived.source : derived.destination;
          currentPermissions.push_back(permission.permissionUUID);
          auto installed = std::find_if(permissions.begin(), permissions.end(), [&](const auto& p) {
            return p.permissionUUID == permission.permissionUUID;
          });
          if (installed == permissions.end()) {
            if (installFederatedPermission(permission)) return true;
            continue;
          }
          if (installed->state != ProdigyLocalCousinServicePermissionState::active ||
              !prodigyLocalCousinServicePermissionIdentityScopeMatches(*installed, permission)) continue;
          if (!source) {
            for (const auto& offer : remote.routeOffers) {
              if (cousinRouteTerminal(offer) || !prodigyFederatedRouteOwnedByPermissions(offer, derived) ||
                  !cousinRouteAllowsNewAdmissionAt(offer, now)) continue;
              const auto *prior = retained(offer.routeUUID);
              if ((!prior || offer.generation > prior->generation) &&
                  installFederatedRoute(offer, CousinRouteHalf::destination, &remote)) return true;
            }
            continue;
          }

          // Siblings require the full cohort. A seed has one donor across
          // reachable sites. A sharded cousin has one counterpart per site.
          // Keep a currently advertised live donor across arrival/reordering.
          Vector<const ProdigyCousinCounterpart *> candidates = {};
          const ProdigyCousinCounterpart *best = nullptr;
          uint128_t bestCluster = 0;
          bool bestRetained = false;
          for (const auto *site : peers) {
            if (site != &remote && purpose != ProdigyCousinServicePurpose::seeding) continue;
            const auto workload = std::find_if(site->workloads.begin(), site->workloads.end(), [&](const auto& ad) {
              return ad.workloadUUID == ours.workloadUUID;
            });
            if (workload == site->workloads.end()) continue;
            ProdigyFederatedPermissionPair other = {};
            const auto *scope = &derived;
            if (site != &remote) {
              if (!prodigyFederatedDeriveLocalCousinPermissions(site->pairUUID, local.sourceClusterUUID,
                  site->sourceClusterUUID, ours, *workload, purpose, group, other)) continue;
              scope = &other;
            }
            for (const auto& member : site->records) {
              if (member.routablePrefixUUID || member.shardGroup != group ||
                  member.permission.permissionUUID != scope->destination.permissionUUID ||
                  !prodigyCousinServicePermissionPeerScopeMatches(scope->source, member.permission)) continue;
              if (purpose == ProdigyCousinServicePurpose::sibling) {
                candidates.push_back(&member);
                continue;
              }
              const bool inUse = std::any_of(routes.begin(), routes.end(), [&](const auto& route) {
                return route.state == CousinRouteState::active && route.expiresAtMs > now &&
                    route.sourcePermissionUUID == scope->source.permissionUUID && cousinRouteMatchesCounterpart(route, member);
              });
              if (!best || (inUse && !bestRetained) || (inUse == bestRetained &&
                  (site->sourceClusterUUID < bestCluster || (site->sourceClusterUUID == bestCluster &&
                   member.containerUUID < best->containerUUID)))) {
                best = &member;
                bestCluster = site->sourceClusterUUID;
                bestRetained = inUse;
              }
            }
          }
          if (best && bestCluster == remote.sourceClusterUUID) candidates.push_back(best);
          Vector<uint128_t> desired = {};
          for (const auto *member : candidates) {
            CousinRouteRecord next = {};
            if (!prodigyFederatedDeriveCousinRoute(derived, *member, local.keyEpoch, local.rootGeneration,
                now, cousinRouteMaximumLifetimeMs, nullptr, CousinRouteState::active, next)) continue;
            const auto *prior = retained(next.routeUUID);
            while (prior && cousinRouteTerminal(*prior)) {
              if (!prodigyFederatedDeriveCousinRoute(derived, *member, local.keyEpoch, local.rootGeneration,
                  now, cousinRouteMaximumLifetimeMs, prior, CousinRouteState::active, next, prior->routeUUID) ||
                  next.routeUUID == prior->routeUUID) break;
              prior = retained(next.routeUUID);
            }
            desired.push_back(next.routeUUID);
            if (prior && (cousinRouteTerminal(*prior) ||
                (prior->keyEpoch == local.keyEpoch && prior->rootGeneration == local.rootGeneration &&
                 prior->expiresAtMs > now + cousinRouteMaximumLifetimeMs / 4))) continue;
            // A peer can retire an expired lease during disconnection.
            // Begin a new incarnation after expiry or before history fills.
            if (prior && (prior->expiresAtMs <= now ||
                prior->priorOperationUUIDs.size() + 1 >= cousinRouteMaximumPriorOperationUUIDs)) {
              CousinRouteRecord retired = {};
              if (prodigyFederatedDeriveCousinRouteWithdrawal(*prior, now, CousinRouteState::withdrawn, retired) &&
                  installFederatedRoute(retired, CousinRouteHalf::source)) return true;
              continue;
            }
            if (prior && !prodigyFederatedDeriveCousinRoute(derived, *member, local.keyEpoch, local.rootGeneration,
                now, cousinRouteMaximumLifetimeMs, prior, CousinRouteState::active, next, prior->routeUUID)) continue;
            if (installFederatedRoute(next, CousinRouteHalf::source)) return true;
          }
          for (const auto& old : routes) {
            if (cousinRouteTerminal(old) || !prodigyFederatedRouteOwnedByPermissions(old, derived) ||
                std::find(desired.begin(), desired.end(), old.routeUUID) != desired.end()) continue;
            CousinRouteRecord terminal = {};
            if (prodigyFederatedDeriveCousinRouteWithdrawal(old, now, CousinRouteState::withdrawn, terminal) &&
                installFederatedRoute(terminal, CousinRouteHalf::source)) return true;
          }
        }
      }
    }
  }
  for (const auto& old : permissions) {
    if (old.pairUUID != local.pairUUID || old.state != ProdigyLocalCousinServicePermissionState::active ||
        !prodigyFederatedPermissionIsDerived(old) ||
        std::find(currentPermissions.begin(), currentPermissions.end(), old.permissionUUID) != currentPermissions.end()) continue;
    // An authenticated catalog is current, but an omitted workload is not a
    // retirement proof: carrier reconnects and recovering inventory publish a
    // valid full catalog before their local containers return.  Preserve an
    // exact locally live grant unless the peer affirmatively advertises the
    // same logical workload under a different exact deployment contract.
    // Remote retirement otherwise remains fail-closed through the authenticated
    // terminal-route transition above; revoked entries never reach this branch.
    const auto peer = std::find_if(remote.workloads.begin(), remote.workloads.end(), [&](const auto& workload) {
      return workload.workloadUUID == old.logicalWorkloadUUID;
    });
    const bool peerReplacement = peer != remote.workloads.end() &&
        (peer->deploymentID != old.peerDeploymentID || peer->canonicalPlanSHA256 != old.peerCanonicalPlanSHA256 ||
         peer->artifactSHA256 != old.peerArtifactSHA256 || peer->artifactBytes != old.peerArtifactBytes);
    // Plan bytes can remain addressable while their deployment is terminal.
    // They authorize neither continued publication nor preservation of the
    // derived grant; a local failed/decommissioning state is affirmative
    // retirement even if its canonical-plan hash still matches.
    const auto localDeployment = deployments.find(old.localDeploymentID);
    const auto currentApplication = deploymentsByApp.find(old.localApplicationID);
    const bool stillAdvertised = std::any_of(local.workloads.begin(), local.workloads.end(), [&](const auto& workload) {
      return workload.deploymentID == old.localDeploymentID && workload.workloadUUID == old.logicalWorkloadUUID &&
          workload.canonicalPlanSHA256 == old.canonicalPlanSHA256;
    });
    const bool localRetired = localDeployment == deployments.end() || localDeployment->second == nullptr ||
        localDeployment->second->plan.config.deploymentID() != old.localDeploymentID ||
        currentApplication == deploymentsByApp.end() || (!stillAdvertised && currentApplication->second != localDeployment->second) ||
        localDeployment->second->state == DeploymentState::failed ||
        localDeployment->second->state == DeploymentState::decommissioning;
    if (!localRetired && localCousinServicePermissionMatchesCurrentLivePlan(old) && !peerReplacement) continue;
    bool hasRoute = false;
    for (const auto& route : routes) {
      if (cousinRouteTerminal(route) || (route.sourcePermissionUUID != old.permissionUUID &&
          route.destinationPermissionUUID != old.permissionUUID)) continue;
      hasRoute = true;
      if (old.localHalf != CousinRouteHalf::source) continue;
      CousinRouteRecord terminal = {};
      if (prodigyFederatedDeriveCousinRouteWithdrawal(route, now, CousinRouteState::withdrawn, terminal) &&
          installFederatedRoute(terminal, CousinRouteHalf::source)) return true;
    }
    if (!hasRoute) {
      auto revoked = old;
      revoked.state = ProdigyLocalCousinServicePermissionState::revoked;
      revoked.generation = 2;
      revoked.acceptedAuthorityGeneration = 0;
      if (installFederatedPermission(revoked)) return true;
    }
  }
  return false;
}
