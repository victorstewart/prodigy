#pragma once

constexpr inline int64_t prodigyAuthorityTransitionWitnessRetryMs = 1'000;

inline bool Brain::peerWitnessedAuthorityTransition(BrainView *master, uint64_t generation, const String& serialized)
{
  String digest = {};
  if (weAreMaster || nBrains != 3 || !master || master->uuid != getExistingMasterUUID() || generation == 0 ||
      !peerHasCurrentAuthenticatedBrainControl(master, false) || !master->isMasterBrain || !prodigyComputeSHA256Hex(serialized, digest) ||
      !prodigyIsSHA256HexDigest(digest)) return false;
  const Vector<uint128_t> electorate = clusterPairCurrentElectorate();
  const auto voter = [&](uint128_t uuid) { return std::find(electorate.begin(), electorate.end(), uuid) != electorate.end(); };
  if (electorate.size() != 3 || !voter(selfBrainUUID()) || !voter(master->uuid) || master->uuid == selfBrainUUID()) return false;
  if (confirmedAuthorityTransitionWitness.masterUUID == master->uuid &&
      (confirmedAuthorityWitnessMasterIOGeneration != master->ioGeneration ||
       confirmedAuthorityWitnessElectionEpoch != masterAuthorityEpoch))
  {
    confirmedAuthorityTransitionWitness = {};
    confirmedAuthorityWitnessMasterIOGeneration = 0;
    confirmedAuthorityWitnessElectionEpoch = 0;
    confirmedAuthorityWitnessPeerIOGeneration = 0;
  }
  if (pendingAuthorityWitnessInquiry.requestNonce &&
      (pendingAuthorityWitnessInquiry.masterUUID != master->uuid ||
       pendingAuthorityWitnessInquiry.masterBootNs != master->boottimens ||
       pendingAuthorityWitnessMasterIOGeneration != master->ioGeneration ||
       pendingAuthorityWitnessElectionEpoch != masterAuthorityEpoch))
  {
    pendingAuthorityWitnessInquiry = {};
    pendingAuthorityWitnessPeerUUID = 0;
    pendingAuthorityWitnessPeerBootNs = 0;
    pendingAuthorityWitnessPeerIOGeneration = 0;
    pendingAuthorityWitnessMasterIOGeneration = 0;
    pendingAuthorityWitnessElectionEpoch = 0;
  }

  // Only a separate follower can certify this transition. A locally durable
  // acknowledgement answers another follower, never bypasses this quorum gate.
  if (confirmedAuthorityTransitionWitness.masterUUID == master->uuid &&
      confirmedAuthorityTransitionWitness.masterBootNs == master->boottimens &&
      confirmedAuthorityTransitionWitness.generation == generation &&
      confirmedAuthorityTransitionWitness.transitionDigest.equals(digest) &&
      confirmedAuthorityWitnessMasterIOGeneration == master->ioGeneration &&
      confirmedAuthorityWitnessElectionEpoch == masterAuthorityEpoch &&
      confirmedAuthorityTransitionWitness.witnessUUID != selfBrainUUID() &&
      confirmedAuthorityTransitionWitness.witnessUUID != master->uuid)
  {
    BrainView *witness = findBrainViewByUUID(confirmedAuthorityTransitionWitness.witnessUUID);
    if (peerHasCurrentAuthenticatedBrainControl(witness, true) && witness->boottimens == confirmedAuthorityTransitionWitness.witnessBootNs &&
        witness->ioGeneration == confirmedAuthorityWitnessPeerIOGeneration && voter(witness->uuid)) return true;
  }

  const int64_t now = Time::msSinceBoot();
  // Rate limit across changing advertised generations. A lost response must be
  // retried even when the master keeps receiving ordinary ACKs from the witness.
  if (now - lastAuthorityWitnessInquiryMs < prodigyAuthorityTransitionWitnessRetryMs) return false;
  lastAuthorityWitnessInquiryMs = now;
  pendingAuthorityWitnessInquiry = {};
  for (BrainView *peer : brains) {
    if (!peerHasCurrentAuthenticatedBrainControl(peer, true) || peer == master || peer->uuid == selfBrainUUID() || !voter(peer->uuid)) continue;
    ProdigyMasterAuthorityTransitionWitness request = {};
    request.requestNonce = nextAuthorityWitnessNonce++;
    if (!request.requestNonce) request.requestNonce = nextAuthorityWitnessNonce++;
    request.clusterUUID = brainConfig.clusterUUID;
    request.masterUUID = master->uuid;
    request.masterBootNs = master->boottimens;
    request.requesterUUID = selfBrainUUID();
    request.requesterBootNs = boottimens;
    request.generation = generation;
    request.transitionDigest.assign(digest);
    if (!prodigyMasterAuthorityTransitionWitnessValid(request)) return false;
    String encoded = {};
    BitseryEngine::serialize(encoded, request);
    const uint64_t appendBytes = uint64_t(encoded.size()) + brainPeerReplicationFrameHeadroomBytes;
    if (appendBytes > brainPeerReplicationBufferedBytesLimit ||
        brainPeerBufferedBytes(peer) > brainPeerReplicationBufferedBytesLimit - appendBytes) return false;
    Message::construct(peer->wBuffer, BrainTopic::observeAuthorityTransitionWitness, encoded);
    Ring::queueSend(peer);
    pendingAuthorityWitnessInquiry = std::move(request);
    pendingAuthorityWitnessPeerUUID = peer->uuid;
    pendingAuthorityWitnessPeerBootNs = peer->boottimens;
    pendingAuthorityWitnessPeerIOGeneration = peer->ioGeneration;
    pendingAuthorityWitnessMasterIOGeneration = master->ioGeneration;
    pendingAuthorityWitnessElectionEpoch = masterAuthorityEpoch;
    return false;
  }
  return false;
}

inline void Brain::receiveAuthorityTransitionWitness(BrainView *peer, const ProdigyMasterAuthorityTransitionWitness& value)
{
  if (nBrains != 3 || !peerHasCurrentAuthenticatedBrainControl(peer, true) || value.clusterUUID != brainConfig.clusterUUID ||
      !prodigyMasterAuthorityTransitionWitnessValid(value)) return;
  const Vector<uint128_t> electorate = clusterPairCurrentElectorate();
  const auto voter = [&](uint128_t uuid) { return std::find(electorate.begin(), electorate.end(), uuid) != electorate.end(); };
  if (electorate.size() != 3 || !voter(selfBrainUUID()) || !voter(peer->uuid)) return;

  if (!value.response) {
    BrainView *master = findBrainViewByUUID(value.masterUUID);
    // The response is only for the connected requester; all roles are distinct.
    if (master && witnessedAuthorityTransition.masterUUID == value.masterUUID &&
        (witnessedAuthorityMasterIOGeneration != master->ioGeneration || witnessedAuthorityElectionEpoch != masterAuthorityEpoch))
    {
      witnessedAuthorityTransition = {};
      witnessedAuthorityMasterIOGeneration = 0;
      witnessedAuthorityElectionEpoch = 0;
    }
    if (weAreMaster || peer->uuid != value.requesterUUID || peer->boottimens != value.requesterBootNs ||
        value.requesterUUID == selfBrainUUID() || value.masterUUID == selfBrainUUID() ||
        value.masterUUID == value.requesterUUID || !master || !voter(master->uuid) || !peerHasCurrentAuthenticatedBrainControl(master, false) ||
        !master->isMasterBrain || master->uuid != getExistingMasterUUID() || master->boottimens != value.masterBootNs ||
        witnessedAuthorityTransition.masterUUID != value.masterUUID || witnessedAuthorityTransition.masterBootNs != value.masterBootNs ||
        witnessedAuthorityTransition.generation != value.generation || !witnessedAuthorityTransition.transitionDigest.equals(value.transitionDigest) ||
        witnessedAuthorityMasterIOGeneration != master->ioGeneration || witnessedAuthorityElectionEpoch != masterAuthorityEpoch ||
        !masterAuthorityRuntimeStateDurable || masterAuthorityPersistencePending != 0 ||
        durableMasterAuthorityRuntimeStateGeneration != value.generation || masterAuthorityRuntimeState.generation != value.generation) return;
    auto response = value;
    response.response = true;
    response.witnessUUID = selfBrainUUID();
    response.witnessBootNs = boottimens;
    if (!prodigyMasterAuthorityTransitionWitnessValid(response)) return;
    String encoded = {};
    BitseryEngine::serialize(encoded, response);
    const uint64_t appendBytes = uint64_t(encoded.size()) + brainPeerReplicationFrameHeadroomBytes;
    if (appendBytes > brainPeerReplicationBufferedBytesLimit ||
        brainPeerBufferedBytes(peer) > brainPeerReplicationBufferedBytesLimit - appendBytes) return;
    Message::construct(peer->wBuffer, BrainTopic::observeAuthorityTransitionWitness, encoded);
    Ring::queueSend(peer);
    return;
  }

  BrainView *master = findBrainViewByUUID(value.masterUUID);
  if (!master || !peerHasCurrentAuthenticatedBrainControl(master, false) || !master->isMasterBrain || master->uuid != getExistingMasterUUID() ||
      value.witnessUUID != peer->uuid || value.witnessBootNs != peer->boottimens || value.witnessUUID == selfBrainUUID() ||
      value.witnessUUID == value.masterUUID || value.requesterUUID != selfBrainUUID() || value.masterUUID == selfBrainUUID() ||
      value.masterUUID == value.requesterUUID || !voter(value.masterUUID) || !voter(value.witnessUUID) ||
      master->boottimens != value.masterBootNs || !pendingAuthorityWitnessInquiry.requestNonce ||
      peer->uuid != pendingAuthorityWitnessPeerUUID || peer->boottimens != pendingAuthorityWitnessPeerBootNs ||
      peer->ioGeneration != pendingAuthorityWitnessPeerIOGeneration || master->ioGeneration != pendingAuthorityWitnessMasterIOGeneration ||
      masterAuthorityEpoch != pendingAuthorityWitnessElectionEpoch || value.requestNonce != pendingAuthorityWitnessInquiry.requestNonce ||
      value.masterUUID != pendingAuthorityWitnessInquiry.masterUUID || value.masterBootNs != pendingAuthorityWitnessInquiry.masterBootNs ||
      value.requesterUUID != pendingAuthorityWitnessInquiry.requesterUUID || value.requesterBootNs != pendingAuthorityWitnessInquiry.requesterBootNs ||
      value.generation != pendingAuthorityWitnessInquiry.generation ||
      !value.transitionDigest.equals(pendingAuthorityWitnessInquiry.transitionDigest)) return;
  confirmedAuthorityTransitionWitness = value;
  confirmedAuthorityWitnessMasterIOGeneration = master->ioGeneration;
  confirmedAuthorityWitnessElectionEpoch = masterAuthorityEpoch;
  confirmedAuthorityWitnessPeerIOGeneration = peer->ioGeneration;
  pendingAuthorityWitnessInquiry = {};
}
