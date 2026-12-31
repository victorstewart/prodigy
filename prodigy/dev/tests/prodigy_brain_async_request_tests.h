// Included by prodigy_brain_replication_credentials_unit.cpp after its shared
// fixtures and wire helpers.

template <typename Response>
static bool extractAsyncRequestResponse(String& buffer, MothershipTopic topic, Response& response)
{
  bool found = false;
  forEachMessageInBuffer(buffer, [&](Message *message) {
    if (MothershipTopic(message->topic) != topic) return;
    String serialized;
    uint8_t *args = message->args;
    Message::extractToStringView(args, serialized);
    found = BitseryEngine::deserializeSafe(serialized, response);
  });
  return found;
}

static void configureAsyncRequestBrain(TestSuite& suite, TestBrain& brain, Mothership& mothership)
{
  brain.weAreMaster = true;
  brain.noMasterYet = false;
  brain.holdRuntimePersistence = true;
  mothership.isFixedFile = true;
  mothership.fslot = 12;
  suite.expect(brain.activateMothershipConnection(&mothership), "async_request_activates_mothership");
}

static void testMothershipAsyncRequestDurability(TestSuite& suite)
{
  ScopedRing ring;
  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    ApiCredentialExpiryNotice notice = {};
    notice.stableID = 9001; notice.applicationID = 9; notice.name.assign("token"_ctv);
    notice.provider.assign("unit"_ctv); notice.generation = 1; notice.deadlineMs = 1;
    notice.createdAtMs = 1; notice.severity = ApiCredentialExpirySeverity::warning;
    brain.masterAuthorityRuntimeState.apiCredentialExpiryNotices.push_back(notice);
    ApiCredentialExpiryNoticePayload acknowledgement = {};
    acknowledgement.clusterUUID = brain.brainConfig.clusterUUID; acknowledgement.notice = notice;
    acknowledgement.acknowledge = true;
    String serialized, frame;
    BitseryEngine::serialize(serialized, acknowledgement);
    brain.mothershipHandler(&mothership, buildMothershipMessage(frame, MothershipTopic::credentialExpiryNotices, serialized));
    suite.expect(brain.masterAuthorityRuntimeState.apiCredentialExpiryNotices[0].acknowledged &&
                     brain.pendingRuntimePersistence.size() == 1,
                 "async_credential_notice_ack_holds_durable_receipt");
    brain.finishRuntimePersistence(false);
    suite.expect(!brain.masterAuthorityRuntimeState.apiCredentialExpiryNotices[0].acknowledged,
                 "async_credential_notice_ack_failure_restores_candidate");
  }
  auto reserveApplication = [](TestBrain& brain, Mothership& mothership, const String& name, uint16_t id) {
    ApplicationIDReserveRequest request = {};
    request.applicationName.assign(name);
    request.requestedApplicationID = id;
    String serialized, frame;
    BitseryEngine::serialize(serialized, request);
    brain.mothershipHandler(&mothership, buildMothershipMessage(frame, MothershipTopic::reserveApplicationID, serialized));
  };
  auto upsertCredential = [](TestBrain& brain, Mothership& mothership, uint16_t appID, const String& material) {
    ApiCredentialSetUpsertRequest request = {};
    request.applicationID = appID;
    ApiCredential credential = {};
    credential.name.assign("token"_ctv);
    credential.provider.assign("unit"_ctv);
    credential.material.assign(material);
    request.upsertCredentials.push_back(std::move(credential));
    String serialized, frame;
    BitseryEngine::serialize(serialized, request);
    brain.mothershipHandler(&mothership, buildMothershipMessage(frame, MothershipTopic::upsertApiCredentialSet, serialized));
  };
  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    ApplicationTlsVaultFactory factory = {}; String failure = {};
    suite.require(generateApplicationTlsFactory(factory, failure, CryptoScheme::p256), "async_tls_factory_fixture");
    TlsVaultFactoryUpsertRequest request = {};
    request.applicationID = 53'900; request.mode = 1; request.scheme = uint8_t(CryptoScheme::p256);
    request.importRootCertPem = factory.rootCertPem; request.importRootKeyPem = factory.rootKeyPem;
    request.importIntermediateCertPem = factory.intermediateCertPem; request.importIntermediateKeyPem = factory.intermediateKeyPem;
    String serialized, frame; BitseryEngine::serialize(serialized, request);
    brain.mothershipHandler(&mothership, buildMothershipMessage(frame, MothershipTopic::upsertTlsVaultFactory, serialized));
    suite.expect(mothership.wBuffer.empty() && brain.pendingRuntimePersistence.size() == 1,
                 "async_tls_factory_holds_success_until_receipt");
    brain.finishRuntimePersistence(false);
    TlsVaultFactoryUpsertResponse response = {};
    suite.expect(extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::upsertTlsVaultFactory, response) && !response.success,
                 "async_tls_factory_write_failure_replies_failure");
  }
  auto mintClientIdentity = [&](TestBrain& brain, Mothership& mothership, uint16_t appID) {
    ClientTlsMintRequest request = {};
    request.applicationID = appID; request.name.assign("async-client"_ctv);
    request.subjectCommonName.assign("async-client"_ctv);
    String serialized, frame; BitseryEngine::serialize(serialized, request);
    brain.mothershipHandler(&mothership, buildMothershipMessage(frame, MothershipTopic::mintClientTlsIdentity, serialized));
  };
  auto installMintFactory = [&](TestBrain& brain, uint16_t appID) {
    ApplicationTlsVaultFactory factory = {}; String failure = {};
    suite.require(generateApplicationTlsFactory(factory, failure, CryptoScheme::p256), "async_mint_tls_factory_fixture");
    factory.applicationID = appID; factory.factoryGeneration = 1; factory.defaultLeafValidityDays = 1;
    brain.tlsVaultFactoriesByApp.insert_or_assign(appID, std::move(factory));
  };
  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    installMintFactory(brain, 53'901); mintClientIdentity(brain, mothership, 53'901);
    suite.expect(mothership.wBuffer.empty() && brain.pendingRuntimePersistence.size() == 1,
                 "async_mint_client_tls_holds_success_until_receipt");
    brain.finishRuntimePersistence(true);
    ClientTlsMintResponse response = {};
    suite.expect(extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::mintClientTlsIdentity, response) && response.success,
                 "async_mint_client_tls_replies_after_durable_success");
  }
  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    installMintFactory(brain, 53'902); const uint64_t before = brain.nextMintedClientTlsGeneration;
    mintClientIdentity(brain, mothership, 53'902); brain.finishRuntimePersistence(false);
    ClientTlsMintResponse response = {};
    suite.expect(extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::mintClientTlsIdentity, response) && !response.success &&
                     brain.nextMintedClientTlsGeneration == before,
                 "async_mint_client_tls_failure_rolls_back_generation");
  }
  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    installMintFactory(brain, 53'903); mintClientIdentity(brain, mothership, 53'903);
    ++brain.masterAuthorityEpoch; brain.finishRuntimePersistence(true);
    suite.expect(mothership.wBuffer.empty(), "async_mint_client_tls_stale_authority_suppresses_reply");
  }

  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    reserveApplication(brain, mothership, "AsyncAppSuccess"_ctv, 54'001);
    suite.expect(mothership.wBuffer.empty() && brain.pendingRuntimePersistence.size() == 1,
                 "async_application_holds_success_until_durable_receipt");
    reserveApplication(brain, mothership, "AsyncAppSuccess"_ctv, 54'001);
    ApplicationIDReserveResponse pendingResponse = {};
    suite.expect(extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::reserveApplicationID, pendingResponse) &&
                     !pendingResponse.success && pendingResponse.failure.equal("application reservation durability pending; retry"_ctv) &&
                     brain.pendingRuntimePersistence.size() == 1,
                 "async_application_duplicate_rejects_undurable_candidate");
    mothership.wBuffer.clear();
    brain.finishRuntimePersistence(true);
    ApplicationIDReserveResponse response = {};
    suite.expect(extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::reserveApplicationID, response) &&
                     response.success && response.created && response.applicationID == 54'001,
                 "async_application_replies_success_after_durable_receipt");
  }
  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    reserveApplication(brain, mothership, "AsyncAppFailure"_ctv, 54'002);
    brain.finishRuntimePersistence(false);
    ApplicationIDReserveResponse response = {};
    suite.expect(extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::reserveApplicationID, response) &&
                     !response.success && !brain.reservedApplicationIDsByName.contains("AsyncAppFailure"_ctv),
                 "async_application_write_failure_restores_candidate");
  }
  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    reserveApplication(brain, mothership, "AsyncAppDisconnect"_ctv, 54'003);
    brain.activeMotherships.erase(&mothership); brain.finishRuntimePersistence(true);
    suite.expect(mothership.wBuffer.empty() && brain.reservedApplicationIDsByName.contains("AsyncAppDisconnect"_ctv),
                 "async_application_disconnect_suppresses_reply_after_durability");
  }
  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    reserveApplication(brain, mothership, "AsyncAppAuthority"_ctv, 54'004);
    ++brain.masterAuthorityEpoch; brain.finishRuntimePersistence(false);
    suite.expect(mothership.wBuffer.empty() && brain.reservedApplicationIDsByName.contains("AsyncAppAuthority"_ctv),
                 "async_application_authority_change_does_not_stale_rollback");
  }
  {
    // Mothership reads every pair before a cluster joins a fleet.
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    brain.initializeApplicationIDReservationState();
    const uint64_t seeded = brain.reservedApplicationNamesByID.size();
    suite.expect(brain.reserveApplicationIDMapping("AsyncZulu"_ctv, 54'101) && brain.reserveApplicationIDMapping("AsyncAlpha"_ctv, 54'102), "application_ids_fixture");
    String serialized, frame;
    BitseryEngine::serialize(serialized, ProdigyReservedApplications {});
    Message *message = buildMothershipMessage(frame, MothershipTopic::pullApplicationIDs, serialized);
    suite.expect(ProdigyIngressValidation::validateMothershipPayload(message->topic, message->args, message->terminal()), "application_ids_request_is_admitted");
    brain.mothershipHandler(&mothership, message);
    ProdigyReservedApplications reply = {};
    suite.expect(extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::pullApplicationIDs, reply) && reply.success && reply.valid() &&
                     reply.applications.size() == seeded + 2 && reply.applications.back().name.equals("AsyncAlpha"_ctv) &&
                     reply.applications.back().applicationID == 54'102,
                 "application_ids_are_all_reported_in_order");
  }
  {
    // Deploy resolves config.applicationID by name with exactly the request
    // Mothership's deploy parser sends: reserve-if-missing.
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    brain.initializeApplicationIDReservationState();
    auto deployReserve = [&](const String& name, ApplicationIDReserveResponse& response) {
      mothership.wBuffer.clear();
      ApplicationIDReserveRequest request = mothershipDeploymentApplicationIDReserveRequest(name);
      String serialized, frame;
      BitseryEngine::serialize(serialized, request);
      brain.mothershipHandler(&mothership, buildMothershipMessage(frame, MothershipTopic::reserveApplicationID, serialized));
      if (mothership.wBuffer.empty() && brain.pendingRuntimePersistence.size() == 1) brain.finishRuntimePersistence(true);
      return extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::reserveApplicationID, response);
    };

    // An unreserved name is reserved under Brain's next free ID, above every
    // MeshRegistry ID.
    ApplicationIDReserveResponse created = {};
    suite.expect(deployReserve("DeployReserveIfMissing"_ctv, created) && created.success && created.created &&
                     created.applicationID != 0 && !MeshRegistry::applicationNameMappings.contains(created.applicationID) &&
                     brain.reservedApplicationIDsByName.contains("DeployReserveIfMissing"_ctv),
                 "deploy_reserve_if_missing_assigns_next_free_application_id");
    ApplicationIDReserveResponse again = {};
    suite.expect(deployReserve("DeployReserveIfMissing"_ctv, again) && again.success && !again.created &&
                     again.applicationID == created.applicationID,
                 "deploy_reserve_if_missing_resolves_its_own_reservation_again");

    // MeshRegistry names keep their pre-seeded IDs.
    for (const auto& [name, id] : MeshRegistry::applicationIDMappings)
    {
      ApplicationIDReserveResponse registry = {};
      suite.expect(deployReserve(name, registry) && registry.success && !registry.created && registry.applicationID == id,
                   "deploy_reserve_if_missing_keeps_mesh_registry_application_ids");
    }

    // A harness-style reservation with a requested ID (an application's
    // deploy tooling may reserve its fixed IDs this way) resolves to that ID
    // and is not reserved again.
    reserveApplication(brain, mothership, "DeployPreReservedRenderer"_ctv, 54'017);
    brain.finishRuntimePersistence(true);
    ApplicationIDReserveResponse preReserved = {};
    suite.expect(deployReserve("DeployPreReservedRenderer"_ctv, preReserved) && preReserved.success &&
                     !preReserved.created && preReserved.applicationID == 54'017 &&
                     brain.pendingRuntimePersistence.empty(),
                 "deploy_reserve_if_missing_resolves_a_pre_reserved_name_to_its_requested_id");
  }

  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    upsertCredential(brain, mothership, 54'020, "success"_ctv);
    suite.expect(mothership.wBuffer.empty() && brain.pendingRuntimePersistence.size() == 1,
                 "async_credential_holds_success_until_durable_receipt");
    upsertCredential(brain, mothership, 54'020, "duplicate"_ctv);
    ApiCredentialSetUpsertResponse pendingResponse = {};
    suite.expect(extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::upsertApiCredentialSet, pendingResponse) &&
                     !pendingResponse.success && pendingResponse.failure.equal("api credential durability pending; retry"_ctv) &&
                     brain.pendingRuntimePersistence.size() == 1,
                 "async_credential_duplicate_rejects_undurable_candidate");
    mothership.wBuffer.clear();
    brain.finishRuntimePersistence(true);
    ApiCredentialSetUpsertResponse response = {};
    suite.expect(extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::upsertApiCredentialSet, response) && response.success && response.setGeneration == 1,
                 "async_credential_replies_success_after_durable_receipt");
  }
  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    upsertCredential(brain, mothership, 54'021, "failure"_ctv); brain.finishRuntimePersistence(false);
    suite.expect(!brain.apiCredentialSetsByApp.contains(54'021), "async_credential_write_failure_restores_candidate");
  }
  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    upsertCredential(brain, mothership, 54'022, "disconnect"_ctv); brain.activeMotherships.erase(&mothership); brain.finishRuntimePersistence(true);
    suite.expect(mothership.wBuffer.empty() && brain.apiCredentialSetsByApp.contains(54'022),
                 "async_credential_disconnect_suppresses_reply_after_durability");
  }
  {
    TestBrain brain; Mothership mothership; configureAsyncRequestBrain(suite, brain, mothership);
    upsertCredential(brain, mothership, 54'023, "authority"_ctv); ++brain.masterAuthorityEpoch; brain.finishRuntimePersistence(false);
    ApiCredentialSetUpsertResponse response = {};
    suite.expect(extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::upsertApiCredentialSet, response) && !response.success &&
                     response.failure.equal("outcome unknown; submit it again: authority changed"_ctv) &&
                     brain.apiCredentialSetsByApp.contains(54'023),
                 "async_credential_authority_change_does_not_stale_rollback");
  }
}

// A new application's ID is confirmed once every peer holds it, and a repeated
// request no sooner. A peer without a receipt ends the wait with a failure.
static void testApplicationIDReservationReceipts(TestSuite& suite, StreamingTestBrain& brain, Mothership& mothership, BrainView (&peers)[2])
{
  while (!brain.pendingRuntimePersistence.empty()) brain.finishRuntimePersistence(true);
  brain.holdRuntimePersistence = false;
  auto reserve = [&](uint16_t id, bool createIfMissing = true, const String& name = "ReceiptApp"_ctv) {
    ApplicationIDReserveRequest request = {};
    request.applicationName.assign(name);
    request.requestedApplicationID = id;
    request.createIfMissing = createIfMissing;
    String serialized, frame;
    BitseryEngine::serialize(serialized, request);
    mothership.wBuffer.clear();
    brain.mothershipHandler(&mothership, buildMothershipMessage(frame, MothershipTopic::reserveApplicationID, serialized));
  };
  auto acknowledge = [&](BrainView& peer) {
    String bytes = {}, digest = {};
    suite.require(brain.serializeCurrentMasterAuthorityTransition(bytes, digest), "application_id_receipt_serializes_authority");
    brain.noteMasterAuthorityTransitionSentToPeer(&peer, brain.masterAuthorityRuntimeState, digest);
    ProdigyMasterAuthorityStateTransitionAck receipt = {};
    receipt.generation = brain.masterAuthorityRuntimeState.generation;
    receipt.peerUUID = peer.uuid;
    receipt.peerBootNs = peer.boottimens;
    receipt.transitionDigest.assign(digest);
    brain.acknowledgeMasterAuthorityTransition(&peer, receipt);
  };
  auto answer = [&](ApplicationIDReserveResponse& response) {
    response = {};
    return extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::reserveApplicationID, response);
  };
  // How often the ID was sent, and whether each time a revision followed it.
  auto sent = [&](BrainView& peer) {
    uint32_t copies = 0;
    bool followed = true;
    forEachMessageInBuffer(peer.wBuffer, [&](Message *message) {
      if (BrainTopic(message->topic) == BrainTopic::replicateApplicationIDReservation)
      {
        uint8_t *args = message->args;
        uint16_t sentID = 0;
        Message::extractArg<ArgumentNature::fixed>(args, sentID);
        if (sentID != 36'301) return;
        ++copies;
        followed = false;
      }
      else if (BrainTopic(message->topic) == BrainTopic::replicateMasterAuthorityState) followed = true;
    });
    peer.wBuffer.clear();
    return followed ? copies : UINT32_MAX;
  };
  ApplicationIDReserveResponse response = {};
  constexpr uint16_t id = 36'301;
  for (uint32_t index = 0; index < 2; ++index) peers[index].wBuffer.clear();
  const int64_t started = Time::msSinceBoot();
  reserve(id);
  if (!suite.require(!answer(response) && brain.pendingApplicationIDReplies.size() == 1,
                     "application_id_reply_waits_for_peer_receipts")) return;
  suite.expect(sent(peers[0]) == 1 && sent(peers[1]) == 1, "application_id_goes_ahead_of_the_revision_that_confirms_it");
  acknowledge(peers[0]);
  suite.expect(!answer(response), "application_id_reply_waits_for_every_peer_receipt");

  if (!suite.require(brain.pendingApplicationIDReplies.size() == 1, "application_id_is_still_pending")) return;
  const int64_t deadline = brain.pendingApplicationIDReplies[0].deadlineMs;
  suite.expect(deadline >= started + 30'000 && deadline <= Time::msSinceBoot() + 30'000,
               "application_id_receipt_deadline_is_thirty_seconds");
  brain.pendingApplicationIDReplies[0].deadlineMs = 1;
  brain.flushCommittedAuthorityReplies();
  suite.expect(answer(response) && !response.success && !response.created && response.applicationID == 0 && !response.failure.empty() &&
                   brain.pendingApplicationIDReplies.empty(),
               "application_id_reply_fails_when_a_receipt_stays_out");
  reserve(id, false);
  if (!suite.require(!answer(response) && brain.pendingApplicationIDReplies.size() == 1,
                     "application_id_lookup_cannot_confirm_a_timed_out_reservation")) return;
  brain.pendingApplicationIDReplies[0].deadlineMs = 1;
  brain.flushCommittedAuthorityReplies();
  suite.expect(answer(response) && !response.success && response.applicationID == 0 && !response.failure.empty(),
               "application_id_lookup_reports_missing_receipts");
  reserve(id);
  suite.expect(!answer(response) && brain.pendingApplicationIDReplies.size() == 1,
               "repeated_application_id_request_waits_for_the_same_receipts");
  brain.noteMasterAuthorityRuntimeStateChanged();
  suite.expect(sent(peers[0]) == 0 && sent(peers[1]) == 1, "application_id_is_repeated_until_a_receipt_covers_it");
  acknowledge(peers[1]);
  suite.expect(answer(response) && response.success && !response.created && response.applicationID == id,
               "application_id_reply_follows_the_final_peer_receipt");

  // A later reservation of the same name waits for the current revision
  // even if a previous revision was acknowledged.
  brain.noteMasterAuthorityRuntimeStateChanged();
  acknowledge(peers[0]);
  reserve(id);
  suite.expect(!answer(response) && brain.pendingApplicationIDReplies.size() == 1,
               "application_id_retry_waits_for_current_revision");
  acknowledge(peers[1]);
  suite.expect(answer(response) && response.success && !response.created && response.applicationID == id,
               "application_id_retry_returns_after_current_receipts");

  reserve(id + 1, true, "CreatedApp"_ctv);
  suite.expect(!answer(response), "new_application_id_waits_for_receipts");
  acknowledge(peers[0]);
  suite.expect(!answer(response), "new_application_id_waits_for_last_receipt");
  acknowledge(peers[1]);
  suite.expect(answer(response) && response.success && response.created && response.applicationID == id + 1 &&
                   brain.pendingApplicationIDReplies.empty(),
               "new_application_id_is_confirmed_after_receipts");
}
