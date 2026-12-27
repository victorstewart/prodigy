// Included by prodigy_brain_replication_credentials_unit.cpp after its shared
// fixtures and prodigy_brain_async_request_tests.h.

// One application with a private TLS vault and two running containers.
class TlsVaultFixture {
public:

  static constexpr uint16_t applicationID = 60'021;

  ScopedRing ring;
  TestBrain brain;
  Mothership mothership;
  Machine machine;
  ContainerView copies[2];
  ApplicationDeployment deployment;

  explicit TlsVaultFixture(TestSuite& suite)
  {
    configureAsyncRequestBrain(suite, brain, mothership);
    brain.holdRuntimePersistence = false;
    machine.neuron.isFixedFile = true;
    machine.neuron.fslot = 10;
    machine.neuron.connected = true;
    deployment.plan = makeDeploymentPlan(applicationID, 1);
    deployment.plan.hasTlsIssuancePolicy = true;
    deployment.plan.tlsIssuancePolicy.applicationID = applicationID;
    deployment.plan.tlsIssuancePolicy.enablePerContainerLeafs = true;
    deployment.plan.tlsIssuancePolicy.identityNames.push_back("mesh"_ctv);
    for (uint32_t index = 0; index < 2; ++index)
    {
      copies[index].uuid = uint128_t(0x60210) + index;
      copies[index].machine = &machine;
      copies[index].deploymentID = deployment.plan.config.deploymentID();
      copies[index].applicationID = applicationID;
      copies[index].state = ContainerState::healthy;
      deployment.containers.insert(&copies[index]);
      brain.containers.insert_or_assign(copies[index].uuid, &copies[index]);
    }
    brain.deployments.insert_or_assign(deployment.plan.config.deploymentID(), &deployment);
  }

  void send(TlsVaultFactoryUpsertRequest request)
  {
    request.applicationID = applicationID;
    String serialized = {}, frame = {};
    BitseryEngine::serialize(serialized, request);
    mothership.wBuffer.clear();
    brain.mothershipHandler(&mothership, buildMothershipMessage(frame, MothershipTopic::upsertTlsVaultFactory, serialized));
  }

  bool answered(TlsVaultFactoryUpsertResponse& response)
  {
    response = {};
    return extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::upsertTlsVaultFactory, response);
  }

  TlsVaultFactoryUpsertResponse upsert(const TlsVaultFactoryUpsertRequest& request)
  {
    TlsVaultFactoryUpsertResponse response = {};
    send(request);
    if (answered(response) == false) response.failure.assign("no answer"_ctv);
    return response;
  }

  TlsIdentity mintedClient(void)
  {
    const ClientTlsMintResponse response = mint();
    TlsIdentity client = {};
    client.certPem = response.certPem;
    client.chainPem = response.chainPem;
    return client;
  }

  ClientTlsMintResponse mint(uint32_t validityDays = 0)
  {
    sendMint(validityDays);
    ClientTlsMintResponse response = {};
    if (minted(response) == false) response.failure.assign("no answer"_ctv);
    return response;
  }

  void sendMint(uint32_t validityDays)
  {
    ClientTlsMintRequest request = {};
    request.applicationID = applicationID;
    request.validityDays = validityDays;
    request.name.assign("client"_ctv);
    String serialized = {}, frame = {};
    BitseryEngine::serialize(serialized, request);
    mothership.wBuffer.clear();
    brain.mothershipHandler(&mothership, buildMothershipMessage(frame, MothershipTopic::mintClientTlsIdentity, serialized));
  }

  bool minted(ClientTlsMintResponse& response)
  {
    response = {};
    return extractAsyncRequestResponse(mothership.wBuffer, MothershipTopic::mintClientTlsIdentity, response);
  }

  const Vector<ProdigyClientTrust>& clientTrusts(void) const { return brain.masterAuthorityRuntimeState.clientTrusts; }

  // Lets a new generated authority announce itself, and then sign at `nowMs`.
  bool rotateTo(TestBrain::TlsAuthorityStep step, int64_t nowMs)
  {
    TlsVaultFactoryUpsertRequest rotation = {};
    rotation.mode = prodigyTlsVaultRotate;
    rotation.defaultLeafValidityDays = 0; // The vault's own.
    return upsert(rotation).success && acknowledge() == 2 && (step == TestBrain::TlsAuthorityStep::announced || (tick(nowMs) == step && acknowledge() == 2));
  }

  static TlsVaultFactoryUpsertRequest importing(const ApplicationTlsVaultFactory& material, CryptoScheme scheme)
  {
    TlsVaultFactoryUpsertRequest request = {};
    request.mode = 1;
    request.scheme = uint8_t(scheme);
    request.importRootCertPem = material.rootCertPem;
    request.importRootKeyPem = material.rootKeyPem;
    request.importIntermediateCertPem = material.intermediateCertPem;
    request.importIntermediateKeyPem = material.intermediateKeyPem;
    return request;
  }

  // One tick of the scheduler, and what it left.
  TestBrain::TlsAuthorityStep tick(int64_t nowMs)
  {
    (void)brain.advancePrivateTlsVaultLifecycles(nowMs);
    return TestBrain::tlsAuthorityStep(factory());
  }

  // Whatever containers hold, are being delivered or are launched with.
  std::vector<TlsIdentity> inUse(void)
  {
    std::vector<TlsIdentity> identities = {issued()};
    for (const ContainerView& copy : copies)
    {
      for (const TlsIdentity& identity : copy.credentialBundle.tlsIdentities) identities.push_back(identity);
      if (copy.hasPendingCredentialBundle)
        for (const TlsIdentity& identity : copy.pendingCredentialBundle.tlsIdentities) identities.push_back(identity);
    }
    return identities;
  }

  static bool allAcceptEachOther(const std::vector<TlsIdentity>& identities, int64_t atMs = 0)
  {
    for (const TlsIdentity& verifier : identities)
      for (const TlsIdentity& presented : identities)
        if (accepts(verifier, presented, atMs) == false) return false;
    return true;
  }

  // What a Brain without steps makes of the vault: it signs with the first key
  // and sends all certificates of both fields.
  bool readableWithoutSteps(void)
  {
    String chain = factory().intermediateCertPem;
    chain.append(factory().rootCertPem);
    return brain.validateApplicationTlsVaultFactoryMaterial(factory()) && issued().chainPem.equals(chain) && chain.size() < 8192;
  }

  // Containers acknowledge everything that was delivered.
  uint32_t acknowledge(void)
  {
    uint32_t delivered = 0;
    for (ContainerView& copy : copies)
      delivered += copy.hasPendingCredentialBundle && brain.noteContainerCredentialRefreshAck(copy.uuid) ? 1 : 0;
    machine.neuron.wBuffer.clear();
    return delivered;
  }

  void finishWrites(bool durable = true)
  {
    while (brain.pendingRuntimePersistence.empty() == false) brain.finishRuntimePersistence(durable);
  }

  uint64_t writtenGeneration(void)
  {
    ProdigyPersistentMasterAuthorityPackage package = {};
    brain.capturePersistentMasterAuthorityPackage(package);
    auto it = package.tlsVaultFactoriesByApp.find(applicationID);
    return it == package.tlsVaultFactoriesByApp.end() ? 0 : it->second.factoryGeneration;
  }

  ApplicationTlsVaultFactory& factory(void) { return brain.tlsVaultFactoriesByApp[applicationID]; }
  PrivateTlsVaultLifecycleState& lifecycle(void) { return brain.masterAuthorityRuntimeState.privateTlsVaultLifecycles[0]; }

  TlsIdentity issued(void)
  {
    CredentialBundle bundle = {};
    uint64_t generation = 0;
    return brain.buildTlsBundleForContainer(deployment.plan, copies[0], bundle, generation) ? bundle.tlsIdentities[0] : TlsIdentity {};
  }

  // Whether a peer that holds `verifier` accepts what `presented` sends. Only
  // the roots of the verifier's chain are trusted.
  static bool accepts(const TlsIdentity& verifier, const TlsIdentity& presented, int64_t atMs = 0)
  {
    auto certificates = [](const String& pem) {
      std::vector<X509 *> parsed;
      BIO *bio = BIO_new_mem_buf(pem.data(), int(pem.size()));
      while (X509 *certificate = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) parsed.push_back(certificate);
      BIO_free(bio);
      ERR_clear_error();
      return parsed;
    };
    const std::vector<X509 *> trusted = certificates(verifier.chainPem), sent = certificates(presented.chainPem);
    X509_STORE *store = X509_STORE_new();
    STACK_OF(X509) *untrusted = sk_X509_new_null();
    for (X509 *certificate : trusted)
      if (X509_self_signed(certificate, 1) == 1) X509_STORE_add_cert(store, certificate);
    for (X509 *certificate : sent) sk_X509_push(untrusted, certificate);
    X509 *leaf = VaultPem::x509FromPem(presented.certPem);
    X509_STORE_CTX *context = X509_STORE_CTX_new();
    bool accepted = false;
    if (leaf != nullptr && X509_STORE_CTX_init(context, store, leaf, untrusted) == 1)
    {
      if (atMs > 0) X509_STORE_CTX_set_time(context, 0, time_t(atMs / 1000));
      accepted = X509_verify_cert(context) == 1;
    }
    X509_STORE_CTX_free(context);
    X509_free(leaf);
    sk_X509_free(untrusted);
    X509_STORE_free(store);
    for (X509 *certificate : trusted) X509_free(certificate);
    for (X509 *certificate : sent) X509_free(certificate);
    ERR_clear_error();
    return accepted;
  }
};

// An intermediate with a key of another type under a generated root.
static bool replaceTlsVaultIntermediateKey(ApplicationTlsVaultFactory& factory, EVP_PKEY *key)
{
  X509 *root = VaultPem::x509FromPem(factory.rootCertPem), *intermediate = VaultPem::x509FromPem(factory.intermediateCertPem);
  EVP_PKEY *rootKey = VaultPem::privateKeyFromPem(factory.rootKeyPem);
  const bool ok = key != nullptr && X509_set_pubkey(intermediate, key) == 1 &&
                  X509_sign(intermediate, rootKey, EVP_PKEY_id(rootKey) == EVP_PKEY_ED25519 ? nullptr : EVP_sha256()) > 0 &&
                  VaultPem::x509ToPem(intermediate, factory.intermediateCertPem) && VaultPem::privateKeyToPem(key, factory.intermediateKeyPem);
  X509_free(root);
  X509_free(intermediate);
  EVP_PKEY_free(rootKey);
  return ok;
}

static void testTlsVaultSchemeFollowsTheKey(TestSuite& suite)
{
  String failure = {};
  for (const auto& [keyType, named] : {std::pair {CryptoScheme::ed25519, CryptoScheme::p256}, {CryptoScheme::p256, CryptoScheme::ed25519}, {CryptoScheme::p256, CryptoScheme::p256}})
  {
    auto check = [&](const char *text) { return std::string("tls_vault_") + (keyType == CryptoScheme::ed25519 ? "ed25519" : "p256") + "_key_named_" + (named == CryptoScheme::ed25519 ? "ed25519_" : "p256_") + text; };
    ApplicationTlsVaultFactory material = {};
    suite.require(generateApplicationTlsFactory(material, failure, keyType), check("fixture"));
    {
      TlsVaultFixture app(suite);
      const TlsVaultFactoryUpsertResponse response = app.upsert(TlsVaultFixture::importing(material, named));
      suite.expect(response.success && app.factory().scheme == uint8_t(keyType), check("is_stored_with_the_scheme_of_the_key"));
      const TlsIdentity identity = app.issued();
      suite.expect(identity.certPem.size() > 0 && TlsVaultFixture::accepts(identity, identity), check("issues_a_valid_leaf"));
      const ClientTlsMintResponse minted = app.mint();
      TlsIdentity client = {};
      client.certPem = minted.certPem;
      client.chainPem = minted.chainPem;
      suite.expect(minted.success && TlsVaultFixture::accepts(identity, client), check("mints_a_valid_client"));
    }
    {
      // Stored by a version that kept the operator's word.
      TlsVaultFixture app(suite);
      material.applicationID = TlsVaultFixture::applicationID;
      material.factoryGeneration = 3;
      material.scheme = uint8_t(named);
      app.brain.tlsVaultFactoriesByApp.insert_or_assign(material.applicationID, material);
      const TlsIdentity identity = app.issued();
      suite.expect(identity.generation == 3 && TlsVaultFixture::accepts(identity, identity), check("stored_earlier_issues_a_valid_leaf"));
      suite.expect(app.brain.retryStaleTlsIdentityDeltas() == 2, check("stored_earlier_reaches_running_containers"));
    }
  }

  ApplicationTlsVaultFactory material = {};
  EVP_PKEY *rsa = EVP_RSA_gen(2048), *ed448 = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED448");
  suite.require(generateApplicationTlsFactory(material, failure, CryptoScheme::p256) && replaceTlsVaultIntermediateKey(material, rsa), "tls_vault_rsa_fixture");
  {
    TlsVaultFixture app(suite);
    const TlsVaultFactoryUpsertResponse response = app.upsert(TlsVaultFixture::importing(material, CryptoScheme::p256));
    const TlsIdentity identity = app.issued();
    suite.expect(response.success && TlsVaultFixture::accepts(identity, identity), "tls_vault_rsa_key_issues_a_valid_leaf");
  }
  suite.require(replaceTlsVaultIntermediateKey(material, ed448), "tls_vault_ed448_fixture");
  {
    TlsVaultFixture app(suite);
    const TlsVaultFactoryUpsertResponse response = app.upsert(TlsVaultFixture::importing(material, CryptoScheme::ed25519));
    suite.expect(response.success == false && app.brain.tlsVaultFactoriesByApp.empty() &&
                     response.failure.equals("the intermediate key (ED448) cannot sign certificates; use an Ed25519, ECDSA or RSA key"_ctv),
                 "tls_vault_with_an_unusable_key_is_refused_with_its_type");

    material.applicationID = TlsVaultFixture::applicationID;
    material.factoryGeneration = 3;
    app.brain.tlsVaultFactoriesByApp.insert_or_assign(material.applicationID, material);
    suite.require(app.brain.upsertPrivateTlsVaultLifecycleState(material, 1000, &failure), "tls_vault_unusable_stored_fixture");
    app.lifecycle().nextRenewAtMs = app.lifecycle().leafNextRenewAtMs = 1;
    suite.expect(app.brain.advancePrivateTlsVaultLifecycles(Time::now<TimeResolution::ms>()) == 0 && app.factory().factoryGeneration == 3 &&
                     app.lifecycle().failureCount == 1 && app.lifecycle().lastFailure.size() > 0,
                 "tls_vault_with_an_unusable_key_reports_a_failed_renewal");
    suite.expect(TestBrain::privateTlsIdentitiesIssuable(app.deployment.plan.tlsIssuancePolicy, material, failure) == false && failure.size() > 0,
                 "tls_vault_with_an_unusable_key_refuses_a_launch");
  }
  EVP_PKEY_free(rsa);
  EVP_PKEY_free(ed448);

  suite.require(generateApplicationTlsFactory(material, failure, CryptoScheme::p256), "tls_vault_name_fixture");
  DeploymentTlsIssuancePolicy policy = {};
  policy.enablePerContainerLeafs = true;
  policy.identityNames.push_back("mesh"_ctv);
  suite.expect(TestBrain::privateTlsIdentitiesIssuable(policy, material, failure) && failure.empty(), "tls_identity_that_can_be_issued_is_admitted");
  policy.identityNames.push_back("a-name-that-is-longer-than-the-sixty-four-characters-of-a-common-name"_ctv);
  suite.expect(TestBrain::privateTlsIdentitiesIssuable(policy, material, failure) == false &&
                   failure.equals("identity a-name-that-is-longer-than-the-sixty-four-characters-of-a-common-name cannot be issued: a certificate name has at most 64 characters"_ctv),
               "tls_identity_with_a_long_name_refuses_a_launch");
  policy.identityNames.pop_back();
  policy.dnsSans.push_back(String {});
  suite.expect(TestBrain::privateTlsIdentitiesIssuable(policy, material, failure) == false &&
                   failure.equals("identity mesh cannot be issued: a subject alternative name is invalid"_ctv),
               "tls_identity_with_an_empty_alternative_name_refuses_a_launch");
}

static void testTlsVaultIsUsedOnceStored(TestSuite& suite)
{
  String failure = {};
  ApplicationTlsVaultFactory first = {}, second = {};
  suite.require(generateApplicationTlsFactory(first, failure, CryptoScheme::p256) && generateApplicationTlsFactory(second, failure, CryptoScheme::p256), "tls_vault_store_fixture");
  enum class Outcome { stored, refused, storedByLaterWrite, masterChanged };
  for (const Outcome outcome : {Outcome::stored, Outcome::refused, Outcome::storedByLaterWrite, Outcome::masterChanged})
  {
    const char *names[] = {"stored", "refused", "stored_by_a_later_write", "master_changed"};
    auto check = [&](const char *text) { return std::string("tls_vault_") + names[int(outcome)] + "_" + text; };
    TlsVaultFixture app(suite);
    suite.require(app.upsert(TlsVaultFixture::importing(first, CryptoScheme::p256)).success && app.acknowledge() == 2, check("first_upsert"));
    const TlsIdentity before = app.copies[0].credentialBundle.tlsIdentities[0];
    const PrivateTlsVaultLifecycleState scheduled = app.lifecycle();

    app.brain.holdRuntimePersistence = true;
    TlsVaultFactoryUpsertResponse response = {};
    app.send(TlsVaultFixture::importing(second, CryptoScheme::p256));
    suite.expect(app.answered(response) == false && app.writtenGeneration() == 2, check("is_written_before_the_answer"));
    const TlsIdentity launched = app.issued();
    suite.expect(launched.generation == 1 && TlsVaultFixture::accepts(before, launched), check("is_not_issued_from_until_it_is_written"));
    suite.expect(app.brain.retryStaleTlsIdentityDeltas() == 0 && app.brain.advancePrivateTlsVaultLifecycles(Time::now<TimeResolution::ms>()) == 0 &&
                     app.machine.neuron.wBuffer.empty() && app.lifecycle().factoryGeneration == 1,
                 check("is_not_pushed_until_it_is_written"));
    app.send(TlsVaultFixture::importing(first, CryptoScheme::p256));
    suite.expect(app.answered(response) && response.success == false && response.failure.equals("tls vault durability pending; retry"_ctv), check("holds_off_another_upsert"));
    app.mothership.wBuffer.clear();

    if (outcome == Outcome::masterChanged) app.brain.masterAuthorityEpoch += 1;
    if (outcome == Outcome::storedByLaterWrite)
    {
      app.brain.noteMasterAuthorityRuntimeStateChanged();
      app.brain.finishRuntimePersistence(false);
      suite.expect(app.factory().factoryGeneration == 1 && app.answered(response) == false, check("waits_for_the_later_write"));
    }
    app.finishWrites(outcome != Outcome::refused);

    const bool installed = outcome == Outcome::stored || outcome == Outcome::storedByLaterWrite;
    if (outcome != Outcome::masterChanged)
    {
      suite.expect(app.answered(response) && response.success == installed && (installed || response.failure.equals("failed to persist tls vault factory"_ctv)), check("answers"));
    }
    suite.expect(app.factory().factoryGeneration == (installed ? 2 : 1) && TestBrain::newestTlsAuthority(app.factory()).rootCertPem.equals(installed ? second.rootCertPem : first.rootCertPem) &&
                     app.writtenGeneration() == (installed ? 2 : 1),
                 check("leaves_the_right_vault"));
    suite.expect(app.lifecycle().factoryGeneration == (installed ? 2 : 1) && (installed || app.lifecycle().nextRenewAtMs == scheduled.nextRenewAtMs), check("leaves_the_right_schedule"));
    suite.expect(app.copies[0].hasPendingCredentialBundle == installed && app.machine.neuron.wBuffer.empty() != installed, check("pushes_only_a_stored_vault"));
  }

  // The very first vault leaves nothing behind.
  {
    TlsVaultFixture app(suite);
    app.brain.holdRuntimePersistence = true;
    app.send(TlsVaultFixture::importing(first, CryptoScheme::p256));
    app.finishWrites(false);
    suite.expect(app.brain.tlsVaultFactoriesByApp.empty() && app.brain.masterAuthorityRuntimeState.privateTlsVaultLifecycles.empty() && app.writtenGeneration() == 0,
                 "tls_vault_first_refused_leaves_nothing");
  }
  // A Brain that stopped after it stored a vault and before its schedule.
  {
    TlsVaultFixture app(suite);
    suite.require(app.upsert(TlsVaultFixture::importing(first, CryptoScheme::p256)).success, "tls_vault_schedule_fixture");
    app.factory().factoryGeneration = 2;
    app.factory().updatedAtMs += 1000;
    (void)app.brain.advancePrivateTlsVaultLifecycles(Time::now<TimeResolution::ms>());
    suite.expect(app.lifecycle().factoryGeneration == 2 && app.lifecycle().leafNotBeforeMs == app.factory().updatedAtMs, "tls_vault_schedule_is_restored");
    app.brain.masterAuthorityRuntimeState.privateTlsVaultLifecycles.clear();
    (void)app.brain.advancePrivateTlsVaultLifecycles(Time::now<TimeResolution::ms>());
    suite.expect(app.brain.masterAuthorityRuntimeState.privateTlsVaultLifecycles.size() == 1 && app.lifecycle().factoryGeneration == 2, "tls_vault_missing_schedule_is_restored");
  }
}

// A follower never learns the schedule of a vault that it does not hold.
static void testTlsVaultReachesFollowersFirst(TestSuite& suite)
{
  ScopedSocketPair sockets;
  if (!sockets.create(suite, "tls_vault_follower_socket")) return;
  TestNeuron self;
  self.uuid = 0x7741;
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &self;
  {
    TlsVaultFixture app(suite);
    app.brain.nBrains = 3;
    BrainView peer;
    peer.uuid = 0x7742;
    peer.boottimens = 7742;
    peer.connected = true;
    peer.registrationFresh = true;
    peer.isFixedFile = true;
    peer.isMasterBrain = false;
    peer.fslot = sockets.adoptLeftIntoFixedFileSlot();
    peer.existingMasterUUID = self.uuid;
    peer.lateLaunchHealthGraceCapabilityAcknowledged = true;
    app.brain.brains.insert(&peer);

    TlsVaultFactoryUpsertRequest request = {};
    suite.expect(app.upsert(request).success, "tls_vault_follower_upsert");
    uint64_t vault = 0, schedule = 0;
    bool ordered = true;
    forEachMessageInBuffer(peer.wBuffer, [&](Message *message) {
      uint8_t *args = message->args;
      String view = {};
      if (BrainTopic(message->topic) == BrainTopic::replicateTlsVaultFactory)
      {
        Message::extractToStringView(args, view);
        ApplicationTlsVaultFactory sent = {};
        if (BitseryEngine::deserializeSafe(view, sent)) vault = sent.factoryGeneration;
      }
      else if (BrainTopic(message->topic) == BrainTopic::replicateMasterAuthorityState)
      {
        Message::extractToStringView(args, view);
        ProdigyMasterAuthorityStateTransition sent = {};
        if (BitseryEngine::deserializeSafe(view, sent) == false) return;
        for (const PrivateTlsVaultLifecycleState& lifecycle : sent.runtimeState.privateTlsVaultLifecycles) schedule = lifecycle.factoryGeneration;
        ordered = ordered && schedule <= vault;
      }
    });
    suite.expect(vault == 1 && schedule == 1 && ordered, "tls_vault_reaches_followers_ahead_of_its_schedule");
    app.brain.brains.erase(&peer);
  }
  thisNeuron = previousNeuron;
}

// A Brain that connects can acknowledge the authority state, and be chosen as
// the next master by it, before it has asked for a snapshot. Its receipt has to
// mean that it holds the vaults and the API credential sets too.
static void testAuthorityReceiptCoversTlsVaults(TestSuite& suite)
{
  ScopedSocketPair sockets;
  if (!sockets.create(suite, "tls_vault_receipt_socket")) return;
  TestNeuron self;
  self.uuid = 0x7751;
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &self;
  {
    TlsVaultFixture app(suite);
    app.brain.nBrains = 3;
    suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.factory().factoryGeneration == 1, "tls_vault_receipt_fixture");
    BrainView peer;
    peer.uuid = 0x7752;
    peer.boottimens = 7752;
    peer.connected = true;
    peer.registrationFresh = true;
    peer.isFixedFile = true;
    peer.isMasterBrain = false;
    peer.fslot = sockets.adoptLeftIntoFixedFileSlot();
    peer.existingMasterUUID = self.uuid;
    peer.lateLaunchHealthGraceCapabilityAcknowledged = true;
    app.brain.brains.insert(&peer);

    // The vault generation sent ahead of the last authority state, or 0.
    auto replicate = [&] {
      uint64_t vault = 0, ahead = 0;
      bool state = false;
      peer.wBuffer.clear();
      app.brain.queueMasterAuthorityRuntimeStateReplication();
      forEachMessageInBuffer(peer.wBuffer, [&](Message *message) {
        if (BrainTopic(message->topic) == BrainTopic::replicateMasterAuthorityState)
        {
          state = true;
          ahead = vault;
        }
        if (BrainTopic(message->topic) != BrainTopic::replicateTlsVaultFactory) return;
        uint8_t *args = message->args;
        String view = {};
        Message::extractToStringView(args, view);
        ApplicationTlsVaultFactory sent = {};
        if (BitseryEngine::deserializeSafe(view, sent)) vault = sent.factoryGeneration;
      });
      suite.expect(state, "tls_vault_receipt_state_is_sent");
      return ahead;
    };
    auto receipt = [&] {
      String serialized = {};
      ProdigyMasterAuthorityStateTransitionAck ack = {};
      serializeMasterAuthorityTransition(serialized, app.brain.masterAuthorityRuntimeState, app.brain.brainConfig);
      suite.require(prodigyComputeSHA256Hex(serialized, ack.transitionDigest), "tls_vault_receipt_digest");
      ack.generation = app.brain.masterAuthorityRuntimeState.generation;
      ack.peerUUID = peer.uuid;
      ack.peerBootNs = peer.boottimens;
      app.brain.acknowledgeMasterAuthorityTransition(&peer, ack);
    };
    suite.expect(replicate() == 1, "tls_vault_goes_ahead_of_the_first_authority_state");
    suite.expect(replicate() == 1, "tls_vault_is_repeated_until_it_is_covered");
    receipt();
    suite.expect(replicate() == 0, "tls_vault_is_not_repeated_once_it_is_covered");
    // One that changes under a revision that was acknowledged before.
    app.factory().factoryGeneration = 2;
    suite.expect(replicate() == 2, "tls_vault_that_changed_is_sent");
    receipt();
    suite.expect(replicate() == 2, "tls_vault_is_not_covered_by_a_receipt_for_an_older_revision");
    app.brain.noteMasterAuthorityRuntimeStateChanged();
    receipt();
    suite.expect(replicate() == 0, "tls_vault_is_covered_by_the_next_revision");

    ApplicationApiCredentialSet credentials = {};
    credentials.applicationID = TlsVaultFixture::applicationID;
    credentials.setGeneration = 1;
    app.brain.apiCredentialSetsByApp.insert_or_assign(credentials.applicationID, credentials);
    app.brain.noteMasterAuthorityRuntimeStateChanged();
    auto sets = [&] {
      (void)replicate();
      uint32_t sent = 0;
      forEachMessageInBuffer(peer.wBuffer, [&](Message *message) { sent += BrainTopic(message->topic) == BrainTopic::replicateApiCredentialSet; });
      return sent;
    };
    (void)sets();
    suite.expect(sets() == 1, "api_credential_set_is_repeated_until_it_is_covered");
    receipt();
    suite.expect(sets() == 0, "api_credential_set_is_not_repeated_once_it_is_covered");
    app.brain.brains.erase(&peer);
  }
  thisNeuron = previousNeuron;
}

// Like an operator's change, a renewal is used only once it is stored.
static void testTlsVaultRenewalWaitsForStorage(TestSuite& suite)
{
  for (const bool authority : {false, true})
  {
    for (const bool durable : {true, false})
    {
      auto check = [&](const char *text) { return std::string(authority ? "tls_authority_renewal_" : "tls_leaf_renewal_") + (durable ? "stored_" : "refused_") + text; };
      TlsVaultFixture app(suite);
      suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2, check("fixture"));
      const String root = app.factory().rootCertPem;
      const int64_t nowMs = authority ? app.lifecycle().rootNotBeforeMs + (app.lifecycle().rootNotAfterMs - app.lifecycle().rootNotBeforeMs) * 3 / 4 : app.lifecycle().leafNextRenewAtMs;
      app.brain.holdRuntimePersistence = true;
      suite.expect(app.brain.advancePrivateTlsVaultLifecycles(nowMs) == 1 && app.writtenGeneration() == 2, check("is_written"));
      suite.expect(app.issued().generation == 1 && app.factory().rootCertPem.equals(root) && app.machine.neuron.wBuffer.empty() &&
                       app.brain.retryStaleTlsIdentityDeltas() == 0 && app.brain.advancePrivateTlsVaultLifecycles(nowMs + 1) == 0,
                   check("is_not_pushed_before"));
      app.finishWrites(durable);
      if (durable)
      {
        suite.expect(app.issued().generation == 2 && app.lifecycle().factoryGeneration == 2 && app.lifecycle().lastSuccessMs == nowMs && app.acknowledge() == 2 &&
                         app.copies[0].credentialBundle.tlsIdentities[0].generation == 2,
                     check("is_pushed_after"));
        continue;
      }
      suite.expect(app.issued().generation == 1 && app.factory().rootCertPem.equals(root) && app.writtenGeneration() == 1 && app.machine.neuron.wBuffer.empty(), check("changes_nothing"));
      suite.expect(app.lifecycle().factoryGeneration == 1 && app.lifecycle().failureCount == 1 && app.lifecycle().lastFailure.equals("failed to persist tls vault factory"_ctv), check("is_a_failed_attempt"));
      app.brain.holdRuntimePersistence = false;
      suite.expect(app.brain.advancePrivateTlsVaultLifecycles(nowMs + 1) == 0 && app.brain.advancePrivateTlsVaultLifecycles(nowMs + int64_t(24) * 60 * 60 * 1000) == 1 &&
                       app.issued().generation == 2 && app.lifecycle().failureCount == 0,
                   check("is_tried_again_later"));
    }
  }
}

// Leaves that were issued while the clock was ahead are not valid once it is
// set back. They are renewed then, and not when the clock has caught up.
static void testTlsVaultRenewsLeavesIssuedAhead(TestSuite& suite)
{
  constexpr int64_t aheadMs = int64_t(30) * 24 * 60 * 60 * 1000;
  for (const bool vault : {true, false})
  {
    auto check = [&](const char *text) { return std::string(vault ? "tls_vault_issued_ahead_" : "tls_container_issued_ahead_") + text; };
    TlsVaultFixture app(suite);
    suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2, check("fixture"));
    const int64_t nowMs = Time::now<TimeResolution::ms>();
    suite.expect(app.brain.advancePrivateTlsVaultLifecycles(nowMs - 1000) == 0, check("small_step_changes_nothing"));
    if (vault) suite.require(app.brain.upsertPrivateTlsVaultLifecycleState(app.factory(), nowMs + aheadMs), check("schedule"));
    app.copies[1].credentialBundle.tlsIdentities[0].notBeforeMs = nowMs + aheadMs;
    suite.expect(app.brain.advancePrivateTlsVaultLifecycles(nowMs) == 1 && app.factory().factoryGeneration == 2 && app.lifecycle().leafNotBeforeMs == nowMs, check("is_renewed"));
    suite.expect(app.brain.advancePrivateTlsVaultLifecycles(nowMs + 1) == 0, check("is_renewed_once_before_it_is_acknowledged"));
    suite.expect(app.acknowledge() == 2 && app.copies[1].credentialBundle.tlsIdentities[0].notBeforeMs <= Time::now<TimeResolution::ms>(), check("reaches_containers"));
    suite.expect(app.brain.advancePrivateTlsVaultLifecycles(nowMs + 2) == 0 && app.factory().factoryGeneration == 2, check("is_renewed_once"));
  }
}

// Signs the root and the intermediate of a vault again, with another start.
static bool moveTlsAuthorityStart(ApplicationTlsVaultFactory& factory, int64_t startMs)
{
  X509 *root = VaultPem::x509FromPem(factory.rootCertPem), *intermediate = VaultPem::x509FromPem(factory.intermediateCertPem);
  EVP_PKEY *rootKey = VaultPem::privateKeyFromPem(factory.rootKeyPem);
  const EVP_MD *digest = EVP_PKEY_id(rootKey) == EVP_PKEY_ED25519 ? nullptr : EVP_sha256();
  bool moved = true;
  for (X509 *certificate : {root, intermediate})
    moved = moved && ASN1_TIME_set(X509_getm_notBefore(certificate), time_t(startMs / 1000)) != nullptr && X509_sign(certificate, rootKey, digest) > 0;
  moved = moved && VaultPem::x509ToPem(root, factory.rootCertPem) && VaultPem::x509ToPem(intermediate, factory.intermediateCertPem);
  X509_free(root);
  X509_free(intermediate);
  EVP_PKEY_free(rootKey);
  return moved;
}

// A peer whose clock is behind accepts new certificates too, but none starts
// before the authority that signed it. What is reported is what they say.
static void testTlsVaultLeavesStartEarly(TestSuite& suite)
{
  constexpr int64_t minuteMs = 60 * 1000, dayMs = 24 * 60 * minuteMs;
  auto periodOf = [](const String& pem) {
    std::pair<int64_t, int64_t> period = {};
    X509 *certificate = VaultPem::x509FromPem(pem);
    if (certificate != nullptr) (void)(TestBrain::x509TimeToEpochMs(X509_get0_notBefore(certificate), period.first) && TestBrain::x509TimeToEpochMs(X509_get0_notAfter(certificate), period.second));
    X509_free(certificate);
    return period;
  };
  ApplicationTlsVaultFactory material = {};
  String failure = {};
  for (const int64_t authorityAgeMs : {dayMs, 2 * minuteMs, -dayMs})
  {
    auto check = [&](const char *text) { return std::string("tls_leaf_under_") + (authorityAgeMs == dayMs ? "an_older" : authorityAgeMs > 0 ? "a_new" : "a_future") + "_authority_" + text; };
    TlsVaultFixture app(suite);
    const int64_t nowMs = Time::now<TimeResolution::ms>(), authorityMs = (nowMs - authorityAgeMs) / 1000 * 1000;
    suite.require(generateApplicationTlsFactory(material, failure) && moveTlsAuthorityStart(material, authorityMs) &&
                      app.upsert(TlsVaultFixture::importing(material, CryptoScheme::ed25519)).success && app.acknowledge() == 2, check("fixture"));
    const TlsIdentity leaf = app.issued();
    const ClientTlsMintResponse client = app.mint();
    const int64_t laterMs = Time::now<TimeResolution::ms>();
    auto starts = [&](int64_t notBeforeMs) {
      return authorityAgeMs == dayMs ? notBeforeMs >= nowMs - 5 * minuteMs - 1000 && notBeforeMs <= laterMs - 5 * minuteMs : notBeforeMs == authorityMs;
    };
    suite.expect(periodOf(leaf.certPem) == std::pair(leaf.notBeforeMs, leaf.notAfterMs) && periodOf(client.certPem) == std::pair(client.notBeforeMs, client.notAfterMs),
                 check("is_reported_as_it_is"));
    suite.expect(starts(leaf.notBeforeMs) && starts(client.notBeforeMs), check("starts_when_it_should"));
    suite.expect(leaf.notAfterMs >= nowMs - 1000 + 15 * dayMs && leaf.notAfterMs <= laterMs + 15 * dayMs, check("lasts_as_long_as_before"));
    if (authorityAgeMs == dayMs) suite.expect(TlsVaultFixture::accepts(leaf, leaf, nowMs - 4 * minuteMs), check("is_accepted_by_a_peer_that_is_behind"));
    // Renewed leaves would start no earlier.
    suite.expect(app.brain.advancePrivateTlsVaultLifecycles(laterMs) == 0 && app.factory().factoryGeneration == 1, check("is_not_renewed"));
  }
}

// The managed authority was made while the clock was ahead. No leaf that it
// signs is valid, so another takes over, and without the steps of a rotation.
static void testTlsVaultReplacesAuthorityMadeAhead(TestSuite& suite)
{
  TlsVaultFixture app(suite);
  suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2, "tls_authority_ahead_fixture");
  const int64_t nowMs = Time::now<TimeResolution::ms>(), aheadMs = nowMs + int64_t(30) * 24 * 60 * 60 * 1000;
  ApplicationTlsVaultFactory& factory = app.factory();
  suite.require(moveTlsAuthorityStart(factory, aheadMs) && app.brain.upsertPrivateTlsVaultLifecycleState(factory, aheadMs), "tls_authority_ahead_is_made");
  const TlsIdentity before = app.issued();
  suite.require(TlsVaultFixture::accepts(before, before) == false, "tls_authority_ahead_signs_nothing_valid");
  suite.expect(app.tick(nowMs) == TestBrain::TlsAuthorityStep::none && app.factory().factoryGeneration == 2 && app.acknowledge() == 2, "tls_authority_ahead_is_replaced_at_once");
  suite.expect(TlsVaultFixture::allAcceptEachOther(app.inUse()), "tls_authority_ahead_leaves_are_valid");
  (void)app.tick(nowMs + 1);
  suite.expect(app.factory().factoryGeneration == 2, "tls_authority_ahead_is_replaced_once");
}

// Only what replaces the authority on purpose does.
static void testTlsVaultGenerateKeepsTheAuthority(TestSuite& suite)
{
  TlsVaultFixture app(suite);
  auto upsert = [&](uint8_t mode, CryptoScheme scheme, uint32_t validityDays) {
    TlsVaultFactoryUpsertRequest request = {};
    request.mode = mode;
    request.scheme = uint8_t(scheme);
    request.defaultLeafValidityDays = validityDays;
    return app.upsert(request);
  };
  suite.expect(upsert(prodigyTlsVaultRotate, CryptoScheme::ed25519, 15).failure.equals("the application has no tls vault to rotate"_ctv) &&
                   app.brain.tlsVaultFactoriesByApp.empty(),
               "tls_vault_rotation_needs_a_vault");
  TlsVaultFactoryUpsertResponse response = upsert(prodigyTlsVaultGenerate, CryptoScheme::ed25519, 15);
  suite.require(response.success && response.created && response.generatedRootCertPem.size() > 0 && app.acknowledge() == 2, "tls_vault_generate_fixture");
  const ApplicationTlsVaultFactory first = app.factory();

  response = upsert(prodigyTlsVaultGenerate, CryptoScheme::ed25519, 7);
  suite.expect(response.success && response.created == false && response.effectiveLeafValidityDays == 7 && response.generatedRootCertPem.empty() && response.generatedRootKeyPem.empty(),
               "tls_vault_generate_changes_settings");
  suite.expect(app.factory().factoryGeneration == 2 && app.factory().rootCertPem.equals(first.rootCertPem) && app.factory().rootKeyPem.equals(first.rootKeyPem) &&
                   app.factory().intermediateCertPem.equals(first.intermediateCertPem) && app.factory().intermediateKeyPem.equals(first.intermediateKeyPem),
               "tls_vault_generate_keeps_the_authority");
  const TlsIdentity before = app.copies[0].credentialBundle.tlsIdentities[0];
  suite.expect(app.acknowledge() == 2 && app.copies[0].credentialBundle.tlsIdentities[0].generation == 2 &&
                   TlsVaultFixture::accepts(before, app.copies[0].credentialBundle.tlsIdentities[0]) &&
                   app.lifecycle().leafNotAfterMs - app.lifecycle().leafNotBeforeMs == int64_t(7) * 24 * 60 * 60 * 1000,
               "tls_vault_generate_renews_leaves_with_the_new_settings");
  suite.expect(upsert(prodigyTlsVaultGenerate, CryptoScheme::ed25519, 0).effectiveLeafValidityDays == 7, "tls_vault_generate_keeps_settings_left_out");

  response = upsert(prodigyTlsVaultGenerate, CryptoScheme::p256, 7);
  suite.expect(response.success == false && textContains(response.failure, "use mode rotate to replace it") && app.factory().rootCertPem.equals(first.rootCertPem) &&
                   app.factory().factoryGeneration == 3,
               "tls_vault_generate_does_not_change_the_scheme");
  response = upsert(prodigyTlsVaultImportAtOnce + 1, CryptoScheme::ed25519, 7);
  suite.expect(response.success == false && response.failure.equals("mode invalid"_ctv), "tls_vault_unknown_mode_is_refused");

  response = upsert(prodigyTlsVaultRotate, CryptoScheme::p256, 0);
  suite.expect(response.success && response.mode == prodigyTlsVaultGenerate && response.generatedRootCertPem.size() > 0 && response.generatedRootCertPem.equals(first.rootCertPem) == false,
               "tls_vault_rotation_generates_an_authority");

  ApplicationTlsVaultFactory material = {};
  String failure = {};
  suite.require(generateApplicationTlsFactory(material, failure), "tls_vault_import_fixture");
  {
    TlsVaultFixture imported(suite);
    suite.require(imported.upsert(TlsVaultFixture::importing(material, CryptoScheme::ed25519)).success, "tls_vault_import_fixture_upsert");
    const auto keepsImported = [&] {
      return imported.factory().keySourceMode == prodigyTlsVaultImport && imported.factory().rootCertPem.equals(material.rootCertPem) &&
             imported.factory().rootKeyPem.equals(material.rootKeyPem) && imported.factory().intermediateCertPem.equals(material.intermediateCertPem) &&
             imported.factory().intermediateKeyPem.equals(material.intermediateKeyPem);
    };
    TlsVaultFactoryUpsertRequest settings = {};
    settings.scheme = uint8_t(CryptoScheme::ed25519);
    settings.defaultLeafValidityDays = 7;
    response = imported.upsert(settings);
    suite.expect(response.success == false && textContains(response.failure, "use mode import") && textContains(response.failure, "or mode rotate") &&
                     keepsImported() && imported.factory().factoryGeneration == 1 && imported.factory().defaultLeafValidityDays == 15,
                 "tls_vault_import_is_not_replaced_by_generate");
    settings.mode = prodigyTlsVaultImport;
    response = imported.upsert(settings);
    suite.expect(response.success && response.effectiveLeafValidityDays == 7 && response.mode == prodigyTlsVaultImport && keepsImported() && imported.factory().factoryGeneration == 2,
                 "tls_vault_import_changes_settings_without_its_keys");
    settings.importRootCertPem = material.rootCertPem;
    suite.expect(imported.upsert(settings).failure.equals("import mode requires root/intermediate cert+key"_ctv) && imported.factory().factoryGeneration == 2,
                 "tls_vault_import_of_a_part_is_refused");
    TlsVaultFactoryUpsertRequest rotation = {};
    rotation.mode = prodigyTlsVaultRotate;
    response = imported.upsert(rotation);
    suite.expect(response.success && response.mode == prodigyTlsVaultGenerate && response.generatedRootCertPem.size() > 0 && imported.factory().keySourceMode == prodigyTlsVaultGenerate,
                 "tls_vault_import_is_replaced_by_rotation");
  }
  {
    TlsVaultFixture other(suite);
    TlsVaultFactoryUpsertRequest settings = {};
    settings.mode = prodigyTlsVaultImport;
    suite.expect(other.upsert(settings).success == false && other.brain.tlsVaultFactoriesByApp.empty() && other.upsert(TlsVaultFactoryUpsertRequest {}).success &&
                     other.upsert(settings).success == false && other.factory().keySourceMode == prodigyTlsVaultGenerate && other.factory().factoryGeneration == 1,
                 "tls_vault_import_without_an_authority_needs_an_imported_one");
  }
}

// An authority takes over while containers renew one after the other, and all
// that is in use at any time accepts all the rest.
static void testTlsAuthoritiesOverlap(TestSuite& suite)
{
  using Step = TestBrain::TlsAuthorityStep;
  enum class Change { rotated, rotatedToAnotherKeyType, imported, renewed };
  for (const Change change : {Change::rotated, Change::rotatedToAnotherKeyType, Change::imported, Change::renewed})
  {
    const char *names[] = {"rotated", "rotated_to_another_key_type", "imported", "renewed"};
    auto check = [&](const char *text) { return std::string("tls_authority_") + names[int(change)] + "_" + text; };
    TlsVaultFixture app(suite);
    app.deployment.plan.tlsIssuancePolicy.leafValidityDays = 60;
    TlsVaultFactoryUpsertRequest request = {};
    suite.require(app.upsert(request).success && app.acknowledge() == 2, check("fixture"));
    const ApplicationTlsVaultFactory first = app.factory();
    const TlsIdentity client = app.mintedClient();
    int64_t nowMs = Time::now<TimeResolution::ms>();

    ApplicationTlsVaultFactory material = {};
    String failure = {};
    TlsVaultFactoryUpsertResponse response = {};
    if (change == Change::renewed)
    {
      app.lifecycle().nextRenewAtMs = 1;
      app.lifecycle().rootNotAfterMs = app.lifecycle().rootNotBeforeMs = 0;
      app.lifecycle().intermediateNotBeforeMs = nowMs - int64_t(400) * 24 * 60 * 60 * 1000;
      app.lifecycle().intermediateNotAfterMs = nowMs + int64_t(24) * 60 * 60 * 1000;
      suite.expect(app.tick(nowMs) == Step::announced, check("is_announced_first"));
    }
    else
    {
      if (change == Change::imported)
      {
        suite.require(generateApplicationTlsFactory(material, failure), check("material"));
        request = TlsVaultFixture::importing(material, CryptoScheme::ed25519);
      }
      else
      {
        request.mode = prodigyTlsVaultRotate;
        request.scheme = uint8_t(change == Change::rotated ? CryptoScheme::p256 : CryptoScheme::ed25519);
      }
      response = app.upsert(request);
      suite.expect(response.success && TestBrain::tlsAuthorityStep(app.factory()) == Step::announced, check("is_announced_first"));
    }
    const ApplicationTlsVaultFactory next = TestBrain::newestTlsAuthority(app.factory());
    suite.expect(next.rootCertPem.equals(first.rootCertPem) == false && next.intermediateCertPem.equals(first.intermediateCertPem) == false &&
                     app.brain.validateApplicationTlsVaultFactoryMaterial(next) && app.lifecycle().nextRenewAtMs > nowMs &&
                     (change != Change::imported || (next.rootCertPem.equals(material.rootCertPem) && next.intermediateCertPem.equals(material.intermediateCertPem))) &&
                     (change == Change::imported || change == Change::renewed || next.rootCertPem.equals(response.generatedRootCertPem)),
                 check("announces_the_whole_new_authority"));
    suite.expect(app.factory().factoryGeneration == 2 && app.readableWithoutSteps(), check("announcement_is_readable_without_steps"));

    std::vector<TlsIdentity> peers = app.inUse();
    peers.push_back(client);
    peers.push_back(app.mintedClient());
    suite.expect(peers.size() == 7 && TlsVaultFixture::allAcceptEachOther(peers), check("announcement_under_way_breaks_nothing"));
    (void)app.brain.noteContainerCredentialRefreshAck(app.copies[0].uuid);
    suite.expect(app.tick(nowMs) == Step::announced && app.factory().factoryGeneration == 2, check("announcement_waits_for_the_last_container"));
    (void)app.brain.noteContainerCredentialRefreshAck(app.copies[1].uuid);
    const TlsIdentity mintedMeanwhile = app.mintedClient();

    suite.expect(app.tick(nowMs) == Step::crossed && app.factory().factoryGeneration == 3 && app.readableWithoutSteps(), check("signs_once_all_trust_it"));
    peers = app.inUse();
    peers.push_back(client);
    peers.push_back(mintedMeanwhile);
    peers.push_back(app.mintedClient());
    suite.expect(TlsVaultFixture::accepts(client, app.issued()) && TlsVaultFixture::allAcceptEachOther(peers), check("switch_under_way_breaks_nothing"));
    TlsIdentity newOnly = {};
    newOnly.chainPem = next.rootCertPem;
    suite.expect(TlsVaultFixture::accepts(newOnly, app.issued()) && TlsVaultFixture::accepts(newOnly, app.copies[0].credentialBundle.tlsIdentities[0]) == false, check("new_authority_signs"));
    suite.expect(app.acknowledge() == 2 && app.tick(nowMs) == Step::crossed && app.factory().factoryGeneration == 3, check("old_root_stays_for_clients"));

    // A leaf renewal in between keeps the step.
    const int64_t dayMs = int64_t(24) * 60 * 60 * 1000;
    suite.expect(app.tick(nowMs + 14 * dayMs) == Step::crossed && app.factory().factoryGeneration == 4 && app.acknowledge() == 2, check("old_root_survives_a_leaf_renewal"));
    const std::vector<TlsIdentity> before = app.inUse();
    nowMs += 15 * dayMs + 60'000;
    suite.expect(app.tick(nowMs) == Step::none && app.factory().factoryGeneration == 5, check("old_root_goes_with_the_last_client"));
    peers = app.inUse();
    peers.insert(peers.end(), before.begin(), before.end());
    suite.expect(TlsVaultFixture::allAcceptEachOther(peers, nowMs), check("end_under_way_breaks_nothing"));
    suite.expect(app.factory().rootCertPem.equals(next.rootCertPem) && app.factory().intermediateCertPem.equals(next.intermediateCertPem) &&
                     app.factory().rootKeyPem.equals(next.rootKeyPem) && app.factory().intermediateKeyPem.equals(next.intermediateKeyPem) &&
                     app.factory().keySourceMode == (change == Change::imported ? prodigyTlsVaultImport : prodigyTlsVaultGenerate),
                 check("leaves_only_the_new_authority"));
    suite.expect(app.acknowledge() == 2 && app.tick(nowMs) == Step::none && app.factory().factoryGeneration == 5, check("is_then_settled"));
  }
}

static void testTlsAuthorityStepsWaitForContainers(TestSuite& suite)
{
  using Step = TestBrain::TlsAuthorityStep;
  TlsVaultFactoryUpsertRequest rotation = {};
  rotation.mode = prodigyTlsVaultRotate;
  auto rotated = [&](TlsVaultFixture& app) { return app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2 && app.upsert(rotation).success; };
  const int64_t nowMs = Time::now<TimeResolution::ms>();
  {
    // It never answers: its certificate runs out.
    TlsVaultFixture app(suite);
    suite.require(rotated(app), "tls_authority_silent_fixture");
    (void)app.brain.noteContainerCredentialRefreshAck(app.copies[0].uuid);
    const int64_t notAfterMs = app.copies[1].credentialBundle.tlsIdentities[0].notAfterMs;
    suite.expect(app.tick(notAfterMs - 1000) == Step::announced && app.brain.noteContainerCredentialRefreshAck(app.copies[0].uuid) && app.tick(notAfterMs) == Step::crossed,
                 "tls_authority_does_not_wait_for_an_expired_certificate");
  }
  {
    TlsVaultFixture app(suite);
    suite.require(rotated(app), "tls_authority_unknown_fixture");
    (void)app.brain.noteContainerCredentialRefreshAck(app.copies[0].uuid);
    app.brain.noteContainerCredentialBundleApplied(&app.copies[1], nullptr);
    suite.expect(app.tick(nowMs) == Step::announced, "tls_authority_waits_for_a_container_that_is_not_known");
    suite.expect(app.brain.retryStaleTlsIdentityDeltas() == 1 && app.acknowledge() == 1 && app.tick(nowMs) == Step::crossed, "tls_authority_learns_what_a_container_holds");
  }
  {
    // After a change of master.
    TlsVaultFixture app(suite);
    suite.require(rotated(app) && app.acknowledge() == 2, "tls_authority_unreported_fixture");
    app.machine.uuid = uint128_t(0x60219);
    app.machine.state = MachineState::healthy;
    app.brain.machines.insert(&app.machine);
    suite.expect(app.tick(nowMs) == Step::announced, "tls_authority_waits_for_every_machine_to_report");
    app.brain.containerRetirementInventoryByMachine[app.machine.uuid].authorityEpoch = app.brain.masterAuthorityEpoch;
    suite.expect(app.tick(nowMs) == Step::crossed, "tls_authority_goes_on_once_every_machine_reported");
    app.brain.machines.erase(&app.machine);
  }
  {
    // An imported root has a name of its own.
    TlsVaultFixture app(suite);
    ApplicationTlsVaultFactory own = {};
    String failure = {};
    suite.require(generateApplicationTlsFactory(own, failure, CryptoScheme::p256), "tls_authority_named_fixture");
    const TestBrain::CertificatePointer root = TestBrain::parsedCertificate(own.rootCertPem), intermediate = TestBrain::parsedCertificate(own.intermediateCertPem);
    const TestBrain::KeyPointer rootKey = TestBrain::parsedKey(own.rootKeyPem);
    X509_NAME *name = X509_NAME_new();
    X509_NAME_add_entry_by_NID(name, NID_commonName, MBSTRING_ASC, reinterpret_cast<const unsigned char *>("Example Root"), -1, -1, 0);
    X509_set_subject_name(root.get(), name);
    X509_set_issuer_name(root.get(), name);
    X509_set_issuer_name(intermediate.get(), name);
    X509_NAME_free(name);
    suite.require(TestBrain::signNamingIssuerByKey(root.get(), root.get(), rootKey.get()) && TestBrain::signNamingIssuerByKey(intermediate.get(), root.get(), rootKey.get()) &&
                      VaultPem::x509ToPem(root.get(), own.rootCertPem) && VaultPem::x509ToPem(intermediate.get(), own.intermediateCertPem) &&
                      app.upsert(TlsVaultFixture::importing(own, CryptoScheme::p256)).success && app.acknowledge() == 2,
                  "tls_authority_named_upsert");
    const TlsIdentity client = app.mintedClient();
    suite.require(app.upsert(rotation).success && app.acknowledge() == 2 && app.tick(nowMs) == Step::crossed, "tls_authority_named_crossed");
    std::vector<TlsIdentity> peers = app.inUse();
    peers.push_back(client);
    suite.expect(TlsVaultFixture::allAcceptEachOther(peers), "tls_authority_with_its_own_name_is_replaced_without_a_break");
  }
  {
    // Nothing that an expired authority signed is valid, so nothing overlaps.
    TlsVaultFixture app(suite);
    ApplicationTlsVaultFactory expired = {};
    String failure = {};
    suite.require(generateApplicationTlsFactory(expired, failure, CryptoScheme::p256), "tls_authority_expired_fixture");
    const TestBrain::CertificatePointer intermediate = TestBrain::parsedCertificate(expired.intermediateCertPem);
    const TestBrain::KeyPointer rootKey = TestBrain::parsedKey(expired.rootKeyPem);
    X509_gmtime_adj(X509_getm_notAfter(intermediate.get()), -60);
    suite.require(X509_sign(intermediate.get(), rootKey.get(), EVP_sha256()) > 0 && VaultPem::x509ToPem(intermediate.get(), expired.intermediateCertPem) &&
                      app.upsert(TlsVaultFixture::importing(expired, CryptoScheme::p256)).success,
                  "tls_authority_expired_upsert");
    suite.expect(app.upsert(rotation).success && TestBrain::tlsAuthorityStep(app.factory()) == Step::none && app.factory().rootCertPem.equals(expired.rootCertPem) == false,
                 "tls_authority_replaces_an_expired_one_at_once");
  }
}

static void testTlsAuthorityChangesDuringAnOverlap(TestSuite& suite)
{
  using Step = TestBrain::TlsAuthorityStep;
  TlsVaultFactoryUpsertRequest settings = {}, rotation = {};
  settings.defaultLeafValidityDays = 20;
  rotation.mode = prodigyTlsVaultRotate;
  const int64_t nowMs = Time::now<TimeResolution::ms>();
  TlsVaultFixture app(suite);
  suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2 && app.upsert(rotation).success, "tls_overlap_fixture");
  const ApplicationTlsVaultFactory first = TestBrain::signingTlsAuthority(app.factory());

  // Another successor while the first one is only announced.
  const String dropped = TestBrain::newestTlsAuthority(app.factory()).rootCertPem;
  suite.expect(app.upsert(rotation).success && TestBrain::tlsAuthorityStep(app.factory()) == Step::announced &&
                   TestBrain::signingTlsAuthority(app.factory()).rootCertPem.equals(first.rootCertPem) &&
                   TestBrain::newestTlsAuthority(app.factory()).rootCertPem.equals(dropped) == false &&
                   TestBrain::pemBlocks(app.factory().rootCertPem, "CERTIFICATE").size() == 2 && TlsVaultFixture::allAcceptEachOther(app.inUse()),
               "tls_overlap_replaces_an_announced_authority");
  const ApplicationTlsVaultFactory second = TestBrain::newestTlsAuthority(app.factory());
  suite.expect(app.upsert(settings).success && app.factory().defaultLeafValidityDays == 20 && TestBrain::newestTlsAuthority(app.factory()).rootCertPem.equals(second.rootCertPem) &&
                   TestBrain::tlsAuthorityStep(app.factory()) == Step::announced,
               "tls_overlap_announcement_survives_other_settings");
  suite.require(app.acknowledge() == 2 && app.tick(nowMs) == Step::crossed, "tls_overlap_crossed_fixture");

  TlsVaultFactoryUpsertResponse response = app.upsert(rotation);
  suite.expect(response.success == false && textContains(response.failure, "containers still hold certificates") && response.generatedRootKeyPem.empty() &&
                   app.factory().rootKeyPem.equals(second.rootKeyPem),
               "tls_overlap_has_at_most_two_authorities");
  suite.expect(app.upsert(settings).success && TestBrain::tlsAuthorityStep(app.factory()) == Step::crossed && app.factory().rootKeyPem.equals(second.rootKeyPem), "tls_overlap_switch_survives_other_settings");
  suite.expect(app.acknowledge() == 2 && app.upsert(rotation).success && TestBrain::tlsAuthorityStep(app.factory()) == Step::announced &&
                   TestBrain::signingTlsAuthority(app.factory()).rootCertPem.equals(second.rootCertPem) &&
                   TestBrain::pemBlocks(app.factory().rootCertPem, "CERTIFICATE").size() == 2 && TlsVaultFixture::allAcceptEachOther(app.inUse()),
               "tls_overlap_starts_again_once_all_are_renewed");

  // The same authority again changes nothing, and the old one takes it back.
  ApplicationTlsVaultFactory one = {}, two = {};
  String failure = {};
  suite.require(generateApplicationTlsFactory(one, failure) && generateApplicationTlsFactory(two, failure), "tls_overlap_import_fixture");
  TlsVaultFixture imported(suite);
  const TlsVaultFactoryUpsertRequest importOne = TlsVaultFixture::importing(one, CryptoScheme::ed25519), importTwo = TlsVaultFixture::importing(two, CryptoScheme::ed25519);
  suite.expect(imported.upsert(importOne).success && imported.upsert(importOne).success && TestBrain::tlsAuthorityStep(imported.factory()) == Step::none, "tls_overlap_needs_another_authority");
  suite.require(imported.acknowledge() == 2 && imported.upsert(importTwo).success && imported.upsert(importTwo).success, "tls_overlap_import_twice");
  suite.expect(TestBrain::tlsAuthorityStep(imported.factory()) == Step::announced && TestBrain::newestTlsAuthority(imported.factory()).rootCertPem.equals(two.rootCertPem), "tls_overlap_import_twice_is_announced_once");
  suite.expect(imported.upsert(importOne).success && TestBrain::tlsAuthorityStep(imported.factory()) == Step::none && imported.factory().rootCertPem.equals(one.rootCertPem) &&
                   TlsVaultFixture::allAcceptEachOther(imported.inUse()),
               "tls_overlap_announcement_can_be_taken_back");
  suite.require(imported.acknowledge() == 2 && imported.upsert(importTwo).success && imported.acknowledge() == 2 && imported.tick(nowMs) == Step::crossed, "tls_overlap_import_crossed");
  suite.expect(imported.upsert(importTwo).success && TestBrain::tlsAuthorityStep(imported.factory()) == Step::crossed && TlsVaultFixture::allAcceptEachOther(imported.inUse()),
               "tls_overlap_import_again_keeps_the_old_root");
}

// For a stolen key: whatever step the vault is in, nothing of the authorities
// before stays in it or reaches a container.
static void testTlsAuthorityIsReplacedAtOnce(TestSuite& suite)
{
  using Step = TestBrain::TlsAuthorityStep;
  TlsVaultFactoryUpsertRequest rotation = {}, settings = {};
  rotation.mode = prodigyTlsVaultRotate;
  settings.mode = prodigyTlsVaultImportAtOnce;
  const int64_t nowMs = Time::now<TimeResolution::ms>(), dayMs = int64_t(24) * 60 * 60 * 1000;
  auto contains = [](const String& text, const String& block) {
    return std::string_view(reinterpret_cast<const char *>(text.data()), text.size()).find(std::string_view(reinterpret_cast<const char *>(block.data()), block.size())) != std::string_view::npos;
  };
  auto blocksOf = [](const ApplicationTlsVaultFactory& factory) {
    std::vector<String> blocks;
    for (const String *field : {&factory.rootCertPem, &factory.rootKeyPem, &factory.intermediateCertPem, &factory.intermediateKeyPem})
      for (const String& block : TestBrain::pemBlocks(*field, "")) blocks.push_back(block);
    return blocks;
  };

  for (const Step from : {Step::none, Step::announced, Step::crossed})
    for (const bool import : {false, true})
    {
      const char *names[] = {"none", "announced", "crossed"};
      auto check = [&](const char *text) { return std::string("tls_authority_at_once_") + (import ? "import_" : "rotate_") + names[int(from)] + "_" + text; };
      TlsVaultFixture app(suite);
      app.deployment.plan.tlsIssuancePolicy.leafValidityDays = 60;
      suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2, check("fixture"));
      std::vector<String> before = blocksOf(app.factory());
      std::vector<TlsIdentity> outdated = app.inUse();
      if (from != Step::none) suite.require(app.upsert(rotation).success, check("fixture_rotated"));
      if (from == Step::crossed) suite.require(app.acknowledge() == 2 && app.tick(nowMs) == Step::crossed && app.upsert(rotation).success == false, check("fixture_refuses_an_overlap"));
      suite.require(TestBrain::tlsAuthorityStep(app.factory()) == from, check("fixture_step"));
      for (const String& block : blocksOf(app.factory())) before.push_back(block);
      for (const TlsIdentity& identity : app.inUse()) outdated.push_back(identity);
      outdated.push_back(app.mintedClient());
      const uint64_t generation = app.factory().factoryGeneration;
      auto clean = [&](void) {
        std::vector<String> texts = blocksOf(app.factory());
        texts.push_back(app.issued().chainPem);
        texts.push_back(app.mintedClient().chainPem);
        for (const ContainerView& copy : app.copies)
          for (const TlsIdentity& identity : (copy.hasPendingCredentialBundle ? copy.pendingCredentialBundle : copy.credentialBundle).tlsIdentities) texts.push_back(identity.chainPem);
        for (const String& text : texts)
          for (const String& block : before)
            if (contains(text, block)) return false;
        return texts.size() >= 8;
      };

      ApplicationTlsVaultFactory material = {};
      String failure = {};
      TlsVaultFactoryUpsertRequest request = rotation;
      request.mode = prodigyTlsVaultRotateAtOnce;
      if (import)
      {
        suite.require(generateApplicationTlsFactory(material, failure), check("material"));
        request = TlsVaultFixture::importing(material, CryptoScheme::ed25519);
        request.mode = prodigyTlsVaultImportAtOnce;
      }
      const TlsVaultFactoryUpsertResponse response = app.upsert(request);
      const ApplicationTlsVaultFactory next = app.factory();
      suite.expect(response.success && response.mode == (import ? prodigyTlsVaultImport : prodigyTlsVaultGenerate) && next.keySourceMode == response.mode &&
                       next.factoryGeneration == generation + 1 && next.rootCertPem.equals(import ? material.rootCertPem : response.generatedRootCertPem),
                   check("installs_the_new_authority"));
      suite.expect(TestBrain::tlsAuthorityStep(next) == Step::none && clean(), check("leaves_nothing_of_the_old"));

      suite.expect(app.acknowledge() == 2, check("is_delivered"));
      std::vector<TlsIdentity> peers = app.inUse();
      peers.push_back(app.mintedClient());
      bool refused = true;
      for (const TlsIdentity& peer : peers)
        for (const TlsIdentity& identity : outdated) refused &= TlsVaultFixture::accepts(peer, identity) == false;
      suite.expect(refused && TlsVaultFixture::allAcceptEachOther(peers), check("ends_the_trust_in_the_old"));

      suite.expect(app.tick(nowMs) == Step::none && app.factory().factoryGeneration == generation + 1, check("is_settled"));
      suite.expect(app.tick(nowMs + 50 * dayMs) == Step::none && app.factory().factoryGeneration == generation + 2 && clean() && app.acknowledge() == 2, check("leaf_renewal_does_not_bring_it_back"));
      if (import == false)
      {
        app.lifecycle().rootNotAfterMs = app.lifecycle().rootNotBeforeMs = 0;
        app.lifecycle().intermediateNotBeforeMs = nowMs - 400 * dayMs;
        app.lifecycle().intermediateNotAfterMs = nowMs + dayMs;
        app.lifecycle().nextRenewAtMs = 1;
        suite.expect(app.tick(nowMs) == Step::announced && TestBrain::signingTlsAuthority(app.factory()).rootCertPem.equals(next.rootCertPem) && clean(),
                     check("authority_renewal_does_not_bring_it_back"));
      }
    }

  // The authority that is already taking over, now without the old one.
  for (const Step from : {Step::announced, Step::crossed})
  {
    auto check = [&](const char *text) { return std::string("tls_authority_at_once_same_") + (from == Step::announced ? "announced_" : "crossed_") + text; };
    TlsVaultFixture app(suite);
    ApplicationTlsVaultFactory material = {};
    String failure = {};
    suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2 && generateApplicationTlsFactory(material, failure), check("fixture"));
    const String old = app.factory().rootCertPem;
    TlsVaultFactoryUpsertRequest request = TlsVaultFixture::importing(material, CryptoScheme::ed25519);
    suite.require(app.upsert(request).success && (from == Step::announced || (app.acknowledge() == 2 && app.tick(nowMs) == from)), check("fixture_step"));
    request.mode = prodigyTlsVaultImportAtOnce;
    suite.expect(app.upsert(request).success && TestBrain::tlsAuthorityStep(app.factory()) == Step::none && app.factory().rootCertPem.equals(material.rootCertPem) &&
                     app.factory().intermediateCertPem.equals(material.intermediateCertPem) && contains(app.issued().chainPem, old) == false,
                 check("drops_the_old"));
    suite.expect(app.upsert(request).success && app.factory().rootCertPem.equals(material.rootCertPem), check("can_be_repeated"));

    const uint64_t generation = app.factory().factoryGeneration;
    suite.expect(app.upsert(settings).failure.equals("dropOldAuthority requires a new authority"_ctv), check("needs_an_authority"));
    ApplicationTlsVaultFactory sameRoot = material;
    EVP_PKEY *key = EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519");
    suite.require(replaceTlsVaultIntermediateKey(sameRoot, key), check("same_root_fixture"));
    EVP_PKEY_free(key);
    request = TlsVaultFixture::importing(sameRoot, CryptoScheme::ed25519);
    request.mode = prodigyTlsVaultImportAtOnce;
    suite.expect(textContains(app.upsert(request).failure, "requires a new root") && app.factory().factoryGeneration == generation, check("needs_a_new_root"));

    ApplicationTlsVaultFactory withOldRoot = {};
    suite.require(generateApplicationTlsFactory(withOldRoot, failure), check("with_old_root_fixture"));
    withOldRoot.rootCertPem.append(app.factory().rootCertPem);
    request = TlsVaultFixture::importing(withOldRoot, CryptoScheme::ed25519);
    request.mode = prodigyTlsVaultImportAtOnce;
    suite.expect(textContains(app.upsert(request).failure, "still contains the root of the old authority") && app.factory().factoryGeneration == generation, check("refuses_the_old_root"));
  }
  TlsVaultFixture empty(suite);
  rotation.mode = prodigyTlsVaultRotateAtOnce;
  suite.expect(empty.upsert(rotation).failure.equals("the application has no tls vault to rotate"_ctv) && empty.brain.tlsVaultFactoriesByApp.empty(), "tls_authority_at_once_needs_a_vault_to_rotate");
}

static TlsIdentity mintedClientIdentity(const ClientTlsMintResponse& response)
{
  TlsIdentity client = {};
  client.certPem = response.certPem;
  client.chainPem = response.chainPem;
  return client;
}

// A client certificate for longer than the default stays trusted through a
// rotation, and the record of it ends with it.
static void testTlsRotationWaitsForLongLivedClients(TestSuite& suite)
{
  using Step = TestBrain::TlsAuthorityStep;
  constexpr int64_t dayMs = int64_t(24) * 60 * 60 * 1000;
  const int64_t nowMs = Time::now<TimeResolution::ms>();
  for (const bool mintedWhileAnnounced : {false, true})
  {
    auto check = [&](const char *text) { return std::string(mintedWhileAnnounced ? "tls_client_trust_announced_" : "tls_client_trust_") + text; };
    TlsVaultFixture app(suite);
    suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2, check("fixture"));
    suite.expect(app.mint().success && app.mint(15).success && app.mint(1).success && app.clientTrusts().empty() && app.brain.requiredMasterAuthorityStateReaderVersion() == 0,
                 check("default_validity_needs_no_record"));
    if (mintedWhileAnnounced) suite.require(app.rotateTo(Step::announced, nowMs), check("announced"));
    const ClientTlsMintResponse minted = app.mint(90);
    const TlsIdentity client = mintedClientIdentity(minted);
    suite.expect(minted.success && app.clientTrusts().size() == 1 && app.clientTrusts()[0].untilMs == minted.notAfterMs && app.brain.requiredMasterAuthorityStateReaderVersion() == 53,
                 check("long_validity_is_recorded"));
    suite.expect(app.mint(60).success && app.clientTrusts().size() == 1 && app.clientTrusts()[0].untilMs == minted.notAfterMs, check("keeps_the_latest_end"));
    if (mintedWhileAnnounced) suite.require(app.tick(nowMs) == Step::crossed && app.acknowledge() == 2, check("crossed"));
    else suite.require(app.rotateTo(Step::crossed, nowMs), check("crossed"));

    suite.expect(TlsVaultFixture::accepts(client, app.issued()) && app.tick(nowMs + 20 * dayMs) == Step::crossed && app.acknowledge() == 2, check("outlasts_the_default"));
    suite.expect(app.tick(nowMs - 30 * dayMs) == Step::crossed && app.clientTrusts().size() == 1, check("survives_a_clock_that_was_set_back"));
    (void)app.acknowledge();
    suite.expect(app.tick(minted.notAfterMs - 1000) == Step::crossed && app.acknowledge() == 2 && TlsVaultFixture::accepts(app.issued(), client, minted.notAfterMs - 1000),
                 check("holds_to_its_end"));
    suite.expect(app.tick(minted.notAfterMs + 1000) == Step::none && app.clientTrusts().empty() && app.brain.requiredMasterAuthorityStateReaderVersion() == 0, check("ends_with_it"));
  }
  {
    // The clock was set back by a month between the mint and the switch.
    TlsVaultFixture app(suite);
    suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2, "tls_client_trust_clock_fixture");
    const ClientTlsMintResponse minted = app.mint(90);
    suite.require(minted.success && app.rotateTo(Step::crossed, nowMs - 30 * dayMs), "tls_client_trust_clock_crossed");
    suite.expect(app.tick(minted.notAfterMs - 1000) == Step::crossed && app.acknowledge() == 2 && app.tick(minted.notAfterMs + 1000) == Step::none,
                 "tls_client_trust_ends_on_its_date_whatever_the_clock_did");
  }
  {
    // Nothing is valid for longer than the authority that signed it.
    TlsVaultFixture app(suite);
    suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.mint(5000).success, "tls_client_trust_cap_fixture");
    suite.expect(app.clientTrusts().size() == 1 && app.clientTrusts()[0].untilMs == TestBrain::tlsAuthorityNotAfterMs(app.factory()), "tls_client_trust_ends_with_the_authority");
  }
  {
    // A rotation that is being written has counted the clients already.
    TlsVaultFixture app(suite);
    suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2, "tls_client_trust_pending_fixture");
    app.brain.holdRuntimePersistence = true;
    TlsVaultFactoryUpsertRequest rotation = {};
    rotation.mode = prodigyTlsVaultRotate;
    app.send(rotation);
    suite.expect(textContains(app.mint(90).failure, "durability pending") && app.clientTrusts().empty(), "tls_client_trust_waits_for_a_rotation_under_way");
    app.finishWrites();
    ClientTlsMintResponse response = {};
    app.sendMint(90);
    suite.expect(app.minted(response) == false, "tls_client_trust_is_answered_once_stored");
    app.finishWrites();
    suite.expect(app.minted(response) && response.success && app.clientTrusts().size() == 1, "tls_client_trust_is_answered_with_its_record");
    app.sendMint(90);
    app.finishWrites(false);
    suite.expect(app.minted(response) && response.success == false && response.keyPem.empty(), "tls_client_trust_hands_out_nothing_that_was_not_stored");
  }
}

// Clients minted under a default that was lowered since stay trusted through a
// rotation too.
static void testTlsRotationWaitsForClientsOfAHigherDefault(TestSuite& suite)
{
  using Step = TestBrain::TlsAuthorityStep;
  constexpr int64_t dayMs = int64_t(24) * 60 * 60 * 1000;
  const int64_t nowMs = Time::now<TimeResolution::ms>();
  TlsVaultFactoryUpsertRequest higher = {}, lower = {};
  higher.defaultLeafValidityDays = 90;
  lower.defaultLeafValidityDays = 5;
  for (const Step from : {Step::none, Step::announced, Step::crossed})
  {
    const char *names[] = {"none", "announced", "crossed"};
    auto check = [&](const char *text) { return std::string("tls_lowered_default_") + names[int(from)] + "_" + text; };
    TlsVaultFixture app(suite);
    suite.require(app.upsert(higher).success && app.acknowledge() == 2, check("fixture"));
    const ClientTlsMintResponse first = app.mint();
    suite.require(from == Step::none || app.rotateTo(from, nowMs), check("fixture_step"));
    const ClientTlsMintResponse second = app.mint();
    suite.expect(first.success && second.success && app.clientTrusts().empty() && app.brain.requiredMasterAuthorityStateReaderVersion() == 0, check("higher_default_needs_no_record"));
    suite.expect(app.upsert(lower).success && app.acknowledge() == 2 && app.clientTrusts().size() == (from == Step::crossed ? 2 : 1) && prodigyClientTrustsValid(app.clientTrusts()),
                 check("records_each_root"));
    suite.expect(app.brain.clientTrustUntilMs(app.factory()) >= second.notAfterMs && app.brain.clientTrustUntilMs(app.factory()) < second.notAfterMs + dayMs, check("records_the_date"));
    const Vector<ProdigyClientTrust> recorded = app.clientTrusts();
    suite.expect(app.upsert(lower).success && app.clientTrusts() == recorded, check("the_same_default_records_nothing"));
    (void)app.acknowledge();
    if (from == Step::announced) suite.require(app.tick(nowMs) == Step::crossed && app.acknowledge() == 2, check("crossed"));
    else if (from == Step::none) suite.require(app.rotateTo(Step::crossed, nowMs), check("crossed"));
    else suite.expect(app.rotateTo(Step::crossed, nowMs) == false, check("the_oldest_root_stays"));
    const int64_t endMs = std::min(first.notAfterMs, second.notAfterMs) - dayMs;
    (void)app.tick(nowMs + 10 * dayMs);
    (void)app.acknowledge();
    suite.expect(app.tick(endMs) == Step::crossed && TlsVaultFixture::accepts(app.issued(), mintedClientIdentity(first), endMs) &&
                     TlsVaultFixture::accepts(app.issued(), mintedClientIdentity(second), endMs),
                 check("clients_stay_trusted"));
  }

  TlsVaultFactoryUpsertRequest rotation = lower, atOnce = lower;
  rotation.mode = prodigyTlsVaultRotate;
  atOnce.mode = prodigyTlsVaultRotateAtOnce;
  {
    TlsVaultFixture app(suite);
    suite.require(app.upsert(higher).success && app.acknowledge() == 2, "tls_lowered_default_rotated_fixture");
    const ClientTlsMintResponse client = app.mint();
    suite.expect(app.upsert(rotation).success && app.clientTrusts().size() == 1 && app.acknowledge() == 2 && app.tick(nowMs) == Step::crossed && app.acknowledge() == 2 &&
                     app.tick(nowMs + 30 * dayMs) == Step::crossed && TlsVaultFixture::accepts(app.issued(), mintedClientIdentity(client), nowMs + 30 * dayMs),
                 "tls_lowered_default_together_with_a_rotation");
  }
  {
    TlsVaultFixture app(suite);
    suite.require(app.upsert(higher).success && app.acknowledge() == 2, "tls_lowered_default_at_once_fixture");
    suite.expect(app.upsert(atOnce).success && app.clientTrusts().empty(), "tls_lowered_default_at_once_ends_the_trust");
  }
  {
    TlsVaultFixture app(suite);
    suite.require(app.upsert(lower).success && app.upsert(higher).success, "tls_raised_default_fixture");
    suite.expect(app.clientTrusts().empty(), "tls_raised_default_needs_no_record");
    app.brain.holdRuntimePersistence = true;
    app.send(lower);
    suite.expect(textContains(app.mint().failure, "durability pending") && app.factory().defaultLeafValidityDays == 90, "tls_lowered_default_counts_no_later_client");
    TlsVaultFactoryUpsertResponse response = {};
    suite.expect(app.answered(response) == false, "tls_lowered_default_is_answered_once_stored");
    app.finishWrites();
    suite.expect(app.factory().defaultLeafValidityDays == 5 && app.clientTrusts().size() == 1, "tls_lowered_default_is_stored_with_its_record");
  }
}

// Only two authorities overlap, so a second successor would end the trust in
// clients of the first one.
static void testTlsRotationNeverDropsRecordedClients(TestSuite& suite)
{
  using Step = TestBrain::TlsAuthorityStep;
  constexpr int64_t dayMs = int64_t(24) * 60 * 60 * 1000;
  const int64_t nowMs = Time::now<TimeResolution::ms>();
  TlsVaultFactoryUpsertRequest rotation = {}, atOnce = {};
  rotation.mode = prodigyTlsVaultRotate;
  atOnce.mode = prodigyTlsVaultRotateAtOnce;
  ApplicationTlsVaultFactory other = {};
  String failure = {};
  suite.require(generateApplicationTlsFactory(other, failure, CryptoScheme::p256), "tls_client_trust_import_fixture");
  for (const bool byDate : {false, true})
  {
    auto check = [&](const char *text) { return std::string(byDate ? "tls_client_trust_later_" : "tls_client_trust_now_") + text; };
    TlsVaultFixture app(suite);
    suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2, check("fixture"));
    const TlsIdentity client = mintedClientIdentity(app.mint(90));
    suite.require(app.rotateTo(Step::announced, nowMs), check("announced"));
    suite.expect(app.rotateTo(Step::crossed, nowMs) && app.clientTrusts().size() == 1, check("an_announced_successor_can_be_replaced"));
    suite.expect(app.mint(120).success && app.clientTrusts().size() == 2 && prodigyClientTrustsValid(app.clientTrusts()), check("records_both_roots"));

    const uint64_t generation = app.factory().factoryGeneration;
    const String until = TestBrain::utcTimeText(app.brain.clientTrustLostUntilMs(app.factory(), other, nowMs));
    for (const TlsVaultFactoryUpsertRequest& request : {rotation, TlsVaultFixture::importing(other, CryptoScheme::p256)})
    {
      const TlsVaultFactoryUpsertResponse response = app.upsert(request);
      suite.expect(response.success == false && textContains(response.failure, "still need the old root until 20") && textContains(response.failure, "dropOldAuthority") &&
                       response.generatedRootKeyPem.empty() && app.factory().factoryGeneration == generation && app.clientTrusts().size() == 2,
                   check("second_successor_is_refused"));
    }
    suite.expect(until.size() == 20, check("names_the_date"));
    if (byDate)
    {
      for (ProdigyClientTrust& trust : app.brain.masterAuthorityRuntimeState.clientTrusts)
        if (trust.untilMs < nowMs + 100 * dayMs) trust.untilMs = nowMs - 1;
      suite.expect(app.upsert(rotation).success && app.clientTrusts().size() == 1 && TestBrain::tlsAuthorityStep(app.factory()) == Step::announced, check("goes_on_after_the_date"));
    }
    else
    {
      suite.expect(app.upsert(atOnce).success && app.clientTrusts().empty() && app.acknowledge() == 2 && TlsVaultFixture::accepts(app.issued(), client) == false,
                   check("at_once_ends_the_trust_on_purpose"));
    }
  }

  // An authority is renewed before it ends, whoever needs the one before it.
  TlsVaultFixture app(suite);
  suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success && app.acknowledge() == 2 && app.mint(3000).success && app.rotateTo(Step::crossed, nowMs), "tls_client_trust_automatic_fixture");
  const uint64_t generation = app.factory().factoryGeneration;
  app.lifecycle().rootNotBeforeMs = app.lifecycle().rootNotAfterMs = 0;
  app.lifecycle().intermediateNotBeforeMs = nowMs - 700 * dayMs;
  app.lifecycle().intermediateNotAfterMs = nowMs + 300 * dayMs;
  app.lifecycle().nextRenewAtMs = 1;
  suite.expect(app.tick(nowMs) == Step::crossed && app.factory().factoryGeneration == generation && app.clientTrusts().size() == 1, "tls_client_trust_holds_back_an_automatic_renewal");
  app.lifecycle().intermediateNotBeforeMs = nowMs - 900 * dayMs;
  app.lifecycle().intermediateNotAfterMs = nowMs + 100 * dayMs;
  suite.expect(app.tick(nowMs) == Step::announced && app.clientTrusts().empty() && TlsVaultFixture::allAcceptEachOther(app.inUse()), "tls_client_trust_never_blocks_an_automatic_renewal_for_good");
}

// Whoever is master next has to know it too.
static void testTlsClientTrustOutlivesTheMaster(TestSuite& suite)
{
  using Step = TestBrain::TlsAuthorityStep;
  const int64_t nowMs = Time::now<TimeResolution::ms>();
  {
    TlsVaultFixture former(suite), app(suite);
    suite.require(former.upsert(TlsVaultFactoryUpsertRequest {}).success && former.mint(90).success, "tls_client_trust_successor_fixture");
    const int64_t untilMs = former.clientTrusts()[0].untilMs;
    ProdigyPersistentMasterAuthorityPackage package = {}, stored = {};
    former.brain.capturePersistentMasterAuthorityPackage(package);
    String bytes = {};
    BitseryEngine::serialize(bytes, package);
    suite.require(BitseryEngine::deserializeSafe(bytes, stored), "tls_client_trust_successor_package");
    app.factory() = stored.tlsVaultFactoriesByApp[TlsVaultFixture::applicationID];
    app.brain.masterAuthorityRuntimeState = stored.runtimeState;
    for (ContainerView& copy : app.copies)
    {
      copy.hasCredentialBundle = true;
      copy.credentialBundle = {};
      copy.credentialBundle.tlsIdentities.push_back(app.issued());
    }
    suite.expect(app.rotateTo(Step::crossed, nowMs) && app.tick(untilMs - 1000) == Step::crossed && app.acknowledge() == 2 && app.tick(untilMs + 1000) == Step::none,
                 "tls_client_trust_is_kept_by_the_next_master");
  }

  TestNeuron self;
  self.uuid = 0x7751;
  NeuronBase *previousNeuron = thisNeuron;
  thisNeuron = &self;
  {
    TlsVaultFixture app(suite);
    auto& brain = app.brain;
    suite.require(app.upsert(TlsVaultFactoryUpsertRequest {}).success, "tls_client_trust_peer_fixture");
    BrainView peer = {};
    peer.uuid = 0x7752;
    peer.boottimens = 7752;
    peer.version = ProdigyBinaryVersion;
    peer.connected = peer.isFixedFile = peer.registrationFresh = true;
    peer.fslot = 23;
    brain.brains.insert(&peer);
    brain.nBrains = 2;
    brain.servedTopology.emplace();
    for (uint128_t uuid : {uint128_t(self.uuid), peer.uuid})
    {
      auto& member = brain.servedTopology->machines.emplace_back();
      member.uuid = uuid;
      member.isBrain = true;
    }
    const uint64_t supported = brain.prodigyBrainSupportedCapabilities(&peer);
    const auto acknowledge = [&](uint64_t capabilities) {
      String frame = {};
      brain.brainHandler(&peer, buildBrainMessage(frame, BrainTopic::acknowledgeCapabilities, capabilities));
      peer.lateLaunchHealthGraceCapabilityAcknowledged = true;
    };
    acknowledge(supported & ~ProdigyClientTrustCapability);
    suite.expect((supported & ProdigyClientTrustCapability) != 0 && textContains(app.mint(90).failure, "more than 15 days has to be recorded on every Brain") && app.clientTrusts().empty() &&
                     app.mint(15).success && brain.peerCanReceiveMasterAuthorityState(&peer),
                 "tls_client_trust_is_not_promised_with_an_earlier_brain");
    acknowledge(supported);
    ClientTlsMintResponse response = {};
    app.sendMint(90);
    suite.expect(app.clientTrusts().size() == 1 && app.minted(response) == false, "tls_client_trust_waits_for_the_other_brain");
    auto& tracking = brain.masterAuthorityReplicationByPeer[&peer];
    tracking.uuid = peer.uuid;
    tracking.bootNs = peer.boottimens;
    tracking.ioGeneration = peer.ioGeneration;
    tracking.transportEpoch = peer.transportEpoch;
    tracking.fileSlot = peer.fslot;
    tracking.acknowledgedGeneration = brain.masterAuthorityRuntimeState.generation;
    tracking.acknowledgedTransitionDigest.assign("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
    brain.observeAuthorityCommits();
    suite.expect(app.minted(response) && response.success && response.keyPem.size() > 0, "tls_client_trust_is_promised_once_every_brain_has_it");
    TlsVaultFactoryUpsertRequest lower = {};
    TlsVaultFactoryUpsertResponse changed = {};
    lower.defaultLeafValidityDays = 9;
    app.send(lower);
    suite.expect(app.answered(changed) == false, "tls_lowered_default_waits_for_the_other_brain");
    tracking.acknowledgedGeneration = brain.masterAuthorityRuntimeState.generation;
    brain.observeAuthorityCommits();
    suite.expect(app.answered(changed) && changed.success && changed.effectiveLeafValidityDays == 9, "tls_lowered_default_is_answered_once_every_brain_has_its_record");
    lower.defaultLeafValidityDays = 8;
    app.send(lower);
    brain.observeAuthorityCommits(Time::msSinceBoot() + 60'000);
    suite.expect(app.answered(changed) && changed.success == false && textContains(changed.failure, "is unknown"), "tls_lowered_default_is_not_promised_without_a_receipt");
    acknowledge(supported & ~ProdigyClientTrustCapability);
    lower.defaultLeafValidityDays = 7;
    changed = app.upsert(lower);
    suite.expect(changed.success == false && textContains(changed.failure, "cannot be lowered from 8 now") && app.factory().defaultLeafValidityDays == 8, "tls_lowered_default_is_refused_with_an_earlier_brain");
    lower.defaultLeafValidityDays = 30;
    suite.expect(app.upsert(lower).success, "tls_raised_default_needs_no_brain");
    acknowledge(supported);
    app.sendMint(90);
    brain.observeAuthorityCommits(Time::msSinceBoot() + 60'000);
    suite.expect(app.minted(response) && response.success == false && textContains(response.failure, "mint it again") && response.keyPem.empty(), "tls_client_trust_is_not_promised_without_a_receipt");
    acknowledge(supported & ~ProdigyClientTrustCapability);
    suite.expect(brain.peerCanReceiveMasterAuthorityState(&peer) == false, "tls_client_trust_is_not_sent_to_an_earlier_brain");
    brain.masterAuthorityReplicationByPeer.clear();
    brain.brains.clear();
    brain.nBrains = 1;
  }
  thisNeuron = previousNeuron;
}
