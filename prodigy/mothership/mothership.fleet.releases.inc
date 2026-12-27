// Applications of the fleet. Included inside class Mothership after
// mothership.fleet.commands.inc; the rules are in mothership.fleet.deploy.h.

  class FleetReleaseHost final : public MothershipFleetDeployHost {
  public:

    // One look at a cluster, and one that waits until its Brains have stored
    // something. An image has a second more for every megabyte.
    static constexpr int requestTimeoutMs = 15'000;
    static constexpr int storeTimeoutMs = 60'000;

    explicit FleetReleaseHost(Mothership *owner) : owner(owner) {}

    bool fleet(MothershipFleetIdentity& identity, String& failure) override
    {
      MothershipFleetRecord record = {};
      if (!openClusterRegistry().loadFleet(record, &failure))
      {
        if (failure.equal("record not found"_ctv)) failure.assign("there is no fleet; run createFleet first"_ctv);
        return false;
      }
      roster = record.roster;
      identity.roster = record.roster;
      identity.signingKey = record.signingPrivateKey;
      identity.publicKey = record.signingPublicKey;
      OPENSSL_cleanse(record.signingPrivateKey.data(), record.signingPrivateKey.size());
      return true;
    }

    bool stored(Vector<ProdigySignedFleetEntry>& entries, String& failure) override
    {
      return !releases.used() || releases.list(entries, &failure);
    }

    bool store(const Vector<ProdigySignedFleetEntry>& entries, String& failure) override { return releases.store(entries, &failure); }
    bool remember(bool undelivered, String& failure) override { return releases.remember(undelivered, &failure); }
    bool remembered(void) override { return releases.remembered(); }

    bool pull(uint8_t tag, const ProdigyFleetPull& request, ProdigyFleetPullReply& reply, String& failure) override
    {
      String body = {};
      ProdigyFleetPull copy = request;
      BitseryEngine::serialize(body, copy);
      if (!connect(tag, requestTimeoutMs, failure)) return false;
      Message::construct(owner->socket.wBuffer, MothershipTopic::pullFleetReleases, body);
      return receive(MothershipTopic::pullFleetReleases, reply, failure);
    }

    bool publish(uint8_t tag, ProdigyFleetPublish& request, String& failure) override
    {
      uint64_t companions = 1024;
      for (const ProdigySignedFleetEntry& entry : request.entries) companions += entry.bytes.size() + 128;
      if (!ProdigyWire::containerArtifactFitsWire(request.artifact.size(), companions, &failure) ||
          !connect(tag, storeTimeoutMs + int(request.artifact.size() >> 10), failure)) return false;
      String& frame = owner->socket.wBuffer;
      const uint32_t header = Message::appendHeader(frame, MothershipTopic::publishFleetRelease);
      Message::serializeAndAppendObject(frame, request);
      Message::finish(frame, header);
      request.artifact.reset();
      ProdigyFleetPublishReply reply = {};
      if (!receive(MothershipTopic::publishFleetRelease, reply, failure)) return false;
      if (!reply.success) failure.assign(reply.failure.empty() ? String("the cluster refused the release"_ctv) : reply.failure);
      return reply.success;
    }

    bool measure(uint8_t tag, const DeploymentPlan& plan, MothershipFleetRoom& room, String& failure) override
    {
      String serialized = {};
      DeploymentPlan copy = plan;
      BitseryEngine::serialize(serialized, copy);
      if (!connect(tag, requestTimeoutMs, failure)) return false;
      MothershipSocket& socket = owner->socket;
      Message::construct(socket.wBuffer, MothershipTopic::measureApplication, serialized);
      Message *response = socket.send() ? socket.recvExpectedTopic(MothershipTopic::measureApplication) : nullptr;
      uint32_t nBase = 0, nSurge = 0;
      bool ok = false;
      if (response == nullptr) failure = unanswered();
      else
      {
        uint8_t *args = response->args;
        ok = uint64_t(response->terminal() - args) >= 3 * sizeof(uint32_t);
        if (ok)
        {
          Message::extractArg<ArgumentNature::fixed>(args, nBase);
          Message::extractArg<ArgumentNature::fixed>(args, nSurge);
          Message::extractArg<ArgumentNature::fixed>(args, room.fits);
        }
        else failure.assign("the cluster's measurement cannot be read"_ctv);
        String reason = {};
        if (ok && args != response->terminal() && ProdigyIngressValidation::extractVariableStringView(args, response->terminal(), reason) && !reason.empty())
        {
          failure.assign(reason);
          ok = false;
        }
      }
      socket.close();
      const uint64_t needed = uint64_t(nBase) + nSurge;
      room.needed = needed > UINT32_MAX ? UINT32_MAX : uint32_t(needed);
      return ok;
    }

    int64_t unixMs(void) override { return Time::now<TimeResolution::ms>(); }
    void sleepMs(int64_t ms) override { std::this_thread::sleep_for(std::chrono::milliseconds(ms)); }

    void say(const String& line) override
    {
      std::printf("fleet: %.*s\n", int(line.size()), reinterpret_cast<const char *>(line.data()));
      std::fflush(stdout);
    }

  private:

    Mothership *owner = nullptr;
    MothershipFleetReleaseRegistry releases;
    ProdigyFleetRoster roster;

    bool connect(uint8_t tag, int timeoutMs, String& failure)
    {
      failure.clear();
      const ProdigyFleetCluster *member = roster.find(tag);
      if (member == nullptr)
      {
        failure.assign("the cluster is not in the fleet"_ctv);
        return false;
      }
      String identity = {};
      identity.assignItoh(member->clusterUUID);
      MothershipProdigyCluster cluster = {};
      if (!openClusterRegistry().getClusterByIdentity(identity, cluster, &failure))
      {
        if (failure.equal("record not found"_ctv)) failure.assign("this Mothership has no record of the cluster"_ctv);
        return false;
      }
      MothershipSocket& socket = owner->socket;
      socket.close();
      if (!socket.configureCluster(cluster, &failure)) return false;
      socket.setRemoteIOTimeoutMs(timeoutMs);
      if (socket.connect() == 0) return true;
      failure = socket.connectFailureDetail();
      if (failure.empty()) failure.assign("the cluster cannot be reached"_ctv);
      return false;
    }

    String unanswered(void) const
    {
      const String& detail = owner->socket.ioFailureDetail();
      return detail.empty() ? String("the cluster did not answer"_ctv) : detail;
    }

    template <typename Response>
    bool receive(MothershipTopic topic, Response& reply, String& failure)
    {
      MothershipSocket& socket = owner->socket;
      // A catalogue can be longer than the default number of receives.
      Message *response = socket.send() ? socket.recvExpectedTopic(topic, 4096) : nullptr;
      bool ok = response != nullptr;
      if (!ok) failure = unanswered();
      else
      {
        uint8_t *args = response->args;
        String serialized = {};
        ok = ProdigyIngressValidation::extractVariableStringView(args, response->terminal(), serialized) && args == response->terminal() &&
             BitseryEngine::deserializeSafe(serialized, reply);
        if (!ok) failure.assign("the cluster's answer cannot be read"_ctv);
      }
      socket.close();
      return ok;
    }
  };

  static bool fleetTarget(const char *target)
  {
    return std::strcmp(target, "fleet") == 0;
  }

  // The fleet's own ID for a name. While a plan for the fleet is prepared, every
  // name in it is resolved here and no single cluster is asked.
  bool resolvesNamesInFleet = false;

  bool resolveFleetApplicationID(const ApplicationIDReserveRequest& request, ApplicationIDReserveResponse& response)
  {
    response = {};
    response.applicationName.assign(request.applicationName);
    String failure = {};
    if (request.createIfMissing) response.success = reserveFleetApplicationName(request.applicationName, response.applicationID, failure);
    else
    {
      MothershipFleetRecord record = {};
      if (openClusterRegistry().loadFleet(record, &failure))
      {
        response.applicationID = record.applicationID(request.applicationName);
        response.success = response.applicationID != 0;
      }
    }
    if (failure.equal("record not found"_ctv)) failure.assign("there is no fleet; run createFleet first"_ctv);
    response.failure.assign(failure);
    return true;
  }

  bool findFleetApplication(const char *name, uint16_t& applicationID, String& failure)
  {
    ApplicationIDReserveRequest request = {};
    ApplicationIDReserveResponse response = {};
    request.applicationName.assign(name);
    request.createIfMissing = false;
    (void)resolveFleetApplicationID(request, response);
    applicationID = response.applicationID;
    if (response.success) return true;
    if (response.failure.empty()) failure.snprintf<"the fleet has no application {}"_ctv>(request.applicationName);
    else failure.assign(response.failure);
    return false;
  }

  // deploy fleet [plan] [container image]
  void runDeployToFleet(int argc, char *argv[])
  {
    bool discardsData = false;
    for (int index = 3; index < argc; ++index)
    {
      if (discardsData || std::strcmp(argv[index], "--discard-data") != 0) continue;
      discardsData = true;
      for (int next = index; next + 1 < argc; ++next) argv[next] = argv[next + 1];
      --argc;
      --index;
    }
    MothershipDeployWait wait = MothershipDeployWait::targetDefault;
    uint32_t waitSeconds = 0;
    if (!mothershipParseDeployWait(argc, argv, wait, waitSeconds))
    {
      basics_log("usage: deploy fleet [json|-|@path] [path to container blob] [--submit-only|--wait[=seconds]] [--discard-data]\n");
      exit(EXIT_FAILURE);
    }
    auto refuse = [](const String& reason) {
      String text = {};
      text.assign(reason);
      basics_log("deploy failed: %s\n", text.c_str());
      exit(EXIT_FAILURE);
    };

    MothershipFleetDeploy::Request request = {};
    String containerPath = {}, failure = {};
    bool ignored = false;
    if (!prepareDeploymentPlan(argv[0], argv[1], argv[2], request.plan, containerPath, ignored, failure, true, nullptr, nullptr, &request.scope,
                               &request.applicationName)) refuse(failure.empty() ? String("deployment request rejected"_ctv) : failure);
    if (!mothershipValidateDiscombobulatorContainerBlobContract(containerPath, &failure))
    {
      String reason = {};
      reason.snprintf<"container artifact rejected: {}"_ctv>(failure);
      refuse(reason);
    }
    if (!prodigyComputeFileSHA256Hex(containerPath, request.artifactSHA256, &request.artifactBytes, &failure)) refuse(failure);
    request.readArtifact = [&](String& artifact, String& why) {
      artifact.reset();
      Filesystem::openReadAtClose(-1, containerPath, artifact);
      String digest = {};
      if (artifact.size() == request.artifactBytes && prodigyComputeSHA256Hex(artifact, digest, &why) && digest.equals(request.artifactSHA256)) return true;
      if (why.empty()) why.assign("the container image changed while it was deployed"_ctv);
      return false;
    };
    request.discardsData = discardsData;
    request.wait = wait != MothershipDeployWait::submitOnly;
    request.waitMs = int64_t(waitSeconds) * 1000;

    basics_log("deploy assigned applicationID=%u\n", unsigned(request.plan.config.applicationID));
    FleetReleaseHost host(this);
    const MothershipFleetDeploy::Outcome outcome = MothershipFleetDeploy(host).deploy(request, failure);
    using Outcome = MothershipFleetDeploy::Outcome;
    if (outcome == Outcome::submitted) basics_log("deploy accepted=1 ready=unverified applicationID=%u\n", unsigned(request.plan.config.applicationID));
    else if (outcome == Outcome::finished) basics_log("deploy finished=1 applicationID=%u\n", unsigned(request.plan.config.applicationID));
    else refuse(failure);
  }

  [[noreturn]] static void failFleetRelease(const char *operation, String failure)
  {
    basics_log("%s success=0 failure=%s\n", operation, failure.c_str());
    exit(EXIT_FAILURE);
  }

  void upsertFleetCredentials(const ApiCredentialSetUpsertRequest& request)
  {
    String failure = {};
    uint64_t generation = 0;
    FleetReleaseHost host(this);
    if (!MothershipFleetDeploy(host).credentials(request.applicationID, request.upsertCredentials, request.removeCredentialNames, generation, failure))
      failFleetRelease("upsertApiCredentialSet", failure);
    basics_log("upsertApiCredentialSet success=1 appID=%u fleetGeneration=%llu updated=%u removed=%u\n", unsigned(request.applicationID),
               (unsigned long long)generation, unsigned(request.upsertCredentials.size()), unsigned(request.removeCredentialNames.size()));
  }

  // The authority is made here, because every cluster has to have the same one.
  // Replacing it goes the way of any other new authority in each cluster: the
  // old one is trusted until every certificate is new.
  void upsertFleetTlsAuthority(TlsVaultFactoryUpsertRequest& request, bool dropOldAuthority)
  {
    constexpr const char *operation = "upsertTlsVaultFactory";
    String failure = {};
    uint64_t generation = 0;
    ProdigyFleetAuthority authority = {};
    if (dropOldAuthority) failFleetRelease(operation, "a fleet's authority is always replaced step by step; dropOldAuthority is for one cluster"_ctv);
    if (request.mode == prodigyTlsVaultImport)
    {
      authority.scheme = request.scheme;
      authority.rootCertPem.assign(request.importRootCertPem);
      authority.rootKeyPem.assign(request.importRootKeyPem);
      authority.intermediateCertPem.assign(request.importIntermediateCertPem);
      authority.intermediateKeyPem.assign(request.importIntermediateKeyPem);
      if (request.defaultLeafValidityDays != 0) authority.defaultLeafValidityDays = request.defaultLeafValidityDays;
    }
    else if (!mothershipGenerateFleetAuthority(request.scheme, request.defaultLeafValidityDays, authority, failure)) failFleetRelease(operation, failure);
    FleetReleaseHost host(this);
    const bool ok = MothershipFleetDeploy(host).authority(request.applicationID, authority, request.mode == prodigyTlsVaultGenerate, generation, failure);
    Vault::secureClearString(authority.rootKeyPem);
    Vault::secureClearString(authority.intermediateKeyPem);
    if (!ok) failFleetRelease(operation, failure);
    basics_log("%s success=1 appID=%u fleetGeneration=%llu mode=%u\n", operation, unsigned(request.applicationID), (unsigned long long)generation, unsigned(request.mode));
  }

  // applicationReport fleet [optional application name]
  void reportFleetApplications(int argc, char *argv[])
  {
    constexpr const char *operation = "applicationReport";
    String failure = {};
    uint16_t applicationID = 0;
    if (argc > 1 && !findFleetApplication(argv[1], applicationID, failure)) failFleetRelease(operation, failure);
    FleetReleaseHost host(this);
    if (!MothershipFleetDeploy(host).report(applicationID, failure)) failFleetRelease(operation, failure);
  }

  void runWithdrawFleetApplication(int argc, char *argv[])
  {
    constexpr const char *operation = "withdrawFleetApplication";
    const bool discardsData = argc == 2 && std::strcmp(argv[1], "--discard-data") == 0;
    if (argc != 1 && !discardsData)
    {
      basics_log("usage: withdrawFleetApplication [application name] [optional --discard-data]\n");
      exit(EXIT_FAILURE);
    }
    String failure = {};
    uint16_t applicationID = 0;
    FleetReleaseHost host(this);
    if (!findFleetApplication(argv[0], applicationID, failure) || !MothershipFleetDeploy(host).withdraw(applicationID, discardsData, failure))
      failFleetRelease(operation, failure);
    basics_log("%s success=1 applicationID=%u; every cluster stops it, also one that is away when it returns\n", operation, unsigned(applicationID));
  }

  // Every cluster's machine budgets in one list. Each stays the cluster's own;
  // nothing adds them up, because a machine in one place is no room in another.
  void runFleetBudgets(int argc, char *argv[])
  {
    constexpr const char *operation = "fleetBudgets";
    (void)argv;
    if (argc != 0)
    {
      basics_log("usage: fleetBudgets\n");
      exit(EXIT_FAILURE);
    }
    MothershipFleetRecord record = {};
    String failure = {};
    if (!openClusterRegistry().loadFleet(record, &failure)) failFleet(operation, failure);
    for (const ProdigyFleetCluster& member : record.roster.clusters)
    {
      String identity = {}, name = {};
      identity.assignItoh(member.clusterUUID);
      name.assign(member.name);
      MothershipProdigyCluster cluster = {};
      OperatorMonitoring request = {}, reply = {};
      request.action = OperatorMonitoring::Action::budgets;
      failure.clear();
      bool ok = openClusterRegistry().getClusterByIdentity(identity, cluster, &failure);
      if (ok)
      {
        socket.close();
        ok = socket.configureCluster(cluster, &failure);
        socket.setRemoteIOTimeoutMs(FleetReleaseHost::requestTimeoutMs);
        ok = ok && requestTopicRoundTrip(MothershipTopic::monitorCluster, request, reply, failure);
      }
      if (!ok)
      {
        mothershipStripNonRetryableFailurePrefix(failure);
        basics_log("cluster=%s tag=%u answered=0 failure=%s\n", name.c_str(), unsigned(member.tag), failure.c_str());
        continue;
      }
      if (reply.budgets.empty()) basics_log("cluster=%s tag=%u answered=1 budgets=0\n", name.c_str(), unsigned(member.tag));
      for (OperatorMachineBudget& budget : reply.budgets)
        basics_log("cluster=%s tag=%u schema=%s machineType=%s lifetime=%s budget=%u machines=%u\n", name.c_str(), unsigned(member.tag),
                   budget.schema.c_str(), budget.providerMachineType.empty() ? "-" : budget.providerMachineType.c_str(), machineLifetimeName(budget.lifetime),
                   budget.budget, budget.machines);
    }
  }

  // The fleet has other clusters than before: a release may need another one.
  static void fleetReleasesFollowRoster(void)
  {
    MothershipFleetReleaseRegistry releases;
    if (releases.used()) (void)releases.remember(true);
  }

  // Goes on with what earlier commands left. Costs one file lookup when there
  // is nothing.
  void resumeFleetReleasesAfterCommand(void)
  {
    FleetReleaseHost host(this);
    if (!host.remembered()) return;
    MothershipClusterRegistry registry = openClusterRegistry();
    MothershipClusterRegistry::FleetLock lock = {};
    if (!registry.tryLockFleetWork(lock)) return;
    // The command's own output is complete; this must not add to it.
    std::fflush(stdout);
    const int output = ::dup(STDOUT_FILENO);
    if (output < 0) return;
    if (::dup2(STDERR_FILENO, STDOUT_FILENO) >= 0)
    {
      String failure = {};
      if (!MothershipFleetDeploy(host).resume(failure)) std::fprintf(stderr, "fleet: releases wait for a later command: %s\n", failure.c_str());
      std::fflush(stdout);
      (void)::dup2(output, STDOUT_FILENO);
    }
    ::close(output);
  }
