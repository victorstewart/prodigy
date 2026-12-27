// The fleet commands. Included inside class Mothership, whose control socket
// they use; the rules are in mothership.fleet.h.

  class FleetHooks final : public MothershipFleetHooks {
  public:

    // One look at a cluster. Nothing here waits longer for one that is away.
    static constexpr int requestTimeoutMs = 15'000;

    // A cluster that the caller's socket is already set to keeps its
    // connection.
    explicit FleetHooks(Mothership *owner, uint128_t connectedClusterUUID = 0)
        : owner(owner),
          connectedClusterUUID(connectedClusterUUID)
    {
    }

    bool loadFleet(MothershipFleetRecord& record, String& failure) override
    {
      return openClusterRegistry().loadFleet(record, &failure);
    }

    bool mutateFleet(const std::function<bool(MothershipFleetRecord& record, String& failure)>& apply, MothershipFleetRecord& stored,
                     String& failure) override
    {
      return openClusterRegistry().mutateFleet(apply, stored, &failure);
    }

    bool configureFleet(uint128_t clusterUUID, const ProdigyFleetConfigure& request, ProdigyFleetConfigure& reply, String& failure) override
    {
      if (!target(clusterUUID, failure)) return false;
      const bool ok = owner->requestTopicRoundTrip(MothershipTopic::configureFleet, request, reply, failure);
      return ok || refused(reply, failure);
    }

    bool pullFleetStatus(uint128_t clusterUUID, ProdigyFleetStatus& status, String& failure) override
    {
      return target(clusterUUID, failure) && roundTrip(MothershipTopic::pullFleetStatus, ProdigyFleetStatus {}, status, failure);
    }

    bool pullApplicationIDs(uint128_t clusterUUID, ProdigyReservedApplications& reply, String& failure) override
    {
      if (clusterUUID == connectedClusterUUID) return owner->socket.requestReservedApplications(reply, failure);
      if (!target(clusterUUID, failure)) return false;
      const bool ok = owner->requestTopicRoundTrip(MothershipTopic::pullApplicationIDs, ProdigyReservedApplications {}, reply, failure);
      return ok || refused(reply, failure);
    }

    bool reserveApplicationID(uint128_t clusterUUID, const ApplicationIDReserveRequest& request, ApplicationIDReserveResponse& reply,
                              String& failure) override
    {
      if (clusterUUID != connectedClusterUUID && !target(clusterUUID, failure)) return false;
      ApplicationIDReserveRequest copy = request;
      if (owner->socket.requestApplicationID(copy, reply)) return true;
      failure.assign("the cluster did not answer the application ID reservation"_ctv);
      return false;
    }

    int64_t nowMs(void) override
    {
      return Time::now<TimeResolution::ms>();
    }

    void wait(int64_t ms) override
    {
      std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    }

    void report(const String& line) override
    {
      String text = line;
      std::fprintf(stderr, "fleet: %s\n", text.c_str());
    }

  private:

    Mothership *owner = nullptr;
    uint128_t connectedClusterUUID = 0;

    bool target(uint128_t clusterUUID, String& failure)
    {
      String identity = {};
      identity.assignItoh(clusterUUID);
      MothershipProdigyCluster cluster = {};
      if (!openClusterRegistry().getClusterByIdentity(identity, cluster, &failure))
      {
        if (failure.equal("record not found"_ctv)) failure.assign("this Mothership has no record of the cluster"_ctv);
        return false;
      }
      owner->socket.close();
      if (!owner->socket.configureCluster(cluster, &failure)) return false;
      owner->socket.setRemoteIOTimeoutMs(requestTimeoutMs);
      return true;
    }

    template <typename Request, typename Response>
    bool roundTrip(MothershipTopic topic, const Request& request, Response& response, String& failure)
    {
      if (owner->requestTopicRoundTrip(topic, request, response, failure)) return true;
      mothershipStripNonRetryableFailurePrefix(failure);
      return false;
    }

    // An answer that says no is still an answer.
    template <typename Response>
    static bool refused(const Response& response, String& failure)
    {
      mothershipStripNonRetryableFailurePrefix(failure);
      return response.failure.size() > 0;
    }
  };

  // Goes on with what earlier fleet commands left: clusters that were away and
  // removals that still drained. Costs one file lookup when there is nothing.
  void resumeFleetAfterCommand(void)
  {
    String databasePath = {}, marker = {};
    MothershipClusterRegistry::defaultDatabasePath(databasePath);
    MothershipClusterRegistry::fleetWorkMarkerPath(databasePath, marker);
    if (::access(marker.c_str(), F_OK) != 0) return;
    MothershipClusterRegistry registry = openClusterRegistry();
    MothershipClusterRegistry::FleetLock lock = {};
    if (!registry.tryLockFleetWork(lock)) return;
    // The command's own output is complete; this must not add to it.
    std::fflush(stdout);
    const int output = ::dup(STDOUT_FILENO);
    if (output < 0) return;
    if (::dup2(STDERR_FILENO, STDOUT_FILENO) >= 0)
    {
      FleetHooks hooks(this);
      MothershipFleet(hooks).resume();
      fleetReleasesFollowRoster(); // a removal may have ended here
      std::fflush(stdout);
      (void)::dup2(output, STDOUT_FILENO);
    }
    ::close(output);
  }

  [[noreturn]] static void failFleet(const char *operation, String failure)
  {
    if (failure.equal("record not found"_ctv)) failure.assign("there is no fleet; run createFleet first"_ctv);
    basics_log("%s success=0 failure=%s\n", operation, failure.c_str());
    exit(EXIT_FAILURE);
  }

  static bool parseCanonicalPrefix(const char *text, IPPrefix& prefix)
  {
    char canonical[INET6_ADDRSTRLEN + 8] = {};
    return std::strchr(text, '/') != nullptr && parseRoutablePrefixLiteral(text, prefix) && prefix.equals(prefix.canonicalized()) &&
           formatCIDRPrefix(prefix, canonical, sizeof(canonical)) && std::strcmp(text, canonical) == 0;
  }

  // A member by name or UUID, also one that only the fleet record knows.
  static bool findFleetCluster(const char *identity, ProdigyFleetCluster& cluster, String& failure)
  {
    MothershipFleetRecord record = {};
    if (!openClusterRegistry().loadFleet(record, &failure)) return false;
    String name = {};
    name.assign(identity);
    uint128_t clusterUUID = 0;
    (void)prodigyParseCanonicalHex128(name, clusterUUID);
    for (const ProdigyFleetCluster& candidate : record.roster.clusters)
    {
      if (!candidate.name.equals(name) && candidate.clusterUUID != clusterUUID) continue;
      cluster = candidate;
      return true;
    }
    failure.snprintf<"cluster {} is not in the fleet"_ctv>(name);
    return false;
  }

  static void warnFleetKeyNotCopied()
  {
    if (MothershipSecretStore().configured() == false)
      std::fprintf(stderr, "warning: only this Mothership has the key that signs the fleet's changes; run configureSecretStore to keep a copy\n");
  }

  void printFleetChange(const char *operation, const ProdigyFleetCluster& cluster)
  {
    MothershipFleetRecord record = {};
    String failure = {}, name = {};
    name.assign(cluster.name);
    if (!openClusterRegistry().loadFleet(record, &failure)) failFleet(operation, failure);
    fleetReleasesFollowRoster();
    uint32_t waiting = 0;
    for (const MothershipFleetMember& member : record.members) waiting += member.heldGeneration < record.roster.generation;
    const ProdigyFleetCluster *current = record.roster.findUUID(cluster.clusterUUID);
    basics_log("%s success=1 cluster=%s tag=%u state=%s rosterGeneration=%llu clustersNotTold=%u\n", operation, name.c_str(), unsigned(cluster.tag),
               current ? prodigyFleetClusterStateName(current->state) : "removed", (unsigned long long)record.roster.generation, waiting);
    warnFleetKeyNotCopied();
  }

  void runCreateFleet(int argc, char *argv[])
  {
    constexpr const char *operation = "createFleet";
    if (argc < 1 || argc > 2)
    {
      basics_log("usage: createFleet [canonical public IPv6 /40] [optional canonical shared IPv4 prefix, /24 or larger]\n");
      exit(EXIT_FAILURE);
    }
    IPPrefix aggregate = {}, sharedIPv4 = {};
    String failure = {};
    if (!parseCanonicalPrefix(argv[0], aggregate) || !prodigyFleetAggregateValid(aggregate))
      failFleet(operation, "the fleet needs a canonical public IPv6 /40"_ctv);
    if (argc == 2 && (!parseCanonicalPrefix(argv[1], sharedIPv4) || sharedIPv4.network.is6))
      failFleet(operation, "the shared IPv4 prefix is not canonical"_ctv);
    MothershipFleetRecord record = {};
    bool created = false;
    if (!openClusterRegistry().createFleet(aggregate, sharedIPv4, record, created, &failure)) failFleet(operation, failure);
    String fleetUUID = {};
    fleetUUID.assignItoh(record.roster.fleetUUID);
    basics_log("createFleet success=1 created=%u fleetUUID=%s aggregate=%s\n", unsigned(created), fleetUUID.c_str(), argv[0]);
    if (created) warnFleetKeyNotCopied();
  }

  // Nothing of the cluster may already use the addresses that its gateway and
  // fleet link take.
  bool requireFleetAddressesFree(const MothershipProdigyCluster& cluster, const IPPrefix& reserved, String& failure)
  {
    if (cluster.managementEndpoint.configured())
    {
      IPAddress address = {};
      address.is6 = true;
      std::memcpy(address.v6, cluster.managementEndpoint.address.data(), 16);
      if (reserved.containsAddress(address))
      {
        failure.assign("the cluster's management endpoint is in the last /64 of its slice, which the fleet needs"_ctv);
        return false;
      }
    }
    RoutableSubnetRegistryReport subnets = {};
    if (!readRoutableSubnets(cluster, subnets, failure))
    {
      if (failure.empty()) failure.assign("the cluster's prefixes cannot be read"_ctv);
      return false;
    }
    for (const DistributableExternalSubnet& subnet : subnets.subnets)
    {
      if (subnet.subnet.cidr < 64 || !reserved.containsAddress(subnet.subnet.network)) continue;
      failure.snprintf<"prefix {} is in the last /64 of the cluster's slice, which the fleet needs; unregister it first"_ctv>(subnet.name);
      return false;
    }
    RoutableResourceLeaseReport leases = {};
    if (!readRoutableResourceLeases(cluster, leases, failure)) return false;
    for (const RoutableResourceLease& lease : leases.leases)
    {
      if (lease.address.isNull() || !reserved.containsAddress(lease.address)) continue;
      String address = {};
      (void)ClusterMachine::renderIPAddressLiteral(lease.address, address);
      failure.snprintf<"address {} is in the last /64 of the cluster's slice, which the fleet needs; application {itoa} uses it"_ctv>(address, uint32_t(lease.owner.applicationID));
      return false;
    }
    const bool advertised = std::any_of(subnets.subnets.begin(), subnets.subnets.end(), [&](const DistributableExternalSubnet& subnet) {
      return subnet.subnet.cidr <= 48 && subnet.subnet.containsAddress(reserved.network);
    });
    if (!advertised)
      std::fprintf(stderr, "warning: cluster %s has no registered prefix that holds its slice, so the others cannot reach it until its /48 is routed to it\n",
                   String(cluster.name).c_str());
    return true;
  }

  bool readRoutableResourceLeases(const MothershipProdigyCluster& cluster, RoutableResourceLeaseReport& report, String& failure)
  {
    report = {};
    socket.close();
    if (!socket.configureCluster(cluster, &failure)) return false;
    Message *response = nullptr;
    if (socket.ensureConnected())
    {
      Message::construct(socket.wBuffer, MothershipTopic::pullRoutableResourceLeases);
      if (socket.send()) response = socket.recvExpectedTopic(MothershipTopic::pullRoutableResourceLeases, 1024);
    }
    String encoded = {};
    bool valid = false;
    if (response != nullptr)
    {
      uint8_t *args = response->args;
      valid = ProdigyIngressValidation::extractVariableStringView(args, response->terminal(), encoded) && args == response->terminal() &&
              BitseryEngine::deserializeSafe(encoded, report) && report.success;
    }
    socket.close();
    if (!valid) failure.assign("the cluster's address leases cannot be read"_ctv);
    return valid;
  }

  void runAddFleetCluster(int argc, char *argv[])
  {
    constexpr const char *operation = "addFleetCluster";
    MothershipFleetJoin join = {};
    bool usable = argc >= 1;
    for (int index = 1; usable && index < argc; ++index)
    {
      if (std::strcmp(argv[index], "--hold") == 0 && !join.hold) join.hold = true;
      else if (std::strcmp(argv[index], "--path-mtu") == 0 && index + 1 < argc) usable = parsePathMTU(argv[++index], join.pathMTU);
      else usable = false;
    }
    if (!usable)
    {
      basics_log("usage: addFleetCluster [clusterName|clusterUUID] [optional --hold] [optional --path-mtu bytes]\n");
      exit(EXIT_FAILURE);
    }
    String failure = {}, identity = {};
    identity.assign(argv[0]);
    MothershipProdigyCluster cluster = {};
    MothershipFleetRecord record = {};
    if (!openClusterRegistry().getClusterByIdentity(identity, cluster, &failure))
    {
      if (failure.equal("record not found"_ctv)) failure.snprintf<"cluster {} is not registered on this Mothership"_ctv>(identity);
      failFleet(operation, failure);
    }
    if (!lockClusterForMutation(cluster, failure) || !openClusterRegistry().loadFleet(record, &failure)) failFleet(operation, failure);
    if (!cluster.environmentConfigured) failFleet(operation, "cluster creation has not finished"_ctv);
    join.clusterUUID = cluster.clusterUUID;
    join.name.assign(cluster.name);
    join.tag = cluster.datacenterFragment;
    FleetHooks hooks(this);
    MothershipFleet fleet(hooks);
    if (record.member(cluster.clusterUUID) == nullptr)
    {
      IPPrefix reserved = {};
      if (!prodigyFleetReservedSubnet(record.roster.aggregate, join.tag, reserved)) failFleet(operation, "the cluster has no usable datacenter tag"_ctv);
      if (!requireFleetAddressesFree(cluster, reserved, failure)) failFleet(operation, failure);
    }
    if (!fleet.add(join, failure)) failFleet(operation, failure);
    ProdigyFleetCluster added = {};
    if (!findFleetCluster(argv[0], added, failure)) failFleet(operation, failure);
    printFleetChange(operation, added);
  }

  static bool parsePathMTU(const char *text, uint16_t& pathMTU)
  {
    const char *end = text + std::strlen(text);
    const auto parsed = std::from_chars(text, end, pathMTU);
    return parsed.ec == std::errc() && parsed.ptr == end;
  }

  void runServeFleetCluster(int argc, char *argv[])
  {
    constexpr const char *operation = "serveFleetCluster";
    if (argc != 1)
    {
      basics_log("usage: serveFleetCluster [clusterName|clusterUUID]\n");
      exit(EXIT_FAILURE);
    }
    String failure = {};
    ProdigyFleetCluster cluster = {};
    FleetHooks hooks(this);
    if (!findFleetCluster(argv[0], cluster, failure) || !MothershipFleet(hooks).serve(cluster.clusterUUID, failure)) failFleet(operation, failure);
    printFleetChange(operation, cluster);
  }

  void runDrainFleetCluster(int argc, char *argv[])
  {
    constexpr const char *operation = "drainFleetCluster";
    const bool force = argc == 2 && std::strcmp(argv[1], "--force") == 0;
    if (argc != 1 && !force)
    {
      basics_log("usage: drainFleetCluster [clusterName|clusterUUID] [optional --force]\n");
      exit(EXIT_FAILURE);
    }
    String failure = {};
    ProdigyFleetCluster cluster = {};
    FleetHooks hooks(this);
    if (!findFleetCluster(argv[0], cluster, failure) || !MothershipFleet(hooks).drain(cluster.clusterUUID, force, failure)) failFleet(operation, failure);
    printFleetChange(operation, cluster);
  }

  void runSetFleetClusterPathMTU(int argc, char *argv[])
  {
    constexpr const char *operation = "setFleetClusterPathMTU";
    uint16_t pathMTU = 0;
    if (argc != 2 || !parsePathMTU(argv[1], pathMTU))
    {
      basics_log("usage: setFleetClusterPathMTU [clusterName|clusterUUID] [bytes]\n");
      exit(EXIT_FAILURE);
    }
    String failure = {};
    ProdigyFleetCluster cluster = {};
    FleetHooks hooks(this);
    if (!findFleetCluster(argv[0], cluster, failure) || !MothershipFleet(hooks).setPathMTU(cluster.clusterUUID, pathMTU, failure)) failFleet(operation, failure);
    printFleetChange(operation, cluster);
  }

  void runSetFleetSharedIPv4(int argc, char *argv[])
  {
    constexpr const char *operation = "setFleetSharedIPv4";
    IPPrefix prefix = {};
    if (argc != 1 || (std::strcmp(argv[0], "none") != 0 && (!parseCanonicalPrefix(argv[0], prefix) || prefix.network.is6)))
    {
      basics_log("usage: setFleetSharedIPv4 [canonical IPv4 prefix, /24 or larger|none]\n");
      exit(EXIT_FAILURE);
    }
    String failure = {};
    FleetHooks hooks(this);
    if (!MothershipFleet(hooks).setSharedIPv4(prefix, failure)) failFleet(operation, failure);
    basics_log("setFleetSharedIPv4 success=1 prefix=%s\n", argv[0]);
  }

  void runRemoveFleetCluster(int argc, char *argv[])
  {
    constexpr const char *operation = "removeFleetCluster";
    constexpr int64_t longestMs = 30 * 60 * 1000;
    bool force = false, now = false, usable = argc >= 1;
    for (int index = 1; usable && index < argc; ++index)
    {
      if (std::strcmp(argv[index], "--force") == 0 && !force) force = true;
      else if (std::strcmp(argv[index], "--now") == 0 && !now) now = true;
      else usable = false;
    }
    if (!usable)
    {
      basics_log("usage: removeFleetCluster [clusterName|clusterUUID] [optional --force] [optional --now]\n");
      exit(EXIT_FAILURE);
    }
    String failure = {}, reason = {};
    ProdigyFleetCluster cluster = {};
    if (!findFleetCluster(argv[0], cluster, failure)) failFleet(operation, failure);
    FleetHooks hooks(this);
    MothershipFleet fleet(hooks);
    if (!fleet.remove(cluster.clusterUUID, force, now, failure)) failFleet(operation, failure);
    MothershipFleetRemoval removal = MothershipFleetRemoval::finished;
    if (!now && !fleet.awaitRemoval(cluster.clusterUUID, longestMs, removal, reason, failure)) failFleet(operation, failure);
    printFleetChange(operation, cluster);
    if (removal != MothershipFleetRemoval::finished)
      basics_log("removeFleetCluster removed=0 waitingFor=\"%s\"; any later command goes on with it\n", reason.c_str());
  }

  static void fleetTagList(const ProdigyFleetRoster& roster, std::string& text)
  {
    for (uint32_t tag = 1; tag <= UINT8_MAX; ++tag)
      if (roster.retired(uint8_t(tag))) text += (text.empty() ? "" : ",") + std::to_string(tag);
    if (text.empty()) text = "none";
  }

  void runFleetStatus(int argc, char *argv[])
  {
    constexpr const char *operation = "fleetStatus";
    if (argc != 0)
    {
      basics_log("usage: fleetStatus\n");
      exit(EXIT_FAILURE);
    }
    (void)argv;
    String failure = {};
    MothershipFleetRecord record = {};
    Vector<MothershipFleetClusterView> views;
    FleetHooks hooks(this);
    if (!MothershipFleet(hooks).status(record, views, failure)) failFleet(operation, failure);
    warnFleetKeyNotCopied();
    char aggregate[INET6_ADDRSTRLEN + 8] = {}, sharedIPv4[INET6_ADDRSTRLEN + 8] = "none";
    String fleetUUID = {};
    std::string retired;
    fleetUUID.assignItoh(record.roster.fleetUUID);
    fleetTagList(record.roster, retired);
    formatCIDRPrefix(record.roster.aggregate, aggregate, sizeof(aggregate));
    if (record.roster.sharedIPv4.cidr != 0) formatCIDRPrefix(record.roster.sharedIPv4, sharedIPv4, sizeof(sharedIPv4));
    basics_log("fleetStatus success=1 fleetUUID=%s aggregate=%s sharedIPv4=%s rosterGeneration=%llu clusters=%u applications=%u retiredTags=%s\n", fleetUUID.c_str(),
               aggregate, sharedIPv4, (unsigned long long)record.roster.generation, unsigned(views.size()), unsigned(record.applications.size()), retired.c_str());
    for (MothershipFleetClusterView& view : views)
    {
      char slice[INET6_ADDRSTRLEN + 8] = {};
      IPPrefix prefix = {};
      if (prodigyFleetSlice(record.roster.aggregate, view.cluster.tag, prefix)) formatCIDRPrefix(prefix, slice, sizeof(slice));
      basics_log("  cluster=%s tag=%u slice=%s state=%s removing=%u pathMTU=%u toldGeneration=%llu answered=%u", view.cluster.name.c_str(), unsigned(view.cluster.tag),
                 slice, prodigyFleetClusterStateName(view.cluster.state), unsigned(view.member.removing), unsigned(view.cluster.pathMTU),
                 (unsigned long long)view.member.heldGeneration, unsigned(view.answered));
      if (!view.answered)
      {
        basics_log(" failure=%s\n", view.failure.c_str());
        continue;
      }
      basics_log(" rosterGeneration=%llu advertisingSlice=%u advertisingShared=%u sharedReason=\"%s\"\n", (unsigned long long)view.status.rosterGeneration,
                 unsigned(view.status.advertisingSlice), unsigned(view.status.advertisingShared), view.status.sharedReason.c_str());
      for (ProdigyFleetPeerStatus& peer : view.status.peers)
      {
        uint32_t streams = 0, copying = 0, behind = 0, waiting = 0;
        uint64_t bytes = 0, oldestMs = 0;
        for (const ProdigyFleetReplicationProgress& progress : view.status.progress)
        {
          if (progress.fromTag != view.cluster.tag || progress.toTag != peer.tag) continue;
          ++streams;
          copying += progress.state == ProdigyCousinStreamState::copying;
          behind += progress.state == ProdigyCousinStreamState::behind;
          waiting += progress.state == ProdigyCousinStreamState::waiting;
          bytes += progress.bytesBehind;
          oldestMs = std::max(oldestMs, progress.oldestWaitingMs);
        }
        const ProdigyFleetCluster *other = record.roster.find(peer.tag);
        basics_log("    peer=%s tag=%u linkUp=%u lastHeardMs=%lld rosterGeneration=%llu pairings=%u pairingsWaiting=%u streams=%u copying=%u behind=%u waiting=%u "
                   "bytesBehind=%llu oldestWaitingMs=%llu failure=%s\n",
                   other ? String(other->name).c_str() : "unknown", unsigned(peer.tag), unsigned(peer.linkUp), (long long)peer.lastHeardMs,
                   (unsigned long long)peer.rosterGeneration, peer.pairings, peer.pairingsWaiting, streams, copying, behind, waiting,
                   (unsigned long long)bytes, (unsigned long long)oldestMs, peer.lastFailure.c_str());
      }
    }
    for (MothershipFleetLeaver& leaver : record.leavers)
      basics_log("  removed=%s tag=%u notToldYet=1 failure=%s\n", leaver.name.c_str(), unsigned(leaver.tag), leaver.retry.lastFailure.c_str());
  }

  bool reserveFleetApplicationName(const String& name, uint16_t& applicationID, String& failure)
  {
    FleetHooks hooks(this);
    return MothershipFleet(hooks).reserveName(name, applicationID, failure);
  }

  // An application ID in a cluster of the fleet is the fleet's. False when the
  // cluster did not answer.
  bool exchangeFleetApplicationID(const ApplicationIDReserveRequest& request, ApplicationIDReserveResponse& response, bool& handled)
  {
    handled = false;
    const uint128_t clusterUUID = socket.configuredClusterUUID();
    String databasePath = {};
    MothershipClusterRegistry::defaultDatabasePath(databasePath);
    // A host without a registry has no fleet, and must not create one.
    if (!request.createIfMissing || clusterUUID == 0 || ::access(databasePath.c_str(), F_OK) != 0) return true;
    FleetHooks hooks(this, clusterUUID);
    String failure = {};
    if (MothershipFleet(hooks).reserveApplication(clusterUUID, request, response, handled, failure)) return true;
    basics_log("the application ID could not be reserved in the fleet: %s\n", failure.c_str());
    return false;
  }
