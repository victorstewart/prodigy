#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <iterator>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include <prodigy/containerstore.h>
#include <prodigy/dev/tests/container_store_test_root.h>
#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/mothership/mothership.daemon.h>
#include <enums/datacenter.h>
#include <networking/message.h>

static String digest(char value)
{
  String result = {};
  for (uint32_t index = 0; index < 64; ++index) result.append(value);
  return result;
}


// An admitted reseed may move its expired deadline only while its own record
// proves that no request reached a donor or the target.
static void testStatefulReseedRenewal(MothershipClusterRegistry& registry, const MothershipStatefulReseedRecord& fixture,
                                      const MothershipStatefulReseedStageRecord& stageFixture)
{
  using Record = MothershipStatefulReseedRecord;
  String failure;
  bool resumed = false;
  uint128_t nextTarget = 0x600;
  const uint64_t admittedUntil = fixture.intent.source.retainUntilMilliseconds, renewedUntil = admittedUntil + 10'000;
  auto cutFrom = [&](const ProdigyStatefulStoreSourceCut& source, uint64_t salt) {
    auto cut = source;
    cut.protocolVersion = ProdigyStatefulStoreSourceCut::manifestVersion;
    cut.response = cut.ready = true;
    cut.memberRequestUUID = 0x700 + salt; cut.cutUUID = 0x800 + salt; cut.cutGeneration = 1;
    cut.contentSHA256 = digest('a'); cut.headsSHA256 = digest('b'); cut.manifestSHA256 = digest('c');
    return cut;
  };
  auto stored = [&](uint128_t target) {
    Record record;
    bool found = false;
    assert(registry.loadStatefulReseed(target, record, found, &failure) && found);
    return record;
  };
  auto storedStage = [&](uint128_t target) {
    MothershipStatefulReseedStageRecord record;
    bool found = false;
    assert(registry.loadStatefulReseedStage(target, record, found, &failure) && found);
    return record;
  };
  // Stages and admits a two-donor reseed, exactly as reseedStatefulStore does.
  auto admit = [&](uint32_t version) {
    Record record = fixture;
    record.intent.stale.targetContainerUUID = nextTarget++;
    auto stage = stageFixture;
    stage.intent.stale.targetContainerUUID = record.intent.stale.targetContainerUUID;
    assert(registry.persistStatefulReseedStage(stage, resumed, &failure) && !resumed);
    record.manifestVersion = version;
    auto second = record.intent.source;
    second.sourceContainerUUID = 0x31a; second.requestUUID = 0x31f;
    record.donors.push_back({record.intent.source, 0, 0, 0});
    record.donors.push_back({second, 0, 0, 0});
    for (uint32_t index = 0; index < 2; ++index) {
      MothershipStatefulReseedDonorEvidence evidence;
      evidence.pairingID = 0x900 + index;
      record.donorEvidence.push_back(evidence);
    }
    record.donorsDispatched = version != Record::donorDispatchVersion;
    assert(registry.persistStatefulReseed(record, &failure));
    return record;
  };
  auto withDeadline = [&](MothershipStatefulReseedIntent intent, uint64_t deadline) {
    intent.source.retainUntilMilliseconds = deadline;
    return intent;
  };
  auto renewStage = [&](const Record& record, uint64_t deadline, uint64_t now) {
    auto stage = storedStage(record.intent.stale.targetContainerUUID);
    stage.intent.source.retainUntilMilliseconds = deadline;
    return registry.persistStatefulReseedStage(stage, resumed, &failure, now);
  };
  auto renew = [&](const Record& record, uint64_t deadline, uint64_t now) {
    Record renewed;
    return registry.renewStatefulReseed(withDeadline(record.intent, deadline), renewed, &failure, now);
  };
  auto bytes = [](Record record) { String encoded; assert(BitseryEngine::serialize(encoded, record)); return encoded; };

  {
    auto record = admit(Record::donorDispatchVersion);
    const auto target = record.intent.stale.targetContainerUUID;
    const auto before = stored(target);
    assert(mothershipStatefulReseedUntouched(before));
    // Neither step works early, out of order, for another operation, or with
    // a deadline that is itself unusable.
    assert(!renewStage(record, renewedUntil, admittedUntil - 1));
    assert(!renew(record, renewedUntil, admittedUntil));
    assert(renewStage(record, renewedUntil, admittedUntil) && resumed);
    assert(!renew(record, renewedUntil, admittedUntil - 1));
    assert(!renew(record, admittedUntil, admittedUntil));
    assert(!renew(record, admittedUntil + 3'600'001, admittedUntil));
    auto other = record;
    ++other.intent.source.operationUUID;
    assert(!renew(other, renewedUntil, admittedUntil));
    ++(other = record).intent.replacementContainerUUID;
    assert(!renew(other, renewedUntil, admittedUntil));
    // An ordinary write never moves the deadline.
    auto bypass = record;
    bypass.intent = withDeadline(record.intent, renewedUntil);
    for (auto& donor : bypass.donors) donor.source.retainUntilMilliseconds = renewedUntil;
    assert(!registry.persistStatefulReseed(bypass, &failure));
    assert(bytes(stored(target)) == bytes(before));

    // A stop between the two steps repeats either of them.
    assert(renewStage(record, renewedUntil, admittedUntil) && resumed);
    Record renewed;
    assert(registry.renewStatefulReseed(withDeadline(record.intent, renewedUntil), renewed, &failure, admittedUntil));
    auto expected = before;
    expected.intent = withDeadline(before.intent, renewedUntil);
    for (auto& donor : expected.donors) donor.source.retainUntilMilliseconds = renewedUntil;
    assert(bytes(renewed) == bytes(expected) && bytes(stored(target)) == bytes(expected));
    assert(mothershipStatefulReseedSameSessions(renewed, renewed.donors, renewed.donorEvidence));
    auto sessions = renewed.donorEvidence;
    ++sessions[1].pairingID;
    assert(!mothershipStatefulReseedSameSessions(renewed, renewed.donors, sessions));
    auto donors = renewed.donors;
    donors.pop_back();
    assert(!mothershipStatefulReseedSameSessions(renewed, donors, renewed.donorEvidence));

    // The command that still holds the old deadline can no longer dispatch.
    auto late = before;
    late.donorsDispatched = true;
    assert(!registry.persistStatefulReseed(late, &failure));
    assert(bytes(stored(target)) == bytes(expected));
    // The renewed one dispatches, and that ends every later renewal.
    renewed.donorsDispatched = true;
    assert(registry.persistStatefulReseed(renewed, &failure));
    assert(stored(target).donorsDispatched && !mothershipStatefulReseedUntouched(stored(target)));
    assert(!renewStage(record, renewedUntil + 10'000, renewedUntil));
    assert(!renew(record, renewedUntil + 10'000, renewedUntil));
    std::printf("PASS: stateful_reseed_renews_only_the_deadline_of_an_untouched_reseed\n");
  }

  {
    // An admission repeated after the first request cannot clear the mark.
    auto record = admit(Record::donorDispatchVersion);
    auto dispatched = record;
    dispatched.donorsDispatched = true;
    assert(registry.persistStatefulReseed(dispatched, &failure));
    auto repeated = record;
    assert(registry.persistStatefulReseed(repeated, &failure) && repeated.donorsDispatched);
    assert(!renewStage(record, renewedUntil, admittedUntil) && !renew(record, renewedUntil, admittedUntil));
    // One donor's cut, then the job's cut, then the dispatched authority.
    dispatched.donorEvidence[0].cut = cutFrom(dispatched.donors[0].source, 0);
    assert(registry.persistStatefulReseed(dispatched, &failure));
    assert(!renewStage(record, renewedUntil, admittedUntil) && !renew(record, renewedUntil, admittedUntil));
    dispatched.donorEvidence[1].cut = cutFrom(dispatched.donors[1].source, 1);
    dispatched.cut = dispatched.donorEvidence[0].cut;
    assert(registry.persistStatefulReseed(dispatched, &failure));
    assert(!renewStage(record, renewedUntil, admittedUntil) && !renew(record, renewedUntil, admittedUntil));
    dispatched.authorityDispatched = true;
    assert(registry.persistStatefulReseed(dispatched, &failure));
    assert(!renewStage(record, renewedUntil, admittedUntil) && !renew(record, renewedUntil, admittedUntil));
    assert(stored(record.intent.stale.targetContainerUUID).intent == record.intent);
    // A record can never claim both a cut and no request.
    auto impossible = dispatched;
    impossible.donorsDispatched = false;
    assert(!mothershipStatefulReseedRecordValid(impossible));
    std::printf("PASS: stateful_reseed_refuses_renewal_after_any_dispatch_or_cut\n");
  }

  {
    // The replacement was lost after its authority left, and the Brain ended
    // that repair: only then does it stage another operation for the member.
    auto lost = admit(Record::donorDispatchVersion);
    const auto target = lost.intent.stale.targetContainerUUID;
    lost.donorsDispatched = true;
    for (uint32_t index = 0; index < 2; ++index) lost.donorEvidence[index].cut = cutFrom(lost.donors[index].source, index);
    lost.cut = lost.donorEvidence[0].cut;
    lost.authorityDispatched = true;
    assert(registry.persistStatefulReseed(lost, &failure));
    Record next = fixture;
    next.intent.stale.targetContainerUUID = target;
    ++next.intent.source.operationUUID;
    ++next.intent.replacementContainerUUID;
    auto nextStage = storedStage(target);
    nextStage.intent.source.operationUUID = next.intent.source.operationUUID;
    nextStage.replacementContainerUUID = next.intent.replacementContainerUUID;
    assert(!registry.persistStatefulReseedStage(nextStage, resumed, &failure) && !registry.persistStatefulReseed(next, &failure));
    // The answer must name another operation and another replacement.
    auto refused = nextStage;
    refused.replacementContainerUUID = lost.intent.replacementContainerUUID;
    assert(!registry.supersedeStatefulReseedStage(refused, lost.intent.source.operationUUID, &failure));
    (refused = nextStage).replacementContainerUUID = 0;
    assert(!registry.supersedeStatefulReseedStage(refused, lost.intent.source.operationUUID, &failure));
    assert(!registry.supersedeStatefulReseedStage(nextStage, lost.intent.source.operationUUID + 9, &failure));
    assert(registry.supersedeStatefulReseedStage(nextStage, lost.intent.source.operationUUID, &failure));
    auto stray = next;
    ++stray.intent.replacementContainerUUID;
    assert(!registry.persistStatefulReseed(stray, &failure));
    assert(stored(target).intent == lost.intent);
    assert(registry.persistStatefulReseed(next, &failure) && stored(target).intent == next.intent);
    auto again = lost;
    assert(!registry.persistStatefulReseed(again, &failure));
    std::printf("PASS: stateful_reseed_follows_a_repair_that_lost_its_replacement\n");
  }

  {
    // Records of older versions do not say whether a donor was asked.
    auto record = admit(Record::donorEvidenceVersion);
    assert(stored(record.intent.stale.targetContainerUUID).donorsDispatched);
    assert(!renewStage(record, renewedUntil, admittedUntil) && !renew(record, renewedUntil, admittedUntil));
    auto claims = record;
    claims.donorsDispatched = false;
    assert(!mothershipStatefulReseedRecordValid(claims));
    std::printf("PASS: stateful_reseed_refuses_renewal_of_an_older_record\n");
  }

  {
    // Once its deadline has passed, an untouched record cannot be marked, so a
    // renewal that saw it untouched stays right.
    Record record = fixture;
    record.intent.stale.targetContainerUUID = nextTarget++;
    record.intent.source.retainUntilMilliseconds = Time::now<TimeResolution::ms>() + 100;
    record.manifestVersion = Record::donorDispatchVersion;
    record.donors.push_back({record.intent.source, 0, 0, 0});
    MothershipStatefulReseedDonorEvidence evidence;
    evidence.pairingID = 0x900;
    record.donorEvidence.push_back(evidence);
    record.donorsDispatched = false;
    assert(registry.persistStatefulReseed(record, &failure));
    ::usleep(150'000);
    auto late = record;
    late.donorsDispatched = true;
    assert(!registry.persistStatefulReseed(late, &failure));
    assert(failure == "reseed deadline expired before its first donor request"_ctv);
    assert(mothershipStatefulReseedUntouched(stored(record.intent.stale.targetContainerUUID)));
    std::printf("PASS: stateful_reseed_cannot_dispatch_after_its_deadline\n");
  }
}

// The renewal rule holds only if the command records its first donor request
// before sending it. Only a live cluster runs that path, so pin its order.
static void testStatefulReseedRecordsDispatchFirst()
{
  std::string path = __FILE__;
  const size_t root = path.rfind("/dev/tests/");
  assert(root != std::string::npos);
  path.resize(root);
  path += "/mothership/mothership.cpp";
  String source;
  Filesystem::openReadAtClose(-1, String(path.c_str()), source);
  const std::string_view text(reinterpret_cast<const char *>(source.data()), source.size());
  size_t at = text.find("bool reseedStatefulStore(MothershipStatefulReseedRecord& record");
  assert(at != std::string_view::npos);
  const size_t firstRequest = text.find("MothershipTopic::statefulStoreSourceCut", at);
  for (const char *step : {"renewStatefulReseed(intent, existing", "!resumed || !record.donorsDispatched",
                           "mothershipStatefulReseedSameSessions(record, qualified, proven)", "if (!record.donorsDispatched)",
                           "record.donorsDispatched = true;", "persistStatefulReseed(record, &failure)"})
  {
    at = text.find(step, at + 1);
    assert(at != std::string_view::npos && at < firstRequest);
  }
  std::printf("PASS: stateful_reseed_records_its_first_donor_request_before_sending_it\n");
}

static int testStatefulReseedRegistry(const char *mothership = nullptr)
{
  auto directory = (std::filesystem::temp_directory_path() / "prodigy-stateful-reseed-XXXXXX").string();
  assert(::mkdtemp(directory.data()) != nullptr);
  // A mothership command leaves its daemon serving this state directory, so a
  // run that invokes one reaches the stores through that same daemon.
  if (mothership)
  {
    assert(::setenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH", directory.c_str(), 1) == 0);
    MothershipDaemon::installClient(mothership);
  }
  const auto registryPath = directory + "/clusters";
  String path(registryPath.c_str()), failure;
  auto registry = std::make_unique<MothershipClusterRegistry>(path);
  MothershipStatefulReseedRecord reseed;
  auto& recovery = reseed.intent;
  recovery.stale.targetClusterUUID = 0x310;
  recovery.stale.targetDeploymentID = (uint64_t(3) << 48) | 1;
  recovery.stale.targetContainerUUID = 0x311;
  recovery.stale.applicationID = 3;
  recovery.stale.storeKind = DeploymentIdentityStoreKind::kv;
  recovery.stale.shardGroup = 1; recovery.stale.nShardGroups = 3;
  recovery.replacementDeploymentID = recovery.stale.targetDeploymentID;
  recovery.replacementContainerUUID = 0x312;
  recovery.replacementPlanSHA256 = digest('d');
  recovery.seedGeneration = 2;
  auto& donor = recovery.source;
  donor.operationUUID = 0x316; donor.requestUUID = 0x317;
  donor.sourceClusterUUID = recovery.stale.targetClusterUUID;
  donor.sourceDeploymentID = recovery.stale.targetDeploymentID;
  donor.sourceContainerUUID = 0x319; donor.applicationID = 3;
  donor.storeKind = DeploymentIdentityStoreKind::kv;
  donor.shardGroup = 1; donor.nShardGroups = 3;
  donor.retainUntilMilliseconds = Time::now<TimeResolution::ms>() + 30'000;
  assert(mothershipStatefulReseedRecordValid(reseed));
  auto missingCommitments = reseed;
  missingCommitments.manifestVersion = MothershipStatefulReseedRecord::donorEvidenceVersion;
  missingCommitments.donors.push_back({donor, 0, 0, 0});
  assert(!mothershipStatefulReseedRecordValid(missingCommitments));

  // A reseed from several donors keeps each donor's cut as it arrives, so a
  // later donor or a resumed command still has the earlier ones.
  {
    auto pool = missingCommitments;
    pool.intent.stale.targetContainerUUID = 0x511;
    auto second = donor;
    second.sourceContainerUUID = 0x31a; second.requestUUID = 0x31f;
    pool.donors.push_back({second, 0, 0, 0});
    for (uint32_t index = 0; index < 2; ++index) {
      MothershipStatefulReseedDonorEvidence evidence;
      evidence.pairingID = 0x900 + index;
      pool.donorEvidence.push_back(evidence);
    }
    const auto admittedPool = pool;
    auto cutFrom = [&](const ProdigyStatefulStoreSourceCut& source, uint64_t salt) {
      auto cut = source;
      cut.protocolVersion = ProdigyStatefulStoreSourceCut::manifestVersion;
      cut.response = cut.ready = true;
      cut.memberRequestUUID = 0x500 + salt; cut.cutUUID = 0x600 + salt; cut.cutGeneration = 1;
      cut.contentSHA256 = digest('a'); cut.headsSHA256 = digest('b'); cut.manifestSHA256 = digest('c');
      return cut;
    };
    auto storedPool = [&]() {
      MothershipStatefulReseedRecord stored;
      bool found = false;
      assert(registry->loadStatefulReseed(pool.intent.stale.targetContainerUUID, stored, found, &failure) && found);
      return stored;
    };
    assert(registry->persistStatefulReseed(pool, &failure));
    pool.donorEvidence[0].cut = cutFrom(donor, 0);
    assert(registry->persistStatefulReseed(pool, &failure));
    assert(pool.donorEvidence[0].cut == cutFrom(donor, 0) && !pool.cut.protocolVersion);
    assert(storedPool().donorEvidence[0].cut == cutFrom(donor, 0));
    auto resumedPool = admittedPool;
    assert(registry->persistStatefulReseed(resumedPool, &failure));
    assert(resumedPool.donorEvidence[0].cut == cutFrom(donor, 0));
    auto changedCut = pool;
    ++changedCut.donorEvidence[0].cut.cutGeneration;
    assert(!registry->persistStatefulReseed(changedCut, &failure));
    pool.donorEvidence[1].cut = cutFrom(second, 1);
    pool.cut = pool.donorEvidence[0].cut;
    assert(registry->persistStatefulReseed(pool, &failure));
    ProdigyStatefulStoreSeedAuthority poolAuthority;
    assert(mothershipStatefulReseedAuthority(storedPool(), poolAuthority) && poolAuthority.candidateAuthorizations.size() == 2);
    std::printf("PASS: stateful_reseed_keeps_each_donor_cut\n");
  }

  // The retired cross-cluster route and gateway slots must stay zero.
  auto localWithRoute = recovery; localWithRoute.seedRouteUUID = 0x31b;
  assert(!mothershipStatefulReseedIntentValid(localWithRoute));
  auto localWithGateway = recovery; localWithGateway.targetGatewayMachineUUID = 0x314;
  assert(!mothershipStatefulReseedIntentValid(localWithGateway));
  auto foreignDonor = recovery; foreignDonor.source.sourceClusterUUID = 0x318;
  assert(!mothershipStatefulReseedIntentValid(foreignDonor));
  auto localSelfSeed = recovery; localSelfSeed.source.sourceContainerUUID = localSelfSeed.stale.targetContainerUUID;
  assert(!mothershipStatefulReseedIntentValid(localSelfSeed));
  auto legacyGraph = recovery;
  legacyGraph.stale.applicationID = 2; legacyGraph.stale.storeKind = DeploymentIdentityStoreKind::graph;
  legacyGraph.stale.targetDeploymentID = (uint64_t(2) << 48) | 1; legacyGraph.replacementDeploymentID = legacyGraph.stale.targetDeploymentID;
  legacyGraph.source.applicationID = 2; legacyGraph.source.storeKind = DeploymentIdentityStoreKind::graph; legacyGraph.source.sourceDeploymentID = legacyGraph.stale.targetDeploymentID;
  assert(!mothershipStatefulReseedIntentValid(legacyGraph));
  MothershipStatefulReseedRecord localRecord; localRecord.intent = recovery;
  localRecord.cut = recovery.source; localRecord.cut.response = localRecord.cut.ready = true;
  localRecord.cut.memberRequestUUID = 0x31c; localRecord.cut.cutUUID = 0x31d; localRecord.cut.cutGeneration = 1;
  localRecord.cut.contentSHA256 = digest('a'); localRecord.cut.headsSHA256 = digest('b');
  ProdigyStatefulStoreSeedAuthority localAuthority;
  assert(mothershipStatefulReseedAuthority(localRecord, localAuthority) &&
      localAuthority.protocolVersion == ProdigyStatefulStoreSeedAuthority::localSourceCutVersion &&
      localAuthority.sourceClusterUUID == localAuthority.targetClusterUUID && !localAuthority.seedRouteUUID);
  ProdigyStatefulStoreReceipt localReceipt;
  localReceipt.protocolVersion = ProdigyStatefulStoreReceipt::localSourceCutVersion;
  localReceipt.localContainerUUID = localAuthority.targetContainerUUID;
  localReceipt.localClusterUUID = localAuthority.targetClusterUUID;
  localReceipt.deploymentID = localAuthority.targetDeploymentID;
  localReceipt.storeKind = localAuthority.storeKind; localReceipt.shardGroup = localAuthority.shardGroup;
  localReceipt.nShardGroups = localAuthority.nShardGroups; localReceipt.writable = true;
  localReceipt.siblingSessionUUID = 0x31e; localReceipt.siblingSessionGeneration = localAuthority.seedGeneration;
  localReceipt.siblingSessionHealthy = true; localReceipt.seededFromClusterUUID = localAuthority.sourceClusterUUID;
  localReceipt.seededFromContainerUUID = localAuthority.sourceContainerUUID;
  localReceipt.seedGeneration = localAuthority.seedGeneration; localReceipt.seedFixtureSHA256 = localAuthority.fixtureSHA256;
  localReceipt.appliedWatermarkSHA256 = digest('c');
  localReceipt.sourceContentWatermarkSHA256 = localReceipt.materializedContentSHA256 = localAuthority.sourceContentWatermarkSHA256;
  localReceipt.sourceCatchupWatermarkSHA256 = localReceipt.materializedHeadsSHA256 = localAuthority.sourceCatchupWatermarkSHA256;
  localReceipt.operationUUID = localAuthority.operationUUID;
  localReceipt.sourceBaselineOperationUUID = localAuthority.sourceBaselineOperationUUID;
  localReceipt.sourceRequestUUID = localAuthority.sourceRequestUUID;
  localReceipt.sourceMemberRequestUUID = localAuthority.sourceMemberRequestUUID;
  localReceipt.sourceDeploymentID = localAuthority.sourceDeploymentID;
  localReceipt.cutUUID = localAuthority.cutUUID; localReceipt.cutGeneration = localAuthority.cutGeneration;
  localReceipt.sourceCutScope = localAuthority.sourceCutScope;
  localReceipt.retainUntilMilliseconds = localAuthority.retainUntilMilliseconds;
  localReceipt.cutMaterialized = localReceipt.committedHeadsDominateCut = true;
  assert(prodigyStatefulStoreReceiptMatchesSourceCutAuthority(localReceipt, localAuthority));
  localReceipt.seedRouteUUID = 0x31f;
  assert(!prodigyStatefulStoreReceiptMatchesSourceCutAuthority(localReceipt, localAuthority));
  localReceipt.seedRouteUUID = 0;
  auto query = mothershipStatefulReseedStagingQuery(recovery);
  assert(prodigyStatefulStoreReseedValid(query) && query.checksBootstrap() && !query.staged &&
         query.targetContainerUUID == recovery.replacementContainerUUID && query.shardGroup == 1 && query.nShardGroups == 3);
  auto response = query;
  response.staged = response.response = true;
  String encodedStaging;
  ProdigyStatefulStoreReseed decodedStaging;
  assert(prodigyStatefulStoreReseedValid(response) && BitseryEngine::serialize(encodedStaging, response) &&
         encodedStaging.size() <= 128 && BitseryEngine::deserializeSafe(encodedStaging, decodedStaging) &&
         decodedStaging == response && !prodigyStatefulStoreReseedValid(decodedStaging, true));
  auto retirement = mothershipStatefulReseedRetirementQuery(recovery);
  assert(prodigyStatefulStoreReseedValid(retirement) && retirement.retiresMember() && !retirement.completed &&
      retirement.targetContainerUUID == recovery.replacementContainerUUID);
  auto retirementResponse = retirement; retirementResponse.response = retirementResponse.completed = true;
  String encodedRetirement; ProdigyStatefulStoreReseed decodedRetirement;
  assert(prodigyStatefulStoreReseedValid(retirementResponse) && BitseryEngine::serialize(encodedRetirement, retirementResponse) &&
      BitseryEngine::deserializeSafe(encodedRetirement, decodedRetirement) && decodedRetirement == retirementResponse);
  localRecord.authorityDispatched = true; localRecord.receipt = localReceipt; localRecord.retirementConfirmed = true;
  assert(mothershipStatefulReseedRecordValid(localRecord));
  auto prematureRetirement = localRecord; prematureRetirement.receipt = {.protocolVersion = 0};
  assert(!mothershipStatefulReseedRecordValid(prematureRetirement));
  query.bootstrapOperationUUID = 0;
  assert(!prodigyStatefulStoreReseedValid(query));
  auto memberStage = recovery.stale;
  memberStage.protocolVersion = memberStage.memberStageVersion;
  memberStage.bootstrapSourceClusterUUID = recovery.source.sourceClusterUUID;
  memberStage.bootstrapOperationUUID = recovery.source.operationUUID;
  memberStage.bootstrapSeedGeneration = recovery.seedGeneration;
  assert(prodigyStatefulStoreReseedValid(memberStage));
  auto memberPending = memberStage; memberPending.response = true;
  assert(prodigyStatefulStoreReseedValid(memberPending) && !memberPending.staged && !memberPending.replacementContainerUUID);
  auto memberReady = memberPending; memberReady.staged = true; memberReady.replacementContainerUUID = recovery.replacementContainerUUID;
  assert(prodigyStatefulStoreReseedValid(memberReady));
  ++memberReady.replacementContainerUUID;
  assert(prodigyStatefulStoreReseedValid(memberReady));
  auto stagedAsStale = recovery; stagedAsStale.stale = memberStage;
  assert(!mothershipStatefulReseedIntentValid(stagedAsStale));
  auto retirementAsStale = recovery; retirementAsStale.stale = retirement;
  assert(!mothershipStatefulReseedIntentValid(retirementAsStale));
  MothershipStatefulReseedStageRecord stage;
  stage.intent.stale = recovery.stale;
  stage.intent.source = recovery.source;
  stage.intent.replacementDeploymentID = recovery.stale.targetDeploymentID;
  stage.intent.seedGeneration = recovery.seedGeneration;
  DeploymentPlan plan;
  plan.config.applicationID = recovery.stale.applicationID;
  plan.config.versionID = 1;
  plan.config.type = ApplicationType::stateful;
  plan.isStateful = true;
  plan.stateful.writerMode = StatefulWriterMode::allMasters;
  assert(BitseryEngine::serialize(stage.intent.replacementPlan, plan));
  assert(prodigyComputeSHA256Hex(stage.intent.replacementPlan, stage.intent.replacementPlanSHA256));
  recovery.replacementPlanSHA256 = stage.intent.replacementPlanSHA256;
  bool resumed = false;
  assert(registry->persistStatefulReseedStage(stage, resumed, &failure) && !resumed);

  // Each target keeps its own reseed records. A key that collapses to its
  // literal prefix would let one target's stage overwrite another's.
  {
    const String recordKey = MothershipClusterRegistry::statefulReseedRecordKey(recovery.stale.targetContainerUUID);
    const String stageKey = MothershipClusterRegistry::statefulReseedStageKey(recovery.stale.targetContainerUUID);
    assert(recordKey.size() > "stateful-reseed:"_ctv.size());
    assert(stageKey.size() > "stateful-reseed-stage:"_ctv.size());
    assert(!(recordKey == MothershipClusterRegistry::statefulReseedRecordKey(0x411)));
    assert(!(stageKey == MothershipClusterRegistry::statefulReseedStageKey(0x411)));
    auto otherStage = stage;
    otherStage.intent.stale.targetContainerUUID = 0x411;
    assert(registry->persistStatefulReseedStage(otherStage, resumed, &failure) && !resumed);
    MothershipStatefulReseedStageRecord loaded;
    bool loadedFound = false;
    assert(registry->loadStatefulReseedStage(recovery.stale.targetContainerUUID, loaded, loadedFound, &failure) &&
           loadedFound && loaded.intent == stage.intent);
    assert(registry->loadStatefulReseedStage(0x411, loaded, loadedFound, &failure) &&
           loadedFound && loaded.intent == otherStage.intent);
    std::printf("PASS: stateful_reseed_records_are_keyed_per_target\n");
  }

  // The expired attempt can have reached Brain before its reply was lost.
  const uint64_t expiredAt = stage.intent.source.retainUntilMilliseconds;
  auto renewedStage = stage;
  renewedStage.intent.source.retainUntilMilliseconds += 10'000;
  assert(!registry->persistStatefulReseedStage(renewedStage, resumed, &failure, expiredAt - 1));
  auto changedOperation = renewedStage;
  ++changedOperation.intent.source.operationUUID;
  assert(!registry->persistStatefulReseedStage(changedOperation, resumed, &failure, expiredAt));
  registry.reset();
  registry = std::make_unique<MothershipClusterRegistry>(path);
  assert(registry->persistStatefulReseedStage(renewedStage, resumed, &failure, expiredAt) && resumed);
  assert(!renewedStage.replacementContainerUUID);
  auto lateStageReply = stage;
  lateStageReply.replacementContainerUUID = recovery.replacementContainerUUID;
  assert(!registry->persistStatefulReseedStage(lateStageReply, resumed, &failure, expiredAt));
  stage = std::move(renewedStage);
  auto invalidStage = stage;
  invalidStage.intent.stale = memberStage;
  assert(!registry->persistStatefulReseedStage(invalidStage, resumed, &failure));
  invalidStage = stage;
  invalidStage.replacementContainerUUID = recovery.stale.targetContainerUUID;
  assert(!registry->persistStatefulReseedStage(invalidStage, resumed, &failure));
  stage.replacementContainerUUID = recovery.replacementContainerUUID;
  assert(registry->persistStatefulReseedStage(stage, resumed, &failure) && resumed);
  invalidStage = stage;
  ++invalidStage.replacementContainerUUID;
  assert(!registry->persistStatefulReseedStage(invalidStage, resumed, &failure));
  auto wrongShard = recovery;
  ++wrongShard.source.shardGroup;
  assert(!mothershipStatefulReseedIntentValid(wrongShard));
  auto heldRenewal = stage;
  heldRenewal.replacementContainerUUID = 0;
  heldRenewal.intent.source.retainUntilMilliseconds += 10'000;
  assert(registry->persistStatefulReseedStage(heldRenewal, resumed, &failure,
                                             stage.intent.source.retainUntilMilliseconds) && resumed);
  assert(heldRenewal.replacementContainerUUID == recovery.replacementContainerUUID);
  assert(!registry->persistStatefulReseed(reseed, &failure));
  stage = heldRenewal;
  donor.retainUntilMilliseconds = stage.intent.source.retainUntilMilliseconds;
  if (mothership)
  {
    // The exact held stage is durable by this point. Exercise the real CLI
    // handoff without any donor traffic or deployment lifecycle operations.
    MothershipProdigyCluster cluster = {};
    cluster.name.assign("reseed-handoff-test"_ctv);
    cluster.clusterUUID = recovery.stale.targetClusterUUID;
    cluster.deploymentMode = MothershipClusterDeploymentMode::test;
    cluster.architecture = prodigyCurrentBuildMachineArchitecture();
    cluster.test.specified = true;
    mothershipDeriveTestClusterWorkspaceRoot(cluster.clusterUUID, cluster.test.workspaceRoot);
    cluster.test.machineCount = 1;
    cluster.nBrains = 1;
    cluster.topology.version = 1;
    ClusterMachine machine = {};
    machine.uuid = 0x10000;
    machine.isBrain = true;
    machine.kind = MachineConfig::MachineKind::vm;
    machine.backing = ClusterMachineBacking::owned;
    machine.lifetime = MachineLifetime::owned;
    cluster.topology.machines.push_back(machine);
    // Member reseed is authenticated only over AEGIS. A second, TLS-profile
    // cluster proves Mothership refuses before polling for a quarantine that
    // its Neuron can never relay.
    auto tlsCluster = cluster;
    tlsCluster.name.assign("reseed-handoff-tls-test"_ctv);
    tlsCluster.clusterUUID = recovery.stale.targetClusterUUID + 0x1000;
    tlsCluster.internalTransportProfile = MothershipInternalTransportProfile::tls;
    mothershipDeriveTestClusterWorkspaceRoot(tlsCluster.clusterUUID, tlsCluster.test.workspaceRoot);
    tlsCluster.topology.machines.front().uuid = 0x10001;
    assert(registry->createCluster(tlsCluster, nullptr, &failure));
    cluster.internalTransportProfile = MothershipInternalTransportProfile::aegisX25519V1;
    assert(registry->createCluster(cluster, nullptr, &failure));
    assert(mothershipStatefulReseedControlTransportSupported(MothershipInternalTransportProfile::aegisX25519V1));
    assert(!mothershipStatefulReseedControlTransportSupported(MothershipInternalTransportProfile::tls));

    auto unbound = recovery;
    unbound.replacementContainerUUID = 0;
    unbound.replacementPlanSHA256.clear();
    String unboundBytes, expectedBoundBytes;
    assert(BitseryEngine::serialize(unboundBytes, unbound));
    assert(BitseryEngine::serialize(expectedBoundBytes, recovery));
    const auto input = directory + "/unbound.bin";
    const auto mismatchedInput = directory + "/mismatched-unbound.bin";
    auto mismatched = unbound;
    ++mismatched.seedGeneration;
    String mismatchedBytes;
    assert(BitseryEngine::serialize(mismatchedBytes, mismatched));
    assert(ContainerStore::atomicWriteRuntimeFile(String(mismatchedInput.c_str()), mismatchedBytes, &failure));
    const auto blockedParent = directory + "/regular-file";
    const auto badOutput = blockedParent + "/bound.bin";
    const auto goodOutput = directory + "/bound.bin";
    assert(ContainerStore::atomicWriteRuntimeFile(String(input.c_str()), unboundBytes, &failure));
    assert(ContainerStore::atomicWriteRuntimeFile(String(blockedParent.c_str()), unboundBytes, &failure));
    auto tlsUnbound = unbound;
    tlsUnbound.stale.targetClusterUUID = tlsUnbound.source.sourceClusterUUID = tlsCluster.clusterUUID;
    String tlsUnboundBytes;
    assert(BitseryEngine::serialize(tlsUnboundBytes, tlsUnbound));
    const auto tlsInput = directory + "/tls-unbound.bin";
    const auto tlsOutput = directory + "/tls-bound.bin";
    const auto tlsLog = directory + "/tls-stage.log";
    assert(ContainerStore::atomicWriteRuntimeFile(String(tlsInput.c_str()), tlsUnboundBytes, &failure));
    registry.reset();
    auto runStage = [&](const std::string& inputPath, const std::string& output, const char *logPath = nullptr) {
      const pid_t child = fork();
      assert(child >= 0);
      if (child == 0)
      {
        if (setenv("PRODIGY_MOTHERSHIP_TIDESDB_PATH", directory.c_str(), 1) != 0) _exit(127);
        if (logPath)
        {
          const int log = ::open(logPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
          if (log < 0 || ::dup2(log, STDOUT_FILENO) < 0 || ::dup2(log, STDERR_FILENO) < 0) _exit(127);
        }
        execl(mothership, mothership, "stageStatefulReseedReplacement", inputPath.c_str(), output.c_str(), nullptr);
        _exit(127);
      }
      int status = 0;
      assert(waitpid(child, &status, 0) == child && WIFEXITED(status));
      return WEXITSTATUS(status);
    };
    assert(runStage(tlsInput, tlsOutput, tlsLog.c_str()) == EXIT_FAILURE);
    assert(!std::filesystem::exists(tlsOutput));
    {
      String tlsStageLog;
      Filesystem::openReadAtClose(-1, String(tlsLog.c_str()), tlsStageLog);
      const std::string_view logText(reinterpret_cast<const char *>(tlsStageLog.data()), tlsStageLog.size());
      assert(logText.find(mothershipStatefulReseedControlTransportFailure) != std::string_view::npos);
      std::printf("PASS: stateful_reseed_refuses_a_cluster_without_aegis_control_transport\n");
    }
    assert(runStage(mismatchedInput, goodOutput) == EXIT_FAILURE);
    assert(!std::filesystem::exists(goodOutput));
    assert(runStage(input, badOutput) == EXIT_FAILURE);
    assert(!std::filesystem::exists(badOutput));
    assert(runStage(input, goodOutput) == EXIT_SUCCESS);
    String actualBoundBytes;
    Filesystem::openReadAtClose(-1, String(goodOutput.c_str()), actualBoundBytes);
    assert(actualBoundBytes == expectedBoundBytes);
    registry = std::make_unique<MothershipClusterRegistry>(path);
  }
  assert(registry->persistStatefulReseed(reseed, &failure));
  // This record does not say whether a donor was asked, so it stays refused.
  auto postAdmissionRenewal = heldRenewal;
  postAdmissionRenewal.intent.source.retainUntilMilliseconds += 10'000;
  assert(!registry->persistStatefulReseedStage(postAdmissionRenewal, resumed, &failure,
                                              donor.retainUntilMilliseconds));
  testStatefulReseedRenewal(*registry, reseed, heldRenewal);
  auto changed = reseed;
  ++changed.intent.replacementContainerUUID;
  assert(!registry->persistStatefulReseed(changed, &failure));
  reseed.cut = donor;
  reseed.cut.response = reseed.cut.ready = true;
  reseed.cut.memberRequestUUID = 0x320;
  reseed.cut.cutUUID = 0x321; reseed.cut.cutGeneration = 1;
  reseed.cut.contentSHA256 = digest('e'); reseed.cut.headsSHA256 = digest('f');
  assert(registry->persistStatefulReseed(reseed, &failure));
  auto conflictingCut = reseed;
  ++conflictingCut.cut.cutGeneration;
  assert(!registry->persistStatefulReseed(conflictingCut, &failure));
  reseed.authorityDispatched = true;
  assert(registry->persistStatefulReseed(reseed, &failure));
  ProdigyStatefulStoreSeedAuthority reseedAuthority;
  assert(mothershipStatefulReseedAuthority(reseed, reseedAuthority));
  auto persistedReceipt = localReceipt;
  persistedReceipt.localContainerUUID = reseedAuthority.targetContainerUUID;
  persistedReceipt.localClusterUUID = reseedAuthority.targetClusterUUID;
  persistedReceipt.deploymentID = reseedAuthority.targetDeploymentID;
  persistedReceipt.seededFromClusterUUID = reseedAuthority.sourceClusterUUID;
  persistedReceipt.seededFromContainerUUID = reseedAuthority.sourceContainerUUID;
  persistedReceipt.seedGeneration = persistedReceipt.siblingSessionGeneration = reseedAuthority.seedGeneration;
  persistedReceipt.seedFixtureSHA256 = reseedAuthority.fixtureSHA256;
  persistedReceipt.sourceContentWatermarkSHA256 = persistedReceipt.materializedContentSHA256 = reseedAuthority.sourceContentWatermarkSHA256;
  persistedReceipt.sourceCatchupWatermarkSHA256 = persistedReceipt.materializedHeadsSHA256 = reseedAuthority.sourceCatchupWatermarkSHA256;
  persistedReceipt.operationUUID = reseedAuthority.operationUUID;
  persistedReceipt.sourceBaselineOperationUUID = reseedAuthority.sourceBaselineOperationUUID;
  persistedReceipt.sourceRequestUUID = reseedAuthority.sourceRequestUUID;
  persistedReceipt.sourceMemberRequestUUID = reseedAuthority.sourceMemberRequestUUID;
  persistedReceipt.sourceDeploymentID = reseedAuthority.sourceDeploymentID;
  persistedReceipt.cutUUID = reseedAuthority.cutUUID; persistedReceipt.cutGeneration = reseedAuthority.cutGeneration;
  persistedReceipt.sourceCutScope = reseedAuthority.sourceCutScope;
  persistedReceipt.retainUntilMilliseconds = reseedAuthority.retainUntilMilliseconds;
  assert(prodigyStatefulStoreReceiptMatchesSourceCutAuthority(persistedReceipt, reseedAuthority));
  reseed.receipt = persistedReceipt;
  assert(registry->persistStatefulReseed(reseed, &failure));
  reseed.retirementConfirmed = true;
  assert(registry->persistStatefulReseed(reseed, &failure));
  MothershipStatefulReseedRecord confirmed;
  bool confirmedFound = false;
  assert(registry->loadStatefulReseed(reseed.intent.stale.targetContainerUUID, confirmed, confirmedFound, &failure) &&
      confirmedFound && confirmed.retirementConfirmed && confirmed.receipt == persistedReceipt);

  registry.reset();
  {
    MothershipClusterRegistry reopened(path);
    MothershipStatefulReseedStageRecord recoveredStage;
    bool stageFound = false;
    assert(reopened.loadStatefulReseedStage(recovery.stale.targetContainerUUID, recoveredStage, stageFound, &failure) &&
           stageFound && recoveredStage.intent == stage.intent && recoveredStage.replacementContainerUUID == stage.replacementContainerUUID);
    MothershipStatefulReseedRecord recoveredReseed;
    bool reseedFound = false;
    assert(reopened.loadStatefulReseed(reseed.intent.stale.targetContainerUUID, recoveredReseed, reseedFound, &failure) && reseedFound);
    assert(recoveredReseed.authorityDispatched && mothershipStatefulReseedAuthority(recoveredReseed, reseedAuthority) &&
           reseedAuthority.targetContainerUUID == recovery.replacementContainerUUID &&
           reseedAuthority.sourceCatchupWatermarkSHA256 == reseed.cut.headsSHA256 &&
           recoveredReseed.retirementConfirmed);
  }
  { // Removing the target cluster removes the reseed and stage rows that
    // name it as their target cluster.
    MothershipClusterRegistry reopened(path);
    MothershipProdigyCluster owner = {};
    owner.name.assign("reseed-owner"_ctv);
    owner.clusterUUID = uint128_t(0x310);
    owner.deploymentMode = MothershipClusterDeploymentMode::local;
    owner.controls.push_back(MothershipProdigyClusterControl {
        .kind = MothershipClusterControlKind::unixSocket,
        .path = "/tmp/prodigy-reseed-owner.sock"_ctv});
    MothershipProdigyClusterMachineSchema ownerSchema = {};
    ownerSchema.schema.assign("local-dev"_ctv);
    ownerSchema.kind = MachineConfig::MachineKind::bareMetal;
    owner.machineSchemas.push_back(ownerSchema);
    owner.bgp.specified = true;
    owner.desiredEnvironment = ProdigyEnvironmentKind::dev;
    // The handoff run already registered the target cluster.
    if (mothership == nullptr && !reopened.createCluster(owner, nullptr, &failure)) {
      std::fprintf(stderr, "reseed owner create failure: %s\n", failure.c_str()); assert(false);
    }
    if (!reopened.removeCluster(mothership ? String("reseed-handoff-test"_ctv) : String("reseed-owner"_ctv), &failure)) {
      std::fprintf(stderr, "reseed owner remove failure: %s\n", failure.c_str()); assert(false);
    }
    MothershipStatefulReseedStageRecord removedStage;
    MothershipStatefulReseedRecord removedReseed;
    bool stageFound = true, reseedFound = true;
    assert(reopened.loadStatefulReseedStage(recovery.stale.targetContainerUUID, removedStage, stageFound, &failure));
    assert(reopened.loadStatefulReseed(reseed.intent.stale.targetContainerUUID, removedReseed, reseedFound, &failure));
    const bool removed = !stageFound && !reseedFound;
    std::printf("%s: remove_cluster_removes_its_stateful_reseed_rows\n", removed ? "PASS" : "FAIL");
    if (!removed) return 1;
  }
  std::filesystem::remove_all(directory);
  std::puts("PASS: held member binding, source cut and reseed dispatch survive registry reopen");
  return 0;
}


int main(int argc, char **argv)
{
  if (ContainerStoreTestRoot::install() == false) return EXIT_FAILURE;
  if ((argc == 2 || argc == 3) && std::string_view(argv[1]) == "--stateful-reseed-only")
  {
    testStatefulReseedRecordsDispatchFirst();
    return testStatefulReseedRegistry(argc == 3 ? argv[2] : nullptr);
  }
  std::fprintf(stderr, "usage: %s --stateful-reseed-only [mothership]\n", argc ? argv[0] : "prodigy_mothership_stateful_registry_unit");
  return EXIT_FAILURE;
}
