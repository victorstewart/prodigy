#pragma once

// Typed per-member serial-rollout receipts.
//
// The coordinating master owns the log. It records a member fact no later than
// the moment its own transition gate relies on that fact, so the receipt order
// is causal evidence. The validator is shared by Mothership's rollout report
// and the serial-upgrade release qualification; it never infers a receipt from
// a stage string or elapsed time.
#include <prodigy/types.h>

class ProdigyUpgradeRolloutReceiptLog {
public:
  static constexpr uint32_t maximumReceipts = 4096;

  uint64_t nextSequence = 1;
  Vector<ProdigyUpgradeRolloutReceipt> receipts = {};

  void reset(void)
  {
    // Sequences stay monotonic across operations in one coordinator process.
    receipts.clear();
  }

  bool has(ProdigyUpgradeRolloutReceiptKind kind, uint128_t brainUUID) const
  {
    for (const ProdigyUpgradeRolloutReceipt& receipt : receipts)
      if (receipt.kind == uint8_t(kind) && receipt.brainUUID == brainUUID) return true;
    return false;
  }

  // A follower that registered on the source again is commanded again. What
  // that incarnation proved is not evidence for its successor; the staged
  // bundle and the issued transition stand.
  void withdrawSuccessor(uint128_t brainUUID)
  {
    std::erase_if(receipts, [&](const ProdigyUpgradeRolloutReceipt& receipt) {
      return receipt.brainUUID == brainUUID &&
             receipt.kind >= uint8_t(ProdigyUpgradeRolloutReceiptKind::registration) &&
             receipt.kind <= uint8_t(ProdigyUpgradeRolloutReceiptKind::followerReady);
    });
  }

  // Returns true only when a new receipt was appended. A post-transition fact
  // is accepted only after that member's authenticated successor registration
  // and readiness only after all of its constituent receipts, so a receipt
  // log can never claim readiness that the member did not individually earn.
  bool record(ProdigyUpgradeRolloutReceiptKind kind, uint128_t brainUUID, uint128_t machineUUID,
              int64_t memberBootNs, int64_t nowMs, uint64_t authorityGeneration, const String& bundleSHA256)
  {
    if (kind == ProdigyUpgradeRolloutReceiptKind::none || brainUUID == 0 ||
        receipts.size() >= maximumReceipts || has(kind, brainUUID)) return false;
    switch (kind)
    {
      case ProdigyUpgradeRolloutReceiptKind::installedBundleDigestVerified:
      case ProdigyUpgradeRolloutReceiptKind::stateUploaded:
      case ProdigyUpgradeRolloutReceiptKind::authorityAcknowledged:
        if (!has(ProdigyUpgradeRolloutReceiptKind::registration, brainUUID)) return false;
        break;
      case ProdigyUpgradeRolloutReceiptKind::followerReady:
        if (!has(ProdigyUpgradeRolloutReceiptKind::registration, brainUUID) ||
            !has(ProdigyUpgradeRolloutReceiptKind::installedBundleDigestVerified, brainUUID) ||
            !has(ProdigyUpgradeRolloutReceiptKind::stateUploaded, brainUUID) ||
            !has(ProdigyUpgradeRolloutReceiptKind::authorityAcknowledged, brainUUID)) return false;
        break;
      case ProdigyUpgradeRolloutReceiptKind::workerTransitionIssued:
        if (!has(ProdigyUpgradeRolloutReceiptKind::workerBundleStaged, brainUUID)) return false;
        break;
      case ProdigyUpgradeRolloutReceiptKind::workerRegistration:
        if (!has(ProdigyUpgradeRolloutReceiptKind::workerTransitionIssued, brainUUID)) return false;
        break;
      case ProdigyUpgradeRolloutReceiptKind::workerStateUploaded:
        if (!has(ProdigyUpgradeRolloutReceiptKind::workerRegistration, brainUUID)) return false;
        break;
      default:
        break;
    }
    ProdigyUpgradeRolloutReceipt receipt = {};
    receipt.sequence = nextSequence++;
    receipt.kind = uint8_t(kind);
    receipt.brainUUID = brainUUID;
    receipt.machineUUID = machineUUID;
    receipt.memberBootNs = memberBootNs;
    receipt.recordedAtMs = nowMs;
    receipt.authorityGeneration = authorityGeneration;
    receipt.bundleSHA256.assign(bundleSHA256);
    receipts.push_back(std::move(receipt));
    return true;
  }
};

static inline const ProdigyUpgradeRolloutReceipt *prodigyFindRolloutReceipt(
    const Vector<ProdigyUpgradeRolloutReceipt>& receipts,
    ProdigyUpgradeRolloutReceiptKind kind, uint128_t brainUUID)
{
  for (const ProdigyUpgradeRolloutReceipt& receipt : receipts)
    if (receipt.kind == uint8_t(kind) && receipt.brainUUID == brainUUID) return &receipt;
  return nullptr;
}

// Validates one coordinator incarnation's receipt log against the serial
// follower contract:
//  - sequences are strictly increasing and every receipt names a member;
//  - every follower receives bundleStaged before any transition is issued;
//  - at most one follower is between followerTransitionIssued and
//    followerReady at any point in the log;
//  - each issued follower's registration, verified target digest, state
//    upload and authority ACK precede its followerReady, and the verified
//    digest equals the target bundle digest;
//  - masterTransferIssued follows followerReady of every follower.
//  - workers transition one at a time: each worker stages the target, then
//    its transition is issued, then it registers on the verified target
//    digest and uploads its state before any other worker or follower
//    transition is issued, and before the master transfer.
// `requireComplete` additionally demands that every expected follower reached
// followerReady, every expected worker uploaded its state and the master
// transfer was issued.
//
// The master transfer always names the coordinator incarnation itself. A
// resumed incarnation (report.resumed()) took the rollout over from a failed
// coordinator and never relinquishes; its transfer receipt additionally
// carries the target digest it verified it is running, and it follows the
// ready receipt of every Brain it registered in its own log, including the
// failed coordinator it resumed from.
static inline bool prodigyValidateSerialRolloutReceipts(
    const ProdigyUpgradeRolloutReport& report,
    bool requireComplete,
    String *failure = nullptr)
{
  auto fail = [&](const char *reason) {
    if (failure) failure->assign(reason);
    return false;
  };
  if (failure) failure->clear();
  if (!prodigyUpgradeRolloutReportVersionSupported(report.version) || report.clusterUUID == 0 || report.coordinatorUUID == 0 ||
      report.coordinatorBootNs <= 0 || report.targetBundleSHA256.size() != 64)
    return fail("rollout report lacks a coordinator incarnation or target digest");
  if (report.resumed() &&
      (report.version < 3 || report.resumedFromCoordinatorBootNs <= 0 ||
       (report.resumedFromCoordinatorUUID == report.coordinatorUUID &&
        report.resumedFromCoordinatorBootNs == report.coordinatorBootNs)))
    return fail("resumed rollout report does not name a different failed coordinator incarnation");
  if (!report.resumed() && report.resumedFromCoordinatorBootNs != 0)
    return fail("rollout report names a resumed boot without a resumed coordinator");

  uint64_t previousSequence = 0;
  Vector<uint128_t> followers = {}, workers = {};
  for (const ProdigyUpgradeRolloutReceipt& receipt : report.receipts)
  {
    if (receipt.sequence <= previousSequence) return fail("rollout receipt sequence is not strictly increasing");
    previousSequence = receipt.sequence;
    if (receipt.brainUUID == 0 || receipt.kind == 0 || receipt.kind > ProdigyUpgradeRolloutReceiptKindMaximum)
      return fail("rollout receipt has no member or an unknown kind");
    if (report.version < 2 && receipt.kind > uint8_t(ProdigyUpgradeRolloutReceiptKind::masterTransferIssued))
      return fail("rollout report version 1 cannot carry worker receipts");
    if (receipt.kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::followerTransitionIssued) &&
        std::find(followers.begin(), followers.end(), receipt.brainUUID) == followers.end())
      followers.push_back(receipt.brainUUID);
    if (receipt.kind == uint8_t(ProdigyUpgradeRolloutReceiptKind::workerTransitionIssued) &&
        std::find(workers.begin(), workers.end(), receipt.brainUUID) == workers.end())
      workers.push_back(receipt.brainUUID);
  }
  auto precedes = [&](ProdigyUpgradeRolloutReceiptKind kind, uint128_t member, uint64_t sequence) {
    const ProdigyUpgradeRolloutReceipt *prior = prodigyFindRolloutReceipt(report.receipts, kind, member);
    return prior != nullptr && prior->sequence < sequence;
  };

  uint128_t inFlight = 0, workerInFlight = 0;
  bool masterTransferIssued = false;
  for (const ProdigyUpgradeRolloutReceipt& receipt : report.receipts)
  {
    const auto kind = ProdigyUpgradeRolloutReceiptKind(receipt.kind);
    if (masterTransferIssued && kind != ProdigyUpgradeRolloutReceiptKind::masterTransferIssued)
      return fail("member receipt follows the master transfer");
    switch (kind)
    {
      case ProdigyUpgradeRolloutReceiptKind::workerTransitionIssued:
        if (workerInFlight != 0) return fail("second worker transition issued before the first worker uploaded its state");
        if (inFlight != 0) return fail("worker transition issued while a follower is transitioning");
        if (!precedes(ProdigyUpgradeRolloutReceiptKind::workerBundleStaged, receipt.brainUUID, receipt.sequence))
          return fail("worker transition issued before that worker staged the target bundle");
        workerInFlight = receipt.brainUUID;
        break;
      case ProdigyUpgradeRolloutReceiptKind::workerRegistration:
        if (!precedes(ProdigyUpgradeRolloutReceiptKind::workerTransitionIssued, receipt.brainUUID, receipt.sequence))
          return fail("worker registered on the target before its transition was issued");
        if (receipt.bundleSHA256 != report.targetBundleSHA256)
          return fail("worker registered on a bundle other than the target");
        break;
      case ProdigyUpgradeRolloutReceiptKind::workerStateUploaded:
        if (!precedes(ProdigyUpgradeRolloutReceiptKind::workerRegistration, receipt.brainUUID, receipt.sequence))
          return fail("worker uploaded state before its target registration");
        if (workerInFlight == receipt.brainUUID) workerInFlight = 0;
        break;
      case ProdigyUpgradeRolloutReceiptKind::followerTransitionIssued:
        if (workerInFlight != 0) return fail("follower transition issued while a worker is transitioning");
        if (inFlight != 0) return fail("second follower transition issued before the first follower was ready");
        if (!prodigyFindRolloutReceipt(report.receipts, ProdigyUpgradeRolloutReceiptKind::bundleStaged, receipt.brainUUID) ||
            prodigyFindRolloutReceipt(report.receipts, ProdigyUpgradeRolloutReceiptKind::bundleStaged, receipt.brainUUID)->sequence > receipt.sequence)
          return fail("follower transition issued before that follower staged the target bundle");
        inFlight = receipt.brainUUID;
        break;
      case ProdigyUpgradeRolloutReceiptKind::installedBundleDigestVerified:
        if (receipt.bundleSHA256 != report.targetBundleSHA256)
          return fail("verified installed digest differs from the target bundle");
        break;
      case ProdigyUpgradeRolloutReceiptKind::followerReady:
        {
          for (ProdigyUpgradeRolloutReceiptKind required : {ProdigyUpgradeRolloutReceiptKind::registration,
                                                            ProdigyUpgradeRolloutReceiptKind::installedBundleDigestVerified,
                                                            ProdigyUpgradeRolloutReceiptKind::stateUploaded,
                                                            ProdigyUpgradeRolloutReceiptKind::authorityAcknowledged})
          {
            const ProdigyUpgradeRolloutReceipt *prior = prodigyFindRolloutReceipt(report.receipts, required, receipt.brainUUID);
            if (prior == nullptr || prior->sequence > receipt.sequence)
              return fail("follower ready before its registration, digest, state upload and authority ACK");
          }
          const ProdigyUpgradeRolloutReceipt *registration =
              prodigyFindRolloutReceipt(report.receipts, ProdigyUpgradeRolloutReceiptKind::registration, receipt.brainUUID);
          const ProdigyUpgradeRolloutReceipt *issued =
              prodigyFindRolloutReceipt(report.receipts, ProdigyUpgradeRolloutReceiptKind::followerTransitionIssued, receipt.brainUUID);
          if (issued != nullptr && registration->sequence < issued->sequence)
            return fail("follower registration predates its transition");
          if (inFlight == receipt.brainUUID) inFlight = 0;
          break;
        }
      case ProdigyUpgradeRolloutReceiptKind::masterTransferIssued:
        if (receipt.brainUUID != report.coordinatorUUID || receipt.memberBootNs != report.coordinatorBootNs)
          return fail("master transfer names a member other than the coordinator incarnation");
        if (report.resumed())
        {
          if (receipt.bundleSHA256 != report.targetBundleSHA256)
            return fail("resumed master transfer lacks the coordinator's verified target digest");
          for (const ProdigyUpgradeRolloutReceipt& prior : report.receipts)
          {
            if (prior.sequence >= receipt.sequence) break;
            if (prior.kind != uint8_t(ProdigyUpgradeRolloutReceiptKind::registration)) continue;
            if (!precedes(ProdigyUpgradeRolloutReceiptKind::followerReady, prior.brainUUID, receipt.sequence))
              return fail("resumed master transfer issued before every registered Brain was ready");
          }
          if (report.resumedFromCoordinatorUUID != report.coordinatorUUID &&
              !precedes(ProdigyUpgradeRolloutReceiptKind::followerReady, report.resumedFromCoordinatorUUID, receipt.sequence))
            return fail("resumed master transfer issued before the failed coordinator was ready on the target");
        }
        else if (!receipt.bundleSHA256.empty())
        {
          // Only a resumed coordinator keeps the authority; a relinquishing
          // one hands it to a follower that proved its own digest.
          return fail("relinquishing master transfer claims a resumed coordinator's digest");
        }
        if (inFlight != 0) return fail("master transfer issued while a follower is still transitioning");
        if (workerInFlight != 0) return fail("master transfer issued while a worker is still transitioning");
        for (uint128_t worker : workers)
          if (!precedes(ProdigyUpgradeRolloutReceiptKind::workerStateUploaded, worker, receipt.sequence))
            return fail("master transfer issued before every worker uploaded its target state");
        for (uint128_t follower : followers)
          if (!prodigyFindRolloutReceipt(report.receipts, ProdigyUpgradeRolloutReceiptKind::followerReady, follower))
            return fail("master transfer issued before every follower was ready");
        masterTransferIssued = true;
        break;
      default:
        break;
    }
  }

  if (requireComplete)
  {
    if (report.expectedFollowers == 0 || followers.size() != report.expectedFollowers)
      return fail("rollout did not issue a transition to every expected follower");
    for (uint128_t follower : followers)
      if (!prodigyFindRolloutReceipt(report.receipts, ProdigyUpgradeRolloutReceiptKind::followerReady, follower))
        return fail("rollout follower never reached ready");
    if (workers.size() != report.expectedWorkers)
      return fail("rollout did not issue a transition to every expected worker");
    for (uint128_t worker : workers)
      if (!prodigyFindRolloutReceipt(report.receipts, ProdigyUpgradeRolloutReceiptKind::workerStateUploaded, worker))
        return fail("rollout worker never uploaded its target state");
    if (!masterTransferIssued) return fail("rollout never issued the master transfer");
  }
  return true;
}
