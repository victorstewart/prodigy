#pragma once

#include <bitset>

#include <prodigy/bundle.artifact.h>
#include <prodigy/container.retirement.version.h>

// Included after prodigy/types.h.  This is a durable authority-side intent
// record, not a container-runtime replication format: existing runtime upserts
// have no generation fence and cannot safely express deletion.
// Zero is reserved by the machine-retirement carrier.  One cannot be an
// ApplicationConfig::deploymentID because its high application-ID bits are
// zero and application ID zero is rejected by Brain reservation.
constexpr static uint64_t prodigyContainerRetirementJournalExecutionID = 1;
constexpr static uint64_t prodigyContainerRetirementJournalVersionID = 0x4352544a0001ULL; // "CRTJ" v1
constexpr static uint32_t prodigyContainerRetirementJournalMaximumEntries = 4096;
constexpr static uint64_t prodigyContainerRetirementJournalMaximumBootstrapBytes = 1024ULL * 1024ULL;
// Includes the serialized framing and identity fields, not merely bootstraps.
constexpr static uint64_t prodigyContainerRetirementJournalMaximumPayloadBytes = 16ULL * 1024ULL * 1024ULL;

// Version two extends the established authority journal rather than adding a
// second destruction-receipt owner.  Version one remains a byte-for-byte
// compatible stateful-topology record so a mixed fleet can continue reading
// its existing authority until the v2 capability gate has completed.
// Kinds 2 and 3 were the retired cross-cluster stateless/stateful paired
// migrations and kind 4 the retired cross-cluster qualification stateful
// cancellation. The values stay reserved and an intent carrying them is
// invalid.
enum class ProdigyContainerRetirementKind : uint8_t {
  statefulTopology = 1,
  reserved2 = 2,
  reserved3 = 3,
  reserved4 = 4
};

class ProdigyContainerRetirementIntent {
public:
  uint128_t containerUUID = 0;
  uint64_t deploymentID = 0;
  uint16_t applicationID = 0;
  uint128_t machineUUID = 0;
  uint64_t topologyOperationID = 0;
  uint32_t sourceEpoch = 0;
  uint32_t targetEpoch = 0;
  uint64_t intentGeneration = 0;
  // Captured serialized NeuronContainerBootstrap while the source can still
  // survive a Brain restart.  A terminal ACK intentionally clears it.
  String bootstrap;
  bool killAcked = false;

  // V2 and later.
  ProdigyContainerRetirementKind kind = ProdigyContainerRetirementKind::statefulTopology;

  bool sameIdentity(const ProdigyContainerRetirementIntent& other) const
  {
    return containerUUID == other.containerUUID && deploymentID == other.deploymentID &&
           applicationID == other.applicationID && machineUUID == other.machineUUID &&
           topologyOperationID == other.topologyOperationID &&
           sourceEpoch == other.sourceEpoch && targetEpoch == other.targetEpoch &&
           intentGeneration == other.intentGeneration && kind == other.kind;
  }
};

// Journal v2+ intents and their v2 private bootstrap sidecars carried a
// retired cross-cluster paired-migration binding at a fixed position:
// operation UUID, source and target cluster UUIDs (16 bytes each) and the
// target deployment ID (8 bytes). The slot stays positional. Writers emit
// zeros; readers accept only the all-zero form and otherwise fail closed.
template <typename S>
static void prodigySerializeRetiredPairedMigrationBinding(S&& serializer)
{
  uint128_t operationID = 0, sourceClusterUUID = 0, targetClusterUUID = 0;
  uint64_t targetDeploymentID = 0;
  serializer.value16b(operationID);
  serializer.value16b(sourceClusterUUID);
  serializer.value16b(targetClusterUUID);
  serializer.value8b(targetDeploymentID);
  if constexpr (!ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value)
    if (operationID != 0 || sourceClusterUUID != 0 || targetClusterUUID != 0 || targetDeploymentID != 0)
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

template <typename S>
static void prodigySerializeContainerRetirementIntentV1(S&& serializer, ProdigyContainerRetirementIntent& intent)
{
  serializer.value16b(intent.containerUUID);
  serializer.value8b(intent.deploymentID);
  serializer.value2b(intent.applicationID);
  serializer.value16b(intent.machineUUID);
  serializer.value8b(intent.topologyOperationID);
  serializer.value4b(intent.sourceEpoch);
  serializer.value4b(intent.targetEpoch);
  serializer.value8b(intent.intentGeneration);
  serializer.text1b(intent.bootstrap, prodigyContainerRetirementJournalMaximumBootstrapBytes);
  serializer.value1b(intent.killAcked);
}

template <typename S>
static void prodigySerializeContainerRetirementIntentV2(S&& serializer, ProdigyContainerRetirementIntent& intent)
{
  prodigySerializeContainerRetirementIntentV1(serializer, intent);
  serializer.value1b(intent.kind);
  prodigySerializeRetiredPairedMigrationBinding(serializer);
}

// Journal v5+ intents carried a retired cross-cluster qualification binding
// at a fixed position: the successor operation UUID (16 bytes) and the
// placement-intent SHA-256 text. The slot stays positional. Writers emit the
// zero UUID and empty text; readers accept only that form and otherwise fail
// closed.
template <typename S>
static void prodigySerializeContainerRetirementIntentV5(S&& serializer, ProdigyContainerRetirementIntent& intent)
{
  prodigySerializeContainerRetirementIntentV2(serializer, intent);
  uint128_t retiredQualificationOperationUUID = 0;
  String retiredQualificationPlacementSHA256;
  serializer.value16b(retiredQualificationOperationUUID);
  serializer.text1b(retiredQualificationPlacementSHA256, 64);
  if constexpr (!ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value)
    if (retiredQualificationOperationUUID != 0 || !retiredQualificationPlacementSHA256.empty())
      serializer.adapter().error(bitsery::ReaderError::InvalidData);
}

template <typename S>
static void serialize(S&& serializer, ProdigyContainerRetirementIntent& intent)
{
  // Direct intent serialization is retained only for source compatibility.
  // Journal framing selects the durable version explicitly.
  prodigySerializeContainerRetirementIntentV1(serializer, intent);
}

class ProdigyContainerRetirementJournal {
public:
  constexpr static uint8_t legacyVersion = 1;
  constexpr static uint8_t pairedIntentVersion = 2;
  constexpr static uint8_t currentVersion = 3;
  constexpr static uint8_t statefulVersion = 4;
  // Five added the retired qualification intent slot; it still decodes when
  // that slot is empty.
  constexpr static uint8_t retiredQualificationIntentVersion = 5;
  // Six to eight carried the retired Hot retained handoff and its
  // cancellations. They stay reserved and never decode: a journal at one of
  // them fails closed, and the upgrade gate refuses a target whose reader
  // (prodigyContainerRetirementJournalReaderVersion) is below it.
  constexpr static uint8_t readerVersion = prodigyContainerRetirementJournalReaderVersion;

  // Existing stateful callers value-initialize this journal and emit the
  // legacy framing. Versions two to four were written only by the retired
  // cross-cluster paired migrations; they still decode when they carry no
  // paired state.
  uint8_t version = legacyVersion;
  Vector<ProdigyContainerRetirementIntent> intents;
};

template <typename S>
static void serialize(S&& serializer, ProdigyContainerRetirementJournal& journal)
{
  serializer.value1b(journal.version);
  if (journal.version == ProdigyContainerRetirementJournal::legacyVersion)
  {
    serializer.container(journal.intents, prodigyContainerRetirementJournalMaximumEntries,
                         [](S& serializer, ProdigyContainerRetirementIntent& intent) {
                           prodigySerializeContainerRetirementIntentV1(serializer, intent);
                         });
  }
  else if (journal.version == ProdigyContainerRetirementJournal::pairedIntentVersion)
  {
    serializer.container(journal.intents, prodigyContainerRetirementJournalMaximumEntries,
                         [](S& serializer, ProdigyContainerRetirementIntent& intent) {
                           prodigySerializeContainerRetirementIntentV2(serializer, intent);
                         });
  }
  else if (journal.version == ProdigyContainerRetirementJournal::currentVersion ||
           journal.version == ProdigyContainerRetirementJournal::statefulVersion ||
           journal.version == ProdigyContainerRetirementJournal::retiredQualificationIntentVersion)
  {
    serializer.container(journal.intents, prodigyContainerRetirementJournalMaximumEntries,
                         [&](S& serializer, ProdigyContainerRetirementIntent& intent) {
                           if (journal.version >= ProdigyContainerRetirementJournal::retiredQualificationIntentVersion)
                             prodigySerializeContainerRetirementIntentV5(serializer, intent);
                           else prodigySerializeContainerRetirementIntentV2(serializer, intent);
                         });
    // Retired paired source-retirement fence container (v3 onward). Writers
    // emit the canonical empty container (one zero count byte); readers reject
    // any other count before decoding a fence.
    uint8_t retiredPairedFenceCount = 0;
    serializer.value1b(retiredPairedFenceCount);
    if constexpr (!ProdigyPersistentSerializerIsWriter<std::remove_cvref_t<S>>::value)
      if (retiredPairedFenceCount != 0) serializer.adapter().error(bitsery::ReaderError::InvalidData);
  }
}

static bool prodigyContainerRetirementJournalVersionSupported(uint8_t version, uint32_t readerVersion)
{
  return version >= ProdigyContainerRetirementJournal::legacyVersion &&
         version <= ProdigyContainerRetirementJournal::retiredQualificationIntentVersion &&
         readerVersion >= version;
}

static bool prodigyContainerRetirementIntentValid(const ProdigyContainerRetirementIntent& intent)
{
  if (intent.containerUUID == 0 || intent.deploymentID == 0 || intent.applicationID == 0 ||
      intent.machineUUID == 0 || intent.intentGeneration == 0 ||
      intent.intentGeneration == UINT64_MAX ||
      uint16_t(intent.deploymentID >> 48) != intent.applicationID ||
      intent.bootstrap.size() > prodigyContainerRetirementJournalMaximumBootstrapBytes)
  {
    return false;
  }
  // Retired kinds (2, 3, 4) and unknown kinds fail closed.
  if (intent.kind != ProdigyContainerRetirementKind::statefulTopology) return false;
  if (intent.topologyOperationID == 0 || intent.sourceEpoch == 0 || intent.targetEpoch == 0 ||
      intent.sourceEpoch == intent.targetEpoch) return false;
  if (intent.killAcked) return intent.bootstrap.empty();

  NeuronContainerBootstrap bootstrap = {};
  if (intent.bootstrap.empty() ||
      BitseryEngine::deserializeSafe(intent.bootstrap, bootstrap) == false ||
      bootstrap.plan.uuid != intent.containerUUID ||
      bootstrap.plan.config.deploymentID() != intent.deploymentID ||
      bootstrap.plan.config.applicationID != intent.applicationID ||
      bootstrap.plan.isStateful == false ||
      bootstrap.plan.config.type != ApplicationType::stateful ||
      bootstrap.plan.restartOnFailure)
  {
    return false;
  }
  // deserializeSafe requires complete input consumption. ContainerPlan owns
  // unordered routing maps, so re-encoding a valid decoded plan can produce
  // a different iteration order. Keep the captured bytes immutable in the
  // journal merge; byte-for-byte re-encoding is not a validity requirement.
  return true;
}

static bool prodigyValidateContainerRetirementJournal(const ProdigyContainerRetirementJournal& journal);
static const ProdigyContainerRetirementIntent *prodigyFindContainerRetirementIntentInValidatedJournal(
    const ProdigyContainerRetirementJournal& journal, uint128_t containerUUID);

static bool prodigyValidateContainerRetirementJournal(const ProdigyContainerRetirementJournal& journal)
{
  if (!prodigyContainerRetirementJournalVersionSupported(
          journal.version, ProdigyContainerRetirementJournal::readerVersion) ||
      journal.intents.empty() ||
      journal.intents.size() > prodigyContainerRetirementJournalMaximumEntries)
  {
    return false;
  }

  uint128_t previousUUID = 0;
  uint64_t totalBootstrapBytes = 0;
  for (const ProdigyContainerRetirementIntent& intent : journal.intents)
  {
    if (prodigyContainerRetirementIntentValid(intent) == false ||
        (previousUUID != 0 && intent.containerUUID <= previousUUID) ||
        intent.bootstrap.size() > prodigyContainerRetirementJournalMaximumPayloadBytes - totalBootstrapBytes)
    {
      return false;
    }
    totalBootstrapBytes += intent.bootstrap.size();
    previousUUID = intent.containerUUID;
  }
  return true;
}

// This performs no validation or bootstrap decoding. Call it only after the
// journal entered through prodigyParse..., prodigyMerge..., or an equivalent
// one-time validation boundary.
static const ProdigyContainerRetirementIntent *prodigyFindContainerRetirementIntentInValidatedJournal(
    const ProdigyContainerRetirementJournal& journal, uint128_t containerUUID)
{
  if (containerUUID == 0)
  {
    return nullptr;
  }
  uint32_t low = 0;
  uint32_t high = uint32_t(journal.intents.size());
  while (low < high)
  {
    const uint32_t middle = low + (high - low) / 2;
    const uint128_t candidate = journal.intents[middle].containerUUID;
    if (candidate < containerUUID)
    {
      low = middle + 1;
    }
    else
    {
      high = middle;
    }
  }
  return low < journal.intents.size() && journal.intents[low].containerUUID == containerUUID
             ? &journal.intents[low]
             : nullptr;
}

static const ProdigyContainerRetirementIntent *prodigyFindContainerRetirementIntent(
    const ProdigyContainerRetirementJournal& journal, uint128_t containerUUID)
{
  return prodigyValidateContainerRetirementJournal(journal)
             ? prodigyFindContainerRetirementIntentInValidatedJournal(journal, containerUUID)
             : nullptr;
}

static bool prodigyContainerRetirementJournalContainsExact(
    const ProdigyContainerRetirementJournal& journal,
    const ProdigyContainerRetirementIntent& expected)
{
  const ProdigyContainerRetirementIntent *actual =
      prodigyFindContainerRetirementIntent(journal, expected.containerUUID);
  return actual != nullptr && actual->sameIdentity(expected) &&
         (expected.killAcked ? actual->killAcked :
                              (actual->killAcked == false && actual->bootstrap.equals(expected.bootstrap)));
}

// Incoming records are a complete replacement only when they retain every
// durable intent.  Acknowledgment is monotonic; its bootstrap may be cleared
// only on that transition. There is deliberately no GC path until runtime
// replication gains a generation-bound tombstone fence.
static bool prodigyMergeContainerRetirementJournal(
    const ProdigyContainerRetirementJournal& current,
    const ProdigyContainerRetirementJournal& incoming,
    ProdigyContainerRetirementJournal& merged)
{
  if (prodigyValidateContainerRetirementJournal(current) == false ||
      prodigyValidateContainerRetirementJournal(incoming) == false)
  {
    return false;
  }

  for (const ProdigyContainerRetirementIntent& oldIntent : current.intents)
  {
    const ProdigyContainerRetirementIntent *newIntent =
        prodigyFindContainerRetirementIntentInValidatedJournal(incoming, oldIntent.containerUUID);
    if (newIntent == nullptr || oldIntent.sameIdentity(*newIntent) == false ||
        (oldIntent.killAcked && newIntent->killAcked == false) ||
        // Bootstrap is immutable while unacknowledged. The one legal
        // transition is a kill ACK, which clears it to shrink the terminal
        // fence without altering the source identity.
        (oldIntent.killAcked == false && newIntent->killAcked == false &&
         oldIntent.bootstrap.equals(newIntent->bootstrap) == false))
    {
      return false;
    }
  }

  merged = incoming;
  return true;
}

static bool prodigyContainerRetirementJournalCarrier(const TaskExecutionRecord& carrier)
{
  return carrier.executionID == prodigyContainerRetirementJournalExecutionID &&
         carrier.applicationID == 0 &&
         carrier.versionID == prodigyContainerRetirementJournalVersionID &&
         carrier.policy == TaskExecutionPolicy::runOnce && carrier.terminal() &&
         carrier.expiresAtMs == 0;
}

static bool prodigyParseContainerRetirementJournalCarrier(
    const TaskExecutionRecord& carrier, ProdigyContainerRetirementJournal& journal)
{
  journal = {};
  return prodigyContainerRetirementJournalCarrier(carrier) &&
         carrier.fingerprint.size() <= prodigyContainerRetirementJournalMaximumPayloadBytes &&
         BitseryEngine::deserializeSafe(carrier.fingerprint, journal) &&
         prodigyValidateContainerRetirementJournal(journal);
}

static bool prodigyWriteContainerRetirementJournalCarrier(
    TaskExecutionRecord& carrier,
    const ProdigyContainerRetirementJournal& journal,
    int64_t nowMs)
{
  if (prodigyValidateContainerRetirementJournal(journal) == false || nowMs < 0)
  {
    return false;
  }

  ProdigyContainerRetirementJournal serializable = journal;
  String fingerprint = {};
  BitseryEngine::serialize(fingerprint, serializable);
  if (fingerprint.size() > prodigyContainerRetirementJournalMaximumPayloadBytes)
  {
    return false;
  }
  ProdigyContainerRetirementJournal checked = {};
  if (BitseryEngine::deserializeSafe(fingerprint, checked) == false ||
      prodigyValidateContainerRetirementJournal(checked) == false)
  {
    return false;
  }

  carrier = {};
  carrier.executionID = prodigyContainerRetirementJournalExecutionID;
  carrier.applicationID = 0;
  carrier.versionID = prodigyContainerRetirementJournalVersionID;
  carrier.policy = TaskExecutionPolicy::runOnce;
  carrier.state = TaskExecutionState::cancelled;
  carrier.fingerprint = std::move(fingerprint);
  carrier.acceptedAtMs = nowMs;
  carrier.updatedAtMs = nowMs;
  carrier.completedAtMs = nowMs;
  carrier.expiresAtMs = 0;
  return prodigyContainerRetirementJournalCarrier(carrier) &&
         prodigyParseContainerRetirementJournalCarrier(carrier, checked);
}

// Source-retired serving authorities were the retired cross-cluster paired
// stateful migration's tombstones. Their data-authority phase no longer
// decodes, so only the retirement journal carrier itself must parse.
static inline bool prodigyStatefulRetirementTombstonesWitnessed(const ProdigyMasterAuthorityRuntimeState& state)
{
  ProdigyContainerRetirementJournal journal;
  auto carrier = state.taskExecutions.find(prodigyContainerRetirementJournalExecutionID);
  return carrier == state.taskExecutions.end() || prodigyParseContainerRetirementJournalCarrier(carrier->second, journal);
}

static bool prodigyStoreContainerRetirementJournalCarrier(
    bytell_hash_map<uint64_t, TaskExecutionRecord>& taskExecutions,
    const ProdigyContainerRetirementJournal& journal,
    int64_t nowMs)
{
  auto existing = taskExecutions.find(prodigyContainerRetirementJournalExecutionID);
  if (existing != taskExecutions.end() &&
      prodigyContainerRetirementJournalCarrier(existing->second) == false)
  {
    return false;
  }

  if (existing != taskExecutions.end())
  {
    ProdigyContainerRetirementJournal previous = {};
    if (prodigyParseContainerRetirementJournalCarrier(existing->second, previous) == false)
    {
      return false;
    }
    ProdigyContainerRetirementJournal merged = {};
    if (prodigyMergeContainerRetirementJournal(previous, journal, merged) == false)
    {
      return false;
    }
  }

  TaskExecutionRecord carrier = {};
  if (prodigyWriteContainerRetirementJournalCarrier(carrier, journal, nowMs) == false)
  {
    return false;
  }
  taskExecutions.insert_or_assign(prodigyContainerRetirementJournalExecutionID, std::move(carrier));
  return true;
}
