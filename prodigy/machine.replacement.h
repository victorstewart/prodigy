#pragma once

// The one replacement of a worn machine that a cluster has under way. The
// master writes it down before it does anything, so that whichever master
// follows goes on from there and never rents a second machine for the same
// purpose (prodigy/brain/machine.replace.h).
//
// It travels as a row of taskExecutions, like the other journals that a master
// keeps for itself, so every Brain stores it, also one that cannot read it.

#include <prodigy/types.h>

struct ProdigyMachineReplacement {

  enum class Step : uint8_t {
    order = 1,   // a new machine has to be rented, or is on order (orderID)
    check = 2,   // it joined, and its drives have not been judged yet
    move = 3,    // it stays, and the worn machine is emptied and given back
    giveBack = 4 // the new machine is no use, and is given back itself
  };

  static constexpr uint8_t currentVersion = 1;
  static constexpr uint32_t textLimit = 256;

  uint8_t version = currentVersion;
  Step step = Step::order;
  uint128_t wornUUID = 0;
  String wornCloudID;
  String wornName; // as issues name it, also once it is gone
  String schema;
  bool isBrain = false;
  // The addMachines operation of the open order, or 0.
  uint64_t orderID = 0;
  // Known as soon as the provider has delivered it.
  String newCloudID;
  // New machines given up so far, and why the last order or machine failed.
  uint32_t setbacks = 0;
  String setback;
  // Wall clock. The step began then, and before notBeforeMs nothing is ordered.
  int64_t startedAtMs = 0;
  int64_t stepSinceMs = 0;
  int64_t notBeforeMs = 0;

  bool operator==(const ProdigyMachineReplacement& other) const = default;

  // A machine that is rented, or is about to be, counts against the cluster.
  bool holdsTwoMachines(void) const
  {
    return step != Step::order || orderID != 0;
  }

  bool valid(void) const
  {
    return version == currentVersion && step >= Step::order && step <= Step::giveBack && wornUUID != 0 && !wornCloudID.empty() &&
           !schema.empty() && (step == Step::order || (orderID == 0 && !newCloudID.empty())) && wornCloudID.size() <= textLimit &&
           wornName.size() <= textLimit && schema.size() <= textLimit && newCloudID.size() <= textLimit && setback.size() <= textLimit;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyMachineReplacement& replacement)
{
  serializer.value1b(replacement.version);
  serializer.value1b(replacement.step);
  serializer.value16b(replacement.wornUUID);
  serializer.text1b(replacement.wornCloudID, ProdigyMachineReplacement::textLimit);
  serializer.text1b(replacement.wornName, ProdigyMachineReplacement::textLimit);
  serializer.text1b(replacement.schema, ProdigyMachineReplacement::textLimit);
  serializer.value1b(replacement.isBrain);
  serializer.value8b(replacement.orderID);
  serializer.text1b(replacement.newCloudID, ProdigyMachineReplacement::textLimit);
  serializer.value4b(replacement.setbacks);
  serializer.text1b(replacement.setback, ProdigyMachineReplacement::textLimit);
  serializer.value8b(replacement.startedAtMs);
  serializer.value8b(replacement.stepSinceMs);
  serializer.value8b(replacement.notBeforeMs);
}

// What a master remembers of it between two looks. Nothing here is needed to
// go on.
struct ProdigyMachineReplacementWatch {

  uint64_t epoch = 0;
  int64_t nextMs = 0;
  // The revision of the authority state that carries the record.
  uint64_t generation = 0;
  // When this master first saw the new machine in service.
  int64_t servesSinceMs = 0;
  // Since when this master misses it, though it could reach it.
  int64_t missedSinceMs = 0;
  // Why it does not go on now, or empty, and since when (wall clock).
  String waits;
  int64_t waitsSinceMs = 0;
  bool needsOperator = false;
  // How far the machine that leaves was emptied, and when that last went on
  // (wall clock).
  uint32_t fewestContainers = UINT32_MAX;
  int64_t progressMs = 0;
  String name; // the machine, while nothing is recorded yet
};

constexpr static uint64_t prodigyMachineReplacementExecutionID = 3;
constexpr static uint64_t prodigyMachineReplacementVersionID = 0x4d52504c0001ULL;

// Rows 0 to 2 are prodigyMachineRetirement..., prodigyContainerRetirement...
// and prodigyLocalBundleRecoveryWitnessRepairJournalExecutionID.
static inline bool prodigyMachineReplacementCarrier(const TaskExecutionRecord& row)
{
  return row.executionID == prodigyMachineReplacementExecutionID && row.applicationID == 0 &&
         row.versionID == prodigyMachineReplacementVersionID && row.terminal() && row.expiresAtMs == 0;
}

enum class ProdigyMachineReplacementRow : uint8_t {
  none,
  known,
  // Written by a later version. It says that a replacement is under way, so
  // nothing may be ordered.
  unreadable
};

static inline ProdigyMachineReplacementRow prodigyReadMachineReplacement(const ProdigyMasterAuthorityRuntimeState& state,
                                                                         ProdigyMachineReplacement& replacement)
{
  replacement = {};
  const auto row = state.taskExecutions.find(prodigyMachineReplacementExecutionID);
  if (row == state.taskExecutions.end()) return ProdigyMachineReplacementRow::none;
  if (prodigyMachineReplacementCarrier(row->second) && BitseryEngine::deserializeSafe(row->second.fingerprint, replacement) &&
      replacement.valid()) return ProdigyMachineReplacementRow::known;
  replacement = {};
  return ProdigyMachineReplacementRow::unreadable;
}

// Nothing but a replacement that waits to order a machine: the cluster has only
// its own machines, and nothing is under way.
static inline bool prodigyOnlyMachineReplacementWaits(const ProdigyMasterAuthorityRuntimeState& state)
{
  ProdigyMachineReplacement replacement = {};
  return state.taskExecutions.size() == 1 && prodigyReadMachineReplacement(state, replacement) == ProdigyMachineReplacementRow::known &&
         !replacement.holdsTwoMachines();
}

// In memory only: the caller commits it.
static inline bool prodigyWriteMachineReplacement(ProdigyMasterAuthorityRuntimeState& state, const ProdigyMachineReplacement& replacement,
                                                  int64_t nowMs)
{
  if (!replacement.valid() || nowMs <= 0) return false;
  TaskExecutionRecord row = {};
  row.executionID = prodigyMachineReplacementExecutionID;
  row.versionID = prodigyMachineReplacementVersionID;
  // Finished, or a master would look for the plan of a task.
  row.state = TaskExecutionState::cancelled;
  row.acceptedAtMs = replacement.startedAtMs > 0 ? replacement.startedAtMs : nowMs;
  row.updatedAtMs = nowMs;
  row.completedAtMs = nowMs;
  ProdigyMachineReplacement copy = replacement;
  if (!BitseryEngine::serialize(row.fingerprint, copy)) return false;
  state.taskExecutions.insert_or_assign(prodigyMachineReplacementExecutionID, std::move(row));
  return true;
}
