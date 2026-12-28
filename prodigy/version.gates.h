#pragma once

// Every Prodigy version gate in one place. A capability gated on a minimum
// binary version above ProdigyBinaryVersion can never activate: on main,
// gates numbered for another release line silently refused every live-worker
// update. Each *MinimumVersion constant must be listed here, and
// prodigy/dev/tests/assert_version_gates_contract.cmake fails when one is
// missing or exceeds the binary version.
#include <cstdint>
#include <prodigy/version.h>
#include <prodigy/types.h>
#include <prodigy/persistent.state.h>

#define PRODIGY_VERSION_GATE_REACHABLE(gate) \
  static_assert((gate) <= ProdigyBinaryVersion, #gate " is above ProdigyBinaryVersion and can never activate")

PRODIGY_VERSION_GATE_REACHABLE(ProdigyBrainUpgradeCapabilityProtocolMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyUpdateSelfConcurrencyMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyWorkerBundleTransitionBindingMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyPrivateRetainedAdmissionMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyPrivateRetainedPrimaryBalancerMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyAuthenticatedSupersessionCheckpointMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyContainerLaunchConfirmationMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyInitialLaunchReceiptMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyShardWithdrawalMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyLargeContainerSnapshotMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyResizeAdoptionMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyNestedNamespacesMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyServingRecordEndMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyWormholeContainersMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyPairingForwardingMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyFleetMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigySharedWormholeTargetMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyMachineLeaveMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyMachineLoadMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigySwitchboardReplayMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyStatefulCopiesMinimumVersion);
PRODIGY_VERSION_GATE_REACHABLE(ProdigyRetireMachineTypeMinimumVersion);

#undef PRODIGY_VERSION_GATE_REACHABLE
