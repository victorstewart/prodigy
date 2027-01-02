#pragma once

// Unified binary version for both Brain and Neuron.
// Bump this when shipping a new prodigy binary. Every *MinimumVersion gate
// must be reachable by this value; prodigy/version.gates.h asserts it.
// Version 70 is the first release that can move live workers in place (the
// protected worker bundle transition) and carries the private-retained and
// authenticated-supersession upgrade paths. The unreleased
// wip/multi-cluster-federation line numbered its binaries up to 129; when it
// resumes, renumber its binary version and gates above main's.
// Version 71 is reserved for exact operation IDs on opt-in cohort starts.
// Version 72 added the retired conditional handoff.
// Version 73 can forward a completed shard withdrawal to a restarted member.
// Version 74 reads authority snapshots of more than 4096 container records.
// Version 75 could give a retired conditional handoff up.
// Version 76 stops containers from creating Linux namespaces, and reads the
// plan setting that allows it.
// Version 77 lets a follower accept the end of a serving record: a finished
// member repair, or a removed version.
// Version 78 lets a Neuron accept the list of the containers whose wormholes
// the master still knows, and confirm that a container can send to a peer.
// Version 79 can belong to a fleet of clusters.
// Version 80 lets a Neuron keep its public routing while a new control stream
// replays it, and keeps an index of the stateful storage that no container owns
// any more, which it deletes only when the master names the copy.
// Version 81 lets a Neuron scale the ring weights of the copies behind a public
// port, and ask a container to hand its clients over before it stops.
// Version 82 understands the optional machine type lists in deployment plans.
// Version 83 reads retiring machine types in replicated authority state, and
// the v55 authority snapshot.
constexpr inline uint64_t ProdigyBinaryVersion = 83;

// Version 70 already confirms ordinary container launches. Only an identified
// initial cohort needs the operation ID in the launch receipt.
constexpr inline uint64_t ProdigyContainerLaunchConfirmationMinimumVersion = 70;
constexpr inline uint64_t ProdigyInitialLaunchReceiptMinimumVersion = 71;
constexpr inline uint64_t ProdigyShardWithdrawalMinimumVersion = 73;
constexpr inline uint64_t ProdigyLargeContainerSnapshotMinimumVersion = 74;
// Version 72 is the first number reserved after the v45 authority snapshot,
// which records resize adoptions. An older Brain rejects that snapshot.
constexpr inline uint64_t ProdigyResizeAdoptionMinimumVersion = 72;
// An older Brain or Neuron reads config.allowNestedNamespaces as a capability
// that it does not approve, and refuses the plan or the container.
constexpr inline uint64_t ProdigyNestedNamespacesMinimumVersion = 76;
// An older follower refuses every revision that lacks a serving record it holds.
constexpr inline uint64_t ProdigyServingRecordEndMinimumVersion = 77;
// An older Neuron refuses NeuronTopic::switchboardWormholeContainers.
constexpr inline uint64_t ProdigyWormholeContainersMinimumVersion = 78;
// An older Neuron refuses NeuronTopic::pairingForwarding.
constexpr inline uint64_t ProdigyPairingForwardingMinimumVersion = 78;
// An older Brain or Neuron refuses the fleet topics and a plan that carries a
// fleet section.
constexpr inline uint64_t ProdigyFleetMinimumVersion = 79;
// An older Brain does not know the drainMachines topic.
constexpr inline uint64_t ProdigyMachineLeaveMinimumVersion = 79;
// Every Neuron from here on answers NeuronTopic::machineLoad.
constexpr inline uint64_t ProdigyMachineLoadMinimumVersion = 76;
// An older Brain or Neuron refuses an IPv4 and an IPv6 wormhole of one port.
constexpr inline uint64_t ProdigySharedWormholeTargetMinimumVersion = 79;
// An older Neuron refuses NeuronTopic::switchboardReplay, and an open request
// that names its container's UUID.
constexpr inline uint64_t ProdigySwitchboardReplayMinimumVersion = 80;
// An older Neuron refuses NeuronTopic::statefulCopies, and a stop that keeps
// the storage of the container. A plain stop deletes that storage.
constexpr inline uint64_t ProdigyStatefulCopiesMinimumVersion = 80;
// An older Neuron refuses NeuronTopic::switchboardIngressWeights.
constexpr inline uint64_t ProdigyIngressWeightsMinimumVersion = 81;
// An older Neuron refuses NeuronTopic::clientHandover, and cannot open the
// endpoints of a draining container again after its routing was reset.
constexpr inline uint64_t ProdigyClientHandoverMinimumVersion = 81;
constexpr inline uint64_t ProdigyMachineTypesMinimumVersion = 82;
constexpr inline uint64_t ProdigyRetireMachineTypeMinimumVersion = 83;

// Versions 19 and 20 reject unknown Brain topics. This floor chooses the wire
// vocabulary only; an authenticated, current-connection acknowledgement is
// still required before capability-dependent operations may activate.
constexpr inline uint64_t ProdigyBrainUpgradeCapabilityProtocolMinimumVersion = 21;

// Retired Brain capability bits. Never reuse these values for a new
// capability: a mixed-version peer may still advertise them.
//   8 (1 << 3)         cross-cluster stateless deployment admission (min version 22)
//   16 (1 << 4)        paired source retirement (min version 23)
//   32 (1 << 5)        cluster-pair enrollment
//   64 (1 << 6)        cluster-pair operations
//   128 (1 << 7)       cluster-pair revocation
//   256 (1 << 8)       cluster-pair epoch rotation
//   512 (1 << 9)       local COUSIN service permission
//   1024 (1 << 10)     local COUSIN service permission baseline
//   8192 (1 << 13)     cross-cluster COUSIN route authority
//   16384 (1 << 14)    cross-cluster stateful data authority (min version 27)
//   32768 (1 << 15)    COUSIN service purpose
//   65536 (1 << 16)    cluster-pair private discovery
//   131072 (1 << 17)   cross-cluster qualification stateful cancellation
//   262144 (1 << 18)   remote all-masters seed bootstrap
//   524288 (1 << 19)   initial remote all-masters seed bootstrap
//   1048576 (1 << 20)  stateless deployment retirement (min version 44)
//   8388608 (1 << 23)  local topology handoff
//   16777216 (1 << 24) kv retained handoff
//   33554432 (1 << 25) kv retained handoff cancellation
//   67108864 (1 << 26) single-holder seed bootstrap (Prodigy-owned single-writer reseed)
//   1 << 33            conditional writer slots
//   1 << 35            conditional handoff
constexpr inline uint64_t ProdigyRetiredBrainCapabilityBits =
    uint64_t(8) | uint64_t(16) | uint64_t(32) | uint64_t(64) | uint64_t(128) | uint64_t(256) |
    uint64_t(512) | uint64_t(1024) | uint64_t(8192) | uint64_t(16384) | uint64_t(32768) |
    uint64_t(65536) | uint64_t(131072) | uint64_t(262144) | uint64_t(524288) | uint64_t(1048576) |
    (uint64_t(1) << 23) | (uint64_t(1) << 24) | (uint64_t(1) << 25) | (uint64_t(1) << 26) |
    (uint64_t(1) << 33) | (uint64_t(1) << 35);
