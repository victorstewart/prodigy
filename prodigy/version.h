#pragma once

// Unified binary version for both Brain and Neuron.
// Bump this when shipping a new prodigy binary.
constexpr inline uint64_t ProdigyBinaryVersion = 69;

// Versions 19 and 20 reject unknown Brain topics. This floor chooses the wire
// vocabulary only; an authenticated, current-connection acknowledgement is
// still required before capability-dependent operations may activate.
constexpr inline uint64_t ProdigyBrainUpgradeCapabilityProtocolMinimumVersion = 21;

// Retired Brain capability bits. Never reuse these values for a new
// capability: a mixed-version peer may still advertise them.
//   8 (1 << 3)        cross-cluster stateless deployment admission (min version 22)
//   16 (1 << 4)       paired source retirement (min version 23)
//   16384 (1 << 14)   cross-cluster stateful data authority (min version 27)
//   1048576 (1 << 20) stateless deployment retirement (min version 44)
constexpr inline uint64_t ProdigyRetiredBrainCapabilityBits = uint64_t(8) | uint64_t(16) | uint64_t(16384) | uint64_t(1048576);
