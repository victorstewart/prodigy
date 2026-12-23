#pragma once

// Stands in for the eBPF host operations where Mothership runs on macOS.
// They act on the machine Mothership itself runs on, so they need Linux, and
// here each one fails. Controlling a remote cluster uses none of them.

#ifdef __linux__
#error "Linux builds use the real host operations"
#endif

#include <cstdint>
#include <services/prodigy.h>

#define BPF_TAG_SIZE 8
enum { BPF_TCX_INGRESS = 46, BPF_TCX_EGRESS = 47 };

enum class SwitchboardHostTCXDirection : uint8_t { ingress, egress };

struct SwitchboardHostTCXRetentionIdentity {
  uint32_t linkID = 0;
  uint32_t programID = 0;
  uint32_t interfaceIndex = 0;
  uint32_t wormholeFlowMapID = 0;
  uint32_t wormholePendingFlowMapID = 0;
  SwitchboardHostTCXDirection direction = SwitchboardHostTCXDirection::ingress;
  uint8_t programTag[BPF_TAG_SIZE] = {};
};

struct SwitchboardHostTCXRetentionPair {
  SwitchboardHostTCXRetentionIdentity ingress = {};
  SwitchboardHostTCXRetentionIdentity egress = {};
};

static inline uint32_t switchboardHostTCXAttachType(SwitchboardHostTCXDirection direction)
{
  return direction == SwitchboardHostTCXDirection::ingress ? BPF_TCX_INGRESS : BPF_TCX_EGRESS;
}
static inline bool switchboardHostTCXValidBPFFSRoot(const String&) { return false; }
static inline bool switchboardHostTCXPairCleanlyAbsent(uint32_t, const String&) { return false; }
static inline bool switchboardHostTCXOpenCurrent(uint32_t, const String&, SwitchboardHostTCXDirection, int, SwitchboardHostTCXRetentionIdentity&) { return false; }
static inline bool switchboardHostTCXRetainCurrentPair(uint32_t, const String&, SwitchboardHostTCXRetentionPair&) { return false; }
static inline bool switchboardHostTCXVerifyRetainedPair(uint32_t, const String&, const SwitchboardHostTCXRetentionPair&) { return false; }

struct MothershipAdditionalIngressRetirement {
  String bootID, interfaceName;
  uint32_t ifindex = 0, programID = 0, mapCount = 0, localSubnetMapID = 0;
  uint8_t tag[BPF_TAG_SIZE] = {}, subnet[1] = {};
};
static inline bool mothershipAdditionalIngressRetirementHex(const char *, uint8_t *, size_t) { return true; }
static inline bool mothershipRetireAdditionalIngressLocal(const MothershipAdditionalIngressRetirement&, String *failure)
{
  if (failure) failure->assign("additional ingress retirement requires a Linux host"_ctv);
  return false;
}
