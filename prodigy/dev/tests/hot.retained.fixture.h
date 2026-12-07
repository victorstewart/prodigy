#pragma once

#include <prodigy/container.retirement.h>

static String hotRetainedDigest(const char *label)
{
  String digest = {};
  String bytes = {};
  bytes.assign(label);
  (void)prodigyComputeSHA256Hex(bytes, digest);
  return digest;
}

static ProdigyHotRetainedHandoff hotRetainedFixture(void)
{
  ProdigyHotRetainedHandoff handoff = {};
  handoff.operationUUID = 0x486f7448616e646fULL;
  handoff.clusterUUID = 0x486f74436c757374ULL;
  handoff.sourceDeploymentID = (uint64_t(3) << 48) | 0x101;
  handoff.successorDeploymentID = (uint64_t(3) << 48) | 0x102;
  handoff.sourcePlanSHA256 = hotRetainedDigest("hot-source-plan");
  handoff.sourceArtifactSHA256 = hotRetainedDigest("hot-source-artifact");
  handoff.sourceArtifactBytes = 101;
  handoff.successorPlanSHA256 = hotRetainedDigest("hot-successor-plan");
  handoff.successorArtifactSHA256 = hotRetainedDigest("hot-successor-artifact");
  handoff.successorArtifactBytes = 102;
  for (uint64_t index = 0; index != 3; ++index) {
    ProdigyHotRetainedHandoffMember member = {};
    member.sourceContainerUUID = 0x100 + index;
    member.machineUUID = 0x200 + index;
    member.successorContainerUUID = 0x300 + index;
    member.successorFragment = uint8_t(20 + index);
    member.runtimePlanSHA256 = hotRetainedDigest("hot-runtime-plan");
    member.runtimeIncarnation = 10 + index;
    member.sourcePID = 1000 + index;
    member.sourceStartTicks = 10'000 + index;
    member.sourceDevice = 100 + index;
    member.sourceInode = 100'000 + index;
    member.sourceUID = 1000;
    member.sourceGID = 1000;
    member.sourceBootID.assign("hot-retained-test-boot");
    handoff.members.push_back(member);
  }
  return handoff;
}
