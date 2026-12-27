#pragma once

#include <prodigy/brain/fleet.growth.h>

// The link to one other cluster, whose words a test speaks.
struct FleetGrowthLink final : ProdigyFleetLinks {
  ProdigyFleetRoster roster;
  ProdigyFleetLinkUser *growth = nullptr;
  ProdigyFleetGrowthReport last;
  bool up = false;

  FleetGrowthLink()
  {
    for (uint8_t tag : {1, 2})
    {
      ProdigyFleetCluster cluster = {};
      cluster.tag = tag;
      cluster.name.assign(std::string_view(tag == 1 ? "home" : "denver"));
      roster.clusters.push_back(cluster);
    }
  }

  const ProdigyFleetRoster *fleetRoster(void) const override { return &roster; }
  uint8_t fleetTag(void) const override { return 1; }
  bool fleetPeerConnected(uint8_t) const override { return up; }
  bool fleetPeersTried(void) const override { return true; }
  bool fleetMachineReaches(uint128_t, uint8_t) const override { return false; }
  const ProdigyFleetReportedProgress *fleetProgress(uint16_t, uint32_t, uint8_t, uint8_t) const override { return nullptr; }
  void useFleetTopic(ProdigyFleetTopic topic, ProdigyFleetLinkUser *user) override { if (topic == ProdigyFleetTopic::growth) growth = user; }
  bool sendFleetBody(uint8_t, ProdigyFleetTopic topic, const String& body) override
  {
    if (topic == ProdigyFleetTopic::growth) readFleet(body, last);
    return up;
  }

  bool says(uint16_t applicationID, uint32_t groups, uint32_t wanted, ProdigyFleetGrowthRoom room, uint32_t missing = 0)
  {
    ProdigyFleetGrowthReport report = {};
    report.applications.push_back({applicationID, groups, wanted, room, missing});
    String body = {};
    BitseryEngine::serialize(body, report);
    return growth->fleetMessage(2, ProdigyFleetTopic::growth, body);
  }

  const ProdigyFleetGrowth *said(void) const { return last.applications.size() == 1 ? &last.applications[0] : nullptr; }
};
