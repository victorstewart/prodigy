#pragma once

// MothershipTopic::pullApplicationIDs: every application name and ID that a
// cluster has reserved. A fleet reserves each pair once for all its clusters,
// so Mothership reads what a cluster holds before that cluster joins.

#include <prodigy/types.h>

struct ProdigyReservedApplication {
  static constexpr uint32_t nameLimit = 256;

  String name;
  uint16_t applicationID = 0;
};

template <typename S>
static void serialize(S&& serializer, ProdigyReservedApplication& application)
{
  serializer.text1b(application.name, ProdigyReservedApplication::nameLimit);
  serializer.value2b(application.applicationID);
}

// One shared payload for request and reply; the request is empty.
struct ProdigyReservedApplications {
  bool success = false;
  String failure;
  Vector<ProdigyReservedApplication> applications; // ascending by ID in a reply

  // Whether a reply names each application and each ID once.
  bool valid(void) const
  {
    bytell_hash_set<String> names;
    uint32_t previous = 0;
    for (const ProdigyReservedApplication& application : applications)
    {
      if (application.applicationID <= previous || !prodigyApplicationNameValid(application.name) ||
          !names.insert(application.name).second) return false;
      previous = application.applicationID;
    }
    return true;
  }
};

template <typename S>
static void serialize(S&& serializer, ProdigyReservedApplications& reserved)
{
  serializer.value1b(reserved.success);
  serializer.text1b(reserved.failure, 1024);
  serializer.container(reserved.applications, UINT16_MAX,
                       [](auto& nested, ProdigyReservedApplication& application) { nested.object(application); });
}

// The reply of a Brain, from its own table.
template <typename NamesByID>
static inline void prodigyBuildReservedApplications(const NamesByID& namesByID, ProdigyReservedApplications& reply)
{
  reply = {};
  reply.success = true;
  for (const auto& [applicationID, name] : namesByID)
  {
    ProdigyReservedApplication application = {};
    application.name.assign(name);
    application.applicationID = applicationID;
    reply.applications.push_back(std::move(application));
  }
  std::sort(reply.applications.begin(), reply.applications.end(),
            [](const auto& left, const auto& right) { return left.applicationID < right.applicationID; });
}
