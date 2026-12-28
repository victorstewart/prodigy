#pragma once

#include <prodigy/types.h>

// Only the mark persists. Each next request recomputes a single safe action
// from the current master's inventory. No client supplies a placement plan.
enum class RetireMachineTypeAction : uint8_t { check, begin, cancel, next, drain, remove };

struct RetireMachineType {
  static constexpr uint32_t failureLimit = 1024;
  static constexpr uint32_t planLimit = 32768;
  static constexpr uint32_t maximumRequestBytes = GrowMachines::schemaLimit + 64;
  uint128_t clusterUUID = 0;
  String schema;
  RetireMachineTypeAction action = RetireMachineTypeAction::check;
  bool success = false;
  String failure;
  String plan;
  bool done = false;
  bool waiting = false;
  uint128_t machineUUID = 0;
  Vector<GrowMachines> growth;
};

template <typename S>
static void serialize(S&& serializer, RetireMachineType& payload)
{
  serializer.value16b(payload.clusterUUID);
  serializer.text1b(payload.schema, GrowMachines::schemaLimit);
  serializer.value1b(payload.action);
  serializer.value1b(payload.success);
  serializer.text1b(payload.failure, RetireMachineType::failureLimit);
  serializer.text1b(payload.plan, RetireMachineType::planLimit);
  serializer.value1b(payload.done);
  serializer.value1b(payload.waiting);
  serializer.value16b(payload.machineUUID);
  serializer.container(payload.growth, 256, [](auto& nested, GrowMachines& order) { nested.object(order); });
}

static inline bool prodigyRetireMachineTypeRequestValid(const RetireMachineType& request)
{
  return request.clusterUUID && !request.schema.empty() && request.action <= RetireMachineTypeAction::remove &&
         !request.success && request.failure.empty() && request.plan.empty() && !request.done &&
         !request.waiting && request.growth.empty() &&
         ((request.action == RetireMachineTypeAction::drain || request.action == RetireMachineTypeAction::remove) ==
          bool(request.machineUUID));
}

static inline bool prodigyRetireMachineTypeReplyValid(const RetireMachineType& request, const RetireMachineType& reply)
{
  if (reply.clusterUUID != request.clusterUUID || !reply.schema.equals(request.schema) ||
      reply.action != request.action || reply.success != reply.failure.empty()) return false;
  if (!reply.success) return true;
  if (unsigned(reply.done) + unsigned(reply.waiting) + unsigned(reply.machineUUID != 0) +
      unsigned(!reply.growth.empty()) != 1) return false;
  for (const auto& order : reply.growth)
    if (order.clusterUUID != request.clusterUUID || order.schema.equals(request.schema) ||
        !prodigyGrowMachinesRequestValid(order)) return false;
  return true;
}
