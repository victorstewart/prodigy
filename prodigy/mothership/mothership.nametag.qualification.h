#pragma once

// Mothership's single-site Nametag source baseline: the authenticated request,
// response and durable records for one source-population operation.

#include <cstdint>

#include <networking/includes.h>
#include <prodigy/types.h>

// A source baseline is the single-site Nametag source-population exchange
// between Mothership and the cluster's Brain. It contains no fault authority.
class MothershipNametagSourceBaselineExchange {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  ProdigyNametagSourceBaselineCommand command;
  ProdigyNametagSourceBaselineReceipt receipt;
  bool success = false;
  bool completed = false;
  String failure;
};
template <typename S>
static void serialize(S&& serializer, MothershipNametagSourceBaselineExchange& value)
{ serializer.value4b(value.protocolVersion); serializer.object(value.command); serializer.object(value.receipt);
  serializer.value1b(value.success); serializer.value1b(value.completed); serializer.text1b(value.failure, 1024); }
static inline bool mothershipNametagSourceBaselineExchangeRequestValid(
    const MothershipNametagSourceBaselineExchange& value)
{ return value.protocolVersion == MothershipNametagSourceBaselineExchange::version &&
      prodigyNametagSourceBaselineCommandValid(value.command) &&
      prodigyNametagSourceBaselineReceiptEmpty(value.receipt) && !value.success && !value.completed && value.failure.empty(); }
static inline bool mothershipNametagSourceBaselineExchangeResponseValid(
    const MothershipNametagSourceBaselineExchange& request, const MothershipNametagSourceBaselineExchange& response)
{
  if (response.protocolVersion != MothershipNametagSourceBaselineExchange::version || !response.success ||
      !prodigyNametagSourceBaselineCommandSameOperation(request.command, response.command)) return false;
  if (request.command.action == ProdigyNametagSourceBaselineAction::execute)
    return !response.completed && prodigyNametagSourceBaselineReceiptEmpty(response.receipt);
  return response.completed && prodigyNametagSourceBaselineReceiptMatches(request.command, response.receipt);
}

class MothershipNametagSourceBaselineRecord {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  ProdigyNametagSourceBaselineCommand command;
  ProdigyNametagSourceBaselineReceipt receipt;
};
class MothershipNametagSourceBaselineIntent {
public:
  static constexpr uint32_t version = 1;
  uint32_t protocolVersion = version;
  // The registered EWR name is an immutable caller input, while the UUID in
  // command is the resolved identity used on the wire.
  String ewrClusterName;
  uint32_t deadlineSeconds = 0;
  ProdigyNametagSourceBaselineCommand command;
};
template <typename S>
static void serialize(S&& serializer, MothershipNametagSourceBaselineIntent& value)
{ serializer.value4b(value.protocolVersion); serializer.text1b(value.ewrClusterName, 256); serializer.value4b(value.deadlineSeconds); serializer.object(value.command); }
static inline bool mothershipNametagSourceBaselineIntentValid(const MothershipNametagSourceBaselineIntent& value)
{ return value.protocolVersion == MothershipNametagSourceBaselineIntent::version && !value.ewrClusterName.empty() && value.deadlineSeconds != 0 && value.deadlineSeconds <= 3600 &&
      prodigyNametagSourceBaselineCommandValid(value.command) && value.command.action == ProdigyNametagSourceBaselineAction::execute; }
template <typename S>
static void serialize(S&& serializer, MothershipNametagSourceBaselineRecord& value)
{ serializer.value4b(value.protocolVersion); serializer.object(value.command); serializer.object(value.receipt); }
static inline bool mothershipNametagSourceBaselineRecordValid(const MothershipNametagSourceBaselineRecord& value)
{ return value.protocolVersion == MothershipNametagSourceBaselineRecord::version &&
      prodigyNametagSourceBaselineCommandValid(value.command) &&
      value.command.action == ProdigyNametagSourceBaselineAction::execute &&
      prodigyNametagSourceBaselineReceiptMatches(value.command, value.receipt); }
