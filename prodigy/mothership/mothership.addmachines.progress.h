#pragma once

#include <utility>
#include <cstring>

#include <prodigy/types.h>

static inline const String mothershipNonRetryableFailurePrefix = "[mothership-final] "_ctv;

static inline bool mothershipFailureIsNonRetryable(const String& failure)
{
  return failure.size() >= mothershipNonRetryableFailurePrefix.size() && std::memcmp(failure.data(), mothershipNonRetryableFailurePrefix.data(), size_t(mothershipNonRetryableFailurePrefix.size())) == 0;
}

static inline void mothershipMarkFailureNonRetryable(String& failure)
{
  if (mothershipFailureIsNonRetryable(failure))
  {
    return;
  }

  String marked = {};
  marked.append(mothershipNonRetryableFailurePrefix);
  marked.append(failure);
  failure = marked;
}

static inline void mothershipStripNonRetryableFailurePrefix(String& failure)
{
  if (mothershipFailureIsNonRetryable(failure) == false)
  {
    return;
  }

  failure.assign(failure.substr(mothershipNonRetryableFailurePrefix.size(), failure.size() - mothershipNonRetryableFailurePrefix.size(), Copy::yes));
}

template <typename ReceiveNextResponseFn, typename ProgressFn>
static inline bool mothershipAwaitAddMachinesResponse(ReceiveNextResponseFn&& receiveNextResponse, ProgressFn&& onProgress, AddMachines& response, String& failure)
{
  response = {};

  for (;;)
  {
    String serializedResponse = {};
    if (receiveNextResponse(serializedResponse, failure) == false)
    {
      response = {};
      return false;
    }

    if (BitseryEngine::deserializeSafe(serializedResponse, response) == false)
    {
      response = {};
      failure.assign("addMachines response decode failed"_ctv);
      return false;
    }

    if (response.isProgress)
    {
      onProgress(response.provisioningProgress);
      response = {};
      continue;
    }

    break;
  }

  if (response.success == false)
  {
    failure = response.failure.size() > 0 ? response.failure : "addMachines failed"_ctv;
    mothershipMarkFailureNonRetryable(failure);
    return false;
  }

  failure.clear();
  return true;
}

// Sends a request until a Brain other than a master that hands its role over
// has answered it. Such a master changed nothing, so the next one gets the
// identical request. A request that was sent and stayed without an answer may
// have been carried out, and is never repeated. `attempt` reports whether it
// sent the request; `wait` returns false when the time is over.
template <typename AttemptFn, typename WaitFn>
static inline bool mothershipRepeatAddMachinesAfterMasterHandoff(AttemptFn&& attempt, WaitFn&& wait, AddMachines& response, String& failure)
{
  bool handedOver = false;
  for (;;)
  {
    bool sent = false;
    if (attempt(sent))
    {
      return true;
    }
    if (response.failure.equals(prodigyAddMachinesMasterHandoffFailure))
    {
      handedOver = true;
    }
    else if (handedOver == false || sent)
    {
      return false;
    }
    if (wait() == false)
    {
      if (sent == false)
      {
        failure.append("; the master role was being handed over and nothing was changed, repeat the command"_ctv);
      }
      return false;
    }
  }
}
