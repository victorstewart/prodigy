#pragma once

#include <types/types.containers.h>
#include <networking/coroutinestack.h>
#include <prodigy/iaas/iaas.h>

class ProdigyBrainMachineLifecycleCoordinator final
{
public:

  enum class Action : uint8_t
  {
    hardReboot,
    destroy
  };

  class Completion
  {
  public:

    void *context = nullptr;
    void (*function)(void *, Action, uint128_t, const String&, const String&) = nullptr;

    explicit operator bool() const
    {
      return function != nullptr;
    }
  };

  constexpr static uint32_t maximumQueuedOperations = 256;

  // Consulted right before a reboot reaches the provider. A reboot can wait
  // for minutes behind those of other machines, and its machine may have
  // recovered, or belong to another master, by then.
  class RebootGate
  {
  public:

    void *context = nullptr;
    bool (*due)(void *, uint128_t, const String&) = nullptr;

    bool holds(uint128_t uuid, const String& cloudID) const
    {
      return due != nullptr && due(context, uuid, cloudID) == false;
    }
  };

private:

  class Request
  {
  public:

    Action action = Action::destroy;
    uint128_t uuid = 0;
    String cloudID;
  };

  // A destroy waits minutes for the provider to confirm the machine is gone,
  // so reboots of other machines run in their own lane.
  class Lane
  {
  public:

    CoroutineStack coroutine;
    Vector<Request> requests;
    uint32_t nextRequest = 0;
    bool active = false;
  };

  BrainIaaS *provider = nullptr;
  Completion completion;
  RebootGate rebootGate;
  Lane reboots;
  Lane destroys;

  void run(Lane& lane)
  {
    CoroutineStack& coroutine = lane.coroutine;
    lane.active = true;
    while (lane.nextRequest < lane.requests.size())
    {
      Request request = std::move(lane.requests[lane.nextRequest++]);
      String failure;
      if (request.action == Action::hardReboot && rebootGate.holds(request.uuid, request.cloudID))
      {
        // Whoever changed the machine's state since owns what follows.
        basics_log("provider hard reboot no longer due uuid=%llu cloudID=%.*s\n",
                   (unsigned long long)request.uuid,
                   int(request.cloudID.size()),
                   reinterpret_cast<const char *>(request.cloudID.data()));
        continue;
      }
      if (request.action == Action::hardReboot)
      {
        if (uint32_t suspendIndex = coroutine.nextSuspendIndex(); coroutine.didSuspend([&](void) -> void {
              provider->hardRebootMachine(&coroutine, request.cloudID, failure);
            }))
        {
          co_await coroutine.suspendAtIndex(suspendIndex);
        }
      }
      else
      {
        if (uint32_t suspendIndex = coroutine.nextSuspendIndex(); coroutine.didSuspend([&](void) -> void {
              provider->destroyMachine(&coroutine, request.cloudID, failure);
            }))
        {
          co_await coroutine.suspendAtIndex(suspendIndex);
        }
      }

      if (completion)
      {
        completion.function(completion.context,
                            request.action,
                            request.uuid,
                            request.cloudID,
                            failure);
      }
    }
    lane.requests.clear();
    lane.nextRequest = 0;
    lane.active = false;
    if (hasActiveOperation() == false) provider = nullptr;
  }

public:

  ProdigyBrainMachineLifecycleCoordinator() = default;

  explicit ProdigyBrainMachineLifecycleCoordinator(Completion completion)
      : completion(completion)
  {}

  void configureCompletion(Completion requestedCompletion)
  {
    completion = requestedCompletion;
  }

  void configureRebootGate(RebootGate gate)
  {
    rebootGate = gate;
  }

  bool enqueue(BrainIaaS& requestedProvider,
               Action action,
               uint128_t uuid,
               const String& cloudID)
  {
    if (cloudID.empty() || queuedOperations() >= maximumQueuedOperations ||
        (provider != nullptr && provider != &requestedProvider))
    {
      return false;
    }
    Lane& lane = action == Action::hardReboot ? reboots : destroys;
    if (action == Action::hardReboot)
    {
      // One that still waits serves this request as well. A second would
      // power-cycle the machine while it boots.
      for (uint32_t index = lane.nextRequest; index < lane.requests.size(); ++index)
      {
        if (lane.requests[index].uuid == uuid && lane.requests[index].cloudID.equals(cloudID)) return true;
      }
    }
    lane.requests.push_back({action, uuid, cloudID});
    if (lane.active == false)
    {
      provider = &requestedProvider;
      run(lane);
    }
    return true;
  }

  bool hasActiveOperation(void) const
  {
    return reboots.active || destroys.active;
  }

  uint32_t queuedOperations(void) const
  {
    return uint32_t(reboots.requests.size() - reboots.nextRequest + destroys.requests.size() - destroys.nextRequest);
  }
};
