#include <pinger.h>

#pragma once

// Probes the gateways of the local machine and of each peer Brain once.
//
// The pinger reports each address exactly once (pingable or unpingable), and
// it keys its work by address. Several Brains behind one gateway, or a peer
// gateway equal to ours, therefore share one probe: this monitor waits for
// one report per distinct address, never one per Brain, or the waiting
// coroutine would never resume.
//
// A peer whose IPv4 gateway is unknown (an IPv6-only peer view reports 0)
// cannot be probed by this IPv4 ICMP owner. It counts as unreachable, which
// can only withhold a failover, never justify one.
//
// The owner keeps this object alive until it is outside every callback the
// monitor or its pinger can be running: completion resumes the waiting
// coroutine from inside a pinger callback.
class MetroNetworkMonitor : public PingSubscriber, public CoroutineStack {
protected:

  MachinePinger pinger;

  // One entry per distinct nonzero address. Reserved before any pointer is
  // handed to the pinger, so addresses stay stable.
  Vector<MachineBase> targets;
  // Each peer Brain's gateway, in the order the peers were given (0 when
  // unknown).
  Vector<uint32_t> brainGateways;
  uint32_t ourGateway = 0;
  bytell_hash_set<uint32_t> pongedAddresses;

  uint32_t waitingOnN = 0;

  void machineReachabilitySettled(void)
  {
    // A report after settlement (for example a stale callback) must not
    // wrap the counter and resume the waiter a second time.
    if (waitingOnN == 0)
    {
      return;
    }
    if (--waitingOnN == 0)
    {
      this->co_consume();
    }
  }

  void addTarget(uint32_t address)
  {
    if (address == 0)
    {
      return;
    }
    for (const MachineBase& target : targets)
    {
      if (target.private4 == address)
      {
        return;
      }
    }
    MachineBase& target = targets.emplace_back();
    target.private4 = address;
  }

  // Sends the probes. Tests replace this to report results without a raw
  // socket.
  virtual void launchProbes(uint32_t ourPrivate4)
  {
    pinger.configure(this, ourPrivate4);
    for (MachineBase& target : targets)
    {
      pinger.pingMachineN(&target, 3);
    }
  }

public:

  virtual ~MetroNetworkMonitor() = default;

  void check(uint32_t ourPrivate4, uint32_t gatewayPrivate4, const bytell_hash_set<BrainView *>& brains)
  {
    ourGateway = gatewayPrivate4;
    pongedAddresses.clear();
    brainGateways.clear();
    brainGateways.reserve(brains.size());
    targets.clear();
    targets.reserve(brains.size() + 1);

    addTarget(gatewayPrivate4);
    for (BrainView *bv : brains)
    {
      const uint32_t gateway = (bv != nullptr) ? bv->gatewayPrivate4 : 0;
      brainGateways.push_back(gateway);
      addTarget(gateway);
    }

    waitingOnN = uint32_t(targets.size());
    if (waitingOnN > 0)
    {
      launchProbes(ourPrivate4);
    }
  }

  // True until every distinct address has reported.
  bool pending(void) const
  {
    return waitingOnN > 0;
  }

  uint32_t probeCount(void) const
  {
    return uint32_t(targets.size());
  }

  bool ourSwitchIsReachable(void) const
  {
    return ourGateway != 0 && pongedAddresses.contains(ourGateway);
  }

  float ratioOfReachableSwitches(void) const
  {
    if (brainGateways.empty())
    {
      return 0.0f;
    }

    uint32_t nReachableBrains = 0;
    for (uint32_t gateway : brainGateways)
    {
      if (gateway != 0 && pongedAddresses.contains(gateway))
      {
        nReachableBrains += 1;
      }
    }
    return float(nReachableBrains) / float(brainGateways.size());
  }

  void machinePingable(MachineBase *machine) override
  {
    if (machine != nullptr)
    {
      pongedAddresses.insert(machine->private4);
    }

    machineReachabilitySettled();
  }

  void machineUnpingable(MachineBase *machine) override
  {
    (void)machine;
    machineReachabilitySettled();
  }
};
