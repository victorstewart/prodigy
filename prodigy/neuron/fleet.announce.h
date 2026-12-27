#pragma once

// When a machine of a fleet cluster tells its Brain what it announces, and how
// it leaves the shared client prefixes ahead of a planned restart. The BGP
// state itself is NeuronBGPRuntime's; the Neuron calls tick() every tickMs
// while active() and carries out what these calls return.

#include <cstdint>
#include <optional>

#include <prodigy/neuron/bgp.runtime.h>

class NeuronFleetAnnouncer {
public:

  static constexpr uint32_t tickMs = 1'000;
  // Routers drop a withdrawn route within a second or two; what is on its way
  // meanwhile is still served.
  static constexpr int64_t withdrawMs = 3'000;
  // A restart that has not come by then is not coming: announce again.
  static constexpr int64_t restartLimitMs = 300'000;
  // An operating system update installs packages before it restarts the
  // machine: the restart has this long once its command ended, and the command
  // this long in all.
  static constexpr int64_t updateGraceMs = 120'000;
  static constexpr int64_t updateLimitMs = 1'800'000;
  // How long a new master has to send again the prefixes that its reset
  // cleared.
  static constexpr int64_t holdMs = 5'000;

private:

  bool routed = false;
  std::optional<ProdigyFleetAnnouncing> sent;
  int64_t pausedAtMs = 0; // 0: not paused
  int64_t resumeAtMs = 0;
  bool updating = false;
  bool pauseAnnounced = false; // a shared prefix was announced when it began
  int64_t heldSinceMs = 0;

public:

  bool active(const NeuronBGPRuntime *bgp) const
  {
    return pausedAtMs != 0 || (bgp && (bgp->belongsToFleet() || bgp->holdsPublicPrefixes()));
  }

  // The master of the current control connection sent its fleet state, so it
  // knows NeuronTopic::fleetAnnouncing.
  // Every routing is answered with a report: it may come from a new master, or
  // from one that lost its place and has it back.
  void routingReceived(void)
  {
    routed = true;
    sent.reset();
  }

  void controlLost(void)
  {
    routed = false;
    sent.reset();
  }

  // Returns true when `announcing` is news for the master.
  bool report(const NeuronBGPRuntime *bgp, ProdigyFleetAnnouncing& announcing)
  {
    announcing = {};
    if (!routed) return false;
    if (bgp) bgp->fleetAnnouncing(announcing);
    if (sent && *sent == announcing) return false;
    sent = announcing;
    return true;
  }

  // Before a planned restart. Returns how long the restart still has to wait;
  // 0 at once when this machine announced nothing shared.
  uint32_t prepareRestart(NeuronBGPRuntime *bgp, int64_t nowMs)
  {
    if (bgp == nullptr || !bgp->belongsToFleet()) return 0;
    if (pausedAtMs == 0)
    {
      pausedAtMs = nowMs;
      pauseAnnounced = bgp->announcesFleetShared();
      bgp->pauseFleetShared(true);
    }
    resumeAtMs = std::max(resumeAtMs, nowMs + restartLimitMs);
    if (!pauseAnnounced) return 0;
    const int64_t left = pausedAtMs + withdrawMs - nowMs;
    return left > 0 ? uint32_t(left) : 0;
  }

  // The machine is about to be updated and restarted by the update itself.
  void updateStarted(NeuronBGPRuntime *bgp, int64_t nowMs)
  {
    (void)prepareRestart(bgp, nowMs);
    updating = pausedAtMs != 0;
  }

  bool awaitsUpdate(void) const
  {
    return updating;
  }

  void updateRunning(int64_t nowMs)
  {
    resumeAtMs = std::min(nowMs + updateGraceMs, pausedAtMs + updateLimitMs);
  }

  void restartCancelled(NeuronBGPRuntime *bgp)
  {
    pausedAtMs = resumeAtMs = 0;
    updating = false;
    if (bgp) bgp->pauseFleetShared(false);
  }

  void tick(NeuronBGPRuntime *bgp, int64_t nowMs)
  {
    if (pausedAtMs != 0 && nowMs >= resumeAtMs) restartCancelled(bgp);
    if (bgp == nullptr || !bgp->holdsPublicPrefixes()) heldSinceMs = 0;
    else if (heldSinceMs == 0) heldSinceMs = nowMs;
    else if (nowMs - heldSinceMs >= holdMs)
    {
      heldSinceMs = 0;
      bgp->releaseHeldPublicPrefixes();
    }
  }
};
