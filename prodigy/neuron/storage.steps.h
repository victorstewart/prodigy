#pragma once

#include <prodigy/artifact.io.h>
#include <algorithm>
#include <list>
#include <set>
#include <system_error>
#include <utility>

// Ring owns the queue and every callback. Only work and its result cross to
// a worker. A silent data mount costs a worker, never the image worker.
// This cannot isolate /containers itself (on bare metal it may share the
// data disks), or a machine-wide Btrfs mount lock. Unknown old grants wait
// for every mount. A hung operation keeps its containers until it returns,
// even if the master abandons a launch after ten minutes. A process stuck
// in the kernel can keep its cores. Hardware inventory and notifying the
// master about silent mounts are outside this queue.
class ProdigyStorageSteps {
  using Work = std::function<bool(String *)>;
  using Done = std::function<void(bool, int, String)>;
  struct Step {
    Vector<uint128_t> containers;
    Vector<String> mounts;
    Work work;
    Done done;
    bool abandonable;
    std::function<void()> blocked;
    // Gives up its place like an abandonable step, but only while it waits
    // and this answers true. It must not submit a step.
    std::function<bool()> droppable;
    bool limitLogged = false;
  };

  struct Worker {
    std::unique_ptr<ProdigyArtifactIO> io;
    std::unique_ptr<Step> step;
    String mount;
  };
  static constexpr size_t maximumAside = 32;
  Vector<String> silent;
  std::list<std::unique_ptr<Step>> waiting;
  Worker active;
  std::list<Worker> aside;
  std::list<std::unique_ptr<ProdigyArtifactIO>> retired;
  bool pumping = false;
  bool stopping = false;
  bool paused = false;

  String obstruction(const Step& step) const
  {
    for (const auto& mount : step.mounts)
      if (std::find(silent.begin(), silent.end(), mount) != silent.end()) return mount;
    return {};
  }

  // An abandoned read still holds its place until the worker returns.
  // Its work must own its inputs and output independently of the caller.
  static void notify(Step& step, String mount)
  {
    auto blocked = std::exchange(step.blocked, {});
    Done abandoned;
    if (step.abandonable) abandoned = std::exchange(step.done, {});
    if (blocked) blocked();
    if (abandoned) abandoned(false, ETIMEDOUT, std::move(mount));
  }

  void finish(Step *step, bool ok, int error, String failure)
  {
    auto done = std::move(step->done);
    if (active.step.get() == step) active.step.reset();
    else
    {
      auto it = std::find_if(aside.begin(), aside.end(), [step](const Worker& w) { return w.step.get() == step; });
      retired.push_back(std::move(it->io));
      aside.erase(it);
    }
    if (done) done(ok, error, std::move(failure));
    pump();
  }

  bool start()
  {
    if (!active.io)
    {
      try { active.io = ProdigyArtifactIO::startOwned(); }
      catch (const std::system_error&) { return false; }
      if (!active.io) return false;
    }
    struct Result {
      bool ok = false;
      int error = 0;
      String failure;
    };
    auto result = std::make_shared<Result>();
    Step *step = active.step.get();
    return active.io->submitFinal(0,
        [work = std::move(step->work), result] {
          errno = 0;
          result->ok = work(&result->failure);
          result->error = errno;
        },
        [this, step, result] { finish(step, result->ok, result->error, std::move(result->failure)); },
        [this, step](std::exception_ptr) {
          String failure;
          failure.assign("container storage step failed"_ctv);
          finish(step, false, EIO, std::move(failure));
        });
  }

  // Restart selection after calling out. A resumed coroutine may submit,
  // change the silent list or initiate shutdown before returning here.
  bool advance()
  {
    if (active.step)
    {
      String mount = obstruction(*active.step);
      if (!mount.empty())
      {
        if (aside.size() + retired.size() < maximumAside)
        {
          active.mount = mount;
          aside.push_back(std::move(active));
          notify(*aside.back().step, std::move(mount));
          return true;
        }
        if (!active.step->limitLogged)
        {
          active.step->limitLogged = true;
          basics_log("storage worker kept on silent mount %s: 32 workers already set aside or retiring\n", mount.c_str());
          notify(*active.step, std::move(mount));
          return true;
        }
      }
    }

    if (paused || waiting.empty() || (active.step && silent.empty())) return false;
    std::set<uint128_t> held;
    if (!active.step)
      for (const auto& worker : aside)
        held.insert(worker.step->containers.begin(), worker.step->containers.end());
    auto next = waiting.end();
    for (auto it = waiting.begin(); it != waiting.end(); ++it)
    {
      if (next != waiting.end() && silent.empty()) break;
      Step& step = **it;
      String mount = obstruction(step);
      const bool drop = !mount.empty() && (step.abandonable || (step.droppable && step.droppable()));
      if (drop || (!mount.empty() && step.blocked))
      {
        std::unique_ptr<Step> dropped;
        if (drop)
        {
          step.abandonable = true;
          dropped = std::move(*it);
          waiting.erase(it);
        }
        notify(step, std::move(mount));
        return true;
      }
      if (active.step || next != waiting.end()) continue;
      bool free = true;
      // Reserve both IDs even when the first one is already held.
      for (uint128_t id : step.containers)
        if (!held.insert(id).second) free = false;
      if (free && mount.empty()) next = it;
    }
    if (next == waiting.end()) return false;
    active.step = std::move(*next);
    waiting.erase(next);
    if (start()) return false;
    String failure;
    failure.assign("container storage worker unavailable"_ctv);
    finish(active.step.get(), false, EAGAIN, std::move(failure));
    return true;
  }

  void pump()
  {
    if (pumping) return;
    pumping = true;
    while (!stopping && advance()) {}
    pumping = false;
  }

public:
  ProdigyStorageSteps() = default;
  ProdigyStorageSteps(const ProdigyStorageSteps&) = delete;
  ProdigyStorageSteps& operator=(const ProdigyStorageSteps&) = delete;

  void submit(Vector<uint128_t> containers, Vector<String> mounts, Work work, Done done,
              bool abandonable = false, std::function<void()> blocked = {}, std::function<bool()> droppable = {})
  {
    if (stopping)
    {
      if (done) done(false, ECANCELED, {});
      return;
    }
    waiting.push_back(std::make_unique<Step>(Step{std::move(containers), std::move(mounts), std::move(work),
                                                  std::move(done), abandonable, std::move(blocked), std::move(droppable)}));
    if (!active.step || !obstruction(*waiting.back()).empty()) pump();
  }

  void refresh(const Vector<String>& mounts)
  {
    silent = mounts;
    reap();
    pump();
  }

  // Pause dispatch before the last health check. A step already running
  // can still be set aside, and cancellation restores the waiting list.
  void pauseDispatch(bool pause)
  {
    paused = pause;
    if (!pause) pump();
  }

  bool dispatchPaused() const { return paused; }
  bool running() const { return active.step != nullptr; }

  bool setAside() const { return !aside.empty(); }

  String blockedMount() const
  {
    if (setAside()) return aside.front().mount;
    return silent.empty() ? String{} : silent[0];
  }

  // Called on later Ring turns. The ArtifactIO barrier also refuses to
  // dispose of an endpoint reentrantly from its own completion.
  void reap()
  {
    if (retired.remove_if([](const auto& io) { return io->quiesceForExec(); })) pump();
  }

  bool quiesceForExec()
  {
    stopping = true;
    auto dropped = std::move(waiting);
    reap();
    bool ready = retired.empty();
    if (active.io && !active.io->quiesceForExec()) ready = false;
    for (auto& worker : aside)
      if (!worker.io->quiesceForExec()) ready = false;
    return ready;
  }
};
