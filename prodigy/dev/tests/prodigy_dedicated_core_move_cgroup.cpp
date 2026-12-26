#include <prodigy/dev/tests/test_host_path_guard.h>
#include <prodigy/container.cpu.range.h>
#include <prodigy/neuron/container.cpu.quota.h>
#include <prodigy/dev/tests/test_signal.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <linux/io_uring.h>
#include <map>
#include <pthread.h>
#include <sstream>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <time.h>
#include <vector>

// The Neuron moves a dedicated container's cores while it runs: the defrag
// compacts them left into a hole through prodigyMoveDedicatedCoresAt. On a
// real cgroup v2 hierarchy, a container of width 2 has one thread pinned to
// each of its cores, an io_uring SQPOLL thread pinned with SQ_AFF, and an
// unpinned main thread. It is moved left by less than its width, exactly its
// width and more than its width (moving back right in between). After every
// move each pinned thread must be pinned to the corresponding core of the new
// range, the unpinned thread may use all of it, and the range the container
// reads for itself (prodigyContainerCurrentCPURange, what NeuronHub exposes)
// must match. Then a thread that keeps pinning itself to its index with
// prodigyPinThisThreadToContainerCPUIndex races a series of moves and must
// end on the right core.
//
// The container's main thread asked for its starting cores, as every process
// an earlier Neuron started did. The kernel narrows each later cpuset to that
// request, so without the Neuron's help an overlapping move would leave the
// thread on half its cores and a grow would never reach it. Last, containers
// started with each mask grow, a one-core container moves and grows, and a
// ring made before a move starts its worker thread after it.
//
// Two places to run it, both opt-in with PRODIGY_DEDICATED_CORE_MOVE_CGROUP=1
// (otherwise it skips with 77, so ctest never runs it):
// - inside a delegated scope (systemd-run --scope -p Delegate="cpuset cpu"),
//   writing only below that scope, without cpuset partitions;
// - as the only user of a disposable guest's cgroup root, with
//   PRODIGY_DEDICATED_CORE_MOVE_PARTITIONS=1: the container is a root
//   partition, as the Neuron makes it, and a move onto a sibling partition's
//   core must be refused, leaving the range and every pin as they were.

static constexpr int skipped = 77;
static constexpr uint16_t width = 2;

#ifndef PRODIGY_TEST_MOVE_DEDICATED_CORES
#define PRODIGY_TEST_MOVE_DEDICATED_CORES prodigyMoveDedicatedCoresAt
#endif

static std::string readFile(const std::string& path)
{
  std::ifstream file(path);
  std::stringstream text;
  text << file.rdbuf();
  std::string value = text.str();
  while (!value.empty() && (value.back() == '\n' || value.back() == ' ')) value.pop_back();
  return value;
}

static bool writeFile(const std::string& path, const std::string& value)
{
  const int fd = open(path.c_str(), O_WRONLY | O_CLOEXEC);
  if (fd < 0) return false;
  const ssize_t written = write(fd, value.data(), value.size());
  close(fd);
  return written == ssize_t(value.size());
}

static std::vector<int> parseCPUs(const std::string& list)
{
  std::vector<int> cpus;
  std::stringstream text(list);
  std::string range;
  while (std::getline(text, range, ','))
  {
    if (range.empty()) continue;
    const size_t dash = range.find('-');
    const int low = std::atoi(range.c_str());
    const int high = dash == std::string::npos ? low : std::atoi(range.c_str() + dash + 1);
    for (int cpu = low; cpu <= high; ++cpu) cpus.push_back(cpu);
  }
  return cpus;
}

static std::vector<int> affinity(pid_t tid)
{
  cpu_set_t set;
  CPU_ZERO(&set);
  std::vector<int> cpus;
  if (sched_getaffinity(tid, sizeof(set), &set) != 0) return cpus;
  for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
    if (CPU_ISSET(cpu, &set)) cpus.push_back(cpu);
  return cpus;
}

static std::vector<pid_t> threadsOf(const std::string& leaf)
{
  std::vector<pid_t> tids;
  std::istringstream text(readFile(leaf + "/cgroup.threads"));
  for (long tid; text >> tid;) tids.push_back(pid_t(tid));
  return tids;
}

static std::string commOf(pid_t tid)
{
  return readFile("/proc/" + std::to_string(tid) + "/comm");
}

// The container: a thread pinned to each core of [first, first + width), an
// SQPOLL thread pinned to its last core, a racing thread that waits to be
// started, and a main thread that answers range requests over a pipe.
struct ContainerProcess {
  pid_t pid = -1;
  int request = -1;  // parent -> child
  int reply = -1;    // child -> parent
};

enum : char { askRange = 'r', startRace = 's', stopRace = 't', askRacer = 'q', addMany = 'm', quit = 'x' };

// Threads added for the freeze timing: each pinned to one index, half of
// them spinning and half blocked.
static constexpr unsigned manyThreads = 256;

static bool askForCores(uint16_t first, uint16_t count)
{
  cpu_set_t set;
  CPU_ZERO(&set);
  for (uint16_t core = first; core < first + count; ++core) CPU_SET(core, &set);
  return sched_setaffinity(0, sizeof(set), &set) == 0;
}

// A process on [first, first + count) with a main thread that pins nothing
// and one thread pinned to pinnedIndex. It starts with the mask an earlier
// Neuron gave it (its starting cores) or with today's.
static pid_t startPlainContainer(const std::string& leaf, uint16_t first, uint16_t count, uint16_t pinnedIndex, bool earlierNeuron)
{
  int ready[2];
  if (pipe(ready) != 0) return -1;
  const pid_t pid = fork();
  if (pid == 0)
  {
    if (!writeFile(leaf + "/cgroup.procs", "0") || !(earlierNeuron ? askForCores(first, count) : prodigyFollowCpuset(0))) _exit(1);
    std::thread([&] {
      const char ok = 1;
      if (!askForCores(uint16_t(first + pinnedIndex), 1) || write(ready[1], &ok, 1) != 1) _exit(2);
      for (;;) pause();
    }).detach();
    for (;;) pause();
  }
  close(ready[1]);
  char started = 0;
  const bool ok = pid > 0 && read(ready[0], &started, 1) == 1;
  close(ready[0]);
  return ok ? pid : -1;
}

// Give the ring one read of an empty pipe that must run on a worker thread.
static bool blockWorker(int ring, const io_uring_params& params)
{
  int empty[2];
  static char byte;
  if (pipe(empty) != 0) return false;
  void *sq = mmap(nullptr, params.sq_off.array + params.sq_entries * sizeof(uint32_t), PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_POPULATE, ring, IORING_OFF_SQ_RING);
  void *entries = mmap(nullptr, params.sq_entries * sizeof(io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                       ring, IORING_OFF_SQES);
  if (sq == MAP_FAILED || entries == MAP_FAILED) return false;
  io_uring_sqe& sqe = *static_cast<io_uring_sqe *>(entries);
  sqe = {};
  sqe.opcode = IORING_OP_READ;
  sqe.flags = IOSQE_ASYNC;
  sqe.fd = empty[0];
  sqe.addr = uint64_t(uintptr_t(&byte));
  sqe.len = 1;
  static_cast<uint32_t *>(static_cast<void *>(static_cast<char *>(sq) + params.sq_off.array))[0] = 0;
  __atomic_store_n(static_cast<uint32_t *>(static_cast<void *>(static_cast<char *>(sq) + params.sq_off.tail)), 1, __ATOMIC_RELEASE);
  return syscall(__NR_io_uring_enter, ring, 1, 0, 0, nullptr, 0) == 1;
}

// A process that makes a ring on the cores it starts on, and its first worker
// thread when a byte arrives on request.
static pid_t startRingContainer(const std::string& leaf, int& request)
{
  int ready[2], down[2];
  if (pipe(ready) != 0 || pipe(down) != 0) return -1;
  const pid_t pid = fork();
  if (pid == 0)
  {
    io_uring_params params = {};
    char byte = 1;
    if (!writeFile(leaf + "/cgroup.procs", "0") || !prodigyFollowCpuset(0)) _exit(1);
    const int ring = int(syscall(__NR_io_uring_setup, 8, &params));
    if (ring < 0 || write(ready[1], &byte, 1) != 1 || read(down[0], &byte, 1) != 1 || !blockWorker(ring, params)) _exit(2);
    for (;;) pause();
  }
  close(ready[1]);
  close(down[0]);
  request = down[1];
  char started = 0;
  const bool ok = pid > 0 && read(ready[0], &started, 1) == 1;
  close(ready[0]);
  return ok ? pid : -1;
}

static ContainerProcess startContainer(const std::string& leaf, uint16_t first)
{
  int down[2], up[2];
  ContainerProcess process;
  if (pipe(down) != 0 || pipe(up) != 0) return process;
  const pid_t pid = fork();
  if (pid == 0)
  {
    close(down[1]);
    close(up[0]);
    if (!writeFile(leaf + "/cgroup.procs", "0") || !askForCores(first, width)) _exit(1);
    std::atomic<unsigned> pinned = 0;
    for (uint16_t index = 0; index < width; ++index)
    {
      std::thread([core = first + index, &pinned] {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(core, &set);
        if (sched_setaffinity(0, sizeof(set), &set) != 0) _exit(2);
        pinned += 1;
        for (;;) pause();
      }).detach();
    }
    io_uring_params params = {};
    params.flags = IORING_SETUP_SQPOLL | IORING_SETUP_SQ_AFF;
    params.sq_thread_cpu = first + width - 1;
    params.sq_thread_idle = 600'000;
    if (syscall(__NR_io_uring_setup, 8, &params) < 0) _exit(3);
    while (pinned.load() < width) usleep(1000);

    std::atomic<bool> racing = false;
    std::atomic<int> racerCPU = -1;
    std::atomic<bool> racerFailed = false;
    std::thread racer;
    for (char command; read(down[0], &command, 1) == 1;)
    {
      if (command == askRange)
      {
        ProdigyContainerCPURange range;
        int answer[2] = {-1, -1};
        if (prodigyContainerCurrentCPURange(range)) answer[0] = range.lowCPU, answer[1] = range.highCPU;
        if (write(up[1], answer, sizeof(answer)) != sizeof(answer)) _exit(4);
      }
      else if (command == startRace)
      {
        racing = true;
        racer = std::thread([&] {
          while (racing.load())
          {
            if (!prodigyPinThisThreadToContainerCPUIndex(1)) racerFailed = true;
          }
          // Where the kernel has it now, not where it last asked to be.
          cpu_set_t set;
          CPU_ZERO(&set);
          if (sched_getaffinity(0, sizeof(set), &set) == 0 && CPU_COUNT(&set) == 1)
            for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu)
              if (CPU_ISSET(cpu, &set)) racerCPU = cpu;
        });
        const char ok = 1;
        if (write(up[1], &ok, 1) != 1) _exit(4);
      }
      else if (command == stopRace)
      {
        racing = false;
        racer.join();
        const int answer[2] = {racerCPU.load(), racerFailed.load() ? 1 : 0};
        if (write(up[1], answer, sizeof(answer)) != sizeof(answer)) _exit(4);
      }
      else if (command == addMany)
      {
        ProdigyContainerCPURange range;
        if (!prodigyContainerCurrentCPURange(range)) _exit(6);
        std::atomic<unsigned> added = 0;
        for (unsigned index = 0; index < manyThreads; ++index)
        {
          std::thread([core = range.lowCPU + int(index % width), spin = index % 2 == 0, &added] {
            cpu_set_t set;
            CPU_ZERO(&set);
            CPU_SET(core, &set);
            if (sched_setaffinity(0, sizeof(set), &set) != 0) _exit(7);
            added += 1;
            volatile uint64_t count = 0;
            if (spin)
              for (;;) count = count + 1;
            for (;;) pause();
          }).detach();
        }
        while (added.load() < manyThreads) usleep(1000);
        const char ok = 1;
        if (write(up[1], &ok, 1) != 1) _exit(4);
      }
      else if (command == quit)
      {
        _exit(0);
      }
    }
    _exit(5);
  }
  close(down[0]);
  close(up[1]);
  process.pid = pid;
  process.request = down[1];
  process.reply = up[0];
  // Wait until every thread has pinned itself: the range request is answered
  // only after the setup loop above.
  return process;
}

static bool askContainerRange(const ContainerProcess& process, int& low, int& high)
{
  const char command = askRange;
  int answer[2] = {-1, -1};
  if (write(process.request, &command, 1) != 1 || read(process.reply, answer, sizeof(answer)) != sizeof(answer)) return false;
  low = answer[0];
  high = answer[1];
  return true;
}

int main()
{
  const char *enabled = getenv("PRODIGY_DEDICATED_CORE_MOVE_CGROUP");
  if (enabled == nullptr || std::strcmp(enabled, "1") != 0)
  {
    std::puts("SKIP: set PRODIGY_DEDICATED_CORE_MOVE_CGROUP=1 inside a delegated cgroup scope or a disposable guest");
    return skipped;
  }
  const char *partitionsText = getenv("PRODIGY_DEDICATED_CORE_MOVE_PARTITIONS");
  const bool partitions = partitionsText && std::strcmp(partitionsText, "1") == 0;

  const std::string self = readFile("/proc/self/cgroup");
  if (self.rfind("0::/", 0) != 0 || self.find('\n') != std::string::npos)
  {
    std::fprintf(stderr, "FAIL: not on a pure cgroup v2 hierarchy: %s\n", self.c_str());
    return EXIT_FAILURE;
  }
  const std::string relative = self.substr(3);
  if (relative.find("..") != std::string::npos ||
      (partitions ? relative != "/" : relative.find(".scope") == std::string::npos))
  {
    std::fprintf(stderr, "FAIL: run in a delegated scope, or with partitions at a disposable guest's root: cgroup=%s\n", relative.c_str());
    return EXIT_FAILURE;
  }
  const std::string base = partitions ? std::string("/sys/fs/cgroup") : "/sys/fs/cgroup" + relative;
  prodigyTestRequireCgroupBoundary(base.c_str());
  const std::string savedSubtree = readFile(base + "/cgroup.subtree_control");
  const std::vector<int> available = parseCPUs(readFile(base + "/cpuset.cpus.effective"));
  // Six contiguous CPUs: the container starts on the top two and moves left
  // by 1, 2 and 3 cores. With partitions, the lowest stays with the pool.
  int low = -1;
  for (size_t index = 0; index + 6 <= available.size(); ++index)
  {
    if (available[index + 5] == available[index] + 5)
    {
      low = available[index];
      break;
    }
  }
  if (low < 0)
  {
    std::fprintf(stderr, "FAIL: need 6 contiguous CPUs, have %s\n", readFile(base + "/cpuset.cpus.effective").c_str());
    return EXIT_FAILURE;
  }
  const uint16_t home = uint16_t(low + 4);

  const std::string runner = base + "/core-move-runner", pool = base + "/core-move-pool";
  const std::string dedicated = pool + "/dedicated.slice", leaf = dedicated + "/leaf";
  const std::string blocker = pool + "/blocker.slice";
  const std::string poolCPUs = prodigyCPURangeText(uint16_t(low), 6);
  bool ok = mkdir(runner.c_str(), 0755) == 0 && writeFile(runner + "/cgroup.procs", "0") &&
            writeFile(base + "/cgroup.subtree_control", "+cpuset") && mkdir(pool.c_str(), 0755) == 0 &&
            writeFile(pool + "/cpuset.cpus", poolCPUs) &&
            (!partitions || writeFile(pool + "/cpuset.cpus.partition", "root")) &&
            writeFile(pool + "/cgroup.subtree_control", "+cpuset") && mkdir(dedicated.c_str(), 0755) == 0 &&
            writeFile(dedicated + "/cpuset.cpus", prodigyCPURangeText(home, width)) &&
            (!partitions || writeFile(dedicated + "/cpuset.cpus.partition", "root")) &&
            mkdir(leaf.c_str(), 0755) == 0;
  if (!ok)
  {
    std::fprintf(stderr, "FAIL: building the hierarchy under %s: %s\n", base.c_str(), std::strerror(errno));
    return EXIT_FAILURE;
  }

  unsigned failures = 0;
  auto expect = [&](bool okay, const std::string& name) {
    std::printf("%s: %s\n", okay ? "ok" : "FAIL", name.c_str());
    if (!okay) ++failures;
  };
  std::printf("cpus pool=%s container=%s partitions=%d\n", poolCPUs.c_str(), prodigyCPURangeText(home, width).c_str(), int(partitions));
  if (partitions)
  {
    expect(readFile(pool + "/cpuset.cpus.partition") == "root" && readFile(dedicated + "/cpuset.cpus.partition") == "root",
           "the pool and the dedicated container are valid root partitions");
  }

  ContainerProcess container = startContainer(leaf, home);
  int rangeLow = -1, rangeHigh = -1;
  expect(container.pid > 0 && askContainerRange(container, rangeLow, rangeHigh) && rangeLow == home && rangeHigh == home + width - 1,
         "the container started and reads its own range " + std::to_string(rangeLow) + "-" + std::to_string(rangeHigh));

  // Which core index each pinned thread holds.
  std::map<pid_t, int> pinnedIndex;
  pid_t unpinned = 0, sqpoll = 0;
  for (pid_t tid : threadsOf(leaf))
  {
    const std::vector<int> cpus = affinity(tid);
    if (commOf(tid).rfind("iou-sqp", 0) == 0) sqpoll = tid;
    if (cpus.size() == 1) pinnedIndex[tid] = cpus[0] - home;
    else if (unpinned == 0) unpinned = tid;
  }
  expect(pinnedIndex.size() == width + 1 && sqpoll != 0 && pinnedIndex.contains(sqpoll) && unpinned != 0,
         "one thread pinned per core, the SQPOLL thread pinned and listed in cgroup.threads, one unpinned thread");

  const int sliceFD = open(dedicated.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  uint16_t current = home;
  auto checkPlacement = [&](uint16_t rangeLowCPU, const std::string& when) {
    bool exact = true;
    for (const auto& [tid, index] : pinnedIndex)
    {
      const std::vector<int> cpus = affinity(tid);
      const bool right = cpus.size() == 1 && cpus[0] == rangeLowCPU + index;
      if (!right)
      {
        std::printf("  %s: thread %d (%s) index %d is on %s, want %d\n", when.c_str(), int(tid), commOf(tid).c_str(), index,
                    cpus.size() == 1 ? std::to_string(cpus[0]).c_str() : "several cores (unpinned)", rangeLowCPU + index);
      }
      exact = exact && right;
    }
    const bool whole = affinity(unpinned) == parseCPUs(prodigyCPURangeText(rangeLowCPU, width));
    int readLow = -1, readHigh = -1;
    const bool read = askContainerRange(container, readLow, readHigh) && readLow == rangeLowCPU && readHigh == rangeLowCPU + width - 1;
    expect(exact, when + ": every pinned thread, the SQPOLL thread included, is on the corresponding core");
    expect(whole, when + ": the unpinned thread may run on the whole range and nothing else");
    expect(read, when + ": the container reads its range as " + prodigyCPURangeText(rangeLowCPU, width) + " (read " +
                     std::to_string(readLow) + "-" + std::to_string(readHigh) + ")");
  };
  auto move = [&](uint16_t to, const std::string& when) {
    std::string failure;
    const bool moved = PRODIGY_TEST_MOVE_DEDICATED_CORES(sliceFD, current, to, width, partitions, failure);
    expect(moved && failure.empty(), when + ": the move " + prodigyCPURangeText(current, width) + " -> " +
                                         prodigyCPURangeText(to, width) + " succeeds " + failure);
    if (moved) current = to;
    expect(readFile(dedicated + "/cpuset.cpus.effective") == prodigyCPURangeText(to, width), when + ": the kernel has the new range");
    if (partitions) expect(readFile(dedicated + "/cpuset.cpus.partition") == "root", when + ": the partition is valid");
    checkPlacement(to, when);
  };

  if (partitions)
  {
    // A sibling partition holds a target core: the move must be refused and
    // leave the range, the partition and every pin as they were.
    const uint16_t blocked = uint16_t(low + 1);
    const bool held = mkdir(blocker.c_str(), 0755) == 0 && writeFile(blocker + "/cpuset.cpus", std::to_string(blocked)) &&
                      writeFile(blocker + "/cpuset.cpus.partition", "root") &&
                      readFile(blocker + "/cpuset.cpus.partition") == "root";
    expect(held, "a sibling partition holds core " + std::to_string(blocked));
    std::string failure;
    const bool moved = PRODIGY_TEST_MOVE_DEDICATED_CORES(sliceFD, home, blocked, width, true, failure);
    std::printf("  refused move: %s\n", failure.c_str());
    expect(!moved, "a move onto another partition's core is refused");
    expect(readFile(dedicated + "/cpuset.cpus") == prodigyCPURangeText(home, width) &&
               readFile(dedicated + "/cpuset.cpus.partition") == "root" && readFile(dedicated + "/cgroup.freeze") == "0",
           "the refused move leaves the range, a valid partition and a thawed container");
    checkPlacement(home, "refused");

    // A container with no pinned thread gives no re-pin failure to notice:
    // the kernel keeps its partition "root" while it silently owns only the
    // cores the sibling does not hold. The move must still be refused.
    const std::string idle = pool + "/idle.slice";
    const uint16_t idleHome = uint16_t(low + 2);
    const bool idleBuilt = mkdir(idle.c_str(), 0755) == 0 && mkdir((idle + "/leaf").c_str(), 0755) == 0 &&
                           writeFile(idle + "/cpuset.cpus", prodigyCPURangeText(idleHome, width)) &&
                           writeFile(idle + "/cpuset.cpus.partition", "root") &&
                           readFile(idle + "/cpuset.cpus.exclusive.effective") == prodigyCPURangeText(idleHome, width);
    expect(idleBuilt, "an idle dedicated container holds " + prodigyCPURangeText(idleHome, width));
    const int idleFD = open(idle.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    std::string idleFailure;
    const bool idleMoved = PRODIGY_TEST_MOVE_DEDICATED_CORES(idleFD, idleHome, blocked, width, true, idleFailure);
    std::printf("  refused idle move: %s\n", idleFailure.c_str());
    expect(!idleMoved, "an idle container's move onto another partition's core is refused");
    expect(readFile(idle + "/cpuset.cpus.exclusive.effective") == prodigyCPURangeText(idleHome, width),
           "the refused idle move leaves it every core it had");
    if (idleFD >= 0) close(idleFD);
    rmdir((idle + "/leaf").c_str());
    rmdir(idle.c_str());
    rmdir(blocker.c_str());
  }

  move(uint16_t(home - 1), "left by 1 (less than the width)");
  move(home, "back right by 1");
  move(uint16_t(home - 2), "left by 2 (exactly the width)");
  move(home, "back right by 2");
  move(uint16_t(home - 3), "left by 3 (more than the width)");
  move(home, "back right by 3");

  // A thread pinning itself to index 1 through the helper, while the cores
  // move back and forth.
  const char start = startRace;
  char started = 0;
  expect(write(container.request, &start, 1) == 1 && read(container.reply, &started, 1) == 1, "the racing thread starts");
  for (int round = 0; round < 100; ++round)
  {
    std::string failure;
    const uint16_t to = current == home ? uint16_t(home - 3) : home;
    if (!PRODIGY_TEST_MOVE_DEDICATED_CORES(sliceFD, current, to, width, partitions, failure))
    {
      expect(false, "race round " + std::to_string(round) + " move: " + failure);
      break;
    }
    current = to;
  }
  const char stop = stopRace;
  int raced[2] = {-1, 1};
  const bool stopped = write(container.request, &stop, 1) == 1 && read(container.reply, raced, sizeof(raced)) == sizeof(raced);
  expect(stopped && raced[1] == 0 && raced[0] == current + 1,
         "after 100 moves the racing thread is pinned to index 1 of the final range (core " + std::to_string(raced[0]) +
             ", want " + std::to_string(current + 1) + ", helper failures " + std::to_string(raced[1]) + ")");
  checkPlacement(current, "after the race");

  // How long a move holds a container with many threads frozen: the whole
  // call bounds it, since the freeze is its first step and the thaw its last.
  const char many = addMany;
  char added = 0;
  expect(write(container.request, &many, 1) == 1 && read(container.reply, &added, 1) == 1,
         std::to_string(manyThreads) + " more pinned threads start, half of them spinning");
  std::map<pid_t, int> manyIndex;
  for (pid_t tid : threadsOf(leaf))
  {
    const std::vector<int> cpus = affinity(tid);
    if (cpus.size() == 1) manyIndex[tid] = cpus[0] - current;
  }
  expect(manyIndex.size() >= manyThreads + width + 1, "every added thread is pinned (" + std::to_string(manyIndex.size()) + " pinned)");
  std::vector<double> took;
  for (int round = 0; round < 50; ++round)
  {
    std::string failure;
    const uint16_t to = current == home ? uint16_t(home - 3) : home;
    timespec before {}, after {};
    clock_gettime(CLOCK_MONOTONIC, &before);
    const bool moved = PRODIGY_TEST_MOVE_DEDICATED_CORES(sliceFD, current, to, width, partitions, failure);
    clock_gettime(CLOCK_MONOTONIC, &after);
    if (!moved)
    {
      expect(false, "many-thread round " + std::to_string(round) + " move: " + failure);
      break;
    }
    took.push_back(double(after.tv_sec - before.tv_sec) * 1e3 + double(after.tv_nsec - before.tv_nsec) / 1e6);
    current = to;
  }
  unsigned misplaced = 0;
  for (const auto& [tid, index] : manyIndex)
  {
    const std::vector<int> cpus = affinity(tid);
    if (cpus.size() != 1 || cpus[0] != current + index) ++misplaced;
  }
  expect(misplaced == 0, "after 50 many-thread moves every pinned thread is on its index (" + std::to_string(misplaced) + " misplaced)");
  if (!took.empty())
  {
    std::sort(took.begin(), took.end());
    std::printf("  frozen move with %zu threads: min %.3f ms, median %.3f ms, p90 %.3f ms, max %.3f ms over %zu moves\n",
                threadsOf(leaf).size(), took.front(), took[took.size() / 2], took[took.size() * 9 / 10], took.back(), took.size());
  }

  if (container.pid > 1)
  {
    const char bye = quit;
    (void)write(container.request, &bye, 1);
    (void)prodigyTestKill(container.pid, SIGKILL);
    waitpid(container.pid, nullptr, 0);
  }

  // Then the container grows, as applyContainerCPUCoreTarget grows it: where
  // may its main thread and its pinned one run?
  auto holds = [&](const std::string& cpus) {
    return writeFile(dedicated + "/cpuset.cpus", cpus) && readFile(dedicated + "/cpuset.cpus.effective") == cpus &&
           (!partitions || readFile(dedicated + "/cpuset.cpus.partition") == "root");
  };
  auto pinnedThreadOf = [&](pid_t pid) {
    for (pid_t tid : threadsOf(leaf))
      if (tid != pid) return tid;
    return pid_t(-1);
  };
  auto finish = [&](pid_t pid) {
    if (pid <= 1) return;
    (void)prodigyTestKill(pid, SIGKILL);
    waitpid(pid, nullptr, 0);
  };
  const uint16_t first = uint16_t(home - 2);
  for (const bool earlierNeuron : {false, true})
  {
    const std::string when = earlierNeuron ? "a container started on its first cores' mask" : "a container started on every CPU's mask";
    const pid_t pid = holds(prodigyCPURangeText(first, 2)) ? startPlainContainer(leaf, first, 2, 1, earlierNeuron) : -1;
    const pid_t pinned = pinnedThreadOf(pid);
    expect(pid > 1 && affinity(pid) == parseCPUs(prodigyCPURangeText(first, 2)) && affinity(pinned) == std::vector<int> {first + 1},
           when + " starts on its two cores");
    expect(holds(prodigyCPURangeText(first, 3)), when + " gains a core");
    const size_t reached = affinity(pid).size();
    expect(reached == (earlierNeuron ? 2 : 3), when + ": the kernel alone lets its main thread run on " + std::to_string(reached) + " of 3 cores");
    std::string failure;
    expect(prodigyWidenGrownContainerAt(sliceFD, first, 2, 3, failure) && affinity(pid) == parseCPUs(prodigyCPURangeText(first, 3)) &&
               affinity(pinned) == std::vector<int> {first + 1},
           when + ": its main thread may use the gained core and its pinned one stays " + failure);
    finish(pid);
  }
  {
    // On one core the main thread and the pinned one have the same mask. The
    // move must still tell them apart, or the main thread stays on one core
    // of the two it gains.
    const pid_t pid = holds(std::to_string(home)) ? startPlainContainer(leaf, home, 1, 0, false) : -1;
    const pid_t pinned = pinnedThreadOf(pid);
    std::string failure;
    expect(pid > 1 && PRODIGY_TEST_MOVE_DEDICATED_CORES(sliceFD, home, uint16_t(home - 1), 1, partitions, failure) &&
               affinity(pid) == std::vector<int> {home - 1} && affinity(pinned) == std::vector<int> {home - 1},
           "a one-core container moves left by 1 " + failure);
    expect(holds(prodigyCPURangeText(uint16_t(home - 1), 2)) && affinity(pid) == parseCPUs(prodigyCPURangeText(uint16_t(home - 1), 2)) &&
               affinity(pinned) == std::vector<int> {home - 1},
           "after it gains a core its main thread may use both and its pinned one stays on the first");
    finish(pid);
  }
  {
    // A ring made on one core starts its worker after the container moved
    // off that core and grew. Before Linux 7.3.7 the worker starts on the
    // old core; it must neither stay there nor refuse the next move.
    int request = -1;
    std::string failure;
    const pid_t pid = holds(std::to_string(home)) ? startRingContainer(leaf, request) : -1;
    const char go = 1;
    const uint16_t moved = uint16_t(home - 2);
    pid_t worker = -1;
    expect(pid > 1 && PRODIGY_TEST_MOVE_DEDICATED_CORES(sliceFD, home, moved, 1, partitions, failure) &&
               holds(prodigyCPURangeText(moved, 2)) && write(request, &go, 1) == 1,
           "a container with a ring moves off its one core and grows " + failure);
    for (int attempt = 0; attempt < 1000 && worker < 0; ++attempt, usleep(1000))
      for (pid_t tid : threadsOf(leaf))
        if (commOf(tid).rfind("iou-wrk", 0) == 0) worker = tid;
    const std::vector<int> cores = affinity(worker);
    std::printf("  the kernel started the ring's worker on %zu cores from %d\n", cores.size(), cores.empty() ? -1 : cores[0]);
    expect(worker > 0 && PRODIGY_TEST_MOVE_DEDICATED_CORES(sliceFD, moved, uint16_t(moved - 1), 2, partitions, failure) &&
               affinity(worker) == parseCPUs(prodigyCPURangeText(uint16_t(moved - 1), 2)),
           "the container moves again and the ring's worker may use both its cores " + failure);
    if (request >= 0) close(request);
    finish(pid);
  }
  if (sliceFD >= 0) close(sliceFD);

  // A cgroup's directory goes once its last task has exited; a non-root
  // cgroup takes processes only with no controllers enabled for children.
  auto remove = [](const std::string& path) {
    for (int attempt = 0; attempt < 200; ++attempt)
    {
      if (rmdir(path.c_str()) == 0) return true;
      if (errno != EBUSY) return false;
      usleep(5'000);
    }
    return false;
  };
  bool cleaned = remove(leaf) && remove(dedicated) && remove(pool);
  if (savedSubtree.find("cpuset") == std::string::npos) cleaned = writeFile(base + "/cgroup.subtree_control", "-cpuset") && cleaned;
  cleaned = writeFile(base + "/cgroup.procs", "0") && remove(runner) && cleaned;
  expect(cleaned, "the test's cgroups are removed");

  if (failures == 0) std::puts("PASS: a dedicated container's pinned threads and its own view of its range follow every move");
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
