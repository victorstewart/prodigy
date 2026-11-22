#pragma once

// The private BGP listener is the only native socket which needs an operator
// firewall exception.  Keep this small owner independent from UFW's global
// configuration: it is active only when UFW is already active, owns one
// comment-tagged IPv6 rule, and never changes a default policy or a foreign
// rule.

#include <spawn.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <string_view>
#include <vector>

using ProdigyPrivateBGPFirewallCommandExecutor = bool (*)(void *, const Vector<String>&, String&, int&);

static inline bool prodigyPrivateBGPFirewallExecuteFixedArgv(
    void *, const Vector<String>& command, String& output, int& exitStatus)
{
  output.clear(); exitStatus = -1;
  if (command.empty()) return false;
  int pipeFD[2] = {-1, -1};
  if (::pipe(pipeFD) != 0) return false;
  Vector<String> ownedArguments = command;
  std::vector<char *> argv = {};
  argv.reserve(ownedArguments.size() + 1);
  // Basics::String's byte storage is not implicitly C-string terminated.  Its
  // non-const c_str() both provides and preserves the terminator for exec.
  for (String& argument : ownedArguments) argv.push_back(const_cast<char *>(argument.c_str()));
  argv.push_back(nullptr);
  posix_spawn_file_actions_t actions = {};
  if (posix_spawn_file_actions_init(&actions) != 0) { ::close(pipeFD[0]); ::close(pipeFD[1]); return false; }
  (void)posix_spawn_file_actions_adddup2(&actions, pipeFD[1], STDOUT_FILENO);
  (void)posix_spawn_file_actions_adddup2(&actions, pipeFD[1], STDERR_FILENO);
  (void)posix_spawn_file_actions_addclose(&actions, pipeFD[0]);
  extern char **environ;
  pid_t pid = -1;
  const int spawned = posix_spawnp(&pid, argv.front(), &actions, nullptr, argv.data(), environ);
  posix_spawn_file_actions_destroy(&actions); ::close(pipeFD[1]);
  if (spawned != 0) { ::close(pipeFD[0]); if (spawned == ENOENT) { exitStatus = 127; return true; } return false; }
  const int existingFlags = ::fcntl(pipeFD[0], F_GETFL, 0);
  if (existingFlags < 0 || ::fcntl(pipeFD[0], F_SETFL, existingFlags | O_NONBLOCK) != 0) {
    (void)::kill(pid, SIGKILL); while (::waitpid(pid, nullptr, 0) < 0 && errno == EINTR) { } ::close(pipeFD[0]); return false;
  }
  char bytes[1024] = {};
  int status = -1; bool exited = false;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
  while (!exited) {
    for (;;) {
      const ssize_t received = ::read(pipeFD[0], bytes, sizeof(bytes));
      if (received > 0) { if (output.size() < 16384) output.append(bytes, std::min<size_t>(size_t(received), 16384 - output.size())); continue; }
      if (received < 0 && errno == EINTR) continue;
      if (received < 0 && errno != EAGAIN && errno != EWOULDBLOCK) { (void)::kill(pid, SIGKILL); while (::waitpid(pid, nullptr, 0) < 0 && errno == EINTR) { } ::close(pipeFD[0]); return false; }
      break;
    }
    const pid_t waited = ::waitpid(pid, &status, WNOHANG);
    if (waited == pid) { exited = true; break; }
    if (waited < 0 && errno == EINTR) continue;
    if (waited < 0 || std::chrono::steady_clock::now() >= deadline) {
      (void)::kill(pid, SIGKILL); while (::waitpid(pid, nullptr, 0) < 0 && errno == EINTR) { } ::close(pipeFD[0]); return false;
    }
    struct pollfd readable = {pipeFD[0], POLLIN, 0}; (void)::poll(&readable, 1, 25);
  }
  // The child has exited, but a final short read may still be buffered.
  for (;;) { const ssize_t received = ::read(pipeFD[0], bytes, sizeof(bytes)); if (received > 0) { if (output.size() < 16384) output.append(bytes, std::min<size_t>(size_t(received), 16384 - output.size())); continue; } if (received < 0 && errno == EINTR) continue; break; }
  ::close(pipeFD[0]);
  exitStatus = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
  return true;
}

class ProdigyPrivateBGPFirewallAdmission {
  ProdigyPrivateBGPFirewallCommandExecutor executor = prodigyPrivateBGPFirewallExecuteFixedArgv;
  void *executorContext = nullptr;
  String tag = {};
  String peer = {}, local = {};
  // A disabled UFW has no rule to install, but repeated route callbacks must
  // not respawn `ufw status` on every tick.  This caches only that no-op;
  // `owned` remains reserved for a rule we must later retire.
  String inactiveTag = {}, inactivePeer = {}, inactiveLocal = {};
  bool owned = false;
  std::chrono::steady_clock::time_point nextProbe = {};

  bool run(const Vector<String>& command, String& output, int& status) const
  { return executor != nullptr && executor(executorContext, command, output, status); }

  enum class UFWState : uint8_t { inactive, active, failed };

  UFWState active(void) const
  {
    Vector<String> command = {"ufw"_ctv, "status"_ctv}; String output = {}; int status = -1;
    if (!run(command, output, status)) return UFWState::failed;
    const std::string_view text(reinterpret_cast<const char *>(output.data()), output.size());
    if (status == 127 || (status == 0 && text.find("Status: inactive") != std::string_view::npos)) return UFWState::inactive;
    return status == 0 && text.find("Status: active") != std::string_view::npos ? UFWState::active : UFWState::failed;
  }

  bool rule(const char *action, const String& source, const String& destination, const String& expectedTag, int& status) const
  {
    String source128 = {}, destination128 = {};
    source128.assign(source); source128.append("/128"_ctv);
    destination128.assign(destination); destination128.append("/128"_ctv);
    Vector<String> command = {"ip6tables"_ctv, "-w"_ctv, "5"_ctv, action, "INPUT"_ctv, "-s"_ctv, source128,
        "-d"_ctv, destination128, "-p"_ctv, "tcp"_ctv, "--dport"_ctv, "179"_ctv,
        "-m"_ctv, "conntrack"_ctv, "--ctstate"_ctv, "NEW"_ctv, "-m"_ctv, "comment"_ctv,
        "--comment"_ctv, expectedTag, "-j"_ctv, "ACCEPT"_ctv};
    String output = {}; return run(command, output, status);
  }

  bool removeStaleOwned(const String& expectedTag, const String& currentPeer, const String& currentLocal) const
  {
    Vector<String> list = {"ip6tables-save"_ctv, "-t"_ctv, "filter"_ctv}; String output = {}; int status = -1;
    if (!run(list, output, status) || status != 0) return false;
    const std::string_view all(reinterpret_cast<const char *>(output.data()), output.size()); size_t cursor = 0;
    const std::string_view expectedTagText(reinterpret_cast<const char *>(expectedTag.data()), expectedTag.size());
    while (cursor < all.size()) {
      const size_t end = all.find('\n', cursor); const std::string_view line = all.substr(cursor, end == std::string_view::npos ? all.size() - cursor : end - cursor);
      cursor = end == std::string_view::npos ? all.size() : end + 1;
      if (line.find(expectedTagText) == std::string_view::npos) continue;
      const size_t sourceAt = line.find(" -s "), destinationAt = line.find(" -d ");
      if (sourceAt == std::string_view::npos || destinationAt == std::string_view::npos) return false;
      const size_t sourceBegin = sourceAt + 4, destinationBegin = destinationAt + 4;
      const size_t sourceEnd = line.find(' ', sourceBegin), destinationEnd = line.find(' ', destinationBegin);
      if (sourceEnd == std::string_view::npos || destinationEnd == std::string_view::npos) return false;
      String source = {}, destination = {}; source.append(line.data() + sourceBegin, sourceEnd - sourceBegin);
      destination.append(line.data() + destinationBegin, destinationEnd - destinationBegin);
      constexpr std::string_view suffix = "/128";
      if (source.size() <= suffix.size() || destination.size() <= suffix.size() ||
          std::string_view(reinterpret_cast<const char *>(source.data()) + source.size() - suffix.size(), suffix.size()) != suffix ||
          std::string_view(reinterpret_cast<const char *>(destination.data()) + destination.size() - suffix.size(), suffix.size()) != suffix) return false;
      String sourceBare = {}, destinationBare = {};
      sourceBare.append(reinterpret_cast<const char *>(source.data()), source.size() - suffix.size());
      destinationBare.append(reinterpret_cast<const char *>(destination.data()), destination.size() - suffix.size());
      source = std::move(sourceBare); destination = std::move(destinationBare);
      if (source == currentPeer && destination == currentLocal) continue;
      if (!rule("-D", source, destination, expectedTag, status) || status != 0) return false;
    }
    return true;
  }

public:
  void setExecutor(ProdigyPrivateBGPFirewallCommandExecutor value, void *context)
  { executor = value == nullptr ? prodigyPrivateBGPFirewallExecuteFixedArgv : value; executorContext = context; }

  // Tag identity intentionally excludes the peer endpoint and generation so a
  // replacement can remove only its own stale rule after a process restart.
  bool reconcile(uint128_t pairUUID, uint128_t machineUUID, const String& peer, const String& local)
  {
    if (pairUUID == 0 || machineUUID == 0 || peer.empty() || local.empty()) return false;
    String nextTag = {}, field = {};
    nextTag.assign("prodigy-private-bgp-"_ctv);
    field.assignItoh(pairUUID); nextTag.append(field); nextTag.append('-'); field.assignItoh(machineUUID); nextTag.append(field);
    const auto now = std::chrono::steady_clock::now();
    if (owned && tag == nextTag && this->peer == peer && this->local == local && now < nextProbe) return true;
    if (!owned && inactiveTag == nextTag && inactivePeer == peer && inactiveLocal == local && now < nextProbe) return true;
    const UFWState ufw = active();
    // Do not forget a previously installed tag merely because UFW is currently
    // inactive: its kernel rule can survive a transient reload and must remain
    // withdrawable when UFW becomes active again.
    if (ufw == UFWState::inactive) {
      inactiveTag = std::move(nextTag); inactivePeer = peer; inactiveLocal = local;
      nextProbe = now + std::chrono::seconds(2); return true;
    }
    if (ufw != UFWState::active) return false;
    inactiveTag.clear(); inactivePeer.clear(); inactiveLocal.clear();
    // `-C`/`-I`/`-D` use the entire immutable tuple, including our comment.
    // They cannot delete a foreign same-port rule even if UFW reloads or
    // another owner changes its chain concurrently.
    int status = -1;
    if (!rule("-C", peer, local, nextTag, status)) return false;
    // iptables reports an absent checked rule as 1.  Any other status is an
    // execution/permission/lock failure and must not be treated as missing.
    if (status != 0) {
      if (status != 1 || !removeStaleOwned(nextTag, peer, local) ||
          !rule("-I", peer, local, nextTag, status) || status != 0) return false;
    }
    tag = std::move(nextTag); this->peer = peer; this->local = local; owned = true;
    nextProbe = now + std::chrono::seconds(2); return true;
  }

  bool withdraw(void)
  {
    if (!owned || tag.empty()) { inactiveTag.clear(); inactivePeer.clear(); inactiveLocal.clear(); nextProbe = {}; return true; }
    int status = -1;
    if (!rule("-D", peer, local, tag, status)) return false;
    if (status != 0) {
      // A UFW reload can have already retired this exact rule; verify before
      // forgetting ownership so a command failure never loses pending cleanup.
      if (!rule("-C", peer, local, tag, status) || status != 1) return false;
    }
    owned = false; tag.clear(); peer.clear(); local.clear(); inactiveTag.clear(); inactivePeer.clear(); inactiveLocal.clear(); nextProbe = {}; return true;
  }
};
