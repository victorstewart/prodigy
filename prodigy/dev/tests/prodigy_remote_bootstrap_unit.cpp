#include <string_view>
#include <prodigy/dev/tests/test_signal.h>
#include <prodigy/remote.bootstrap.h>
#ifndef __APPLE__ // For what Prodigy itself does on its Linux machine.
#include <prodigy/systemd.unit.renewal.h>
#endif
#include <prodigy/iaas/bare.metal.user.data.h>
#include <prodigy/brain.reachability.h>
#include <prodigy/command.capture.h>
#include <prodigy/mothership/mothership.ssh.h>
#include <prodigy/mothership/mothership.upgrade.kernel.h>
#include <services/debug.h>
#include <prodigy/iaas/bootstrap.ssh.h>
#include <prodigy/dev/tests/prodigy_test_ssh_keys.h>

#include <arpa/inet.h>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <string>
#include <vector>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#ifdef __APPLE__
#include <libproc.h>
#include <sys/event.h>
#else
#include <sys/prctl.h>
#endif
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <prodigy/dev/tests/test_scratch.h>

// Some cases run here a command that is written for a Linux machine. macOS,
// where Mothership runs too, lacks what the command reads.
#ifdef __APPLE__
static constexpr bool runsLinuxCommands = false;
#else
static constexpr bool runsLinuxCommands = true;
#endif

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    if (condition)
    {
      basics_log("PASS: %s\n", name);
    }
    else
    {
      basics_log("FAIL: %s\n", name);
      if (name != nullptr)
      {
        (void)::write(STDERR_FILENO, "FAIL: ", 6);
        (void)::write(STDERR_FILENO, name, std::strlen(name));
        (void)::write(STDERR_FILENO, "\n", 1);
      }
      failed += 1;
    }
  }
};

static bool shellSyntaxValid(String command)
{
  pid_t child = ::fork();
  if (child == 0)
  {
    ::execl("/bin/sh", "sh", "-n", "-c", command.c_str(), nullptr);
    _exit(127);
  }
  if (child < 0)
  {
    return false;
  }
  int status = 0;
  return ::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

class ScopedEnvVar {
public:

  String name = {};
  String previousValue = {};
  bool hadPreviousValue = false;

  ScopedEnvVar(const char *envName, const String& value)
  {
    name.assign(envName);
    const char *existing = std::getenv(envName);
    if (existing != nullptr)
    {
      hadPreviousValue = true;
      previousValue.assign(existing);
    }

    String valueText = {};
    valueText.assign(value);
    setenv(envName, valueText.c_str(), 1);
  }

  ~ScopedEnvVar()
  {
    if (hadPreviousValue)
    {
      setenv(name.c_str(), previousValue.c_str(), 1);
    }
    else
    {
      unsetenv(name.c_str());
    }
  }
};

static bool stringContains(const String& haystack, const char *needle)
{
  String text = {};
  text.assign(haystack);
  return std::strstr(text.c_str(), needle) != nullptr;
}

static bool stringEndsWith(const String& haystack, const String& needle)
{
  if (needle.size() > haystack.size())
  {
    return false;
  }

  return std::memcmp(haystack.data() + (haystack.size() - needle.size()), needle.data(), size_t(needle.size())) == 0;
}

static void expectStringEqual(TestSuite& suite, const String& actual, const String& expected, const char *name)
{
  if (actual.equals(expected))
  {
    suite.expect(true, name);
    return;
  }

  String actualText = {};
  actualText.assign(actual);
  String expectedText = {};
  expectedText.assign(expected);
  basics_log("DETAIL: %s actual='%s' expected='%s'\n", name, actualText.c_str(), expectedText.c_str());
  suite.expect(false, name);
}

static void expectBootstrapPeerCandidate(TestSuite& suite, const ProdigyBootstrapConfig::BootstrapPeer& peer, uint32_t index, const String& expectedAddress, uint8_t expectedCidr, const char *name)
{
  if (peer.addresses.size() <= index)
  {
    suite.expect(false, name);
    return;
  }

  suite.expect(peer.addresses[index].address.equals(expectedAddress) && peer.addresses[index].cidr == expectedCidr, name);
}

static bool ensureDirectory(const String& path)
{
  String pathText = {};
  pathText.assign(path);
  if (::mkdir(pathText.c_str(), 0755) == 0)
  {
    return true;
  }

  return errno == EEXIST;
}

static bool readFile(const String& path, String& content)
{
  content.clear();
  String pathText = {};
  pathText.assign(path);
  FILE *file = std::fopen(pathText.c_str(), "rb");
  if (file == nullptr)
  {
    return false;
  }

  char buffer[4096];
  while (true)
  {
    size_t nRead = std::fread(buffer, 1, sizeof(buffer), file);
    if (nRead > 0)
    {
      content.append(buffer, nRead);
    }

    if (nRead < sizeof(buffer))
    {
      bool okay = std::feof(file) != 0;
      std::fclose(file);
      return okay;
    }
  }
}

static bool writeFileWithMode(const String& path, const String& content, mode_t mode)
{
  String pathText = {};
  pathText.assign(path);
  FILE *file = std::fopen(pathText.c_str(), "wb");
  if (file == nullptr)
  {
    return false;
  }

  if (content.size() > 0 && std::fwrite(content.data(), 1, size_t(content.size()), file) != size_t(content.size()))
  {
    std::fclose(file);
    return false;
  }

  if (std::fclose(file) != 0)
  {
    return false;
  }

  return ::chmod(pathText.c_str(), mode) == 0;
}

// A stand-in for an installed Prodigy bundle, in a data folder of its own.
class ScopedBundleHome {
private:

  std::string root = prodigyTestScratchTemplate("prodigy-bundle-home-XXXXXX");
  std::optional<ScopedEnvVar> dataHome = {};

public:

  ScopedBundleHome()
  {
    if (::mkdtemp(root.data()) == nullptr)
    {
      root.clear();
      return;
    }
    dataHome.emplace("XDG_DATA_HOME", String(root.c_str()));
    String home = {}, path = {}, digest = {};
    home.snprintf<"{}/prodigy"_ctv>(String(root.c_str()));
    prodigyResolveBundlePathForDirectory(home, prodigyCurrentBuildMachineArchitecture(), path);
    if (ensureDirectory(home) && writeFileWithMode(path, "not a real bundle"_ctv, 0600) && prodigyComputeFileSHA256Hex(path, digest))
    {
      path.append(".sha256"_ctv);
      digest.append('\n');
      (void)writeFileWithMode(path, digest, 0600);
    }
  }

  ~ScopedBundleHome()
  {
    std::error_code ignored = {};
    if (!root.empty()) std::filesystem::remove_all(root, ignored);
  }
};

// defaultSigpipe gives the command SIGPIPE's default action, as sshd gives
// a session's command; a shell cannot restore a signal ignored when it
// started, and this process may ignore SIGPIPE.
static bool runShellCommand(const String& command, int& exitStatus, bool defaultSigpipe = false)
{
  exitStatus = -1;
  const pid_t pid = ::fork();
  if (pid < 0)
  {
    return false;
  }
  if (pid == 0)
  {
    if (defaultSigpipe) ::signal(SIGPIPE, SIG_DFL);
    String commandText = command;
    execl("/bin/sh", "sh", "-c", commandText.c_str(), nullptr);
    _exit(127);
  }
  int status = 0;
  if (::waitpid(pid, &status, 0) != pid)
  {
    return false;
  }
  exitStatus = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
  return true;
}

static bool resolveSSHDExecutablePath(String& path)
{
  constexpr const char *candidates[] = {
      "/usr/sbin/sshd",
      "/usr/bin/sshd",
  };

  path.clear();
  for (const char *candidate : candidates)
  {
    if (::access(candidate, X_OK) == 0)
    {
      path.assign(candidate);
      return true;
    }
  }

  return false;
}

static uint16_t reserveLoopbackPort(void)
{
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
  {
    return 0;
  }

  int reuse = 1;
  (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

  sockaddr_in address = {};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  address.sin_port = 0;
  if (::bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0)
  {
    ::close(fd);
    return 0;
  }

  sockaddr_in bound = {};
  socklen_t boundSize = sizeof(bound);
  if (::getsockname(fd, reinterpret_cast<sockaddr *>(&bound), &boundSize) != 0)
  {
    ::close(fd);
    return 0;
  }

  uint16_t port = ntohs(bound.sin_port);
  ::close(fd);
  return port;
}

// Fixture children must not outlive the test process. A timeout or crash kills
// the test without running destructors, so the kernel delivers SIGKILL to the
// child when its parent dies. macOS has no such signal: a process of its own
// watches the parent and the child there, and ends with whichever ends first.
static void bindFixtureChildToParent(pid_t parent)
{
#ifdef __APPLE__
  const pid_t child = ::getpid();
  const pid_t starter = ::fork();
  if (starter == 0)
  {
    const pid_t watcher = ::fork();
    if (watcher != 0)
    {
      _exit(watcher > 0 ? 0 : 1);
    }
    const int queue = ::kqueue();
    struct kevent change = {}, event = {};
    EV_SET(&change, uintptr_t(child), EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, nullptr);
    if (::kevent(queue, &change, 1, nullptr, 0, nullptr) != 0)
    {
      _exit(0);
    }
    // A parent that is gone already cannot be watched.
    event.ident = uintptr_t(parent);
    EV_SET(&change, uintptr_t(parent), EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, nullptr);
    if (::kevent(queue, &change, 1, nullptr, 0, nullptr) == 0)
    {
      while (::kevent(queue, nullptr, 0, &event, 1, nullptr) != 1) {}
    }
    if (event.ident == uintptr_t(parent))
    {
      (void)prodigyTestKill(child, SIGKILL);
    }
    _exit(0);
  }
  int status = -1;
  if (starter < 0 || ::waitpid(starter, &status, 0) != starter || status != 0 || ::getppid() != parent)
  {
    _exit(126);
  }
#else
  if (::prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || ::getppid() != parent)
  {
    _exit(126);
  }
#endif
}

// An sshd that does not run as root opens sessions for its own account only.
static const String& fixtureSSHUser(void)
{
  static const String user = [] {
    String name = {};
    const struct passwd *account = ::getpwuid(::geteuid());
    name.assign(account != nullptr ? account->pw_name : "root");
    return name;
  }();
  return user;
}

class ScopedSilentTCPPeer {
public:
  uint16_t port = 0;
  pid_t pid = -1;

  ScopedSilentTCPPeer(int silenceSeconds = 2)
  {
    int listener = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0)
    {
      return;
    }
    sockaddr_in address = {};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(listener, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0 || ::listen(listener, 1) != 0)
    {
      ::close(listener);
      return;
    }
    socklen_t addressSize = sizeof(address);
    if (::getsockname(listener, reinterpret_cast<sockaddr *>(&address), &addressSize) != 0)
    {
      ::close(listener);
      return;
    }
    port = ntohs(address.sin_port);
    const pid_t parent = ::getpid();
    pid = ::fork();
    if (pid == 0)
    {
      bindFixtureChildToParent(parent);
      int peer = ::accept(listener, nullptr, nullptr);
      if (peer >= 0)
      {
        std::this_thread::sleep_for(std::chrono::seconds(silenceSeconds));
        ::close(peer);
      }
      ::close(listener);
      _exit(0);
    }
    ::close(listener);
    if (pid < 0)
    {
      port = 0;
    }
  }

  ~ScopedSilentTCPPeer()
  {
    if (pid > 0)
    {
      (void)prodigyTestKill(pid, SIGTERM);
      (void)::waitpid(pid, nullptr, 0);
    }
  }
};

static bool waitForLoopbackPort(uint16_t port, int timeoutMs)
{
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
  while (std::chrono::steady_clock::now() < deadline)
  {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0)
    {
      sockaddr_in address = {};
      address.sin_family = AF_INET;
      address.sin_port = htons(port);
      ::inet_pton(AF_INET, "127.0.0.1", &address.sin_addr);

      int result = ::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address));
      ::close(fd);
      if (result == 0)
      {
        return true;
      }
    }

    std::this_thread::sleep_for(std::chrono::milliseconds(50));
  }

  return false;
}

// The authentication methods sshd offers root before any authentication.
static bool sshdOfferedAuthMethods(uint16_t port, String& methods)
{
  methods.clear();
  if (prodigyEnsureLibssh2() == false) return false;
  int fd = -1;
  if (prodigyOpenNumericConnectedSocket("127.0.0.1"_ctv, port, fd) == false) return false;
  LIBSSH2_SESSION *session = libssh2_session_init();
  bool ok = false;
  if (session != nullptr)
  {
    libssh2_session_set_blocking(session, 1);
    if (libssh2_session_handshake(session, fd) == 0)
    {
      const char *list = libssh2_userauth_list(session, "root", 4);
      if (list != nullptr)
      {
        methods.assign(list);
        ok = true;
      }
    }
    libssh2_session_disconnect(session, "done");
    libssh2_session_free(session);
  }
  ::close(fd);
  return ok;
}

class ScopedSSHD {
public:

  String root = {};
  String hostPublicKeyOpenSSH = {};
  String failure = {};
  uint16_t port = 0;
  pid_t pid = -1;

  ScopedSSHD(const char *configPrefix = "")
  {
    char scratch[] = "/tmp/prodigy-remote-bootstrap-sshd-XXXXXX";
    char *created = ::mkdtemp(scratch);
    if (created == nullptr)
    {
      failure.assign("failed to create sshd temp directory"_ctv);
      return;
    }

    root.assign(created);
    port = reserveLoopbackPort();
    if (port == 0)
    {
      failure.assign("failed to reserve ssh loopback port"_ctv);
      return;
    }

    String hostPrivateKey = {};
    String hostPublicKey = {};
    String clientPublicKey = {};
    if (readFile(prodigyTestSSHDHostPrivateKeyPath(), hostPrivateKey) == false || readFile(prodigyTestSSHDHostPublicKeyPath(), hostPublicKey) == false || readFile(prodigyTestClientSSHPublicKeyPath(), clientPublicKey) == false)
    {
      failure.assign("failed to load ssh fixture keys"_ctv);
      return;
    }

    hostPublicKeyOpenSSH.assign(hostPublicKey);

    String hostKeyPath = {};
    hostKeyPath.snprintf<"{}/host_ed25519_key"_ctv>(root);
    String authorizedKeysPath = {};
    authorizedKeysPath.snprintf<"{}/authorized_keys"_ctv>(root);
    String pidPath = {};
    pidPath.snprintf<"{}/sshd.pid"_ctv>(root);
    String logPath = {};
    logPath.snprintf<"{}/sshd.log"_ctv>(root);
    String configPath = {};
    configPath.snprintf<"{}/sshd_config"_ctv>(root);

    if (writeFileWithMode(hostKeyPath, hostPrivateKey, 0600) == false || writeFileWithMode(authorizedKeysPath, clientPublicKey, 0600) == false)
    {
      failure.assign("failed to write sshd fixture files"_ctv);
      return;
    }

    String config = {};
    config.snprintf<"Port {itoa}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nPermitRootLogin yes\nPubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication no\nUsePAM yes\nStrictModes no\nAuthorizedKeysFile {}\nSubsystem sftp internal-sftp\nLogLevel VERBOSE\n"_ctv>(
        uint64_t(port),
        hostKeyPath,
        pidPath,
        authorizedKeysPath);
    // A prefix models a drop-in included ahead of the main settings: sshd
    // keeps the first value it reads for each keyword.
    String prefixed = {};
    prefixed.assign(configPrefix);
    prefixed.append(config);
    config = std::move(prefixed);
    if (writeFileWithMode(configPath, config, 0644) == false)
    {
      failure.assign("failed to write sshd config"_ctv);
      return;
    }

    String sshdPath = {};
    if (resolveSSHDExecutablePath(sshdPath) == false)
    {
      failure.assign("sshd executable not found"_ctv);
      return;
    }

    const pid_t parent = ::getpid();
    pid = ::fork();
    if (pid == 0)
    {
      bindFixtureChildToParent(parent);
      execl(sshdPath.c_str(), sshdPath.c_str(), "-D", "-e", "-f", configPath.c_str(), "-E", logPath.c_str(), nullptr);
      _exit(127);
    }

    if (pid < 0)
    {
      failure.assign("failed to fork sshd"_ctv);
      pid = -1;
      return;
    }

    if (waitForLoopbackPort(port, 3000) == false)
    {
      String logContent = {};
      if (readFile(logPath, logContent) && logContent.size() > 0)
      {
        failure.assign(logContent);
      }
      else
      {
        failure.assign("sshd did not become ready"_ctv);
      }

      prodigyTestKill(pid, SIGTERM);
      (void)::waitpid(pid, nullptr, 0);
      pid = -1;
    }
  }

  ~ScopedSSHD()
  {
    if (pid > 0)
    {
      prodigyTestKill(pid, SIGTERM);
      (void)::waitpid(pid, nullptr, 0);
    }

    if (root.size() > 0)
    {
      String rootText = {};
      rootText.assign(root);
      std::error_code cleanupError = {};
      std::filesystem::remove_all(std::filesystem::path(rootText.c_str()), cleanupError);
    }
  }

  bool ready(void) const
  {
    return pid > 0 && failure.size() == 0;
  }
};

// Let sshd record the actual commands and supply controlled uname output.
// Only the live topology and the local uname result stand in for Mothership.
static void testUpgradeKernels(TestSuite& suite, const ScopedSSHD& fixture)
{
  String firstLog = {}, secondLog = {}, answer = {}, firstCommand = {}, secondCommand = {};
  firstLog.snprintf<"{}/first.commands"_ctv>(fixture.root);
  secondLog.snprintf<"{}/second.commands"_ctv>(fixture.root);
  answer.snprintf<"{}/release"_ctv>(fixture.root);
  firstCommand.snprintf<"ForceCommand echo \"$SSH_ORIGINAL_COMMAND\" >> {}; echo 7.2.14\n"_ctv>(firstLog);
  secondCommand.snprintf<"ForceCommand echo \"$SSH_ORIGINAL_COMMAND\" >> {}; cat {}\n"_ctv>(secondLog, answer);
  ScopedSSHD first(firstCommand.c_str()), second(secondCommand.c_str());
  suite.expect(first.ready() && second.ready(), "upgrade_kernel_fixtures_ready");
  if (!first.ready() || !second.ready()) return;

  MothershipProdigyCluster cluster = {};
  cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
  cluster.bootstrapSshUser.assign("root"_ctv);
  cluster.bootstrapSshPrivateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  cluster.bootstrapSshHostKeyPackage.publicKeyOpenSSH.assign(fixture.hostPublicKeyOpenSSH);
  ClusterTopology live = {};
  ClusterMachine member = {};
  member.uuid = 0xa1;
  member.ssh.address.assign("127.0.0.1"_ctv);
  member.ssh.port = first.port;
  live.machines.push_back(member);
  member.uuid = 0xb2;
  member.ssh.port = second.port;
  live.machines.push_back(member);

  struct utsname local = {};
  std::strcpy(local.sysname, "Linux");
  std::strcpy(local.release, "7.1.3");
  Vector<ClusterMachinePeerAddress> candidates = {};
  String failure = {}, machine = {};
  machine.assignItoh(member.uuid);
  auto check = [&](const MothershipProdigyCluster *target) {
    return mothershipRequireSupportedUpgradeKernels(target, local, failure,
        [&](const MothershipProdigyCluster&, ClusterTopology& topology,
            Vector<ClusterMachinePeerAddress>& addresses, String&) {
          topology = live;
          addresses = candidates;
          return true;
        });
  };
  auto checkAnswer = [&](const char *reply, bool supported, const char *diagnostic, const char *test) {
    suite.expect(writeFileWithMode(answer, String(reply), 0600) &&
                     writeFileWithMode(firstLog, {}, 0600) && writeFileWithMode(secondLog, {}, 0600),
                 "upgrade_kernel_answer_installed");
    const bool admitted = check(&cluster);
    String a = {}, b = {};
    suite.expect(admitted == supported &&
                     (supported ? failure.empty() : stringContains(failure, machine.c_str()) && stringContains(failure, diagnostic)) &&
                     readFile(firstLog, a) && a.equals("uname -r\n"_ctv) &&
                     readFile(secondLog, b) && b.equals("uname -r\n"_ctv), test);
  };
  checkAnswer("7.3.2-generic\n", true, "", "upgrade_checks_every_member_before_admission");
  checkAnswer("7.0.12\n", false, "7.0.12", "upgrade_refuses_7_0_before_dispatch");
  checkAnswer("7.2.13\n", false, "7.2.13", "upgrade_refuses_7_2_before_dispatch");
  checkAnswer("7.3.1\n", false, "7.3.1", "upgrade_refuses_7_3_before_dispatch");
  checkAnswer("", false, "malformed", "upgrade_refuses_empty_kernel");
  checkAnswer("7.1.3\nextra\n", false, "malformed", "upgrade_refuses_second_kernel_line");

  // The second member rejects admission. Finish the four probes already
  // started but never contact the fifth member in the next batch.
  for (unsigned i = 0; i < 3; ++i)
  {
    ClusterMachine extra = live.machines[0];
    extra.uuid = 0xc0 + i;
    live.machines.push_back(extra);
  }
  String batchLog = {};
  suite.expect(writeFileWithMode(firstLog, {}, 0600) && writeFileWithMode(answer, "7.2.13\n"_ctv, 0600) &&
                   !check(&cluster) && stringContains(failure, machine.c_str()) && stringContains(failure, "7.2.13") &&
                   readFile(firstLog, batchLog) && batchLog.equals("uname -r\nuname -r\nuname -r\n"_ctv),
               "upgrade_finishes_only_the_rejected_batch");

  live.machines.clear();
  suite.expect(!check(&cluster) && stringContains(failure, "no machines"), "upgrade_refuses_empty_topology");
  live.machines.push_back(member);
  auto checkUnavailable = [&](uint16_t port, const char *reason, const char *test) {
    live.machines[0].ssh.port = port;
    const auto start = std::chrono::steady_clock::now();
    suite.expect(port != 0 && !check(&cluster) && stringContains(failure, machine.c_str()) &&
                     stringContains(failure, member.ssh.address.c_str()) && stringContains(failure, reason) &&
                     std::chrono::steady_clock::now() - start < std::chrono::seconds(12), test);
  };
  checkUnavailable(reserveLoopbackPort(), "failed to connect", "upgrade_refuses_unreachable_member");
  {
    ScopedSilentTCPPeer silent(15);
    checkUnavailable(silent.port, "timed out", "upgrade_bounds_silent_member");
  }

  // The member's SSH endpoint is unavailable. Its own kernel still decides.
  candidates.push_back(ClusterMachinePeerAddress{member.ssh.address, 8});
  suite.expect(check(&cluster) && failure.empty(), "upgrade_local_member_needs_no_ssh");
  std::strcpy(local.release, "7.0.12");
  suite.expect(!check(&cluster) && stringContains(failure, machine.c_str()) && stringContains(failure, local.release),
               "upgrade_checks_local_member_kernel");
  cluster.deploymentMode = MothershipClusterDeploymentMode::test;
  suite.expect(!check(&cluster) && !check(nullptr), "upgrade_checks_linux_test_and_unregistered_clusters");

  // A deliberately rejected release proves Darwin never enters the Linux
  // version rule, even when the client shares an address with a member.
  std::strcpy(local.sysname, "Darwin");
  suite.expect(check(&cluster) && check(nullptr) && failure.empty(), "upgrade_skips_unknown_guest_kernel_on_mac");
  cluster.deploymentMode = MothershipClusterDeploymentMode::remote;
  live.machines[0].ssh.port = first.port;
  String remoteLog = {};
  suite.expect(writeFileWithMode(firstLog, {}, 0600) && check(&cluster) && failure.empty() &&
                   readFile(firstLog, remoteLog) && remoteLog.equals("uname -r\n"_ctv),
               "upgrade_mac_checks_registered_member_by_ssh");
}

static void appendRootedPath(const String& root, const String& absolutePath, String& rootedPath)
{
  rootedPath.assign(root);
  if (absolutePath.size() > 0 && absolutePath[0] != '/')
  {
    rootedPath.append('/');
  }
  rootedPath.append(absolutePath);
}

static const ClusterMachine *findMachineByCloudID(const ClusterTopology& topology, const String& cloudID)
{
  for (const ClusterMachine& machine : topology.machines)
  {
    if (machine.cloud.cloudID.equals(cloudID))
    {
      return &machine;
    }
  }

  return nullptr;
}

static ClusterMachine makeBrainMachine(const String& cloudID, const String& privateAddress)
{
  ClusterMachine machine = {};
  machine.source = ClusterMachineSource::adopted;
  machine.backing = ClusterMachineBacking::cloud;
  machine.kind = MachineConfig::MachineKind::vm;
  machine.lifetime = MachineLifetime::owned;
  machine.isBrain = true;
  machine.cloud.schema.assign("brain-vm"_ctv);
  machine.cloud.providerMachineType.assign("brain-vm"_ctv);
  machine.cloud.cloudID.assign(cloudID);
  if (privateAddress.size() > 0)
  {
    prodigyAppendUniqueClusterMachineAddress(machine.addresses.privateAddresses, privateAddress);
  }
  return machine;
}

static bool topologyMatchesWithAssignedUUIDs(const ClusterTopology& expected, const ClusterTopology& actual)
{
  if (expected.version != actual.version || expected.machines.size() != actual.machines.size())
  {
    return false;
  }

  for (uint32_t index = 0; index < expected.machines.size(); ++index)
  {
    const ClusterMachine& actualMachine = actual.machines[index];
    if (actualMachine.uuid == 0)
    {
      return false;
    }

    ClusterMachine expectedMachine = expected.machines[index];
    expectedMachine.uuid = actualMachine.uuid;
    if (expectedMachine != actualMachine)
    {
      return false;
    }
  }

  return true;
}

class NestedCoroutineConsumeProbe : public CoroutineStack {
public:

  bool leafResumed = false;
  bool middleResumed = false;
  bool rootResumed = false;

  void leaf(void)
  {
    co_await suspend();
    leafResumed = true;
  }

  void middle(void)
  {
    uint32_t suspendIndex = nextSuspendIndex();
    leaf();
    if (suspendIndex < nextSuspendIndex())
    {
      co_await suspendAtIndex(suspendIndex);
    }

    middleResumed = true;
  }

  void root(void)
  {
    uint32_t suspendIndex = nextSuspendIndex();
    middle();
    if (suspendIndex < nextSuspendIndex())
    {
      co_await suspendAtIndex(suspendIndex);
    }

    rootResumed = true;
  }
};

static bool processGone(pid_t pid)
{
#ifdef __APPLE__
  // launchd reaps what lost its parent.
  return ::kill(pid, 0) != 0 && errno == ESRCH;
#else
  char statPath[64] = {};
  std::snprintf(statPath, sizeof(statPath), "/proc/%d/stat", int(pid));
  FILE *file = std::fopen(statPath, "r");
  if (file == nullptr)
  {
    return true;
  }
  char line[512] = {};
  const bool readLine = std::fgets(line, sizeof(line), file) != nullptr;
  std::fclose(file);
  const char *closing = readLine ? std::strrchr(line, ')') : nullptr;
  return closing != nullptr && closing[1] == ' ' && closing[2] == 'Z';
#endif
}

// Kill a process that owns a ScopedSSHD without letting its destructor run,
// then require the sshd listener to die with it.
static bool sshdFixtureDiesWithOwner(String& failure)
{
  int pipeFds[2] = {-1, -1};
  if (::pipe(pipeFds) != 0)
  {
    failure.assign("pipe failed"_ctv);
    return false;
  }
  const pid_t owner = ::fork();
  if (owner == 0)
  {
    ::close(pipeFds[0]);
    ScopedSSHD fixture = {};
    const pid_t sshdPid = fixture.ready() ? fixture.pid : -1;
    char root[256] = {};
    std::snprintf(root, sizeof(root), "%.*s", int(fixture.root.size()), reinterpret_cast<const char *>(fixture.root.data()));
    (void)::write(pipeFds[1], &sshdPid, sizeof(sshdPid));
    (void)::write(pipeFds[1], root, sizeof(root));
    ::close(pipeFds[1]);
    ::raise(SIGKILL);
    _exit(1);
  }
  ::close(pipeFds[1]);
  pid_t sshdPid = -1;
  char root[256] = {};
  const ssize_t got = (owner > 0) ? ::read(pipeFds[0], &sshdPid, sizeof(sshdPid)) : -1;
  if (got == ssize_t(sizeof(sshdPid)))
  {
    (void)::read(pipeFds[0], root, sizeof(root));
    root[sizeof(root) - 1] = '\0';
  }
  ::close(pipeFds[0]);
  struct RootCleanup {
    const char *path;
    ~RootCleanup()
    {
      if (path[0] == '/')
      {
        std::error_code ignored = {};
        std::filesystem::remove_all(std::filesystem::path(path), ignored);
      }
    }
  } rootCleanup = {root};
  if (owner > 0)
  {
    (void)::waitpid(owner, nullptr, 0);
  }
  if (got != ssize_t(sizeof(sshdPid)) || sshdPid <= 0)
  {
    failure.assign("owner did not start an sshd fixture"_ctv);
    return false;
  }
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
  while (std::chrono::steady_clock::now() < deadline)
  {
    if (processGone(sshdPid))
    {
      return true;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  (void)prodigyTestKill(sshdPid, SIGKILL);
  failure.assign("sshd outlived its killed owner"_ctv);
  return false;
}

// Every process with its parent.
static std::vector<std::pair<pid_t, pid_t>> processParents(void)
{
  std::vector<std::pair<pid_t, pid_t>> parents = {};
#ifdef __APPLE__
  std::vector<pid_t> pids(size_t(std::max(::proc_listallpids(nullptr, 0), 0)) + 256);
  const int count = ::proc_listallpids(pids.data(), int(pids.size() * sizeof(pid_t)));
  for (int index = 0; index < count; ++index)
  {
    struct proc_bsdshortinfo info = {};
    if (::proc_pidinfo(pids[size_t(index)], PROC_PIDT_SHORTBSDINFO, 0, &info, sizeof(info)) == int(sizeof(info)))
    {
      parents.emplace_back(pids[size_t(index)], pid_t(info.pbsi_ppid));
    }
  }
#else
  std::error_code error = {};
  for (const auto& entry : std::filesystem::directory_iterator("/proc", error))
  {
    const std::string name = entry.path().filename().string();
    if (name.empty() || name.find_first_not_of("0123456789") != std::string::npos) continue;
    FILE *file = std::fopen((entry.path() / "stat").c_str(), "r");
    if (file == nullptr) continue;
    char buffer[1024] = {};
    const size_t got = std::fread(buffer, 1, sizeof(buffer) - 1, file);
    std::fclose(file);
    const char *close = std::strrchr(buffer, ')');
    if (got == 0 || close == nullptr) continue;
    char state = 0;
    int parent = 0;
    if (std::sscanf(close + 1, " %c %d", &state, &parent) == 2) parents.emplace_back(pid_t(std::atoi(name.c_str())), pid_t(parent));
  }
#endif
  return parents;
}

// Every process below root.
static std::vector<pid_t> descendantProcesses(pid_t root)
{
  std::vector<pid_t> found = {};
  const std::vector<std::pair<pid_t, pid_t>> parents = processParents();
  std::vector<pid_t> frontier = {root};
  while (!frontier.empty())
  {
    const pid_t current = frontier.back();
    frontier.pop_back();
    for (const auto& [pid, parent] : parents)
    {
      if (parent == current) { found.push_back(pid); frontier.push_back(pid); }
    }
  }
  return found;
}

// Runs body in a child process and reports whether it exited 0 within
// boundMs; a child still running then (an unbounded wait) is killed.
static bool childSucceedsWithin(int boundMs, const std::function<int()>& body)
{
  const pid_t child = ::fork();
  if (child == 0) ::_exit(body());
  if (child < 0) return false;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(boundMs);
  int status = 0;
  while (true)
  {
    const pid_t done = ::waitpid(child, &status, WNOHANG);
    if (done == child) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
    if (done < 0 && errno != EINTR) return false;
    if (std::chrono::steady_clock::now() >= deadline)
    {
      (void)prodigyTestKill(child, SIGKILL);
      (void)::waitpid(child, &status, 0);
      return false;
    }
    ::usleep(20'000);
  }
}

// A remote command a signal killed has failed, and SFTP transfers end at
// their timeout when the server stops answering.
static void testBlockingSSHFailuresAreBounded(TestSuite& suite, const ScopedSSHD& sshd)
{
  auto connect = [&](LIBSSH2_SESSION *& session, int& fd) -> bool {
    String failure = {};
    return prodigyConnectBlockingSSHSession("127.0.0.1"_ctv, sshd.port, sshd.hostPublicKeyOpenSSH, fixtureSSHUser(),
                                            prodigyTestClientSSHPrivateKeyPath(), session, fd, &failure);
  };

  {
    LIBSSH2_SESSION *session = nullptr;
    int fd = -1;
    String failure = {};
    const bool connected = connect(session, fd);
    const bool ran = connected && prodigyRunBlockingSSHCommand(session, fd, "kill -KILL $$"_ctv, &failure);
    std::fprintf(stderr, "REMOTE_SIGNAL connected=%d ran=%d failure=%s\n", int(connected), int(ran), failure.c_str());
    suite.expect(connected && !ran && stringContains(failure, "signal"), "blocking_ssh_command_killed_by_signal_fails");
    prodigyCloseBlockingSSHSession(session, fd);
  }

  // The server's session processes are stopped once the session is up: an
  // SFTP transfer must give up at its timeout instead of waiting forever.
  const pid_t listener = sshd.pid;
  auto frozenTransfer = [&](bool upload) -> int {
    LIBSSH2_SESSION *session = nullptr;
    int fd = -1;
    if (connect(session, fd) == false) return 2;
    const std::vector<pid_t> serving = descendantProcesses(listener);
    for (pid_t pid : serving) (void)prodigyTestKill(pid, SIGSTOP);
    String failure = {};
    String local = {};
    local.snprintf<"{}/{}"_ctv>(sshd.root, String(upload ? "upload.source" : "download.target"));
    String remote = {};
    remote.snprintf<"{}/{}"_ctv>(sshd.root, String(upload ? "upload.target" : "download.source"));
    const auto began = std::chrono::steady_clock::now();
    const bool transferred = upload
        ? prodigyUploadLocalFileToSSHSession(session, fd, local, remote, 0600, &failure, 1'500)
        : prodigyDownloadRemoteFileFromSSHSession(session, fd, remote, local, 1'024, nullptr, &failure, 1'500);
    const double tookMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - began).count();
    for (pid_t pid : serving) (void)prodigyTestKill(pid, SIGCONT);
    std::fprintf(stderr, "REMOTE_SFTP %s frozen=%zu transferred=%d tookMs=%.0f failure=%s\n", upload ? "upload" : "download",
                 serving.size(), int(transferred), tookMs, failure.c_str());
    prodigyCloseBlockingSSHSession(session, fd);
    return (!serving.empty() && !transferred && tookMs < 5'000) ? 0 : 1;
  };
  {
    String source = {};
    source.snprintf<"{}/upload.source"_ctv>(sshd.root);
    String remote = {};
    remote.snprintf<"{}/download.source"_ctv>(sshd.root);
    String payload = {};
    payload.assign("payload"_ctv);
    (void)writeFileWithMode(source, payload, 0600);
    (void)writeFileWithMode(remote, payload, 0600);
  }
  suite.expect(childSucceedsWithin(20'000, [&] { return frozenTransfer(true); }), "blocking_sftp_upload_ends_at_its_timeout");
  suite.expect(childSucceedsWithin(20'000, [&] { return frozenTransfer(false); }), "blocking_sftp_download_ends_at_its_timeout");
  // Nothing a frozen child left stopped may stall the cases after this one.
  for (pid_t pid : descendantProcesses(listener)) (void)prodigyTestKill(pid, SIGCONT);
}

// B2: stopping Prodigy on a machine whose bootstrap failed must not hold the
// Brain's Ring. The legacy blocking session (kept for callers without a Ring)
// is measured first; ProdigyRemoteBootstrapStopper then runs the same stop on
// a Ring whose 5 ms tick stands in for the Brain's other work.
static void testRemoteBootstrapStopRunsOnTheRing(TestSuite& suite, const ScopedSSHD& sshd)
{
  using Clock = std::chrono::steady_clock;
  auto msSince = [](Clock::time_point began) -> double {
    return std::chrono::duration<double, std::milli>(Clock::now() - began).count();
  };

  {
    LIBSSH2_SESSION *session = nullptr;
    int fd = -1;
    String failure = {};
    const auto began = Clock::now();
    const bool ok = prodigyConnectBlockingSSHSession("127.0.0.1"_ctv, sshd.port, sshd.hostPublicKeyOpenSSH, fixtureSSHUser(),
                                                     prodigyTestClientSSHPrivateKeyPath(), session, fd, &failure) &&
                    prodigyRunBlockingSSHCommand(session, fd, "sleep 1"_ctv, &failure);
    std::fprintf(stderr, "REMOTE_STOP legacy blocking ok=%d callMs=%.1f (the calling Ring is held for the whole stop)\n", int(ok), msSince(began));
    if (session) libssh2_session_free(session);
    if (fd >= 0) ::close(fd);
  }

  RingDispatcher dispatcher;
  RingDispatcher::dispatcher = &dispatcher;
  Ring::interfacer = &dispatcher;
  Ring::lifecycler = &dispatcher;
  Ring::exit = false;
  Ring::shuttingDown = false;
  if (Ring::getRingFD() <= 0) Ring::createRing(128, 128, 8192, 2048, -1, -1, 0);

  // Runs the Ring until done() or a 30 s guard; returns the worst gap
  // between 5 ms ticks.
  class Tick final : public TimeoutDispatcher {
  public:
    TimeoutPacket packet = {};
    Clock::time_point began = {};
    Clock::time_point last = {};
    double worstGapMs = 0;
    std::function<bool()> done = {};
    bool guardHit = false;
    void arm(void)
    {
      packet.clear();
      packet.dispatcher = this;
      packet.setTimeoutMs(5);
      Ring::queueTimeout(&packet);
    }
    void dispatchTimeout(TimeoutPacket *) override
    {
      const auto now = Clock::now();
      worstGapMs = std::max(worstGapMs, std::chrono::duration<double, std::milli>(now - last).count());
      last = now;
      if (done()) { Ring::exit = true; return; }
      if (now - began > std::chrono::seconds(30)) { guardHit = true; Ring::exit = true; return; }
      arm();
    }
  };
  auto runRing = [&](std::function<bool()> done, bool *guardHit = nullptr) -> double {
    Tick tick;
    tick.began = Clock::now();
    tick.last = tick.began;
    tick.done = std::move(done);
    tick.arm();
    Ring::exit = false;
    Ring::start();
    Ring::exit = false;
    if (guardHit) *guardHit = tick.guardHit;
    return tick.worstGapMs;
  };
  auto markerPath = [&](const char *name) {
    String path = {};
    path.snprintf<"{}/{}"_ctv>(sshd.root, String(name));
    return path;
  };
  auto exists = [](const String& path) {
    String text = {};
    text.assign(path);
    return ::access(text.c_str(), F_OK) == 0;
  };

  ProdigyRemoteBootstrapPlan plan = {};
  plan.ssh.address.assign("127.0.0.1"_ctv);
  plan.ssh.port = sshd.port;
  plan.ssh.user.assign(fixtureSSHUser());
  plan.ssh.privateKeyPath.assign(prodigyTestClientSSHPrivateKeyPath());
  plan.ssh.hostPublicKeyOpenSSH.assign(sshd.hostPublicKeyOpenSSH);
  plan.stopCommand.assign("sleep 1"_ctv);
  plan.connectRetryBudgetMs = 5'000;
  const String machine = "127.0.0.1:test"_ctv;

  bool settled = false;
  bool stopped = false;
  String stopFailure = {};
  auto began = Clock::now();
  ProdigyRemoteBootstrapStopper::start(machine, plan, [&](bool ok, const String& failure) {
    settled = true;
    stopped = ok;
    stopFailure.assign(failure);
  });
  const double callMs = msSince(began);
  bool guardHit = false;
  const double worstGapMs = runRing([&] { return settled && ProdigyRemoteBootstrapStopper::live() == 0; }, &guardHit);
  const double totalMs = msSince(began);
  std::fprintf(stderr, "REMOTE_STOP ring ok=%d callMs=%.2f worstRingGapMs=%.1f totalMs=%.1f failure=%s\n",
               int(stopped), callMs, worstGapMs, totalMs, stopFailure.c_str());
  suite.expect(settled && stopped && !guardHit && totalMs >= 900 && ProdigyRemoteBootstrapStopper::live() == 0,
               "remote_bootstrap_stop_completes_on_the_ring");
  // The stop takes 900 ms or more; a loaded host can hold this thread for tens.
  suite.expect(callMs < 200 && worstGapMs < 200, "remote_bootstrap_stop_keeps_the_ring_serving");

  // A bootstrap of the same machine before the stop sent its command cancels
  // it: the stop never runs, and the bootstrap starts after it settled.
  {
    const String marker = markerPath("cancelled-stop-ran");
    plan.stopCommand.snprintf<"touch {}"_ctv>(marker);
    settled = stopped = false;
    stopFailure.clear();
    bool ready = false;
    bool settledBeforeReady = false;
    suite.expect(ProdigyRemoteBootstrapStopper::start(machine, plan, [&](bool ok, const String& failure) {
                   settled = true;
                   stopped = ok;
                   stopFailure.assign(failure);
                 }) &&
                     ProdigyRemoteBootstrapStopper::start(machine, plan) == false,
                 "remote_bootstrap_stop_runs_once_per_machine");
    ProdigyRemoteBootstrapStopper::beforeBootstrap(machine, [&] {
      ready = true;
      settledBeforeReady = settled;
    });
    const bool readyInline = ready;
    runRing([&] { return ready && ProdigyRemoteBootstrapStopper::live() == 0; }, &guardHit);
    std::fprintf(stderr, "REMOTE_STOP cancelled ok=%d ran=%d failure=%s\n", int(stopped), int(exists(marker)), stopFailure.c_str());
    suite.expect(!guardHit && ready && !readyInline && settledBeforeReady && !stopped && !exists(marker) &&
                     std::strstr(stopFailure.c_str(), "no longer wanted") != nullptr,
                 "remote_bootstrap_stop_is_cancelled_by_a_later_bootstrap_of_the_machine");
  }

  // A stop whose command is already running finishes before the bootstrap
  // of the same machine may start.
  {
    const String began1 = markerPath("stop-began");
    const String ended1 = markerPath("stop-ended");
    plan.stopCommand.snprintf<"touch {}; sleep 1; touch {}"_ctv>(began1, ended1);
    settled = stopped = false;
    bool ready = false;
    bool endedBeforeReady = false;
    ProdigyRemoteBootstrapStopper::start(machine, plan, [&](bool ok, const String&) {
      settled = true;
      stopped = ok;
    });
    runRing([&] { return exists(began1); }, &guardHit);
    ProdigyRemoteBootstrapStopper::beforeBootstrap(machine, [&] {
      ready = true;
      endedBeforeReady = exists(ended1);
    });
    runRing([&] { return ready && ProdigyRemoteBootstrapStopper::live() == 0; }, &guardHit);
    suite.expect(!guardHit && ready && endedBeforeReady && settled && stopped,
                 "remote_bootstrap_waits_for_a_stop_already_running_on_the_machine");
  }

  // A stop is limited to the Prodigy instance it was decided for: when the
  // instance changes between the decision and the stop's execution (another
  // bootstrap, perhaps by a new master, restarted the unit), it does nothing.
  {
    String instance = {};
    suite.expect(prodigyParseRemoteBootstrapInstance("installed\nprodigy-instance=0f3a9c\n"_ctv, instance) &&
                     instance.equals("0f3a9c"_ctv) &&
                     !prodigyParseRemoteBootstrapInstance("prodigy-instance=\n"_ctv, instance) &&
                     !prodigyParseRemoteBootstrapInstance("prodigy-instance=a b\n"_ctv, instance) &&
                     !prodigyParseRemoteBootstrapInstance("no instance\n"_ctv, instance),
                 "remote_bootstrap_install_reports_its_prodigy_instance");
    ProdigyRemoteBootstrapInstances::record(machine, "instance-a"_ctv);
    suite.expect(ProdigyRemoteBootstrapInstances::take(machine, instance) && instance.equals("instance-a"_ctv) &&
                     !ProdigyRemoteBootstrapInstances::take(machine, instance),
                 "remote_bootstrap_stop_takes_the_instance_its_bootstrap_started");

    const String instanceFile = markerPath("instance");
    const String stopRan = markerPath("conditional-stop-ran");
    auto writeInstance = [&](const char *value) {
      String path = {};
      path.assign(instanceFile);
      FILE *file = std::fopen(path.c_str(), "w");
      if (file) { std::fputs(value, file); std::fclose(file); }
    };
    String query = {};
    query.snprintf<"cat {}"_ctv>(instanceFile);
    String stop = {};
    stop.snprintf<"touch {}"_ctv>(stopRan);

    // Decided while instance-a runs; instance-b is running when it executes.
    writeInstance("instance-a");
    prodigyBuildInstanceConditionalStopCommand(query, "instance-a"_ctv, stop, plan.stopCommand);
    writeInstance("instance-b");
    settled = stopped = false;
    ProdigyRemoteBootstrapStopper::start(machine, plan, [&](bool ok, const String&) { settled = true; stopped = ok; });
    runRing([&] { return settled && ProdigyRemoteBootstrapStopper::live() == 0; }, &guardHit);
    const bool skipped = !guardHit && settled && stopped && !exists(stopRan);

    // The instance it was decided for is still running: it stops it.
    prodigyBuildInstanceConditionalStopCommand(query, "instance-b"_ctv, stop, plan.stopCommand);
    settled = stopped = false;
    ProdigyRemoteBootstrapStopper::start(machine, plan, [&](bool ok, const String&) { settled = true; stopped = ok; });
    runRing([&] { return settled && ProdigyRemoteBootstrapStopper::live() == 0; }, &guardHit);
    std::fprintf(stderr, "REMOTE_STOP instance skipped=%d matched=%d\n", int(skipped), int(exists(stopRan)));
    suite.expect(skipped, "remote_bootstrap_stop_skips_a_prodigy_started_after_the_decision");
    suite.expect(!guardHit && settled && stopped && exists(stopRan), "remote_bootstrap_stop_stops_the_instance_it_was_decided_for");
  }

  // systemd restarted a crashing Prodigy (Restart=always): a new InvocationID
  // in the same install's lineage, so the stop still stops it. A later
  // bootstrap starts a new lineage, and then the stop is skipped.
  {
    const String instanceFile = markerPath("lineage-instance");
    const String lineageFile = markerPath("lineage");
    const String stopRan = markerPath("lineage-stop-ran");
    auto write = [&](const String& path, const char *value) {
      String text = {};
      text.assign(path);
      FILE *file = std::fopen(text.c_str(), "w");
      if (file) { std::fputs(value, file); std::fclose(file); }
    };
    auto runStop = [&](const String& command) -> bool {
      String text = {};
      text.assign(stopRan);
      ::unlink(text.c_str());
      int status = 0;
      return runShellCommand(command, status) && status == 0 && exists(stopRan);
    };
    String query = {};
    query.snprintf<"cat {}"_ctv>(instanceFile);
    String stop = {};
    stop.snprintf<"touch {}"_ctv>(stopRan);
    String command = {};
    prodigyBuildInstanceConditionalStopCommand(query, "instance-a"_ctv, stop, command, lineageFile);

    // Recorded by the unit's ExecStartPre on each start of one install.
    String record = {};
    prodigyAppendRecordInstanceLineageCommand(record, lineageFile);
    auto recordStart = [&](const char *invocation) {
      String withEnvironment = {};
      withEnvironment.snprintf<"INVOCATION_ID={} sh -c "_ctv>(String(invocation));
      prodigyAppendShellSingleQuoted(withEnvironment, record);
      int status = 0;
      return runShellCommand(withEnvironment, status) && status == 0;
    };
    String lineageText = {};
    lineageText.assign(lineageFile);
    ::unlink(lineageText.c_str());
    const bool recorded = recordStart("instance-a") && recordStart("instance-c");
    write(instanceFile, "instance-c");
    const bool restartedStopped = recorded && runStop(command);
    // A later bootstrap removed the lineage and started instance-b.
    ::unlink(lineageText.c_str());
    const bool rebootstrapped = recordStart("instance-b");
    write(instanceFile, "instance-b");
    const bool laterSkipped = rebootstrapped && !runStop(command);
    std::fprintf(stderr, "REMOTE_STOP lineage recorded=%d restartedStopped=%d laterSkipped=%d\n", int(recorded), int(restartedStopped), int(laterSkipped));
    suite.expect(restartedStopped, "remote_bootstrap_stop_stops_a_prodigy_systemd_restarted_after_the_decision");
    suite.expect(laterSkipped, "remote_bootstrap_stop_skips_a_prodigy_a_later_bootstrap_started");
  }

  // A stop that cannot name an instance asks stillWanted right before its
  // command is sent (the Brain: still the same master, machine still not
  // registered). A no there sends nothing.
  {
    const String gatedRan = markerPath("gated-stop-ran");
    plan.stopCommand.snprintf<"touch {}"_ctv>(gatedRan);
    uint32_t asked = 0;
    settled = stopped = false;
    stopFailure.clear();
    ProdigyRemoteBootstrapStopper::start(machine, plan,
        [&](bool ok, const String& failure) { settled = true; stopped = ok; stopFailure.assign(failure); },
        [&] { asked += 1; return false; });
    runRing([&] { return settled && ProdigyRemoteBootstrapStopper::live() == 0; }, &guardHit);
    const bool withheld = !guardHit && settled && !stopped && !exists(gatedRan) && asked == 1;
    settled = stopped = false;
    ProdigyRemoteBootstrapStopper::start(machine, plan,
        [&](bool ok, const String&) { settled = true; stopped = ok; },
        [&] { asked += 1; return true; });
    runRing([&] { return settled && ProdigyRemoteBootstrapStopper::live() == 0; }, &guardHit);
    std::fprintf(stderr, "REMOTE_STOP gated withheld=%d sent=%d asked=%u\n", int(withheld), int(exists(gatedRan)), asked);
    suite.expect(withheld, "remote_bootstrap_stop_without_an_instance_is_withheld_when_no_longer_wanted");
    suite.expect(!guardHit && settled && stopped && exists(gatedRan) && asked == 2,
                 "remote_bootstrap_stop_without_an_instance_runs_when_still_wanted");
  }

  // B3: an adopted machine's resource probe. The blocking probe holds the
  // calling thread for the SSH setup and command; the Ring probe does not.
  {
    ClusterMachine adopted = {};
    adopted.ssh.address.assign("127.0.0.1"_ctv);
    adopted.ssh.port = sshd.port;
    adopted.ssh.user.assign(fixtureSSHUser());
    adopted.ssh.privateKeyPath.assign(prodigyTestClientSSHPrivateKeyPath());
    adopted.ssh.hostPublicKeyOpenSSH.assign(sshd.hostPublicKeyOpenSSH);

    ProdigyRemoteMachineResources blockingResources = {};
    String blockingFailure = {};
    auto blockingBegan = Clock::now();
    const bool blockingOk = prodigyProbeRemoteMachineResources(adopted, blockingResources, &blockingFailure);
    const double blockingMs = msSince(blockingBegan);

    ProdigyRemoteBootstrapPlan probePlan = {};
    String probeFailure = {};
    const bool planned = prodigyRemoteMachineResourceProbePlan(adopted, probePlan, &probeFailure);
    probePlan.connectRetryBudgetMs = 5'000;
    bool probeSettled = false;
    bool probeOk = false;
    String probeOutput = {};
    String probeCommand = {};
    prodigyRenderRemoteMachineResourceProbeCommand(probeCommand);
    auto probeBegan = Clock::now();
    ProdigyRemoteSSHCommand::start(probePlan, probeCommand, [&](bool ok, const String& output, const String& failure) {
      probeSettled = true;
      probeOk = ok;
      probeOutput.assign(output);
      probeFailure.assign(failure);
    });
    const double probeCallMs = msSince(probeBegan);
    const double probeGapMs = runRing([&] { return probeSettled && ProdigyRemoteSSHCommand::live() == 0; }, &guardHit);
    const double probeTotalMs = msSince(probeBegan);
    ProdigyRemoteMachineResources ringResources = {};
    const bool parsed = probeOk && prodigyParseRemoteMachineResources(probeOutput, ringResources, &probeFailure);
    std::fprintf(stderr, "REMOTE_PROBE blocking ok=%d callMs=%.1f (the calling Ring is held throughout) | ring ok=%d callMs=%.2f worstRingGapMs=%.1f totalMs=%.1f cores=%u memoryMB=%u failure=%s %s\n",
                 int(blockingOk), blockingMs, int(parsed), probeCallMs, probeGapMs, probeTotalMs,
                 unsigned(ringResources.totalLogicalCores), unsigned(ringResources.totalMemoryMB),
                 blockingFailure.c_str(), probeFailure.c_str());
    suite.expect(planned && !guardHit && probeSettled &&
                     (!runsLinuxCommands || (parsed && ringResources.totalLogicalCores == blockingResources.totalLogicalCores &&
                                             ringResources.totalMemoryMB == blockingResources.totalMemoryMB)),
                 "adopted_machine_probe_completes_on_the_ring");
    suite.expect(probeCallMs < 50 && probeGapMs < 50, "adopted_machine_probe_keeps_the_ring_serving");
  }

  // B4: a candidate brain's reachability probes. The blocking probes hold
  // the calling thread on popen(ping) and on each SSH session; the Ring
  // probes run the same command through ProdigyCommandCapture and
  // ProdigyRemoteSSHCommand.
  {
    String pingCommand = {};
    prodigyBuildReachabilityProbeCommand("127.0.0.1"_ctv, false, pingCommand);
    ClusterMachine sourceBrain = {};
    sourceBrain.ssh.address.assign("127.0.0.1"_ctv);
    sourceBrain.ssh.port = sshd.port;
    sourceBrain.ssh.user.assign(fixtureSSHUser());
    sourceBrain.ssh.privateKeyPath.assign(prodigyTestClientSSHPrivateKeyPath());
    sourceBrain.ssh.hostPublicKeyOpenSSH.assign(sshd.hostPublicKeyOpenSSH);

    BrainReachabilityProbeResult blockingLocal = {};
    String blockingFailure = {};
    auto began = Clock::now();
    const bool blockingLocalOk = prodigyProbeReachabilityLocally("127.0.0.1"_ctv, blockingLocal, &blockingFailure);
    const double blockingLocalMs = msSince(began);
    BrainReachabilityProbeResult blockingRemote = {};
    began = Clock::now();
    const bool blockingRemoteOk = prodigyProbeReachabilityOverSSH(sourceBrain, "127.0.0.1"_ctv, blockingRemote, &blockingFailure);
    const double blockingRemoteMs = msSince(began);

    bool localSettled = false;
    ProdigyCommandOutcome local = {};
    began = Clock::now();
    ProdigyCommandCapture::start(pingCommand, ProdigyCommandCapture::Clock::now() + std::chrono::seconds(10),
        [&](bool ok, const String& output, const String& failure) {
          localSettled = true;
          local = ProdigyCommandOutcome {ok, output, failure};
        });
    const double localCallMs = msSince(began);
    const double localGapMs = runRing([&] { return localSettled; }, &guardHit);
    BrainReachabilityProbeResult localResult = {};
    const bool localOk = !guardHit && local.ok && prodigyReachabilityProbeResultFromOutput(local.output, localResult) && localResult.reachable;

    ProdigyRemoteBootstrapPlan pingPlan = {};
    pingPlan.ssh.address.assign("127.0.0.1"_ctv);
    pingPlan.ssh.port = sshd.port;
    pingPlan.ssh.user.assign(fixtureSSHUser());
    pingPlan.ssh.privateKeyPath.assign(prodigyTestClientSSHPrivateKeyPath());
    pingPlan.ssh.hostPublicKeyOpenSSH.assign(sshd.hostPublicKeyOpenSSH);
    pingPlan.connectRetryBudgetMs = 5'000;
    bool remoteSettled = false;
    ProdigyCommandOutcome remote = {};
    began = Clock::now();
    ProdigyRemoteSSHCommand::start(pingPlan, pingCommand,
        [&](bool ok, const String& output, const String& failure) {
          remoteSettled = true;
          remote = ProdigyCommandOutcome {ok, output, failure};
        },
        {}, 8000);
    const double remoteCallMs = msSince(began);
    const double remoteGapMs = runRing([&] { return remoteSettled && ProdigyRemoteSSHCommand::live() == 0; }, &guardHit);
    BrainReachabilityProbeResult remoteResult = {};
    const bool remoteOk = !guardHit && remote.ok && prodigyReachabilityProbeResultFromOutput(remote.output, remoteResult) && remoteResult.reachable;

    std::fprintf(stderr, "REACHABILITY blocking local ok=%d callMs=%.1f remote ok=%d callMs=%.1f (the calling Ring is held throughout) | ring local ok=%d callMs=%.2f worstRingGapMs=%.1f remote ok=%d callMs=%.2f worstRingGapMs=%.1f failure=%s %s %s\n",
                 int(blockingLocalOk && blockingLocal.reachable), blockingLocalMs, int(blockingRemoteOk && blockingRemote.reachable), blockingRemoteMs,
                 int(localOk), localCallMs, localGapMs, int(remoteOk), remoteCallMs, remoteGapMs,
                 blockingFailure.c_str(), local.failure.c_str(), remote.failure.c_str());
    suite.expect(!guardHit && localSettled && remoteSettled && local.ok && remote.ok && (!runsLinuxCommands || (localOk && remoteOk)),
                 "candidate_brain_reachability_probes_complete_on_the_ring");
    suite.expect(localCallMs < 5 && remoteCallMs < 50 && localGapMs < 50 && remoteGapMs < 50,
                 "candidate_brain_reachability_probes_keep_the_ring_serving");
  }

  // No stop in flight: the bootstrap proceeds at once.
  {
    bool ready = false;
    ProdigyRemoteBootstrapStopper::beforeBootstrap(machine, [&] { ready = true; });
    suite.expect(ready && !ProdigyRemoteBootstrapStopper::cancelBeforeBlockingBootstrap(machine),
                 "remote_bootstrap_without_a_stop_in_flight_starts_inline");
  }

  Ring::shutdownForExec();
  Ring::interfacer = nullptr;
  Ring::lifecycler = nullptr;
  RingDispatcher::dispatcher = nullptr;
  Ring::exit = false;
  Ring::shuttingDown = false;
}

// An install that waited for the machine's install lock after its SSH
// client gave up must not install, and every install removes its own
// staged payload, which holds the cluster's SSH private key, when it exits.
static void testRemoteBootstrapInstallLockGuards(TestSuite& suite)
{
  suite.expect(uint64_t(prodigyRemoteBootstrapInstallLockWaitSeconds) * 1000 * 2 <= prodigyRemoteBootstrapInstallTimeoutMs,
               "install_lock_wait_ends_well_before_the_install_step_times_out");

  // SIGPIPE is ignored before the command can write anything, and an
  // install whose client is gone writes nothing at all.
  {
    String command = {};
    prodigyAppendRemoteBootstrapInstallLock("/var/lib/prodigy/remote-bootstrap"_ctv, "/var/lib/prodigy/remote-bootstrap/payload.x.tar"_ctv, command);
    const std::string text(reinterpret_cast<const char *>(command.data()), command.size());
    const size_t ignorePipe = text.find("trap '' PIPE;");
    const size_t firstWrite = text.find(">&2");
    const size_t gone = text.find("\"$prodigy_install_client\" ]; then ");
    suite.expect(ignorePipe == 0 && firstWrite != std::string::npos && ignorePipe < firstWrite,
                 "install_ignores_sigpipe_before_any_write");
    suite.expect(gone != std::string::npos && text.compare(gone + 34, 26, "exec >/dev/null 2>&1; exit") == 0,
                 "install_whose_client_is_gone_writes_nothing");
  }

  // sshd runs the command in the login user's shell.  bash runs an EXIT
  // trap when a signal such as SIGPIPE kills it; dash and busybox ash do
  // not, so the install is run under each of them found here too.
  struct InstallShell {
    const char *command;
    const char *probe;
  };
  if (!runsLinuxCommands)
  {
    std::puts("install lock skipped: macOS has no flock");
    return;
  }
  for (const InstallShell shell : {InstallShell {"bash", "bash"}, InstallShell {"dash", "dash"}, InstallShell {"busybox sh", "busybox"}})
  {
    String probe = {};
    probe.snprintf<"command -v {} >/dev/null 2>&1"_ctv>(String(shell.probe));
    int probeStatus = -1;
    if (std::string_view(shell.probe) != "bash" && (runShellCommand(probe, probeStatus) == false || probeStatus != 0))
    {
      std::printf("install lock shell=%s absent\n", shell.command);
      continue;
    }

    std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-install-lock-XXXXXX");
    char *root = ::mkdtemp(scratchTemplate.data());
    suite.expect(root != nullptr, "install_lock_scratch_created");
    if (root == nullptr) return;
    const std::string base(root);
    auto writeInstall = [&](const char *name, const char *marker) -> bool {
      String directory = {};
      directory.assign(base.c_str());
      String payload = {};
      payload.assign((base + "/" + name + ".tar").c_str());
      String command = {};
      command.assign("set -eu; "_ctv);
      prodigyAppendRemoteBootstrapInstallLock(directory, payload, command);
      command.append("echo installed > "_ctv);
      command.append((base + "/" + marker).c_str());
      command.append("\n"_ctv);
      const std::string path = base + "/" + name + ".sh";
      FILE *file = ::fopen(path.c_str(), "w");
      if (file == nullptr) return false;
      const bool written = ::fwrite(command.data(), 1, command.size(), file) == command.size();
      FILE *payloadFile = ::fopen((base + "/" + name + ".tar").c_str(), "w");
      const bool staged = payloadFile != nullptr && ::fclose(payloadFile) == 0;
      return ::fclose(file) == 0 && written && staged;
    };
    auto exists = [&](const char *name) {
      struct stat info = {};
      return ::stat((base + "/" + name).c_str(), &info) == 0;
    };
    auto named = [&](const char *name) {
      static std::string text;
      text = std::string(name) + "_under_" + std::string(shell.probe);
      return text.c_str();
    };
    suite.expect(writeInstall("abandoned", "abandoned.ran") && writeInstall("attended", "attended.ran"),
                 named("install_lock_scripts_written"));

    // A holder keeps the lock 2 s.  The abandoned install's client (its
    // parent shell) exits once the install has started waiting, and so does
    // the reader of its output, as when sshd's session ends: the install's
    // stdout and stderr are then a pipe with no reader.  The attended one's
    // client waits for it.
    String scenario = {};
    scenario.snprintf<"cd '{}' || exit 1; (exec 8>install.lock; flock 8; sleep 2) & sleep 0.3; "
                      "bash -c '{} ./abandoned.sh 2>&1 | sleep 0.6 & sleep 0.3; exit 0'; "
                      "{} ./attended.sh 2>attended.err; echo $? > attended.rc; sleep 0.5"_ctv>(
        String(base.c_str()), String(shell.command), String(shell.command));
    int status = -1;
    suite.expect(runShellCommand(scenario, status, true) && status == 0, named("install_lock_scenario_ran"));
    std::printf("install lock shell=%s abandonedRan=%d abandonedPayload=%d attendedRan=%d attendedPayload=%d\n", shell.command,
                int(exists("abandoned.ran")), int(exists("abandoned.tar")), int(exists("attended.ran")), int(exists("attended.tar")));
    suite.expect(exists("abandoned.ran") == false, named("install_whose_client_is_gone_never_installs"));
    suite.expect(exists("abandoned.tar") == false && exists("attended.tar") == false,
                 named("install_removes_its_staged_payload_on_every_exit"));
    suite.expect(exists("abandoned.tar") == false, named("install_whose_output_pipe_lost_its_reader_still_removes_its_payload"));
    suite.expect(exists("attended.ran"), named("install_whose_client_waits_installs_after_the_lock"));
    std::error_code ignored;
    std::filesystem::remove_all(base, ignored);
  }
}

static void testSystemdUnitNeverGivesUp(TestSuite& suite)
{
  String unit = {};
  renderProdigySystemdUnit("/root/prodigy/prodigy"_ctv, "/root/prodigy/lib"_ctv, "/run/prodigy"_ctv, unit);
  const std::string text(reinterpret_cast<const char *>(unit.data()), unit.size());
  const size_t startLimit = text.find("\nStartLimitIntervalSec=0\n"); // systemd reads it in [Unit] only
  suite.expect(text.starts_with("[Unit]\n") && startLimit < text.find("[Service]"), "systemd_unit_has_no_start_limit");
}

// As the releases up to 0.4.4 wrote it.
static constexpr const char *earlierReleaseSystemdUnit = R"unit([Unit]
Description=Prodigy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=LD_LIBRARY_PATH=/root/prodigy/lib
Environment=PRODIGY_HOST_INGRESS_EBPF=/root/prodigy/host.ingress.router.ebpf.o
Environment=PRODIGY_HOST_EGRESS_EBPF=/root/prodigy/host.egress.router.ebpf.o
ExecStartPre=/bin/sh -lc 'mkdir -p /var/lib/prodigy /containers; fs=$(stat -f -c %%T /containers 2>/dev/null || true); if [ "$fs" != btrfs ]; then if mountpoint -q /containers; then echo '"'"'/containers must be btrfs'"'"' >&2; exit 1; fi; img=/var/lib/prodigy/containers.btrfs.loop; if [ ! -e "$img" ]; then truncate -s 16G "$img" && mkfs.btrfs -f "$img" >/dev/null; fi; mount -o loop,nosuid,nodev "$img" /containers; fi; mkdir -p /containers/store /containers/storage'
ExecStartPre=/usr/bin/mkdir -p /run/prodigy /var/lib/prodigy /root/prodigy/lib
ExecStart=/root/prodigy/prodigy
Restart=always
RestartSec=1

[Install]
WantedBy=multi-user.target
)unit";

#ifndef __APPLE__
static void testUpdatedProdigyRenewsItsSystemdUnit(TestSuite& suite)
{
  using Renewal = ProdigySystemdUnitRenewal;
  using Result = Renewal::Result;
  // One machine: a unit file, an install root and what systemd reports.
  class Machine {
  public:
    std::filesystem::path directory;
    String unitPath, executable, detail;
    std::vector<std::string> calls;
    std::string process = "4242", needReload = "no";
    bool reloads = true;

    Machine()
    {
      std::string pattern = prodigyTestScratchTemplate("prodigy-systemd-unit.XXXXXX");
      if (::mkdtemp(pattern.data()) != nullptr) directory = std::filesystem::canonical(pattern);
      std::filesystem::create_directories(directory / "install");
      std::filesystem::create_directories(directory / "system");
      unitPath.assign((directory / "system" / "prodigy.service").c_str());
      executable.assign((directory / "install" / "prodigy").c_str());
    }
    ~Machine()
    {
      std::error_code error;
      if (!directory.empty()) std::filesystem::remove_all(directory, error);
    }
    std::string here(std::string text) const
    {
      const std::string from = "/root/", to = directory.string() + "/";
      for (size_t at = text.find(from); at != std::string::npos; at = text.find(from, at + to.size())) text.replace(at, from.size(), to);
      const std::string parent = "'/root'", ownParent = "'" + directory.string() + "'";
      if (const size_t at = text.find(parent); at != std::string::npos) text.replace(at, parent.size(), ownParent);
      const std::string install = directory.string() + "/prodigy", own = directory.string() + "/install";
      for (size_t at = text.find(install); at != std::string::npos; at = text.find(install, at + own.size())) text.replace(at, install.size(), own);
      return text;
    }
    void put(const std::string& text)
    {
      std::ofstream file(unitPath.c_str(), std::ios::trunc | std::ios::binary);
      file << text;
    }
    std::string text(void) const
    {
      std::ifstream file(const_cast<String&>(unitPath).c_str(), std::ios::binary);
      return {std::istreambuf_iterator<char>(file), {}};
    }
    std::string current(void) const
    {
      String libraries = {}, unit = {};
      libraries.assign((directory / "install" / "lib").c_str());
      renderProdigySystemdUnit(executable, libraries, "/run/prodigy"_ctv, unit);
      return {reinterpret_cast<const char *>(unit.data()), unit.size()};
    }
    Result renew(void)
    {
      calls.clear();
      return Renewal::renew(unitPath, executable, 4242, [&](const String& arguments, String& output) {
        calls.emplace_back(reinterpret_cast<const char *>(arguments.data()), arguments.size());
        if (calls.back() == "daemon-reload") return reloads;
        output.assign(("NeedDaemonReload=" + needReload + "\nMainPID=" + process + "\nFragmentPath=" + unitPath.c_str() + "\n").c_str());
        return true;
      }, detail);
    }
    bool only(std::initializer_list<const char *> expected) const
    {
      return calls.size() == expected.size() + 1 && calls[0].starts_with("show ") && std::equal(expected.begin(), expected.end(), calls.begin() + 1);
    }
  };

  {
    Machine machine;
    machine.put(machine.here(earlierReleaseSystemdUnit));
    (void)::chmod(machine.unitPath.c_str(), 0640);
    struct stat metadata = {};
    suite.expect(machine.renew() == Result::renewed && machine.text() == machine.current() && machine.only({"daemon-reload"}),
                 "unit_of_an_earlier_release_is_renewed_and_only_reread");
    suite.expect(::stat(machine.unitPath.c_str(), &metadata) == 0 && (metadata.st_mode & 07777) == 0640 &&
                     std::distance(std::filesystem::directory_iterator(machine.directory / "system"), std::filesystem::directory_iterator {}) == 1,
                 "renewed_unit_keeps_its_mode_and_leaves_no_other_file");
    suite.expect(machine.renew() == Result::current && machine.only({}), "current_unit_is_left_alone");
    machine.needReload = "yes";
    suite.expect(machine.renew() == Result::current && machine.only({"daemon-reload"}), "renewed_unit_that_systemd_did_not_read_is_reread");
  }
  {
    // One line of an operator is enough, in an old text as in the current one.
    Machine machine;
    for (std::string text : {machine.here(earlierReleaseSystemdUnit), machine.current()})
    {
      text.insert(text.find("Restart=always"), "MemoryMax=8G\n");
      machine.put(text);
      machine.needReload = "yes";
      suite.expect(machine.renew() == Result::kept && machine.text() == text && machine.only({}) && machine.detail.size() > 0,
                   "unit_that_an_operator_changed_is_kept");
    }
    machine.put(machine.here(earlierReleaseSystemdUnit) + "\n");
    suite.expect(machine.renew() == Result::kept, "unit_with_other_whitespace_is_kept");
  }
  {
    // The program of a development build, and an install root that the unit
    // before the start limit names in every way.
    Machine machine;
    std::string text = machine.current();
    const auto drop = [&](const std::string& part) {
      const size_t at = text.find(part);
      if (at != std::string::npos) text.erase(at, part.size());
    };
    drop("StartLimitIntervalSec=0\n");
    drop(" [ -e /dev/loop-control ] || modprobe loop || true;");
    if (const size_t at = text.find("/host.ingress.router.ebpf.o"); at != std::string::npos) text.replace(at, 27, "/host.ingress.router.dev.ebpf.o");
    machine.put(text);
    suite.expect(text != machine.current() && machine.renew() == Result::renewed && machine.text() == machine.current(), "unit_of_a_development_build_is_renewed");
  }
  {
    Machine machine;
    const std::string text = machine.here(earlierReleaseSystemdUnit);
    suite.expect(machine.renew() == Result::notManaged && machine.calls.empty(), "machine_without_a_unit_asks_systemd_nothing");
    machine.put(text);
    machine.process = "4243";
    suite.expect(machine.renew() == Result::notManaged && machine.text() == text && machine.only({}), "unit_of_another_process_is_not_touched");
    machine.process = "4242";
    machine.reloads = false;
    suite.expect(machine.renew() == Result::failed && machine.text() == machine.current(), "failed_reread_is_reported");
    const std::string target = std::string(machine.unitPath.c_str()) + ".target";
    std::filesystem::rename(machine.unitPath.c_str(), target);
    std::filesystem::create_symlink(target, machine.unitPath.c_str());
    machine.reloads = true;
    suite.expect(machine.renew() == Result::kept && std::filesystem::is_symlink(machine.unitPath.c_str()), "linked_unit_is_kept");
  }
  {
    String unit = {};
    Renewal::Installation installation = {};
    renderProdigySystemdUnit("/srv/apps/prodigy/prodigy"_ctv, "/srv/apps/prodigy/lib"_ctv, "/run/other"_ctv, unit);
    suite.expect(Renewal::writtenByARelease(Renewal::digest(unit, installation)) && installation.controlSocketDirectory.equals("/run/other"_ctv),
                 "current_unit_text_is_listed_for_the_next_release");
  }
}

// A machine without the loop module still mounts its image, or fails on the
// mount itself: loading the module never ends the start.
static void testLoopModuleNeverStopsAStart(TestSuite& suite)
{
  String command = {}, output = {}, failure = {};
  command.assign("set -e; install() { :; }; mkdir() { :; }; stat() { echo ext4; }; mountpoint() { false; }; modprobe() { echo load $1; false; }; mount() { echo $1; }; "_ctv);
  prodigyAppendRemoteContainerMountCommand(command, false);
  std::string text(reinterpret_cast<const char *>(command.data()), command.size());
  const auto use = [&](std::string_view from, std::string_view to) {
    const size_t at = text.find(from);
    suite.expect(at != std::string::npos, "container_mount_command_names_its_paths");
    if (at != std::string::npos) text.replace(at, from.size(), to);
  };
  use("img=/var/lib/prodigy/containers.btrfs.loop", "img=/etc/hosts");
  use("/dev/loop-control", "/nonexistent/loop-control");
  command.assign(text.c_str());
  suite.expect(prodigyRunBlockingLocalCommandCaptureStdout(command, output, nullptr, &failure) && output.equals("load loop\n-o\n"_ctv),
               "missing_loop_module_does_not_stop_the_start");
}
#endif

int main(void)
{
  TestSuite suite;
  testRemoteBootstrapInstallLockGuards(suite);
  testSystemdUnitNeverGivesUp(suite);
#ifndef __APPLE__
  testUpdatedProdigyRenewsItsSystemdUnit(suite);
  testLoopModuleNeverStopsAStart(suite);
#endif

  {
    int fd = 41;
    errno = 0;
    suite.expect(
        prodigyOpenNumericConnectedSocket("ssh.invalid.example"_ctv, 22, fd) == false,
        "blocking_ssh_socket_rejects_hostname");
    suite.expect(fd == -1, "blocking_ssh_socket_rejects_hostname_without_fd");
    suite.expect(errno == EINVAL, "blocking_ssh_socket_rejects_hostname_reason");
    suite.expect(prodigyOpenNumericConnectedSocket("fe80::1%nosuchif0"_ctv, 22, fd) == false && fd == -1, "blocking_ssh_socket_rejects_an_unknown_interface");

    // This machine answers at a link-local address of its own, if it has one.
    Vector<ProdigyInterfaceAddress> held = {};
    (void)prodigyCollectInterfaceAddresses(held);
    const auto own = std::find_if(held.begin(), held.end(), [](const auto& entry) { return prodigyAddressIsLinkLocal6(entry.address); });
    if (own != held.end())
    {
      const int listener = ::socket(AF_INET6, SOCK_STREAM, 0);
      struct sockaddr_in6 bound = {};
      socklen_t length = sizeof(bound);
      bound.sin6_family = AF_INET6;
      std::memcpy(&bound.sin6_addr, own->address.v6, 16);
      bound.sin6_scope_id = own->index;
      const bool listening = ::bind(listener, reinterpret_cast<struct sockaddr *>(&bound), sizeof(bound)) == 0 && ::listen(listener, 1) == 0 &&
          ::getsockname(listener, reinterpret_cast<struct sockaddr *>(&bound), &length) == 0;
      String address = {}, scoped = {};
      (void)ClusterMachine::renderIPAddressLiteral(own->address, address);
      scoped.snprintf<"{}%{}"_ctv>(address, own->interface);
      suite.expect(listening && prodigyOpenNumericConnectedSocket(scoped, ntohs(bound.sin6_port), fd), "blocking_ssh_socket_reaches_a_link_local_address");
      if (fd >= 0) ::close(fd);
      ::close(listener);
    }
  }
  String failure;

  {
    ScopedSilentTCPPeer silentPeer = {};
    LIBSSH2_SESSION *session = nullptr;
    int fd = -1;
    const auto started = std::chrono::steady_clock::now();
    suite.expect(
        silentPeer.port != 0 &&
            prodigyConnectBlockingSSHSession(
                "127.0.0.1"_ctv,
                silentPeer.port,
                "unused"_ctv,
                "root"_ctv,
                "unused"_ctv,
                session,
                fd,
                &failure,
                200) == false,
        "blocking_ssh_setup_deadline_rejects_silent_banner");
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    suite.expect(elapsed < 500, "blocking_ssh_setup_deadline_bounds_silent_banner");
    suite.expect(session == nullptr && fd == -1, "blocking_ssh_setup_deadline_closes_silent_peer");
    suite.expect(stringContains(failure, "timed out"), "blocking_ssh_setup_deadline_reports_timeout");
  }

  {
    ScopedSilentTCPPeer silentPeer = {};
    MothershipProdigyClusterMachine machine = {};
    machine.ssh.address.assign("127.0.0.1"_ctv);
    machine.ssh.port = silentPeer.port;
    machine.ssh.user.assign("root"_ctv);
    machine.ssh.privateKeyPath.assign("unused"_ctv);
    machine.ssh.hostPublicKeyOpenSSH.assign("unused"_ctv);
    LIBSSH2_SESSION *session = nullptr;
    int fd = -1;
    const auto started = std::chrono::steady_clock::now();
    suite.expect(silentPeer.port != 0 && mothershipConnectSSHSession(machine, session, fd, &failure, nullptr, nullptr, 200) == false,
                 "mothership_ssh_setup_rejects_a_silent_host");
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    suite.expect(elapsed < 1500, "mothership_ssh_setup_does_not_wait_for_a_silent_host");
    suite.expect(session == nullptr && fd == -1, "mothership_ssh_setup_closes_a_silent_host");
    suite.expect(stringContains(failure, "timed out"), "mothership_ssh_setup_reports_a_silent_host");
  }

  String resolvedBootstrapUser = {};
  prodigyResolveBootstrapSSHUser(""_ctv, resolvedBootstrapUser);
  suite.expect(resolvedBootstrapUser.equals("root"_ctv), "bootstrap_ssh_user_defaults_to_root");
  prodigyResolveBootstrapSSHUser("ubuntu"_ctv, resolvedBootstrapUser);
  suite.expect(resolvedBootstrapUser.equals("ubuntu"_ctv), "bootstrap_ssh_user_preserves_configured_user");

  NestedCoroutineConsumeProbe coroutineProbe = {};
  coroutineProbe.root();
  suite.expect(coroutineProbe.hasSuspendedCoroutines(), "coroutine_stack_nested_probe_suspends");
  coroutineProbe.co_consume();
  suite.expect(coroutineProbe.leafResumed, "coroutine_stack_co_consume_unwinds_leaf");
  suite.expect(coroutineProbe.middleResumed, "coroutine_stack_co_consume_unwinds_middle");
  suite.expect(coroutineProbe.rootResumed, "coroutine_stack_co_consume_unwinds_root");
  suite.expect(coroutineProbe.hasSuspendedCoroutines() == false, "coroutine_stack_co_consume_drains_completed_stack");

  String bootstrapPublicKey = {};
  suite.expect(
      prodigyReadBootstrapSSHPublicKey(prodigyTestBootstrapSeedSSHPrivateKeyPath(), bootstrapPublicKey, &failure),
      "bootstrap_ssh_public_key_reads_from_fixture");
  suite.expect(failure.size() == 0, "bootstrap_ssh_public_key_read_clears_failure");
  Vault::SSHKeyPackage bootstrapHostKeyPackage = {};
  suite.expect(
      prodigyReadSSHKeyPackageFromPrivateKeyPath(
          prodigyTestSSHDHostPrivateKeyPath(),
          bootstrapHostKeyPackage,
          &failure),
      "bootstrap_ssh_host_key_package_reads_from_fixture");
  suite.expect(failure.size() == 0, "bootstrap_ssh_host_key_package_read_clears_failure");

  String bootstrapUserData = {};
  prodigyBuildBootstrapSSHUserData(""_ctv, bootstrapPublicKey, bootstrapHostKeyPackage, bootstrapUserData);
  suite.expect(stringContains(bootstrapUserData, "BOOTSTRAP_USER='root'"), "bootstrap_user_data_defaults_root_user");
  suite.expect(stringContains(bootstrapUserData, "PermitRootLogin prohibit-password"), "bootstrap_user_data_enforces_pubkey_only_root_login");
  suite.expect(stringContains(bootstrapUserData, "PasswordAuthentication no"), "bootstrap_user_data_disables_password_auth");
  suite.expect(stringContains(bootstrapUserData, "PubkeyAuthentication yes"), "bootstrap_user_data_enables_pubkey_auth");
  suite.expect(stringContains(bootstrapUserData, "install_key \"$BOOTSTRAP_USER\" \"$BOOTSTRAP_HOME\""), "bootstrap_user_data_installs_authorized_key");
  suite.expect(stringContains(bootstrapUserData, "BOOTSTRAP_HOST_PRIVATE_KEY='-----BEGIN OPENSSH PRIVATE KEY-----"), "bootstrap_user_data_embeds_host_private_key");
  suite.expect(stringContains(bootstrapUserData, bootstrapHostKeyPackage.publicKeyOpenSSH.c_str()), "bootstrap_user_data_embeds_host_public_key");
  suite.expect(stringContains(bootstrapUserData, bootstrapPublicKey.c_str()), "bootstrap_user_data_embeds_public_key");

  String nonRootBootstrapUserData = {};
  prodigyBuildBootstrapSSHUserData("ubuntu"_ctv, bootstrapPublicKey, bootstrapHostKeyPackage, nonRootBootstrapUserData);
  suite.expect(stringContains(nonRootBootstrapUserData, "BOOTSTRAP_USER='ubuntu'"), "bootstrap_user_data_uses_configured_user");
  String bareMetalUserData = {};
  prodigyBuildBareMetalUserData(bootstrapUserData, bareMetalUserData);
  if (const char *path = getenv("PRODIGY_TEST_WRITE_USER_DATA")) Filesystem::openWriteAtClose(-1, String(path), bareMetalUserData);
  suite.expect(stringContains(bareMetalUserData, bootstrapUserData.c_str()) &&
                   stringContains(bareMetalUserData, "\nContent-Type: text/cloud-boothook\n\n#!/bin/sh\nstate=/var/lib/prodigy-system-disk\n") &&
                   stringContains(bareMetalUserData, "\nContent-Type: text/x-shellscript\n\n#!/bin/sh\nset -eu\nBOOTSTRAP_USER='root'\n") &&
                   stringContains(bareMetalUserData, "growpart: {mode: 'off'}\nresize_rootfs: false\n--=prodigy=\n"),
               "bare_metal_user_data_shrinks_the_system_before_it_can_grow");
  suite.expect(stringContains(nonRootBootstrapUserData, "ensure_user \"$BOOTSTRAP_USER\""), "bootstrap_user_data_creates_missing_non_root_user");
  suite.expect(stringContains(nonRootBootstrapUserData, "/etc/sudoers.d/99-prodigy-bootstrap") == false, "bootstrap_user_data_omits_non_root_sudo");

  String bootstrapCloudConfig = {};
  prodigyBuildBootstrapSSHCloudConfig(""_ctv, bootstrapPublicKey, bootstrapHostKeyPackage, bootstrapCloudConfig);
  suite.expect(stringContains(bootstrapCloudConfig, "#cloud-config"), "bootstrap_cloud_config_header");
  suite.expect(stringContains(bootstrapCloudConfig, "disable_root: false"), "bootstrap_cloud_config_disables_root_lockout");
  suite.expect(stringContains(bootstrapCloudConfig, "name: root"), "bootstrap_cloud_config_targets_root_user");
  suite.expect(stringContains(bootstrapCloudConfig, "PermitRootLogin prohibit-password"), "bootstrap_cloud_config_enables_root_pubkey_login");
  suite.expect(stringContains(bootstrapCloudConfig, "path: /etc/prodigy-bootstrap-ssh_host_ed25519_key"), "bootstrap_cloud_config_writes_host_private_key");
  suite.expect(stringContains(bootstrapCloudConfig, "-----END OPENSSH PRIVATE KEY-----"), "bootstrap_cloud_config_embeds_host_private_key_footer");
  suite.expect(stringContains(bootstrapCloudConfig, "cp /etc/prodigy-bootstrap-ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key"), "bootstrap_cloud_config_installs_host_private_key_after_cloud_init_ssh");
  suite.expect(stringContains(bootstrapCloudConfig, bootstrapHostKeyPackage.publicKeyOpenSSH.c_str()), "bootstrap_cloud_config_embeds_host_public_key");
  suite.expect(stringContains(bootstrapCloudConfig, bootstrapPublicKey.c_str()), "bootstrap_cloud_config_embeds_public_key");

  String nonRootBootstrapCloudConfig = {};
  prodigyBuildBootstrapSSHCloudConfig("ubuntu"_ctv, bootstrapPublicKey, bootstrapHostKeyPackage, nonRootBootstrapCloudConfig);
  suite.expect(stringContains(nonRootBootstrapCloudConfig, "name: ubuntu"), "bootstrap_cloud_config_uses_configured_non_root_user");
  suite.expect(stringContains(nonRootBootstrapCloudConfig, "sudo: ALL=(ALL) NOPASSWD:ALL") == false, "bootstrap_cloud_config_omits_non_root_sudo");
  suite.expect(stringContains(nonRootBootstrapCloudConfig, "groups: [adm, sudo]") == false, "bootstrap_cloud_config_omits_non_root_sudo_groups");

  // Key-only sshd: both bootstrap forms carry the same directives, validate
  // the configuration before restarting, and harden non-root users too.
  {
    for (const String *rendered : {&bootstrapUserData, &bootstrapCloudConfig})
    {
      suite.expect(stringContains(*rendered, "AuthenticationMethods publickey") &&
                       stringContains(*rendered, "KbdInteractiveAuthentication no") &&
                       stringContains(*rendered, "PasswordAuthentication no") &&
                       stringContains(*rendered, "PermitRootLogin prohibit-password"),
                   "bootstrap_ssh_config_is_key_only");
      suite.expect(stringContains(*rendered, "\"$SSHD\" -t && (systemctl restart sshd"), "bootstrap_ssh_config_validates_before_restart");
    }
    // Before 50-cloud-init.conf and the like: sshd keeps the first value.
    suite.expect(stringContains(bootstrapUserData, "cat > /etc/ssh/sshd_config.d/00-prodigy-bootstrap.conf") &&
                     stringContains(bootstrapUserData, "1i Include /etc/ssh/sshd_config.d/*.conf") &&
                     stringContains(bootstrapCloudConfig, "  - path: /etc/ssh/sshd_config.d/00-prodigy-bootstrap.conf\n"),
                 "bootstrap_user_data_writes_included_drop_in");
    String commentedCloudConfig = {};
    prodigyBuildBootstrapSSHCloudConfig("ubuntu"_ctv, "ssh-ed25519 AAAA ops: bob's #1\n"_ctv, bootstrapHostKeyPackage, commentedCloudConfig);
    suite.expect(stringContains(commentedCloudConfig, "    ssh_authorized_keys:\n      - 'ssh-ed25519 AAAA ops: bob''s #1'\n"),
                 "bootstrap_cloud_config_quotes_the_key_comment");
    for (const String *rendered : {&nonRootBootstrapUserData, &nonRootBootstrapCloudConfig})
    {
      suite.expect(stringContains(*rendered, "PermitRootLogin no") && stringContains(*rendered, "AuthenticationMethods publickey"),
                   "bootstrap_ssh_config_non_root_is_key_only_without_root_login");
    }

    // Real sshd: a permissive base offers password and keyboard-interactive;
    // the bootstrap directives ahead of the same base leave only publickey,
    // and the cluster key still logs in.
    String hardening = {};
    prodigyBuildBootstrapSSHHardeningDirectives(true, hardening);
    String hardenedPrefix = {};
    hardenedPrefix.assign(hardening);
    hardenedPrefix.append("PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n"_ctv);
    ScopedSSHD permissive("PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n");
    ScopedSSHD hardened(hardenedPrefix.c_str());
    suite.expect(permissive.ready() && hardened.ready(), "bootstrap_ssh_hardening_fixtures_ready");
    if (permissive.ready() && hardened.ready())
    {
      String permissiveMethods = {};
      String hardenedMethods = {};
      suite.expect(sshdOfferedAuthMethods(permissive.port, permissiveMethods) && stringContains(permissiveMethods, "password"),
                   "bootstrap_ssh_permissive_base_offers_password");
      suite.expect(sshdOfferedAuthMethods(hardened.port, hardenedMethods) && hardenedMethods.equals("publickey"_ctv),
                   "bootstrap_ssh_hardened_sshd_offers_only_publickey");
      if (hardenedMethods.equals("publickey"_ctv) == false)
      {
        std::fprintf(stderr, "DETAIL: hardened_methods='%s' permissive_methods='%s'\n", hardenedMethods.c_str(), permissiveMethods.c_str());
      }
      LIBSSH2_SESSION *session = nullptr;
      int fd = -1;
      String loginFailure = {};
      suite.expect(prodigyConnectBlockingSSHSession("127.0.0.1"_ctv, hardened.port, hardened.hostPublicKeyOpenSSH, fixtureSSHUser(),
                                                    prodigyTestClientSSHPrivateKeyPath(), session, fd, &loginFailure),
                   "bootstrap_ssh_hardened_sshd_accepts_key_login");
      prodigyCloseBlockingSSHSession(session, fd);
    }
  }

  String defaultPortKnownHost = {};
  suite.expect(renderOpenSSHKnownHostLine("127.0.0.1"_ctv, 22, bootstrapHostKeyPackage.publicKeyOpenSSH, defaultPortKnownHost, &failure), "openssh_known_host_renders_default_port");
  suite.expect(stringContains(defaultPortKnownHost, "[127.0.0.1]:22") == false, "openssh_known_host_default_port_is_plain_host");
  suite.expect(stringContains(defaultPortKnownHost, "127.0.0.1 ssh-ed25519"), "openssh_known_host_default_port_matches_openssh");

  String customPortKnownHost = {};
  suite.expect(renderOpenSSHKnownHostLine("127.0.0.1"_ctv, 2222, bootstrapHostKeyPackage.publicKeyOpenSSH, customPortKnownHost, &failure), "openssh_known_host_renders_custom_port");
  suite.expect(stringContains(customPortKnownHost, "[127.0.0.1]:2222 ssh-ed25519"), "openssh_known_host_custom_port_is_bracketed");

  {
    String leakFailure = {};
    const bool reaped = sshdFixtureDiesWithOwner(leakFailure);
    suite.expect(reaped, "sshd_fixture_dies_with_killed_owner");
    if (reaped == false)
    {
      std::fprintf(stderr, "DETAIL: sshd_fixture_leak='%s'\n", leakFailure.c_str());
    }
  }

  ScopedSSHD sshd = {};
  suite.expect(sshd.ready(), "blocking_ssh_fixture_ready");
  if (sshd.ready()) testUpgradeKernels(suite, sshd);
  if (sshd.ready()) testRemoteBootstrapStopRunsOnTheRing(suite, sshd);
  if (sshd.ready()) testBlockingSSHFailuresAreBounded(suite, sshd);
  if (sshd.ready() == false && sshd.failure.size() > 0)
  {
    basics_log("DETAIL: blocking_ssh_fixture_failure='%s'\n", sshd.failure.c_str());
    std::fprintf(stderr, "DETAIL: blocking_ssh_fixture_failure='%s'\n", sshd.failure.c_str());
  }
  if (sshd.ready())
  {
    String expectedHostMismatchFailure = {};
    expectedHostMismatchFailure.snprintf<"ssh host key mismatch for 127.0.0.1:{itoa}"_ctv>(uint64_t(sshd.port));

    {
      LIBSSH2_SESSION *session = nullptr;
      int fd = -1;
      suite.expect(
          prodigyConnectBlockingSSHSession(
              "127.0.0.1"_ctv,
              sshd.port,
              sshd.hostPublicKeyOpenSSH,
              fixtureSSHUser(),
              prodigyTestClientSSHPrivateKeyPath(),
              session,
              fd,
              &failure),
          "blocking_ssh_session_accepts_pinned_host_key");
      suite.expect(failure.size() == 0, "blocking_ssh_session_accepts_pinned_host_key_clears_failure");
      if (session != nullptr)
      {
        const auto stalledCommandStarted = std::chrono::steady_clock::now();
        suite.expect(prodigyRunBlockingSSHCommand(session, fd,
                         "trap '' HUP; sleep 2"_ctv,
                         nullptr, &failure, 300) == false,
                     "blocking_ssh_command_deadline_cancels_stalled_eof");
        const auto stalledCommandElapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - stalledCommandStarted).count();
        suite.expect(stalledCommandElapsed < 500,
                     "blocking_ssh_command_deadline_includes_channel_teardown");
        suite.expect(stringContains(failure, "timed out"),
                     "blocking_ssh_command_deadline_reports_timeout_phase");
        suite.expect(session == nullptr && fd == -1,
                     "blocking_ssh_command_deadline_terminally_discards_ambiguous_session");
        suite.expect(prodigyRunBlockingSSHCommand(session, fd, "true"_ctv,
                         nullptr, &failure, 300) == false,
                     "blocking_ssh_command_cleanup_rejects_discarded_session");
        suite.expect(
            prodigyConnectBlockingSSHSession(
                "127.0.0.1"_ctv,
                sshd.port,
                sshd.hostPublicKeyOpenSSH,
                fixtureSSHUser(),
                prodigyTestClientSSHPrivateKeyPath(),
                session,
                fd,
                &failure),
            "blocking_ssh_command_reconnects_after_deadline");
        String remoteDownloadPath = {};
        remoteDownloadPath.snprintf<"{}/download-source"_ctv>(sshd.root);
        String localDownloadPath = {};
        localDownloadPath.snprintf<"{}/download-destination"_ctv>(sshd.root);
        String downloadContents = {};
        downloadContents.assign("secure sftp download payload"_ctv);
        suite.expect(writeFileWithMode(remoteDownloadPath, downloadContents, 0600),
                     "sftp_download_writes_private_remote_fixture");
        const uint64_t expectedDownloadBytes = uint64_t(downloadContents.size());
        suite.expect(
            prodigyDownloadRemoteFileFromSSHSession(
                session, fd, remoteDownloadPath, localDownloadPath, expectedDownloadBytes, &expectedDownloadBytes, &failure, 5'000),
            "sftp_download_accepts_private_regular_file");
        String downloadedContents = {};
        suite.expect(readFile(localDownloadPath, downloadedContents) && downloadedContents.equals(downloadContents),
                     "sftp_download_preserves_content");
        struct stat downloadedMetadata = {};
        String localDownloadPathText = {};
        localDownloadPathText.assign(localDownloadPath);
        suite.expect(::stat(localDownloadPathText.c_str(), &downloadedMetadata) == 0 &&
                         uint64_t(downloadedMetadata.st_size) == expectedDownloadBytes &&
                         (downloadedMetadata.st_mode & 0777) == 0600,
                     "sftp_download_creates_private_expected_size_file");

        String remoteSymlinkPath = {};
        remoteSymlinkPath.snprintf<"{}/download-symlink"_ctv>(sshd.root);
        String remoteSymlinkPathText = {};
        remoteSymlinkPathText.assign(remoteSymlinkPath);
        String remoteDownloadPathText = {};
        remoteDownloadPathText.assign(remoteDownloadPath);
        suite.expect(::symlink(remoteDownloadPathText.c_str(), remoteSymlinkPathText.c_str()) == 0,
                     "sftp_download_creates_remote_symlink_fixture");
        String rejectedSymlinkPath = {};
        rejectedSymlinkPath.snprintf<"{}/download-symlink-rejected"_ctv>(sshd.root);
        suite.expect(
            prodigyDownloadRemoteFileFromSSHSession(
                session, fd, remoteSymlinkPath, rejectedSymlinkPath, expectedDownloadBytes, &expectedDownloadBytes, &failure, 5'000) == false,
            "sftp_download_rejects_remote_symlink");
        suite.expect(stringContains(failure, "not a regular file") && ::access(rejectedSymlinkPath.c_str(), F_OK) != 0,
                     "sftp_download_symlink_leaves_no_local_file");

        String remoteOversizePath = {};
        remoteOversizePath.snprintf<"{}/download-oversize"_ctv>(sshd.root);
        String oversizedContents = {};
        oversizedContents.assign("download payload over limit"_ctv);
        suite.expect(writeFileWithMode(remoteOversizePath, oversizedContents, 0600),
                     "sftp_download_writes_oversize_remote_fixture");
        String rejectedOversizePath = {};
        rejectedOversizePath.snprintf<"{}/download-oversize-rejected"_ctv>(sshd.root);
        suite.expect(
            prodigyDownloadRemoteFileFromSSHSession(
                session, fd, remoteOversizePath, rejectedOversizePath, uint64_t(oversizedContents.size() - 1), nullptr, &failure, 5'000) == false,
            "sftp_download_rejects_oversize_remote_file");
        suite.expect(stringContains(failure, "exceeds maximum byte count") && ::access(rejectedOversizePath.c_str(), F_OK) != 0,
                     "sftp_download_oversize_leaves_no_partial_local_file");
        suite.expect(prodigyRunBlockingSSHCommand(session, fd,
                         "printf 'owned cleanup failure' >&2; exit 7"_ctv,
                         nullptr, &failure, 5'000) == false,
                     "blocking_ssh_command_reports_cleanup_failure");
        suite.expect(stringContains(failure, "stderr: owned cleanup failure"),
                     "blocking_ssh_command_preserves_cleanup_stderr");
        suite.expect(prodigyRunBlockingSSHCommand(session, fd, "true"_ctv,
                         nullptr, &failure, 5'000),
                     "blocking_ssh_command_succeeds_after_failure");
        suite.expect(failure.size() == 0, "blocking_ssh_command_success_clears_failure");
        String mixedStreamOutput = {};
        suite.expect(prodigyRunBlockingSSHCommand(session, fd,
                         "head -c 10036 /dev/zero | tr '\\0' x; printf 'mixed-stream-sentinel' >&2"_ctv,
                         &mixedStreamOutput, &failure, 5'000),
                     "blocking_ssh_command_drains_buffered_stdout_after_stderr");
        suite.expect(mixedStreamOutput.size() == 10036,
                     "blocking_ssh_command_preserves_large_mixed_stream_stdout");
        suite.expect(failure.size() == 0,
                     "blocking_ssh_command_large_mixed_stream_clears_failure");
      }
      prodigyCloseBlockingSSHSession(session, fd);
    }

    {
      LIBSSH2_SESSION *session = nullptr;
      int fd = -1;
      suite.expect(
          prodigyConnectBlockingSSHSession(
              "127.0.0.1"_ctv,
              sshd.port,
              bootstrapPublicKey,
              fixtureSSHUser(),
              prodigyTestClientSSHPrivateKeyPath(),
              session,
              fd,
              &failure) == false,
          "blocking_ssh_session_rejects_host_key_mismatch");
      suite.expect(failure.equals(expectedHostMismatchFailure), "blocking_ssh_session_rejects_host_key_mismatch_reason");
      prodigyCloseBlockingSSHSession(session, fd);
    }

    {
      MothershipProdigyClusterMachine machine = {};
      machine.ssh.address.assign("127.0.0.1"_ctv);
      machine.ssh.port = sshd.port;
      machine.ssh.user.assign(fixtureSSHUser());
      machine.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
      machine.ssh.hostPublicKeyOpenSSH = sshd.hostPublicKeyOpenSSH;

      LIBSSH2_SESSION *session = nullptr;
      int fd = -1;
      suite.expect(
          mothershipConnectSSHSession(
              machine,
              session,
              fd,
              &failure),
          "mothership_ssh_session_accepts_pinned_host_key");
      suite.expect(failure.size() == 0, "mothership_ssh_session_accepts_pinned_host_key_clears_failure");
      String output = {};
      suite.expect(mothershipRunSSHCommandCaptureOutput(session, fd, "echo warning >&2; echo answer"_ctv, output, &failure) && output.equals("answer\n"_ctv),
                   "mothership_ssh_command_returns_only_the_standard_output");
      suite.expect(mothershipRunSSHCommandCaptureOutput(session, fd, "echo answer; [ $$ -gt 1 ] && kill -KILL $$"_ctv, output, &failure) == false,
                   "mothership_ssh_command_killed_by_a_signal_fails");
      const auto stalledStarted = std::chrono::steady_clock::now();
      suite.expect(mothershipRunSSHCommandCaptureOutput(session, fd, "trap '' HUP; sleep 3"_ctv, output, &failure, 300) == false,
                   "mothership_ssh_command_ends_at_its_timeout");
      suite.expect(std::chrono::steady_clock::now() - stalledStarted < std::chrono::milliseconds(1500),
                   "mothership_ssh_command_teardown_does_not_wait_for_the_command");
      mothershipCloseSSHSession(session, fd);

      machine.ssh.hostPublicKeyOpenSSH = bootstrapPublicKey;
      suite.expect(
          mothershipConnectSSHSession(
              machine,
              session,
              fd,
              &failure) == false,
          "mothership_ssh_session_rejects_host_key_mismatch");
      suite.expect(failure.equals(expectedHostMismatchFailure), "mothership_ssh_session_rejects_host_key_mismatch_reason");
      mothershipCloseSSHSession(session, fd);
    }
  }

  ClusterTopology topology = {};
  topology.version = 11;
  topology.machines.push_back(makeBrainMachine("brain-b"_ctv, "10.0.0.30"_ctv));
  topology.machines.push_back(makeBrainMachine("brain-a"_ctv, "10.0.0.29"_ctv));
  topology.machines.push_back(makeBrainMachine("brain-dup"_ctv, "10.0.0.30"_ctv));

  ClusterMachine worker = {};
  worker.source = ClusterMachineSource::adopted;
  worker.backing = ClusterMachineBacking::cloud;
  worker.kind = MachineConfig::MachineKind::vm;
  worker.lifetime = MachineLifetime::ondemand;
  worker.isBrain = false;
  worker.cloud.schema.assign("worker-vm"_ctv);
  worker.cloud.providerMachineType.assign("worker-vm"_ctv);
  worker.cloud.cloudID.assign("987654321000333"_ctv);
  prodigyAppendUniqueClusterMachineAddress(worker.addresses.privateAddresses, "10.0.0.40"_ctv);
  topology.machines.push_back(worker);

  AddMachines request = {};
  request.bootstrapSshPrivateKeyPath = prodigyTestBootstrapSeedSSHPrivateKeyPath();
  suite.expect(
      prodigyReadSSHKeyPackageFromPrivateKeyPath(
          request.bootstrapSshPrivateKeyPath,
          request.bootstrapSshKeyPackage,
          &failure),
      "load_bootstrap_ssh_key_package");
  suite.expect(failure.size() == 0, "load_bootstrap_ssh_key_package_clears_failure");
  request.bootstrapSshHostKeyPackage = bootstrapHostKeyPackage;
  request.remoteProdigyPath.assign("/opt/prodigy-root"_ctv);
  request.controlSocketPath.assign("/run/prodigy/control.sock"_ctv);
  request.clusterUUID = 0x44014401;
  request.architecture = prodigyCurrentBuildMachineArchitecture();

  ClusterMachine target = {};
  target.source = ClusterMachineSource::created;
  target.backing = ClusterMachineBacking::cloud;
  target.kind = MachineConfig::MachineKind::vm;
  target.lifetime = MachineLifetime::ondemand;
  target.isBrain = true;
  target.cloud.schema.assign("brain-vm"_ctv);
  target.cloud.providerMachineType.assign("brain-vm"_ctv);
  target.cloud.cloudID.assign("987654321000444"_ctv);
  prodigyAppendUniqueClusterMachineAddress(target.addresses.privateAddresses, "10.0.0.31"_ctv);
  target.ssh.user.assign("root"_ctv);
  target.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  target.ssh.hostPublicKeyOpenSSH = bootstrapHostKeyPackage.publicKeyOpenSSH;

  ProdigyRuntimeEnvironmentConfig runtimeEnvironment = {};
  runtimeEnvironment.kind = ProdigyEnvironmentKind::aws;
  runtimeEnvironment.providerScope.assign("us-east-1"_ctv);
  runtimeEnvironment.providerCredentialMaterial.assign("aws-secret"_ctv);
  runtimeEnvironment.aws.bootstrapCredentialRefreshCommand.assign("aws configure export-credentials --format process"_ctv);
  runtimeEnvironment.aws.bootstrapCredentialRefreshFailureHint.assign("run `aws sso login`"_ctv);
  runtimeEnvironment.aws.instanceProfileName.assign("prodigy-controller-profile"_ctv);
  ProdigyRuntimeEnvironmentConfig expectedRuntimeEnvironment = runtimeEnvironment;
  String resolvedRegion = {};
  suite.expect(prodigyResolveProviderScopeRegion(runtimeEnvironment.providerScope, resolvedRegion), "runtime_environment_region_resolves_without_scope_prefix");
  suite.expect(resolvedRegion.equals("us-east-1"_ctv), "runtime_environment_region_preserves_plain_region");
  suite.expect(prodigyResolveProviderScopeRegion("aws/us-east-1"_ctv, resolvedRegion), "runtime_environment_region_resolves_with_scope_prefix");
  suite.expect(resolvedRegion.equals("us-east-1"_ctv), "runtime_environment_region_extracts_suffix");
  expectedRuntimeEnvironment.providerCredentialMaterial.reset();
  expectedRuntimeEnvironment.aws.bootstrapCredentialRefreshCommand.reset();
  expectedRuntimeEnvironment.aws.bootstrapCredentialRefreshFailureHint.reset();
  prodigyApplyInternalRuntimeEnvironmentDefaults(expectedRuntimeEnvironment);

  // The Linux build puts Prodigy's bundle beside this program. A Mac builds
  // none, and a plan only measures and copies it.
  std::optional<ScopedBundleHome> bundleHome = {};
  if (!runsLinuxCommands) bundleHome.emplace();

  ProdigyRemoteBootstrapPlan plan = {};
  const bool planBuilt = prodigyBuildRemoteBootstrapPlan(target, request, topology, runtimeEnvironment, plan, &failure);
  suite.expect(planBuilt, "build_remote_bootstrap_plan");
  suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_clears_failure");
  if (planBuilt == false)
  {
    // Every case from here on reads the plan.
    std::fprintf(stderr, "DETAIL: build_remote_bootstrap_plan='%s'\n", failure.c_str());
    return EXIT_FAILURE;
  }
  suite.expect(plan.recoveryFreshGuestCommand.empty(), "ordinary_bootstrap_has_no_recovery_guard");
  ProdigyRemoteBootstrapPlan recoveryPlan = plan;
  prodigyRequireFreshRemoteBootstrapGuest(recoveryPlan);
  suite.expect(strstr(recoveryPlan.recoveryFreshGuestCommand.c_str(), "systemctl show prodigy.service") != nullptr, "recovery_checks_service");
  suite.expect(strstr(recoveryPlan.recoveryFreshGuestCommand.c_str(), "/var/lib/prodigy") != nullptr, "recovery_checks_persistent_state");
  suite.expect(strstr(recoveryPlan.recoveryFreshGuestCommand.c_str(), recoveryPlan.installPaths.installRoot.c_str()) != nullptr, "recovery_checks_install_root");
  suite.expect(strstr(recoveryPlan.recoveryFreshGuestCommand.c_str(), "pgrep -x prodigy") != nullptr, "recovery_checks_running_process");
  {
    std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-fresh-guard-XXXXXX");
    char *scratch = scratchTemplate.data();
    char *root = ::mkdtemp(scratch);
    suite.expect(root != nullptr, "recovery_guard_scratch_created");
    if (root)
    {
      std::string base(root);
      auto stub = [&](const char *name, const char *body) {
        std::string path = base + "/" + name;
        FILE *file = ::fopen(path.c_str(), "w");
        if (!file) return false;
        bool ok = ::fputs(body, file) >= 0 && ::fclose(file) == 0;
        return ok && ::chmod(path.c_str(), 0700) == 0;
      };
      bool stubs = stub("systemctl", "#!/bin/sh\nprintf '%s\\n' \"$TEST_LOAD_STATE\"\n") &&
                   stub("pgrep", "#!/bin/sh\nexit \"$TEST_PGREP_STATUS\"\n");
      suite.expect(stubs, "recovery_guard_stubs_created");
      ProdigyRemoteBootstrapPlan isolated = {};
      std::string install = base + "/install";
      isolated.installPaths.installRoot.assign(install.c_str());
      isolated.installPaths.installRootTemp.assign((install + ".new").c_str());
      isolated.installPaths.installRootPrevious.assign((install + ".prev").c_str());
      isolated.remoteUnitPath.assign((base + "/service").c_str());
      isolated.remoteStagePayloadPath.assign((base + "/payload").c_str());
      prodigyRequireFreshRemoteBootstrapGuest(isolated);
      // Redirect only the fixed state paths into this test's temporary tree.
      std::string guard(isolated.recoveryFreshGuestCommand.c_str());
      for (const char *path : {"/var/lib/prodigy", "/containers", "/etc/systemd/system/prodigy.service.d"})
      {
        std::string quoted = std::string("'") + path + "'";
        size_t position = 0;
        while ((position = guard.find(quoted, position)) != std::string::npos)
        {
          std::string replacement = std::string("'") + base + path + "'";
          guard.replace(position, quoted.size(), replacement);
          position += replacement.size();
        }
      }
      isolated.recoveryFreshGuestCommand.assign(guard.c_str());
      auto runGuard = [&](const char *load, const char *processStatus) {
        pid_t child = ::fork();
        if (child == 0)
        {
          ::setenv("PATH", root, 1);
          ::setenv("TEST_LOAD_STATE", load, 1);
          ::setenv("TEST_PGREP_STATUS", processStatus, 1);
          ::execl("/bin/sh", "sh", "-c", isolated.recoveryFreshGuestCommand.c_str(), nullptr);
          _exit(127);
        }
        int status = 0;
        return child > 0 && ::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
      };
      if (stubs)
      {
        suite.expect(runGuard("not-found", "1"), "recovery_guard_accepts_fresh_guest");
        suite.expect(::mkdir(install.c_str(), 0700) == 0, "recovery_guard_make_existing_root");
        suite.expect(!runGuard("not-found", "1"), "recovery_guard_rejects_existing_root");
        ::rmdir(install.c_str());
        suite.expect(::symlink("missing-target", install.c_str()) == 0, "recovery_guard_make_dangling_link");
        suite.expect(!runGuard("not-found", "1"), "recovery_guard_rejects_dangling_link");
        ::unlink(install.c_str());
        std::string containers = base + "/containers";
        suite.expect(::mkdir(containers.c_str(), 0700) == 0, "recovery_guard_make_containers_root");
        suite.expect(!runGuard("not-found", "1"), "recovery_guard_rejects_an_unreadable_containers_root");
        suite.expect(stub("ls", "#!/bin/sh\nexec /bin/ls \"$@\"\n") && runGuard("not-found", "1"), "recovery_guard_accepts_an_empty_containers_root");
        suite.expect(::mkdir((containers + "/store").c_str(), 0700) == 0 && !runGuard("not-found", "1"), "recovery_guard_rejects_a_used_containers_root");
        ::rmdir((containers + "/store").c_str());
        ::rmdir(containers.c_str());
        suite.expect(::symlink("/", containers.c_str()) == 0 && !runGuard("not-found", "1"), "recovery_guard_rejects_a_linked_containers_root");
        ::unlink(containers.c_str());
        suite.expect(!runGuard("loaded", "1"), "recovery_guard_rejects_service");
        suite.expect(!runGuard("not-found", "0"), "recovery_guard_rejects_process");
        suite.expect(!runGuard("not-found", "2"), "recovery_guard_rejects_ambiguous_process_check");
      }

      // What an earlier bootstrap leaves before its install changes anything
      // is its staging directory; everything else is Prodigy's.
      stubs = stubs && stub("ls", "#!/bin/sh\nexec /bin/ls \"$@\"\n") &&
              stub("flock", "#!/bin/sh\nexit \"$TEST_FLOCK_STATUS\"\n") && stub("true", "#!/bin/sh\nexit 0\n");
      suite.expect(stubs, "recovery_guard_staging_stubs_created");
      suite.expect(String(prodigyRemoteBootstrapStageDirectory).equals("/var/lib/prodigy/remote-bootstrap"_ctv), "recovery_guard_knows_the_staging_directory");
      String verdict = {};
      auto fresh = [&](const char *load, const char *processStatus, const char *lockStatus) {
        verdict.clear();
        int out[2] = {-1, -1};
        if (::pipe(out) != 0) return false;
        pid_t child = ::fork();
        if (child == 0)
        {
          ::dup2(out[1], STDOUT_FILENO);
          ::close(out[0]);
          ::close(out[1]);
          ::setenv("PATH", root, 1);
          ::setenv("TEST_LOAD_STATE", load, 1);
          ::setenv("TEST_PGREP_STATUS", processStatus, 1);
          ::setenv("TEST_FLOCK_STATUS", lockStatus, 1);
          ::execl("/bin/sh", "sh", "-c", isolated.recoveryFreshGuestCommand.c_str(), nullptr);
          _exit(127);
        }
        ::close(out[1]);
        String output = {};
        char buffer[512];
        for (ssize_t n = 0; (n = ::read(out[0], buffer, sizeof(buffer))) > 0;) output.append(reinterpret_cast<const uint8_t *>(buffer), uint64_t(n));
        ::close(out[0]);
        int status = 0;
        const bool ran = child > 0 && ::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        return prodigyRemoteBootstrapGuestIsFresh(ran, output, String(ran ? "" : "remote command failed"), &verdict);
      };
      auto says = [&](const char *text) { return strstr(verdict.c_str(), text) != nullptr; };
      if (stubs)
      {
        const std::string state = base + "/var/lib/prodigy";
        const std::string stage = state + "/remote-bootstrap";
        auto touch = [&](const std::string& path) {
          FILE *file = ::fopen(path.c_str(), "w");
          return file != nullptr && ::fclose(file) == 0;
        };
        suite.expect(fresh("not-found", "1", "1") && verdict.empty(), "recovery_guard_verdict_accepts_fresh_guest");
        std::filesystem::create_directories(state);
        suite.expect(fresh("not-found", "1", "1"), "recovery_guard_accepts_empty_state_directory");
        std::filesystem::create_directories(stage);
        suite.expect(fresh("not-found", "1", "1"), "recovery_guard_accepts_empty_staging_directory");
        suite.expect(touch(stage + "/install.lock") && touch(stage + "/payload.0123.tar") && fresh("not-found", "1", "0"),
                     "recovery_guard_accepts_an_interrupted_upload");
        suite.expect(!fresh("not-found", "1", "75") && says("already on this server") && says("install that is still running"),
                     "recovery_guard_rejects_and_names_a_running_install");
        suite.expect(!fresh("not-found", "1", "66") && says("could not establish") && says("install.lock"),
                     "recovery_guard_rejects_an_unreadable_install_lock");
        suite.expect(touch(stage + "/unexpected") && !fresh("not-found", "1", "0") && says("remote-bootstrap/unexpected"),
                     "recovery_guard_rejects_foreign_staging_entry");
        std::filesystem::remove(stage + "/unexpected");
        for (const char *entry : {"/boot.json", "/transport.tls.json", "/.hidden", "/tidesdb"})
        {
          suite.expect(touch(state + entry) && !fresh("not-found", "1", "0") && says("found:") && says(entry),
                       "recovery_guard_rejects_and_names_persistent_state");
          std::filesystem::remove(state + entry);
        }
        suite.expect(fresh("not-found", "1", "0"), "recovery_guard_accepts_the_staging_directory_again");
        std::filesystem::remove_all(state);
        suite.expect(::symlink("missing-target", state.c_str()) == 0 && !fresh("not-found", "1", "0") && says("/var/lib/prodigy"),
                     "recovery_guard_rejects_linked_state_directory");
        std::filesystem::remove(state);
        suite.expect(touch(state) && !fresh("not-found", "1", "0") && says("could not establish"), "recovery_guard_rejects_state_that_is_not_a_directory");
        std::filesystem::remove(state);
        suite.expect(::mkdir(install.c_str(), 0700) == 0 && !fresh("loaded", "0", "0") && says("prodigy.service (loaded)") &&
                         says("a running prodigy process") && says("/install"),
                     "recovery_guard_names_everything_it_found");
        ::rmdir(install.c_str());
        suite.expect(!fresh("", "1", "0") && says("could not establish") && says("prodigy.service"), "recovery_guard_rejects_unknown_service_state");
        suite.expect(!fresh("not-found", "2", "0") && says("could not establish") && says("running processes"), "recovery_guard_rejects_unknown_process_state");
      }
      // A check that did not reach its last line proves nothing.
      suite.expect(!prodigyRemoteBootstrapGuestIsFresh(true, ""_ctv, ""_ctv, &verdict) && says("the check did not finish"), "recovery_guard_verdict_needs_its_last_line");
      suite.expect(!prodigyRemoteBootstrapGuestIsFresh(false, "prodigy-guest=fresh\n"_ctv, "timed out"_ctv, &verdict) && says("timed out"),
                   "recovery_guard_verdict_needs_a_finished_command");
      suite.expect(!prodigyRemoteBootstrapGuestIsFresh(true, "prodigy-guest-found=/x\nprodigy-guest=fresh\n"_ctv, ""_ctv, &verdict) && says("/x"),
                   "recovery_guard_verdict_never_overrides_a_finding");
      suite.expect(!prodigyRemoteBootstrapGuestIsFresh(true, "prodigy-guest=fresh\nmore\n"_ctv, ""_ctv), "recovery_guard_verdict_must_be_last");
      std::filesystem::remove_all(base);
    }
  }
  ProdigyRemoteBootstrapPlan multiBrainPlan = plan;
  suite.expect(plan.acme == request.acme, "plan_acme_config_copied");
  suite.expect(plan.ssh.address.equals("10.0.0.31"_ctv), "plan_uses_private_address_when_ssh_address_missing");
  suite.expect(plan.ssh.port == 22, "plan_defaults_ssh_port");
  suite.expect(plan.ssh.hostPublicKeyOpenSSH.equals(request.bootstrapSshHostKeyPackage.publicKeyOpenSSH), "plan_carries_ssh_host_public_key");
  String localExecutablePath = {};
  suite.expect(prodigyResolveCurrentExecutablePath(localExecutablePath), "resolve_current_executable_path");

  {
    String installRoot = {};
    suite.expect(prodigyExecutableInstallRootPathIsValid("/opt/prodigy-root/prodigy"_ctv, installRoot, &failure), "current_install_root_path_accepts_absolute_prodigy");
    expectStringEqual(suite, installRoot, "/opt/prodigy-root"_ctv, "current_install_root_path_preserves_parent");
    suite.expect(prodigyExecutableInstallRootPathIsValid("/opt/prodigy-root/prodigy (deleted)"_ctv, installRoot, &failure) == false, "current_install_root_path_rejects_deleted_executable");
    suite.expect(prodigyExecutableInstallRootPathIsValid("/opt/../prodigy/prodigy"_ctv, installRoot, &failure) == false, "current_install_root_path_rejects_parent_component");
    suite.expect(prodigyExecutableInstallRootPathIsValid("/prodigy"_ctv, installRoot, &failure) == false, "current_install_root_path_rejects_root_binary");
    suite.expect(prodigyExecutableInstallRootPathIsValid("/opt/prodigy-root/not-prodigy"_ctv, installRoot, &failure) == false, "current_install_root_path_rejects_unexpected_basename");

    std::string installRootScratchTemplate = prodigyTestScratchTemplate("prodigy-current-install-root-XXXXXX");
    char *installRootScratch = installRootScratchTemplate.data();
    char *installRootRaw = ::mkdtemp(installRootScratch);
    suite.expect(installRootRaw != nullptr, "current_install_root_mkdtemp_created");
    if (installRootRaw != nullptr)
    {
      String root = {};
      root.assign(installRootRaw);
      String binaryPath = {};
      binaryPath.snprintf<"{}/prodigy"_ctv>(root);
      int binaryFD = ::open(binaryPath.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0700);
      suite.expect(binaryFD >= 0, "current_install_root_regular_binary_created");
      if (binaryFD >= 0) (void)::close(binaryFD);
      suite.expect(prodigyResolveInstallRootForExecutable(binaryPath, installRoot, &failure) == false, "current_install_root_rejects_missing_bundle");
      String bundlePath = {};
      bundlePath.snprintf<"{}/prodigy.bundle.tar.zst"_ctv>(root);
      int bundleFD = ::open(bundlePath.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
      suite.expect(bundleFD >= 0, "current_install_root_bundle_created");
      if (bundleFD >= 0) (void)::close(bundleFD);
      String bundleSHA256Path = {};
      bundleSHA256Path.snprintf<"{}.sha256"_ctv>(bundlePath);
      int bundleSHA256FD = ::open(bundleSHA256Path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
      suite.expect(bundleSHA256FD >= 0, "current_install_root_bundle_sidecar_created");
      if (bundleSHA256FD >= 0) (void)::close(bundleSHA256FD);
      suite.expect(prodigyResolveInstallRootForExecutable(binaryPath, installRoot, &failure), "current_install_root_resolves_regular_binary");
      expectStringEqual(suite, installRoot, root, "current_install_root_resolves_regular_binary_parent");

      String symlinkRoot = {};
      symlinkRoot.snprintf<"{}-symlink"_ctv>(root);
      suite.expect(::symlink(root.c_str(), symlinkRoot.c_str()) == 0, "current_install_root_symlink_created");
      String symlinkBinaryPath = {};
      symlinkBinaryPath.snprintf<"{}/prodigy"_ctv>(symlinkRoot);
      suite.expect(prodigyResolveInstallRootForExecutable(symlinkBinaryPath, installRoot, &failure) == false, "current_install_root_rejects_symlink_root");
      std::filesystem::remove_all(std::filesystem::path(installRootRaw));
      (void)::unlink(symlinkRoot.c_str());
    }
  }

  String expectedLocalBundlePath = {};
  suite.expect(prodigyResolvePreferredBootstrapBundleArtifact(localExecutablePath, request.architecture, request.remoteProdigyPath, expectedLocalBundlePath, &failure), "resolve_expected_local_bundle_path");
  suite.expect(failure.size() == 0, "resolve_expected_local_bundle_path_clears_failure");
  expectStringEqual(suite, plan.localBundlePath, expectedLocalBundlePath, "plan_local_bundle_path");
  suite.expect(plan.bootstrapSshKeyPackage == request.bootstrapSshKeyPackage, "plan_bootstrap_ssh_key_package");
  expectStringEqual(suite, plan.remoteBootstrapSSHPrivateKeyPath, prodigyTestBootstrapSeedSSHPrivateKeyPath(), "plan_remote_bootstrap_ssh_private_key_path");
  expectStringEqual(suite, plan.remoteBootstrapSSHPublicKeyPath, prodigyTestBootstrapSeedSSHPublicKeyPath(), "plan_remote_bootstrap_ssh_public_key_path");
  String expectedBootstrapSSHDirectory = {};
  prodigyDirname(plan.remoteBootstrapSSHPrivateKeyPath, expectedBootstrapSSHDirectory);
  expectStringEqual(suite, plan.bootstrapSSHDirectory, expectedBootstrapSSHDirectory, "plan_bootstrap_ssh_directory");
  expectStringEqual(suite, plan.installPaths.binaryPath, "/opt/prodigy-root/prodigy"_ctv, "plan_remote_binary_path");
  expectStringEqual(suite, plan.installPaths.libraryDirectory, "/opt/prodigy-root/lib"_ctv, "plan_remote_library_directory");
  expectStringEqual(suite, plan.installPaths.bundlePath, "/opt/prodigy-root/prodigy.bundle.tar.zst"_ctv, "plan_remote_bundle_path");
  expectStringEqual(suite, plan.installPaths.bundleSHA256Path, "/opt/prodigy-root/prodigy.bundle.tar.zst.sha256"_ctv, "plan_remote_bundle_sha256_path");
  expectStringEqual(suite, plan.installPaths.bundleTempPath, "/opt/prodigy.bundle.tar.zst.tmp"_ctv, "plan_remote_bundle_temp_path");
  expectStringEqual(suite, plan.installPaths.bundleSHA256TempPath, "/root/prodigy.bundle.new.tar.zst.sha256"_ctv, "plan_remote_bundle_sha256_temp_path");
  // The payload holds the cluster SSH private key and boot/TLS state: it is
  // staged in a root-owned 0700 directory, under a name of its own per plan.
  {
    std::string staged(reinterpret_cast<const char *>(plan.remoteStagePayloadPath.data()), plan.remoteStagePayloadPath.size());
    suite.expect(staged.rfind("/var/lib/prodigy/remote-bootstrap/payload.", 0) == 0 && staged.size() == 42 + 32 + 4 &&
                     staged.compare(staged.size() - 4, 4, ".tar") == 0,
                 "plan_remote_stage_payload_path_is_private_and_unique");
    suite.expect(stringContains(plan.stageCommand, "install -d -m 0700 -o 0 -g 0 /var/lib/prodigy /var/lib/prodigy/remote-bootstrap") &&
                     shellSyntaxValid(plan.stageCommand),
                 "plan_stage_command_creates_root_owned_private_directory");
  }
  expectStringEqual(suite, plan.remoteUnitPath, "/etc/systemd/system/prodigy.service"_ctv, "plan_remote_unit_path");
  expectStringEqual(suite, plan.remoteUnitTempPath, "/opt/prodigy.service.tmp"_ctv, "plan_remote_unit_temp_path");
  suite.expect(plan.controlSocketDirectory == "/run/prodigy"_ctv, "plan_control_socket_directory");
  suite.expect(plan.connectRetryBudgetMs == uint64_t(Time::minsToMs(10)), "plan_created_machine_retry_budget");

  ProdigyPreparedRemoteBootstrapPlan prepared = {};
  const auto prepareBegan = std::chrono::steady_clock::now();
  const bool payloadPrepared = prodigyPrepareRemoteBootstrapPlan(target, plan, prepared, &failure);
  suite.expect(payloadPrepared, "prepare_remote_bootstrap_payload");
  // B5/B6: this is the time a Brain's Ring spent per machine before the
  // preparation moved to the artifact worker.
  std::fprintf(stderr, "REMOTE_PREPARE bundleBytes=%llu payloadBytes=%llu callMs=%.1f\n",
               (unsigned long long)prepared.bundleBytes, (unsigned long long)prepared.stagePayloadBytes,
               std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - prepareBegan).count());
  suite.expect(failure.size() == 0, "prepare_remote_bootstrap_payload_clears_failure");
  if (payloadPrepared == false)
  {
    std::fprintf(stderr, "DETAIL: prepare_remote_bootstrap_payload='%s'\n", failure.c_str());
    return EXIT_FAILURE;
  }
  suite.expect(prodigyFileReadable(prepared.localStagePayloadPath), "prepared_stage_payload_exists");
  suite.expect(prepared.stagePayloadBytes > prepared.bundleBytes, "prepared_stage_payload_has_wrapper_bytes");

  std::string payloadExtractScratchTemplate = prodigyTestScratchTemplate("prodigy-remote-bootstrap-unit-extract-XXXXXX");
  char *payloadExtractScratch = payloadExtractScratchTemplate.data();
  char *payloadExtractRootRaw = ::mkdtemp(payloadExtractScratch);
  suite.expect(payloadExtractRootRaw != nullptr, "prepared_stage_payload_extract_root_created");
  if (payloadExtractRootRaw != nullptr)
  {
    String payloadExtractRoot = {};
    payloadExtractRoot.assign(payloadExtractRootRaw);
    String extractPayloadCommand = {};
    extractPayloadCommand.assign("tar -xf "_ctv);
    prodigyAppendShellSingleQuoted(extractPayloadCommand, prepared.localStagePayloadPath);
    extractPayloadCommand.append(" -C "_ctv);
    prodigyAppendShellSingleQuoted(extractPayloadCommand, payloadExtractRoot);
    suite.expect(prodigyRunLocalShellCommand(extractPayloadCommand, &failure), "prepared_stage_payload_extracts");
    suite.expect(failure.size() == 0, "prepared_stage_payload_extracts_clears_failure");
    // The tar of macOS would merge such files again, and not list them.
    String straysCommand = {};
    straysCommand.assign("! LC_ALL=C grep -qaF './._var' "_ctv);
    prodigyAppendShellSingleQuoted(straysCommand, prepared.localStagePayloadPath);
    suite.expect(prodigyRunLocalShellCommand(straysCommand), "prepared_stage_payload_has_no_macos_metadata_files");

    String extractedPath = {};
    String extractedContent = {};
    appendRootedPath(payloadExtractRoot, plan.remoteBootJSONPath, extractedPath);
    suite.expect(readFile(extractedPath, extractedContent), "prepared_stage_payload_boot_json_readable");
    suite.expect(extractedContent.equals(plan.bootJSON), "prepared_stage_payload_boot_json_matches");

    appendRootedPath(payloadExtractRoot, plan.remoteTransportTLSJSONPath, extractedPath);
    suite.expect(readFile(extractedPath, extractedContent), "prepared_stage_payload_transport_tls_json_readable");
    suite.expect(extractedContent.equals(plan.transportTLSJSON), "prepared_stage_payload_transport_tls_json_matches");

    appendRootedPath(payloadExtractRoot, plan.remoteUnitTempPath, extractedPath);
    suite.expect(readFile(extractedPath, extractedContent), "prepared_stage_payload_unit_readable");
    suite.expect(extractedContent.equals(plan.systemdUnit), "prepared_stage_payload_unit_matches");

    appendRootedPath(payloadExtractRoot, plan.installPaths.bundleSHA256TempPath, extractedPath);
    suite.expect(readFile(extractedPath, extractedContent), "prepared_stage_payload_bundle_sha256_readable");
    suite.expect(extractedContent.equals(prepared.bundleSHA256Content), "prepared_stage_payload_bundle_sha256_matches");

    appendRootedPath(payloadExtractRoot, plan.installPaths.bundleTempPath, extractedPath);
    suite.expect(prodigyFileReadable(extractedPath), "prepared_stage_payload_bundle_present");
    suite.expect(prodigyMeasureLocalFileSize(extractedPath) == prepared.bundleBytes, "prepared_stage_payload_bundle_size_matches");

    // The key pair arrives beside its final paths, which a machine that
    // refuses the install keeps.
    String deliveredPath = {};
    appendRootedPath(payloadExtractRoot, plan.remoteBootstrapSSHPrivateKeyPath, extractedPath);
    suite.expect(!std::filesystem::exists(extractedPath.c_str()), "prepared_stage_payload_leaves_the_final_private_key_path_alone");
    prodigyRemoteBootstrapStagedSSHKeyPath(plan.remoteBootstrapSSHPrivateKeyPath, deliveredPath);
    appendRootedPath(payloadExtractRoot, deliveredPath, extractedPath);
    suite.expect(prodigyFileReadable(extractedPath), "prepared_stage_payload_bootstrap_private_key_present");
    suite.expect(prodigyMeasureLocalFileSize(extractedPath) == plan.bootstrapSshKeyPackage.privateKeyOpenSSH.size(), "prepared_stage_payload_bootstrap_private_key_size_matches");

    prodigyRemoteBootstrapStagedSSHKeyPath(plan.remoteBootstrapSSHPublicKeyPath, deliveredPath);
    appendRootedPath(payloadExtractRoot, deliveredPath, extractedPath);
    suite.expect(prodigyFileReadable(extractedPath), "prepared_stage_payload_bootstrap_public_key_present");
    suite.expect(prodigyMeasureLocalFileSize(extractedPath) == plan.bootstrapSshKeyPackage.publicKeyOpenSSH.size(), "prepared_stage_payload_bootstrap_public_key_size_matches");

    std::error_code cleanupError = {};
    std::filesystem::remove_all(std::filesystem::path(payloadExtractRoot.c_str()), cleanupError);
  }
  prodigyCleanupPreparedRemoteBootstrapPayload(prepared);
  suite.expect(prepared.localStagePayloadPath.size() == 0, "prepared_stage_payload_cleanup_clears_path");

  std::string fallbackScratchTemplate = prodigyTestScratchTemplate("prodigy-remote-bootstrap-unit-XXXXXX");
  char *fallbackScratch = fallbackScratchTemplate.data();
  char *fallbackRootRaw = ::mkdtemp(fallbackScratch);
  suite.expect(fallbackRootRaw != nullptr, "fallback_bundle_mkdtemp_created");
  if (fallbackRootRaw != nullptr)
  {
    String fallbackRoot = {};
    fallbackRoot.assign(fallbackRootRaw);

    String fallbackXdgHome = {};
    fallbackXdgHome.snprintf<"{}/xdg-empty"_ctv>(fallbackRoot);
    suite.expect(ensureDirectory(fallbackXdgHome), "fallback_bundle_xdg_home_created");

    AddMachines fallbackRequest = request;
    fallbackRequest.remoteProdigyPath.snprintf<"{}/installed-root"_ctv>(fallbackRoot);
    suite.expect(ensureDirectory(fallbackRequest.remoteProdigyPath), "fallback_bundle_install_root_created");

    String fallbackInstalledBundlePath = {};
    prodigyResolveInstalledBundlePathForRoot(fallbackRequest.remoteProdigyPath, fallbackInstalledBundlePath);

    String sourceBundlePath = {};
    suite.expect(prodigyResolvePreferredBootstrapBundleArtifact(localExecutablePath, request.architecture, request.remoteProdigyPath, sourceBundlePath, &failure), "fallback_bundle_source_resolves");
    if (failure.size() == 0)
    {
      String sourceBundlePathText = {};
      sourceBundlePathText.assign(sourceBundlePath);
      String fallbackInstalledBundlePathText = {};
      fallbackInstalledBundlePathText.assign(fallbackInstalledBundlePath);
      suite.expect(::symlink(sourceBundlePathText.c_str(), fallbackInstalledBundlePathText.c_str()) == 0, "fallback_bundle_symlink_created");
    }

    {
      ScopedEnvVar xdgOverride("XDG_DATA_HOME", fallbackXdgHome);
      String fakeExecutablePath = {};
      fakeExecutablePath.snprintf<"{}/fake-bin/mothership"_ctv>(fallbackRoot);
      String fakeExecutableDir = {};
      prodigyDirname(fakeExecutablePath, fakeExecutableDir);
      suite.expect(ensureDirectory(fakeExecutableDir), "fallback_bundle_fake_executable_dir_created");

      String fallbackResolvedBundlePath = {};
      suite.expect(
          prodigyResolvePreferredBootstrapBundleArtifact(fakeExecutablePath, fallbackRequest.architecture, fallbackRequest.remoteProdigyPath, fallbackResolvedBundlePath, &failure),
          "build_remote_bootstrap_plan_fallback_installed_bundle");
      suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_fallback_installed_bundle_clears_failure");
      expectStringEqual(suite, fallbackResolvedBundlePath, fallbackInstalledBundlePath, "plan_local_bundle_path_fallback_installed_root");

      String colocatedInstalledBundlePath = {};
      prodigyResolveInstalledBundlePathForRoot(fakeExecutableDir, colocatedInstalledBundlePath);
      String sourceBundlePathText = {};
      sourceBundlePathText.assign(sourceBundlePath);
      String colocatedInstalledBundlePathText = {};
      colocatedInstalledBundlePathText.assign(colocatedInstalledBundlePath);
      suite.expect(::symlink(sourceBundlePathText.c_str(), colocatedInstalledBundlePathText.c_str()) == 0, "colocated_generic_bundle_symlink_created");

      String colocatedResolvedBundlePath = {};
      suite.expect(
          prodigyResolvePreferredBootstrapBundleArtifact(fakeExecutablePath, fallbackRequest.architecture, fallbackRequest.remoteProdigyPath, colocatedResolvedBundlePath, &failure),
          "build_remote_bootstrap_plan_colocated_generic_bundle");
      suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_colocated_generic_bundle_clears_failure");
      expectStringEqual(suite, colocatedResolvedBundlePath, colocatedInstalledBundlePath, "plan_local_bundle_path_colocated_generic_bundle");

      AddMachines crossArchitectureRequest = fallbackRequest;
      switch (prodigyCurrentBuildMachineArchitecture())
      {
        case MachineCpuArchitecture::x86_64:
          {
            crossArchitectureRequest.architecture = MachineCpuArchitecture::aarch64;
            break;
          }
        default:
          {
            crossArchitectureRequest.architecture = MachineCpuArchitecture::x86_64;
            break;
          }
      }

      String crossArchitectureResolvedBundlePath = {};
      suite.expect(
          prodigyResolvePreferredBootstrapBundleArtifact(fakeExecutablePath, crossArchitectureRequest.architecture, crossArchitectureRequest.remoteProdigyPath, crossArchitectureResolvedBundlePath, &failure),
          "build_remote_bootstrap_plan_cross_architecture_fallback_bundle");
      suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_cross_architecture_fallback_bundle_clears_failure");
      expectStringEqual(suite, crossArchitectureResolvedBundlePath, fallbackInstalledBundlePath, "plan_local_bundle_path_cross_architecture_fallback_bundle");
    }
  }

  ProdigyPersistentBootState parsedBootState = {};
  suite.expect(parseProdigyPersistentBootStateJSON(plan.bootJSON, parsedBootState, &failure), "plan_boot_json_parses");
  suite.expect(parsedBootState.bootstrapConfig.nodeRole == ProdigyBootstrapNodeRole::brain, "plan_boot_json_node_role");
  suite.expect(parsedBootState.bootstrapConfig.controlSocketPath.equals(request.controlSocketPath), "plan_boot_json_control_socket");
  suite.expect(parsedBootState.bootstrapSshUser.equals(request.bootstrapSshUser), "plan_boot_json_bootstrap_ssh_user");
  suite.expect(parsedBootState.bootstrapSshKeyPackage == request.bootstrapSshKeyPackage, "plan_boot_json_bootstrap_ssh_key_package");
  suite.expect(parsedBootState.bootstrapSshHostKeyPackage == request.bootstrapSshHostKeyPackage, "plan_boot_json_bootstrap_ssh_host_key_package");
  suite.expect(parsedBootState.bootstrapSshPrivateKeyPath.equals(request.bootstrapSshPrivateKeyPath), "plan_boot_json_bootstrap_ssh_private_key_path");
  suite.expect(plan.transportTLSJSON.size() > 0, "plan_transport_tls_json_nonempty");
  expectStringEqual(suite, plan.remoteTransportTLSJSONPath, "/var/lib/prodigy/transport.tls.json"_ctv, "plan_remote_transport_tls_json_path");
  suite.expect(stringContains(plan.installCommand, "--transport-tls-json-path="), "plan_install_command_transport_tls_flag");
  suite.expect(stringContains(plan.installCommand, "/var/lib/prodigy/transport.tls.json"), "plan_install_command_transport_tls_path");
  suite.expect(stringContains(plan.installCommand, "/root/prodigy.bundle.new.tar.zst.sha256"), "plan_install_command_bundle_sha256_temp_path");
  suite.expect(stringContains(plan.installCommand, "/opt/prodigy-root.new/prodigy.bundle.tar.zst.sha256"), "plan_install_command_bundle_sha256_path");
  suite.expect(parsedBootState.bootstrapConfig.bootstrapPeers.size() == 2, "plan_boot_json_deduped_brain_peers");
  if (parsedBootState.bootstrapConfig.bootstrapPeers.size() != 2)
  {
    return EXIT_FAILURE;
  }
  suite.expect(parsedBootState.bootstrapConfig.bootstrapPeers[0].addresses.size() == 1, "plan_boot_json_sorted_peer_0_candidate_count");
  expectBootstrapPeerCandidate(suite, parsedBootState.bootstrapConfig.bootstrapPeers[0], 0, "10.0.0.29"_ctv, 0, "plan_boot_json_sorted_peer_0");
  suite.expect(parsedBootState.bootstrapConfig.bootstrapPeers[1].addresses.size() == 1, "plan_boot_json_sorted_peer_1_candidate_count");
  expectBootstrapPeerCandidate(suite, parsedBootState.bootstrapConfig.bootstrapPeers[1], 0, "10.0.0.30"_ctv, 0, "plan_boot_json_sorted_peer_1");
  suite.expect(parsedBootState.runtimeEnvironment == expectedRuntimeEnvironment, "plan_boot_json_runtime_environment");
  suite.expect(parsedBootState.runtimeEnvironment.providerCredentialMaterial.size() == 0, "plan_boot_json_runtime_environment_secret_stripped");
  suite.expect(parsedBootState.runtimeEnvironment.aws.bootstrapCredentialRefreshCommand.size() == 0, "plan_boot_json_runtime_environment_refresh_command_stripped");
  suite.expect(parsedBootState.runtimeEnvironment.aws.bootstrapCredentialRefreshFailureHint.size() == 0, "plan_boot_json_runtime_environment_refresh_hint_stripped");
  suite.expect(parsedBootState.runtimeEnvironment.aws.instanceProfileName.equals("prodigy-controller-profile"_ctv), "plan_boot_json_runtime_environment_instance_profile_preserved");
  suite.expect(parsedBootState.initialTopology.version == topology.version, "plan_boot_json_initial_topology_version");
  suite.expect(parsedBootState.initialTopology.machines.size() == topology.machines.size() + 1, "plan_boot_json_initial_topology_machine_count");
  suite.expect(findMachineByCloudID(parsedBootState.initialTopology, target.cloud.cloudID) != nullptr, "plan_boot_json_initial_topology_target_found");
  suite.expect(findMachineByCloudID(parsedBootState.initialTopology, "brain-a"_ctv) != nullptr, "plan_boot_json_initial_topology_existing_peer_found");

  ProdigyPersistentLocalBrainState parsedTransportState = {};
  suite.expect(parseProdigyPersistentLocalBrainStateJSON(plan.transportTLSJSON, parsedTransportState, &failure), "plan_transport_tls_json_parses");
  suite.expect(parsedTransportState.ownerClusterUUID == request.clusterUUID, "plan_transport_tls_json_owner_cluster_uuid");
  suite.expect(parsedTransportState.transportTLSConfigured(), "plan_transport_tls_json_configured");
  suite.expect(parsedTransportState.canMintTransportTLS(), "plan_transport_tls_json_brain_has_mint_authority");
  const ClusterMachine *parsedTransportMachine = findMachineByCloudID(parsedBootState.initialTopology, target.cloud.cloudID);
  suite.expect(parsedTransportMachine != nullptr, "plan_transport_tls_topology_machine_found");
  if (parsedTransportMachine != nullptr)
  {
    suite.expect(parsedTransportMachine->uuid == parsedTransportState.uuid, "plan_transport_tls_uuid_matches_topology");
  }
  X509 *transportCert = VaultPem::x509FromPem(parsedTransportState.transportTLS.localCertPem);
  uint128_t transportCertUUID = 0;
  suite.expect(Vault::extractTransportCertificateUUID(transportCert, transportCertUUID), "plan_transport_tls_leaf_uuid_extracts");
  suite.expect(transportCertUUID == parsedTransportState.uuid, "plan_transport_tls_leaf_uuid_matches");
  if (transportCert)
  {
    X509_free(transportCert);
  }

  ClusterTopology partialTopology = {};
  partialTopology.version = topology.version;
  partialTopology.machines.push_back(makeBrainMachine("brain-a"_ctv, "10.0.0.29"_ctv));

  suite.expect(
      prodigyBuildRemoteBootstrapPlan(target, request, partialTopology, runtimeEnvironment, plan, &failure),
      "build_remote_bootstrap_plan_partial_topology");
  suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_partial_topology_clears_failure");

  ProdigyPersistentLocalBrainState partialTransportState = {};
  suite.expect(parseProdigyPersistentLocalBrainStateJSON(plan.transportTLSJSON, partialTransportState, &failure), "plan_transport_tls_json_partial_parses");
  suite.expect(partialTransportState.transportTLSConfigured(), "plan_transport_tls_json_partial_configured");

  ClusterTopology fullerTopology = partialTopology;
  fullerTopology.machines.push_back(makeBrainMachine("brain-b"_ctv, "10.0.0.30"_ctv));
  suite.expect(
      prodigyBuildRemoteBootstrapPlan(target, request, fullerTopology, runtimeEnvironment, plan, &failure),
      "build_remote_bootstrap_plan_fuller_topology");
  suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_fuller_topology_clears_failure");

  ProdigyPersistentLocalBrainState fullerTransportState = {};
  suite.expect(parseProdigyPersistentLocalBrainStateJSON(plan.transportTLSJSON, fullerTransportState, &failure), "plan_transport_tls_json_fuller_parses");
  suite.expect(fullerTransportState.transportTLSConfigured(), "plan_transport_tls_json_fuller_configured");
  suite.expect(partialTransportState.transportTLS.clusterRootCertPem.equals(fullerTransportState.transportTLS.clusterRootCertPem), "plan_transport_tls_partial_and_fuller_share_root_cert");
  suite.expect(partialTransportState.transportTLS.clusterRootKeyPem.equals(fullerTransportState.transportTLS.clusterRootKeyPem), "plan_transport_tls_partial_and_fuller_share_root_key");
  suite.expect(partialTransportState.uuid == fullerTransportState.uuid, "plan_transport_tls_partial_and_fuller_preserve_machine_uuid");

  ClusterMachine singleSeed = target;
  singleSeed.ssh.address.assign("44.0.0.31"_ctv);
  prodigyAppendUniqueClusterMachineAddress(singleSeed.addresses.publicAddresses, "44.0.0.31"_ctv);
  ClusterTopology singleSeedTopology = {};
  singleSeedTopology.version = 12;
  singleSeedTopology.machines.push_back(singleSeed);

  suite.expect(
      prodigyBuildRemoteBootstrapPlan(singleSeed, request, singleSeedTopology, runtimeEnvironment, plan, &failure),
      "build_remote_bootstrap_plan_single_seed");
  suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_single_seed_clears_failure");
  ProdigyRemoteBootstrapPlan singleSeedPlan = plan;

  AddMachines acmeRequest = request;
  acmeRequest.acme.accountEmail = "ops@example.com"_ctv;
  acmeRequest.acme.certbotInstall = "bundle"_ctv;
  acmeRequest.acme.certbotPath = "/opt/prodigy/certbot/bin/certbot"_ctv;
  acmeRequest.acme.certbotVersion = "5.6.0"_ctv;
  acmeRequest.acme.termsAgreed = true;
  ProdigyRemoteBootstrapPlan acmePlan = {};
  suite.expect(
      prodigyBuildRemoteBootstrapPlan(singleSeed, acmeRequest, singleSeedTopology, runtimeEnvironment, acmePlan, &failure),
      "build_remote_bootstrap_plan_acme");
  suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_acme_clears_failure");

  // Only a bare metal server that Prodigy itself bought from Vultr gets its
  // second disk formatted, before anything uses /containers.
  for (const bool vultr : {true, false})
    for (const bool created : {true, false})
      for (const bool bareMetal : {true, false})
      {
        ClusterMachine server = singleSeed;
        server.source = created ? ClusterMachineSource::created : ClusterMachineSource::adopted;
        server.backing = ClusterMachineBacking::cloud;
        server.kind = bareMetal ? MachineConfig::MachineKind::bareMetal : MachineConfig::MachineKind::vm;
        server.cloud.schema.assign("vbm-6c-32gb"_ctv);
        server.cloud.cloudID.assign("bare-metal-1"_ctv);
        ClusterTopology serverTopology = singleSeedTopology;
        serverTopology.machines = {server};
        ProdigyRuntimeEnvironmentConfig serverEnvironment = runtimeEnvironment;
        serverEnvironment.kind = vultr ? ProdigyEnvironmentKind::vultr : ProdigyEnvironmentKind::aws;
        ProdigyRemoteBootstrapPlan serverPlan = {};
        const bool built = prodigyBuildRemoteBootstrapPlan(server, request, serverTopology, serverEnvironment, serverPlan, &failure);
        std::string install(reinterpret_cast<const char *>(serverPlan.installCommand.data()), serverPlan.installCommand.size());
        const size_t address = install.find("is not configured on this server"), disk = install.find("sfdisk --quiet"),
                     root = install.find("mkdir -p"), payload = install.find("tar --no-same-owner --same-permissions"), containers = install.find("--container-storage prepare");
        suite.expect(built && containers != std::string::npos && shellSyntaxValid(serverPlan.installCommand) &&
                         (vultr && created && bareMetal
                              ? disk != std::string::npos && address < root && root < disk && disk < payload && payload < containers
                              : disk == std::string::npos && address == std::string::npos),
                     vultr && created && bareMetal ? "plan_prepares_the_disks_of_a_bought_vultr_bare_metal_server_first"
                                                   : "plan_never_formats_a_disk_of_any_other_server");
      }

  ProdigyPersistentBootState singleSeedBootState = {};
  suite.expect(parseProdigyPersistentBootStateJSON(plan.bootJSON, singleSeedBootState, &failure), "plan_boot_json_single_seed_parses");
  suite.expect(singleSeedBootState.bootstrapConfig.bootstrapPeers.size() == 0, "plan_boot_json_single_seed_excludes_self_peer");
  suite.expect(singleSeedBootState.initialTopology.version == singleSeedTopology.version, "plan_boot_json_single_seed_initial_topology_version");
  suite.expect(singleSeedBootState.initialTopology.machines.size() == 1, "plan_boot_json_single_seed_initial_topology_machine_count");
  suite.expect(findMachineByCloudID(singleSeedBootState.initialTopology, singleSeed.cloud.cloudID) != nullptr, "plan_boot_json_single_seed_initial_topology_target_found");

  ClusterMachine publicSSHPeer = makeBrainMachine("brain-public-peer"_ctv, "10.0.0.29"_ctv);
  publicSSHPeer.ssh.address.assign("44.0.0.29"_ctv);
  prodigyAppendUniqueClusterMachineAddress(publicSSHPeer.addresses.publicAddresses, "44.0.0.29"_ctv);

  ClusterMachine publicSSHSeed = target;
  publicSSHSeed.ssh.address.assign("44.0.0.31"_ctv);
  prodigyAppendUniqueClusterMachineAddress(publicSSHSeed.addresses.publicAddresses, "44.0.0.31"_ctv);

  ClusterTopology publicSSHTopology = {};
  publicSSHTopology.version = 13;
  publicSSHTopology.machines.push_back(publicSSHSeed);
  publicSSHTopology.machines.push_back(publicSSHPeer);

  suite.expect(
      prodigyBuildRemoteBootstrapPlan(publicSSHSeed, request, publicSSHTopology, runtimeEnvironment, plan, &failure),
      "build_remote_bootstrap_plan_prefers_private_peer_connectivity");
  suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_prefers_private_peer_connectivity_clears_failure");
  suite.expect(plan.ssh.address.equals("44.0.0.31"_ctv), "plan_preserves_explicit_public_ssh_address");

  ProdigyPersistentBootState publicSSHBootState = {};
  suite.expect(parseProdigyPersistentBootStateJSON(plan.bootJSON, publicSSHBootState, &failure), "plan_boot_json_public_ssh_peer_parses");
  suite.expect(publicSSHBootState.bootstrapConfig.bootstrapPeers.size() == 1, "plan_boot_json_public_ssh_peer_count");
  suite.expect(publicSSHBootState.bootstrapConfig.bootstrapPeers[0].addresses.size() == 2, "plan_boot_json_public_ssh_peer_candidate_count");
  expectBootstrapPeerCandidate(suite, publicSSHBootState.bootstrapConfig.bootstrapPeers[0], 0, "10.0.0.29"_ctv, 0, "plan_boot_json_public_ssh_prefers_private_peer");
  expectBootstrapPeerCandidate(suite, publicSSHBootState.bootstrapConfig.bootstrapPeers[0], 1, "44.0.0.29"_ctv, 0, "plan_boot_json_public_ssh_falls_back_to_public_peer");

  ClusterMachine explicitPeerFamilyPeer = makeBrainMachine("brain-explicit-peer-family-peer"_ctv, "10.0.0.29"_ctv);
  prodigyAppendUniqueClusterMachineAddress(explicitPeerFamilyPeer.addresses.privateAddresses, "fd00:10::29"_ctv);
  prodigyAppendUniqueClusterMachineAddress(explicitPeerFamilyPeer.addresses.publicAddresses, "2001:db8:100::29"_ctv);
  prodigyAppendUniqueClusterMachinePeerAddress(
      explicitPeerFamilyPeer.peerAddresses,
      ClusterMachinePeerAddress {"2001:db8:100::29"_ctv, 64});
  ClusterMachine explicitPeerFamilySeed = target;
  prodigyAppendUniqueClusterMachineAddress(explicitPeerFamilySeed.addresses.privateAddresses, "fd00:10::31"_ctv);
  prodigyAppendUniqueClusterMachineAddress(explicitPeerFamilySeed.addresses.publicAddresses, "2001:db8:100::31"_ctv);
  prodigyAppendUniqueClusterMachinePeerAddress(
      explicitPeerFamilySeed.peerAddresses,
      ClusterMachinePeerAddress {"2001:db8:100::31"_ctv, 64});

  ClusterTopology explicitPeerFamilyTopology = {};
  explicitPeerFamilyTopology.version = 131;
  explicitPeerFamilyTopology.machines.push_back(explicitPeerFamilySeed);
  explicitPeerFamilyTopology.machines.push_back(explicitPeerFamilyPeer);

  suite.expect(
      prodigyBuildRemoteBootstrapPlan(explicitPeerFamilySeed, request, explicitPeerFamilyTopology, runtimeEnvironment, plan, &failure),
      "build_remote_bootstrap_plan_explicit_peer_family");
  suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_explicit_peer_family_clears_failure");

  ProdigyPersistentBootState explicitPeerFamilyBootState = {};
  suite.expect(parseProdigyPersistentBootStateJSON(plan.bootJSON, explicitPeerFamilyBootState, &failure), "plan_boot_json_explicit_peer_family_parses");
  bool explicitPeerFamilyCountOkay = explicitPeerFamilyBootState.bootstrapConfig.bootstrapPeers.size() == 1;
  suite.expect(explicitPeerFamilyCountOkay, "plan_boot_json_explicit_peer_family_peer_count");
  if (explicitPeerFamilyCountOkay)
  {
    bool explicitPeerFamilyCandidateCountOkay = explicitPeerFamilyBootState.bootstrapConfig.bootstrapPeers[0].addresses.size() == 1;
    suite.expect(explicitPeerFamilyCandidateCountOkay, "plan_boot_json_explicit_peer_family_candidate_count");
    if (explicitPeerFamilyCandidateCountOkay)
    {
      expectBootstrapPeerCandidate(suite, explicitPeerFamilyBootState.bootstrapConfig.bootstrapPeers[0], 0, "2001:db8:100::29"_ctv, 64, "plan_boot_json_explicit_peer_family_public6_literal");
    }
  }
  const ClusterMachine *explicitPeerFamilyParsedPeer = findMachineByCloudID(explicitPeerFamilyBootState.initialTopology, explicitPeerFamilyPeer.cloud.cloudID);
  suite.expect(explicitPeerFamilyParsedPeer != nullptr, "plan_boot_json_explicit_peer_family_topology_peer_found");
  if (explicitPeerFamilyParsedPeer != nullptr)
  {
    uint32_t explicitPeerFamilyPrivate4 = 0;
    suite.expect(explicitPeerFamilyParsedPeer->resolvePrivate4(explicitPeerFamilyPrivate4), "plan_boot_json_explicit_peer_family_private4_resolves");
    suite.expect(explicitPeerFamilyPrivate4 == IPAddress("10.0.0.29", false).v4, "plan_boot_json_explicit_peer_family_private4_preserved");
    suite.expect(explicitPeerFamilyParsedPeer->peerAddresses.size() == 1, "plan_boot_json_explicit_peer_family_topology_peer_candidate_count");
  }

  ClusterMachine private6Peer = makeBrainMachine("brain-private6-peer"_ctv, "fd00:10::29"_ctv);
  ClusterMachine private6Seed = target;
  prodigyAppendUniqueClusterMachineAddress(private6Seed.addresses.privateAddresses, "fd00:10::31"_ctv);
  private6Seed.ssh.address.assign("2001:db8::31"_ctv);
  prodigyAppendUniqueClusterMachineAddress(private6Seed.addresses.publicAddresses, "2001:db8::31"_ctv);

  ClusterTopology private6Topology = {};
  private6Topology.version = 14;
  private6Topology.machines.push_back(private6Seed);
  private6Topology.machines.push_back(private6Peer);

  suite.expect(
      prodigyBuildRemoteBootstrapPlan(private6Seed, request, private6Topology, runtimeEnvironment, plan, &failure),
      "build_remote_bootstrap_plan_private6_peer_connectivity");
  suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_private6_peer_connectivity_clears_failure");
  suite.expect(plan.ssh.address.equals("2001:db8::31"_ctv), "plan_preserves_ipv6_ssh_address");

  ProdigyPersistentBootState private6BootState = {};
  suite.expect(parseProdigyPersistentBootStateJSON(plan.bootJSON, private6BootState, &failure), "plan_boot_json_private6_peer_parses");
  bool private6PeerCountOkay = private6BootState.bootstrapConfig.bootstrapPeers.size() == 1;
  suite.expect(private6PeerCountOkay, "plan_boot_json_private6_peer_count");
  if (private6PeerCountOkay)
  {
    bool private6CandidateCountOkay = private6BootState.bootstrapConfig.bootstrapPeers[0].addresses.size() == 1;
    suite.expect(private6CandidateCountOkay, "plan_boot_json_private6_peer_candidate_count");
    if (private6CandidateCountOkay)
    {
      expectBootstrapPeerCandidate(suite, private6BootState.bootstrapConfig.bootstrapPeers[0], 0, "fd00:10::29"_ctv, 0, "plan_boot_json_private6_peer_literal");
    }
  }

  ClusterMachine public6Peer = makeBrainMachine("brain-public6-peer"_ctv, ""_ctv);
  prodigyAppendUniqueClusterMachineAddress(public6Peer.addresses.publicAddresses, "2602:fac0:0:12ab:34cd::29"_ctv);
  public6Peer.ssh.address.assign("2602:fac0:0:12ab:34cd::29"_ctv);
  ClusterMachine public6Seed = target;
  public6Seed.addresses.privateAddresses.clear();
  prodigyAppendUniqueClusterMachineAddress(public6Seed.addresses.publicAddresses, "2602:fac0:0:12ab:34cd::31"_ctv);
  public6Seed.ssh.address.assign("2602:fac0:0:12ab:34cd::31"_ctv);

  ClusterTopology public6Topology = {};
  public6Topology.version = 15;
  public6Topology.machines.push_back(public6Seed);
  public6Topology.machines.push_back(public6Peer);

  suite.expect(
      prodigyBuildRemoteBootstrapPlan(public6Seed, request, public6Topology, runtimeEnvironment, plan, &failure),
      "build_remote_bootstrap_plan_public6_peer_connectivity");
  suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_public6_peer_connectivity_clears_failure");

  ProdigyPersistentBootState public6BootState = {};
  suite.expect(parseProdigyPersistentBootStateJSON(plan.bootJSON, public6BootState, &failure), "plan_boot_json_public6_peer_parses");
  bool public6PeerCountOkay = public6BootState.bootstrapConfig.bootstrapPeers.size() == 1;
  suite.expect(public6PeerCountOkay, "plan_boot_json_public6_peer_count");
  if (public6PeerCountOkay)
  {
    bool public6CandidateCountOkay = public6BootState.bootstrapConfig.bootstrapPeers[0].addresses.size() == 1;
    suite.expect(public6CandidateCountOkay, "plan_boot_json_public6_peer_candidate_count");
    if (public6CandidateCountOkay)
    {
      expectBootstrapPeerCandidate(suite, public6BootState.bootstrapConfig.bootstrapPeers[0], 0, "2602:fac0:0:12ab:34cd::29"_ctv, 0, "plan_boot_json_public6_peer_literal");
    }
  }

  String internalSSHAddress = {};
  suite.expect(prodigyResolveClusterMachineInternalSSHAddress(publicSSHSeed, internalSSHAddress), "resolve_internal_ssh_address_private_available");
  suite.expect(internalSSHAddress.equals("10.0.0.31"_ctv), "resolve_internal_ssh_address_prefers_private_over_public_ssh");
  suite.expect(prodigyResolveClusterMachineInternalSSHAddress(public6Seed, internalSSHAddress), "resolve_internal_ssh_address_public_ipv6_fallback");
  suite.expect(internalSSHAddress.equals("2602:fac0:0:12ab:34cd::31"_ctv), "resolve_internal_ssh_address_falls_back_to_public_when_private_missing");

  suite.expect(stringContains(plan.mkdirCommand, "mkdir -p"), "plan_mkdir_command_prefix");
  suite.expect(stringContains(plan.mkdirCommand, "/opt"), "plan_mkdir_command_remote_root_parent");
  suite.expect(stringContains(plan.mkdirCommand, "/var/lib/prodigy"), "plan_mkdir_command_var_lib");
  suite.expect(stringContains(plan.mkdirCommand, "/containers") &&
                   !stringContains(plan.mkdirCommand, "/containers/store") && !stringContains(plan.mkdirCommand, "/containers/storage"),
               "plan_mkdir_no_store_before_private_pool");
  suite.expect(stringContains(plan.mkdirCommand, "/run/prodigy"), "plan_mkdir_command_control_dir");
  String expectedBootstrapSSHDirectoryQuoted = {};
  prodigyAppendShellSingleQuoted(expectedBootstrapSSHDirectoryQuoted, expectedBootstrapSSHDirectory);
  suite.expect(stringContains(plan.mkdirCommand, expectedBootstrapSSHDirectoryQuoted.c_str()), "plan_mkdir_command_bootstrap_ssh_dir");
  String expectedBootstrapSSHChmod = {};
  expectedBootstrapSSHChmod.snprintf<"chmod 700 {}"_ctv>(expectedBootstrapSSHDirectoryQuoted);
  suite.expect(stringContains(plan.mkdirCommand, expectedBootstrapSSHChmod.c_str()), "plan_mkdir_command_bootstrap_ssh_chmod");

  String controlSocketWaitCommand = {};
  prodigyAppendRemoteControlSocketWaitCommand(controlSocketWaitCommand, "/run/prodigy/control.sock"_ctv);
  String expectedWaitTimeoutSuffix = {};
  expectedWaitTimeoutSuffix.snprintf<" {itoa}"_ctv>(uint64_t(prodigyRemoteBootstrapControlSocketWaitSeconds));
  suite.expect(stringEndsWith(controlSocketWaitCommand, expectedWaitTimeoutSuffix), "control_socket_wait_command_uses_wait_seconds_knob");
  String expectedProbeTimeoutNeedle = {};
  expectedProbeTimeoutNeedle.snprintf<"probe_timeout_ms={itoa}"_ctv>(uint64_t(prodigyRemoteBootstrapControlSocketProbeTimeoutMs));
  suite.expect(stringContains(controlSocketWaitCommand, expectedProbeTimeoutNeedle.c_str()), "control_socket_wait_command_uses_probe_timeout_knob");
  String expectedProbeSleepNeedle = {};
  expectedProbeSleepNeedle.snprintf<"probe_sleep_ms={itoa}"_ctv>(uint64_t(prodigyRemoteBootstrapControlSocketProbeSleepMs));
  suite.expect(stringContains(controlSocketWaitCommand, expectedProbeSleepNeedle.c_str()), "control_socket_wait_command_uses_probe_sleep_knob");
  String socketDiagnosticsCommand = {};
  prodigyAppendRemoteBootstrapSocketFailureDiagnostics(socketDiagnosticsCommand);
  String expectedDiagnosticsTimeoutNeedle = {};
  expectedDiagnosticsTimeoutNeedle.snprintf<"timeout {itoa}s sh -lc"_ctv>(uint64_t(prodigyRemoteBootstrapSocketDiagnosticsTimeoutSeconds));
  suite.expect(stringContains(socketDiagnosticsCommand, expectedDiagnosticsTimeoutNeedle.c_str()), "control_socket_failure_diagnostics_use_timeout_knob");

  suite.expect(stringContains(singleSeedPlan.installCommand, "tar --zstd -xf"), "plan_install_command_extract_bundle");
  suite.expect(stringContains(singleSeedPlan.installCommand, "tar --no-same-owner --same-permissions --no-overwrite-dir -xf"), "plan_install_command_extract_stage_payload");
  suite.expect(stringContains(singleSeedPlan.installCommand, "install -d -m 0700 /var/lib/prodigy"), "plan_install_command_private_state_directory");
  suite.expect(stringContains(singleSeedPlan.installCommand, "mkdir -p /var/lib/prodigy") == false &&
                   stringContains(singleSeedPlan.installCommand, " /var/lib/prodigy /containers") == false,
               "plan_install_command_never_creates_public_state_directory");
  {
    String removePayload = {};
    removePayload.assign("rm -f "_ctv);
    prodigyAppendShellSingleQuoted(removePayload, singleSeedPlan.remoteStagePayloadPath);
    suite.expect(stringContains(singleSeedPlan.installCommand, singleSeedPlan.remoteStagePayloadPath.c_str()) &&
                     !stringContains(singleSeedPlan.installCommand, "/tmp/prodigy.remote-bootstrap"),
                 "plan_install_command_stage_payload_path");
    suite.expect(stringContains(singleSeedPlan.installCommand, removePayload.c_str()), "plan_install_command_removes_stage_payload");
  }
  suite.expect(stringContains(singleSeedPlan.installCommand, "command -v zstd"), "plan_install_command_zstd_preflight");
  suite.expect(stringContains(singleSeedPlan.installCommand, "command -v btrfs"), "plan_install_command_btrfs_preflight");
  suite.expect(stringContains(singleSeedPlan.installCommand, "command -v modprobe"), "plan_install_command_kmod_preflight");
  suite.expect(stringContains(singleSeedPlan.installCommand, "apt-get install -y --no-install-recommends zstd"), "plan_install_command_zstd_install_fallback");
  suite.expect(stringContains(singleSeedPlan.installCommand, "pacman -S --noconfirm --needed zstd btrfs-progs kmod") &&
                   !stringContains(singleSeedPlan.installCommand, "pacman -Sy"),
               "plan_install_command_arch_installs_packages_without_a_system_upgrade");
  {
    // Ordering inside the install: the lock first, prerequisites (python3 for
    // a seed's control socket wait) before anything is stopped, the
    // interrupted-install recovery before ROOT.prev is removed, the stop only
    // after the candidate is validated, and a fresh invocation lineage right
    // before the restart.
    std::string install(reinterpret_cast<const char *>(singleSeedPlan.installCommand.data()), singleSeedPlan.installCommand.size());
    auto at = [&](const std::string& needle) { return install.find(needle); };
    String recovery = {};
    prodigyAppendInstallRootRecoveryCommand(singleSeedPlan.installPaths.installRoot, recovery);
    String removeOld = {};
    removeOld.assign("rm -rf "_ctv);
    prodigyAppendShellSingleQuoted(removeOld, singleSeedPlan.installPaths.installRootTemp);
    const size_t lock = at("flock -w " + std::to_string(prodigyRemoteBootstrapInstallLockWaitSeconds) + " 8");
    const size_t python = at("command -v python3");
    const size_t stop = at("systemctl stop prodigy");
    const size_t preflight = at("--container-storage prepare");
    const size_t recovered = at(std::string(reinterpret_cast<const char *>(recovery.data()), recovery.size()));
    const size_t removed = at(std::string(reinterpret_cast<const char *>(removeOld.data()), removeOld.size()));
    const size_t lineage = at("rm -f '/var/lib/prodigy/prodigy.invocations'");
    const size_t restart = at("systemctl restart prodigy");
    std::printf("REMOTE_INSTALL order lock=%zu python=%zu preflight=%zu stop=%zu recovery=%zu removeOld=%zu lineage=%zu\n",
                lock, python, preflight, stop, recovered, removed, lineage);
    suite.expect(lock != std::string::npos && lock < at("command -v zstd") && lock < stop, "plan_install_command_holds_the_machine_install_lock");
    // A stuck Prodigy never releases the install root lock, so the stop comes
    // first; the Prodigy that starts at the end must find it free.
    const size_t rootLock = at("flock -w " + std::to_string(prodigyInstallRootLockWaitSeconds) + " 9"), store = at(" --persist-only "),
                 rootFree = at("exec 9>&-");
    suite.expect(stop < rootLock && rootLock < store && store < rootFree && rootFree < restart && restart != std::string::npos,
                 "plan_install_command_replaces_the_root_under_its_lock");
    suite.expect(python != std::string::npos && python < stop, "plan_install_command_checks_python3_before_stopping_prodigy");
    suite.expect(recovered != std::string::npos && removed != std::string::npos && recovered < removed,
                 "plan_install_command_recovers_an_interrupted_install_before_removing_root_prev");
    suite.expect(preflight != std::string::npos && stop != std::string::npos && preflight < stop && install.find("systemctl stop prodigy", stop + 1) == std::string::npos,
                 "plan_install_command_stops_prodigy_only_after_validating_the_candidate");
    suite.expect(lineage != std::string::npos && stop != std::string::npos && restart != std::string::npos &&
                     stop < lineage && lineage < restart,
                 "plan_install_command_starts_a_new_invocation_lineage");
    suite.expect(stringContains(singleSeedPlan.systemdUnit, "ExecStartPre=-/bin/sh -c") && stringContains(singleSeedPlan.systemdUnit, "prodigy.invocations") &&
                     stringContains(singleSeedPlan.systemdUnit, "$INVOCATION_ID") && !stringContains(singleSeedPlan.systemdUnit, "%s"),
                 "plan_systemd_unit_records_each_start_in_the_invocation_lineage");
  }
  suite.expect(shellSyntaxValid(singleSeedPlan.installCommand), "plan_install_command_shell_syntax_valid");
  suite.expect(stringContains(singleSeedPlan.installCommand, "printf 'prodigy-instance=%s\\n' \"$(systemctl show -p InvocationID --value prodigy)\""),
               "plan_install_command_reports_the_started_instance");
  suite.expect(stringContains(singleSeedPlan.installCommand, "btrfs-progs"), "plan_install_command_btrfs_install_fallback");
  suite.expect(stringContains(singleSeedPlan.installCommand, "btrfs-progs kmod"), "plan_install_command_kmod_install_fallback");
  suite.expect(!stringContains(singleSeedPlan.installCommand, "truncate -s") &&
                   !stringContains(singleSeedPlan.installCommand, "mkfs.btrfs -") &&
                   stringContains(singleSeedPlan.installCommand, ".new/prodigy'") &&
                   stringContains(singleSeedPlan.installCommand, "--container-storage prepare") &&
                   stringContains(singleSeedPlan.installCommand, prodigyContainerStorageProtocol) &&
                   stringContains(singleSeedPlan.installCommand, "'/containers must be on Btrfs'"),
               "plan_install_prepares_simple_quota_container_storage");
  suite.expect(stringContains(singleSeedPlan.installCommand, "command -v certbot") == false, "plan_install_command_never_trusts_host_certbot");
  suite.expect(stringContains(singleSeedPlan.installCommand, "apt-get install") && stringContains(singleSeedPlan.installCommand, "certbot") == false, "plan_install_command_no_certbot_without_acme");
  suite.expect(stringContains(acmePlan.installCommand, "prodigy.certbot-5.6.0.wheelhouse.tar.zst"), "plan_acme_install_command_uses_certbot_wheelhouse");
  suite.expect(stringContains(acmePlan.installCommand, "prodigy-certbot-venv-probe"), "plan_acme_install_command_probes_real_venv_creation");
  suite.expect(stringContains(acmePlan.installCommand, "python3 -m venv /opt/prodigy/certbot.5.6.0"), "plan_acme_install_command_creates_final_path_managed_venv");
  suite.expect(stringContains(acmePlan.installCommand, "ln -s /opt/prodigy/certbot.5.6.0 /opt/prodigy/certbot.link.new"), "plan_acme_install_command_prepares_stable_symlink");
  suite.expect(stringContains(acmePlan.installCommand, "mv -T /opt/prodigy/certbot.link.new /opt/prodigy/certbot") && stringContains(acmePlan.installCommand, "mv -T /opt/prodigy/certbot.prev /opt/prodigy/certbot"), "plan_acme_install_command_publishes_and_rolls_back_stable_path");
  suite.expect(stringContains(acmePlan.installCommand, "certbot==5.6.0"), "plan_acme_install_command_installs_pinned_certbot");
  suite.expect(stringContains(acmePlan.installCommand, "/opt/prodigy/certbot.5.6.0/bin/certbot --version | grep -Fx 'certbot 5.6.0'") && stringContains(acmePlan.installCommand, "/opt/prodigy/certbot/bin/certbot --version | grep -Fx 'certbot 5.6.0'"), "plan_acme_install_command_verifies_candidate_and_published_certbot_version");
  suite.expect(stringContains(acmePlan.installCommand, "command -v certbot") == false, "plan_acme_install_command_does_not_probe_host_certbot");
  suite.expect(stringContains(acmePlan.installCommand, "apt-get install -y --no-install-recommends zstd certbot") == false, "plan_acme_install_command_does_not_install_system_certbot");
  String existingClusterACMEToolsCommand = {};
  suite.expect(prodigyAppendManagedACMEToolsInstallCommand(acmePlan.installPaths.toolsDirectory, acmeRequest.acme, existingClusterACMEToolsCommand, &failure), "existing_cluster_acme_tools_command_builds");
  suite.expect(failure.size() == 0, "existing_cluster_acme_tools_command_clears_failure");
  suite.expect(stringContains(existingClusterACMEToolsCommand, "managedCertbotHealthy=0"), "existing_cluster_acme_tools_command_checks_existing_venv");
  suite.expect(stringContains(existingClusterACMEToolsCommand, "prodigy.certbot-5.6.0.wheelhouse.tar.zst"), "existing_cluster_acme_tools_command_uses_bundle_wheelhouse");
  suite.expect(stringContains(existingClusterACMEToolsCommand, "certbot==5.6.0"), "existing_cluster_acme_tools_command_uses_pinned_certbot");
  suite.expect(stringContains(existingClusterACMEToolsCommand, "acme-present-dns-01") && stringContains(existingClusterACMEToolsCommand, "/usr/lib/prodigy/$hook"), "existing_cluster_acme_tools_command_installs_canonical_hooks");
  suite.expect(stringContains(existingClusterACMEToolsCommand, "command -v certbot") == false, "existing_cluster_acme_tools_command_never_uses_host_certbot");
  suite.expect(shellSyntaxValid(existingClusterACMEToolsCommand), "existing_cluster_acme_tools_command_shell_syntax_valid");
  String rejectedExistingClusterACMEToolsCommand = {};
  ProdigyACMEConfig unconfiguredACME = {};
  suite.expect(prodigyAppendManagedACMEToolsInstallCommand(acmePlan.installPaths.toolsDirectory, unconfiguredACME, rejectedExistingClusterACMEToolsCommand, &failure) == false, "existing_cluster_acme_tools_command_rejects_unconfigured_acme");
  suite.expect(failure.equal("managed ACME tools require configured ACME"_ctv), "existing_cluster_acme_tools_command_unconfigured_reason");
  suite.expect(prodigyAppendManagedACMEToolsInstallCommand("relative-tools"_ctv, acmeRequest.acme, rejectedExistingClusterACMEToolsCommand, &failure) == false, "existing_cluster_acme_tools_command_rejects_relative_tools");
  suite.expect(failure.equal("managed ACME tools require an absolute tools directory"_ctv), "existing_cluster_acme_tools_command_relative_tools_reason");
  suite.expect(stringContains(singleSeedPlan.installCommand, "ldconfig -p") == false, "plan_install_command_skips_libatomic_preflight");
  suite.expect(stringContains(singleSeedPlan.installCommand, "apt-get install -y libatomic1") == false, "plan_install_command_skips_libatomic_install_fallback");
  suite.expect(stringContains(singleSeedPlan.installCommand, "systemctl stop prodigy || true;"), "plan_install_command_stops_before_replace");
  suite.expect(stringContains(singleSeedPlan.installCommand, "/opt/prodigy.bundle.tar.zst.tmp"), "plan_install_command_bundle_temp");
  suite.expect(stringContains(singleSeedPlan.installCommand, "/opt/prodigy-root.new"), "plan_install_command_install_root_temp");
  suite.expect(stringContains(singleSeedPlan.installCommand, "/opt/prodigy-root.prev"), "plan_install_command_install_root_previous");
  suite.expect(stringContains(singleSeedPlan.installCommand, "/opt/prodigy-root.new/prodigy.bundle.tar.zst"), "plan_install_command_installed_bundle_path");
  suite.expect(stringContains(singleSeedPlan.installCommand, "LD_LIBRARY_PATH='/opt/prodigy-root.new/lib' '/opt/prodigy-root.new/prodigy' --persist-only"), "plan_install_command_ld_library_path");
  suite.expect(stringContains(singleSeedPlan.installCommand, "/etc/systemd/system/prodigy.service"), "plan_install_command_unit_path");
  suite.expect(stringContains(singleSeedPlan.installCommand, "--persist-only --reset-brain-snapshot --boot-json-path="), "plan_install_command_persist_only");
  suite.expect(stringContains(singleSeedPlan.installCommand, "/var/lib/prodigy/boot.json"), "plan_install_command_boot_json_path");
  suite.expect(stringContains(singleSeedPlan.installCommand, "--boot-json='") == false, "plan_install_command_does_not_inline_boot_json");
  suite.expect(stringContains(singleSeedPlan.installCommand, "ufw status"), "plan_install_command_ufw_detects_active_firewall");
  suite.expect(stringContains(singleSeedPlan.installCommand, "ufw allow 312/tcp"), "plan_install_command_ufw_allows_neuron_port");
  suite.expect(stringContains(singleSeedPlan.installCommand, "ufw allow 313/tcp"), "plan_install_command_ufw_allows_brain_port");
  suite.expect(stringContains(singleSeedPlan.installCommand, "315/tcp") == false, "plan_install_command_does_not_open_retired_pair_control_port");
  suite.expect(stringContains(singleSeedPlan.installCommand, "ufw default allow routed"), "plan_install_command_ufw_allows_bpf_validated_container_routing");
  suite.expect(stringContains(singleSeedPlan.installCommand,
                              "if command -v timedatectl >/dev/null 2>&1; then timedatectl set-ntp true || true; fi && systemctl daemon-reload"),
               "plan_install_enables_time_synchronisation_if_available");
  suite.expect(stringContains(singleSeedPlan.installCommand, "systemctl daemon-reload"), "plan_install_command_daemon_reload");
  suite.expect(stringContains(singleSeedPlan.installCommand, "systemctl enable prodigy"), "plan_install_command_enable");
  {
    String stagedExtract = {};
    prodigyAppendShellSingleQuoted(stagedExtract, singleSeedPlan.remoteStagePayloadPath);
    stagedExtract.append(" -C /; sync -f '/opt'; sync -f /var/lib/prodigy"_ctv);
    suite.expect(stringContains(singleSeedPlan.installCommand, stagedExtract.c_str()),
        "plan_install_flushes_staged_boot_material_before_consuming_it");
  }
  {
    // Check the first publication of either path. A second, correctly ordered
    // publication must not hide an earlier one before the verified preflight.
    const std::string install(singleSeedPlan.installCommand.c_str());
    const auto extract = install.find("tar --no-same-owner --same-permissions --no-overwrite-dir -xf ");
    const auto flush = install.find("sync -f '/opt/prodigy-root.new';");
    const auto candidate = install.find("binary='/opt/prodigy-root.new/prodigy'; libraries='/opt/prodigy-root.new/lib';");
    const auto prepare = install.find("/proc/self/fd/9 --container-storage prepare) || exit 1;");
    const auto receipt = install.find("[ \"$receipt\" = 'PRODIGY_CONTAINER_STORAGE_SIMPLE_QUOTA_V1' ] || "
                                      "{ echo 'container storage receipt missing' >&2; exit 1; }");
    const auto publishUnit = install.find("mv '/opt/prodigy.service.tmp'");
    const auto publishRoot = install.find("mv '/opt/prodigy-root.new' '/opt/prodigy-root'");
    suite.expect(extract < flush && flush < candidate && candidate < prepare && prepare < receipt &&
                     receipt < publishUnit && publishUnit < publishRoot && publishRoot != std::string::npos,
                 "plan_install_flushes_tree_before_publication");
  }
  suite.expect(stringContains(singleSeedPlan.installCommand,
      "mv '/opt/prodigy-root.new' '/opt/prodigy-root'; prodigy_install_files=new; sync -f '/opt'"),
      "plan_install_flushes_published_root_parent");
  suite.expect(stringContains(singleSeedPlan.installCommand,
      "systemctl enable prodigy && sync -f /var/lib/prodigy && sync -f /etc/systemd/system && sync -f /usr/lib/prodigy"),
      "plan_install_flushes_boot_material_and_enabled_unit_before_launch");
  suite.expect(stringContains(acmePlan.installCommand,
      "sync -f /opt/prodigy && prodigy_install_files= && systemctl restart prodigy"),
      "plan_acme_install_flushes_managed_certbot_before_launch");
  suite.expect(stringContains(singleSeedPlan.installCommand, " && prodigy_install_files= && systemctl restart prodigy"), "plan_install_command_restart");
  suite.expect(stringContains(singleSeedPlan.installCommand, "python3 -c"), "plan_install_command_waits_for_control_socket_with_python");
  suite.expect(stringContains(singleSeedPlan.installCommand, "/run/prodigy/control.sock"), "plan_install_command_waits_for_control_socket_path");
  suite.expect(stringContains(singleSeedPlan.installCommand, "systemctl restart prodigy && python3 -c"), "plan_install_command_restart_waits_for_socket");
  {
    // Runs the plan's own steps from the stop to the published install root,
    // against stub binaries and with every path inside a scratch directory.
    std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-install-refusal-XXXXXX");
    const char *scratchRaw = ::mkdtemp(scratchTemplate.data());
    const std::string planned(singleSeedPlan.installCommand.c_str());
    const size_t from = planned.find("prodigy_install_was=");
    const size_t to = planned.find("; mkdir -p /usr/lib/prodigy", from == std::string::npos ? 0 : from);
    // What the holder of the install lock removes however the install ends.
    const size_t trap = planned.rfind("; trap 'rm -f ", from);
    const size_t trapEnd = planned.find("' EXIT; ", trap);
    suite.expect(scratchRaw != nullptr && from != std::string::npos && to != std::string::npos && trap != std::string::npos &&
                     trap > planned.find("flock -w ") && trap < planned.find("tar --no-same-owner") && trapEnd < from,
                 "install_refusal_fixture");
    if (scratchRaw != nullptr && from != std::string::npos && to != std::string::npos && trap != std::string::npos && trapEnd < from)
    {
      namespace fs = std::filesystem;
      const std::string root(scratchRaw);
      // Written as a function, so that its paths are quoted like the others.
      std::string removal = planned.substr(trap + 8, trapEnd - trap - 8);
      for (size_t at = 0; (at = removal.find("'\"'\"'", at)) != std::string::npos; ++at) removal.replace(at, 5, "'");
      std::string steps = "set -eu; removal() { " + removal + "; }; trap removal EXIT; " + planned.substr(from, to - from);
      // Every absolute path the steps name is quoted: move each one under the
      // scratch directory, and run nothing if one is left outside it.
      std::string moved = {};
      bool inside = false;
      for (size_t at = 0; at < steps.size(); ++at)
      {
        moved.push_back(steps[at]);
        if (steps[at] != '\'') continue;
        inside = !inside;
        if (inside && at + 1 < steps.size() && steps[at + 1] == '/') moved.append(root);
      }
      steps = std::move(moved);
      const bool contained = inside == false && steps.find(" /") == std::string::npos && steps.find("=/") == std::string::npos;
      suite.expect(contained, "install_refusal_fixture_stays_in_its_scratch_directory");
      auto put = [&](const std::string& path, const std::string& contents, mode_t mode = 0600) {
        std::error_code error = {};
        fs::create_directories(fs::path(path).parent_path(), error);
        String text = {};
        text.assign(contents.c_str());
        String target = {};
        target.assign(path.c_str());
        return writeFileWithMode(target, text, mode);
      };
      auto contentsOf = [&](const std::string& path) {
        String target = {}, text = {};
        target.assign(path.c_str());
        return readFile(target, text) ? std::string(text.c_str()) : std::string("absent");
      };
      const std::string privateKey = root + singleSeedPlan.remoteBootstrapSSHPrivateKeyPath.c_str();
      const std::string publicKey = root + singleSeedPlan.remoteBootstrapSSHPublicKeyPath.c_str();
      const bool hasKeys = singleSeedPlan.remoteBootstrapSSHPrivateKeyPath.size() > 0;
      auto install = [&](const char *state, int accepted, int startStatus, std::string& calls, int syncStatus = 0,
                         const std::string& failingMove = "nothing") {
        std::error_code error = {};
        for (const char *entry : {"/opt", "/var", "/etc", "/calls", "/messages"}) fs::remove_all(root + entry, error);
        const std::string stub = "#!/bin/sh\necho \"${0##*/} $1\" >> '" + root + "/calls'\n";
        bool ready = put(root + "/bin/systemctl", stub + "case \"$1\" in show) echo " + state + " ;; start) exit " + std::to_string(startStatus) + " ;; esac\n", 0700) &&
            put(root + "/bin/sync", "#!/bin/sh\nexit " + std::to_string(syncStatus) + "\n", 0700) &&
            put(root + "/bin/mv", "#!/bin/sh\n[ \"$1\" != '" + root + failingMove + "' ] || exit 1\nexec /bin/mv \"$@\"\n", 0700) &&
            put(root + "/opt/prodigy-root/prodigy", "earlier install", 0700) &&
            put(root + "/opt/prodigy-root.new/prodigy", stub + "exit " + std::to_string(accepted) + "\n", 0700) &&
            put(root + "/opt/prodigy.service.tmp", "new unit") && put(root + "/etc/systemd/system/prodigy.service", "earlier unit") &&
            put(root + "/opt/prodigy.bundle.tar.zst.tmp", "bundle") &&
            put(root + "/var/lib/prodigy/boot.json", "seed") && put(root + "/var/lib/prodigy/transport.tls.json", "seed");
        if (hasKeys) ready = ready && put(privateKey, "earlier key") && put(publicKey, "earlier key") &&
            put(privateKey + ".new", "new key") && put(publicKey + ".new", "new key");
        const pid_t child = ready && contained ? ::fork() : -1;
        if (child == 0)
        {
          ::setenv("PATH", (root + "/bin:/usr/bin:/bin").c_str(), 1);
          const int messages = ::open((root + "/messages").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
          if (messages >= 0) ::dup2(messages, STDERR_FILENO);
          ::execl("/bin/sh", "sh", "-c", steps.c_str(), nullptr);
          _exit(127);
        }
        int status = -1;
        if (child < 0 || ::waitpid(child, &status, 0) != child || !WIFEXITED(status)) return -1;
        calls = contentsOf(root + "/calls");
        return int(WEXITSTATUS(status));
      };
      auto earlierInstallKept = [&] {
        return contentsOf(root + "/opt/prodigy-root/prodigy") == "earlier install" &&
            contentsOf(root + "/etc/systemd/system/prodigy.service") == "earlier unit" &&
            (!hasKeys || (contentsOf(privateKey) == "earlier key" && contentsOf(publicKey) == "earlier key"));
      };
      auto seedRemoved = [&] {
        for (const std::string& path : {root + "/var/lib/prodigy/boot.json", root + "/var/lib/prodigy/transport.tls.json",
                                        privateKey + ".new", publicKey + ".new", root + "/opt/prodigy-root.new"})
          if (fs::exists(path)) return false;
        return true;
      };
      // What a failure after the new state is stored says it left behind.
      auto leftWith = [&](const char *files) {
        return contentsOf(root + "/messages").find(std::string("Prodigy on this server is stopped: its new cluster state is stored and the ") +
                                                   files + " program files are in place") != std::string::npos;
      };
      std::string calls = {};
      const int refusedRunning = install("active", 1, 0, calls);
      suite.expect(refusedRunning == 1 && earlierInstallKept() && seedRemoved() && contentsOf(root + "/messages").find("is stopped") == std::string::npos &&
                       calls == "systemctl show\nsystemctl stop\nprodigy --persist-only\nsystemctl start\n",
                   "install_refused_by_the_machine_keeps_its_prodigy_and_starts_it_again");
      const int refusedLooping = install("activating", 1, 1, calls);
      suite.expect(refusedLooping == 1 && earlierInstallKept() && seedRemoved() && calls.find("systemctl start\n") != std::string::npos,
                   "install_refused_by_the_machine_cleans_up_when_its_prodigy_does_not_start");
      const int refusedStopped = install("inactive", 1, 0, calls);
      suite.expect(refusedStopped == 1 && earlierInstallKept() && seedRemoved() && calls.find("systemctl start\n") == std::string::npos,
                   "install_refused_by_the_machine_leaves_a_stopped_prodigy_stopped");
      const int cutShort = install("active", 0, 0, calls, 1);
      suite.expect(cutShort != 0 && calls.find("prodigy --persist-only\n") != std::string::npos && seedRemoved(),
                   "install_that_fails_late_leaves_no_key_or_state_behind");
      suite.expect(leftWith("new") && calls.find("systemctl start\n") == std::string::npos,
                   "install_that_fails_after_its_final_move_says_what_it_left");
      const int unmoved = install("active", 0, 0, calls, 0, "/opt/prodigy-root.new");
      suite.expect(unmoved != 0 && contentsOf(root + "/opt/prodigy-root/prodigy") == "earlier install" && leftWith("previous") &&
                       calls.find("systemctl start\n") == std::string::npos && !fs::exists(root + "/var/lib/prodigy/boot.json"),
                   "install_whose_final_move_fails_puts_the_program_files_back_and_says_that_prodigy_is_stopped");
      const int accepted = install("active", 0, 0, calls);
      suite.expect(accepted == 0 && seedRemoved() && contentsOf(root + "/opt/prodigy-root/prodigy") != "earlier install" &&
                       contentsOf(root + "/opt/prodigy-root.prev/prodigy") == "earlier install" &&
                       contentsOf(root + "/etc/systemd/system/prodigy.service") == "new unit" &&
                       (!hasKeys || (contentsOf(privateKey) == "new key" && contentsOf(publicKey) == "new key")) &&
                       calls == "systemctl show\nsystemctl stop\nprodigy --persist-only\n",
                   "install_accepted_by_the_machine_replaces_its_prodigy");
      std::error_code cleanup = {};
      fs::remove_all(root, cleanup);
    }
  }
  // Exercise only the command's inert file boundary, never a real daemon,
  // filesystem, SSH session or system service.
  std::string storageMockScratchTemplate = prodigyTestScratchTemplate("prodigy-container-storage-mock-XXXXXX");
  char *storageMockScratch = storageMockScratchTemplate.data();
  char *storageMockRoot = ::mkdtemp(storageMockScratch);
  suite.expect(storageMockRoot != nullptr, "container_storage_mock_root");
  if (storageMockRoot)
  {
    String binary, called;
    binary.snprintf<"{}/prodigy"_ctv>(String(storageMockRoot));
    called.snprintf<"{}/called"_ctv>(String(storageMockRoot));
    ScopedEnvVar invocation("MOCK_CALLED", called);
    String command;
    prodigyAppendRemoteContainerRootCommand(command, binary, String());
    // Only the receipt and its preflight; the mount step needs a real host.
    std::string_view full(reinterpret_cast<const char *>(command.data()), command.size());
    const size_t preparation = full.find("; binary=");
    String preparationCommand;
    preparationCommand.assign("set -eu"_ctv);
    if (preparation != std::string_view::npos)
      preparationCommand.append(command.data() + preparation, uint64_t(full.find("; mkdir -p", preparation) - preparation));
    auto invoke = [&](const String& content) {
      if (!writeFileWithMode(binary, content, 0700)) return -1;
      int status = -1;
      return runShellCommand(preparationCommand, status) ? status : -1;
    };
    suite.expect(preparation != std::string_view::npos && shellSyntaxValid(command),
                 "container_storage_command_shape");
    if (runsLinuxCommands)
    {
      suite.expect(invoke("#!/bin/sh\ntouch \"$MOCK_CALLED\"\n"_ctv) > 0 && !std::filesystem::exists(called.c_str()),
                   "container_storage_old_binary_never_invoked");
      suite.expect(invoke("#!/bin/sh\necho PRODIGY_CONTAINER_STORAGE_SIMPLE_QUOTA_V1\nexit 1\n"_ctv) > 0,
                   "container_storage_failed_preparation_not_masked");
      suite.expect(invoke("#!/bin/sh\necho PRODIGY_CONTAINER_STORAGE_SIMPLE_QUOTA_V0\n# PRODIGY_CONTAINER_STORAGE_SIMPLE_QUOTA_V1\n"_ctv) > 0,
                   "container_storage_wrong_receipt_rejected");
      String verified = "#!/bin/sh\n# PRODIGY_CONTAINER_STORAGE_SIMPLE_QUOTA_V1\n"
                        "[ \"$1\" = --container-storage ] && [ \"$2\" = prepare ] || exit 2\n"
                        "echo PRODIGY_CONTAINER_STORAGE_SIMPLE_QUOTA_V1\n"_ctv;
      suite.expect(invoke(verified) == 0, "container_storage_verified_receipt");
    }
    else std::puts("container storage receipt skipped: it needs /proc");
    std::filesystem::remove_all(storageMockRoot);
  }
  String expectedPlanDiagnosticsNeedle = {};
  expectedPlanDiagnosticsNeedle.snprintf<"|| { timeout {itoa}s sh -lc"_ctv>(uint64_t(prodigyRemoteBootstrapSocketDiagnosticsTimeoutSeconds));
  suite.expect(stringContains(singleSeedPlan.installCommand, expectedPlanDiagnosticsNeedle.c_str()), "plan_install_command_wait_failure_collects_diagnostics");
  suite.expect(stringContains(singleSeedPlan.installCommand, "journalctl -u prodigy -n 120 --no-pager"), "plan_install_command_wait_failure_dumps_journal");
  suite.expect(stringContains(singleSeedPlan.installCommand, "systemctl status prodigy --no-pager -l"), "plan_install_command_wait_failure_dumps_systemctl");
  suite.expect(stringContains(singleSeedPlan.installCommand, "python3 -c") && stringContains(singleSeedPlan.installCommand, "&& rm -rf"), "plan_install_command_socket_wait_keeps_failure");
  suite.expect(stringContains(singleSeedPlan.installCommand, "systemctl restart prodigy; rm -rf") == false, "plan_install_command_restart_never_masks_failure");
  suite.expect(stringContains(multiBrainPlan.installCommand, "systemctl restart prodigy && python3 -c") == false, "plan_install_command_skips_control_socket_wait_for_multi_brain");
  suite.expect(stringContains(multiBrainPlan.installCommand, expectedPlanDiagnosticsNeedle.c_str()) == false, "plan_install_command_skips_socket_diagnostics_for_multi_brain");
  suite.expect(stringContains(multiBrainPlan.installCommand, "systemctl restart prodigy && rm -rf"), "plan_install_command_multi_brain_restarts_without_socket_wait");

  suite.expect(stringContains(plan.systemdUnit, "Environment=LD_LIBRARY_PATH=/opt/prodigy-root/lib"), "plan_systemd_ld_library_path");
#if PRODIGY_DEV_FAKE_IPV4_ROUTE
  suite.expect(stringContains(plan.systemdUnit, "Environment=PRODIGY_HOST_INGRESS_EBPF=/opt/prodigy-root/host.ingress.router.dev.ebpf.o"), "plan_systemd_host_ingress_ebpf");
#else
  suite.expect(stringContains(plan.systemdUnit, "Environment=PRODIGY_HOST_INGRESS_EBPF=/opt/prodigy-root/host.ingress.router.ebpf.o"), "plan_systemd_host_ingress_ebpf");
#endif
  suite.expect(stringContains(plan.systemdUnit, "Environment=PRODIGY_HOST_EGRESS_EBPF=/opt/prodigy-root/host.egress.router.ebpf.o"), "plan_systemd_host_egress_ebpf");
  suite.expect(stringContains(plan.systemdUnit, "ExecStart=/opt/prodigy-root/prodigy"), "plan_systemd_execstart");
  suite.expect(stringContains(plan.systemdUnit, "ExecStartPre=/bin/sh -lc"), "plan_systemd_container_root_execstartpre");
  {
    // A reset between the installer's two renames leaves only ROOT.prev; the
    // unit must restore it before anything execs from ROOT.
    String recoveryCommand = {};
    prodigyAppendInstallRootRecoveryCommand("/opt/prodigy-root"_ctv, recoveryCommand);
    String recoveryLine = {};
    recoveryLine.assign("ExecStartPre=/bin/sh -c "_ctv);
    prodigyAppendShellSingleQuoted(recoveryLine, recoveryCommand);
    recoveryLine.append("\n"_ctv);
    std::string_view unitView(reinterpret_cast<const char *>(plan.systemdUnit.data()), plan.systemdUnit.size());
    std::string_view recoveryView(reinterpret_cast<const char *>(recoveryLine.data()), recoveryLine.size());
    size_t recoveryAt = unitView.find(recoveryView);
    size_t containerRootAt = unitView.find("ExecStartPre=/bin/sh -lc");
    size_t execAt = unitView.find("ExecStart=/opt/prodigy-root/prodigy");
    suite.expect(stringContains(recoveryCommand, "/opt/prodigy-root.prev") && recoveryAt != std::string_view::npos &&
                     recoveryAt < containerRootAt && recoveryAt < execAt,
                 "plan_systemd_restores_interrupted_install_swap_first");
  }
  suite.expect(stringContains(plan.systemdUnit, "/containers must be on Btrfs") &&
                   !stringContains(plan.systemdUnit, "--container-storage") &&
                   !stringContains(plan.systemdUnit, "truncate -s") && !stringContains(plan.systemdUnit, "mkfs.btrfs"),
               "plan_systemd_mounts_existing_container_storage_only");
  suite.expect(stringContains(plan.systemdUnit, "ExecStartPre=/usr/bin/mkdir -p /run/prodigy /opt/prodigy-root/lib"), "plan_systemd_execstartpre");
  suite.expect(stringContains(plan.systemdUnit, "ExecStartPre=/usr/bin/install -d -m 0700 /var/lib/prodigy\n"), "plan_systemd_private_state_directory");
  suite.expect(stringContains(plan.systemdUnit, "\nUMask=0077\n"), "plan_systemd_owner_only_umask");
  suite.expect(stringContains(plan.systemdUnit, "mkdir -p /var/lib/prodigy") == false, "plan_systemd_never_creates_public_state_directory");
  suite.expect(stringContains(plan.systemdUnit, "WantedBy=multi-user.target"), "plan_systemd_wanted_by");

  {
    uint32_t parsed = 7;
    suite.expect(prodigyParseStrictDecimalU32("0", parsed) && parsed == 0, "strict_u32_parses_zero");
    suite.expect(prodigyParseStrictDecimalU32("4294967295", parsed) && parsed == UINT32_MAX, "strict_u32_parses_maximum");
    parsed = 7;
    suite.expect(prodigyParseStrictDecimalU32("4294967296", parsed) == false && parsed == 7, "strict_u32_rejects_wrap_to_zero");
    suite.expect(prodigyParseStrictDecimalU32("18446744073709551616", parsed) == false, "strict_u32_rejects_u64_overflow");
    suite.expect(prodigyParseStrictDecimalU32("-1", parsed) == false, "strict_u32_rejects_negative");
    suite.expect(prodigyParseStrictDecimalU32("+1", parsed) == false && prodigyParseStrictDecimalU32(" 1", parsed) == false &&
                     prodigyParseStrictDecimalU32("1 ", parsed) == false && prodigyParseStrictDecimalU32("", parsed) == false &&
                     prodigyParseStrictDecimalU32(nullptr, parsed) == false && prodigyParseStrictDecimalU32("12a", parsed) == false,
                 "strict_u32_rejects_sign_whitespace_and_garbage");
  }

  String probeCommand;
  prodigyRenderRemoteMachineResourceProbeCommand(probeCommand);
  suite.expect(stringContains(probeCommand, "getconf _NPROCESSORS_ONLN"), "probe_command_uses_getconf");
  suite.expect(stringContains(probeCommand, "/proc/meminfo"), "probe_command_uses_meminfo");
  suite.expect(stringContains(probeCommand, "df -Pm /var/lib/prodigy"), "probe_command_uses_var_lib_df");
  suite.expect(stringContains(probeCommand, "ip -o -4 addr show scope global"), "probe_command_lists_global_ipv4_candidates");
  suite.expect(stringContains(probeCommand, "ip -o -6 addr show scope global"), "probe_command_lists_global_ipv6_candidates");
  suite.expect(stringContains(probeCommand, "printf '%s|%s|%s\\n'"), "probe_command_emits_address_cidr_gateway");

  ProdigyRemoteMachineResources probedResources = {};
  suite.expect(prodigyParseRemoteMachineResources("8\n32768\n204800\n10.1.2.3|24|10.1.2.1\nfd00:10::23|64|fd00:10::1\n"_ctv, probedResources, &failure), "probe_parse_valid_output");
  suite.expect(probedResources.totalLogicalCores == 8, "probe_parse_valid_output_cores");
  suite.expect(probedResources.totalMemoryMB == 32'768, "probe_parse_valid_output_memory");
  suite.expect(probedResources.totalStorageMB == 204'800, "probe_parse_valid_output_storage");
  suite.expect(probedResources.peerAddresses.size() == 2, "probe_parse_valid_output_peer_address_count");
  suite.expect(probedResources.peerAddresses[0].address.equals("10.1.2.3"_ctv) && probedResources.peerAddresses[0].cidr == 24 && probedResources.peerAddresses[0].gateway.equals("10.1.2.1"_ctv), "probe_parse_valid_output_private4_candidate");
  suite.expect(probedResources.peerAddresses[1].address.equals("fd00:10::23"_ctv) && probedResources.peerAddresses[1].cidr == 64 && probedResources.peerAddresses[1].gateway.equals("fd00:10::1"_ctv), "probe_parse_valid_output_private6_candidate");
  suite.expect(prodigyParseRemoteMachineResources("8\n32768\n204800\nfd00:10::23|64|fd00:10::1\n"_ctv, probedResources, &failure), "probe_parse_valid_output_ipv6");
  suite.expect(probedResources.peerAddresses.size() == 1, "probe_parse_valid_output_ipv6_candidate_count");
  suite.expect(probedResources.peerAddresses[0].address.equals("fd00:10::23"_ctv) && probedResources.peerAddresses[0].cidr == 64 && probedResources.peerAddresses[0].gateway.equals("fd00:10::1"_ctv), "probe_parse_valid_output_ipv6_private_address");
  suite.expect(prodigyParseRemoteMachineResources("8\n0\n204800\n10.1.2.3|24|10.1.2.1\n"_ctv, probedResources, &failure) == false, "probe_parse_reject_zero_resource");
  suite.expect(failure.equals("remote resource probe returned zero resources"_ctv), "probe_parse_reject_zero_resource_failure");
  suite.expect(prodigyParseRemoteMachineResources("bogus\n32768\n204800\n10.1.2.3|24|10.1.2.1\n"_ctv, probedResources, &failure) == false, "probe_parse_reject_invalid_numeric");
  suite.expect(failure.equals("remote resource probe returned invalid numeric output"_ctv), "probe_parse_reject_invalid_numeric_failure");

  ClusterMachine adoptedTarget = target;
  adoptedTarget.source = ClusterMachineSource::adopted;
  suite.expect(
      prodigyBuildRemoteBootstrapPlan(adoptedTarget, request, topology, runtimeEnvironment, plan, &failure),
      "build_remote_bootstrap_plan_adopted");
  suite.expect(plan.connectRetryBudgetMs == uint64_t(Time::minsToMs(2)), "plan_adopted_machine_retry_budget");

  ClusterMachine workerTarget = worker;
  workerTarget.ssh.user.assign("root"_ctv);
  workerTarget.ssh.privateKeyPath = prodigyTestClientSSHPrivateKeyPath();
  workerTarget.ssh.hostPublicKeyOpenSSH = bootstrapHostKeyPackage.publicKeyOpenSSH;
  suite.expect(
      prodigyBuildRemoteBootstrapPlan(workerTarget, request, topology, runtimeEnvironment, plan, &failure),
      "build_remote_bootstrap_plan_worker");
  suite.expect(failure.size() == 0, "build_remote_bootstrap_plan_worker_clears_failure");
  ProdigyRemoteBootstrapPlan workerPlan = plan;

  ProdigyPersistentBootState workerBootState = {};
  suite.expect(parseProdigyPersistentBootStateJSON(plan.bootJSON, workerBootState, &failure), "plan_boot_json_worker_parses");
  suite.expect(workerBootState.bootstrapConfig.nodeRole == ProdigyBootstrapNodeRole::neuron, "plan_boot_json_worker_node_role");
  suite.expect(stringContains(workerPlan.installCommand, "systemctl restart prodigy && python3 -c") == false, "plan_install_command_skips_control_socket_wait_for_worker");
  suite.expect(stringContains(workerPlan.installCommand, expectedPlanDiagnosticsNeedle.c_str()) == false, "plan_install_command_skips_socket_diagnostics_for_worker");

  ProdigyPersistentLocalBrainState workerTransportState = {};
  suite.expect(parseProdigyPersistentLocalBrainStateJSON(plan.transportTLSJSON, workerTransportState, &failure), "plan_transport_tls_json_worker_parses");
  suite.expect(workerTransportState.ownerClusterUUID == request.clusterUUID, "plan_transport_tls_json_worker_owner_cluster_uuid");
  suite.expect(workerTransportState.transportTLSConfigured(), "plan_transport_tls_json_worker_configured");
  suite.expect(workerTransportState.canMintTransportTLS() == false, "plan_transport_tls_json_worker_no_mint_authority");
  suite.expect(workerTransportState.transportTLS.clusterRootKeyPem.size() == 0, "plan_transport_tls_json_worker_no_root_key");
  const ClusterMachine *workerTransportMachine = findMachineByCloudID(workerBootState.initialTopology, workerTarget.cloud.cloudID);
  suite.expect(workerTransportMachine != nullptr, "plan_transport_tls_worker_topology_machine_found");
  if (workerTransportMachine != nullptr)
  {
    suite.expect(workerTransportMachine->uuid == workerTransportState.uuid, "plan_transport_tls_worker_uuid_matches_topology");
  }
  X509 *workerTransportCert = VaultPem::x509FromPem(workerTransportState.transportTLS.localCertPem);
  uint128_t workerTransportCertUUID = 0;
  suite.expect(Vault::extractTransportCertificateUUID(workerTransportCert, workerTransportCertUUID), "plan_transport_tls_worker_leaf_uuid_extracts");
  suite.expect(workerTransportCertUUID == workerTransportState.uuid, "plan_transport_tls_worker_leaf_uuid_matches");
  if (workerTransportCert)
  {
    X509_free(workerTransportCert);
  }

  AddMachines invalidRequest = request;
  invalidRequest.controlSocketPath.clear();
  suite.expect(
      prodigyBuildRemoteBootstrapPlan(target, invalidRequest, topology, runtimeEnvironment, plan, &failure) == false,
      "reject_missing_control_socket_path");
  suite.expect(failure.equals("addMachines controlSocketPath required"_ctv), "reject_missing_control_socket_path_failure");

  invalidRequest = request;
  invalidRequest.remoteProdigyPath.clear();
  suite.expect(
      prodigyBuildRemoteBootstrapPlan(target, invalidRequest, topology, runtimeEnvironment, plan, &failure) == false,
      "reject_missing_remote_prodigy_path");
  suite.expect(failure.equals("addMachines remoteProdigyPath required"_ctv), "reject_missing_remote_prodigy_path_failure");

  for (const char *path : {"/opt/prodigy/../outside", "opt/prodigy", "/opt//prodigy", "/opt/./prodigy", "/opt/prodigy/", "/", "/opt/.."})
  {
    invalidRequest = request;
    invalidRequest.remoteProdigyPath.assign(path);
    std::string name = std::string("reject_noncanonical_remote_prodigy_path ") + path;
    suite.expect(prodigyBuildRemoteBootstrapPlan(target, invalidRequest, topology, runtimeEnvironment, plan, &failure) == false &&
                     stringContains(failure, "remoteProdigyPath must be a canonical absolute path"),
                 name.c_str());
  }

  for (const char *path : {"/var/lib/prodigy/ssh/../../../../root/.ssh/authorized_keys", "relative/bootstrap_ed25519", "/var/lib/prodigy/ssh//bootstrap_ed25519", "/var/lib/prodigy/ssh/"})
  {
    invalidRequest = request;
    invalidRequest.bootstrapSshPrivateKeyPath.assign(path);
    std::string name = std::string("reject_noncanonical_bootstrap_ssh_private_key_path ") + path;
    suite.expect(prodigyBuildRemoteBootstrapPlan(target, invalidRequest, topology, runtimeEnvironment, plan, &failure) == false &&
                     stringContains(failure, "bootstrapSshPrivateKeyPath must be a canonical absolute path"),
                 name.c_str());
  }

  {
    // Operators may place the bootstrap key and install root anywhere canonical.
    AddMachines customRequest = request;
    customRequest.bootstrapSshPrivateKeyPath.assign("/etc/prodigy/keys/ops_bootstrap_ed25519"_ctv);
    ProdigyRemoteBootstrapPlan customPlan = {};
    suite.expect(prodigyBuildRemoteBootstrapPlan(target, customRequest, topology, runtimeEnvironment, customPlan, &failure),
                 "accept_custom_canonical_bootstrap_ssh_private_key_path");
    expectStringEqual(suite, customPlan.remoteBootstrapSSHPrivateKeyPath, "/etc/prodigy/keys/ops_bootstrap_ed25519"_ctv,
                      "custom_bootstrap_ssh_private_key_path_preserved");
  }

  ClusterMachine noSSHAddress = target;
  noSSHAddress.addresses.privateAddresses.clear();
  noSSHAddress.addresses.publicAddresses.clear();
  String noSSHAddressLabel = {};
  noSSHAddress.renderIdentityLabel(noSSHAddressLabel);
  suite.expect(
      prodigyBuildRemoteBootstrapPlan(noSSHAddress, request, topology, runtimeEnvironment, plan, &failure) == false,
      "reject_missing_ssh_address");
  String expectedMissingSSHAddressFailure = {};
  expectedMissingSSHAddressFailure.snprintf<"machine '{}' has no ssh address"_ctv>(noSSHAddressLabel);
  suite.expect(failure.equals(expectedMissingSSHAddressFailure), "reject_missing_ssh_address_failure");

  ClusterMachine noSSHKey = target;
  noSSHKey.ssh.privateKeyPath.clear();
  suite.expect(
      prodigyBuildRemoteBootstrapPlan(noSSHKey, request, topology, runtimeEnvironment, plan, &failure),
      "allow_missing_ssh_private_key_with_bootstrap_key_package");
  suite.expect(failure.size() == 0, "allow_missing_ssh_private_key_with_bootstrap_key_package_clears_failure");
  suite.expect(plan.ssh.privateKeyPath.size() == 0, "plan_preserves_missing_ssh_private_key_with_bootstrap_key_package");
  suite.expect(plan.bootstrapSshKeyPackage == request.bootstrapSshKeyPackage, "plan_uses_bootstrap_key_package_when_ssh_private_key_missing");

  ClusterMachine noSSHHostKey = target;
  noSSHHostKey.ssh.hostPublicKeyOpenSSH.clear();
  String noSSHHostKeyLabel = {};
  noSSHHostKey.renderIdentityLabel(noSSHHostKeyLabel);
  suite.expect(
      prodigyBuildRemoteBootstrapPlan(noSSHHostKey, request, topology, runtimeEnvironment, plan, &failure) == false,
      "reject_missing_ssh_host_public_key");
  String expectedMissingSSHHostKeyFailure = {};
  expectedMissingSSHHostKeyFailure.snprintf<"machine '{}' has no ssh.hostPublicKeyOpenSSH"_ctv>(noSSHHostKeyLabel);
  suite.expect(failure.equals(expectedMissingSSHHostKeyFailure), "reject_missing_ssh_host_public_key_failure");

  invalidRequest = request;
  invalidRequest.bootstrapSshKeyPackage.clear();
  String noSSHKeyLabel = {};
  noSSHKey.renderIdentityLabel(noSSHKeyLabel);
  suite.expect(
      prodigyBuildRemoteBootstrapPlan(noSSHKey, invalidRequest, topology, runtimeEnvironment, plan, &failure) == false,
      "reject_missing_ssh_private_key_without_bootstrap_key_package");
  String expectedMissingSSHKeyFailure = {};
  expectedMissingSSHKeyFailure.snprintf<"machine '{}' has no sshPrivateKeyPath"_ctv>(noSSHKeyLabel);
  suite.expect(failure.equals(expectedMissingSSHKeyFailure), "reject_missing_ssh_private_key_without_bootstrap_key_package_failure");

  invalidRequest = request;
  invalidRequest.clusterUUID = 0;
  suite.expect(
      prodigyBuildRemoteBootstrapPlan(target, invalidRequest, topology, runtimeEnvironment, plan, &failure) == false,
      "reject_missing_cluster_uuid");
  suite.expect(failure.equals("addMachines clusterUUID required"_ctv), "reject_missing_cluster_uuid_failure");

  ProdigyRemoteBootstrapPlan executePlan = {};
  executePlan.ssh.address.assign("203.0.113.250"_ctv);
  executePlan.ssh.port = 22;
  executePlan.ssh.user.assign("root"_ctv);
  executePlan.ssh.privateKeyPath.assign("/tmp/nonexistent-prodigy-test-key"_ctv);
  executePlan.localBundlePath.assign("/tmp/nonexistent-prodigy-test.bundle.tar.zst"_ctv);
  executePlan.connectRetryBudgetMs = 1;
  suite.expect(
      prodigyExecuteRemoteBootstrapPlan(executePlan, &failure) == false,
      "execute_remote_bootstrap_plan_rejects_missing_bundle_before_connect");
  String expectedMissingBundleFailure = {};
  expectedMissingBundleFailure.assign("bundle sha256 sidecar is not readable: /tmp/nonexistent-prodigy-test.bundle.tar.zst.sha256"_ctv);
  suite.expect(
      failure.equals(expectedMissingBundleFailure),
      "execute_remote_bootstrap_plan_missing_bundle_failure");

  if (suite.failed != 0)
  {
    basics_log("remote_bootstrap_unit failed=%d\n", suite.failed);
    return EXIT_FAILURE;
  }

  basics_log("remote_bootstrap_unit ok\n");
  return EXIT_SUCCESS;
}
