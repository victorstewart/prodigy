#pragma once

#include <prodigy/mothership/mothership.cluster.registry.h>
#include <prodigy/dev/tests/prodigy_test_ssh_keys.h>
#include <prodigy/dev/tests/test_signal.h>
#include <services/debug.h>
#include <services/filesystem.h>

#include <cstdio>
#include <filesystem>
#include <initializer_list>
#include <map>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static uint16_t reserveLoopbackPort(void)
{
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
  {
    return 0;
  }

  sockaddr_in address = {};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0)
  {
    ::close(fd);
    return 0;
  }

  sockaddr_in bound = {};
  socklen_t boundSize = sizeof(bound);
  bool okay = ::getsockname(fd, reinterpret_cast<sockaddr *>(&bound), &boundSize) == 0;
  ::close(fd);
  return okay ? ntohs(bound.sin_port) : 0;
}

// A real sshd on loopback that accepts the test client key.
class ScopedControlSSHD {
public:

  String root = {};
  String hostPublicKeyOpenSSH = {};
  String failure = {};
  uint16_t port = 0;
  std::vector<pid_t> pids;
  std::map<std::string, String> machineHostKeys; // with ownHostKeys, by address
  String logPath = {};

  // A remote-unix case that fails prints sshd's own account of the session.
  void printLogIf(bool failed, const char *caseName) const
  {
    if (failed == false || logPath.size() == 0) return;
    String log = {};
    Filesystem::openReadAtClose(-1, logPath, log);
    std::fprintf(stderr, "sshd log after %s failed:\n%.*s\n", caseName, int(log.size()), reinterpret_cast<const char *>(log.data()));
    std::fflush(stderr);
  }

  String authorizedKeysPath = {};
  String newcomerKeysPath = {};

  // Listens on the first address given, or 127.0.0.1, and on every other one.
  // With a forced command, no command that a client asks for is ever run.
  // The newcomer is an address with authorized keys of its own. With
  // ownHostKeys each address is a machine with a host key of its own.
  ScopedControlSSHD(std::initializer_list<const char *> listenAddresses = {"127.0.0.1"}, const char *forcedCommand = nullptr, const char *newcomer = nullptr, bool ownHostKeys = false)
  {
    char scratch[] = "/tmp/prodigy-mothership-unix-sshd-XXXXXX";
    char *created = ::mkdtemp(scratch);
    if (created == nullptr)
    {
      failure.assign("failed to create sshd fixture directory"_ctv);
      return;
    }
    root.assign(created);

    String sshdPath = {};
    for (const char *candidate : {"/usr/sbin/sshd", "/usr/bin/sshd"})
    {
      if (::access(candidate, X_OK) == 0)
      {
        sshdPath.assign(candidate);
        break;
      }
    }
    if (sshdPath.size() == 0 || prodigyReadBootstrapSSHPublicKey(prodigyTestSSHDHostPrivateKeyPath(), hostPublicKeyOpenSSH, &failure) == false)
    {
      if (failure.size() == 0)
      {
        failure.assign("sshd fixture executable unavailable"_ctv);
      }
      return;
    }

    port = reserveLoopbackPort();
    if (port == 0)
    {
      failure.assign("failed to reserve sshd fixture port"_ctv);
      return;
    }

    String hostKeyPath = {};
    String pidPath = {};
    String configPath = {};
    hostKeyPath.snprintf<"{}/host_ed25519_key"_ctv>(root);
    authorizedKeysPath.snprintf<"{}/authorized_keys"_ctv>(root);
    pidPath.snprintf<"{}/sshd.pid"_ctv>(root);
    logPath.snprintf<"{}/sshd.log"_ctv>(root);
    configPath.snprintf<"{}/sshd_config"_ctv>(root);
    std::error_code copyError = {};
    std::filesystem::copy_file(
        std::filesystem::path(prodigyTestSSHDHostPrivateKeyPath().c_str()),
        std::filesystem::path(hostKeyPath.c_str()),
        std::filesystem::copy_options::overwrite_existing,
        copyError);
    if (copyError || ::chmod(hostKeyPath.c_str(), 0600) != 0)
    {
      failure.assign("failed to prepare sshd fixture host key"_ctv);
      return;
    }
    newcomerKeysPath.snprintf<"{}/newcomer_keys"_ctv>(root);
    for (String *keysPath : {&authorizedKeysPath, &newcomerKeysPath})
    {
      copyError.clear();
      std::filesystem::copy_file(
          std::filesystem::path(prodigyTestClientSSHPublicKeyPath().c_str()),
          std::filesystem::path(keysPath->c_str()),
          std::filesystem::copy_options::overwrite_existing,
          copyError);
      if (copyError || ::chmod(keysPath->c_str(), 0600) != 0)
      {
        failure.assign("failed to prepare sshd fixture authorized keys"_ctv);
        return;
      }
    }
    std::vector<std::vector<const char *>> servers = {listenAddresses};
    if (ownHostKeys)
    {
      servers.clear();
      for (const char *address : listenAddresses) servers.push_back({address});
    }
    for (const std::vector<const char *>& addresses : servers)
    {
      if (ownHostKeys)
      {
        String generate = {};
        hostKeyPath.snprintf<"{}/{}_ed25519_key"_ctv>(root, String(addresses[0]));
        generate.snprintf<"ssh-keygen -q -t ed25519 -N '' -C '' -f {}"_ctv>(hostKeyPath);
        if (std::system(generate.c_str()) != 0 || prodigyReadBootstrapSSHPublicKey(hostKeyPath, machineHostKeys[addresses[0]], &failure) == false)
        {
          if (failure.size() == 0) failure.assign("failed to generate a host key for the sshd fixture"_ctv);
          return;
        }
        pidPath.snprintf<"{}/{}.pid"_ctv>(root, String(addresses[0]));
        configPath.snprintf<"{}/{}_config"_ctv>(root, String(addresses[0]));
      }
      String config = {};
      // With UsePAM no, OpenSSH rejects any account whose shadow password starts
      // with "!" ("User root not allowed because account is locked"), even for
      // public-key auth. Hosts that lock root's password would then fail every
      // fixture login, so leave account checks to PAM, as the remote bootstrap
      // unit's sshd fixture already does.
      config.snprintf<"Port {itoa}\nHostKey {}\nPidFile {}\nPermitRootLogin yes\nPubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nChallengeResponseAuthentication no\nUsePAM yes\nStrictModes no\nAuthorizedKeysFile {}\nAllowStreamLocalForwarding yes\nLogLevel VERBOSE\n"_ctv>(
          uint64_t(port),
          hostKeyPath,
          pidPath,
          authorizedKeysPath);
      for (const char *address : addresses) config.snprintf_add<"ListenAddress {}\n"_ctv>(String(address));
      if (forcedCommand != nullptr) config.snprintf_add<"ForceCommand {}\n"_ctv>(String(forcedCommand));
      if (newcomer != nullptr) config.snprintf_add<"Match LocalAddress {}\nAuthorizedKeysFile {}\n"_ctv>(String(newcomer), newcomerKeysPath);
      if (Filesystem::openWriteAtClose(-1, configPath, config) < 0)
      {
        failure.assign("failed to write sshd fixture config"_ctv);
        return;
      }

      const pid_t pid = ::fork();
      if (pid == 0)
      {
        execl(sshdPath.c_str(), sshdPath.c_str(), "-D", "-e", "-f", configPath.c_str(), "-E", logPath.c_str(), nullptr);
        _exit(127);
      }
      if (pid < 0)
      {
        failure.assign("failed to fork sshd fixture"_ctv);
        return;
      }
      pids.push_back(pid);
      if (awaitServer(addresses[0], pid) == false) return;
    }
  }

  bool awaitServer(const char *listenAddress, pid_t pid)
  {
    for (uint32_t attempt = 0; attempt < 60; ++attempt)
    {
      int fd = ::socket(AF_INET, SOCK_STREAM, 0);
      sockaddr_in address = {};
      address.sin_family = AF_INET;
      address.sin_port = htons(port);
      address.sin_addr.s_addr = ::inet_addr(listenAddress);
      bool ready = fd >= 0 && ::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0;
      if (fd >= 0)
      {
        ::close(fd);
      }
      if (ready)
      {
        return true;
      }
      ::usleep(50 * 1000);
    }
    // Say why: whether sshd exited, and what it logged.
    int status = 0;
    const pid_t reaped = ::waitpid(pid, &status, WNOHANG);
    if (reaped == pid)
    {
      std::erase(pids, pid);
    }
    String log = {};
    Filesystem::openReadAtClose(-1, logPath, log);
    failure.snprintf<"sshd fixture did not become ready on port {itoa} exited={itoa} status={itoa} log={}"_ctv>(
        uint64_t(port), uint64_t(reaped > 0), uint64_t(status), log);
    return false;
  }

  ~ScopedControlSSHD()
  {
    for (const pid_t pid : pids)
    {
      (void)prodigyTestKill(pid, SIGTERM);
      (void)::waitpid(pid, nullptr, 0);
    }
    if (root.size() > 0)
    {
      std::error_code ignored = {};
      std::filesystem::remove_all(std::filesystem::path(root.c_str()), ignored);
    }
  }

  bool ready(void) const
  {
    return pids.empty() == false && failure.size() == 0;
  }
};
