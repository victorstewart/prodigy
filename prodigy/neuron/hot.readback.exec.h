#pragma once

// A deliberately narrow, pre-publication executor for Hot's qualified
// retained-store reader.  It has no Ring, Neuron, network, or application
// control socket dependency: the caller supplies an already materialized and
// verified artifact root plus a private reflink clone.

#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <string_view>
#include <prodigy/neuron/hot.readback.receipt.h>

class HotRetainedStoreReadbackExecutor {
public:
  static bool run(const String& artifactRoot, const String& disposableClone,
                  uint32_t executionUID, uint32_t executionGID, String& stdoutReceipt,
                  HotRetainedStoreReadback& parsedReceipt,
                  String *failureReport = nullptr)
  {
    auto fail = [&](const char *message) { if (failureReport) failureReport->assign(message); return false; };
    stdoutReceipt.clear();
    parsedReceipt = {};
    if (executionUID == 0 || executionGID == 0 || artifactRoot.size() == 0 || artifactRoot[0] != '/' || disposableClone.size() == 0 || disposableClone[0] != '/')
      return fail("Hot readback requires absolute artifact and clone paths");
    String rootPath = artifactRoot;
    String clonePath = disposableClone;
    const char* rootName = rootPath.c_str();
    const char* cloneName = clonePath.c_str();
    struct stat root = {}, clone = {};
    if (lstat(rootName, &root) != 0 || !S_ISDIR(root.st_mode) ||
        lstat(cloneName, &clone) != 0 || !S_ISDIR(clone.st_mode) ||
        clone.st_uid != uid_t(executionUID) || clone.st_gid != gid_t(executionGID)) return fail("Hot readback artifact or clone is unsafe");
    String binary;
    binary.assign(artifactRoot); binary.append("/root/hot.database"_ctv);
    if (lstat(binary.c_str(), &root) != 0 || !S_ISREG(root.st_mode) || (root.st_mode & 0111) == 0)
      return fail("Hot readback executable is unavailable");

    String storage;
    storage.assign(artifactRoot);
    storage.append("/storage"_ctv);
    const char* mountName = storage.c_str();
    struct stat mountTarget = {};
    if (lstat(mountName, &mountTarget) != 0 || !S_ISDIR(mountTarget.st_mode))
      return fail("Hot readback artifact storage mountpoint is unavailable");

    int pipefd[2] = {-1, -1};
    if (pipe2(pipefd, O_CLOEXEC) != 0) return fail("Hot readback pipe creation failed");
    pid_t child = fork();
    if (child < 0) { close(pipefd[0]); close(pipefd[1]); return fail("Hot readback fork failed"); }
    if (child == 0)
    {
      close(pipefd[0]);
      if (dup2(pipefd[1], STDOUT_FILENO) < 0 || dup2(pipefd[1], STDERR_FILENO) < 0) _exit(125);
      close(pipefd[1]);
      if (unshare(CLONE_NEWNS | CLONE_NEWNET) != 0 || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) != 0)
        _exit(125);
      // The readback command may recover a dirty WAL and create an HSE pidfile.
      // Its writable capability is confined to this disposable reflink in a
      // private mount namespace.
      if (mount(cloneName, mountName, nullptr, MS_BIND, nullptr) != 0 ||
          chroot(rootName) != 0 || chdir("/") != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
          setgroups(0, nullptr) != 0 || setresgid(gid_t(executionGID), gid_t(executionGID), gid_t(executionGID)) != 0 ||
          setresuid(uid_t(executionUID), uid_t(executionUID), uid_t(executionUID)) != 0)
        _exit(125);
      // The mounted database is a disposable reflink. HSE may recover a WAL
      // and create a pidfile there. Never give it the canonical stopped home.
      close(STDIN_FILENO);
      if (syscall(SYS_close_range, 3u, ~0u, 0u) != 0) _exit(125);
      char *const argv[] = {const_cast<char *>("/root/hot.database"), const_cast<char *>("--readback-retained-store"),
                            const_cast<char *>("/storage/kvdb"), nullptr};
      char *const env[] = {const_cast<char *>("PATH=/usr/bin:/bin"), nullptr};
      execve(argv[0], argv, env);
      _exit(126);
    }
    close(pipefd[1]);
    bool exited = false;
    auto terminate = [&] {
      close(pipefd[0]);
      if (!exited) {
        kill(child, SIGKILL);
        while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
      }
    };
    const int flags = fcntl(pipefd[0], F_GETFL, 0);
    if (flags < 0 || fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK) != 0) {
      terminate();
      return fail("Hot readback pipe could not be bounded");
    }
    constexpr size_t maximumReceiptBytes = 4096;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    int status = 0;
    bool closed = false;
    while (!exited || !closed) {
      char bytes[512];
      const ssize_t n = read(pipefd[0], bytes, sizeof(bytes));
      if (n > 0) {
        if (stdoutReceipt.size() + uint64_t(n) > maximumReceiptBytes) {
          terminate();
          return fail("Hot readback output exceeds its bound");
        }
        stdoutReceipt.append(bytes, uint64_t(n));
      } else if (n == 0) closed = true;
      else if (errno != EAGAIN && errno != EINTR) {
        terminate();
        return fail("Hot readback output failed");
      }
      if (!exited) {
        const pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited < 0 && errno != EINTR) {
          close(pipefd[0]);
          return fail("Hot readback child status unavailable");
        }
        exited = waited == child;
      }
      if (exited && closed) break;
      if (std::chrono::steady_clock::now() >= deadline) {
        if (exited) close(pipefd[0]); else terminate();
        return fail("Hot readback timed out");
      }
      if (n <= 0) {
        pollfd event = {closed ? -1 : pipefd[0], POLLIN, 0};
        (void)poll(&event, 1, 25);
      }
    }
    close(pipefd[0]);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return fail("Hot readback child failed");
    return parseHotRetainedStoreReadback(stdoutReceipt, parsedReceipt) ||
        fail("Hot readback child returned an incomplete receipt");
  }
};
