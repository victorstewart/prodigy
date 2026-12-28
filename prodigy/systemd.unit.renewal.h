#pragma once

#include <prodigy/machine.hardware.h>
#include <prodigy/remote.bootstrap.h>

#include <algorithm>
#include <exception>
#include <fcntl.h>
#include <functional>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

// An update replaces the install root, but only a remote install writes the
// systemd unit. So Prodigy itself brings the unit that started it to this
// release's text. It replaces only text that a release wrote: whatever an
// operator changed stays. It never asks systemd to start, stop or restart
// anything, so the new text counts from the next start.
class ProdigySystemdUnitRenewal {
public:

  enum class Result : uint8_t {
    notManaged, // systemd did not start this process from this file
    current,
    renewed,
    kept, // not a text that a release wrote
    failed
  };

  // Runs systemctl with these arguments; false when it fails.
  using Systemctl = std::function<bool(const String& arguments, String& output)>;

  static constexpr auto unitPath = "/etc/systemd/system/prodigy.service"_ctv;

  // What differs between two machines' units of one release.
  struct Installation {
    String binary;
    String libraries;
    String controlSocketDirectory;
  };

  // Reads the installation from the unit and returns the digest of the unit's
  // text without it, or an empty digest for a text no release can have written.
  static String digest(const String& unit, Installation& installation)
  {
    std::string text(reinterpret_cast<const char *>(unit.data()), unit.size());
    installation = {};
    const std::string binary = lineAfter(text, "\nExecStart="), libraries = lineAfter(text, "\nEnvironment=LD_LIBRARY_PATH="),
                      directories = lineAfter(text, makeDirectories);
    const std::string sockets = directories.substr(0, directories.find(' '));
    const size_t slash = binary.rfind('/');
    String hex = {};
    if (slash == std::string::npos || slash == 0 || libraries.empty() || sockets.empty()) return hex;
    installation.binary.assign(binary.c_str());
    installation.libraries.assign(libraries.c_str());
    installation.controlSocketDirectory.assign(sockets.c_str());

    const std::string root = binary.substr(0, slash), parent = root.substr(0, std::max<size_t>(root.rfind('/'), 1));
    replace(text, std::string(makeDirectories) + sockets + " ", std::string(makeDirectories) + "@SOCKETS@ ");
    replace(text, root, "@ROOT@");
    replace(text, "sync -f '\"'\"'" + parent + "'\"'\"'", "sync -f '\"'\"'@PARENT@'\"'\"'");
    // A development build names its own ingress program.
    replace(text, "/host.ingress.router.dev.ebpf.o", "/host.ingress.router.ebpf.o");
    String normalized = {};
    normalized.assign(text.c_str());
    (void)prodigyComputeSHA256Hex(normalized, hex);
    return hex;
  }

  // Every text that a release wrote, oldest first. A change to
  // renderProdigySystemdUnit adds its digest here: without it, the next
  // release would take this one's units for an operator's.
  static bool writtenByARelease(const String& digest)
  {
    static constexpr std::string_view digests[] = {
        "08f7a0e89485f10b73f4ebe82181e00013701ef8105f9fbbb6d7da9bbddf548b",
        "bbe5e46c0534244192ef9da741f831dfb751cdfb1342e1793cdca64fdc4138f6",
        "22d93eabed793fbda63c2f6aa55c5612b1bbcfe211216646a1fec5cd69f67b49",
        "ee61c13c9072baff22e0385d25179de5df243108caa08450611a3f1b05f8415e",
        "cae312f7f07cda424c002e868138cb85d277e27615e160a836bc4c1a96d0ebb5",
        "ff3927a32b69433871170008027c18e9f9c169a27884fcd176059926f7aaba76",
        "68e511eb8f7ff4bc628259fad8fd412b90bba8e2cd00f03c595ab4c26de28df4",
        "0da89882ee32baedecdb4b546465f04db39108ffbe102c303d8c80d20a051b75",
        "458ce36b6e7ba7b1ed8d27879a18b09e4806c65dc4a9b238c955a397c39a8aba",
        "3be98a5b5938a61cfc937b01b8d29f20e6bead255563eb9b9b12753a664ab130",
        "218280d459dad0ecd4631aa496991eb4235dd2f81314b0205af8347252b0330f",
    };
    const std::string_view given(reinterpret_cast<const char *>(digest.data()), digest.size());
    return std::find(std::begin(digests), std::end(digests), given) != std::end(digests);
  }

  // Blocking. `executable` is this process's binary; `detail` says why a unit
  // was kept or could not be renewed.
  static Result renew(const String& path, const String& executable, pid_t process, const Systemctl& systemctl, String& detail)
  {
    detail.clear();
    String unitFile = {};
    unitFile.assign(path);
    struct stat seen = {};
    if (::lstat(unitFile.c_str(), &seen) != 0) return Result::notManaged;

    String properties = {};
    if (systemctl("show --property=MainPID,FragmentPath,NeedDaemonReload prodigy.service"_ctv, properties) == false) return Result::notManaged;
    const std::string shown = "\n" + std::string(reinterpret_cast<const char *>(properties.data()), properties.size()) + "\n";
    if (lineAfter(shown, "\nMainPID=") != std::to_string(process) || lineAfter(shown, "\nFragmentPath=") != unitFile.c_str())
      return Result::notManaged;

    String installRoot = {};
    if (prodigyExecutableInstallRootPathIsValid(executable, installRoot, &detail) == false) return Result::failed;
    // An installer holds this lock while it writes its own unit.
    ProdigyBundleArtifactFD lock;
    if (prodigyLockInstallRoot(installRoot, prodigyInstallRootLockWaitSeconds * 1000, lock) == ProdigyInstallRootLock::busy)
    {
      detail.assign("another install holds the install root"_ctv);
      return Result::failed;
    }

    String unit = {}, wanted = {};
    Installation installation = {};
    if (S_ISREG(seen.st_mode) == false || read(unitFile, seen, unit) == false)
    {
      detail.assign("it is not a regular file"_ctv);
      return Result::kept;
    }
    if (writtenByARelease(digest(unit, installation)) == false || installation.binary.equals(executable) == false)
    {
      detail.assign("it differs from what this and earlier releases wrote"_ctv);
      return Result::kept;
    }
    renderProdigySystemdUnit(installation.binary, installation.libraries, installation.controlSocketDirectory, wanted);
    const bool renewed = unit.equals(wanted) == false;
    if (renewed && write(unitFile, seen, wanted, detail) == false) return Result::failed;
    // An earlier renewal can have ended before systemd read the file.
    if (renewed || lineAfter(shown, "\nNeedDaemonReload=") == "yes")
    {
      String ignored = {};
      if (systemctl("daemon-reload"_ctv, ignored) == false)
      {
        detail.assign("systemd did not read the new file yet"_ctv);
        return Result::failed;
      }
    }
    return renewed ? Result::renewed : Result::current;
  }

  // Off the Ring: systemctl and the disk can take their time.
  static void start(void)
  {
    String executable = {};
    if (prodigyResolveCurrentExecutablePath(executable) == false) return;
    std::thread([executable = std::move(executable), process = ::getpid()] {
      try
      {
        String detail = {};
        const Result result = renew(unitPath, executable, process, runSystemctl, detail);
        if (result == Result::renewed)
          std::fprintf(stderr, "prodigy.service now has this release's text; it counts from the next start\n");
        else if (result == Result::kept)
          std::fprintf(stderr, "prodigy.service was left as it is: %s\n", detail.c_str());
        else if (result == Result::failed)
          std::fprintf(stderr, "prodigy.service could not be renewed: %s\n", detail.c_str());
      } catch (const std::exception& error)
      {
        std::fprintf(stderr, "prodigy.service could not be renewed: %s\n", error.what());
      }
    }).detach();
  }

private:

  static constexpr const char *makeDirectories = "\nExecStartPre=/usr/bin/mkdir -p ";
  static constexpr off_t maximumUnitBytes = 64 * 1024;

  static std::string lineAfter(const std::string& text, std::string_view prefix)
  {
    const size_t at = text.find(prefix);
    if (at == std::string::npos) return {};
    const size_t begin = at + prefix.size();
    return text.substr(begin, text.find('\n', begin) - begin);
  }

  static void replace(std::string& text, const std::string& from, const std::string& to)
  {
    for (size_t at = text.find(from); at != std::string::npos; at = text.find(from, at + to.size())) text.replace(at, from.size(), to);
  }

  static bool sameFile(const struct stat& left, const struct stat& right)
  {
    return left.st_dev == right.st_dev && left.st_ino == right.st_ino && left.st_size == right.st_size && left.st_mtime == right.st_mtime;
  }

  static bool read(String& path, struct stat& seen, String& unit)
  {
    ProdigyBundleArtifactFD file;
    file = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (file < 0 || ::fstat(file, &seen) != 0 || S_ISREG(seen.st_mode) == false || seen.st_size > maximumUnitBytes) return false;
    char buffer[4096];
    for (;;)
    {
      const ssize_t got = ::read(file, buffer, sizeof(buffer));
      if (got < 0 && errno == EINTR) continue;
      if (got < 0) return false;
      if (got == 0) return true;
      unit.append(buffer, uint64_t(got));
    }
  }

  // Whoever reads the path sees the old file or the whole new one. Removing a
  // cluster deletes the temporary name too.
  static bool write(String& path, const struct stat& seen, const String& unit, String& detail)
  {
    String temporary = {}, directory = {};
    temporary.assign(path);
    temporary.append(".tmp"_ctv);
    prodigyDirname(path, directory);
    (void)::unlink(temporary.c_str());
    ProdigyBundleArtifactFD file, parent;
    file = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    struct stat now = {};
    const bool written = file >= 0 && ::fchown(file, seen.st_uid, seen.st_gid) == 0 && ::fchmod(file, seen.st_mode & 07777) == 0 &&
                         prodigyWriteSelfExecBundleRecordAll(file, unit) && ::fsync(file) == 0 &&
                         ::lstat(path.c_str(), &now) == 0 && sameFile(now, seen) && ::rename(temporary.c_str(), path.c_str()) == 0;
    if (written == false)
    {
      detail.snprintf<"the new file could not be written: {}"_ctv>(String(strerror(errno)));
      if (file >= 0) (void)::unlink(temporary.c_str());
      return false;
    }
    parent = ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (parent >= 0) (void)::fsync(parent);
    return true;
  }

  static bool runSystemctl(const String& arguments, String& output)
  {
    // The host's systemctl must not load the libraries of the bundle.
    String command = {};
    command.assign("unset LD_LIBRARY_PATH; exec timeout -k 5 30 systemctl "_ctv);
    command.append(arguments);
    return prodigyRunBlockingLocalCommandCaptureStdout(command, output, nullptr, nullptr, 37000);
  }
};
