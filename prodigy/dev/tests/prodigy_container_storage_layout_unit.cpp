#include <networking/includes.h>
#include <services/debug.h>

#include <prodigy/neuron/container.storage.backing.h>
#include <prodigy/neuron/container.storage.layout.h>
#include <prodigy/neuron/container.btrfs.grow.h>
#define PRODIGY_STORAGE_OWNERSHIP_TESTING 1
#include <prodigy/neuron/container.storage.ownership.h>
#include <prodigy/neuron/container.receive.h>
#include <prodigy/storage.usage.h>
#include <atomic>
#include <chrono>
#include <fstream>
#include <span>
#include <string_view>
#include <thread>
#include <linux/capability.h>
#include <prodigy/dev/tests/test_btrfs_fixture.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <prodigy/dev/tests/test_scratch.h>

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
      std::fprintf(stderr, "FAIL: %s\n", name);
      failed += 1;
    }
  }
};

static MachineDiskHardwareProfile makeDisk(const char *mountPath)
{
  MachineDiskHardwareProfile disk = {};
  disk.mountPath.assign(mountPath);
  return disk;
}

static void receiveLockTests(TestSuite& suite)
{
  std::string path = prodigyTestScratchTemplate("prodigy-receive-lock-XXXXXX");
  suite.expect(mkdtemp(path.data()) != nullptr, "receive lock fixture");
  if (suite.failed) return;
  ProdigyBundleArtifactFD inherited, contender;
  contender = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  {
    ProdigyBundleArtifactFD store;
    store = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ProdigyReceive::ExclusiveLock lock(store);
    // As with a clone before exec, this descriptor keeps the same open file
    // description alive after the worker closes its own descriptor.
    inherited = fcntl(store, F_DUPFD_CLOEXEC, 0);
    suite.expect(lock && inherited >= 0 && contender >= 0, "receiver holds shared description");
    suite.expect(!ProdigyReceive::ExclusiveLock(contender), "concurrent receiver excluded");
  }
  ProdigyReceive::ExclusiveLock next(contender);
  suite.expect(next && inherited >= 0, "next receive proceeds before startup child exec");
  suite.expect(!ProdigyReceive::ExclusiveLock(inherited), "new receiver owns exclusive lock");
  suite.expect(!rmdir(path.c_str()), "receive lock fixture removed");
}

static void storageOwnershipUnitTests(TestSuite& suite)
{
  if (geteuid() != 0) { basics_log("SKIP: storage ownership UID fixtures require root\n"); return; }
  std::string pathTemplate = prodigyTestScratchTemplate("prodigy-ownership-unit-XXXXXX");
  char *path = pathTemplate.data();
  char *created = mkdtemp(path);
  suite.expect(created != nullptr, "ownership fixture directory");
  if (!created) return;
  const auto root = std::filesystem::path(created);
  std::filesystem::create_directories(root / "source/kvdb");
  { std::ofstream out(root / "source/kvdb/value"); out << "persisted account bytes\n"; }
  std::filesystem::copy(root / "source", root / "copy", std::filesystem::copy_options::recursive);
  for (const char *tree : {"source", "copy"}) {
    int sparse = open((root / tree / "kvdb/sparse").c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    suite.expect(sparse >= 0 && !ftruncate(sparse, off_t(1) << 46) &&
                 pwrite(sparse, "retained", 8, off_t(1) << 40) == 8, "ownership creates sparse HSE-sized fixture");
    if (sparse >= 0) close(sparse);
    for (const auto& entry : std::filesystem::recursive_directory_iterator(root / tree)) {
      chown(entry.path().c_str(), 65535, 65535);
      chmod(entry.path().c_str(), entry.is_directory() ? 0700 : 0600);
    }
    chown((root / tree).c_str(), 131070, 131070);
    chmod((root / tree).c_str(), 0700);
  }
  int source = open((root / "source").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  int copy = open((root / "copy").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  String error;
  ProdigyStorageOwnership::Tree before, after;
  suite.expect(ProdigyStorageOwnership::inspect(source, 131070, before, true, &error) && before.priorUID == 65535,
               "ownership recognizes new root and inherited private descendants");
  suite.expect(ProdigyStorageOwnership::normalize(copy, 65535, 131070, &error) &&
               ProdigyStorageOwnership::inspect(copy, 131070, after, true, &error) &&
               !after.priorUID && before.manifest == after.manifest,
               "ownership normalization preserves nested bytes and modes");
  struct stat original {};
  stat((root / "source/kvdb").c_str(), &original);
  suite.expect(original.st_uid == 65535 && (original.st_mode & 0777) == 0700,
               "ownership normalization leaves original source unchanged");
  symlink("/etc/passwd", (root / "copy/escape").c_str());
  lchown((root / "copy/escape").c_str(), 131071, 131072);
  chown((root / "copy/kvdb/value").c_str(), 131071, 131072);
  suite.expect(ProdigyStorageOwnership::inspect(copy, 131070, after, false, &error, true) && !after.priorUID,
               "ownership leaves already mapped multi-user application data alone");
  chown((root / "copy/kvdb/value").c_str(), 131070, 131070);
  suite.expect(!ProdigyStorageOwnership::inspect(copy, 131070, after, false, &error) &&
                   error.equal("storage ownership cannot move /storage/escape: only directories and regular files can change owner"_ctv),
               "ownership rejects symlink traversal during conversion and names the link");
  unlink((root / "copy/escape").c_str());
  chmod((root / "copy/kvdb/value").c_str(), 0666);
  suite.expect(!ProdigyStorageOwnership::inspect(copy, 131070, after, false, &error) &&
                   error.equal("storage ownership cannot move /storage/kvdb/value: it is writable by its group or by others"_ctv),
               "ownership rejects foreign-writable file and names it");
  chmod((root / "copy/kvdb/value").c_str(), 0600);

  // The same question asked of a tree in use, for the next owner.
  suite.expect(ProdigyStorageOwnership::transferable(copy, 196605, &error), "ownership accepts the storage of a running application");
  const auto named = root / "copy/kvdb/queue\n";
  mkfifo(named.c_str(), 0600);
  chown(named.c_str(), 131070, 131070);
  suite.expect(!ProdigyStorageOwnership::transferable(copy, 196605, &error) &&
                   error.equal("storage ownership cannot move /storage/kvdb/queue\\x0a: only directories and regular files can change owner"_ctv),
               "ownership refuses a named pipe without waiting for its writer");
  unlink(named.c_str());
  link((root / "copy/kvdb/value").c_str(), (root / "copy/kvdb/again").c_str());
  suite.expect(!ProdigyStorageOwnership::transferable(copy, 196605, &error) &&
                   std::string(error.c_str()).ends_with(": it has more than one hard link"), "ownership refuses a hard link while its owner runs");
  unlink((root / "copy/kvdb/again").c_str());
  {
    const int large = open((root / "copy/kvdb/large").c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    chown((root / "copy/kvdb/large").c_str(), 131070, 131070);
    suite.expect(large >= 0 && !ftruncate(large, off_t(9) << 30) && ProdigyStorageOwnership::transferable(copy, 196605, &error),
                 "ownership does not count holes as data");
    uint64_t room = ProdigyStorageOwnership::maximumLogicalBytes - (1U << 20), full = ProdigyStorageOwnership::maximumLogicalBytes;
    auto walk = [&](uint64_t& used) {
      return ProdigyStorageOwnership::walkExtents(large, off_t(9) << 30, used, [](off_t, off_t) { return true; });
    };
    suite.expect(pwrite(large, "data", 4, off_t(8) << 30) == 4 && walk(room) == nullptr && walk(full) &&
                     !std::strcmp(walk(full), "the storage holds more than 8 GiB of data"),
                 "ownership counts the data of a file against its bound");
    if (large >= 0) close(large);
    unlink((root / "copy/kvdb/large").c_str());
  }
  // A socket holds no data and dies with its process.
  {
    sockaddr_un address = {};
    address.sun_family = AF_UNIX;
    const auto socketPath = root / "copy/kvdb/control.sock";
    const int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    const bool named = socketPath.string().size() < sizeof(address.sun_path);
    if (named) std::strcpy(address.sun_path, socketPath.c_str());
    suite.expect(listener >= 0 && named && !bind(listener, (sockaddr *)&address, sizeof(address)) &&
                     !lchown(socketPath.c_str(), 131070, 131070), "ownership creates socket fixture");
    suite.expect(ProdigyStorageOwnership::transferable(copy, 196605, &error) &&
                     ProdigyStorageOwnership::inspect(copy, 196605, before, true, &error) &&
                     ProdigyStorageOwnership::normalize(copy, 131070, 196605, &error) &&
                     !std::filesystem::exists(std::filesystem::symlink_status(socketPath)) &&
                     ProdigyStorageOwnership::inspect(copy, 196605, after, true, &error) && !after.priorUID &&
                     before.manifest == after.manifest && ProdigyStorageOwnership::normalize(copy, 196605, 131070, &error),
                 "ownership leaves a socket behind and keeps the data");
    if (listener >= 0) close(listener);
  }
  chown((root / "copy/kvdb").c_str(), 196605, 196605);
  chown((root / "copy/kvdb/value").c_str(), 262140, 262140);
  suite.expect(!ProdigyStorageOwnership::inspect(copy, 131070, after, false, &error), "ownership rejects ambiguous predecessor identities");
  close(source); close(copy);
  std::filesystem::remove_all(root);
}
// A container with a runAsID owns its files as that one host user. first and
// second are two files below the top directory.
static void storageOwnershipRunAsTests(TestSuite& suite)
{
  if (geteuid() != 0) { basics_log("SKIP: storage ownership runAsID fixtures require root\n"); return; }
  std::string pattern = prodigyTestScratchTemplate("prodigy-ownership-run-as-XXXXXX");
  const char *created = mkdtemp(pattern.data());
  suite.expect(created != nullptr, "ownership runAsID fixture directory");
  if (!created) return;
  const auto root = std::filesystem::path(created);
  std::filesystem::create_directory(root / "db");
  for (const char *name : {"db/first", "second"}) std::ofstream(root / name) << "record\n";
  const int tree = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  constexpr uint32_t one = 65'535, two = 2 * one, three = 3 * one;
  constexpr const char *mixed = "it does not belong to the user that owns the rest of the storage";
  constexpr const char *stranger = "it belongs to a user this application did not run as";
  struct Case {
    const char *name;
    uint32_t top, first, second;
    uint16_t runAsID;
    int32_t previous;
    const char *refused = nullptr; // why the entry named by path is not taken
    const char *path = "/db";
    mode_t mode = 0600;
  };
  constexpr int32_t unknown = ProdigyStorageOwnership::Owners::unknown;
  const Case cases[] = {
      {"ownership moves a runAsID to its next host user", one + 1000, one + 1000, one + 1000, 1000, 1000},
      {"ownership moves container root to a runAsID", one, one, one, 1000, 0},
      {"ownership moves a runAsID to another runAsID", one + 1000, one + 1000, one + 1000, 2000, 1000},
      {"ownership moves a runAsID to container root", one + 1000, one + 1000, one + 1000, 0, 1000},
      {"ownership reads a lost previous runAsID off the top directory", one + 1000, one + 1000, one + 1000, 2000, unknown},
      {"ownership reads a lost previous runAsID for container root", one + 1000, one + 1000, one + 1000, 0, unknown},
      {"ownership does not count a later top directory as a second user", two + 1000, one + 1000, one + 1000, 1000, 1000},
      {"ownership does not count a later root's top directory as a second user", two, one, one, 0, 0},
      {"ownership moves files that two generations left unconverted", two + 1000, one + 1000, two + 1000, 1000, 1000},
      {"ownership moves root's files left below a runAsID", two + 1000, one, two + 1000, 1000, 1000},
      {"ownership moves both back to container root", two + 1000, one, two + 1000, 0, 1000},
      {"ownership moves files left below the container that runs on them", three + 1000, one + 1000, three + 1000, 1000, unknown},
      {"ownership takes shared mode bits between single users", one + 1000, one + 1000, one + 1000, 1000, 1000, nullptr, "", 0666},
      {"ownership refuses shared mode bits of container root", one, one, one, 1000, 0, "it is writable by its group or by others", "/db/first", 0666},
      {"ownership refuses a user the application did not run as", two + 1000, one + 3000, two + 1000, 1000, 1000, stranger},
      {"ownership takes that user once it is the next runAsID", two + 1000, one + 3000, two + 1000, 3000, 1000},
      {"ownership refuses a host user", one + 1000, 1000, one + 1000, 1000, 1000, mixed},
      {"ownership refuses the last host user below the containers", one, 65'534, one, 0, 0, mixed},
      {"ownership refuses another user of container root", one, one + 999, one + 999, 0, 0, mixed},
      {"ownership refuses another user of container root for a runAsID", one, one + 1000, one, 1000, 0, mixed},
      {"ownership refuses two generations of container root", two, one, two, 0, 0, mixed, "/second"},
      {"ownership refuses a top directory container root gave away", one + 999, one, one, 0, 0, mixed, ""},
  };
  for (const Case& each : cases)
  {
    chown(root.c_str(), each.top, each.top);
    for (const char *name : {"db", "db/first"}) chown((root / name).c_str(), each.first, each.first);
    chown((root / "second").c_str(), each.second, each.second);
    for (const char *name : {"db/first", "second"}) chmod((root / name).c_str(), each.mode);
    chmod((root / "db").c_str(), 0700);
    const ProdigyStorageOwnership::Owners owners(three + each.runAsID, each.runAsID, each.previous);
    String error, expected;
    if (each.refused) expected.snprintf<"storage ownership cannot move /storage{}: {}"_ctv>(String(each.path), String(each.refused));
    ProdigyStorageOwnership::Tree before, after;
    const bool taken = ProdigyStorageOwnership::transferable(tree, owners, &error);
    suite.expect(taken == !each.refused && error.equals(expected), each.name);
    if (!taken) continue;
    // Converted once, the storage is entirely the target's.
    suite.expect(ProdigyStorageOwnership::inspect(tree, owners, before, true, &error) &&
                     ProdigyStorageOwnership::normalize(tree, before.priorUID, owners, &error) &&
                     ProdigyStorageOwnership::inspect(tree, owners, after, true, &error) && !after.priorUID &&
                     before.manifest == after.manifest &&
                     ProdigyStorageOwnership::inspect(tree, owners, after, false, &error, true) && !after.priorUID,
                 each.name);
  }
  ProdigyStorageOwnership::Tree foreign;
  String error;
  for (const char *name : {"", "db", "db/first", "second"}) chown((root / name).c_str(), three + 1000, three + 1000);
  chown((root / "second").c_str(), three + 2000, three + 2000);
  suite.expect(ProdigyStorageOwnership::inspect(tree, {three + 1000, 1000}, foreign, false, &error, true) && foreign.priorUID,
               "ownership converts another user's files in the namespace of a runAsID");
  close(tree);
  std::filesystem::remove_all(root);
}
// A restart only asks who owns the files, whatever the application stores:
// any number of files, in directories of any depth.
static void storageOwnershipAnyTreeTests(TestSuite& suite)
{
  if (geteuid() != 0) { basics_log("SKIP: storage ownership tree fixtures require root\n"); return; }
  std::string pattern = prodigyTestScratchTemplate("prodigy-ownership-tree-XXXXXX");
  const char *created = mkdtemp(pattern.data());
  suite.expect(created != nullptr, "ownership tree fixture directory");
  if (!created) return;
  const auto root = std::filesystem::path(created);
  constexpr uint32_t owner = 65'535;
  constexpr uint32_t levels = 200;
  const int tree = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  auto file = [](int directory, const char *name) {
    const int fd = openat(directory, name, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd >= 0) { fchown(fd, owner, owner); close(fd); }
    return fd >= 0;
  };
  // Every level holds files beside the next directory, so the look has to
  // return to each level after it has been below.
  bool ready = tree >= 0 && !chown(root.c_str(), owner, owner);
  std::string deepest = root.string();
  for (uint32_t level = 0; ready && level < levels; ++level)
  {
    const int directory = open(deepest.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (const char *name : {"a", "b", "y", "z"}) ready = file(directory, name) && ready;
    deepest += "/m";
    ready = ready && !mkdirat(directory, "m", 0700) && !chown(deepest.c_str(), owner, owner);
    if (directory >= 0) close(directory);
  }
  suite.expect(ready, "ownership tree fixture created");
  auto held = [&] {
    ProdigyStorageOwnership::Tree seen;
    String error;
    struct rlimit before = {}, few = {};
    getrlimit(RLIMIT_NOFILE, &before);
    few = before;
    few.rlim_cur = 64;
    setrlimit(RLIMIT_NOFILE, &few);
    const bool looked = ProdigyStorageOwnership::inspect(tree, owner, seen, false, &error, true);
    setrlimit(RLIMIT_NOFILE, &before);
    if (!looked) std::fprintf(stderr, "ownership look: %s\n", error.c_str());
    return looked ? int(!seen.priorUID) : -1;
  };
  suite.expect(held() == 1, "ownership look takes directories of any depth with few descriptors");
  // Also where the position in the upper levels is no longer remembered.
  bool found = true;
  const size_t remembered = ProdigyStorageOwnership::rememberedLevels;
  for (uint32_t level : {0U, 1U, 40U, levels - 1})
  {
    ProdigyStorageOwnership::rememberedLevels = level == 1 || level == 40 ? 3 : remembered;
    std::string directory = root.string();
    for (uint32_t index = 0; index < level; ++index) directory += "/m";
    for (const char *name : {"/a", "/b", "/m", "/y", "/z"})
    {
      const std::string path = directory + name;
      chown(path.c_str(), 1000, 1000);
      found = held() == 0 && found;
      chown(path.c_str(), owner, owner);
    }
  }
  ProdigyStorageOwnership::rememberedLevels = 3;
  found = held() == 1 && found;
  ProdigyStorageOwnership::rememberedLevels = remembered;
  suite.expect(found && held() == 1, "ownership look finds one foreign entry at any depth");
  std::filesystem::create_directory(root / "many");
  chown((root / "many").c_str(), owner, owner);
  const int many = open((root / "many").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  for (size_t index = 0; ready && index <= ProdigyStorageOwnership::maximumEntries; ++index)
    ready = file(many, std::to_string(index).c_str());
  if (many >= 0) close(many);
  suite.expect(ready && held() == 1, "ownership look takes any number of files");
  close(tree);
  std::filesystem::remove_all(root);
}
static bool ownershipSnapshot(const String& source, const String& target, String *error)
{
  String sourceText(source), targetText(target);
  pid_t child = fork();
  if (!child) { execlp("btrfs", "btrfs", "subvolume", "snapshot", sourceText.c_str(), targetText.c_str(), (char *)nullptr); _exit(127); }
  int status = 0;
  pid_t result;
  do result = waitpid(child, &status, 0); while (result < 0 && errno == EINTR);
  if (child <= 0 || result != child || !WIFEXITED(status) || WEXITSTATUS(status))
    return ProdigyStorageOwnership::fail(error, "fixture snapshot failed");
  return true;
}
// Only the freshly formatted, empty loop image owned by the registered
// fixture may exercise the installer's quota change.
static bool testSimpleQuotaBoot(TestSuite& suite, const std::filesystem::path& mount)
{
  using namespace ProdigyBtrfs;
  const int fd = prodigyTestOpenBtrfsFixture(mount);
  const bool owned = fd >= 0;
  suite.expect(owned, "boot fixture loop matches private image");
  const bool disabled = owned && readQuotaMode(fd) == QuotaMode::disabled;
  suite.expect(disabled, "fresh Btrfs starts with quotas disabled");
  const bool active = disabled && ensureSimpleQuotaMode(fd) && readQuotaMode(fd) == QuotaMode::simple;
  suite.expect(active, "installer activates simple quotas");
  const bool repeated = active && ensureSimpleQuotaMode(fd) && readQuotaMode(fd) == QuotaMode::simple;
  if (owned) close(fd);
  return repeated;
}

static int receiveStore(int pool)
{
  const int fd = openat(pool, "receive-store", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB)) { close(fd); return -1; }
  return fd;
}

static bool noReceiveOwner(int store)
{
  return fgetxattr(store, ProdigyReceive::attribute, nullptr, 0) < 0 && errno == ENODATA;
}

// Only the child's exact checkpoint exit counts. Do not unwind C++ cleanup.
// Reopen after waitpid so neither a lease nor a descriptor survives recovery.
static bool receiveRefusals(int store, const std::filesystem::path& root)
{
  using namespace ProdigyReceive;
  constexpr char malformed[] = "unknown version";
  char retained[sizeof(malformed)] = {};
  Intent intent = {}, other = {};
  if (fsetxattr(store, attribute, malformed, sizeof(malformed), XATTR_CREATE) || recover(store) ||
      begin(store, intent) || fgetxattr(store, attribute, retained, sizeof(retained)) != sizeof(retained) ||
      std::memcmp(retained, malformed, sizeof(retained)) || !std::filesystem::is_empty(root) ||
      fremovexattr(store, attribute)) return false;
  // This process holds the store flock for every receive, so its own
  // leftover intent belongs to a failed finish() and is retired at once.
  if (!begin(store, intent) || !recover(store) || !noReceiveOwner(store) || !std::filesystem::is_empty(root))
    return false;
  // Another live creator's intent is never taken over.
  int ready[2], release[2];
  if (pipe(ready) || pipe(release)) return false;
  const pid_t child = fork();
  if (child < 0) return false;
  if (!child)
  {
    Intent owned = {};
    char byte = begin(store, owned) ? 1 : 0;
    if (write(ready[1], &byte, 1) != 1 || read(release[0], &byte, 1) != 1) _exit(1);
    _exit(0);
  }
  char began = 0;
  const bool foreignLive = read(ready[0], &began, 1) == 1 && began && !recover(store) &&
                           fgetxattr(store, attribute, nullptr, 0) > 0;
  char go = 1;
  int status = 0;
  const bool released = write(release[1], &go, 1) == 1 && waitpid(child, &status, 0) == child &&
                        WIFEXITED(status) && !WEXITSTATUS(status);
  for (int fd : {ready[0], ready[1], release[0], release[1]}) close(fd);
  // Once that creator has exited, its intent is retired by the next receiver.
  if (!foreignLive || !released || !recover(store) || !noReceiveOwner(store) || !std::filesystem::is_empty(root))
    return false;
  if (!begin(store, intent) || begin(store, other)) return false;
  other = intent;
  other.generation[0] ^= 1;
  if (finish(store, other)) return false;
  const auto scratch = root / intent.name();
  const auto marker = scratch / ".prodigy-private/create.pending";
  const auto foreign = scratch / "unrelated";
  if (mkdir(foreign.c_str(), 0700) || finish(store, intent) || !std::filesystem::is_regular_file(marker) ||
      !std::filesystem::is_directory(scratch / "workspace") || fgetxattr(store, attribute, nullptr, 0) <= 0 ||
      rmdir(foreign.c_str()) || !finish(store, intent) || !noReceiveOwner(store)) return false;
  // Neither an old unmarked directory nor a new-looking name is ownership.
  for (const auto& path : {root / ".receive.abc123", scratch})
  {
    struct stat before = {}, after = {};
    const bool legacy = path != scratch;
    if (mkdir(path.c_str(), 0700) || lstat(path.c_str(), &before) || recover(store) != legacy ||
        lstat(path.c_str(), &after) || before.st_ino != after.st_ino || rmdir(path.c_str())) return false;
  }
  return std::filesystem::is_empty(root) && noReceiveOwner(store);
}

static void ownershipTransferTests(TestSuite& suite, const char *fixture)
{
  const std::filesystem::path parent(fixture);
  const String artifact("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  for (uint8_t phase = 0; phase != 4; ++phase) {
    auto root = parent / ("phase-" + std::to_string(phase));
    std::filesystem::create_directory(root);
    String rootPath; rootPath.assign(root.string().c_str());
    auto data = root / "data";
    pid_t child = fork();
    if (!child) { execlp("btrfs", "btrfs", "subvolume", "create", data.c_str(), (char *)nullptr); _exit(127); }
    int status = 0; while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    suite.expect(WIFEXITED(status) && !WEXITSTATUS(status), "ownership creates real Btrfs data fixture");
    std::filesystem::create_directory(data / "kvdb");
    {
      // A subvolume below the top level, and a directory inside it, report
      // that subvolume's tree ID (top level is 5, the first subvolume 256+).
      int dataFD = open(data.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      int innerFD = open((data / "kvdb").c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      const uint64_t dataID = dataFD >= 0 ? ProdigyStorageOwnership::subvolumeID(dataFD) : 0;
      suite.expect(dataID >= 256 && innerFD >= 0 && ProdigyStorageOwnership::subvolumeID(innerFD) == dataID,
                   "ownership reads the tree ID of a nested Btrfs subvolume");
      if (phase == 0)
      {
        constexpr uint64_t bytes = 64ULL << 20;
        suite.expect(ProdigyBtrfs::enforceSimpleLimit(dataFD, bytes, true) &&
                     ProdigyBtrfs::enforceSimpleLimit(dataFD, bytes, false),
                     "quota applies and reads back on the writable data subvolume");
        suite.expect(!ProdigyBtrfs::enforceSimpleLimit(dataFD, bytes * 2, false) &&
                     !ProdigyBtrfs::enforceSimpleLimit(innerFD, bytes, false),
                     "quota rejects mismatched grant and non-root directory");
      }
      if (dataFD >= 0) close(dataFD);
      if (innerFD >= 0) close(innerFD);
    }
    { std::ofstream out(data / "kvdb/value"); out << "retained account fixture\n"; }
    int sparse = open((data / "kvdb/sparse").c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    suite.expect(sparse >= 0 && !ftruncate(sparse, off_t(1) << 46) &&
                 pwrite(sparse, "retained", 8, off_t(1) << 40) == 8,
                 "ownership Btrfs transaction keeps HSE-sized sparse data");
    if (sparse >= 0) close(sparse);
    chown((data / "kvdb/sparse").c_str(), 65535, 65535);
    chown(data.c_str(), 131070, 131070); chmod(data.c_str(), 0755);
    chown((data / "kvdb").c_str(), 65535, 65535); chmod((data / "kvdb").c_str(), 0700);
    chown((data / "kvdb/value").c_str(), 65535, 65535); chmod((data / "kvdb/value").c_str(), 0600);
    int owner = open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    String error;
    const uint128_t uuid = 123 + phase;
    ProdigyStorageOwnership::interruptAfterPhase = phase;
    suite.expect(!ProdigyStorageOwnership::transfer(owner, rootPath, uuid, 666, 131070, artifact, 1234,
                  ownershipSnapshot, &error), "ownership interruption stops before application launch");
    suite.expect(ProdigyStorageOwnership::transfer(owner, rootPath, uuid, 666, 131070, artifact, 1234,
                  ownershipSnapshot, &error), "ownership resumes each durable transaction boundary");
    struct stat current {}, retained {};
    stat((data / "kvdb").c_str(), &current);
    auto backup = root / (".ownership-" + std::to_string(123 + phase) + ".source/kvdb");
    stat(backup.c_str(), &retained);
    suite.expect(current.st_uid == 131070 && retained.st_uid == 65535,
                 "ownership publishes new UID and retains original private source");
    { std::ofstream out(data / "kvdb/value", std::ios::app); out << "subsequent application write\n"; }
    chown((data / "kvdb/value").c_str(), 131071, 131072);
    symlink("value", (data / "kvdb/application-link").c_str());
    lchown((data / "kvdb/application-link").c_str(), 131071, 131072);
    {
      auto nested = data;
      for (uint32_t level = 0; level < 40; ++level)
      {
        nested /= "nested";
        std::filesystem::create_directory(nested);
        chown(nested.c_str(), 131070, 131070);
      }
    }
    suite.expect(ProdigyStorageOwnership::transfer(owner, rootPath, uuid, 666, 131070, artifact, 1234,
                  ownershipSnapshot, &error), "ownership completed receipt permits subsequent application data");
    suite.expect(!ProdigyStorageOwnership::transfer(owner, rootPath, uuid, 666, 131070,
                  String("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"_ctv), 1234,
                  ownershipSnapshot, &error), "ownership receipt rejects changed artifact identity");
    // Once the converted copy is proven live the original is retired, never
    // the live data, and the member still restarts on its converted data.
    const auto source = root / (".ownership-" + std::to_string(123 + phase) + ".source");
    const auto receipt = root / (".ownership-" + std::to_string(123 + phase) + ".v1");
    suite.expect(ProdigyStorageOwnership::retireSource(owner, uuid, &error) &&
                     !std::filesystem::exists(source) && !std::filesystem::exists(receipt),
                 "ownership retires the kept original after the copy is proven live");
    std::ifstream retainedValue(data / "kvdb/value");
    std::string firstLine;
    std::getline(retainedValue, firstLine);
    suite.expect(firstLine == "retained account fixture", "ownership retirement keeps the live data");
    suite.expect(ProdigyStorageOwnership::retireSource(owner, uuid, &error) &&
                     ProdigyStorageOwnership::transfer(owner, rootPath, uuid, 666, 131070, artifact, 1234,
                                                       ownershipSnapshot, &error),
                 "ownership retirement is idempotent and the member restarts on its data");
    close(owner);
  }
}

static bool createOwnershipSubvolume(const std::filesystem::path& path)
{
  pid_t child = fork();
  if (!child) { execlp("btrfs", "btrfs", "subvolume", "create", path.c_str(), (char *)nullptr); _exit(127); }
  int status = 0;
  pid_t result;
  do result = waitpid(child, &status, 0); while (result < 0 && errno == EINTR);
  return child > 0 && result == child && WIFEXITED(status) && !WEXITSTATUS(status);
}

// The same transaction for a replacement that starts from, or ends at, a
// container with a runAsID, and for storage an older Neuron did not convert.
static void ownershipRunAsTransferTests(TestSuite& suite, const char *fixture)
{
  constexpr uint32_t one = 65'535, two = 2 * one, three = 3 * one;
  constexpr int32_t unknown = ProdigyStorageOwnership::Owners::unknown;
  const String artifact("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"_ctv);
  struct Case { const char *name; uint32_t top, older, newer; uint16_t runAsID; int32_t previous; };
  const Case cases[] = {
      {"same", one + 1000, one + 1000, one + 1000, 1000, 1000},
      {"from-root", one, one, one, 1000, 0},
      {"to-root", one + 1000, one + 1000, one + 1000, 0, 1000},
      {"changed", one + 1000, one + 1000, one + 1000, 2000, 1000},
      {"generations", two + 1000, one + 1000, two + 1000, 1000, 1000},
      {"rolled-back", two + 1000, one, two + 1000, 0, 1000},
  };
  auto line = [](const std::filesystem::path& path) {
    std::ifstream in(path);
    std::string text;
    std::getline(in, text);
    return text;
  };
  auto ownedBy = [](const std::filesystem::path& path) {
    struct stat metadata {};
    return !lstat(path.c_str(), &metadata) && metadata.st_uid == metadata.st_gid ? uint32_t(metadata.st_uid) : 0;
  };
  auto prepare = [&](const std::filesystem::path& root, const Case& each) {
    std::filesystem::create_directory(root);
    const auto data = root / "data";
    if (!createOwnershipSubvolume(data)) return -1;
    std::filesystem::create_directory(data / "db");
    std::ofstream(data / "db/first") << "first\n";
    std::ofstream(data / "second") << "second\n";
    for (const char *name : {"db", "db/first"}) chown((data / name).c_str(), each.older, each.older);
    chown((data / "second").c_str(), each.newer, each.newer);
    chown(data.c_str(), each.top, each.top);
    chmod(data.c_str(), 0755); chmod((data / "db").c_str(), 0700);
    for (const char *name : {"db/first", "second"}) chmod((data / name).c_str(), 0600);
    return open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  };
  uint128_t uuid = 900;
  for (const Case& each : cases)
  {
    for (uint8_t phase = 0; phase != 4; ++phase)
    {
      const auto root = std::filesystem::path(fixture) / (std::string("run-as-") + each.name + "-" + std::to_string(phase));
      const auto data = root / "data";
      const int owner = prepare(root, each);
      suite.expect(owner >= 0, "ownership creates runAsID Btrfs fixture");
      if (owner < 0) continue;
      String rootPath, error;
      rootPath.assign(root.string().c_str());
      const uint32_t target = three + each.runAsID;
      const std::string kept = ".ownership-" + std::to_string(uint64_t(++uuid));
      auto transfer = [&](int32_t previous) {
        return ProdigyStorageOwnership::transfer(owner, rootPath, uuid, 666, {target, each.runAsID, previous}, artifact,
                                                 1234, ownershipSnapshot, &error);
      };
      ProdigyStorageOwnership::interruptAfterPhase = phase;
      suite.expect(!transfer(each.previous) && ownedBy(root / (phase == 3 ? kept + ".source" : "data") / "db/first") == each.older,
                   "ownership runAsID interruption keeps the original");
      // The Neuron that resumes no longer knows the predecessor.
      suite.expect(transfer(unknown) && ownedBy(data) == target && ownedBy(data / "db") == target &&
                       ownedBy(data / "db/first") == target && ownedBy(data / "second") == target &&
                       line(data / "db/first") == "first" && line(data / "second") == "second",
                   "ownership runAsID resumes and gives every file to its target");
      suite.expect(ownedBy(root / (kept + ".source/db/first")) == each.older &&
                       ownedBy(root / (kept + ".source/second")) == each.newer, "ownership runAsID retains the original owners");
      std::ofstream(data / "db/first") << "changed\n";
      suite.expect(transfer(unknown) && ProdigyStorageOwnership::retireSource(owner, uuid, &error) &&
                       !std::filesystem::exists(root / (kept + ".source")) && !std::filesystem::exists(root / (kept + ".v1")) &&
                       transfer(unknown) && line(data / "db/first") == "changed",
                   "ownership runAsID retires the original and restarts on the live data");
      close(owner);
    }
  }

  // An older Neuron started the container on files of an earlier generation.
  const Case running = {"running", three + 1000, one + 1000, three + 1000, 1000, unknown};
  const ProdigyStorageOwnership::Owners owners(three + 1000, 1000);
  const auto root = std::filesystem::path(fixture) / "run-as-running";
  const auto data = root / "data";
  const int owner = prepare(root, running);
  suite.expect(owner >= 0, "ownership creates running Btrfs fixture");
  if (owner < 0) return;
  String rootPath, error;
  rootPath.assign(root.string().c_str());
  const auto receipt = root / ".ownership-800.v1", copy = root / ".ownership-800.source";
  auto transfer = [&](const ProdigyStorageOwnership::Owners& to) {
    return ProdigyStorageOwnership::transfer(owner, rootPath, 800, 666, to, artifact, 1234, ownershipSnapshot, &error);
  };
  symlink("second", (data / "link").c_str());
  lchown((data / "link").c_str(), three + 1000, three + 1000);
  suite.expect(transfer(owners) && ownedBy(data / "db/first") == one + 1000 && !std::filesystem::exists(receipt) &&
                   !std::filesystem::exists(copy), "ownership restarts a container on files it cannot convert");
  unlink((data / "link").c_str());
  // It ignored a conversion that was interrupted, and its application wrote.
  chown(data.c_str(), one + 1000, one + 1000);
  chown((data / "second").c_str(), one + 1000, one + 1000);
  ProdigyStorageOwnership::interruptAfterPhase = 1;
  suite.expect(!transfer({three + 1000, 1000, 1000}) && std::filesystem::exists(receipt) && std::filesystem::exists(copy),
               "ownership interrupts a conversion before an older Neuron");
  chown(data.c_str(), three + 1000, three + 1000);
  std::ofstream(data / "second") << "newer\n";
  suite.expect(transfer(owners) && line(data / "second") == "newer" && !std::filesystem::exists(receipt) &&
                   !std::filesystem::exists(copy), "ownership drops a conversion the application has overtaken");
  suite.expect(transfer(owners) && line(data / "second") == "newer" && ownedBy(data / "db/first") == three + 1000 &&
                   ownedBy(data / "second") == three + 1000, "ownership converts the files at the next restart");
  close(owner);
}

enum class StorageFixture { combined, receiveOnly, swapOwnership };

static void storageOwnershipBtrfsTests(TestSuite& suite, const char *fixture, StorageFixture mode)
{
  const std::filesystem::path parent(fixture);
  const bool ready = testSimpleQuotaBoot(suite, parent);
  suite.expect(ready, "repeat installer run retains simple quotas");
  if (!ready) return;
  if (mode != StorageFixture::receiveOnly)
  {
    ownershipTransferTests(suite, fixture);
    ownershipRunAsTransferTests(suite, fixture);
  }
  if (mode == StorageFixture::swapOwnership) return;
  ProdigyBundleArtifactFD pool, store;
  pool = open(fixture, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  const bool created = pool >= 0 && !mkdirat(pool, "receive-store", 0700);
  store = created ? receiveStore(pool) : -1;
  suite.expect(store >= 0 && receiveRefusals(store, parent / "receive-store"),
               "receive preserves live, malformed, foreign and unowned state");
}

// Admission charges every unused live grant and the whole next grant until
// the received bytes are known; publication credits only bytes written.
static void receiveCapacityTests(TestSuite& suite)
{
  constexpr uint64_t mib = 1ULL << 20;
  constexpr uint64_t raw = 16384 * mib, grant = 64 * mib, committed = 8192 * mib, unused = 1024 * mib;
  suite.expect(prodigyArtifactReceiveFits(raw, unused + grant, committed, unused, grant) &&
               !prodigyArtifactReceiveFits(raw, unused + grant - 1, committed, unused, grant),
               "receive needs the whole grant beyond every unused live grant");
  suite.expect(prodigyArtifactReceiveFits(raw, unused + grant / 2, committed, unused, grant, grant / 2) &&
               !prodigyArtifactReceiveFits(raw, unused + grant / 2 - 1, committed, unused, grant, grant / 2),
               "publication credits only the bytes already received");
  suite.expect(!prodigyArtifactReceiveFits(raw, raw, raw - grant + 1, 0, grant) &&
               prodigyArtifactReceiveFits(raw, raw, raw - grant, 0, grant),
               "receive cannot overcommit the quota root");
  suite.expect(!prodigyArtifactReceiveFits(raw, raw, committed, 0, 0) &&
               !prodigyArtifactReceiveFits(raw, raw, committed, 0, grant, grant + 1) &&
               !prodigyArtifactReceiveFits(raw, raw, committed, committed + 1, grant) &&
               !prodigyArtifactReceiveFits(raw, unused - 1, committed, unused, grant),
               "receive refuses empty, overwritten, inconsistent or short accounting");
}

// Adoption, teardown and restart all change eligibility independently of
// whether a directory still happens to exist at the old path.
static_assert([] {
  struct Payload {
    bool storageTurnHeld = false, pendingDestroy = false, storageUsesLoopFilesystem = false;
    std::string_view storageRootPath, storagePayloadPath;
    std::span<const int> storageLoopDevices;
  } owner = {};
  if (prodigyStoragePayloadPublished(owner)) return false;
  owner.storageRootPath = owner.storagePayloadPath = "/legacy";
  if (!prodigyStoragePayloadPublished(owner)) return false;
  owner.storageUsesLoopFilesystem = true;
  owner.storageRootPath = "/volume";
  owner.storagePayloadPath = "/volume/data";
  if (prodigyStoragePayloadPublished(owner)) return false;
  const int member[] = {1};
  owner.storageLoopDevices = member;
  if (!prodigyStoragePayloadPublished(owner)) return false;
  owner.storageTurnHeld = true;
  if (prodigyStoragePayloadPublished(owner)) return false;
  owner.storageTurnHeld = false;
  owner.pendingDestroy = true;
  return !prodigyStoragePayloadPublished(owner);
}(), "storage telemetry requires a published payload outside a storage turn");

// The storage usage walk races the store. A file or directory removed between
// being listed and being inspected counts as zero and the walk stays complete,
// so a store under write load always gets a sample. An entry that cannot be
// read (EACCES) still makes a complete walk fail, and only that.
static void storageUsageWalkTests(TestSuite& suite)
{
  const char *tmp = std::getenv("TMPDIR");
  std::string pattern = std::string(tmp && tmp[0] ? tmp : "/tmp") + "/prodigy-storage-walk-XXXXXX";
  if (::mkdtemp(pattern.data()) == nullptr)
  {
    suite.expect(false, "storage_usage_walk_creates_fixture");
    return;
  }
  const std::filesystem::path root = pattern;
  // A file that stays: every walk must count at least its blocks.
  // Incompressible content, synced, so its allocation is real and stable.
  uint64_t steadyBytes = 0;
  {
    std::string content(65536, '\0');
    uint32_t seed = 0x9e3779b9u;
    for (char& byte : content)
    {
      seed = seed * 1664525u + 1013904223u;
      byte = char(seed >> 24);
    }
    const int fd = ::open((root / "steady").c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    struct stat steady = {};
    if (fd >= 0 && ::write(fd, content.data(), content.size()) == ssize_t(content.size()) && ::fsync(fd) == 0 &&
        ::fstat(fd, &steady) == 0)
      steadyBytes = uint64_t(steady.st_blocks) * 512;
    if (fd >= 0) ::close(fd);
  }
  suite.expect(steadyBytes > 0, "storage_usage_walk_fixture_has_allocated_blocks");

  std::atomic<bool> stop {false};
  std::atomic<uint64_t> churned {0};
  std::thread churn([&] {
    const std::string block(4096, 'y');
    for (uint64_t round = 0; !stop.load(std::memory_order_relaxed); ++round)
    {
      const std::filesystem::path directory = root / ("d" + std::to_string(round % 8));
      const std::filesystem::path nested = directory / "nested";
      std::error_code ignored;
      std::filesystem::create_directories(nested, ignored);
      for (int index = 0; index < 4; ++index)
      {
        std::ofstream(directory / ("f" + std::to_string(index))) << block;
        std::ofstream(nested / ("g" + std::to_string(index))) << block;
        std::ofstream(root / ("r" + std::to_string(index))) << block;
      }
      for (int index = 0; index < 4; ++index)
      {
        ::unlink((directory / ("f" + std::to_string(index))).c_str());
        ::unlink((nested / ("g" + std::to_string(index))).c_str());
        ::unlink((root / ("r" + std::to_string(index))).c_str());
      }
      ::rmdir(nested.c_str());
      ::rmdir(directory.c_str());
      churned.fetch_add(1, std::memory_order_relaxed);
    }
  });
  // A telemetry walk (the Neuron's storage metric) must not stop early
  // either: a truncated walk under-reports what the store holds.
  uint32_t walks = 0, incomplete = 0, truncated = 0;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (std::chrono::steady_clock::now() < deadline)
  {
    uint64_t bytes = 0;
    if (!prodigyApproximateAllocatedStorageBytes(root, bytes, nullptr, true) || bytes < steadyBytes) ++incomplete;
    bytes = 0;
    if (!prodigyApproximateAllocatedStorageBytes(root, bytes) || bytes < steadyBytes) ++truncated;
    ++walks;
  }
  stop.store(true);
  churn.join();
  std::fprintf(stderr, "storage-usage-walk walks=%u incomplete=%u truncated=%u churnRounds=%llu\n", walks, incomplete,
               truncated, (unsigned long long)churned.load());
  suite.expect(walks > 100 && churned.load() > 100 && incomplete == 0,
               "storage_usage_walk_under_concurrent_create_and_unlink_is_always_complete");
  suite.expect(walks > 100 && truncated == 0, "storage_usage_telemetry_walk_under_concurrent_unlink_never_stops_early");

  // An unreadable directory. Root reads anything through CAP_DAC_OVERRIDE and
  // CAP_DAC_READ_SEARCH, so the child walks without them.
  const std::filesystem::path locked = root / "locked";
  std::filesystem::create_directory(locked);
  std::ofstream(locked / "secret") << std::string(4096, 'z');
  ::chmod(locked.c_str(), 0);
  const pid_t child = ::fork();
  if (child == 0)
  {
    if (::geteuid() == 0)
    {
      __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
      __user_cap_data_struct data[2] = {};
      if (::syscall(SYS_capget, &header, data) != 0) ::_exit(10);
      data[0].effective &= ~((1u << CAP_DAC_OVERRIDE) | (1u << CAP_DAC_READ_SEARCH));
      if (::syscall(SYS_capset, &header, data) != 0) ::_exit(11);
    }
    uint64_t strict = 42, telemetry = 0;
    const bool strictRefused = !prodigyApproximateAllocatedStorageBytes(root, strict, nullptr, true) && strict == 42;
    const bool telemetryCounted = prodigyApproximateAllocatedStorageBytes(root, telemetry) && telemetry >= steadyBytes;
    ::_exit((strictRefused ? 0 : 1) | (telemetryCounted ? 0 : 2));
  }
  int status = -1;
  const bool waited = child > 0 && ::waitpid(child, &status, 0) == child && WIFEXITED(status);
  suite.expect(waited && WEXITSTATUS(status) == 0,
               "storage_usage_walk_unreadable_directory_fails_a_complete_walk_and_is_skipped_otherwise");
  if (waited && WEXITSTATUS(status) != 0) std::fprintf(stderr, "storage-usage-walk permission child status=%d\n", WEXITSTATUS(status));
  ::chmod(locked.c_str(), 0700);
  std::error_code ignored;
  std::filesystem::remove_all(root, ignored);
}

// Only XFS can leave a backing file's timestamps alone. Elsewhere the caller
// must be told to keep its ordinary descriptor.
static void quietBackingRefusalTests(TestSuite& suite)
{
  ProdigyBundleArtifactFD memory;
  memory = memfd_create("quiet-backing", MFD_CLOEXEC);
  errno = 0;
  const ProdigyBundleArtifactFD quiet = prodigyOpenXFSBackingWithoutTimestamps(memory, "/");
  suite.expect(memory >= 0 && quiet < 0 && errno == EOPNOTSUPP, "container_storage_quiet_backing_refuses_other_filesystems");
}

// Needs root and a directory on XFS. An ordinary write moves the file's
// modified time; a write through the quiet descriptor must not, yet it must
// reach the same inode and be there for a reader that bypasses the cache.
static void quietBackingXFSTests(TestSuite& suite, const char *directory)
{
  const std::string path = std::string(directory) + "/quiet-backing";
  constexpr size_t block = 4096;
  ProdigyBundleArtifactFD backing;
  backing = ::open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  alignas(block) static char written[block], read[block];
  std::memset(written, 'a', block);
  suite.expect(backing >= 0 && ::fallocate(backing, 0, 0, 1 << 20) == 0 && ::pwrite(backing, written, block, 0) == ssize_t(block) &&
                   ::fsync(backing) == 0, "container_storage_quiet_backing_fixture_is_reserved");
  auto modified = [&] {
    struct stat status = {};
    return ::fstat(backing, &status) == 0 ? status.st_mtim.tv_sec * 1'000'000'000LL + status.st_mtim.tv_nsec : -1LL;
  };
  ProdigyBundleArtifactFD quiet = prodigyOpenXFSBackingWithoutTimestamps(backing, directory);
  suite.expect(quiet >= 0 && (::fcntl(quiet, F_GETFD) & FD_CLOEXEC), "container_storage_quiet_backing_opens_on_xfs");

  const long long before = modified();
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  std::memset(written, 'b', block);
  suite.expect(::pwrite(quiet, written, block, 0) == ssize_t(block) && ::fsync(quiet) == 0, "container_storage_quiet_backing_writes_and_syncs");
  suite.expect(before > 0 && modified() == before, "container_storage_quiet_backing_keeps_the_modified_time");
  ProdigyBundleArtifactFD direct;
  direct = ::open(path.c_str(), O_RDONLY | O_DIRECT | O_CLOEXEC);
  suite.expect(direct >= 0 && ::pread(direct, read, block, 0) == ssize_t(block) && !std::memcmp(read, written, block),
               "container_storage_quiet_backing_reaches_the_same_file");
  suite.expect(::pwrite(backing, written, block, 0) == ssize_t(block) && modified() > before,
               "container_storage_ordinary_backing_moves_the_modified_time");
  errno = 0;
  suite.expect(prodigyOpenXFSBackingWithoutTimestamps(backing, "/proc") < 0 && errno, "container_storage_quiet_backing_refuses_a_foreign_directory");
  ::unlink(path.c_str());
}

int main(int argc, char **argv)
{
  if (argc < 1 || argc > 3 || (argc > 1 && (!argv[1][0] || argv[1][0] == '-'))) return EXIT_FAILURE;
  TestSuite suite = {};
  if (argc == 3)
  {
    if (!std::strcmp(argv[2], "--xfs"))
    {
      quietBackingXFSTests(suite, argv[1]);
      if (suite.failed) return EXIT_FAILURE;
      std::fprintf(stderr, "storage-fixture mode=xfs ok=1\n");
      return EXIT_SUCCESS;
    }
    StorageFixture mode;
    if (!std::strcmp(argv[2], "--receive-only")) mode = StorageFixture::receiveOnly;
    else if (!std::strcmp(argv[2], "--swap-ownership")) mode = StorageFixture::swapOwnership;
    else return EXIT_FAILURE;
    storageOwnershipBtrfsTests(suite, argv[1], mode);
    if (suite.failed) return EXIT_FAILURE;
    std::fprintf(stderr, "storage-fixture mode=%s ok=1\n", argv[2] + 2);
    return EXIT_SUCCESS;
  }
  receiveLockTests(suite);
  receiveCapacityTests(suite);
  storageOwnershipUnitTests(suite);
  storageOwnershipRunAsTests(suite);
  storageOwnershipAnyTreeTests(suite);
  storageUsageWalkTests(suite);
  quietBackingRefusalTests(suite);
  if (argc == 2) storageOwnershipBtrfsTests(suite, argv[1], StorageFixture::combined);

  {
    // An existing directory grant is one whole device; with any other backing
    // under the same name nothing says which holds the data.
    Vector<String> mounts;
    mounts.push_back("/mnt/a"_ctv);
    mounts.push_back("/mnt/b"_ctv);
    Vector<ProdigyContainerStorageDevicePlan> devices;
    const auto only = [](std::initializer_list<const char *> paths) {
      return [paths = std::vector<std::string>(paths.begin(), paths.end())](const String& path) {
        return std::find(paths.begin(), paths.end(), std::string(reinterpret_cast<const char *>(path.data()), path.size())) != paths.end();
      };
    };
    suite.expect(prodigyBuildExistingContainerStorageDevicePlan(mounts, "7"_ctv, 4096, only({"/mnt/b/.prodigy/container-storage/7.xfs"}), devices) &&
                     devices.size() == 1 && devices[0].directory && devices[0].sizeMB == 4096 && devices[0].mountPath == "/mnt/b"_ctv,
                 "container_storage_existing_directory_is_one_device");
    suite.expect(prodigyBuildExistingContainerStorageDevicePlan(mounts, "7"_ctv, 4096,
                     only({"/mnt/b/.prodigy/container-storage/7.xfs", "/mnt/b/.prodigy/container-storage/7.btrfs.loop"}), devices) && devices.empty(),
                 "container_storage_two_kinds_of_backing_plan_nothing");
  }

  {
    Vector<MachineDiskHardwareProfile> disks;
    disks.push_back(makeDisk("/"));
    disks.push_back(makeDisk("/boot"));
    disks.push_back(makeDisk("/boot/efi"));
    disks.push_back(makeDisk("/efi"));

    Vector<String> mountPaths;
    prodigyCollectUniqueContainerStorageMountPaths(disks, mountPaths);
    Vector<ProdigyContainerStorageDevicePlan> devices;
    prodigyBuildContainerStorageDevicePlan(mountPaths, "1234"_ctv, 512, devices);

    suite.expect(mountPaths.empty(), "container_storage_boot_only_inventory_has_no_storage_mounts");
    suite.expect(devices.empty(), "container_storage_boot_only_inventory_preserves_direct_backend");
  }

  {
    Vector<MachineDiskHardwareProfile> disks;
    disks.push_back(makeDisk("/"));
    disks.push_back(makeDisk("/boot"));
    disks.push_back(makeDisk("/boot/efi"));
    disks.push_back(makeDisk("/efi"));
    disks.push_back(makeDisk("/containers"));
    disks.push_back(makeDisk("/mnt/data-b"));
    disks.push_back(makeDisk("/mnt/data-a"));
    disks.push_back(makeDisk("/mnt/data-b"));

    Vector<String> mountPaths;
    prodigyCollectUniqueContainerStorageMountPaths(disks, mountPaths);

    suite.expect(mountPaths.size() == 2, "container_storage_mount_paths_filter_reserved_and_dedupe");
    suite.expect(mountPaths[0] == "/mnt/data-a"_ctv, "container_storage_mount_paths_sorts_first");
    suite.expect(mountPaths[1] == "/mnt/data-b"_ctv, "container_storage_mount_paths_sorts_second");

    Vector<ProdigyContainerStorageDevicePlan> devices;
    prodigyBuildContainerStorageDevicePlan(mountPaths, "1234"_ctv, 512, devices);
    suite.expect(devices.size() == 2, "container_storage_mixed_boot_inventory_keeps_data_devices");
    if (devices.size() == 2)
    {
      suite.expect(devices[0].backingFilePath == "/mnt/data-a/.prodigy/container-storage/1234.btrfs.loop"_ctv &&
                       devices[1].backingFilePath == "/mnt/data-b/.prodigy/container-storage/1234.btrfs.loop"_ctv &&
                       devices[0].sizeMB == 256 && devices[1].sizeMB == 256,
                   "container_storage_mixed_boot_inventory_preserves_data_backing_layout");
    }
  }

  // A grant below the loop minimum is backed by exactly one minimum device;
  // the backing is what every charge and every loop file uses.
  suite.expect(prodigyContainerStorageBackingMB(0) == 0 && prodigySelectContainerStorageDeviceCount(0, 4) == 0,
               "container_storage_zero_grant_has_no_backing");
  {
    const uint32_t grants[] = {1, 64, 127, 128, 129};
    const uint32_t backing[] = {128, 128, 128, 128, 129};
    Vector<String> mountPaths;
    mountPaths.push_back("/mnt/a"_ctv);
    mountPaths.push_back("/mnt/b"_ctv);
    for (size_t index = 0; index < 5; ++index)
    {
      Vector<ProdigyContainerStorageDevicePlan> devices;
      prodigyBuildContainerStorageDevicePlan(mountPaths, "1234"_ctv, grants[index], devices);
      Vector<uint64_t> split;
      suite.expect(prodigyContainerStorageBackingMB(grants[index]) == backing[index] &&
                       prodigySelectContainerStorageDeviceCount(grants[index], 4) == 1 &&
                       prodigySelectContainerStorageDeviceCount(grants[index], 1) == 1 &&
                       devices.size() == 1 && devices[0].mountPath == "/mnt/a"_ctv && devices[0].sizeMB == backing[index] &&
                       prodigySplitContainerStorageBacking(grants[index], 1, split) && split.size() == 1 && split[0] == backing[index],
                   "container_storage_small_grant_backed_by_one_minimum_device");
    }
  }
  suite.expect(prodigySelectContainerStorageDeviceCount(128, 4) == 1, "container_storage_device_count_single_device_floor");
  suite.expect(prodigySelectContainerStorageDeviceCount(300, 3) == 2, "container_storage_device_count_limits_by_minimum_device_size");
  suite.expect(prodigySelectContainerStorageDeviceCount(768, 5) == 5, "container_storage_device_count_uses_all_when_large_enough");

  {
    Vector<String> mountPaths;
    mountPaths.push_back("/mnt/a"_ctv);
    mountPaths.push_back("/mnt/b"_ctv);
    mountPaths.push_back("/mnt/c"_ctv);

    Vector<ProdigyContainerStorageDevicePlan> devices;
    prodigyBuildContainerStorageDevicePlan(mountPaths, "1234"_ctv, 300, devices);

    suite.expect(devices.size() == 2, "container_storage_plan_chooses_two_devices");
    suite.expect(devices[0].mountPath == "/mnt/a"_ctv, "container_storage_plan_first_mount_path");
    suite.expect(devices[1].mountPath == "/mnt/b"_ctv, "container_storage_plan_second_mount_path");
    suite.expect(devices[0].sizeMB == 150, "container_storage_plan_first_size");
    suite.expect(devices[1].sizeMB == 150, "container_storage_plan_second_size");
    suite.expect(devices[0].backingFilePath == "/mnt/a/.prodigy/container-storage/1234.btrfs.loop"_ctv, "container_storage_plan_first_backing_path");
    suite.expect(devices[1].backingFilePath == "/mnt/b/.prodigy/container-storage/1234.btrfs.loop"_ctv, "container_storage_plan_second_backing_path");
  }

  {
    Vector<uint64_t> perDeviceMB;
    bool split = prodigySplitContainerStorageAcrossDevices(385, 3, perDeviceMB);
    suite.expect(split, "container_storage_split_succeeds");
    suite.expect(perDeviceMB.size() == 3, "container_storage_split_count");
    suite.expect(perDeviceMB[0] == 129, "container_storage_split_first_remainder");
    suite.expect(perDeviceMB[1] == 128, "container_storage_split_second_remainder");
    suite.expect(perDeviceMB[2] == 128, "container_storage_split_third_remainder");
  }

  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
