// A self-update must refuse a bundle whose extraction fails part-way.  The
// prepared stage is checked only for the bundle copy and the main ELF, so the
// extraction command itself must fail when tar does.

#include <prodigy/bundle.artifact.h>
#include <services/debug.h>
#include <services/prodigy.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>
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

static bool runShell(const String& command)
{
  String commandText = {};
  commandText.assign(command);
  return std::system(commandText.c_str()) == 0;
}

static bool stageEntriesRemain(const String& parent, const char *prefix)
{
  String parentText = {};
  parentText.assign(parent);
  DIR *directory = ::opendir(parentText.c_str());
  if (directory == nullptr) return true;
  bool found = false;
  while (dirent *entry = ::readdir(directory))
  {
    if (std::strncmp(entry->d_name, prefix, std::strlen(prefix)) == 0) found = true;
  }
  ::closedir(directory);
  return found;
}

// The archive holds a valid runtime ELF first and a large incompressible
// library after it. Truncating the compressed stream lets tar extract the ELF
// and then fail, which is exactly the part-way failure the post-checks miss.
static void testTruncatedBundleIsRejected(TestSuite& suite, const String& root)
{
  String source = root, bundle = root, installRoot = root, failure = {};
  source.append("/source"_ctv);
  bundle.append("/truncated.bundle.tar.zst"_ctv);
  installRoot.append("/install"_ctv);

  // Any small executable ELF stands in for the runtime.
  String runtimeELF = {};
  runtimeELF.assign(::access("/usr/bin/true", X_OK) == 0 ? "/usr/bin/true" : "/bin/true");

  String fixture = {};
  fixture.assign("set -eu; mkdir -p "_ctv);
  prodigyAppendShellSingleQuoted(fixture, source);
  fixture.append("/lib "_ctv);
  prodigyAppendShellSingleQuoted(fixture, installRoot);
  fixture.append("; cp "_ctv);
  prodigyAppendShellSingleQuoted(fixture, runtimeELF);
  fixture.append(" "_ctv);
  prodigyAppendShellSingleQuoted(fixture, source);
  fixture.append("/prodigy; chmod 0755 "_ctv);
  prodigyAppendShellSingleQuoted(fixture, source);
  fixture.append("/prodigy; head -c 8388608 /dev/urandom > "_ctv);
  prodigyAppendShellSingleQuoted(fixture, source);
  fixture.append("/lib/libpayload.so; tar --zstd -cf "_ctv);
  prodigyAppendShellSingleQuoted(fixture, bundle);
  fixture.append(" -C "_ctv);
  prodigyAppendShellSingleQuoted(fixture, source);
  fixture.append(" prodigy lib; truncate -s 4194304 "_ctv);
  prodigyAppendShellSingleQuoted(fixture, bundle);
  fixture.append("; sha256sum "_ctv);
  prodigyAppendShellSingleQuoted(fixture, bundle);
  fixture.append(" | cut -d' ' -f1 > "_ctv);
  prodigyAppendShellSingleQuoted(fixture, bundle);
  fixture.append(".sha256"_ctv);
  suite.expect(runShell(fixture), "truncated_bundle_fixture_created");

  String probe = {};
  probe.assign("tar --zstd -tf "_ctv);
  prodigyAppendShellSingleQuoted(probe, bundle);
  probe.append(" > /dev/null 2>&1"_ctv);
  suite.expect(runShell(probe) == false, "truncated_bundle_fixture_fails_tar");

  String bundleDigest = {}, executableDigest = {}, executablePath = source;
  executablePath.append("/prodigy"_ctv);
  suite.expect(prodigyComputeFileSHA256Hex(bundle, bundleDigest, &failure), "truncated_bundle_digest");
  suite.expect(prodigyComputeFileSHA256Hex(executablePath, executableDigest, &failure), "truncated_bundle_runtime_digest");

  String extraction = {}, stage = root;
  stage.append("/direct-stage"_ctv);
  prodigyBuildBundleExtractionCommand(bundle, stage, extraction);
  suite.expect(prodigyRunLocalShellCommand(extraction, &failure) == false,
               "extraction_command_fails_when_tar_fails_part_way");

  ProdigyPreparedBundleInstall prepared = {};
  suite.expect(prodigyPrepareBundleInstall(bundle, installRoot, bundleDigest, executableDigest, prepared, &failure) == false,
               "prepare_rejects_part_way_extraction");
  suite.expect(prepared.prepared == false, "prepare_part_way_extraction_leaves_no_transaction");
  suite.expect(stageEntriesRemain(root, "install.incoming.") == false,
               "prepare_part_way_extraction_discards_private_stage");
}

static std::string native(const String& text)
{
  return std::string(reinterpret_cast<const char *>(text.data()), text.size());
}

// One install root with a bundle for its next update.
struct StageFixture {
  std::string root, source, bundle, bootstrapLock;
  String installRoot, bundlePath, bundleDigest, executableDigest;

  bool create(const std::string& base)
  {
    root = base + "/prodigy";
    source = base + "/runtime";
    bundle = base + "/next.bundle.tar.zst";
    bootstrapLock = base + "/bootstrap.lock";
    installRoot.assign(root.c_str());
    bundlePath.assign(bundle.c_str());
    String command = {}, failure = {};
    command.assign(("set -eu; mkdir -p '" + source + "/lib'; printf '\\177ELF-runtime' > '" + source + "/prodigy'; chmod 0755 '" + source +
                    "/prodigy'; printf library > '" + source + "/lib/lib.so'; tar --zstd -cf '" + bundle + "' -C '" + source +
                    "' prodigy lib").c_str());
    if (!runShell(command) || !prodigyComputeFileSHA256Hex(bundlePath, bundleDigest, &failure)) return false;
    String executable = {};
    executable.assign((source + "/prodigy").c_str());
    std::ofstream(bundle + ".sha256") << native(bundleDigest) << "\n";
    return prodigyComputeFileSHA256Hex(executable, executableDigest, &failure) && install(root);
  }

  // A complete installation, as any installer leaves it.
  bool install(const std::string& target)
  {
    String command = {}, path = {}, failure = {};
    path.assign(target.c_str());
    prodigyBuildBundleExtractionCommand(bundlePath, path, command);
    return prodigyRunLocalShellCommand(command, &failure);
  }

  std::set<std::string> stages() const
  {
    std::set<std::string> found;
    for (const auto& entry : std::filesystem::directory_iterator(std::filesystem::path(root).parent_path()))
      if (entry.path().string().starts_with(root + ".incoming.")) found.insert(entry.path().string());
    return found;
  }

  // Prepares an update in another process that dies before its exec.
  std::string prepareAndDie(bool selfExec)
  {
    const std::set<std::string> before = stages();
    const pid_t child = ::fork();
    if (child == 0)
    {
      ProdigyPreparedBundleInstall prepared;
      String failure = {};
      const bool ready = selfExec
          ? prodigyPrepareSelfExecBundleInstall(bundlePath, installRoot, bundleDigest, executableDigest, prepared, &failure)
          : prodigyPrepareBundleInstall(bundlePath, installRoot, bundleDigest, executableDigest, prepared, &failure);
      if (!ready) std::fprintf(stderr, "prepare failed: %s\n", failure.c_str());
      ::_exit(ready ? 0 : 1);
    }
    int status = -1;
    if (child < 0 || ::waitpid(child, &status, 0) != child || status != 0) return {};
    for (const std::string& stage : stages())
      if (!before.contains(stage)) return stage;
    return {};
  }

  uint32_t sweep(int64_t laterSeconds, uid_t owner = ::geteuid()) const
  {
    String lock = {};
    lock.assign(bootstrapLock.c_str());
    return prodigySweepAbandonedInstallStages(installRoot, lock, owner, int64_t(::time(nullptr)) + laterSeconds);
  }
};

static bool present(const std::string& path)
{
  struct stat metadata = {};
  return ::lstat(path.c_str(), &metadata) == 0;
}

// A Brain or worker that dies between preparing its successor and the exec
// leaves a whole copy of the runtime behind. A later preparation removes it,
// and nothing that anybody can still need.
static void testAbandonedInstallStages(TestSuite& suite, const std::string& base)
{
  constexpr int64_t later = prodigyAbandonedInstallStageSeconds + 60;
  StageFixture fixture;
  suite.expect(fixture.create(base), "stage_fixture_created");
  const std::string prefix = fixture.root + ".incoming.";

  const std::string crashed = fixture.prepareAndDie(false), recorded = fixture.prepareAndDie(true), partial = prefix + "PART01";
  std::filesystem::create_directory(partial);
  std::ofstream(partial + "/prodigy") << "half";
  suite.expect(!crashed.empty() && !recorded.empty() && fixture.stages().size() == 3, "stage_crashed_prepares_leave_stages");
  suite.expect(fixture.sweep(60) == 0 && fixture.stages().size() == 3, "stage_young_ones_stay");
  suite.expect(fixture.sweep(later, ::geteuid() + 1) == 0 && fixture.stages().size() == 3, "stage_of_another_owner_stays");
  {
    const int bootstrap = ::open(fixture.bootstrapLock.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    suite.expect(bootstrap >= 0 && ::flock(bootstrap, LOCK_EX | LOCK_NB) == 0 && fixture.sweep(later) == 0 &&
                     fixture.stages().size() == 3,
                 "stage_sweep_skips_while_a_bootstrap_runs");
    ::close(bootstrap);
  }

  // What the sweep must leave: names it did not make, a link, and a complete
  // copy that nothing proves unpublished, as a reinstall leaves of the
  // predecessor an update kept.
  const std::string target = base + "/elsewhere";
  const std::vector<std::string> foreign = {prefix + "short", prefix + "toolong", prefix + "ab_def", prefix + "LINK01", prefix + "KEPT01"};
  for (uint32_t index = 0; index < 3; ++index) std::filesystem::create_directory(foreign[index]);
  std::filesystem::create_directory(target);
  std::ofstream(target + "/keep") << "x";
  std::filesystem::create_directory_symlink(target, foreign[3]);
  suite.expect(fixture.install(foreign[4]), "stage_kept_predecessor_created");
  suite.expect(fixture.sweep(later) == 3 && !present(crashed) && !present(recorded) && !present(partial), "stage_crashed_ones_are_swept_later");
  bool kept = present(target + "/keep");
  for (const std::string& path : foreign) kept = kept && present(path);
  suite.expect(kept && fixture.stages().size() == foreign.size(), "stage_unclear_ones_stay");
  suite.expect(present(fixture.root + "/prodigy"), "stage_live_root_stays");

  // The next preparation is what sweeps: it reports a name it cannot place.
  {
    const std::string log = base + "/sweep.log";
    std::fflush(stderr);
    const int previous = ::dup(STDERR_FILENO), captured = ::open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    ::dup2(captured, STDERR_FILENO);
    std::filesystem::create_directory(prefix + "x");
    ProdigyPreparedBundleInstall prepared;
    String failure = {};
    const bool ready = prodigyPrepareBundleInstall(
        fixture.bundlePath, fixture.installRoot, fixture.bundleDigest, fixture.executableDigest, prepared, &failure);
    ::dup2(previous, STDERR_FILENO);
    ::close(previous);
    ::close(captured);
    std::stringstream text;
    text << std::ifstream(log).rdbuf();
    suite.expect(ready && text.str().find(prefix + "x") != std::string::npos, "stage_prepare_sweeps");
    suite.expect(text.str().find(foreign[0]) == std::string::npos, "stage_kept_one_is_reported_once");
    std::filesystem::remove(prefix + "x");
  }
  for (const std::string& path : foreign) std::filesystem::remove_all(path);

  // An update that went through: the live root names the predecessor it kept,
  // also after an installer moved that root aside.
  const std::string predecessor = fixture.prepareAndDie(true), aside = base + "/aside";
  std::filesystem::rename(fixture.root, aside);
  std::filesystem::rename(predecessor, fixture.root);
  std::filesystem::rename(aside, predecessor);
  // Without the record this one is provably half an extraction.
  std::filesystem::remove(predecessor + "/prodigy.bundle.tar.zst.sha256");
  suite.expect(fixture.sweep(later) == 0 && present(predecessor + "/prodigy"), "stage_recorded_predecessor_stays");
  std::filesystem::rename(fixture.root, fixture.root + ".prev");
  suite.expect(fixture.install(fixture.root) && fixture.sweep(later) == 0 && present(predecessor + "/prodigy"),
               "stage_recorded_in_the_previous_root_stays");
  std::ofstream(fixture.root + ".prev/" + prodigySelfExecBundleRetirementRecordName) << "damaged";
  suite.expect(fixture.sweep(later) == 0 && present(predecessor + "/prodigy"), "stage_unreadable_record_keeps_all");
}

static void testInstallRootLock(TestSuite& suite, const std::string& base)
{
  StageFixture fixture;
  suite.expect(fixture.create(base), "install_lock_fixture_created");
  String failure = {};
  auto prepare = [&](ProdigyPreparedBundleInstall& prepared, uint32_t waitMs) {
    return prodigyPrepareBundleInstall(fixture.bundlePath, fixture.installRoot, fixture.bundleDigest,
                                       fixture.executableDigest, prepared, &failure, waitMs);
  };
  ProdigyPreparedBundleInstall first, second;
  suite.expect(prepare(first, 0) && (::fcntl(first.installLockFD, F_GETFD) & FD_CLOEXEC) != 0, "install_lock_held_by_a_prepared_install");
  const std::string stage = native(first.stageRoot);
  suite.expect(!prepare(second, 200) && !second.prepared && second.installLockFD < 0 &&
                   native(failure).find("try again later") != std::string::npos && present(stage) && fixture.stages().size() == 1,
               "install_lock_second_prepare_fails_and_leaves_the_first");
  {
    // It waits for a holder that ends in time.
    std::thread release([&] {
      ::usleep(300'000);
      (void)prodigyDiscardPreparedBundleInstall(first, nullptr);
    });
    suite.expect(prepare(second, 10'000) && !present(stage), "install_lock_second_prepare_follows_the_first");
    release.join();
    suite.expect(prodigyDiscardPreparedBundleInstall(second, nullptr), "install_lock_second_discarded");
  }
  suite.expect(!fixture.prepareAndDie(false).empty() && prepare(second, 0), "install_lock_released_by_a_dead_holder");
  second.installLockFD = -1;

  // A lock file that cannot be used is no reason to refuse an update.
  std::filesystem::remove(fixture.root + ".install.lock");
  std::filesystem::create_directory(fixture.root + ".install.lock");
  ProdigyPreparedBundleInstall unlocked;
  suite.expect(prepare(unlocked, 0) && unlocked.installLockFD < 0, "install_lock_unusable_file_does_not_fail_an_update");

  // The shell installers: a busy lock leaves the root alone, and only a root
  // in service has one.
  const std::string tools = base + "/tools", arguments = base + "/flock.args", private_ = base + "/private";
  std::filesystem::remove(fixture.root + ".install.lock");
  std::filesystem::create_directory(tools);
  std::ofstream(tools + "/flock") << "#!/bin/sh\necho \"$@\" > '" << arguments << "'\nexit 1\n";
  ::chmod((tools + "/flock").c_str(), 0755);
  const std::string path = ::getenv("PATH");
  ::setenv("PATH", (tools + ":" + path).c_str(), 1);
  std::ofstream(fixture.root + "/untouched") << "x";
  String privateRoot = {};
  privateRoot.assign(private_.c_str());
  suite.expect(!prodigyInstallBundleToRoot(fixture.bundlePath, fixture.installRoot, &failure, true) && present(fixture.root + "/untouched"),
               "install_lock_busy_installer_changes_nothing");
  std::stringstream asked;
  asked << std::ifstream(arguments).rdbuf();
  suite.expect(asked.str() == "-w 30 9\n", "install_lock_installer_waits_with_a_bound");
  suite.expect(prodigyInstallBundleToRoot(fixture.bundlePath, privateRoot, &failure) && !present(private_ + ".install.lock"),
               "install_lock_not_taken_for_a_private_root");
  std::ofstream(tools + "/flock") << "#!/bin/sh\nexit 0\n";
  suite.expect(prodigyInstallBundleToRoot(fixture.bundlePath, fixture.installRoot, &failure, true) && !present(fixture.root + "/untouched"),
               "install_lock_free_installer_replaces_the_root");
  ::setenv("PATH", path.c_str(), 1);
}

int main(void)
{
  TestSuite suite;
  std::string scratchTemplate = prodigyTestScratchTemplate("prodigy-bundle-extraction-unit-XXXXXX");
  char *scratch = ::mkdtemp(scratchTemplate.data());
  suite.expect(scratch != nullptr, "mkdtemp");
  if (scratch == nullptr) return EXIT_FAILURE;

  String root = {};
  root.assign(scratch);
  testTruncatedBundleIsRejected(suite, root);
  for (const char *name : {"/stages", "/lock"}) std::filesystem::create_directory(std::string(scratch) + name);
  testAbandonedInstallStages(suite, std::string(scratch) + "/stages");
  testInstallRootLock(suite, std::string(scratch) + "/lock");

  String cleanup = {};
  cleanup.assign("rm -rf "_ctv);
  prodigyAppendShellSingleQuoted(cleanup, root);
  (void)runShell(cleanup);

  std::fprintf(stderr, "Bundle extraction failures=%d\n", suite.failed);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
