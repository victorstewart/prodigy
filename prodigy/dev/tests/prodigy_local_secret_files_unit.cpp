#include <prodigy/remote.bootstrap.h>
#include <services/debug.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

// Local staging helpers write bootstrap secrets and build the tree that is
// extracted onto a remote host's root filesystem.

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    std::fprintf(stderr, "%s: %s\n", condition ? "PASS" : "FAIL", name);
    failed += condition ? 0 : 1;
  }
};

static String text(const std::string& value)
{
  String result = {};
  result.assign(value.c_str());
  return result;
}

static mode_t modeOf(const std::string& path)
{
  struct stat status = {};
  return ::lstat(path.c_str(), &status) == 0 ? (status.st_mode & 07777) : mode_t(07777);
}

static void testStagedDirectoryModesIgnoreUmask(TestSuite& suite, const std::string& root)
{
  // Mothership runs with an owner-only umask. Staged parents become remote
  // directories, so their modes must be explicit.
  const mode_t previous = ::umask(077);
  const std::string leaf = root + "/stage/var/lib/prodigy/ssh";
  String failure = {};
  suite.expect(prodigyEnsureLocalDirectoryPath(text(leaf), 0700, &failure), "ensure_staged_directory");
  suite.expect(modeOf(root + "/stage") == 0755, "staged_parent_stage_public");
  suite.expect(modeOf(root + "/stage/var") == 0755, "staged_parent_var_public");
  suite.expect(modeOf(root + "/stage/var/lib") == 0755, "staged_parent_var_lib_public");
  suite.expect(modeOf(root + "/stage/var/lib/prodigy") == 0755, "staged_parent_prodigy_explicit");
  suite.expect(modeOf(leaf) == 0700, "staged_leaf_uses_requested_mode");
  ::umask(previous);
}

int main(void)
{
  TestSuite suite;

  char scratch[] = "/tmp/prodigy-local-secret-files-XXXXXX";
  if (::mkdtemp(scratch) == nullptr)
  {
    std::fprintf(stderr, "mkdtemp failed\n");
    return EXIT_FAILURE;
  }
  const std::string root(scratch);

  testStagedDirectoryModesIgnoreUmask(suite, root);

  std::error_code cleanupError = {};
  std::filesystem::remove_all(root, cleanupError);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
