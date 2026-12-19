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
#include <sys/stat.h>
#include <unistd.h>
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

  String cleanup = {};
  cleanup.assign("rm -rf "_ctv);
  prodigyAppendShellSingleQuoted(cleanup, root);
  (void)runShell(cleanup);

  std::fprintf(stderr, "Bundle extraction failures=%d\n", suite.failed);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
