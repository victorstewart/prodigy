#include <prodigy/startup.inputs.h>
#include <services/debug.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>

// First-boot inputs carry bootstrap SSH keys and transport TLS keys.

class TestSuite {
public:

  int failed = 0;

  void expect(bool condition, const char *name)
  {
    std::fprintf(stderr, "%s: %s\n", condition ? "PASS" : "FAIL", name);
    failed += condition ? 0 : 1;
  }
};

static bool parse(std::initializer_list<const char *> values, ProdigyStartupArguments& arguments, String& failure)
{
  std::vector<char *> argv;
  argv.push_back(const_cast<char *>("prodigy"));
  for (const char *value : values)
  {
    argv.push_back(const_cast<char *>(value));
  }
  argv.push_back(nullptr);
  return prodigyParseStartupArguments(int(argv.size() - 1), argv.data(), arguments, failure);
}

static void testBootJSONArgumentRejected(TestSuite& suite)
{
  ProdigyStartupArguments arguments = {};
  String failure = {};
  suite.expect(parse({"--boot-json={\"nodeRole\":\"brain\"}"}, arguments, failure) == false, "inline_boot_json_rejected");
  suite.expect(failure.size() > 0 && arguments.bootJSONPath.size() == 0, "inline_boot_json_reports_failure");

  suite.expect(parse({"--boot-json", "{}"}, arguments, failure) == false, "separate_boot_json_rejected");

  suite.expect(parse({"--boot-json-path=/var/lib/prodigy/boot.json", "--isolated", "--netdev=bond0",
                      "--transport-tls-json-path=/var/lib/prodigy/transport.tls.json",
                      "--persist-only", "--reset-brain-snapshot", "--print-boot-state"},
                     arguments, failure),
               "boot_json_path_accepted");
  suite.expect(arguments.bootJSONPath.equals("/var/lib/prodigy/boot.json"_ctv), "boot_json_path_parsed");
  suite.expect(arguments.transportTLSJSONPath.equals("/var/lib/prodigy/transport.tls.json"_ctv), "transport_tls_path_parsed");
  suite.expect(arguments.haveNetdev && arguments.netdev.equals("bond0"_ctv), "netdev_parsed");
  suite.expect(arguments.persistOnly && arguments.resetBrainSnapshot && arguments.printBootState, "flags_parsed");
}

int main(void)
{
  TestSuite suite;
  testBootJSONArgumentRejected(suite);
  return suite.failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
