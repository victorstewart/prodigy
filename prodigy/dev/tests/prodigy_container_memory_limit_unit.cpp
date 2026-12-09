#include <prodigy/neuron/container.memory.limit.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

int main()
{
  char directory[] = "/tmp/prodigy-memory-limit.XXXXXX";
  if (mkdtemp(directory) == nullptr) return EXIT_FAILURE;

  const std::filesystem::path root(directory);
  const int fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  auto set = [&](const char *name, const char *value) { std::ofstream(root / name) << value << '\n'; };
  auto get = [&](const char *name) {
    std::ifstream file(root / name);
    std::string value((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
    if (!value.empty() && value.back() == '\n') value.pop_back();
    return value;
  };
  unsigned failures = 0;
  auto expect = [&](bool okay, const char *name) {
    if (okay) return;
    std::fprintf(stderr, "FAIL: %s\n", name);
    ++failures;
  };

  set("memory.low", "268435456");
  set("memory.high", "268435456");
  set("memory.max", "268435456");
  set("memory.current", "201326592");
  set("memory.stat", "anon 201326592\nfile 0\ninactive_file 0\nactive_file 0");

  expect(fd >= 0 && prodigyApplyContainerMemoryLimitAt(fd, 512) == nullptr &&
             get("memory.low") == "536870912" && get("memory.high") == "536870912" &&
             get("memory.max") == "536870912",
         "growth updates the hard memory limit and reads it back");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 128) != nullptr && get("memory.max") == "536870912",
         "shrink below current usage keeps the prior hard limit");

  // 480 MiB charged, 400 MiB of it inactive page cache: the 80 MiB working set
  // fits under 256 MiB, so the shrink proceeds and the kernel reclaims cache.
  set("memory.current", "503316480");
  set("memory.stat", "anon 83886080\nfile 419430400\ninactive_file 419430400\nactive_file 0");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 256) == nullptr && get("memory.max") == "268435456" &&
             get("memory.high") == "268435456" && get("memory.low") == "268435456",
         "shrink judges the working set, not reclaimable page cache");
  // Hot (active) file pages stay in the working set and still refuse it.
  set("memory.stat", "anon 83886080\nfile 419430400\ninactive_file 0\nactive_file 419430400");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 128) != nullptr && get("memory.max") == "268435456",
         "shrink below the active working set keeps the prior hard limit");
  std::filesystem::remove(root / "memory.stat");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 128) != nullptr && get("memory.max") == "268435456",
         "shrink fails closed without memory.stat");
  set("memory.current", "201326592");
  set("memory.stat", "anon 201326592\nfile 0\ninactive_file 0\nactive_file 0");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 512) == nullptr && get("memory.max") == "536870912",
         "growth restores the fixture limit");

  std::filesystem::remove(root / "memory.max");
  expect(prodigyApplyContainerMemoryLimitAt(fd, 768) != nullptr &&
             !std::filesystem::exists(root / "memory.max") &&
             get("memory.low") == "536870912" && get("memory.high") == "536870912",
         "growth fails if the hard limit cannot be read");

  set("memory.max", "536870912");
  auto changeThenLoseReadback = [&](const char *name, const std::string& value) {
    set(name, value.c_str());
    return std::string_view(name) != "memory.max" || value == "536870912";
  };
  const char *failure = prodigyApplyContainerMemoryLimit(768, get, changeThenLoseReadback);
  expect(failure != nullptr && std::string_view(failure) == "could not apply and verify the container memory limits" &&
             get("memory.max") == "536870912" && get("memory.high") == "536870912" && get("memory.low") == "536870912",
         "failed hard-limit verification restores all prior controls after the write took effect");

  auto refuseHardLimitRollback = [&](const char *name, const std::string& value) {
    if (std::string_view(name) != "memory.max" || value != "536870912") set(name, value.c_str());
    return std::string_view(name) != "memory.max";
  };
  failure = prodigyApplyContainerMemoryLimit(768, get, refuseHardLimitRollback);
  expect(failure != nullptr && std::string_view(failure) == "could not restore and verify the original container memory limits" &&
             get("memory.high") == "536870912" && get("memory.low") == "536870912",
         "failed hard-limit restoration still restores both soft controls and reports the remaining failure");

  if (fd >= 0) close(fd);
  std::filesystem::remove_all(root);
  if (failures == 0) std::puts("PASS: container memory limit growth, working-set shrink refusal and missing control");
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
