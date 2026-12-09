#include <prodigy/neuron/container.cpu.quota.h>

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

// A shared-CPU container's in-place core step rewrites its slice's cpu.max to
// the new millicore budget and reads it back; the Neuron refuses the step when
// the quota cannot be applied.
int main()
{
  char directory[] = "/tmp/prodigy-cpu-quota.XXXXXX";
  if (mkdtemp(directory) == nullptr) return EXIT_FAILURE;

  const std::filesystem::path root(directory);
  const int fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  auto set = [&](const char *value) { std::ofstream(root / "cpu.max") << value << '\n'; };
  auto get = [&]() {
    std::ifstream file(root / "cpu.max");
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

  expect(prodigySharedCPUQuotaString(1'250) == "1250000 1000000", "quota keeps a fractional-core budget");

  set("2500000 1000000");
  expect(fd >= 0 && prodigyApplySharedCPUQuotaAt(fd, 4'500) == nullptr && get() == "4500000 1000000",
         "a core step up rewrites cpu.max to the larger budget");
  expect(prodigyApplySharedCPUQuotaAt(fd, 3'500) == nullptr && get() == "3500000 1000000",
         "a core step down rewrites cpu.max to the smaller budget");
  expect(prodigyApplySharedCPUQuotaAt(fd, 0) != nullptr && get() == "3500000 1000000",
         "a zero budget is refused and keeps the prior quota");
  expect(prodigyApplySharedCPUQuotaAt(-1, 3'000) != nullptr, "a missing slice is refused");

  std::filesystem::remove(root / "cpu.max");
  expect(prodigyApplySharedCPUQuotaAt(fd, 3'000) != nullptr && !std::filesystem::exists(root / "cpu.max"),
         "a slice without cpu.max fails closed");

  if (fd >= 0) close(fd);
  std::filesystem::remove_all(root);
  if (failures == 0) std::puts("PASS: shared CPU quota rewrite, readback and refusal");
  return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
