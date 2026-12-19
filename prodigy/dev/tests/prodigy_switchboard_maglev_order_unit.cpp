#include <limits.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <vector>

#include <networking/includes.h>
#include <services/debug.h>

#include <switchboard/common/constants.h>

// Ring identity must not depend on the order a caller collected endpoints in:
// SwitchboardPortal::wormholes is a hash set of pointers, so its iteration
// order differs per machine and per restart.
namespace MaglevFixture {
#include <switchboard/maglevhashv2.h>
}

using Endpoint = MaglevFixture::MaglevHashV2::Endpoint;

static int failed = 0;

static void expect(bool condition, const char *name)
{
  if (condition) basics_log("PASS: %s\n", name);
  else
  {
    std::fprintf(stderr, "FAIL: %s\n", name);
    failed += 1;
  }
}

int main(void)
{
  std::vector<Endpoint> endpoints = {
      {11, 1, 0x9e3779b97f4a7c15ull},
      {22, 1, 0xc2b2ae3d27d4eb4full},
      {33, 2, 0x165667b19e3779f9ull},
      {44, 1, 0x27d4eb2f165667c5ull},
  };
  std::sort(endpoints.begin(), endpoints.end(), [](const Endpoint& a, const Endpoint& b) { return a.num < b.num; });

  const auto reference = MaglevFixture::MaglevHashV2::generateHashRingForEndpoints(endpoints);
  bool allEqual = true;
  uint32_t permutations = 0;
  do
  {
    permutations += 1;
    if (MaglevFixture::MaglevHashV2::generateHashRingForEndpoints(endpoints) != reference) allEqual = false;
  } while (std::next_permutation(endpoints.begin(), endpoints.end(), [](const Endpoint& a, const Endpoint& b) { return a.num < b.num; }));
  expect(permutations == 24 && allEqual, "switchboard_maglev_ring_independent_of_endpoint_insertion_order");

  // Companion vectors (state fingerprints) follow their endpoint, so the
  // republication check compares like with like.
  std::vector<Endpoint> forward = {{5, 1, 50}, {3, 1, 30}, {9, 1, 90}};
  std::vector<uint64_t> forwardPrints = {500, 300, 900};
  std::vector<Endpoint> reverse = {{9, 1, 90}, {3, 1, 30}, {5, 1, 50}};
  std::vector<uint64_t> reversePrints = {900, 300, 500};
  MaglevFixture::MaglevHashV2::canonicalizeEndpoints(forward, forwardPrints);
  MaglevFixture::MaglevHashV2::canonicalizeEndpoints(reverse, reversePrints);
  bool sameOrder = forward.size() == reverse.size();
  for (size_t i = 0; sameOrder && i < forward.size(); ++i)
    sameOrder = forward[i].num == reverse[i].num && forward[i].hash == reverse[i].hash;
  expect(sameOrder && forward[0].num == 3 && forward[1].num == 5 && forward[2].num == 9,
         "switchboard_maglev_canonical_endpoint_order_is_insertion_independent");
  expect(forwardPrints == std::vector<uint64_t>({300, 500, 900}) && reversePrints == forwardPrints,
         "switchboard_maglev_canonical_order_carries_state_fingerprints");

  return failed == 0 ? 0 : 1;
}
