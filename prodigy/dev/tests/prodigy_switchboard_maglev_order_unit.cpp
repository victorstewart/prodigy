#include <limits.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <utility>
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

using Ring = decltype(MaglevFixture::MaglevHashV2::generateHashRingForEndpoints({}));

static double shareOf(const Ring& ring, uint32_t num)
{
  return double(std::count(ring.begin(), ring.end(), num)) / double(ring.size());
}

static double moved(const Ring& before, const Ring& after)
{
  uint32_t slots = 0;
  for (size_t slot = 0; slot < before.size(); ++slot) slots += before[slot] != after[slot];
  return double(slots) / double(before.size());
}

static std::vector<Endpoint> copies(uint32_t count, uint64_t weight)
{
  std::vector<Endpoint> endpoints;
  for (uint32_t num = 1; num <= count; ++num)
    endpoints.push_back({num, weight, (uint64_t(num) * 0x9e3779b97f4a7c15ull) ^ (uint64_t(num) << 7)});
  return endpoints;
}

// The master scales the planned weights by live factors
// (prodigy/ingress.weights.h).
static void testScaledWeights(void)
{
  using Maglev = MaglevFixture::MaglevHashV2;
  bool same = true;
  for (uint32_t count : {2u, 10u, 160u})
  {
    auto planned = copies(count, 1);
    for (Endpoint& endpoint : planned) endpoint.weight = 1 + endpoint.num % 3;
    auto scaled = planned;
    for (Endpoint& endpoint : scaled) endpoint.weight *= 1024;
    same = same && Maglev::generateHashRingForEndpoints(planned) == Maglev::generateHashRingForEndpoints(scaled);
  }
  expect(same, "switchboard_maglev_ring_is_identical_when_all_weights_scale_alike");

  // The largest planned weight times the largest factor needs 48 bits.
  auto wide = copies(3, uint64_t(UINT32_MAX) * 32);
  wide[1].weight = uint64_t(UINT32_MAX) * 64;
  const Ring wideRing = Maglev::generateHashRingForEndpoints(wide);
  expect(std::abs(shareOf(wideRing, 2) - 0.5) < 0.001 && std::abs(shareOf(wideRing, 1) - 0.25) < 0.001,
         "switchboard_maglev_weights_beyond_32_bits_keep_their_ratio");

  for (uint32_t count : {2u, 10u, 160u, 2000u})
  {
    auto weighted = copies(count, 1024 * 1024);
    uint64_t total = 0;
    for (Endpoint& endpoint : weighted)
    {
      endpoint.weight = 1024 * uint64_t(256 + 32 * (endpoint.num % 64));
      total += endpoint.weight;
    }
    const Ring ring = Maglev::generateHashRingForEndpoints(weighted);
    std::vector<uint32_t> slots(count + 1, 0);
    for (uint32_t num : ring) slots[num] += 1;
    bool close = true;
    for (const Endpoint& endpoint : weighted)
    {
      const double wanted = double(endpoint.weight) / double(total) * RING_SIZE;
      close = close && std::abs(double(slots[endpoint.num]) - wanted) <= std::max(2.0, wanted * 0.02);
    }
    char name[96] = {};
    std::snprintf(name, sizeof(name), "switchboard_maglev_shares_follow_the_weights_of_%u_copies", count);
    expect(close, name);
  }

  // Slots that move can cost a TCP flow whose affinity entry is lost.
  for (const auto& [count, most] : {std::pair {2u, 0.06}, std::pair {10u, 0.03}, std::pair {160u, 0.01}})
  {
    auto changed = copies(count, 1024 * 1024);
    const Ring before = Maglev::generateHashRingForEndpoints(changed);
    changed[count / 2].weight = 1280 * 1024;
    const Ring after = Maglev::generateHashRingForEndpoints(changed);
    char name[96] = {};
    std::snprintf(name, sizeof(name), "switchboard_maglev_quarter_more_weight_moves_few_slots_of_%u_copies", count);
    expect(moved(before, after) > 0 && moved(before, after) <= most, name);
  }
}

int main(void)
{
  testScaledWeights();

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
