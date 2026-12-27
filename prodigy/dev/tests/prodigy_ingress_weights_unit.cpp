#include <prodigy/ingress.weights.h>
#include <prodigy/user.capacity.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <numeric>
#include <random>
#include <string>
#include <vector>

using Load = ProdigyIngressLoad;
using Balance = ProdigyIngressBalance;
constexpr static uint16_t neutral = ProdigyIngressFactor::neutral;
constexpr static uint64_t old = 24ull * 60 * 60 * 1000;

static int failed = 0;

static void expect(bool condition, const char *name)
{
  if (condition) std::printf("PASS: %s\n", name);
  else
  {
    std::fprintf(stderr, "FAIL: %s\n", name);
    failed += 1;
  }
}

static Load reporting(uint32_t permille, uint64_t ageMs = old, uint16_t previous = neutral)
{
  Load load = {};
  load.permille = permille;
  load.ageMs = ageMs;
  load.previous = previous;
  load.reported = load.fresh = true;
  return load;
}

static Load silentSinceStart(void)
{
  Load load = {};
  load.ageMs = old;
  return load;
}

// The part of all new connections that one copy gets.
static double shareOf(const std::vector<uint16_t>& factors, size_t index)
{
  return double(factors[index]) / std::accumulate(factors.begin(), factors.end(), 0.0);
}

static void testEmptiestCopyIsNotFlooded(void)
{
  for (size_t copies : {size_t(2), size_t(3), size_t(10), size_t(160), size_t(2000)})
  {
    std::vector<Load> loads(copies, reporting(610));
    loads[copies / 2] = reporting(0);
    auto factors = prodigyIngressFactors(loads, false);
    const double fair = 1.0 / double(copies);
    const double most = std::min(Balance::mostShare, Balance::mostMultiple * fair);
    // One step of rounding.
    const double slack = 1.0 + 2.0 * Balance::step / double(neutral);
    const double share = shareOf(factors, copies / 2);
    char name[96] = {};
    std::snprintf(name, sizeof(name), "ingress_weights_empty_copy_of_%zu_gets_more_within_its_cap", copies);
    expect(share > 1.4 * fair && share <= most * slack, name);

    // A new copy starts with a fair share at most.
    loads[copies / 2] = reporting(0, 0);
    factors = prodigyIngressFactors(loads, false);
    std::snprintf(name, sizeof(name), "ingress_weights_new_copy_of_%zu_starts_with_a_fair_share", copies);
    expect(shareOf(factors, copies / 2) <= fair * slack && shareOf(factors, copies / 2) > 0.5 * fair, name);
  }
}

static void testSlowStartGrowsWithAge(void)
{
  std::vector<Load> loads(11, reporting(610));
  double last = 0;
  bool grows = true;
  for (uint64_t age : {0, 30'000, 60'000, 90'000, 120'000})
  {
    loads[10] = reporting(0, age);
    const double share = shareOf(prodigyIngressFactors(loads, false), 10);
    grows = grows && share > last;
    last = share;
  }
  loads[10] = reporting(0, 240'000);
  expect(grows && shareOf(prodigyIngressFactors(loads, false), 10) == last, "ingress_weights_slow_start_ends_after_two_minutes");
}

static void testFullLeavingAndReopening(void)
{
  auto factors = prodigyIngressFactors(std::vector<Load>{reporting(980), reporting(600), reporting(500)}, false);
  expect(factors[0] == 0 && factors[1] > 0 && factors[2] > factors[1], "ingress_weights_full_copy_gets_no_new_connections");
  factors = prodigyIngressFactors(std::vector<Load>{reporting(980), reporting(990)}, false);
  expect(factors[0] > 0 && factors[1] > 0, "ingress_weights_full_copies_serve_when_all_are_full");
  factors = prodigyIngressFactors(std::vector<Load>{reporting(940, old, 0), reporting(600), reporting(600)}, false);
  expect(factors[0] == 0, "ingress_weights_full_copy_waits_below_the_mark_that_closed_it");
  factors = prodigyIngressFactors(std::vector<Load>{reporting(920, old, 0), reporting(600), reporting(600)}, false);
  expect(factors[0] > 0, "ingress_weights_full_copy_opens_again");

  Load leaving = reporting(500);
  leaving.open = false;
  factors = prodigyIngressFactors(std::vector<Load>{leaving, reporting(500), reporting(500)}, false);
  expect(factors[0] == 0 && factors[1] == neutral && factors[2] == neutral, "ingress_weights_leaving_copy_gets_no_new_connections");
  factors = prodigyIngressFactors(std::vector<Load>{leaving, leaving}, false);
  expect(factors[0] > 0 && factors[1] > 0, "ingress_weights_leaving_copies_serve_when_no_other_can");
  factors = prodigyIngressFactors(std::vector<Load>{leaving, reporting(990)}, false);
  expect(factors[0] == 0 && factors[1] == neutral, "ingress_weights_full_copy_serves_before_a_leaving_one");
}

static void testMissingReports(void)
{
  auto factors = prodigyIngressFactors(std::vector<Load>(5, silentSinceStart()), false);
  expect(std::all_of(factors.begin(), factors.end(), [](uint16_t factor) { return factor == neutral; }),
         "ingress_weights_stay_as_planned_without_any_report");

  // An older version that reports nothing counts as average, not as empty.
  factors = prodigyIngressFactors(std::vector<Load>{silentSinceStart(), reporting(500), reporting(800)}, false);
  expect(factors[0] > factors[2] && factors[0] < factors[1], "ingress_weights_unknown_copy_counts_as_average");

  Load silent = reporting(100, old, 2000);
  silent.fresh = false;
  factors = prodigyIngressFactors(std::vector<Load>{silent, reporting(500), reporting(500)}, false);
  expect(shareOf(factors, 0) <= 0.35, "ingress_weights_silent_copy_loses_its_larger_share");
  silent.previous = 256;
  factors = prodigyIngressFactors(std::vector<Load>{silent, reporting(500), reporting(500)}, false);
  expect(factors[0] < factors[1] / 2, "ingress_weights_silent_copy_never_gets_more_than_before");
}

static void testTcpWaitsUntilACopyRunsShort(void)
{
  auto factors = prodigyIngressFactors(std::vector<Load>{reporting(100), reporting(600)}, true);
  expect(factors[0] == neutral && factors[1] == neutral, "ingress_weights_tcp_ring_stays_as_planned");
  factors = prodigyIngressFactors(std::vector<Load>{reporting(100), reporting(800)}, true);
  expect(factors[0] > neutral && factors[1] < neutral, "ingress_weights_tcp_ring_moves_when_a_copy_runs_short");
}

static void testSmallChangesKeepTheRing(void)
{
  std::vector<Load> loads = {reporting(500, old, 1056), reporting(510, old, 992), reporting(495, old, 1024)};
  auto factors = prodigyIngressFactors(loads, false);
  expect(factors == std::vector<uint16_t>({1056, 992, 1024}), "ingress_weights_noise_keeps_the_former_factors");
  loads[0].permille = 300;
  factors = prodigyIngressFactors(loads, false);
  expect(factors[0] > 1056 + Balance::leastChange, "ingress_weights_a_real_difference_moves_them");
  factors = prodigyIngressFactors(std::vector<Load>{reporting(2), reporting(9), reporting(0)}, false);
  expect(factors == std::vector<uint16_t>(3, neutral), "ingress_weights_nearly_empty_copies_are_equal");
}

static void testOrderDoesNotMatter(void)
{
  std::mt19937 random(7);
  std::vector<Load> loads;
  for (uint32_t index = 0; index < 40; ++index)
  {
    Load load = reporting(random() % 1001, random() % 200'000, uint16_t(32 * (random() % 80)));
    load.fresh = random() % 8 != 0;
    load.open = random() % 8 != 0;
    loads.push_back(load);
  }
  const auto reference = prodigyIngressFactors(loads, false);
  std::vector<size_t> order(loads.size());
  std::iota(order.begin(), order.end(), 0);
  bool same = true;
  for (uint32_t round = 0; round < 50; ++round)
  {
    std::shuffle(order.begin(), order.end(), random);
    std::vector<Load> shuffled;
    for (size_t index : order) shuffled.push_back(loads[index]);
    const auto factors = prodigyIngressFactors(shuffled, false);
    for (size_t index = 0; index < order.size(); ++index) same = same && factors[index] == reference[order[index]];
  }
  expect(same, "ingress_weights_do_not_depend_on_the_order_of_copies");
}

// Ten copies hold 40,000 people each and new, empty ones join. A phone
// connects anew every 20 minutes on average, and the rings may change every
// 30 seconds.
static void testNewCopiesFillWithoutAStorm(void)
{
  for (size_t added : {size_t(1), size_t(3)})
  {
    const size_t copies = 10 + added;
    std::vector<double> people(copies, 0);
    std::fill(people.begin(), people.begin() + 10, 40'000);
    std::vector<uint16_t> factors(copies, neutral);
    uint32_t changes = 0;
    double busiest = 0;
    for (uint64_t round = 0; round < 240; ++round)
    {
      std::vector<Load> loads;
      for (size_t index = 0; index < copies; ++index)
        loads.push_back(reporting(uint32_t(people[index] * 1000 / 65'536), index < 10 ? old : round * 30'000, factors[index]));
      const auto next = prodigyIngressFactors(loads, false);
      changes += next != factors;
      factors = next;
      double moving = 0;
      for (double& held : people)
      {
        moving += held * 30 / 1200;
        held -= held * 30 / 1200;
      }
      for (size_t index = 0; index < copies; ++index)
      {
        const double arrivals = moving * shareOf(factors, index);
        people[index] += arrivals;
        busiest = std::max(busiest, arrivals / 30);
      }
    }
    const auto [least, most] = std::minmax_element(people.begin(), people.end());
    char name[96] = {};
    std::snprintf(name, sizeof(name), "ingress_weights_level_%zu_new_copies_in_two_hours", added);
    expect(*most < *least * 1.06, name);
    std::snprintf(name, sizeof(name), "ingress_weights_change_rings_rarely_for_%zu_new_copies", added);
    expect(changes < 20, name);
    std::snprintf(name, sizeof(name), "ingress_weights_spare_%zu_new_copies_a_sign_on_storm", added);
    expect(busiest < 100, name);
    std::printf("  changes=%u busiest=%.0f/s least=%.0f most=%.0f\n", changes, busiest, *least, *most);
  }
}

struct Bytes : std::string {
  void append(const uint8_t *data, size_t length) { std::string::append(reinterpret_cast<const char *>(data), length); }
  const uint8_t *body(void) const { return reinterpret_cast<const uint8_t *>(std::string::data()); }
};

static void testWire(void)
{
  Bytes bytes;
  bool known = false;
  std::vector<ProdigyIngressFactor> rows = {{0x03000093u, 443, 17, 2048}, {0xFFFFFFFFu, 65535, 6, 0}}, read;
  expect(prodigyEncodeIngressFactors(rows, bytes) &&
             bytes.size() == ProdigyIngressFactor::headerBytes + 2 * ProdigyIngressFactor::rowBytes &&
             prodigyDecodeIngressFactors(bytes.body(), bytes.size(), read, known) && known && read == rows,
         "ingress_weights_table_round_trip");
  expect(bytes.substr(0, 14) == std::string("\x01\x02\x00\x00\x00\x93\x00\x00\x03\xbb\x01\x11\x00\x08", 14),
         "ingress_weights_table_is_little_endian_and_packed");

  bool refused = true;
  for (size_t length = 0; length < bytes.size(); ++length)
    refused = refused && !prodigyDecodeIngressFactors(bytes.body(), length, read, known) && !known;
  Bytes longer = bytes;
  longer.push_back('\0');
  expect(refused && !prodigyDecodeIngressFactors(longer.body(), longer.size(), read, known) &&
             !prodigyDecodeIngressFactors(nullptr, 5, read, known),
         "ingress_weights_table_of_another_length_is_refused");
  Bytes huge = bytes;
  huge.replace(1, 4, "\xff\xff\xff\xff");
  expect(!prodigyDecodeIngressFactors(huge.body(), huge.size(), read, known), "ingress_weights_table_count_is_bounded");
  Bytes nobody = bytes;
  nobody.replace(5, 4, 4, '\0');
  expect(!prodigyDecodeIngressFactors(nobody.body(), nobody.size(), read, known), "ingress_weights_table_names_real_copies");
  Bytes newer = bytes;
  newer[0] = 2;
  expect(prodigyDecodeIngressFactors(newer.body(), newer.size(), read, known) && !known && read.empty(),
         "ingress_weights_newer_table_is_well_formed_and_unknown");
  newer[0] = 0;
  expect(!prodigyDecodeIngressFactors(newer.body(), newer.size(), read, known), "ingress_weights_table_version_zero_is_refused");

  rows.clear();
  expect(prodigyEncodeIngressFactors(rows, bytes) && prodigyDecodeIngressFactors(bytes.body(), bytes.size(), read, known) && known &&
             read.empty(),
         "ingress_weights_empty_table_round_trip");
  rows.assign(ProdigyIngressFactor::maximumRows + 1, {1, 1, 6, 0});
  expect(!prodigyEncodeIngressFactors(rows, bytes), "ingress_weights_table_size_is_bounded");
}

static void testCopiesForPeople(void)
{
  constexpr uint32_t limit = 65'536;
  using Capacity = ProdigyUserCapacity;
  expect(Capacity::copiesFor(0, limit) == 0 && Capacity::copiesFor(1'000, 0) == 0 && Capacity::copiesFor(1, limit) == 1,
         "user_capacity_needs_nothing_without_people_or_a_limit");
  expect(Capacity::copiesFor(limit + 1, limit) == 3, "user_capacity_survives_the_loss_of_one_copy");
  bool holds = true, idempotent = true, settled = true, never = true;
  for (double people = 1; people < 2e7; people *= 1.01)
    for (uint64_t copies = 1; copies < 400; copies += 1 + copies / 16)
    {
      const uint64_t grown = Capacity::grownTo(people, limit, copies);
      never = never && grown >= copies;
      holds = holds && people <= Capacity::fill * double(grown) * limit * (1 + 1e-9);
      idempotent = idempotent && Capacity::grownTo(people, limit, grown) == grown;
      settled = settled && !(grown > copies && (Capacity::oneCanGo(people, limit, copies) || Capacity::oneCanGo(people, limit, grown)));
    }
  expect(never && holds, "user_capacity_grows_until_everyone_fits_below_the_fill_level");
  expect(idempotent, "user_capacity_growth_is_idempotent");
  expect(settled, "user_capacity_never_grows_and_shrinks_at_once");
  expect(!Capacity::oneCanGo(0, limit, 1) && Capacity::oneCanGo(0, limit, 2) && Capacity::oneCanGo(10 * limit, limit, 40),
         "user_capacity_lets_idle_copies_go_down_to_one");
}

int main(void)
{
  testEmptiestCopyIsNotFlooded();
  testSlowStartGrowsWithAge();
  testFullLeavingAndReopening();
  testMissingReports();
  testTcpWaitsUntilACopyRunsShort();
  testSmallChangesKeepTheRing();
  testOrderDoesNotMatter();
  testNewCopiesFillWithoutAStorm();
  testWire();
  testCopiesForPeople();
  return failed == 0 ? 0 : 1;
}
