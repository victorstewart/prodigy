#pragma once

// Live shares of new connections. The master Brain compares the load that the
// copies behind one public port report, and tells every Switchboard how to
// scale each copy's planned weight in its ring. Only new flows consult the
// ring: established TCP follows its affinity entry, and established QUIC the
// connection ID that names its copy.
//
// A copy reports one metric per container port, in thousandths of what that
// port can hold (ContainerTopic::statistics): the larger of its connected
// people and its used slots, each divided by its limit. Prodigy cannot know
// those limits. A copy that never reports keeps its planned weight.
//
// NeuronTopic::switchboardIngressWeights body, little-endian, packed:
//   version u8 = 1, count u32,
//   count times { containerID u32, containerPort u16, layer4 u8, factor u16 }
// It always holds every factor that differs from neutral and replaces the
// former table. A receiver ignores a version that it does not know.

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <vector>

struct ProdigyIngressFactor {
  constexpr static uint16_t neutral = 1024;
  constexpr static uint8_t version = 1;
  constexpr static uint32_t headerBytes = 5;
  constexpr static uint32_t rowBytes = 9;
  constexpr static uint32_t maximumRows = 1u << 18;

  uint32_t containerID = 0;
  uint16_t containerPort = 0;
  uint8_t layer4 = 0;
  uint16_t factor = neutral; // 0: no new flows

  bool operator==(const ProdigyIngressFactor& other) const = default;
};

template <typename StringType, typename Rows>
static inline bool prodigyEncodeIngressFactors(const Rows& rows, StringType& output)
{
  output.clear();
  if (rows.size() > ProdigyIngressFactor::maximumRows) return false;
  auto put = [&](uint64_t value, uint32_t bytes) {
    uint8_t body[8] = {};
    for (uint32_t index = 0; index < bytes; ++index) body[index] = uint8_t(value >> (8 * index));
    output.append(body, bytes);
  };
  put(ProdigyIngressFactor::version, 1);
  put(rows.size(), 4);
  for (const ProdigyIngressFactor& row : rows)
  {
    put(row.containerID, 4);
    put(row.containerPort, 2);
    put(row.layer4, 1);
    put(row.factor, 2);
  }
  return true;
}

// False if the body is malformed. An unknown version is well formed and
// leaves known false.
template <typename Rows>
static inline bool prodigyDecodeIngressFactors(const uint8_t *body, uint64_t size, Rows& rows, bool& known)
{
  rows.clear();
  known = false;
  if (body == nullptr || size == 0) return false;
  if (body[0] != ProdigyIngressFactor::version) return body[0] != 0;
  auto get = [&](uint64_t at, uint32_t bytes) {
    uint64_t value = 0;
    for (uint32_t index = 0; index < bytes; ++index) value |= uint64_t(body[at + index]) << (8 * index);
    return value;
  };
  if (size < ProdigyIngressFactor::headerBytes) return false;
  const uint64_t count = get(1, 4);
  if (count > ProdigyIngressFactor::maximumRows ||
      size != ProdigyIngressFactor::headerBytes + count * ProdigyIngressFactor::rowBytes) return false;
  rows.reserve(count);
  for (uint64_t index = 0; index < count; ++index)
  {
    const uint64_t at = ProdigyIngressFactor::headerBytes + index * ProdigyIngressFactor::rowBytes;
    ProdigyIngressFactor row = {};
    row.containerID = uint32_t(get(at, 4));
    row.containerPort = uint16_t(get(at + 4, 2));
    row.layer4 = uint8_t(get(at + 6, 1));
    row.factor = uint16_t(get(at + 7, 2));
    if (row.containerID == 0 || row.containerPort == 0) return false;
    rows.push_back(row);
  }
  known = true;
  return true;
}

// One copy behind one public port, in thousandths of its limit.
struct ProdigyIngressLoad {
  uint32_t permille = 0;
  uint64_t ageMs = 0;                               // since it first took new flows
  uint16_t previous = ProdigyIngressFactor::neutral; // the factor it has now
  bool reported = false;                            // it has reported this port at least once
  bool fresh = false;                               // and recently
  bool open = true;                                 // healthy, and not leaving
};

struct ProdigyIngressBalance {
  constexpr static uint32_t fullPermille = 970;    // no new flows above it, unless every copy is full
  constexpr static uint32_t openAgainPermille = 930;
  constexpr static uint32_t smallestMean = 100;    // below it, differences are noise
  constexpr static double gain = 2.0;              // how strongly a difference in load counts
  constexpr static double leastMultiple = 0.25;    // of a fair share
  constexpr static double mostMultiple = 2.5;      // of a fair share, for a copy past its slow start
  constexpr static double mostShare = 0.75;        // of all new flows, however few the copies are
  constexpr static uint64_t slowStartMs = 120'000; // a new copy grows from a fair share to mostMultiple
  constexpr static uint16_t step = 32;             // factors are multiples of it
  constexpr static uint16_t leastChange = 128;     // smaller changes are not worth new rings
};

// The factors of all copies behind one public port, in the order given.
//
// onlyWhenShort is for TCP. A TCP flow whose affinity entry is lost follows
// the ring, so its ring stays as planned until some copy runs short.
template <typename Loads>
static inline std::vector<uint16_t> prodigyIngressFactors(const Loads& loads, bool onlyWhenShort)
{
  using Balance = ProdigyIngressBalance;
  constexpr double neutral = ProdigyIngressFactor::neutral;
  const size_t count = loads.size();
  std::vector<uint16_t> previous(count), factors(count, 0);
  bool anyReported = false;
  uint32_t fullest = 0;
  for (size_t index = 0; index < count; ++index)
  {
    previous[index] = loads[index].previous;
    anyReported |= loads[index].reported;
    if (loads[index].reported && loads[index].open) fullest = std::max(fullest, loads[index].permille);
  }
  // A copy that is leaving takes no new flows while any other can.
  auto full = [&](size_t index) {
    return loads[index].reported &&
        loads[index].permille >= (previous[index] == 0 ? Balance::openAgainPermille : Balance::fullPermille);
  };
  std::vector<size_t> eligible;
  for (size_t index = 0; index < count; ++index)
    if (loads[index].open && full(index) == false) eligible.push_back(index);
  if (eligible.empty())
    for (size_t index = 0; index < count; ++index)
      if (loads[index].open) eligible.push_back(index);
  if (eligible.empty())
    for (size_t index = 0; index < count; ++index) eligible.push_back(index);
  if (eligible.empty()) return factors;

  const bool neutralOnly = anyReported == false || eligible.size() == 1 || (onlyWhenShort && fullest < 750);
  if (neutralOnly)
  {
    for (size_t index : eligible) factors[index] = ProdigyIngressFactor::neutral;
  }
  else
  {
    double sum = 0;
    size_t known = 0;
    for (size_t index : eligible)
      if (loads[index].reported && loads[index].fresh) sum += std::min(loads[index].permille, 1000u), known += 1;
    const double mean = known ? sum / double(known) : 0;
    const double scale = std::max(mean, double(Balance::smallestMean));
    const double fair = 1.0 / double(eligible.size());

    std::vector<double> weight(eligible.size()), cap(eligible.size()), share(eligible.size(), 0);
    for (size_t at = 0; at < eligible.size(); ++at)
    {
      const ProdigyIngressLoad& load = loads[eligible[at]];
      double multiple = 1.0;
      if (load.reported && load.fresh)
        multiple = 1.0 + Balance::gain * (mean - std::min(load.permille, 1000u)) / scale;
      else if (load.reported) // it went silent: never send it more than before
        multiple = std::min(1.0, load.previous / neutral);
      const double most = 1.0 + (Balance::mostMultiple - 1.0) *
          std::min(1.0, double(load.ageMs) / double(Balance::slowStartMs));
      weight[at] = std::clamp(multiple, Balance::leastMultiple, most);
      cap[at] = std::min(Balance::mostShare, most * fair);
    }
    // Share out in proportion to the weights. Whoever passes its cap gets
    // exactly the cap, and the others share the rest. The caps add up to at
    // least 1, so this ends with everything shared out.
    std::vector<bool> settled(eligible.size(), false);
    double left = 1.0;
    for (bool again = true; again;)
    {
      again = false;
      double total = 0;
      for (size_t at = 0; at < weight.size(); ++at)
        if (settled[at] == false) total += weight[at];
      if (total <= 0) break;
      double taken = 0;
      for (size_t at = 0; at < weight.size(); ++at)
      {
        if (settled[at]) continue;
        share[at] = left * weight[at] / total;
        if (share[at] > cap[at] * (1 + 1e-9))
        {
          share[at] = cap[at];
          settled[at] = true;
          taken += cap[at];
          again = true;
        }
      }
      left -= taken;
    }
    for (size_t at = 0; at < eligible.size(); ++at)
    {
      const double steps = std::round(share[at] / fair * neutral / Balance::step);
      factors[eligible[at]] = uint16_t(std::clamp(steps, 1.0, 65535.0 / Balance::step) * Balance::step);
    }
  }

  // Every change makes each machine build a new ring, so keep the old factors
  // unless one moved enough or a copy starts or stops taking new flows.
  for (size_t index = 0; index < count; ++index)
  {
    if ((factors[index] == 0) != (previous[index] == 0)) return factors;
    if (std::abs(int(factors[index]) - int(previous[index])) >= Balance::leastChange) return factors;
  }
  return previous;
}
