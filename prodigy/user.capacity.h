#pragma once

// How many copies a stateless application needs for the people connected to
// it. This holds memory and the work of idle connections, which queue waits do
// not show. perCopy is the plan's hard cap, ServiceUserCapacity::maximum.

#include <algorithm>
#include <cmath>
#include <cstdint>

struct ProdigyUserCapacity {
  constexpr static double fill = 0.80;   // of all copies' limits, before more copies start
  constexpr static double growth = 1.10; // a new target also holds this much growth
  constexpr static double slack = 1.20;  // a copy goes only if this much growth still fits

  // Every copy stays below the fill level, and the copies that remain when
  // one is lost can still hold everyone.
  static uint64_t copiesFor(double people, uint32_t perCopy)
  {
    if (perCopy == 0 || !(people > 0)) return 0;
    const double full = std::min(people / double(perCopy), 1e9);
    const uint64_t filled = uint64_t(std::ceil(full / fill - 1e-9));
    const uint64_t spare = full > 1.0 ? uint64_t(std::ceil(full - 1e-9)) + 1 : 1;
    return std::max(filled, spare);
  }

  // The copies to run now, never fewer than copies.
  static uint64_t grownTo(double people, uint32_t perCopy, uint64_t copies)
  {
    if (copiesFor(people, perCopy) <= copies) return copies;
    return std::max(copies, copiesFor(people * growth, perCopy));
  }

  static bool oneCanGo(double people, uint32_t perCopy, uint64_t copies)
  {
    return copies > 1 && copiesFor(people * slack, perCopy) <= copies - 1;
  }
};
