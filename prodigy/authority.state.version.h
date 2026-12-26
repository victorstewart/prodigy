#pragma once

#include <cstdint>

// The newest master-authority state layout this release reads. A release
// declares it in its upgrade contract, so a cluster whose state already needs
// a newer reader refuses that release before it changes a machine.
inline constexpr uint32_t prodigyMasterAuthorityStateReaderVersion = 51;
