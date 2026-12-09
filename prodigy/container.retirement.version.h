#pragma once

#include <cstdint>

// The newest container-retirement journal layout this release reads. Layouts
// six to eight carried the retired Hot retained handoff and never decode.
inline constexpr uint8_t prodigyContainerRetirementJournalReaderVersion = 5;
