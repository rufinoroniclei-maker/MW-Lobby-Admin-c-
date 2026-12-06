#pragma once

#include <cstddef>
#include <cstdint>

namespace mw2steamprofile {

// Patch pattern derived from iw4x/iw4x-client Party.cpp at commit
// c14650687f8f215db422d9d06fc89be2533fab4b (2026-12-06).
// Apply only to the exact Steam retail x64 process reported by the user.
inline constexpr char kTargetExecutableName[] = "iw4mp.exe";
inline constexpr char kTargetExeSha256[] =
    "926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492";
inline constexpr std::uintptr_t kPreferredImageBase = 0x140000000;
inline constexpr std::uintptr_t kOpenNatPreferredVa = 0x140426830;
inline constexpr std::int32_t kOpenNatValue = 1;

enum class OriginalInstruction : std::uint8_t {
    ShortConditionalJump,
    DirectRelativeCall5
};

struct MigrationPatchSite {
    const char* name;
    std::uintptr_t preferredVa;
    std::uint8_t replacement[5];
    std::uint8_t length;
    OriginalInstruction originalInstruction;
};

// Same three operations used by IW4x x64:
//   0x14010EC66 -> EB
//   0x140109A69 -> five NOPs (PartyMigrate_Frame)
//   0x14010688D -> EB (PartyClient_HostTimedOut)
inline constexpr MigrationPatchSite kMigrationPatches[] = {
    {"Party migration branch", 0x14010EC66, {0xEB, 0, 0, 0, 0}, 1,
     OriginalInstruction::ShortConditionalJump},
    {"PartyMigrate_Frame", 0x140109A69, {0x90, 0x90, 0x90, 0x90, 0x90}, 5,
     OriginalInstruction::DirectRelativeCall5},
    {"PartyClient_HostTimedOut", 0x14010688D, {0xEB, 0, 0, 0, 0}, 1,
     OriginalInstruction::ShortConditionalJump},
};

inline constexpr std::size_t kMigrationPatchCount =
    sizeof(kMigrationPatches) / sizeof(kMigrationPatches[0]);

} // namespace mw2steamprofile
