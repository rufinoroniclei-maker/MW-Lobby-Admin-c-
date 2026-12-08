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
inline constexpr std::uint32_t kExpectedSizeOfImage = 0x952C000;
inline constexpr std::uintptr_t kOpenNatPreferredVa = 0x140426830;
inline constexpr std::int32_t kOpenNatValue = 1;

// IW4x x64 Network.cpp replaces NET_IsNatPunchReady with:
// mov al, 1; ret (B0 01 C3). The Steam report at the exact target hash
// shows a 2-byte PUSH RBX followed by a 4-byte SUB RSP,0x70 prologue.
// Preserve instruction boundaries by replacing all 6 original bytes with
// the 3-byte return-true stub plus three unreachable NOP padding bytes.
struct FunctionPatchSite {
    const char* name;
    std::uintptr_t preferredVa;
    std::uint8_t original[6];
    std::uint8_t replacement[6];
    std::uint8_t length;
};
inline constexpr FunctionPatchSite kNatPunchReadyPatch = {
    "NET_IsNatPunchReady", 0x1401B2500,
    {0x40, 0x53, 0x48, 0x83, 0xEC, 0x70},
    {0xB0, 0x01, 0xC3, 0x90, 0x90, 0x90},
    6
};

enum class OriginalInstruction : std::uint8_t {
    ShortConditionalJump,
    DirectRelativeCall5,
    NearConditionalJumpRel32LowByte
};

struct MigrationPatchSite {
    const char* name;
    std::uintptr_t preferredVa;
    std::uint8_t replacement[5];
    std::uint8_t length;
    OriginalInstruction originalInstruction;
};

// Same three operations used by IW4x x64:
//   0x14010EC66 -> EB (low byte of the rel32 displacement in JZ at +0x10EC64)
//   0x140109A69 -> five NOPs (PartyMigrate_Frame)
//   0x14010688D -> EB (PartyClient_HostTimedOut)
//
// The Steam report independently shows +0x10EC64 = 0F 84 CD 00 00 00.
// Therefore +0x10EC66 is not an instruction boundary: it is byte 0 of rel32.
// The validator must verify the full six-byte Jcc and the exact CD pre-image.
inline constexpr MigrationPatchSite kMigrationPatches[] = {
    {"Party migration branch rel32 byte", 0x14010EC66, {0xEB, 0, 0, 0, 0}, 1,
     OriginalInstruction::NearConditionalJumpRel32LowByte},
    {"PartyMigrate_Frame", 0x140109A69, {0x90, 0x90, 0x90, 0x90, 0x90}, 5,
     OriginalInstruction::DirectRelativeCall5},
    {"PartyClient_HostTimedOut", 0x14010688D, {0xEB, 0, 0, 0, 0}, 1,
     OriginalInstruction::ShortConditionalJump},
};

inline constexpr std::size_t kMigrationPatchCount =
    sizeof(kMigrationPatches) / sizeof(kMigrationPatches[0]);

} // namespace mw2steamprofile
