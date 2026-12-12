#pragma once

#include <cstddef>
#include <cstdint>

namespace mw2fh {

// This exact SHA-256 is the only executable on which the one-byte local
// candidate patch is enabled. A different Steam build must be profiled anew.
inline constexpr char kTargetExeSha256[] =
    "926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492";

// Full Force Host remains disabled: this profile does not identify or control
// the initial host-election scoring/selection algorithm.
inline constexpr bool kSteamX64ForceHostRuntimeValidated = false;

// Static profile for the one-byte 127.0.0.1 rejection bypass only.
inline constexpr bool kSteamX64HostCandidatePatchValidated = true;
inline constexpr char kPartyHostTestPotentialHostPrologue[] =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 40";
inline constexpr char kPartyHostLoopbackTestPattern[] =
    "80 3F 7F 75 12 80 7F 01 00 75 0C 80 7F 02 00 75 06 80 7F 03 01 74 A9";
inline constexpr std::size_t kPartyHostLoopbackFunctionOffset = 0x13B;
inline constexpr std::size_t kPartyHostLoopbackBranchOffset = 3;
inline constexpr unsigned char kPartyHostLoopbackBranchOriginal = 0x75;
inline constexpr unsigned char kPartyHostLoopbackBranchPatched = 0xEB;

enum Status : std::uint32_t {
    StatusInitialized      = 1u << 0,
    StatusProfileResolved  = 1u << 1,
    StatusRequestedEnabled = 1u << 2,
    StatusPatchActive      = 1u << 3,
    StatusFailed           = 1u << 31
};

enum Error : std::uint32_t {
    ErrorNone = 0,
    ErrorInvalidImage = 1,
    ErrorCandidatePattern = 15,
    ErrorCandidateFunction = 16,
    ErrorPatchProtection = 17,
    ErrorPatchConflict = 18
};

namespace legacy_scoud_reference {

// Research transcription only. These settings come from two legacy MW2
// projects whose absolute addresses/structures are not compatible with the
// target Steam x64 executable until independently rediscovered and validated.
// This namespace contains no process access and performs no memory writes.

enum class RestorePolicy : std::uint8_t {
    RestoreDvarResetValue,
    NotRestoredByReference
};

struct UltimateForceHostPreset {
    std::int32_t partyConnectTimeout;
    bool bandwidthTestEnabled;
    bool partyAutoTeams;
    std::int32_t partyMaxTeamDifference;
    bool requireOpenNat;
    bool doWeSuckAsHost;
    std::int32_t natType;
};

inline constexpr UltimateForceHostPreset kUltimateEnabled{
    1,      // party_connectTimeout.current.integer
    false,  // bandwidthtest_enable.current.enabled
    true,   // party_autoTeams.current.enabled
    18,     // party_maxTeamDiff.current.integer
    false,  // requireOpenNat.current.enabled
    false,  // legacy internal doWeSuckAsHost bool
    1       // NAT_OPEN in the legacy project's UPNP_NatType enum
};

// Ultimate restores five DVARs from .reset; it does not explicitly restore
// its two internal NAT/host-quality fields.
inline constexpr RestorePolicy kUltimateDvarRestore =
    RestorePolicy::RestoreDvarResetValue;
inline constexpr RestorePolicy kUltimateInternalFlagRestore =
    RestorePolicy::NotRestoredByReference;
inline constexpr RestorePolicy kUltimateNatTypeRestore =
    RestorePolicy::NotRestoredByReference;

struct OriginalLobbyToolsPreset {
    std::int32_t partyHostMigration;
    std::int32_t partyConnectTimeout;
    std::int32_t partyMinPlayers;
    bool requireOpenNat;
};
inline constexpr OriginalLobbyToolsPreset kOriginalEnabled{0, 1, 2, true};
inline constexpr OriginalLobbyToolsPreset kOriginalDisabled{1, 0, 1, false};

inline constexpr bool kPartyMinLobbyTimeModifiedByUltimateToggle = false;
inline constexpr bool kPartyMigrateTimeoutMaxModifiedByUltimateToggle = false;
inline constexpr bool kPublicSlotsModifiedByUltimateToggle = false;

static_assert(kUltimateEnabled.partyConnectTimeout == 1);
static_assert(!kUltimateEnabled.bandwidthTestEnabled);
static_assert(kUltimateEnabled.partyAutoTeams);
static_assert(kUltimateEnabled.partyMaxTeamDifference == 18);
static_assert(!kUltimateEnabled.requireOpenNat);
static_assert(kUltimateEnabled.natType == 1);
static_assert(kOriginalEnabled.requireOpenNat);
static_assert(!kUltimateEnabled.requireOpenNat);

} // namespace legacy_scoud_reference

} // namespace mw2fh
