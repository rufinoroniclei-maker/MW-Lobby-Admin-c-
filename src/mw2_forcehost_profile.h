#pragma once

#include <cstddef>
#include <cstdint>

namespace mw2fh {

inline constexpr char kTargetExeSha256[] =
    "926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492";
// The Steam x64 runtime profile remains closed until the DVAR accessors,
// PartyHost_Frame semantics/ABI, and PartyData/SessionData layout are validated
// independently for this exact executable hash.
inline constexpr bool kSteamX64ForceHostRuntimeValidated = false;

// This exact-hash profile validates only the local-candidate loopback bypass.
// It does NOT validate the complete host-election algorithm or guarantee that
// this client will be selected as host.
inline constexpr bool kSteamX64HostCandidatePatchValidated = true;
inline constexpr char kPartyHostTestPotentialHostPrologue[] =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 40";
inline constexpr char kPartyHostLoopbackTestPattern[] =
    "80 3F 7F 75 12 80 7F 01 00 75 0C 80 7F 02 00 75 06 80 7F 03 01 74 A9";
inline constexpr std::size_t kPartyHostLoopbackFunctionOffset = 0x13B;
inline constexpr std::size_t kPartyHostLoopbackBranchOffset = 3;
inline constexpr unsigned char kPartyHostLoopbackBranchOriginal = 0x75;
inline constexpr unsigned char kPartyHostLoopbackBranchPatched = 0xEB;

inline constexpr char kPartyHostFramePattern[] =
    "44 89 44 24 ? 89 54 24 ? 57";
inline constexpr char kDvarGetVariantStringPattern[] =
    "48 83 EC 38 E8 ? ? ? ? 48 85 C0";
inline constexpr char kDvarSetFromStringByNamePattern[] =
    "48 89 5C 24 ? 57 48 83 EC 20 48 8B DA 48 8B F9 E8 ? ? ? ? 48 8B D3 48 85 C0";
inline constexpr char kDvarRegisterBoolPattern[] =
    "48 89 5C 24 ? 48 89 6C 24 ? 48 89 74 24 ? 57 "
    "48 83 EC 70 8B 05 ? ? ? ? 48 8B F9 B9 20 00 00 00";
inline constexpr char kSvsClientCountPattern[] =
    "48 89 5C 24 ? 57 48 83 EC 20 8B 05 ? ? ? ? "
    "48 8D 1D ? ? ? ? 33 FF 85 C0 7E ? 0F 1F 00 "
    "83 3B 01 7E ? 48 8B CB E8 ? ? ? ? 8B 05";

enum Status : std::uint32_t {
    StatusInitialized       = 1u << 0,
    StatusHookInstalled     = 1u << 1,
    StatusRequestedEnabled  = 1u << 2,
    StatusSettingsApplied   = 1u << 3,
    StatusHostStateKnown    = 1u << 4,
    StatusWeAreHost         = 1u << 5,
    StatusFailed            = 1u << 31
};

enum Error : std::uint32_t {
    ErrorNone = 0,
    ErrorInvalidImage = 1,
    ErrorPartyHostSignature = 2,
    ErrorDvarGetVariantStringSignature = 3,
    ErrorDvarSetFromStringSignature = 4,
    ErrorDvarRegisterSignature = 5,
    ErrorMinHookInitialize = 6,
    ErrorMinHookCreate = 7,
    ErrorMinHookEnable = 8,
    ErrorMissingDvar = 9,
    ErrorInvalidDvarType = 10,
    ErrorInvalidSession = 11,
    ErrorInvalidMaxPlayers = 12,
    ErrorMemoryRange = 13,
    ErrorProfileNotValidated = 14,
    ErrorCandidatePattern = 15,
    ErrorCandidateFunction = 16,
    ErrorPatchProtection = 17,
    ErrorPatchConflict = 18
};

// EXPERIMENTAL REFERENCE LAYOUTS ONLY.
// These declarations reflect a public x64 IW4 MP reference project. They have
// NOT been independently validated against the user's exact Steam iw4mp.exe
// SHA-256. Do not dereference them or enable the runtime bridge until the
// target-specific ABI and object layouts have been proven. The runtime gate
// above remains false by design.
enum DvarType : std::uint8_t {
    DvarTypeBool = 0,
    DvarTypeFloat = 1,
    DvarTypeVec2 = 2,
    DvarTypeVec3 = 3,
    DvarTypeVec4 = 4,
    DvarTypeInt = 5,
    DvarTypeEnum = 6,
    DvarTypeString = 7
};

union DvarValue {
    bool enabled;
    std::int32_t integer;
    std::uint32_t unsignedInt;
    float value;
    float vector[4];
    const char* string;
    unsigned char color[4];
};

struct DvarEnumLimit {
    std::int32_t stringCount;
    const char** strings;
};

struct DvarIntLimit {
    std::int32_t min;
    std::int32_t max;
};

struct DvarFloatLimit {
    float min;
    float max;
};

union DvarLimits {
    DvarEnumLimit enumeration;
    DvarIntLimit integer;
    DvarFloatLimit value;
    DvarFloatLimit vector;
};

struct Dvar {
    const char* name;
    std::uint32_t flags;
    DvarType type;
    bool modified;
    std::uint16_t unknown0E;
    DvarValue current;
    DvarValue latched;
    DvarValue reset;
    DvarLimits domain;
    bool (*domainFunction)(Dvar*, DvarValue);
    Dvar* hashNext;
};

struct XnKeyId { char bytes[8]; };
struct XnAddress {
    std::uint32_t internalAddress;
    std::uint32_t onlineAddress;
    std::uint16_t onlinePort;
    char ethernetAddress[6];
    char onlineBytes[20];
};
struct XnKey { char bytes[16]; };
struct XSessionInfo {
    XnKeyId sessionId;
    XnAddress hostAddress;
    XnKey exchangeKey;
};

struct IwNetServerInfoAboutPlayer {
    bool active;
    std::int64_t uid;
    char skill;
    char teamIndex;
    std::int32_t mapPackFlags;
};

struct IwNetSessionStatus {
    std::int32_t status;
    std::int32_t sessionId;
    std::int32_t lastHeartbeatSent;
    bool needsUpdate;
    bool updatingPlayers;
    std::int32_t newPlayerCount;
    IwNetServerInfoAboutPlayer pendingPlayers[18];
};

struct SessionStaticData {
    const char* sessionName;
    bool registerUsersWithVoice;
};

struct SessionDynamicData {
    bool sessionHandle;
    IwNetSessionStatus serverStatus;
    XSessionInfo sessionInfo;
    bool keysGenerated;
    bool sessionStartCalled;
    std::uint64_t sessionNonce;
    std::int32_t privateSlots;
    std::int32_t publicSlots;
};

struct SessionData {
    SessionStaticData staticData;
    SessionDynamicData dyn;
};

struct PartyDataPrefix {
    SessionData* session;
};

static_assert(sizeof(void*) == 8, "Force Host runtime is x64-only");
static_assert(sizeof(DvarValue) == 0x10, "Unexpected reference-candidate DvarValue size");
static_assert(sizeof(DvarLimits) == 0x10, "Unexpected reference-candidate DvarLimits size");
static_assert(offsetof(Dvar, current) == 0x10, "Unexpected reference-candidate dvar_t current offset");
static_assert(sizeof(Dvar) == 0x60, "Unexpected reference-candidate dvar_t size");
static_assert(sizeof(XnAddress) == 0x24, "Unexpected reference-candidate XNADDR size");
static_assert(sizeof(XSessionInfo) == 0x3C, "Unexpected reference-candidate XSESSION_INFO size");
static_assert(sizeof(IwNetServerInfoAboutPlayer) == 0x18,
              "Unexpected reference-candidate IWNetServerInfoAboutPlayer size");
static_assert(sizeof(IwNetSessionStatus) == 0x1C8,
              "Unexpected reference-candidate IWNetSessionStatus size");
static_assert(offsetof(SessionDynamicData, publicSlots) == 0x21C,
              "Unexpected reference-candidate SessionDynamicData::publicSlots offset");
static_assert(offsetof(SessionData, dyn) +
              offsetof(SessionDynamicData, publicSlots) == 0x22C,
              "Unexpected reference-candidate SessionData::dyn.publicSlots offset");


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

// The Ultimate source restores the five DVARs from their .reset members,
// but does not explicitly restore its two internal NAT/host-quality fields.
inline constexpr RestorePolicy kUltimateDvarRestore =
    RestorePolicy::RestoreDvarResetValue;
inline constexpr RestorePolicy kUltimateInternalFlagRestore =
    RestorePolicy::NotRestoredByReference;
inline constexpr RestorePolicy kUltimateNatTypeRestore =
    RestorePolicy::NotRestoredByReference;

// The earlier MW2 Lobby Tools source used a different console preset.
// requireOpenNat is true here, opposite to the Ultimate preset above.
struct OriginalLobbyToolsPreset {
    std::int32_t partyHostMigration;
    std::int32_t partyConnectTimeout;
    std::int32_t partyMinPlayers;
    bool requireOpenNat;
};
inline constexpr OriginalLobbyToolsPreset kOriginalEnabled{0, 1, 2, true};
inline constexpr OriginalLobbyToolsPreset kOriginalDisabled{1, 0, 1, false};

// These names are looked up in Ultimate's constructor but not changed by its
// Force Host checkbox. The publicSlots pointer is exposed as a separate
// Max clients control, not as part of that checkbox action.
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
