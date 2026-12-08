#pragma once

// Semantic/protocol transcription of the public IW4x x64 source.
// This header is deliberately independent of Qt and of any game memory
// layout. Never use these declarations as overlays or Steam iw4mp.exe offsets.

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <system_error>

namespace iw4x_reference {

enum class MatchType : std::int32_t {
    NoMatch = 0,
    PublicParty = 1,
    DedicatedMatch = 2,
    PrivateParty = 3,
    Count = 4
};

enum class JoinFlow : std::uint8_t {
    None,
    SteamJoinLobby,
    ConnectFromParty
};

struct MatchTypeInfo {
    MatchType type;
    const char* label;
    JoinFlow joinFlow;
    const char* joinFlowLabel;
    bool joinable;
};

constexpr MatchTypeInfo matchTypeInfo(MatchType type) noexcept {
    switch (type) {
    case MatchType::NoMatch:
        return {type, "No match", JoinFlow::None,
                "Connection refused: no active match", false};
    case MatchType::PublicParty:
        return {type, "Public party/lobby", JoinFlow::SteamJoinLobby,
                "getplaylist -> Steam_JoinLobby", true};
    case MatchType::DedicatedMatch:
        return {type, "Dedicated match", JoinFlow::ConnectFromParty,
                "CL_ConnectFromParty", true};
    case MatchType::PrivateParty:
        return {type, "Private party", JoinFlow::SteamJoinLobby,
                "Steam_JoinLobby", true};
    default:
        return {type, "Unknown matchtype", JoinFlow::None,
                "Unknown", false};
    }
}

inline bool parseMatchType(std::string_view text, MatchType* output) noexcept {
    if (!output || text.empty())
        return false;

    std::int32_t value = -1;
    const char* first = text.data();
    const char* last = first + text.size();
    const auto parsed = std::from_chars(first, last, value, 10);
    if (parsed.ec != std::errc{} || parsed.ptr != last ||
        value < static_cast<std::int32_t>(MatchType::NoMatch) ||
        value >= static_cast<std::int32_t>(MatchType::Count)) {
        return false;
    }

    *output = static_cast<MatchType>(value);
    return true;
}

enum class PartyHostMarkerTransition : std::uint8_t {
    PartyHostStartParty,
    HostMigration,
    PartyStopParty
};

constexpr bool partyHostMarkerValue(PartyHostMarkerTransition transition) noexcept {
    return transition != PartyHostMarkerTransition::PartyStopParty;
}

struct NomineeMetrics {
    std::int32_t upload;
    std::int32_t nat;
    bool onLsp;
    std::int32_t connectivity;
    std::int32_t cpuSpeed;
    std::int32_t averagePing;
};

struct HostRoleSnapshot {
    bool partyHostMarkerKnown = false;
    bool partyHostMarker = false;
    bool areWeHostKnown = false;
    bool areWeHost = false;
    bool currentHostKnown = false;
    std::int32_t currentHostNum = -1;
    bool potentialHostKnown = false;
    std::int32_t potentialHostNum = -1;
    bool migrationNomineeKnown = false;
    std::int32_t migrationNominee = -1;
};

enum class NatSignal : std::uint8_t {
    Unknown,
    NotReady,
    Ready
};

struct NatConnectivitySnapshot {
    NatSignal natPunchReady = NatSignal::Unknown;
    std::int32_t natType = -1;
    bool lspStatusKnown = false;
    bool onLsp = false;
    bool peerConnectivityKnown = false;
    std::int32_t peerConnectivity = -1;
};

// Semantic capacities from the IW4x x64 source. These values describe the
// reference protocol/structures only; they are not Steam target offsets.
inline constexpr std::size_t kMaxPartyMembers = 18;
inline constexpr std::size_t kPartyStatePartCount = 2;
inline constexpr std::size_t kPartyStatePartBufferBytes = 1400;

struct PartyHostDetailsSnapshot {
    bool known = false;
    std::int32_t partyListSlot = -1;
    std::string_view address{};
    std::uint16_t port = 0;
    std::int32_t lastPacketTime = 0;
    std::int32_t lastPacketSentTime = 0;
    std::int32_t privateSlots = 0;
    std::int32_t publicSlots = 0;
    std::int32_t hostNum = -1;
    bool accepted = false;
    bool challengePresent = false;
};

struct PartyHostControlSnapshot {
    PartyHostDetailsSnapshot currentHost{};
    PartyHostDetailsSnapshot potentialHost{};
    bool hostDataKnown = false;
    std::int32_t partyStateChangeTime = 0;
    std::int32_t partyStateLastSendTime = 0;
    std::int32_t expectedPlayers = 0;
    std::int32_t vetoPassTime = 0;
    bool vetoPossible = false;
    bool preloadingMap = false;
    bool firstLobby = false;
    bool migrateAfterRound = false;
    bool stopAfterRound = false;
    std::int32_t partyCreationTime = 0;
};

struct PartySearchCandidateSnapshot {
    bool known = false;
    bool active = false;
    std::string_view endpoint{};
    std::uint16_t port = 0;
    std::int32_t occupiedPublicSlots = 0;
    std::int32_t occupiedPrivateSlots = 0;
    std::int32_t publicSlots = 0;
    std::int32_t privateSlots = 0;
    std::int32_t pingBias = 0;
    std::int32_t ping = -1;
    std::int32_t upload = 0;
    std::int32_t desirability = 0;
};

struct PartySearchListSnapshot {
    bool known = false;
    std::int32_t candidateCount = 0; // Source uses PartyData::partyListSize; no fixed cap is declared here.
};

struct SessionClientSnapshot {
    bool known = false;
    bool registered = false;
    bool voiceRegistered = false;
    std::uint64_t xuid = 0;
    std::int32_t natType = -1;
    std::string_view endpoint{};
    std::uint16_t port = 0;
    std::int32_t voiceConnectivityBits = 0;
    std::int32_t lastConnectivityTestTime = 0;
    bool muted = false;
    bool privateSlot = false;
};

struct PartyMemberConnectivitySnapshot {
    bool known = false;
    std::int32_t slot = -1;
    std::string_view nickname{};
    std::string_view clanAbbreviation{};
    std::int32_t qport = 0;
    bool headsetPresent = false;
    bool challengePresent = false;
    std::int32_t lastPacketTime = 0;
    std::int32_t lastHeartbeatTime = 0;
    std::int32_t lastPartyStateAck = 0;
    std::int32_t availableMapPackFlags = 0;
    std::int32_t ackedMembers = 0;
    std::int32_t subpartyIndex = -1;
    std::int32_t trueSkill = 0;
    std::int32_t rank = 0;
    std::int32_t prestige = 0;
    std::int32_t team = 0;
    std::uint16_t score = 0;
    std::int32_t deaths = 0;
    bool vetoedMap = false;
    std::uint32_t playerCardIcon = 0;
    std::uint32_t playerCardTitle = 0;
    std::uint32_t playerCardNameplate = 0;
    std::int32_t voiceConnectivityBits = 0;
    bool invited = false;
    std::int32_t natType = -1;
    std::uint64_t opaquePlayerField = 0; // Source names this 'player'; not proven to be XUID.
    bool heardFromForMigration = false;
    std::int32_t migrationPingTime = 0;
    std::int32_t migrationPing = -1;
    bool migrationNominated = false;
    NomineeMetrics migrationMetrics{};
};

struct BandwidthTestSnapshot {
    bool known = false;
    std::int32_t testIndex = -1;
    std::int32_t testClientNum = -1;
    std::int32_t arbitratorStartTime = 0;
    std::int32_t announceTime = 0;
    std::int32_t winnerClientNum = -1;
    std::int32_t receivedBytesPerClient[kMaxPartyMembers]{};
    std::int32_t roundsComplete = 0;
    bool inProgress = false;
    bool receiving = false;
    std::int32_t receiveIndex = 0;
    std::int32_t receiveBytes = 0;
};

struct MigrationRuntimeSnapshot {
    bool known = false;
    bool migrationActive = false;
    bool weAreArbitrating = false;
    std::int32_t arbitratorClientNum = -1;
    std::int32_t indexBits = 0;
    std::int32_t startTime = 0;
    std::int32_t timeoutDuration = 0;
    std::int32_t lastBroadcastTime = 0;
    bool decidedOurNominee = false;
    std::int32_t bestHostNominee = -1;
    NomineeMetrics bestHostMetrics{};
    std::int32_t bestHostLastHeardFrom = 0;
    std::int32_t bestHostLastSentTo = 0;
    std::int32_t expectedNewHost = -1;
    BandwidthTestSnapshot bandwidthTest{};
};

struct PartyStateTransferSnapshot {
    bool known = false;
    std::int32_t packetCount = 0;
    std::int32_t lastMemberIndex = -1;
    std::int32_t unfinishedPartServerTimes[kPartyStatePartCount]{};
    std::size_t partBufferCapacity = kPartyStatePartBufferBytes;
    // Per-member ACK timestamps live in PartyMember::lastPartyStateAck,
    // represented separately by PartyMemberConnectivitySnapshot.
};

// src/Proto/party.proto (IW4x source):
// message Playlist { uint32 hash = 1; bytes buffer = 2; }
// The hash is JenkinsOneAtATime over the compressed buffer bytes.
struct PlaylistEnvelope {
    std::uint32_t hash = 0;
    std::string_view compressedBuffer{};
    bool hasHash = false;
    bool hasBuffer = false;
};

inline bool readProtoVarint(std::string_view input, std::size_t* offset,
                            std::uint64_t* value) noexcept {
    if (!offset || !value)
        return false;

    std::uint64_t result = 0;
    for (unsigned int index = 0; index < 10; ++index) {
        if (*offset >= input.size())
            return false;

        const auto byte = static_cast<std::uint8_t>(input[(*offset)++]);
        if (index == 9 && (byte & 0xFEu) != 0)
            return false;

        result |= static_cast<std::uint64_t>(byte & 0x7Fu) << (index * 7u);
        if ((byte & 0x80u) == 0) {
            *value = result;
            return true;
        }
    }
    return false;
}

inline bool skipProtoField(std::string_view input, std::size_t* offset,
                           std::uint8_t wireType) noexcept {
    if (!offset)
        return false;

    std::uint64_t length = 0;
    switch (wireType) {
    case 0: // varint
        return readProtoVarint(input, offset, &length);
    case 1: // fixed64
        if (input.size() - *offset < 8)
            return false;
        *offset += 8;
        return true;
    case 2: // length-delimited
        if (!readProtoVarint(input, offset, &length) ||
            length > input.size() - *offset)
            return false;
        *offset += static_cast<std::size_t>(length);
        return true;
    case 5: // fixed32
        if (input.size() - *offset < 4)
            return false;
        *offset += 4;
        return true;
    default: // groups and reserved wire types are not accepted here
        return false;
    }
}

inline bool parsePlaylistEnvelope(std::string_view input,
                                  PlaylistEnvelope* output) noexcept {
    if (!output)
        return false;

    PlaylistEnvelope parsed{};
    std::size_t offset = 0;
    while (offset < input.size()) {
        std::uint64_t tag = 0;
        if (!readProtoVarint(input, &offset, &tag) || tag == 0)
            return false;

        const std::uint64_t rawFieldNumber = tag >> 3u;
        const auto wireType = static_cast<std::uint8_t>(tag & 7u);
        if (rawFieldNumber == 0 || rawFieldNumber > 0x1FFFFFFFu)
            return false;
        const auto fieldNumber = static_cast<std::uint32_t>(rawFieldNumber);

        if (fieldNumber == 1) {
            if (wireType != 0)
                return false;
            std::uint64_t value = 0;
            if (!readProtoVarint(input, &offset, &value) ||
                value > 0xFFFFFFFFull)
                return false;
            parsed.hash = static_cast<std::uint32_t>(value);
            parsed.hasHash = true;
        } else if (fieldNumber == 2) {
            if (wireType != 2)
                return false;
            std::uint64_t length = 0;
            if (!readProtoVarint(input, &offset, &length) ||
                length > input.size() - offset)
                return false;
            parsed.compressedBuffer = input.substr(
                offset, static_cast<std::size_t>(length));
            parsed.hasBuffer = true;
            offset += static_cast<std::size_t>(length);
        } else if (!skipProtoField(input, &offset, wireType)) {
            return false;
        }
    }

    // Proto3 scalar/bytes fields are optional on the wire and default to
    // zero/empty when omitted. Preserve presence bits for diagnostics, but
    // accept a structurally valid message with either field omitted.
    *output = parsed;
    return true;
}

// Matches the IW4x JenkinsOneAtATime::Compute(std::string) implementation
// compiled with MSVC's default signed-char behavior. The playlist buffer is
// binary/compressed, so bytes >= 0x80 must retain the same sign extension.
inline std::uint32_t jenkinsOneAtATime(std::string_view data) noexcept {
    std::uint32_t hash = 0;
    for (const char character : data) {
        const auto signedByte = static_cast<std::int8_t>(
            static_cast<unsigned char>(character));
        hash += static_cast<std::uint32_t>(
            static_cast<std::int32_t>(signedByte));
        hash += (hash << 10u);
        hash ^= (hash >> 6u);
    }

    hash += (hash << 3u);
    hash ^= (hash >> 11u);
    hash += (hash << 15u);
    return hash;
}

// Security.cpp caps join-party request limits with min(parsedValue, 18).
// It does not impose a lower bound; negative parsed values remain negative,
// matching std::min(std::atol(value), 18) in the upstream source.
inline constexpr long kMaxPartyJoinRequestPlayers = 18;
constexpr long capPartyJoinRequestPlayerLimit(long parsedValue) noexcept {
    return parsedValue < kMaxPartyJoinRequestPlayers
        ? parsedValue : kMaxPartyJoinRequestPlayers;
}

enum class HostKickOutcome : std::uint8_t {
    RemoteClientDropped,
    HostKickDenied,
    StartHostMigration
};

// Operator.cpp SV_KickClient: a loopback host is not directly dropped.
// Private/offline host kicks are denied; online public party kicks request
// host migration instead.
constexpr HostKickOutcome hostKickOutcome(bool targetIsHost,
                                           bool privateMatch,
                                           bool onlineGame) noexcept {
    if (!targetIsHost)
        return HostKickOutcome::RemoteClientDropped;
    if (privateMatch || !onlineGame)
        return HostKickOutcome::HostKickDenied;
    return HostKickOutcome::StartHostMigration;
}

// Operator.cpp SV_DropClientIfInactive: free slots are unregistered from
// PartyData; occupied slots are dropped only after sv_rejoinTimeout expires.
constexpr bool inactiveSlotNeedsCleanup(bool slotIsFree,
                                         std::int64_t elapsedMilliseconds,
                                         std::int64_t rejoinTimeoutMilliseconds) noexcept {
    return slotIsFree || elapsedMilliseconds >= rejoinTimeoutMilliseconds;
}

constexpr bool isPartyJoinFlow(MatchType type) noexcept {
    return type == MatchType::PublicParty || type == MatchType::PrivateParty;
}

constexpr bool isDedicatedJoinFlow(MatchType type) noexcept {
    return type == MatchType::DedicatedMatch;
}

} // namespace iw4x_reference
