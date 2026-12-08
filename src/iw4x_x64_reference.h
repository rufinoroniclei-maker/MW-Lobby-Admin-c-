#pragma once

// Semantic transcription of the public IW4x x64 party/session source.
// These are NOT packed memory overlays and must never be used as Steam
// iw4mp.exe offsets. The application consumes these types only to interpret
// observed OOB fields and document the reference behavior.

#include <charconv>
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
                "Steam_JoinLobby", true};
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

// party_host in IW4x is a read-only marker, not the election command.
// The reference restores it because x64 compiles the original DVAR and its
// setters out. The marker transitions are inferred from explicit hook sites.
enum class PartyHostMarkerTransition : std::uint8_t {
    PartyHostStartParty,
    HostMigration,
    PartyStopParty
};

constexpr bool partyHostMarkerValue(PartyHostMarkerTransition transition) noexcept {
    return transition != PartyHostMarkerTransition::PartyStopParty;
}

// Fields in NomineeInfo in the IW4x x64 source. The source defines the data
// available to the native migration code, but does not publish its complete
// comparison/scoring algorithm.
struct NomineeMetrics {
    std::int32_t upload;
    std::int32_t nat;
    bool onLsp;
    std::int32_t connectivity;
    std::int32_t cpuSpeed;
    std::int32_t averagePing;
};

// These names deliberately remain separate: PartyData has currentHost and
// potentialHost, while MigrateData has bestHost.nominee. They are not aliases.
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

// NAT punch readiness, NAT classification, LSP connection, peer connectivity
// and host eligibility are independent signals. This model makes it harder
// for the application to accidentally collapse them into one "open NAT" flag.
struct NatConnectivitySnapshot {
    NatSignal natPunchReady = NatSignal::Unknown;
    std::int32_t natType = -1;
    bool lspStatusKnown = false;
    bool onLsp = false;
    bool peerConnectivityKnown = false;
    std::int32_t peerConnectivity = -1;
};

constexpr bool isPartyJoinFlow(MatchType type) noexcept {
    return type == MatchType::PublicParty || type == MatchType::PrivateParty;
}

constexpr bool isDedicatedJoinFlow(MatchType type) noexcept {
    return type == MatchType::DedicatedMatch;
}

} // namespace iw4x_reference
