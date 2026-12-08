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

constexpr bool isPartyJoinFlow(MatchType type) noexcept {
    return type == MatchType::PublicParty || type == MatchType::PrivateParty;
}

constexpr bool isDedicatedJoinFlow(MatchType type) noexcept {
    return type == MatchType::DedicatedMatch;
}

} // namespace iw4x_reference
