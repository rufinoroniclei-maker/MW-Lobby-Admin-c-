#pragma once

#include <cstdint>

namespace mw3steamprofile {

// Exact user-supplied Steam MW3 Multiplayer image analyzed in the static
// research report. This fingerprint is for identification only; it does not
// authorize hooks, patches, injection, or assumptions about another build.
inline constexpr char kTargetExeSha256[] =
    "e4e9531d807bc4b302db61460858ebf11af16a365f235f23688e2a885784b286";
inline constexpr std::uint32_t kPeTimeDateStamp = 0x6A743A5E;
inline constexpr std::uint64_t kFileSize = 6167104;
inline constexpr std::uint64_t kImageBase = 0x140000000ull;
inline constexpr std::uint32_t kSizeOfImage = 0x089BB000;

// Static strings and registration sites for host migration are present.
// Neither initial matchmaking host election nor a runtime Force Host flow
// has been confirmed for this exact executable.
inline constexpr bool kHostMigrationStaticEvidence = true;
inline constexpr bool kInitialHostElectionValidated = false;
inline constexpr bool kForceHostRuntimeValidated = false;

} // namespace mw3steamprofile
