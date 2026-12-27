#pragma once
#include <cstdint>

namespace mw3diag {
// Aggregate only. No addresses, payload, inferred names or host roles.
struct Totals {
    std::uint64_t udp = 0, oneSide = 0, bothSides = 0;
    void observe(std::uint16_t src, std::uint16_t dst) {
        ++udp;
        if (src == 3074 && dst == 3074) ++bothSides;
        else if (src == 3074 || dst == 3074) ++oneSide;
    }
    std::uint64_t matching() const { return oneSide + bothSides; }
};
}
