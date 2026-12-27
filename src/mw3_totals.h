#pragma once
#include <cstdint>

namespace mw3diag {
// Aggregate only. Never guess which end is local from a port number.
struct Totals {
    std::uint64_t udp = 0, oneSide = 0, bothSides = 0;
    std::uint64_t localOnly = 0, remoteOnly = 0, unknownSide = 0;
    std::uint64_t local3074Remote3075 = 0;
    std::uint64_t noLocalEnd = 0, twoLocalEnds = 0, empty = 0;

    void observe(std::uint16_t src, std::uint16_t dst,
                 bool srcLocal, bool dstLocal, bool emptyPayload) {
        ++udp;
        if (emptyPayload) ++empty;
        if (!srcLocal && !dstLocal) ++noLocalEnd;
        if (srcLocal && dstLocal) ++twoLocalEnds;
        if (src == 3074 && dst == 3074) {
            ++bothSides;
        } else if (src == 3074 || dst == 3074) {
            ++oneSide;
            if (srcLocal == dstLocal) {
                ++unknownSide;
            } else if ((srcLocal ? src : dst) == 3074) {
                ++localOnly;
                if ((srcLocal ? dst : src) == 3075) ++local3074Remote3075;
            } else {
                ++remoteOnly;
            }
        }
    }
    std::uint64_t matching() const { return oneSide + bothSides; }
};
}
