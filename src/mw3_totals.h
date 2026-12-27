#pragma once
#include <cstdint>
#include <array>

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

// The comparison has no player or address fields. Report agreement of maxima
// across flows without publishing a new identifier or modifying the lobby.
struct Volume {
    std::uint64_t sent = 0, received = 0, sentBytes = 0, receivedBytes = 0;
    void add(bool outgoing, std::uint64_t bytes) {
        if (outgoing) { ++sent; sentBytes += bytes; }
        else { ++received; receivedBytes += bytes; }
    }
};

struct History {
    struct Bucket {
        std::int64_t second = -1;
        Volume data;
    };
    bool alternativePort = false;
    Volume whole;
    std::array<Bucket, 15> window{};
    void add(std::int64_t second, bool outgoing, std::uint64_t bytes) {
        if (second < 0) return;
        whole.add(outgoing, bytes);
        auto& bucket = window[second % window.size()];
        // Delayed packets count towards the session, never overwrite a newer second.
        if (second < bucket.second) return;
        if (second != bucket.second) bucket = {second, {}};
        bucket.data.add(outgoing, bytes);
    }
    Volume recent(std::int64_t now) const {
        Volume result;
        for (const auto& bucket : window) {
            if (bucket.second < 0 || bucket.second > now || now - bucket.second >= 15) continue;
            result.sent += bucket.data.sent;
            result.received += bucket.data.received;
            result.sentBytes += bucket.data.sentBytes;
            result.receivedBytes += bucket.data.receivedBytes;
        }
        return result;
    }
};

enum class Pattern { Insufficient, Split, Packets, PacketsAndBytes };
class Comparison {
    struct Maximum {
        std::uint64_t amount = 0;
        unsigned position = 0;
        void add(std::uint64_t n, unsigned index) {
            if (n > amount) { amount = n; position = index; }
            else if (n == amount) position = 0;
        }
    };
    unsigned count = 0;
    Maximum sent, received, sentBytes, receivedBytes;
    bool alternative = false;
public:
    void add(const Volume& v, bool remoteIsAlternative = false) {
        if (!v.sent && !v.received) return;
        ++count;
        if (v.sent > sent.amount) alternative = remoteIsAlternative;
        sent.add(v.sent, count);
        received.add(v.received, count);
        sentBytes.add(v.sentBytes, count);
        receivedBytes.add(v.receivedBytes, count);
    }
    Pattern pattern() const {
        if (sent.amount < 3 || received.amount < 3)
            return Pattern::Insufficient;
        if (!sent.position || sent.position != received.position)
            return Pattern::Split;
        return sent.position == sentBytes.position && sent.position == receivedBytes.position
            ? Pattern::PacketsAndBytes : Pattern::Packets;
    }
    bool hasLeader() const {
        return pattern() == Pattern::Packets || pattern() == Pattern::PacketsAndBytes;
    }
    bool alternativePort() const { return hasLeader() && alternative; }
};
}
