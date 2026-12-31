#pragma once
#include "mw3_totals.h"
#include <deque>
#include <map>

namespace mw3diag {

// A period describes traffic, not a match or a Steam lobby. The key is an
// in-memory sequence number scoped to this capture, never an address.
struct Period {
    std::int64_t first = -1, last = -1;
    Volume total, leader;
    Comparison comparison;
    bool sameLeader = false;
};

class PeriodLog {
    struct Flow {
        Volume volume;
        bool alternative = false;
    };
    std::map<std::uint64_t, Flow> flows;
    std::deque<Period> archived;
    std::int64_t first = -1, last = -1;
    std::uint64_t previous = 0, count = 0, delayed = 0;
    static constexpr std::size_t limit = 12;

    bool summarize(Period& result, std::uint64_t& candidate) const {
        if (first < 0) return false;
        result.first = first;
        result.last = last;
        bool paired = false;
        for (const auto& item : flows) {
            const auto& v = item.second.volume;
            result.comparison.add(v, item.second.alternative);
            result.total.sent += v.sent;
            result.total.received += v.received;
            result.total.sentBytes += v.sentBytes;
            result.total.receivedBytes += v.receivedBytes;
            if (v.sent >= 3 && v.received >= 3) paired = true;
            if (v.sent > result.leader.sent) {
                candidate = item.first;
                result.leader = v;
            }
        }
        if (!result.comparison.hasLeader()) {
            candidate = 0;
            result.leader = {};
        }
        result.sameLeader = candidate && candidate == previous;
        return paired;
    }

    void finish() {
        Period p;
        std::uint64_t candidate = 0;
        if (summarize(p, candidate)) {
            if (archived.size() == limit) archived.pop_front();
            archived.push_back(p);
            previous = candidate;
            ++count;
        }
        flows.clear();
        first = last = -1;
    }

public:
    static constexpr std::int64_t gap = 10;

    void add(std::int64_t second, std::uint64_t key, bool alternative,
             bool outgoing, std::uint64_t bytes) {
        if (second < 0 || !key) return;
        if (last >= 0 && second - last >= gap) finish();
        if (first < 0) first = second;
        // The session counters already include these delayed packets.
        if (second < first) { ++delayed; return; }
        if (second > last) last = second;
        auto& f = flows[key];
        f.alternative = alternative;
        f.volume.add(outgoing, bytes);
    }

    struct Snapshot {
        std::deque<Period> periods;
        std::uint64_t recorded, late;
    };

    Snapshot snapshot() const {
        Snapshot result{archived, count, delayed};
        Period p;
        std::uint64_t candidate = 0;
        if (summarize(p, candidate)) {
            if (result.periods.size() == limit) result.periods.pop_front();
            result.periods.push_back(p);
            ++result.recorded;
        }
        return result;
    }
};
}
