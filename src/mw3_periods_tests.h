#pragma once
#include "mw3_periods.h"

namespace mw3diag {

inline bool testPeriods() {
    PeriodLog log;
    const auto send = [&](int t, int key, int tx, int rx) {
        for (int i = 0; i < tx; ++i) log.add(t, key, key == 2, true, 90);
        for (int i = 0; i < rx; ++i) log.add(t, key, key == 2, false, 120);
    };
    // Synthetic bursts preserve just the observed aggregate packet counts.
    for (int t = 0; t <= 110; t += 5) send(t, 1, 1, 1);
    send(112, 1, 3365-23, 1055-23);
    send(117, 2, 340, 317);
    if (log.snapshot().recorded != 1 || log.snapshot().periods.front().sameLeader) return false;
    for (int t = 129; t <= 269; t += 5) send(t, 1, 1, 1);
    send(271, 1, 3774-29, 1234-29);
    send(271, 2, 418, 393);
    for (int i = 0; i < 17; ++i) send(282 + 15*i, 3, 1, 0);
    send(12, 1, 1, 0);
    const auto s = log.snapshot();
    if (s.recorded != 2 || s.periods.size() != 2 || s.late != 1) return false;
    const auto& a = s.periods.front();
    const auto& b = s.periods.back();
    if (a.first != 0 || a.last != 117 || b.first != 129 || b.last != 271 ||
        a.total.sent != 3705 || a.total.received != 1372 ||
        b.total.sent != 4192 || b.total.received != 1627 ||
        a.leader.sent != 3365 || a.leader.received != 1055 ||
        b.leader.sent != 3774 || b.leader.received != 1234 ||
        b.leader.sentBytes != 3774*90 || b.leader.receivedBytes != 1234*120 ||
        !b.sameLeader || b.comparison.alternativePort()) return false;

    log = {};
    send(0, 1, 4, 4);
    send(9, 1, 1, 1);
    send(19, 2, 4, 4);
    auto split = log.snapshot();
    if (split.recorded != 2 || split.periods.back().sameLeader ||
        !split.periods.back().comparison.alternativePort()) return false;
    send(20, 1, 4, 4);
    split = log.snapshot();
    if (split.periods.back().comparison.pattern() != Pattern::Split ||
        split.periods.back().leader.sent || split.periods.back().sameLeader) return false;
    send(31, 2, 4, 4);
    if (log.snapshot().periods.back().sameLeader) return false;
    log = {};
    send(0, 1, 5, 0);
    send(0, 2, 0, 5);
    if (log.snapshot().recorded) return false;
    for (int t = 10; t <= 200; t += 10) send(t, 1, 3, 3);
    const auto bounded = log.snapshot();
    return bounded.periods.size() == 12 && bounded.recorded == 20 &&
           bounded.periods.front().first == 90 && bounded.periods.back().last == 200;
}
}
