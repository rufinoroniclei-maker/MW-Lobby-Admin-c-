#pragma once

#include "steam_view.h"
#include <QByteArray>
#include <QStringList>

namespace steamview {

// Synthetic display events only. Each reader starts with no cached session.
inline bool test(QString* failure) {
    const auto fail = [failure](const char* reason) {
        if (failure) *failure = QStringLiteral("MW3 Steam view: ") + QString::fromLatin1(reason);
        return false;
    };
    const auto empty = [](const auto& view) {
        return view.roster.names.isEmpty() && view.roster.hostIndex == -1 && view.ownerIndex == -1;
    };
    const QByteArray prefix("00000009 iw5mp.exe:05 > ");
    const QByteArray count("IClientMatchmaking::GetNumLobbyMembers( [L:1:9], ) = 2,");
    const QByteArray first("IClientMatchmaking::GetLobbyMemberByIndex( [L:1:9], 0, ) = [U:1:12],");
    const QByteArray second("IClientMatchmaking::GetLobbyMemberByIndex( [L:1:9], 1, ) = [U:1:13],");
    const QByteArray owner("IClientMatchmaking::GetLobbyOwner( [L:1:9], ) = [U:1:12],");
    const QByteArray lua("IClientFriends::GetFriendPersonaName( [U:1:12], ) = \"Lua\",");
    const QByteArray sol("IClientFriends::GetFriendPersonaName( [U:1:13], ) = \"Sol\",");
    const QByteArray localId("IClientUser::GetSteamID( ) = [U:1:13],");
    const QByteArray localName("IClientFriends::GetPersonaName( ) = \"Sol\",");
    const QByteArray server("IClientGameServer::GetSteamID( ) = [G:1:74],");
    const QByteArray announced("IClientMatchmaking::SetLobbyGameServer( [L:1:9], 0, 0, [G:1:74], )");
    const QStringList expected{QStringLiteral("Lua"), QStringLiteral("Sol")};
    {
        Reader r;
        if (!empty(r.view(1))) return fail("unexpected initial state");
        for (const auto& event : {count, first, second, lua, sol, owner})
            r.push(QByteArray("00000009 other.exe:05 > ") + event, 10);
        if (!empty(r.view(11))) return fail("events from another game were accepted");
    }
    {
        Reader r;
        r.push(prefix + first, 10);
        r.push(prefix + second, 11);
        r.push(prefix + lua, 12);
        r.push(prefix + sol, 13);
        if (!r.view(14).roster.names.isEmpty()) return fail("missing member count");
    }
    {
        Reader r;
        r.push(prefix + count, 100);
        r.push(prefix + first, 101);
        r.push(prefix + first, 102);
        r.push(prefix + lua, 103);
        if (!r.view(104).roster.names.isEmpty()) return fail("repeated index completed a roster");
        r.push(prefix + second, 105);
        r.push(prefix + "IClientFriends::GetFriendPersonaName( [U:1:99], ) = \"Outro\",", 106);
        if (!r.view(107).roster.names.isEmpty()) return fail("missing name or non-member exposed");
        r.push(prefix + sol, 108);
        r.push(prefix + owner, 109);
        const auto v = r.view(110);
        if (v.roster.names != expected || v.ownerIndex != 0 || v.roster.hostIndex != -1)
            return fail("membership, owner or host without server evidence");
        r.push(prefix + first, 111);
        r.push(prefix + second, 112);
        if (r.view(113).roster.names != expected || r.view(113).ownerIndex != 0)
            return fail("identical member lookup discarded a complete roster");
        r.push(prefix + "IClientMatchmaking::LeaveLobby( [L:1:9], )", 114);
        if (!empty(r.view(115))) return fail("roster survived leave");
    }
    {
        Reader r;
        for (const auto& event : {count, first, second, lua, sol}) r.push(prefix + event, 120);
        r.push(prefix + "IClientMatchmaking::GetLobbyMemberByIndex( [L:1:9], 0, ) = [U:1:14],", 121);
        r.push(prefix + "IClientFriends::GetFriendPersonaName( [U:1:14], ) = \"Mar\",", 122);
        if (!empty(r.view(123))) return fail("conflicting lookup changed a slot in place");
        for (const auto& event : {count, first, second, lua, sol}) r.push(prefix + event, 130);
        for (const auto& event : {first, second, lua, sol}) r.push(prefix + event, 20000);
        if (r.view(20001).roster.names != expected || !empty(r.view(30131)))
            return fail("repeated indexes changed the lifetime of the roster");
    }
    {
        Reader r;
        for (const auto& event : {count, first, second, lua, owner, localId, localName})
            r.push(prefix + event, 200);
        r.push(prefix + server, 201);
        const auto before = r.view(202);
        if (before.roster.names != expected || before.roster.hostIndex != -1)
            return fail("local name unavailable or server alone inferred host");
        r.push(prefix + announced, 203);
        const auto v = r.view(204);
        if (v.roster.names != expected || v.ownerIndex != 0 || v.roster.hostIndex != 1)
            return fail("owner and local host were not distinguished");
        r.push(prefix + "IClientMatchmaking::SetLobbyGameServer( [L:1:9], 0, 0, [G:1:75], )", 205);
        const auto moved = r.view(206);
        if (moved.roster.names != expected || moved.roster.hostIndex != -1)
            return fail("server change retained host");
        if (r.view(30200).roster.names != expected) return fail("session expired too early");
        if (!empty(r.view(30207))) return fail("expired session still visible");
    }
    for (const bool explicitLeave : {false, true}) {
        Reader r;
        for (const auto& event : {count, first, second, lua, localId, localName, server, announced})
            r.push(prefix + event, 230);
        if (r.view(231).roster.hostIndex != 1) return fail("local host setup");
        if (explicitLeave) r.push(prefix + "IClientMatchmaking::LeaveLobby( [L:1:9], )", 232);
        for (auto event : {count, first, second, lua, announced})
            r.push(prefix + event.replace("[L:1:9]", "[L:1:10]"), 233);
        if (r.view(234).roster.names != expected || r.view(234).roster.hostIndex != -1)
            return fail("new lobby reused local server evidence");
        r.push(prefix + server, 235);
        if (r.view(236).roster.hostIndex != 1) return fail("fresh local server evidence ignored");
    }
    {
        Reader r;
        r.push(prefix + localId, 0);
        r.push(prefix + localName, 25000);
        r.expire(31000);
        r.push(prefix + "IClientUser::GetSteamID( ) = [U:1:12],", 31001);
        for (const auto& event : {count, first, second, sol, server, announced}) r.push(prefix + event, 31002);
        if (!empty(r.view(31003))) return fail("expired local identity supplied a different user's name");
        r.push(prefix + "IClientFriends::GetPersonaName( ) = \"Lua\",", 31004);
        if (r.view(31005).roster.names != expected || r.view(31005).roster.hostIndex != 0)
            return fail("fresh local account did not recover");
    }
    {
        Reader r;
        for (const auto& event : {count, first, second, lua, sol, owner})
            r.push(prefix + event, 300);
        r.push(prefix + "IClientUser::GetSteamID( ) = [U:1:99],", 301);
        r.push(prefix + "IClientFriends::GetPersonaName( ) = \"Outro\",", 301);
        r.push(prefix + server, 302);
        r.push(prefix + announced, 303);
        const auto v = r.view(304);
        if (v.roster.names != expected || v.roster.hostIndex != -1)
            return fail("a non-member was treated as host");
        r.push(prefix + "IClientMatchmaking::GetNumLobbyMembers( [L:1:10], ) = 1,", 305);
        if (!empty(r.view(306))) return fail("previous roster leaked into next lobby");
        r.push(prefix + "IClientMatchmaking::GetLobbyMemberByIndex( [L:1:10], 0, ) = [U:1:14],", 307);
        r.push(prefix + "IClientFriends::GetFriendPersonaName( [U:1:14], ) = \"Mar\",", 308);
        const auto next = r.view(309);
        if (next.roster.names != QStringList{QStringLiteral("Mar")} ||
            next.ownerIndex != -1 || next.roster.hostIndex != -1)
            return fail("new lobby inherited a role");
    }
    {
        Reader r;
        for (const auto& event : {count, first, second, lua})
            r.push(prefix + event, 400);
        r.push(prefix + "IClientFriends::GetFriendPersonaName( [U:1:13], ) = \"Lua\",", 401);
        if (r.view(402).roster.names != QStringList{QStringLiteral("Lua"), QStringLiteral("Lua")})
            return fail("different members with matching names were merged");
    }
    {
        Reader r;
        r.push(prefix + count, 500);
        r.push(prefix + first, 501);
        r.push(prefix + "IClientMatchmaking::GetLobbyMemberByIndex( [L:1:9], 1, ) = [U:1:12],", 502);
        r.push(prefix + lua, 503);
        if (!r.view(504).roster.names.isEmpty()) return fail("duplicate member filled two indexes");
    }
    {
        Reader r;
        r.push(prefix + count, 600);
        r.push(prefix + first, 601);
        r.push(prefix + "IClientMatchmaking::GetLobbyMemberByIndex( [L:1:9], 1, ) = [U:1:bad],", 602);
        r.push(prefix + "IClientMatchmaking::GetLobbyMemberByIndex( [L:1:9], 2, ) = [U:1:13],", 603);
        r.push(prefix + lua, 604);
        r.push(prefix + sol, 605);
        if (!r.view(606).roster.names.isEmpty()) return fail("malformed or out-of-range member");
    }
    {
        Reader r;
        for (const auto& event : {count, first, second, lua}) r.push(prefix + event, 800);
        r.push(prefix + "IClientFriends::GetFriendPersonaName( [U:1:13], ) = \"[unknown]\",", 801);
        const auto pending = r.view(802);
        if (!empty(pending) || !pending.incomplete) return fail("pending persona went live");
        r.push(prefix + sol, 5800);
        if (r.view(5801).roster.names != expected || r.view(5801).incomplete)
            return fail("late persona did not complete the same lobby");
        if (!empty(r.view(30801))) return fail("late persona outlived the lobby");
    }
    for (const auto& invalid : QList<QByteArray>{"", "[unknown]", "[unassigned]", "^1", "A\tB", QByteArray(65, 'x')}) {
        Reader r;
        for (const auto& event : {count, first, second, lua}) r.push(prefix + event, 700);
        r.push(prefix + "IClientFriends::GetFriendPersonaName( [U:1:13], ) = \"" + invalid + "\",", 701);
        if (!r.view(702).roster.names.isEmpty()) return fail("invalid persona was exposed");
    }
    {
        Reader r;
        const QByteArray upper("00000009 IW5MP.EXE:05 > ");
        for (const auto& event : {count, first, lua, count}) r.push(upper + event, 100);
        auto v = r.view(101);
        if (!empty(v) || !v.incomplete || v.expected != 2 || v.indexed != 1 || v.named != 1)
            return fail("same count lost a slot or published a partial name");
        for (const auto& event : {second, count, sol}) r.push(prefix + event, 102);
        if (r.view(103).roster.names != expected) return fail("interleaved count or uppercase image");
        r.push(prefix + count, 30099);
        if (!empty(r.view(30101))) return fail("count extended old enumeration");
    }
    {
        Reader r;
        for (const auto& event : {count, first, second, lua, sol}) r.push(prefix + event, 50);
        r.push(prefix + "IClientMatchmaking::GetNumLobbyMembers( [L:1:9], ) = 1,", 51);
        auto v = r.view(52);
        if (!empty(v) || v.expected != 1 || v.indexed || v.named) return fail("resize reused slots");
        r.push(prefix + first, 53);
        if (r.view(54).roster.names != QStringList{"Lua"}) return fail("resize recovery");
        r.push(prefix + count, 55);
        r.push(prefix + first, 56);
        r.push(prefix + count, 57);
        r.push(prefix + "IClientMatchmaking::GetLobbyMemberByIndex( [L:1:9], 0, ) = [U:1:13],", 58);
        if (!empty(r.view(59)) || r.view(59).indexed) return fail("conflict after repeated count");
    }
    {
        Reader r;
        for (const auto& event : {count, first, second, lua, sol, count}) r.push(prefix + event, 100);
        if (r.view(101).roster.names != expected) return fail("last count erased the complete list");
        r.push(prefix + first, 102);
        if (!empty(r.view(103))) return fail("fresh scan retained unobserved member");
        r.push(prefix + count, 104);
        r.push(prefix + "IClientMatchmaking::GetLobbyMemberByIndex( [L:1:9], 1, ) = [U:1:14],", 105);
        if (!empty(r.view(106))) return fail("new slot inherited a name");
        r.push(prefix + "IClientFriends::GetFriendPersonaName( [U:1:14], ) = \"Mar\",", 107);
        if (r.view(108).roster.names != QStringList{"Lua", "Mar"}) return fail("same-size replacement");
    }
    return true;
}

} // namespace steamview
