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
        // A duplicate invalidates that enumeration. Begin a clean pass.
        r.push(prefix + count, 105);
        r.push(prefix + first, 105);
        r.push(prefix + lua, 105);
        r.push(prefix + second, 105);
        r.push(prefix + "IClientFriends::GetFriendPersonaName( [U:1:99], ) = \"Outro\",", 106);
        if (!r.view(107).roster.names.isEmpty()) return fail("missing name or non-member exposed");
        r.push(prefix + sol, 108);
        r.push(prefix + owner, 109);
        const auto v = r.view(110);
        if (v.roster.names != expected || v.ownerIndex != 0 || v.roster.hostIndex != -1)
            return fail("membership, owner or host without server evidence");
        r.push(prefix + "IClientMatchmaking::LeaveLobby( [L:1:9], )", 111);
        if (!empty(r.view(112))) return fail("roster survived leave");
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
    for (const auto& invalid : QList<QByteArray>{"", "[unknown]", "[unassigned]", "^1", "A\tB", QByteArray(65, 'x')}) {
        Reader r;
        for (const auto& event : {count, first, second, lua}) r.push(prefix + event, 700);
        r.push(prefix + "IClientFriends::GetFriendPersonaName( [U:1:13], ) = \"" + invalid + "\",", 701);
        if (!r.view(702).roster.names.isEmpty()) return fail("invalid persona was exposed");
    }
    return true;
}

} // namespace steamview
