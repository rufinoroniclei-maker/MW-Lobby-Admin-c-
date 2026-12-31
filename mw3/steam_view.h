#pragma once
#include "mw3_list.h"
#include <QHash>
#include <QRegularExpression>
#include <QVector>

namespace steamview {

// Local, optional Steamworks diagnostics. The only output is display data.
// Never expose raw lines, account identifiers, arbitrary lobby data or endpoints.
struct View {
    mw3list::Snapshot roster;
    int ownerIndex = -1;
    bool incomplete = false;
    int expected = 0, indexed = 0, named = 0;
};

class Reader {
    struct Recent {
        QString value;
        qint64 at = -1;
        bool fresh(qint64 now) const { return at >= 0 && now >= at && now-at <= 30000; }
    };
    QString lobby;
    qint64 began = -1;
    bool countAfterFullPass = false;
    Recent local, myName, localServer, declared, owner;
    QHash<QString, Recent> people;
    QVector<QString> members;

    static QString name(QString nick) {
        static const QRegularExpression unsafe(R"([\p{Cc}\p{Cf}\p{Zl}\p{Zp}])");
        static const QRegularExpression color(R"(\^[0-9])");
        if (unsafe.match(nick).hasMatch()) return {};
        nick = nick.remove(color).trimmed();
        if (nick.size() > 64 || !mwdiag::hasNickname(nick, false) ||
            nick == "[unknown]" || nick == "[unassigned]") return {};
        return nick;
    }
    void clearRoom() {
        lobby.clear();
        members.clear();
        began = -1;
        countAfterFullPass = false;
        owner = {};
        declared = {};
        localServer = {};
        people.clear();
    }
public:
    void expire(qint64 now) {
        if (began >= 0 && (now < began || now-began > 30000)) clearRoom();
        for (Recent* field : {&local, &myName, &localServer, &declared, &owner})
            if (!field->fresh(now)) *field = {};
        if (local.value.isEmpty()) myName = {};
        for (auto it = people.begin(); it != people.end();)
            if (!it->fresh(now)) it = people.erase(it); else ++it;
    }

    void push(const QByteArray& line, qint64 now) {
        if (line.size() > 2048 ||
            !line.contains("IClient") || line.contains('\0') || !line.isValidUtf8()) return;
        // Accept a single call with the documented process prefix. A quoted
        // display name or payload from a different application cannot be a call.
        static const QRegularExpression prefix(QStringLiteral(
            R"(^(?:\[[0-9 :./-]{8,32}\]\s*)?[0-9]{1,20}\s+(?i:iw5mp\.exe):[0-9]{1,10}\s*>\s*IClient(Matchmaking|Friends|GameServer|User)::([a-zA-Z]{3,40})\s*\()"));
        const auto text = QString::fromUtf8(line).trimmed();
        const auto header = prefix.match(text);
        if (!header.hasMatch()) return;
        const auto api = header.captured(1);
        const auto method = header.captured(2);
        const auto args = text.mid(header.capturedEnd()).trimmed();
        static const QRegularExpression account(R"(^\)\s*=\s*(\[U:\d{1,3}:[1-9]\d{0,9}\]),?$)");
        static const QRegularExpression server(R"(^\)\s*=\s*(\[[GA]:\d{1,3}:[1-9]\d{0,9}(?::\d{1,10})?\]),?$)");
        static const QRegularExpression persona(R"rx(^\)\s*=\s*"([^"]{0,128})",?$)rx");
        static const QRegularExpression other(R"rx(^(\[U:\d{1,3}:[1-9]\d{0,9}\])\s*,?\s*\)\s*=\s*"([^"]{0,128})",?$)rx");
        if (api == "User" && method == "GetSteamID") {
            auto id = account.match(args).captured(1);
            if (!local.value.isEmpty() && id != local.value) *this = Reader{};
            if (!local.fresh(now)) myName = {};
            local = {id, now};
        } else if (api == "GameServer" && method == "GetSteamID") {
            localServer = {server.match(args).captured(1), now};
        } else if (api == "Friends" && method == "GetPersonaName") {
            // Only bind a local display name to an observed, current account.
            if (!local.value.isEmpty() && local.fresh(now))
                myName = {name(persona.match(args).captured(1)), now};
        } else if (api == "Friends" && method == "GetFriendPersonaName") {
            const auto m = other.match(args);
            if (!m.hasMatch()) return;
            const auto id = m.captured(1);
            if (people.size() >= 128 && !people.contains(id)) people.clear();
            people.insert(id, Recent{name(m.captured(2)), now});
        } else if (api == "Matchmaking") {
            if (method == "JoinLobby" || method == "LeaveLobby" || method == "CreateLobby") {
                clearRoom();
                return;
            }
            if (method != "GetNumLobbyMembers" && method != "GetLobbyMemberByIndex" &&
                method != "GetLobbyOwner" && method != "SetLobbyOwner" && method != "SetLobbyGameServer") return;
            static const QRegularExpression room(R"(^(\[L:\d{1,3}:[1-9]\d{0,9}(?::\d{1,10})?\])\s*,?\s*)");
            const auto r = room.match(args);
            if (!r.hasMatch()) { clearRoom(); return; }
            if (!lobby.isEmpty() && lobby != r.captured(1)) clearRoom();
            lobby = r.captured(1);
            const auto rest = args.mid(r.capturedEnd());
            if (method == "GetNumLobbyMembers") {
                static const QRegularExpression count(R"(^\)\s*=\s*(\d{1,2}),?$)");
                const auto size = count.match(rest).captured(1).toInt();
                if (!size || size > 64) { clearRoom(); return; }
                // A for-loop can query the count before every index, including
                // once after the final member. Never extend freshness on count alone.
                if (members.size() == size && began >= 0 && now >= began && now-began <= 30000) {
                    countAfterFullPass = !members.contains(QString());
                    return;
                }
                countAfterFullPass = false;
                members = QVector<QString>(size);
                began = now;
            } else if (method == "GetLobbyMemberByIndex") {
                static const QRegularExpression indexed(R"(^(\d{1,2})\s*,?\s*\)\s*=\s*(\[U:\d{1,3}:[1-9]\d{0,9}\]),?$)");
                const auto m = indexed.match(rest);
                const int index = m.captured(1).toInt();
                const auto id = m.captured(2);
                // A fresh scan can replace a player without changing the count.
                // Never combine the new first index with old unvisited indexes.
                if (countAfterFullPass && m.hasMatch() && index == 0 && !members.isEmpty()) {
                    members.fill(QString());
                    began = now;
                }
                countAfterFullPass = false;
                // Re-reading exactly the same slot cannot extend the roster lifetime.
                if (m.hasMatch() && index < members.size() && members[index] == id) return;
                if (!m.hasMatch() || index >= members.size() || !members[index].isEmpty() || members.contains(id)) {
                    members.clear();
                    return;
                }
                members[index] = id;
            } else if (method == "GetLobbyOwner") {
                owner = {account.match(rest).captured(1), now};
            } else if (method == "SetLobbyOwner") {
                owner = {};
                declared = {};
            } else {
                // Discard the transport fields. Only a server handle is eligible.
                static const QRegularExpression announcement(
                    R"(^[0-9.]{1,15}\s*,\s*[0-9]{1,5}\s*,\s*(\[[GA]:\d{1,3}:[1-9]\d{0,9}(?::\d{1,10})?\])\s*,?\s*\)\s*(?:=\s*void)?,?$)");
                declared = {announcement.match(rest).captured(1), now};
            }
        }
    }

    View view(qint64 now) {
        expire(now);
        View result;
        if (began < 0) return result;
        result.incomplete = true;
        if (members.isEmpty()) return result;
        result.expected = int(members.size());
        QStringList names;
        for (const auto& id : members) {
            if (id.isEmpty()) continue;
            ++result.indexed;
            const auto nick = id == local.value && !myName.value.isEmpty() ? myName.value : people.value(id).value;
            if (nick.isEmpty()) continue;
            ++result.named;
            names.append(nick);
        }
        if (result.named != result.expected) return result;
        result.incomplete = false;
        result.roster.names = names;
        result.roster.imported = QDateTime::currentDateTime();
        result.roster.source = QStringLiteral("Lobby Steam do MW3");
        result.ownerIndex = int(members.indexOf(owner.value));
        // Only a local listen server can be established by this stream.
        // A lobby owner, even when known, is not sufficient evidence.
        if (!declared.value.isEmpty() && declared.value == localServer.value &&
            !local.value.isEmpty() && !myName.value.isEmpty())
            result.roster.hostIndex = int(members.indexOf(local.value));
        return result;
    }
};
}
