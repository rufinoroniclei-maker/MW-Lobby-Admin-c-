#pragma once

#include "mw_diagnostics.h"
#include <QByteArray>
#include <QMap>
#include <QSet>
#include <QRegularExpression>
#include <QStringList>
#include <QStringView>

namespace mw3log {

inline constexpr qsizetype kMaxLogBytes = 4 * 1024 * 1024;

struct Details {
    QString server, map, mode;
};

// Only public labels from an InitGame info string. Ignore the rest of the
// line, which can include private settings. A server label is not a host player.
inline Details initDetails(QStringView line) {
    constexpr QStringView prefix(u"InitGame:");
    if (!line.startsWith(prefix)) return {};
    line = line.sliced(prefix.size());
    while (!line.isEmpty() && line.front() == QLatin1Char(' ')) line = line.sliced(1);
    if (!line.startsWith(QLatin1Char('\\'))) return {};
    static const QRegularExpression unsafe(QStringLiteral(R"([\p{Cc}\p{Cf}\p{Zl}\p{Zp}])"));
    static const QRegularExpression token(QStringLiteral(R"(^[a-zA-Z0-9_-]{1,64}$)"));
    static const QRegularExpression color(QStringLiteral(R"(\^[0-9])"));
    if (unsafe.matchView(line).hasMatch()) return {};
    const auto fields = line.sliced(1).split(QLatin1Char('\\'));
    if (fields.size() % 2) return {};
    Details result;
    for (qsizetype i = 0; i < fields.size(); i += 2) {
        const auto key = fields.at(i);
        const auto value = fields.at(i+1);
        if (key.isEmpty()) return {};
        if (key == u"sv_hostname") {
            if (value.size() > 128 || !result.server.isEmpty()) return {};
            result.server = value.toString().remove(color).trimmed();
        } else if (key == u"mapname" || key == u"g_gametype") {
            auto& output = key == u"mapname" ? result.map : result.mode;
            if (!output.isEmpty() || !token.matchView(value).hasMatch()) return {};
            output = value.toString();
        }
    }
    return result;
}

// Local UTF-8 snapshot of a server log, in chronological file order.
// Example: "0:05 J;abc;2;Ana\n0:07 Q;abc;2;Ana\nJ;def;2;Bia" -> {"Bia"}.
// J and JT report presence. Q reports departure. No inference about host.
// An empty list with an empty error is valid, e.g. after ShutdownGame.
inline QStringList parse(const QByteArray& utf8, QString* error, Details* details = nullptr) {
    Details currentDetails;
    if (details) *details = {};
    if (error)
        error->clear();
    const auto reject = [error](const QString& reason) -> QStringList {
        if (error)
            *error = reason;
        return {};
    };
    if (utf8.size() > kMaxLogBytes)
        return reject(QStringLiteral("O log excede 4 MiB. Selecione uma amostra da última partida."));
    if (utf8.contains('\0') || !utf8.isValidUtf8())
        return reject(QStringLiteral("O log precisa ser texto UTF-8 sem bytes nulos."));

    struct Occupant {
        QString id;
        QString name;
    };
    QMap<int, Occupant> roster;
    // Remember exits throughout this round, including multiple occupants of
    // a slot. A team update is not evidence of a rejoin. Only J reopens it.
    QSet<QString> departed;
    QMap<QString, int> active;
    const auto keyFor = [](int slot, const Occupant& who) {
        return who.id == QStringLiteral("0")
            ? QStringLiteral("slot/%1/").arg(slot) + who.name
            : QStringLiteral("id/") + who.id;
    };
    const auto removeOccupant = [&](int slot) {
        auto it = roster.find(slot);
        if (it == roster.end()) return;
        const QString key = keyFor(slot, it.value());
        active.remove(key);
        departed.insert(key);
        roster.erase(it);
    };
    const QRegularExpression timePrefix(QStringLiteral(
        R"(^[0-9]{1,19}(?::[0-5][0-9](?::[0-5][0-9])?)?(?:\.[0-9]{1,6})?[ \t]+)"));
    const QRegularExpression boundary(QStringLiteral(
        R"(^(?:InitGame|ExitLevel|ShutdownGame)(?:$|[:; \t]))"));
    const QRegularExpression event(QStringLiteral(
        R"(^(J|JT|Q);([A-Za-z0-9_.:-]{1,64});([0-9]{1,2});(?:([A-Za-z0-9_]{1,64});)?([^;\p{Cc}\p{Cf}\p{Zl}\p{Zp}]{0,128})$)"));
    const QRegularExpression color(QStringLiteral(R"(\^[0-9])"));
    bool recognized = false;
    int invalidLine = 0;
    int lineNumber = 0;
    for (qsizetype pos = 0; pos < utf8.size();) {
        const qsizetype newline = utf8.indexOf('\n', pos);
        const qsizetype end = newline < 0 ? utf8.size() : newline;
        if (++lineNumber > 100000 || end - pos > 16384)
            return reject(QStringLiteral("A amostra excede 100.000 linhas ou 16 KiB por linha."));
        const auto raw = QString::fromUtf8(utf8.constData() + pos, end - pos);
        QString line = raw.trimmed();
        pos = end + 1;
        line.remove(timePrefix);
        if (boundary.match(line).hasMatch()) {
            if (details) {
                auto record = QStringView(raw).sliced(raw.indexOf(line));
                if (record.endsWith(QLatin1Char('\r'))) record.chop(1);
                currentDetails = initDetails(record);
            }
            roster.clear();
            departed.clear();
            active.clear();
            recognized = true;
            invalidLine = 0;
            continue;
        }
        if (invalidLine || (!line.startsWith(QStringLiteral("J;")) &&
                            !line.startsWith(QStringLiteral("JT;")) &&
                            !line.startsWith(QStringLiteral("Q;"))))
            continue;

        // A malformed event invalidates its round, not subsequent rounds.
        const auto fields = event.match(line);
        const bool team = fields.captured(1) == QStringLiteral("JT");
        const bool hasTeam = !fields.captured(4).isEmpty();
        const bool quit = fields.captured(1) == QStringLiteral("Q");
        const int slot = fields.captured(3).toInt();
        const QString name = fields.captured(5).remove(color).trimmed();
        if (!fields.hasMatch() || slot >= 64 || team != hasTeam ||
            (!quit && !mwdiag::hasNickname(name, false))) {
            invalidLine = lineNumber;
            continue;
        }
        recognized = true;
        const QString id = fields.captured(2);
        const Occupant incoming{id, name};
        const QString key = keyFor(slot, incoming);
        const auto current = roster.constFind(slot);
        if ((team || quit) && current != roster.cend() && keyFor(slot, current.value()) != key)
            continue;
        const int previous = active.value(key, -1);
        if (quit) {
            if (previous != -1 && previous != slot) continue;
            removeOccupant(slot);
            departed.insert(key);
            continue;
        }
        if (team && (departed.contains(key) || (previous != -1 && previous != slot))) continue;
        if (current != roster.cend() && keyFor(slot, current.value()) != key)
            removeOccupant(slot);
        if (previous != -1 && previous != slot) removeOccupant(previous);
        departed.remove(key);
        active.insert(key, slot);
        roster.insert(slot, incoming);
    }
    if (invalidLine)
        return reject(QStringLiteral("Registro J/JT/Q inválido na linha %1.").arg(invalidLine));
    if (!recognized)
        return reject(QStringLiteral("Nenhum evento de jogador J, JT ou Q encontrado."));
    QStringList names;
    for (const auto& occupant : roster)
        names.append(occupant.name);
    if (details) *details = currentDetails;
    return names;
}

} // namespace mw3log

inline bool runMw3LogSelfTests(QString* failure) {
    const auto fail = [failure](const QString& reason) {
        if (failure)
            *failure = reason;
        return false;
    };
    QString error;
    mw3log::Details details;
    const auto cleared = [&] {
        return details.server.isEmpty() && details.map.isEmpty() && details.mode.isEmpty();
    };
    const QByteArray declared =
        R"(  0:00 InitGame: \sv_hostname\^2Servidor Azul\mapname\mp_abc\g_gametype\war\password\hidden)"
        "\r\n0:01 J;A;1;Lua";
    if (mw3log::parse(declared, &error, &details) != QStringList{QStringLiteral("Lua")} ||
        !error.isEmpty() || details.server != QStringLiteral("Servidor Azul") ||
        details.map != QStringLiteral("mp_abc") || details.mode != QStringLiteral("war") ||
        mw3log::parse(declared, &error) != QStringList{QStringLiteral("Lua")})
        return fail(QStringLiteral("MW3 log: server info allowlist or legacy parse"));
    if (!mw3log::parse(declared + "\nInitGame: \\mapname\\mp_next", &error, &details).isEmpty() ||
        !error.isEmpty() || details.map != QStringLiteral("mp_next") ||
        !details.server.isEmpty() || !details.mode.isEmpty())
        return fail(QStringLiteral("MW3 log: map changed without clearing old server details"));
    for (const auto* reset : {"ExitLevel:", "ShutdownGame:", "InitGame: map", "InitGame: \\password\\hidden",
             "InitGame: \\sv_hostname\\Bad\tName", "InitGame: \\sv_hostname\\Bad\xe2\x80\xae",
             "InitGame: \\sv_hostname\\Test\\mapname", "InitGame: \\mapname\\one\\mapname\\two",
             "InitGame: \\g_gametype\\war|secret"}) {
        mw3log::parse(declared + "\n" + reset, &error, &details);
        if (!error.isEmpty() || !cleared())
            return fail(QStringLiteral("MW3 log: invalid or obsolete server info displayed"));
    }
    mw3log::parse(declared, &error, &details);
    mw3log::parse(declared + "\nQ;A;1", &error, &details);
    if (error.isEmpty() || !cleared() || error.contains(QStringLiteral("hidden")))
        return fail(QStringLiteral("MW3 log: failed parse retained server info or exposed fields"));
    const QByteArray sample = "\xEF\xBB\xBF  0:00 J;1;1;Antigo\r\n"
        "  1:00 InitGame: mp_test\r\n"
        "  1:01 J;A;7;^2Ana\nJ;B;4;Joao\nJ;C;4;Ana\n"
        "1:02 Q;B;4;Joao\nsay;X;0;J;4;3;Mensagem\n"
        "01:02:03 J;D;1;Bia\nJ;D;1;Cris\nJ;E;2;Saiu\nQ;E;2;Saiu";
    const QStringList expected{QStringLiteral("Cris"), QStringLiteral("Ana"), QStringLiteral("Ana")};
    if (mw3log::parse(sample, &error) != expected || !error.isEmpty())
        return fail(QStringLiteral("MW3 log: slot reuse, repeated names or game reset"));
    const QByteArray teams = "J;A;2\n120 InitGame: mp_test\n121 JT;A;4;allies;^2Lua\n"
        "122 J;B;1;Sol\n123 JT;C;1;axis;Antigo\n124 Q;C;1;\n125 JT;A;4;axis;Luz\n126 Q;B;1;";
    if (mw3log::parse(teams, &error) != QStringList{QStringLiteral("Luz")} || !error.isEmpty())
        return fail(QStringLiteral("MW3 log: integer time, round recovery, team switch or unnamed quit"));
    if (mw3log::parse("J;A;4;Lua\nJT;B;4;axis;Sol\nQ;B;4;", &error) !=
            QStringList{QStringLiteral("Lua")} || !error.isEmpty())
        return fail(QStringLiteral("MW3 log: late team or quit event displaced active player"));
    const QByteArray reused = "J;0;3;Antigo\nJ;0;3;Novo\nQ;0;3;Antigo";
    if (mw3log::parse(reused, &error) != QStringList{QStringLiteral("Novo")} || !error.isEmpty() ||
        mw3log::parse(reused + "\nJT;0;3;axis;Antigo\nQ;0;3;", &error) !=
            QStringList{QStringLiteral("Novo")} || !error.isEmpty() ||
        !mw3log::parse(reused + "\nQ;0;3;Novo", &error).isEmpty() || !error.isEmpty())
        return fail(QStringLiteral("MW3 log: reused slot with placeholder ID"));
    for (const auto* marker : {"ShutdownGame:", "ExitLevel: done", "InitGame:"}) {
        if (!mw3log::parse(sample + "\n" + marker, &error).isEmpty() || !error.isEmpty())
            return fail(QStringLiteral("MW3 log: previous round leaked into empty round"));
    }
    const QByteArray twoExits = "J;A;2;Lua\nQ;A;2;Lua\nJ;B;2;Sol\nQ;B;2;Sol\nJT;A;2;axis;Lua";
    if (!mw3log::parse(twoExits, &error).isEmpty() || !error.isEmpty() ||
        mw3log::parse(twoExits + "\nJ;A;4;Lua", &error) != QStringList{QStringLiteral("Lua")} ||
        mw3log::parse("J;A;1;Lua\nJ;A;2;Luz\nJT;A;1;axis;Lua\nQ;A;1;Lua", &error)
            != QStringList{QStringLiteral("Luz")} ||
        mw3log::parse("J;0;1;Lua\nJ;0;2;Lua", &error)
            != QStringList{QStringLiteral("Lua"), QStringLiteral("Lua")} ||
        !mw3log::parse("J;A;1;Lua\nJ;B;1;Sol\nQ;B;1;Sol\nJT;A;1;allies;Lua", &error).isEmpty() ||
        !error.isEmpty())
        return fail(QStringLiteral("MW3 log: multiple departures, displaced ID or player move"));
    const QByteArray late = "J;A;2;Lua\nQ;A;2;Lua\nJT;A;2;axis;Lua";
    for (const auto& empty : QList<QByteArray>{late, "InitGame: map", "ShutdownGame:",
            "Q;A;2;Lua\nJT;A;2;axis;Lua", "J;0;3;Ana\nQ;0;3;Ana\nJT;0;3;axis;Ana"}) {
        if (!mw3log::parse(empty, &error).isEmpty() || !error.isEmpty())
            return fail(QStringLiteral("MW3 log: empty round or stale team update"));
    }
    for (const auto* suffix : {"\nJ;A;2;Lua", "\nInitGame: map\nJT;A;2;axis;Lua", "\nJT;B;2;axis;Lua"}) {
        if (mw3log::parse(late + suffix, &error) != QStringList{QStringLiteral("Lua")} || !error.isEmpty())
            return fail(QStringLiteral("MW3 log: legitimate return after departure"));
    }
    for (const QByteArray& bad : QList<QByteArray>{
             {}, "unrelated text", "J;a;64;Ana", "J;a;0;^1", "J;a;0;Ana\nQ;a;0",
             "J;a;0;-", "JT;a;2;axis;^3-", "JT;a;2;Ana", "JT;a;1;;Ana", "JT;a;1;team;",
             "J;a;1;Ana\n100 InitGame: map\n101 Q;a;1\n102 J;b;2;Sol",
             "J;a;0;Ana;extra", "J;x;2;\xff", QByteArray("J;x;2;A\0B", 9),
             QByteArray(16385, 'x') + "\nJ;a;1;Ana", QByteArray(100000, '\n') + "J;a;1;Ana",
             QByteArray(mw3log::kMaxLogBytes + 1, 'x')}) {
        if (!mw3log::parse(bad, &error).isEmpty() || error.isEmpty())
            return fail(QStringLiteral("MW3 log: invalid sample accepted"));
    }
    if (mw3log::parse("J;x;2;^3Jos\xc3\xa9", &error) !=
            QStringList{QStringLiteral("Jos\u00e9")} || !error.isEmpty())
        return fail(QStringLiteral("MW3 log: UTF-8 name or stale error"));
    return true;
}
