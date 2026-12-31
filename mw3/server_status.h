#pragma once

#include <QRegularExpression>
#include <QSet>
#include <QStringList>

namespace mw3host {

struct Status {
    bool valid = false;
    QString map;
    QStringList names;
};

// One complete status response from the operator's own server. No transport,
// player identifiers or original lines are retained in the result.
inline Status parseStatus(const QString& text) {
    if (text.isEmpty() || text.size() > 128 * 1024 || text.contains(QChar::Null) ||
        text.contains(QChar::ReplacementCharacter) || !text.isValidUtf16()) return {};
    static const QRegularExpression color(R"(\^[0-9])");
    static const QRegularExpression unsafe(R"([\p{Cf}\p{Zl}\p{Zp}]|[^\P{Cc}\r\n\t])");
    static const QRegularExpression mapLine(R"(^map(?:name)?\s*:\s*([A-Za-z0-9_-]{1,64})$)",
                                            QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression divider(R"(^[-=]{2,}(?:\s+[-=]{2,})*$)");
    static const QRegularExpression steamColumn(R"(\bsteam\s+id\b)");
    static const QRegularExpression lastColumn(R"(\blast\s+msg\b)");
    static const QRegularExpression annotation(R"((:\d{1,5})\s*\(idx:\s*-?\d{1,5}\)\s*)",
                                               QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression number(R"(^\d{1,10}$)");
    static const QRegularExpression score(R"(^-?\d{1,10}$)");
    static const QRegularExpression ping(R"(^(?:\d{1,5}|CNCT|ZMBI|BOT|connecting|-1)$)",
                                         QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression identity(
        R"(^(?:[a-zA-Z0-9_-]{1,64}|STEAM_\d+:\d+:\d+|\[U:\d+:\d+\])$)",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression endpoint(
        R"(^(?:(?:(?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-f:]+\])(?::\d{1,5})?|loopback|localhost|bot\d*|unknown|-)$)",
        QRegularExpression::CaseInsensitiveOption);
    static const QRegularExpression privateField(
        R"((?:\d{1,3}\.){3}\d{1,3}|\b[0-9a-f]{16,}\b|STEAM_\d+:|\[U:\d+:|(?:[0-9a-f]*:){2,}[0-9a-f]+)",
        QRegularExpression::CaseInsensitiveOption);
    QString input = text;
    if (input.front() == QChar::ByteOrderMark) input.remove(0, 1);
    if (unsafe.match(input).hasMatch()) return {};
    input.replace("\r\n", "\n");
    if (input.contains('\r') || input.count('\n') > 256) return {};
    Status result;
    QStringList columns;
    QSet<int> occupied;
    bool separated = false;
    qsizetype nameIndex = -1;
    const auto lines = input.split('\n');
    for (QString line : lines) {
        if (line.size() > 2048) return {};
        line = line.remove(color).simplified();
        if (line.isEmpty()) continue;
        if (columns.isEmpty()) {
            if (line == "print" || line == "status" || line == "]status" || line == "] status")
                continue;
            const auto map = mapLine.match(line);
            if (map.hasMatch()) {
                if (!result.map.isEmpty() || privateField.match(map.captured(1)).hasMatch()) return {};
                result.map = map.captured(1);
                continue;
            }
            columns = line.toLower().replace(steamColumn, "steamid").replace(lastColumn, "lastmsg").split(' ');
            if (columns.size() < 4 || columns.size() > 12) return {};
            QSet<QString> seen;
            for (auto& key : columns) {
                if (key == "slot" || key == "client" || key == "#") key = "num";
                if (key == "ip" || key == "addr") key = "address";
                if (key == "steam" || key == "steamid64") key = "steamid";
                if (key == "nickname") key = "name";
                if (key != "num" && key != "score" && key != "ping" && key != "guid" &&
                    key != "steamid" && key != "xuid" && key != "name" && key != "lastmsg" &&
                    key != "address" && key != "qport" && key != "rate") return {};
                if (seen.contains(key)) return {};
                seen.insert(key);
            }
            nameIndex = columns.indexOf("name");
            if (columns.first() != "num" || nameIndex < 1 || !seen.contains("score") ||
                !seen.contains("ping")) return {};
            continue;
        }
        if (divider.match(line).hasMatch()) {
            if (separated || !occupied.isEmpty()) return {};
            separated = true;
            continue;
        }
        // Some IW5 dumps print "(idx: n)" directly before qport.
        if (columns.contains("address")) line.replace(annotation, "\\1 ");
        const auto fields = line.split(' ', Qt::SkipEmptyParts);
        if (fields.size() < columns.size()) return {};
        const auto extra = fields.size() - columns.size();
        for (qsizetype i = 0; i < columns.size(); ++i) {
            if (i == nameIndex) continue;
            const auto& key = columns.at(i);
            const auto& value = fields.at(i + (i > nameIndex ? extra : 0));
            const auto& pattern = key == "score" ? score : key == "ping" ? ping :
                key == "address" ? endpoint :
                (key == "guid" || key == "xuid" || key == "steamid") ? identity : number;
            if (!pattern.match(value).hasMatch()) return {};
            if (key == "qport" && value.toULongLong() > 65535) return {};
        }
        bool ok = false;
        const int slot = fields.first().toInt(&ok);
        if (!ok || slot < 0 || slot >= 64 || occupied.contains(slot)) return {};
        occupied.insert(slot);
        auto nick = fields.mid(nameIndex, extra + 1).join(' ');
        if (nick.startsWith('"') || nick.endsWith('"')) {
            if (nick.size() < 2 || !nick.startsWith('"') || !nick.endsWith('"')) return {};
            nick = nick.mid(1, nick.size() - 2).trimmed();
        }
        if (nick.isEmpty() || nick.size() > 64 || nick == "[unknown]" || nick == "[unassigned]" ||
            privateField.match(nick).hasMatch()) return {};
        result.names.append(nick);
    }
    // A header by itself might be a read interrupted before the first row.
    if (columns.isEmpty() || (!separated && occupied.isEmpty())) return {};
    result.valid = true;
    return result;
}

inline bool testStatus(QString* error) {
    if (error) *error = QStringLiteral("MW3 dedicated status parsing");
    const QString header = "]status\r\nmap: mp_alpha\r\nnum score ping guid name lastmsg address qport rate\r\n";
    const QString table = header + "--- ----- ---- -------------------------------- --------------- ------- --------------------- ----- -----\r\n";
    const QString row = "3 800 40 ABCD ^2Lua Azul^7 100 192.0.2.5:3074 (idx: 1)27127 25000\r\n";
    const auto full = parseStatus(table + row + "1 -10 CNCT 0 Lua Azul 0 loopback 0 10000\n");
    if (!full.valid || full.map != "mp_alpha" || full.names != QStringList{"Lua Azul", "Lua Azul"}) return false;
    const auto empty = parseStatus(table);
    if (!empty.valid || !empty.names.isEmpty()) return false;
    const auto steam = parseStatus("print\nmap: mp_dome\nNum Score Ping Steam ID Name Last Msg IP QPort Rate\n"
                                   "0 0 BOT [U:1:91] \"^1Sol da Lua\" 0 bot0 0 25000\n");
    if (!steam.valid || steam.map != "mp_dome" || steam.names != QStringList{"Sol da Lua"}) return false;
    for (const auto& bad : QStringList{header, row, table + row + row, table + row + "1 2 3 abc",
             table + "1 2 33 ABC ^1 0 bot 0 1", table + "0 2 30 ABC 192.0.2.3 0 bot 0 1",
             table + "0 2 30 ABC Test 0 bot 0", table + "0 2 30 ABC Test 0 bot 65536 1",
             table + row + table, table + row + QChar(QChar::Null)}) {
        const auto rejected = parseStatus(bad);
        if (rejected.valid || !rejected.map.isEmpty() || !rejected.names.isEmpty()) return false;
    }
    if (error) error->clear();
    return true;
}

} // namespace mw3host
