#pragma once
#include "steam_view.h"
#include <QDir>
#include <QTemporaryDir>
#include <QSettings>
#include <QElapsedTimer>

namespace steamview {
inline QString knownLog() {
    QSettings prefs("HKEY_CURRENT_USER\\Software\\Valve\\Steam", QSettings::NativeFormat);
    const auto root = QDir::fromNativeSeparators(prefs.value("SteamPath").toString());
    if (root.size() < 3 || root[1] != ':' || !root[0].isLetter() || root[2] != '/') return {};
    const auto logs = QFileInfo(QDir(root).filePath("logs"));
    if (!logs.isDir() || logs.isSymLink() || logs.isJunction()) return {};
    return QDir(logs.absoluteFilePath()).filePath("ipc_SteamClient.log");
}

// Only observe new, complete records after detecting the game. Never enable
// logging, load a previous session, follow network paths or save the log.
class Tail {
    enum class State { Inactive, Missing, Waiting, Unreadable };
    State state = State::Inactive;
    Reader reader;
    QString path;
    qint64 next = 0;
    QDateTime created;
    bool discard = false;
public:
    // Fixed labels only. The report never receives file paths, raw lines or IDs.
    QString summary(const View& view) const {
        if (!view.roster.names.isEmpty()) return QStringLiteral("lista completa de membros do lobby");
        if (view.incomplete) return QStringLiteral("lista incompleta de membros do lobby");
        switch (state) {
        case State::Missing: return QStringLiteral("arquivo de diagnóstico indisponível");
        case State::Waiting: return QStringLiteral("sem dados novos de membros do lobby");
        case State::Unreadable: return QStringLiteral("leitura interrompida");
        default: return QStringLiteral("monitor inativo");
        }
    }
    QString progress(const View& view) const {
        auto message = summary(view);
        if (view.incomplete && view.expected > 0)
            message += QStringLiteral(" | posições %1/%2 | nicks %3/%2")
                .arg(view.indexed).arg(view.expected).arg(view.named);
        else if (view.incomplete)
            message += QStringLiteral(" | aguardando nova enumeração");
        return message;
    }
    void begin(const QString& file) {
        *this = {};
        state = State::Missing;
        if (file.isEmpty()) return;
        path = file;
        const QFileInfo info(path);
        if (!info.isFile() || info.isSymLink() || info.isJunction()) return;
        next = info.size();
        state = State::Waiting;
        created = info.birthTime();
        if (next > 0) {
            QFile input(path);
            if (!input.open(QIODevice::ReadOnly) || !input.seek(next-1)) {
                discard = true;
                state = State::Unreadable;
            } else discard = input.read(1) != "\n";
        }
    }
    View read(qint64 now) {
        if (path.isEmpty()) return {};
        const QFileInfo info(path);
        if (!info.isFile() || info.isSymLink() || info.isJunction()) {
            state = State::Missing;
            reader = {};
            next = 0;
            created = {};
            discard = false;
            return {};
        }
        const auto size = info.size();
        // A restored log may contain an entire previous session. Start at EOF.
        if (state == State::Missing || size < next || (created.isValid() && created != info.birthTime()) ||
            size-next > 2*1024*1024) {
            const auto resetPath = path;
            begin(resetPath);
            return {};
        }
        created = info.birthTime();
        reader.expire(now);
        if (size == next) return reader.view(now);
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly) || !file.seek(next)) {
            state = State::Unreadable;
            reader = {};
            next = size;
            discard = true;
            return {};
        }
        state = State::Waiting;
        int lines = 0;
        while (next < size) {
            if (++lines > 20000) {
                state = State::Unreadable;
                reader = {};
                next = size;
                discard = true;
                return {};
            }
            const auto bytes = file.readLine((std::min)(qint64(2049),size-next+1));
            if (bytes.isEmpty()) { state = State::Unreadable; reader = {}; return {}; }
            if (!bytes.endsWith('\n')) {
                if (bytes.size() < 2048 && !discard) break;
                discard = true;
            } else {
                if (!discard) reader.push(bytes, now);
                discard = false;
            }
            next += bytes.size();
        }
        return reader.view(now);
    }
};
}

namespace steamview {
inline bool testTail(QString* error) {
    *error = "Steam log cursor, partial line, application change or stale roster";
    QTemporaryDir dir;
    if (!dir.isValid()) return false;
    QFile f(dir.filePath("stream.log"));
    const auto write = [&](const QByteArray& bytes) {
        if (!f.open(QIODevice::Append)) return false;
        const auto ok = f.write(bytes) == bytes.size();
        f.close();
        return ok;
    };
    const QByteArray fixture =
        "0001 iw5mp.exe:04 > IClientMatchmaking::GetNumLobbyMembers( [L:1:1], ) = 1,\r\n"
        "0002 iw5mp.exe:04 > IClientMatchmaking::GetLobbyMemberByIndex( [L:1:1], 0, ) = [U:1:9],\r\n"
        "0003 iw5mp.exe:04 > IClientFriends::GetFriendPersonaName( [U:1:9], ) = \"Lua\",";
    Tail cursor;
    if (cursor.summary(cursor.read(0)) != "monitor inativo") return false;
    cursor.begin(f.fileName());
    if (cursor.summary(cursor.read(0)) != "arquivo de diagnóstico indisponível") return false;
    if (!write(fixture+"\n")) return false;
    cursor.begin(f.fileName());
    if (!cursor.read(0).roster.names.isEmpty() ||
        cursor.summary(cursor.read(0)) != "sem dados novos de membros do lobby" ||
        !write("0007 other.exe:05 > IClientFriends::GetPersonaName( ) = \"Outro\",\n"+fixture) ||
        !cursor.read(1).roster.names.isEmpty() ||
        cursor.summary(cursor.read(1)) != "lista incompleta de membros do lobby" || !write("\r\n") ||
        cursor.read(2).roster.names != QStringList{"Lua"} ||
        cursor.read(3).roster.names != QStringList{"Lua"} ||
        cursor.summary(cursor.read(3)) != "lista completa de membros do lobby" ||
        !f.resize(0) || !cursor.read(4).roster.names.isEmpty()) return false;
    if (!write(fixture+"\n") || cursor.read(5).roster.names != QStringList{"Lua"} ||
        !cursor.read(30006).roster.names.isEmpty() ||
        cursor.summary(cursor.read(30006)) != "sem dados novos de membros do lobby" ||
        !f.remove() || cursor.summary(cursor.read(30007)) != "arquivo de diagnóstico indisponível") return false;
    *error = "Steam log restoration replayed stale records or blocked fresh records";
    if (!write(fixture+"\n") || !cursor.read(30008).roster.names.isEmpty() ||
        !cursor.read(30009).roster.names.isEmpty() ||
        !write(QByteArray(fixture).replace("Lua", "Sol")+"\n") ||
        cursor.read(30010).roster.names != QStringList{"Sol"}) return false;
    error->clear();
    return true;
}
}
