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
    Reader reader;
    QString path;
    qint64 next = 0;
    QDateTime created;
    bool discard = false;
public:
    void begin(const QString& file) {
        *this = {};
        if (file.isEmpty()) return;
        path = file;
        const QFileInfo info(path);
        if (!info.isFile() || info.isSymLink() || info.isJunction()) return;
        next = info.size();
        created = info.birthTime();
        if (next > 0) {
            QFile input(path);
            discard = !input.open(QIODevice::ReadOnly) || !input.seek(next-1) || input.read(1) != "\n";
        }
    }
    View read(qint64 now) {
        if (path.isEmpty()) return {};
        const QFileInfo info(path);
        if (!info.isFile() || info.isSymLink() || info.isJunction()) {
            reader = {};
            next = 0;
            created = {};
            discard = false;
            return {};
        }
        const auto size = info.size();
        if (size < next || (created.isValid() && created != info.birthTime()) || size-next > 2*1024*1024) {
            const auto resetPath = path;
            begin(resetPath);
            return {};
        }
        created = info.birthTime();
        reader.expire(now);
        if (size == next) return reader.view(now);
        QFile file(path);
        if (!file.open(QIODevice::ReadOnly) || !file.seek(next)) {
            reader = {};
            next = size;
            discard = true;
            return {};
        }
        int lines = 0;
        while (next < size) {
            if (++lines > 20000) {
                reader = {};
                next = size;
                discard = true;
                return {};
            }
            const auto bytes = file.readLine((std::min)(qint64(2049),size-next+1));
            if (bytes.isEmpty()) { reader = {}; return {}; }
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
    if (!write(fixture+"\n")) return false;
    Tail cursor;
    cursor.begin(f.fileName());
    if (!cursor.read(0).roster.names.isEmpty() ||
        !write("0007 other.exe:05 > IClientFriends::GetPersonaName( ) = \"Outro\",\n"+fixture) ||
        !cursor.read(1).roster.names.isEmpty() || !write("\r\n") ||
        cursor.read(2).roster.names != QStringList{"Lua"} ||
        cursor.read(3).roster.names != QStringList{"Lua"} ||
        !f.resize(0) || !cursor.read(4).roster.names.isEmpty()) return false;
    if (!write(fixture+"\n") || cursor.read(5).roster.names != QStringList{"Lua"} ||
        !cursor.read(30006).roster.names.isEmpty()) return false;
    error->clear();
    return true;
}
}
