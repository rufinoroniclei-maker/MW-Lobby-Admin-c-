#pragma once

#include "mw3_list.h"
#include "mw3_sources.h"
#include <QCryptographicHash>
#include <QTemporaryDir>

// Public display data only. No network or game memory dependency.
namespace mw3local {

struct Selection {
    QString path;
    bool state = false;
    bool conflict = false;
};

// Only conventional local output files, and only when recently updated in
// the observed session. Multiple current server logs cannot be disambiguated.
inline Selection discover(const QString& gameRoot, const QString& state,
                          const QDateTime& start, const QDateTime& now) {
    const auto fresh = [&](const QFileInfo& f) {
        return f.isFile() && !f.isSymLink() && !f.isJunction() &&
            mw3source::checkDate(f.lastModified().toUTC(), start, now) == mw3source::State::Ready;
    };
    if (!state.isEmpty() && fresh(QFileInfo(state))) return {state, true};
    Selection result;
    if (!gameRoot.isEmpty()) {
        for (const auto& folder : {QStringLiteral("main"), QStringLiteral("scripts")}) {
            const QFileInfo base(QDir(gameRoot).filePath(folder));
            if (!base.isDir() || base.isSymLink() || base.isJunction()) continue;
            for (const auto& name : {QStringLiteral("games_mp.log"), QStringLiteral("game_mp.log")}) {
                const QFileInfo f(QDir(base.absoluteFilePath()).filePath(name));
                if (!fresh(f)) continue;
                if (!result.path.isEmpty()) return {{}, false, true};
                result.path = f.absoluteFilePath();
            }
        }
    }
    if (!result.path.isEmpty()) return result;
    return {state, true};
}

inline QString context(const mw3log::Details& d) {
    QStringList labels;
    if (!d.server.isEmpty()) labels << QStringLiteral("Servidor: ") + d.server;
    if (!d.map.isEmpty()) labels << QStringLiteral("Mapa: ") + d.map;
    if (!d.mode.isEmpty()) labels << QStringLiteral("Modo: ") + d.mode;
    return labels.join(QStringLiteral("   /   "));
}

// Avoid loading historical rounds into the current session. Stop at the
// current map boundary, even if the game keeps years of log history.
inline QByteArray currentRound(const QString& path, QString* error) {
    error->clear();
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        *error = file.errorString();
        return {};
    }
    const qint64 size = file.size();
    const auto offset = (std::max)(qint64(0), size - qint64(mw3log::kMaxLogBytes));
    if (!file.seek(offset)) {
        *error = file.errorString();
        return {};
    }
    auto data = file.read(size - offset);
    if (file.error() != QFileDevice::NoError || data.size() != size - offset) {
        *error = QStringLiteral("Arquivo em atualização. Aguardando leitura completa.");
        return {};
    }
    if (offset > 0) data.remove(0, data.indexOf('\n') < 0 ? data.size() : data.indexOf('\n') + 1);
    // Partial final writes must never be displayed as new players.
    data.truncate(data.lastIndexOf('\n') + 1);
    if (data.startsWith("\xef\xbb\xbf")) data.remove(0,3);
    static const QRegularExpression boundary(QStringLiteral(
        R"(^[ \t]*(?:[0-9]{1,19}(?::[0-5][0-9]){0,2}(?:\.[0-9]{1,6})?[ \t]+)?(?:InitGame|ExitLevel|ShutdownGame)(?:$|[:; \t]))"));
    qsizetype end = data.size(), scans = 0;
    while (end > 0 && ++scans <= 100000) {
        const qsizetype begin = end < 2 ? 0 : data.lastIndexOf('\n', end-2) + 1;
        const auto prefix = QString::fromLatin1(data.constData()+begin, (std::min)(qsizetype(128),end-begin));
        if (boundary.match(prefix.trimmed()).hasMatch()) return data.mid(begin);
        end = begin;
    }
    *error = QStringLiteral("Aguardando início de partida no log local.");
    return {};
}

struct Reader {
    mw3list::Snapshot roster;
    mw3log::Details details;
    mw3source::State status = mw3source::State::Idle;
    QDateTime modified;
    QString reason;
    QByteArray digest;
    QString loadedPath;

    void clear(mw3source::State value, const QString& message = {}) {
        roster = {};
        details = {};
        status = value;
        reason = message;
        digest.clear();
        loadedPath.clear();
    }

    void read(const Selection& source, bool live, const QDateTime& start, const QDateTime& now) {
        modified = QDateTime();
        if (source.conflict) {
            clear(mw3source::State::Invalid, QStringLiteral("Mais de um log ativo. Selecione um arquivo para revisão."));
            return;
        }
        const QFileInfo info(source.path);
        if (source.path.isEmpty() || !info.exists()) { clear(mw3source::State::Missing); return; }
        if (!info.isFile() || info.isSymLink() || info.isJunction()) { clear(mw3source::State::Invalid); return; }
        modified = info.lastModified().toUTC();
        if (live) {
            const auto timeStatus = mw3source::checkDate(modified, start, now);
            if (timeStatus != mw3source::State::Ready) { clear(timeStatus); return; }
        }

        QString error;
        const auto data = source.state ? mw3list::readFile(source.path, true, &error)
                                       : currentRound(source.path, &error);
        if (!error.isEmpty()) { clear(mw3source::State::Invalid, error); return; }
        const auto hash = QCryptographicHash::hash(data, QCryptographicHash::Sha256);
        if (loadedPath == source.path && hash == digest) return;
        mw3list::Snapshot next;
        mw3log::Details metadata;
        if (source.state) {
            next = mw3list::parseState(data, &error);
        } else {
            next.names = mw3log::parse(data, &error, &metadata);
            next.source = QStringLiteral("log de servidor local");
            next.imported = now.toLocalTime();
        }
        if (!error.isEmpty()) { clear(mw3source::State::Invalid, error); return; }
        loadedPath = source.path;
        digest = hash;
        roster = next;
        details = metadata;
        status = roster.names.isEmpty() ? mw3source::State::Empty : mw3source::State::Ready;
        reason.clear();
    }
};

inline bool selfTest(QString* failure) {
    const auto fail = [failure](const QString& what) {
        *failure = QStringLiteral("MW3 source: ") + what;
        return false;
    };
    QTemporaryDir dir;
    if (!dir.isValid() || !QDir(dir.path()).mkdir(QStringLiteral("main"))) return fail(QStringLiteral("temp"));
    const QString file = dir.filePath(QStringLiteral("main/games_mp.log"));
    const QString second = dir.filePath(QStringLiteral("main/game_mp.log"));
    const QString state = dir.filePath(QStringLiteral("state.json"));
    const auto write = [](const QString& path, const QByteArray& bytes) {
        QSaveFile out(path);
        return out.open(QIODevice::WriteOnly) && out.write(bytes) == bytes.size() && out.commit();
    };
    Reader source;
    const auto start = QDateTime::currentDateTimeUtc().addSecs(-2);
    const auto update = [&] {
        const auto now = QDateTime::currentDateTimeUtc();
        source.read(discover(dir.path(),state,start,now),true,start,now);
    };
    update();
    if (source.status != mw3source::State::Missing) return fail(QStringLiteral("absent source"));
    const QByteArray sample = "0:01 InitGame: \\sv_hostname\\Casa\\mapname\\mp_alpha\\g_gametype\\war\r\n"
        "0:02 J;A;2;Lua\r\n0:03 J;B;3;Sol\r\n";
    if (!write(file,QByteArray(4*1024*1024,'a') + "\nJ;old;4;Velho\n" + sample + "J;C;4;Incomp"))
        return fail(QStringLiteral("long log"));
    update();
    if (source.roster.names != QStringList{QStringLiteral("Lua"),QStringLiteral("Sol")} ||
        source.details.server != QStringLiteral("Casa") || source.roster.hostIndex >= 0)
        return fail(QStringLiteral("round, metadata or partial line"));
    if (!write(second,sample)) return fail(QStringLiteral("concurrent"));
    update();
    if (!source.roster.names.isEmpty() || source.reason.isEmpty()) return fail(QStringLiteral("ambiguous sources"));
    if (!QFile::remove(second) || !write(file,sample+"Q;A;2;Lua\n")) return fail(QStringLiteral("update"));
    update();
    if (source.roster.names != QStringList{QStringLiteral("Sol")}) return fail(QStringLiteral("departure"));
    if (!write(state,R"({"success":true,"players":[{"name":"Luz","host":true}]})")) return fail(QStringLiteral("snapshot"));
    update();
    if (source.roster.hostIndex != 0 || source.roster.names != QStringList{QStringLiteral("Luz")} ||
        !source.details.server.isEmpty()) return fail(QStringLiteral("source change"));
    if (!write(state,"{")) return fail(QStringLiteral("bad snapshot"));
    update();
    if (source.roster.imported.isValid()) return fail(QStringLiteral("stale host"));
    if (!QFile::remove(state) || !write(file,sample+"ShutdownGame:\n")) return fail(QStringLiteral("shutdown"));
    update();
    if (source.status != mw3source::State::Empty || !source.details.server.isEmpty()) return fail(QStringLiteral("shutdown reset"));
    const auto later = QDateTime::currentDateTimeUtc().addSecs(60);
    source.read({file,false},true,start,later);
    if (source.status != mw3source::State::Expired) return fail(QStringLiteral("expiry"));
    return true;
}
}
