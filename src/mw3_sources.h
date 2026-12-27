#pragma once
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QFileInfo>
#include <QString>

namespace mw3source {

enum class State { Idle, Missing, PriorSession, FutureDate, Expired, Invalid, Empty, Ready };

inline QString describe(State status) {
    switch (status) {
    case State::Missing: return QStringLiteral("fonte local ausente");
    case State::PriorSession: return QStringLiteral("arquivo anterior à sessão");
    case State::FutureDate: return QStringLiteral("data do arquivo no futuro");
    case State::Expired: return QStringLiteral("arquivo sem atualização há mais de 30 s");
    case State::Invalid: return QStringLiteral("fonte inválida ou ilegível");
    case State::Empty: return QStringLiteral("lista válida, sem jogadores");
    case State::Ready: return QStringLiteral("lista local disponível");
    default: return QStringLiteral("leitura de lista inativa");
    }
}

inline State checkDate(const QDateTime& modified, const QDateTime& start, const QDateTime& now) {
    if (!modified.isValid() || !start.isValid()) return State::Invalid;
    if (modified < start) return State::PriorSession;
    const qint64 elapsed = modified.msecsTo(now);
    if (elapsed < -1000) return State::FutureDate;
    if (elapsed > 30000) return State::Expired;
    return State::Ready;
}

// Only retry a startup failure. A successful capture, manual stop or a
// completed diagnostic must never trigger an unrequested restart.
struct Retry {
    int failures = 0;
    qint64 next = 0;
    bool due(qint64 now) const { return failures > 0 && failures <= 3 && now >= next; }
    void failed(qint64 now) {
        ++failures;
        next = now + (failures == 1 ? 3000 : failures == 2 ? 6000 : 12000);
    }
};

// Directory metadata only. Never open or store replay content or filenames.
enum class Demo { Unknown, NoDirectory, NoRecent, Recent, Limit };
inline Demo inspectDemoDirectory(const QString& executable, const QDateTime& start, const QDateTime& now) {
    if (executable.isEmpty() || !start.isValid() || !QFileInfo(executable).isFile())
        return Demo::Unknown;
    const QDir root = QFileInfo(executable).absoluteDir();
    const QFileInfo main(root.filePath(QStringLiteral("main")));
    const QFileInfo dir(root.filePath(QStringLiteral("main/demo")));
    if (main.isSymLink() || dir.isSymLink()) return Demo::Unknown;
    if (!dir.isDir()) return Demo::NoDirectory;
    if (!dir.isReadable()) return Demo::Unknown;
    QDirIterator it(dir.absoluteFilePath(), QDir::Files | QDir::NoSymLinks);
    for (int count = 0; it.hasNext(); ++count) {
        if (count >= 512) return Demo::Limit;
        it.next();
        const auto f = it.fileInfo();
        if (f.suffix().compare(QStringLiteral("demo"), Qt::CaseInsensitive) || f.size() <= 0) continue;
        const auto when = f.lastModified().toUTC();
        if (when.isValid() && when >= start && when <= now.addSecs(1)) return Demo::Recent;
    }
    return Demo::NoRecent;
}

inline QString describe(Demo value) {
    switch (value) {
    case Demo::Recent: return QStringLiteral("arquivo .demo atualizado durante a sessão monitorada");
    case Demo::NoRecent: return QStringLiteral("nenhum arquivo .demo atualizado na sessão monitorada");
    case Demo::NoDirectory: return QStringLiteral("diretório main/demo ausente");
    case Demo::Limit: return QStringLiteral("verificação parcial, limite de 512 arquivos");
    default: return QStringLiteral("verificação indisponível");
    }
}
}
