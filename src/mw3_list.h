#pragma once

#include <algorithm>
#include "mw3_log.h"
#include "mw_diagnostics.h"
#include <QFile>
#include <QFileInfo>
#include <QStringList>

namespace mw3list {

// The log and the scoreboard are independent of the network table. A name
// never implies an endpoint, a lobby owner or a game host.
inline QStringList fromScoreboard(const QString& text, QString* error) {
    error->clear();
    QStringList names;
    if (text.size() <= 8192) {
        for (const auto& line : text.split(QLatin1Char('\n'))) {
            const auto name = line.trimmed();
            if (name.isEmpty()) continue;
            if (name.size() > 64 || names.size() >= 64 ||
                !mwdiag::hasNickname(name, false) ||
                std::any_of(name.cbegin(), name.cend(), [](QChar c) {
                    return c.category() == QChar::Other_Control ||
                           c.category() == QChar::Other_Format ||
                           c.category() == QChar::Separator_Line ||
                           c.category() == QChar::Separator_Paragraph;
                })) {
                *error = QStringLiteral("Revise a coluna de nomes. Use até 64 linhas, um nome por linha, sem tabulações ou pontuação do placar.");
                return {};
            }
            names.append(name);
        }
    }
    if (names.isEmpty()) *error = QStringLiteral("Informe de 1 a 64 nomes, um por linha.");
    return names;
}

struct Snapshot {
    QStringList names;
    QString source;
    QDateTime imported;
    QString title() const {
        return QStringLiteral("MW3 | %1 | %2 nomes | leitura às %3 | host desconhecido")
            .arg(source).arg(names.size()).arg(imported.toString(QStringLiteral("HH:mm:ss")));
    }
};

inline QStringList readServerLog(const QString& path, QString* error, bool* ioFailure) {
    *ioFailure = true;
    QFile log(path);
    if (!QFileInfo(path).isFile() || !log.open(QIODevice::ReadOnly)) {
        *error = QStringLiteral("Não foi possível ler o arquivo selecionado. ") + log.errorString();
        return {};
    }
    const auto data = log.read(mw3log::kMaxLogBytes + 1);
    if (log.error() != QFileDevice::NoError) {
        *error = log.errorString();
        return {};
    }
    *ioFailure = false;
    return mw3log::parse(data, error);
}

inline bool selfTest(QString* failure) {
    QString error;
    const auto names = fromScoreboard(QStringLiteral(" Alfa \r\n\nBeta 2\nAlfa\n"), &error);
    if (!error.isEmpty() || names != QStringList{QStringLiteral("Alfa"), QStringLiteral("Beta 2"), QStringLiteral("Alfa")} ||
        !fromScoreboard(QStringLiteral("Nome\t42"), &error).isEmpty() || error.isEmpty() ||
        !fromScoreboard(QStringLiteral("A\n").repeated(65), &error).isEmpty() || error.isEmpty() ||
        !fromScoreboard(QString(), &error).isEmpty() || error.isEmpty()) {
        *failure = QStringLiteral("MW3 scoreboard import regression");
        return false;
    }
    return true;
}

} // namespace mw3list
