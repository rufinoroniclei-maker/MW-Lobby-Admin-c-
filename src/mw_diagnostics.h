#pragma once

#include <QByteArray>
#include <QDateTime>
#include <QDir>
#include <QSaveFile>
#include <QString>
#include <QUuid>
#include <utility>

namespace mwdiag {

inline QString saveReport(const QString& directory, const QString& prefix,
                          const QString& text, QString* error) {
    if (error) error->clear();
    const auto fail = [error](const QString& message) {
        if (error) *error = message;
        return QString();
    };
    if (directory.trimmed().isEmpty() || prefix.isEmpty())
        return fail(QStringLiteral("Diretorio ou prefixo do relatorio vazio."));
    for (const QChar c : prefix) {
        if (!c.isLetterOrNumber() && c != QLatin1Char('-') && c != QLatin1Char('_'))
            return fail(QStringLiteral("Prefixo de relatorio invalido."));
    }

    const QDir dir(directory);
    if (!QDir().mkpath(dir.absolutePath()))
        return fail(QStringLiteral("Nao foi possivel criar a pasta %1.").arg(dir.absolutePath()));

    // Distinct paths even for concurrent reports generated in the same millisecond.
    const QString path = dir.absoluteFilePath(QStringLiteral("%1-%2-%3.txt").arg(
        prefix, QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss-zzz")),
        QUuid::createUuid().toString(QUuid::WithoutBraces)));
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly))
        return fail(file.errorString());
    const QByteArray bytes = text.toUtf8();
    if (file.write(bytes) != bytes.size()) {
        const QString reason = file.errorString();
        file.cancelWriting();
        return fail(reason);
    }
    if (!file.commit())
        return fail(file.errorString());
    return path;
}

inline QString csvCell(QString value) {
    // CSV quoting alone does not prevent spreadsheet formula evaluation.
    bool protect = false;
    for (const QChar c : std::as_const(value)) {
        if (c == QLatin1Char('\t') || c == QLatin1Char('\r') || c == QLatin1Char('\n')) {
            protect = true;
            break;
        }
        if (c.isSpace() || c.category() == QChar::Other_Format || c.category() == QChar::Other_Control)
            continue;
        protect = QStringLiteral("=+-@\uFF1D\uFF0B\uFF0D\uFF20").contains(c);
        break;
    }
    if (protect) value.prepend(QLatin1Char('\''));
    value.replace(QLatin1Char('"'), QStringLiteral("\"\""));
    return QLatin1Char('"') + value + QLatin1Char('"');
}

inline bool hasNickname(const QString& name, bool pending) {
    if (pending) return false;
    const QString trimmed = name.trimmed();
    return !trimmed.isEmpty() && trimmed != QStringLiteral("-") &&
           trimmed != QStringLiteral("\u2013") && trimmed != QStringLiteral("\u2014");
}

} // namespace mwdiag
