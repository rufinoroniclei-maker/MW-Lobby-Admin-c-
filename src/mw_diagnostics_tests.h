#pragma once

#include "mw_diagnostics.h"
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>

inline bool runDiagnosticIoSelfTests(QString* failure) {
    const auto fail = [failure](const QString& message) {
        if (failure) *failure = QStringLiteral("Diagnostic I/O: ") + message;
        return false;
    };

    QTemporaryDir root(QDir::temp().filePath(QStringLiteral("mwdiag-XXXXXX")));
    if (!root.isValid()) return fail(root.errorString());
    const QString folder = root.filePath(QStringLiteral("sub/diagnostics"));
    const QString prefix = QStringLiteral("mw3-network");
    const QString sample = QStringLiteral("Relat\u00f3rio\nJogador \u03a9\n");
    QString error = QStringLiteral("old error");
    const QString first = mwdiag::saveReport(folder, prefix, sample, &error);
    if (first.isEmpty() || !error.isEmpty()) return fail(QStringLiteral("first save: ") + error);
    const QFileInfo info(first);
    if (!info.isAbsolute() || info.absolutePath() != QDir(folder).absolutePath() ||
        !info.fileName().startsWith(prefix + QLatin1Char('-')) || info.suffix() != QStringLiteral("txt"))
        return fail(QStringLiteral("incorrect report path"));

    const QString second = mwdiag::saveReport(folder, prefix, QStringLiteral("new"), &error);
    if (second.isEmpty() || second == first || !error.isEmpty())
        return fail(QStringLiteral("distinct report paths: ") + error);
    QFile original(first), recent(second);
    if (!original.open(QIODevice::ReadOnly) || original.readAll() != sample.toUtf8() ||
        !recent.open(QIODevice::ReadOnly) || recent.readAll() != QByteArrayLiteral("new"))
        return fail(QStringLiteral("UTF-8 content or previous report changed"));
    original.close();
    recent.close();

    // A regular file blocks directory creation even under elevated privileges.
    if (!mwdiag::saveReport(first, prefix, sample, &error).isEmpty() || error.isEmpty())
        return fail(QStringLiteral("file used as a directory reported success"));
    if (!original.open(QIODevice::ReadOnly) || original.readAll() != sample.toUtf8())
        return fail(QStringLiteral("failed save damaged existing report"));
    if (!mwdiag::saveReport(folder, QStringLiteral("../outside"), sample, &error).isEmpty() ||
        error.isEmpty())
        return fail(QStringLiteral("unsafe prefix accepted"));

    if (mwdiag::csvCell(QStringLiteral("A,\"B\"\nC")) != QStringLiteral("\"A,\"\"B\"\"\nC\"") ||
        mwdiag::csvCell(QString()) != QStringLiteral("\"\"") ||
        mwdiag::csvCell(QStringLiteral("9+1")) != QStringLiteral("\"9+1\""))
        return fail(QStringLiteral("CSV escaping"));
    for (const QChar c : QStringLiteral("=+-@\t\r\n\uFF1D")) {
        const QString value = QStringLiteral("  ") + c + QStringLiteral("1");
        if (mwdiag::csvCell(value) != QStringLiteral("\"'") + value + QLatin1Char('"'))
            return fail(QStringLiteral("unsafe CSV formula"));
    }
    if (mwdiag::csvCell(QStringLiteral("\uFEFF=1")) != QStringLiteral("\"'\uFEFF=1\""))
        return fail(QStringLiteral("hidden CSV formula"));
    if (mwdiag::hasNickname(QStringLiteral(" \t"), false) ||
        mwdiag::hasNickname(QStringLiteral(" - "), false) ||
        mwdiag::hasNickname(QStringLiteral("\u2014"), false) ||
        mwdiag::hasNickname(QStringLiteral("Pending"), true) ||
        !mwdiag::hasNickname(QStringLiteral(" Player-1 "), false))
        return fail(QStringLiteral("nickname classification"));
    return true;
}
