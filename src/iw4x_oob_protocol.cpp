#include "iw4x_oob_protocol.h"

#include <QRegularExpression>
#include <QStringList>

bool parseIw4xOobDatagram(const QByteArray& packet,
                          QString* command, QByteArray* data) {
    static const QByteArray marker = QByteArray::fromHex("ffffffff");
    if (!command || !data || packet.size() < 5 || !packet.startsWith(marker))
        return false;
    const qsizetype lineEnd = packet.indexOf('\n', 4);
    if (lineEnd < 0)
        return false;
    *command = QString::fromLatin1(packet.mid(4, lineEnd - 4)).trimmed().toLower();
    *data = packet.mid(lineEnd + 1);
    return !command->isEmpty();
}

QMap<QString, QString> parseIw4xInfoString(const QByteArray& raw) {
    QByteArray firstLine = raw;
    const qsizetype lineEnd = firstLine.indexOf('\n');
    if (lineEnd >= 0)
        firstLine.truncate(lineEnd);
    QString text = QString::fromUtf8(firstLine);
    if (text.startsWith(QLatin1Char('\\')))
        text.remove(0, 1);
    const QStringList parts = text.split(QLatin1Char('\\'), Qt::KeepEmptyParts);
    QMap<QString, QString> result;
    for (qsizetype i = 0; i + 1 < parts.size(); i += 2) {
        const QString key = parts.at(i).trimmed();
        if (!key.isEmpty())
            result.insert(key, parts.at(i + 1));
    }
    return result;
}

QList<Iw4xStatusPlayer> parseIw4xStatusPlayers(const QByteArray& raw) {
    const qsizetype firstLineEnd = raw.indexOf('\n');
    if (firstLineEnd < 0)
        return {};
    const QString roster = QString::fromUtf8(raw.mid(firstLineEnd + 1));
    const QRegularExpression rowPattern(
        QStringLiteral("^\\s*(-?\\d+)\\s+(-?\\d+)\\s+\"(.*)\"\\s*$"));
    QList<Iw4xStatusPlayer> players;
    const QStringList lines = roster.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    for (const QString& line : lines) {
        const auto match = rowPattern.match(line);
        if (!match.hasMatch())
            continue;
        bool scoreOk = false, pingOk = false;
        const int score = match.captured(1).toInt(&scoreOk);
        const int ping = match.captured(2).toInt(&pingOk);
        const QString name = match.captured(3).trimmed();
        if (!scoreOk || !pingOk || name.isEmpty())
            continue;
        players.append({score, ping, name});
        if (players.size() >= 64)
            break;
    }
    return players;
}
