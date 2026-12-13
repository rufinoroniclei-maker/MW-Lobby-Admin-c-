#pragma once

#include <QByteArray>
#include <QList>
#include <QMap>
#include <QString>

// OOB protocol helpers shared by passive packet inspection and explicit
// getinfo/getstatus diagnostics. These functions do not send network traffic.
struct Iw4xStatusPlayer {
    int score = 0;
    int ping = 0;
    QString name;
};

bool parseIw4xOobDatagram(const QByteArray& packet,
                          QString* command, QByteArray* data);
QMap<QString, QString> parseIw4xInfoString(const QByteArray& raw);
QList<Iw4xStatusPlayer> parseIw4xStatusPlayers(const QByteArray& raw);
