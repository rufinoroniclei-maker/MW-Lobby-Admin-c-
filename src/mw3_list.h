#pragma once

#include "mw3_log.h"
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QStringList>
#include <algorithm>

namespace mw3list {

struct Snapshot {
    QStringList names;
    QString source;
    QDateTime imported;
    int hostIndex = -1;
    bool ambiguous = false;

    QString hostDescription() const {
        if (ambiguous) return QStringLiteral("host ambíguo");
        if (hostIndex < 0 || hostIndex >= names.size()) return QStringLiteral("host desconhecido");
        return QStringLiteral("host informado pela fonte: ") + names[hostIndex];
    }
    QString title(bool includeName = true) const {
        return QStringLiteral("MW3 | %1 | %2 nomes | leitura às %3 | %4")
            .arg(source).arg(names.size()).arg(imported.toString(QStringLiteral("HH:mm:ss")), includeName || hostIndex < 0 ? hostDescription() : QStringLiteral("host informado pela fonte"));
    }
    QString entry(int i) const {
        // Keep the role outside the quoted nickname, even if it contains "[HOST]".
        QString nick = names.at(i);
        nick.replace(QLatin1Char('"'), QStringLiteral("\"\""));
        return (i == hostIndex ? QStringLiteral("[HOST] ") : QStringLiteral("[—] ")) +
            QLatin1Char('"') + nick + QLatin1Char('"');
    }
};

// Read only the fields used by the historical MW3sa player view. The root
// 'host' describes local status, never a specific row. No address matching.
inline Snapshot parseState(const QByteArray& data, QString* error) {
    error->clear();
    const auto reject = [error]() {
        *error = QStringLiteral("Estado MW3 inválido ou incompleto. Aguardando nova lista.");
        return Snapshot{};
    };
    if (data.isEmpty() || data.size() > 256*1024 || !data.isValidUtf8()) return reject();
    const auto doc = QJsonDocument::fromJson(data);
    const auto root = doc.object();
    const auto rows = root.value(QStringLiteral("players"));
    if (!root.value(QStringLiteral("success")).toBool() || !rows.isArray()) return reject();
    const auto players = rows.toArray();
    if (players.size() > 64) return reject();
    Snapshot result;
    result.source = QStringLiteral("estado local compatível com MW3sa");
    for (const auto& item : players) {
        const auto player = item.toObject();
        const auto flag = player.value(QStringLiteral("host"));
        auto name = player.value(QStringLiteral("name")).toString();
        if (name.size() > 128 || (!flag.isUndefined() && !flag.isBool()) ||
            std::any_of(name.cbegin(), name.cend(), [](QChar c) {
                return c.category() == QChar::Other_Control || c.category() == QChar::Other_Format ||
                    c.category() == QChar::Separator_Line || c.category() == QChar::Separator_Paragraph;
            })) return reject();
        name.remove(QRegularExpression(QStringLiteral(R"(\^[0-9])")));
        name = name.trimmed();
        if (name.size() > 64 || !mwdiag::hasNickname(name, false)) return reject();
        if (flag.toBool()) {
            if (result.hostIndex >= 0) result.ambiguous = true;
            result.hostIndex = int(result.names.size());
        }
        result.names.append(name);
    }
    if (result.ambiguous) result.hostIndex = -1;
    result.imported = QDateTime::currentDateTime();
    return result;
}

inline QByteArray readFile(const QString& path, bool state, QString* error) {
    error->clear();
    QFile file(path);
    if (!QFileInfo(path).isFile() || !file.open(QIODevice::ReadOnly)) {
        *error = QStringLiteral("Não foi possível ler a fonte local. ") + file.errorString();
        return {};
    }
    const auto data = file.read((state ? 256*1024 : mw3log::kMaxLogBytes) + 1);
    if (file.error() != QFileDevice::NoError) {
        *error = file.errorString();
        return {};
    }
    return data;
}

inline bool selfTest(QString* failure) {
    QString error;
    const auto check = [&](const QByteArray& data, int host, int count, bool conflict) {
        const auto list = parseState(data, &error);
        return error.isEmpty() && list.imported.isValid() && list.hostIndex == host &&
               list.names.size() == count && list.ambiguous == conflict;
    };
    if (!check(R"({"success":true,"players":[]})", -1, 0, false) ||
        !check(R"({"success":true,"host":true,"players":[{"name":"Lua"}]})", -1, 1, false) ||
        !check(R"({"success":true,"players":[{"name":"Lua","host":true},{"name":"Lua","host":true}]})", -1, 2, true) ||
        !check(R"({"success":true,"players":[{"name":"Lua"},{"name":"Lua","host":true}]})", 1, 2, false)) {
        *failure = QStringLiteral("MW3 host ambiguity, duplicate names or empty session");
        return false;
    }
    for (const auto& bad : QList<QByteArray>{R"({"success":true,"players":[)",
             R"({"success":false,"players":[]})", R"({"success":true,"players":[{"name":"Lua","host":"false"}]})",
             R"({"success":true,"players":[{"name":"^1"}]})", R"({"success":true,"players":[{"name":"A\nB"}]})",
             QByteArray(256*1024+1,'x')}) {
        if (parseState(bad,&error).imported.isValid() || error.isEmpty()) {
            *failure = QStringLiteral("MW3 accepted a malformed local state");
            return false;
        }
    }
    return true;
}

} // namespace mw3list
