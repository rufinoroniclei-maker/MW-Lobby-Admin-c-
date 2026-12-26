#pragma once

#include <QByteArray>
#include <QMap>
#include <QRegularExpression>
#include <QStringList>

namespace mw3log {

inline constexpr qsizetype kMaxLogBytes = 4 * 1024 * 1024;

// Local UTF-8 snapshot of a server log, in chronological file order.
// Example: "0:05 J;abc;2;Ana\n0:07 Q;abc;2;Ana\nJ;def;2;Bia" -> {"Bia"}.
// Only J/Q events can establish membership. No inference about host or network.
// An empty list with an empty error is valid, e.g. after ShutdownGame.
inline QStringList parse(const QByteArray& utf8, QString* error) {
    if (error)
        error->clear();
    const auto reject = [error](const QString& reason) -> QStringList {
        if (error)
            *error = reason;
        return {};
    };
    if (utf8.size() > kMaxLogBytes)
        return reject(QStringLiteral("O log excede 4 MiB. Selecione uma amostra da última partida."));
    if (utf8.contains('\0') || !utf8.isValidUtf8())
        return reject(QStringLiteral("O log precisa ser texto UTF-8 sem bytes nulos."));

    struct Occupant {
        QString id;
        QString name;
    };
    QMap<int, Occupant> roster;
    const QRegularExpression timePrefix(QStringLiteral(
        R"(^[0-9]{1,9}:[0-5][0-9](?::[0-5][0-9])?(?:\.[0-9]{1,6})?[ \t]+)"));
    const QRegularExpression boundary(QStringLiteral(
        R"(^(?:InitGame|ExitLevel|ShutdownGame)(?:$|[:; \t]))"));
    const QRegularExpression event(QStringLiteral(
        R"(^([JQ]);([A-Za-z0-9_.:-]{1,64});([0-9]{1,2});([^;\p{Cc}\p{Cf}\p{Zl}\p{Zp}]{1,128})$)"));
    const QRegularExpression color(QStringLiteral(R"(\^[0-9])"));
    bool recognized = false;
    int lineNumber = 0;
    for (qsizetype pos = 0; pos < utf8.size();) {
        const qsizetype newline = utf8.indexOf('\n', pos);
        const qsizetype end = newline < 0 ? utf8.size() : newline;
        if (++lineNumber > 100000 || end - pos > 16384)
            return reject(QStringLiteral("A amostra excede 100.000 linhas ou 16 KiB por linha."));
        QString line = QString::fromUtf8(utf8.constData() + pos, end - pos).trimmed();
        pos = end + 1;
        line.remove(timePrefix);
        if (boundary.match(line).hasMatch()) {
            roster.clear();
            continue;
        }
        if (!line.startsWith(QStringLiteral("J;")) && !line.startsWith(QStringLiteral("Q;")))
            continue;

        // Fail the whole snapshot on a malformed join/quit, avoiding stale names.
        const auto fields = event.match(line);
        const int slot = fields.captured(3).toInt();
        const QString name = fields.captured(4).remove(color).trimmed();
        if (!fields.hasMatch() || slot >= 64 || name.isEmpty())
            return reject(QStringLiteral("Registro J/Q inválido na linha %1.").arg(lineNumber));
        recognized = true;
        const QString id = fields.captured(2);
        if (fields.captured(1) == QStringLiteral("J")) {
            roster.insert(slot, Occupant{id, name});
        } else {
            auto current = roster.find(slot);
            if (current != roster.end() && current->id == id)
                roster.erase(current);
        }
    }
    if (!recognized)
        return reject(QStringLiteral("Nenhum evento J;id;slot;nome ou Q;id;slot;nome encontrado."));
    QStringList names;
    for (const auto& occupant : roster)
        names.append(occupant.name);
    return names;
}

} // namespace mw3log

inline bool runMw3LogSelfTests(QString* failure) {
    const auto fail = [failure](const QString& reason) {
        if (failure)
            *failure = reason;
        return false;
    };
    QString error;
    const QByteArray sample = "\xEF\xBB\xBF  0:00 J;1;1;Antigo\r\n"
        "  1:00 InitGame: mp_test\r\n"
        "  1:01 J;A;7;^2Ana\nJ;B;4;Joao\nJ;C;4;Ana\n"
        "1:02 Q;B;4;Joao\nsay;X;0;J;4;3;Mensagem\n"
        "01:02:03 J;D;1;Bia\nJ;D;1;Cris\nJ;E;2;Saiu\nQ;E;2;Saiu";
    const QStringList expected{QStringLiteral("Cris"), QStringLiteral("Ana"), QStringLiteral("Ana")};
    if (mw3log::parse(sample, &error) != expected || !error.isEmpty())
        return fail(QStringLiteral("MW3 log: slot reuse, repeated names or game reset"));
    for (const auto* marker : {"ShutdownGame:", "ExitLevel: done", "InitGame:"}) {
        if (!mw3log::parse(sample + "\n" + marker, &error).isEmpty() || !error.isEmpty())
            return fail(QStringLiteral("MW3 log: previous round leaked into empty round"));
    }
    for (const QByteArray& bad : QList<QByteArray>{
             {}, "unrelated text", "J;a;64;Ana", "J;a;0;^1", "J;a;0;Ana\nQ;a;0",
             "J;a;0;Ana;extra", "J;x;2;\xff", QByteArray("J;x;2;A\0B", 9),
             QByteArray(16385, 'x') + "\nJ;a;1;Ana", QByteArray(100000, '\n') + "J;a;1;Ana",
             QByteArray(mw3log::kMaxLogBytes + 1, 'x')}) {
        if (!mw3log::parse(bad, &error).isEmpty() || error.isEmpty())
            return fail(QStringLiteral("MW3 log: invalid sample accepted"));
    }
    if (mw3log::parse("J;x;2;^3Jos\xc3\xa9", &error) !=
            QStringList{QStringLiteral("Jos\u00e9")} || !error.isEmpty())
        return fail(QStringLiteral("MW3 log: UTF-8 name or stale error"));
    return true;
}
