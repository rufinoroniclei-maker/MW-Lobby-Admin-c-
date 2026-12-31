#pragma once

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStringList>
#include <QTemporaryDir>
#include <QUuid>

namespace mw3host {

// Base maps from the MW3 dedicated server playlist, excluding optional DLC.
inline QStringList maps() {
    return {"mp_alpha", "mp_bootleg", "mp_bravo", "mp_carbon", "mp_dome",
            "mp_exchange", "mp_hardhat", "mp_interchange", "mp_lambeth",
            "mp_mogadishu", "mp_paris", "mp_plaza2", "mp_radar",
            "mp_seatown", "mp_underground", "mp_village"};
}

namespace detail {
inline bool regularFile(const QFileInfo& info) {
    return info.isFile() && !info.isSymLink() && !info.isJunction() && info.isReadable();
}

// Resolve the folder from a real directory entry, never from typed input.
// Prefer admin when both versions of a recipe exist.
inline QFileInfoList available(const QString& root) {
    const QFileInfo install(root);
    if (!install.isAbsolute() || !install.isDir() || install.isSymLink() || install.isJunction())
        return {};
    const QDir base(root);
    static const QRegularExpression recipeName(QStringLiteral(R"(\A[A-Za-z0-9_][A-Za-z0-9_-]{0,62}\z)"));
    QFileInfoList files;
    QStringList seen;
    for (const auto& name : {QStringLiteral("admin"), QStringLiteral("players2")}) {
        const QFileInfo dir(base.filePath(name));
        if (!dir.isDir() || dir.isSymLink() || dir.isJunction()) continue;
        const auto entries = QDir(dir.absoluteFilePath()).entryInfoList(
            QStringList{QStringLiteral("*.dsr")}, QDir::Files | QDir::NoSymLinks,
            QDir::Name | QDir::IgnoreCase);
        for (const auto& entry : entries) {
            const auto stem = entry.completeBaseName();
            if (!regularFile(entry) || entry.size() <= 0 ||
                !recipeName.match(stem).hasMatch() || seen.contains(stem, Qt::CaseInsensitive))
                continue;
            files.append(entry);
            seen.append(stem);
        }
    }
    return files;
}
} // namespace detail

inline QStringList recipes(const QString& root) {
    QStringList results;
    const auto entries = detail::available(root);
    for (const auto& entry : entries) results.append(entry.completeBaseName());
    results.sort(Qt::CaseInsensitive);
    return results;
}

// Call only after explicit confirmation. QProcess must use root as its working
// directory and receive this list as separate arguments, without a shell.
inline QStringList prepare(const QString& root, const QString& map, const QString& recipe,
                           const QString& title, QString* error) {
    if (error) error->clear();
    const auto fail = [error](const QString& message) -> QStringList {
        if (error) *error = message;
        return {};
    };
    if (!QDir::isAbsolutePath(root) ||
        !detail::regularFile(QFileInfo(QDir(root).filePath(QStringLiteral("iw5mp_server.exe")))))
        return fail(QStringLiteral("Escolha a pasta do servidor dedicado com iw5mp_server.exe."));
    if (!maps().contains(map))
        return fail(QStringLiteral("Escolha um dos mapas básicos do MW3."));
    static const QRegularExpression name(QStringLiteral(R"(\A[\p{L}\p{N} ._-]{1,63}\z)"));
    if (title.trimmed().isEmpty() || !name.match(title).hasMatch())
        return fail(QStringLiteral("Use até 63 caracteres no nome do servidor. São aceitos letras, números, espaços, pontos, hífens e sublinhados."));
    const auto entries = detail::available(root);
    for (const auto& entry : entries) {
        if (entry.completeBaseName() != recipe) continue;
        const auto stem = QStringLiteral("mwla_") + QUuid::createUuid().toString(QUuid::Id128).left(16);
        QFile file(entry.dir().filePath(stem + QStringLiteral(".dspl")));
        if (!file.open(QIODevice::WriteOnly | QIODevice::NewOnly))
            return fail(QStringLiteral("Não foi possível criar a playlist em %1. %2")
                        .arg(entry.absolutePath(), file.errorString()));
        // A single weighted entry guarantees the initial map and repeats it.
        const auto row = map.toLatin1() + ',' + recipe.toLatin1() + ",1\r\n";
        if (file.write(row) != row.size() || !file.flush())
            return fail(QStringLiteral("Falha ao gravar a nova playlist %1. %2")
                        .arg(file.fileName(), file.errorString()));
        file.close();
        if (file.error() != QFileDevice::NoError)
            return fail(QStringLiteral("Falha ao fechar a nova playlist %1.").arg(file.fileName()));
        return {"+set", "sv_hostname", title.trimmed(), "+set", "sv_maprotation", stem,
                "+start_map_rotate"};
    }
    return fail(QStringLiteral("Receita .dsr ausente ou inválida. Confira admin e players2 na instalação do servidor."));
}

inline bool testSetup(QString* error) {
    if (error) *error = QStringLiteral("MW3 dedicated server setup in temporary directory");
    QTemporaryDir tmp;
    if (!tmp.isValid()) return false;
    const QDir dir(tmp.path());
    const auto seed = [&dir](const QString& path) {
        QSaveFile f(dir.filePath(path));
        return f.open(QIODevice::WriteOnly) && f.write("fixture") == 7 && f.commit();
    };
    if (maps().size() != 16 || !dir.mkdir("admin") || !dir.mkdir("players2") ||
        !seed("admin/TDM_default.dsr") || !seed("admin/invalid,entry.dsr") ||
        !seed("players2/tdm_default.dsr") || !seed("players2/KC_default.dsr") ||
        !seed("admin/default.dspl")) return false;
    const auto root = tmp.path();
    const QString title = QStringLiteral("Sala de teste");
    const QString map = QStringLiteral("mp_dome");
    const QString recipe = QStringLiteral("TDM_default");
    QString why;
    if (recipes(root) != QStringList{"KC_default", "TDM_default"} ||
        !prepare(root, map, recipe, title, &why).isEmpty() || why.isEmpty() ||
        !seed("iw5mp_server.exe") ||
        !prepare(root, "*", recipe, title, &why).isEmpty() ||
        !prepare(root, map, "../TDM_default", title, &why).isEmpty() ||
        !prepare(root, map, recipe, "Sala +set", &why).isEmpty() ||
        !prepare(root, map, recipe, "Sala\n", &why).isEmpty() ||
        !prepare(root, map, recipe, "  ", &why).isEmpty() ||
        QDir(dir.filePath("admin")).entryList({"*.dspl"}, QDir::Files).size() != 1)
        return false;
    QStringList used;
    for (const auto& mode : QStringList{recipe, recipe, "KC_default"}) {
        const auto args = prepare(root, map, mode, title, &why);
        if (!why.isEmpty() || args.size() != 7 || used.contains(args.at(5)) ||
            args != QStringList{"+set", "sv_hostname", title, "+set", "sv_maprotation",
                                args.at(5), "+start_map_rotate"}) return false;
        used.append(args.at(5));
        const auto folder = mode == recipe ? QStringLiteral("admin/") : QStringLiteral("players2/");
        QFile dspl(dir.filePath(folder + args.at(5) + ".dspl"));
        if (!dspl.open(QIODevice::ReadOnly) ||
            dspl.readAll() != QByteArray("mp_dome,") + mode.toLatin1() + ",1\r\n") return false;
    }
    QFile stock(dir.filePath("admin/default.dspl"));
    if (!stock.open(QIODevice::ReadOnly) || stock.readAll() != "fixture") return false;
    if (error) error->clear();
    return true;
}

} // namespace mw3host
