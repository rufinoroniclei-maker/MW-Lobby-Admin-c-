#include "mw3_local.h"
#include "steam_tail.h"
#include "server_tests.h"
#include "steam_view_tests.h"
#include "mw_diagnostics_tests.h"
#include <QApplication>
#include <QFileDialog>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QStandardPaths>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <windows.h>
#include <tlhelp32.h>

namespace {
struct Game {
    DWORD pid = 0;
    QString root;
    bool multiple = false;
    bool client = false;
};

// Resolve only the installation directory of a running local game.
Game detect() {
    Game found;
    const auto snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return {};
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            const auto name = QString::fromWCharArray(entry.szExeFile).toLower();
            if (name != "iw5mp.exe" && name != "iw5mp_server.exe") continue;
            if (found.pid) {
                found = {0, {}, true};
                break;
            }
            found.pid = entry.th32ProcessID;
            found.client = name == "iw5mp.exe";
            const auto process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, found.pid);
            if (process) {
                wchar_t buffer[32768];
                DWORD size = 32768;
                if (QueryFullProcessImageNameW(process, 0, buffer, &size))
                    found.root = QFileInfo(QString::fromWCharArray(buffer, size)).absolutePath();
                CloseHandle(process);
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return found;
}

class Window final : public QWidget {
    Game game;
    QDateTime start;
    mw3local::Reader reader;
    mw3local::Selection selected;
    bool review = false;
    steamview::Tail steam;
    steamview::View lobby;
    QElapsedTimer clock;
    bool fromSteam() const { return !lobby.roster.names.isEmpty(); }
    const mw3list::Snapshot& displayed() const {
        return fromSteam() ? lobby.roster : reader.roster;
    }
    QLabel *mode, *status, *info, *total, *host, *source;
    QTableWidget* table;
    QLineEdit* filter;
    QPushButton *automatic, *exportButton;

    void updateView() {
        const auto& roster = displayed();
        mode->setText(review ? "REVISÃO DE ARQUIVO" : "MONITOR LOCAL");
        automatic->setVisible(review);
        QString message;
        if (!review && game.multiple) message = "Há várias instâncias do jogo. A leitura automática está suspensa.";
        else if (!review && !game.pid) message = "Aguardando o MW3 Steam ou um servidor local.";
        else if (!review && game.root.isEmpty()) message = "MW3 aberto. Pasta de instalação inacessível.";
        else if (fromSteam()) message = "Membros do lobby Steam. A composição da partida pode mudar.";
        else if (lobby.incomplete && roster.names.isEmpty()) message = "Steam  /  Aguardando lista completa de membros e nomes.";
        else if (!reader.reason.isEmpty()) message = reader.reason;
        else if (!review && reader.status == mw3source::State::Missing)
            message = "MW3 aberto. Nenhuma lista local disponível. A sala pública pode não fornecer esses dados.";
        else message = (review ? QString("Arquivo  /  ") : QString("MW3 aberto  /  ")) + mw3source::describe(reader.status);
        status->setText(message);
        const QString details = !fromSteam() ? mw3local::context(reader.details)
            : lobby.ownerIndex < 0 ? QString() : "Dono do lobby  /  " + roster.names.at(lobby.ownerIndex);
        info->setText(details);
        info->setVisible(!details.isEmpty());
        source->setText(fromSteam() ? QString("Steam  /  Registro local de chamadas do MW3") : reader.modified.isValid()
            ? QFileInfo(selected.path).fileName() + "   /   Última gravação em " +
              reader.modified.toLocalTime().toString("dd/MM/yyyy HH:mm:ss")
            : game.client && !review ? "Steam  /  " + steam.progress(lobby)
            : QString("Fontes compatíveis  /  Log de servidor ou lista de provedor externo"));
        total->setText(QString("Jogadores  ·  %1").arg(roster.names.size()));
        host->setText(fromSteam() && roster.hostIndex >= 0 ?
            "Servidor local anunciado  /  " + roster.names.at(roster.hostIndex) : roster.hostDescription());
        exportButton->setEnabled(!roster.names.isEmpty());
        const auto query = filter->text().trimmed();
        table->setRowCount(0);
        for (int i = 0; i < roster.names.size(); ++i) {
            if (!roster.names.at(i).contains(query, Qt::CaseInsensitive)) continue;
            const int row = table->rowCount();
            table->insertRow(row);
            table->setItem(row, 0, new QTableWidgetItem(roster.names.at(i)));
            auto role = new QTableWidgetItem(i == roster.hostIndex ? (fromSteam() ? "HOST LOCAL" : "HOST") : "—");
            if (i == roster.hostIndex) role->setForeground(QColor("#54edba"));
            table->setItem(row, 1, role);
        }
    }
    void poll(Game current, const QString& fixtureRoot = {}) {
        const auto now = QDateTime::currentDateTimeUtc();
        if (game.pid != current.pid || game.root != current.root || game.multiple != current.multiple || game.client != current.client) {
            game = current;
            lobby = {};
            steam = {};
            if (game.client && !game.root.isEmpty())
                steam.begin(fixtureRoot.isEmpty() ? steamview::knownLog()
                                                  : QDir(fixtureRoot).filePath("ipc_SteamClient.log"));
            start = now;
            reader = {};
            filter->clear();
        }
        if (!current.pid || current.root.isEmpty()) {
            reader = {};
            selected = {};
        } else {
            const auto state = QDir(fixtureRoot.isEmpty() ? QCoreApplication::applicationDirPath() : fixtureRoot)
                                   .filePath("mw3/state.json");
            selected = mw3local::discover(game.root, state, start, now);
            reader.read(selected, true, start, now);
            lobby = current.client ? steam.read(clock.elapsed()) : steamview::View{};
        }
        updateView();
    }
    void openReview(const QString& path) {
        review = true;
        steam = {};
        lobby = {};
        game = {};
        filter->clear();
        selected = {path, path.endsWith(".json", Qt::CaseInsensitive)};
        reader = {};
        reader.read(selected, false, {}, QDateTime::currentDateTimeUtc());
        updateView();
    }
    QString report(const QString& folder, QString* error) const {
        const auto& list = displayed();
        const auto role = list.ambiguous ? "ambíguo" : list.hostIndex < 0 ? "desconhecido"
            : fromSteam() ? "local, servidor anunciado coincide com o servidor local"
                          : "informado pela fonte";
        // Only fixed source/status labels and counts belong in this report.
        // UI fields can contain names, paths, server metadata or raw file errors.
        QStringList lines{"MW3 Lobby Admin  /  Windows x64", QDateTime::currentDateTime().toString(Qt::ISODate),
            QStringLiteral("Revisão  /  ") + QString::fromLatin1(MW3_REVISION),
            mode->text(), "Steam  /  " + steam.progress(lobby),
            QString("Dono do lobby Steam  /  ") + (fromSteam() && lobby.ownerIndex >= 0 ? "identificado" : "desconhecido"),
            QString("Fonte  /  ") + (list.source.isEmpty() ? QStringLiteral("indisponível") : list.source)};
        if (!fromSteam()) {
            lines << "Leitura local  /  " + mw3source::describe(reader.status);
            if (reader.modified.isValid()) lines << "Atualização UTC  /  " + reader.modified.toString(Qt::ISODate);
        }
        lines << QString("Jogadores  /  %1").arg(list.names.size()) << QString("Host  /  ") + role;
        return mwdiag::saveReport(folder, "MW3", lines.join("\r\n") + "\r\n", error);
    }
    bool saveCsv(const QString& path) const {
        QSaveFile output(path);
        if (!output.open(QIODevice::WriteOnly)) return false;
        QByteArray bytes = "\xef\xbb\xbfJogador;Papel\r\n";
        for (int i = 0; i < displayed().names.size(); ++i) {
            bytes += mwdiag::csvCell(displayed().names.at(i)).toUtf8();
            bytes += i == displayed().hostIndex ? (fromSteam() ? ";HOST LOCAL\r\n" : ";HOST\r\n") : ";\r\n";
        }
        return output.write(bytes) == bytes.size() && output.commit();
    }

public:
    explicit Window(bool testing) {
        clock.start();
        setWindowTitle("MW3 Lobby Admin");
        resize(760, 600);
        setMinimumSize(620, 480);
        setStyleSheet(R"(
            QWidget { background:#10161e; color:#edf3fa; font:10pt 'Segoe UI'; }
            QLabel#heading { font:600 20pt 'Segoe UI'; }
            QLabel#accent { color:#54edba; font-weight:600; }
            QLabel#hint { color:#afc2d8; }
            QPushButton,QLineEdit { background:#202d3d; padding:8px 14px; border:1px solid #344459; border-radius:6px; }
            QPushButton:hover { background:#314359; }
            QPushButton:disabled { color:#8796a8; }
            QPushButton#primary { color:#102b27; background:#54edba; font-weight:600; }
            QTableWidget { background:#151f2a; alternate-background-color:#192633; border:1px solid #29394a; selection-background-color:#285168; }
            QHeaderView::section { background:#213040; color:#cad7e8; padding:8px; border:none; font-weight:600; }
        )");
        auto layout = new QVBoxLayout(this);
        layout->setContentsMargins(24, 20, 24, 20);
        layout->setSpacing(12);
        const auto label = [](const QString& id) {
            auto result = new QLabel;
            result->setObjectName(id);
            result->setTextFormat(Qt::PlainText);
            result->setWordWrap(true);
            result->setTextInteractionFlags(Qt::TextSelectableByMouse);
            return result;
        };
        auto top = new QHBoxLayout;
        auto title = label("heading");
        title->setText("MW3 Lobby Admin");
        top->addWidget(title, 1);
        top->addWidget(mode = label("accent"));
        auto* manageRoom = new QPushButton(QStringLiteral("Minha sala MW3"));
        top->addWidget(manageRoom);
        mw3host::wire(manageRoom, this);
        layout->addLayout(top);
        layout->addWidget(status = label("status"));
        layout->addWidget(info = label("hint"));
        auto summary = new QHBoxLayout;
        summary->addWidget(total = label("accent"));
        summary->addSpacing(16);
        summary->addWidget(host = label("hint"), 1);
        layout->addLayout(summary);
        layout->addWidget(filter = new QLineEdit);
        filter->setPlaceholderText("Buscar jogador");
        filter->setClearButtonEnabled(true);
        layout->addWidget(table = new QTableWidget(0, 2), 1);
        table->setHorizontalHeaderLabels({"Nick", "Papel"});
        table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
        table->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        table->verticalHeader()->hide();
        table->setAlternatingRowColors(true);
        table->setShowGrid(false);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        layout->addWidget(source = label("hint"));
        auto actions = new QHBoxLayout;
        auto open = new QPushButton("Revisar arquivo");
        actions->addWidget(open);
        actions->addWidget(automatic = new QPushButton("Voltar ao monitor"));
        actions->addStretch();
        actions->addWidget(exportButton = new QPushButton("Exportar CSV"));
        auto diagnostic = new QPushButton("Diagnóstico TXT");
        diagnostic->setObjectName("primary");
        actions->addWidget(diagnostic);
        layout->addLayout(actions);
        connect(filter, &QLineEdit::textChanged, this, [this]{ updateView(); });
        connect(open, &QPushButton::clicked, this, [this]{
            const auto path = QFileDialog::getOpenFileName(this, "Revisar arquivo", {}, "Dados locais (*.log *.json)");
            if (!path.isEmpty()) openReview(path);
        });
        connect(automatic, &QPushButton::clicked, this, [this, testing]{
            review = false;
            reader = {};
            filter->clear();
            poll(testing ? Game{} : detect());
        });
        connect(exportButton, &QPushButton::clicked, this, [this]{
            const auto path = QFileDialog::getSaveFileName(this, "Lista completa", "MW3.csv", "CSV (*.csv)");
            if (!path.isEmpty() && !saveCsv(path)) QMessageBox::warning(this, "CSV", "Erro ao salvar arquivo.");
        });
        connect(diagnostic, &QPushButton::clicked, this, [this]{
            QString error;
            const auto base = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
            const auto path = report(base.isEmpty() ? QString() : base + "/diagnostics", &error);
            QMessageBox box(this);
            box.setWindowTitle("Diagnóstico TXT");
            box.setTextFormat(Qt::PlainText);
            box.setTextInteractionFlags(Qt::TextSelectableByMouse);
            box.setText(path.isEmpty() ? error : "Relatório salvo em\n" + QDir::toNativeSeparators(path));
            box.exec();
        });
        if (!testing) {
            auto timer = new QTimer(this);
            connect(timer, &QTimer::timeout, this, [this]{ if (!review) poll(detect()); });
            timer->start(1500);
        }
        poll(testing ? Game{} : detect());
    }

    bool testUi(QString* failure) {
        *failure = "Window startup";
        if (!isVisible()) return false;
        QTemporaryDir dir;
        if (!dir.isValid() || !QDir(dir.path()).mkdir("main")) return false;
        poll({123, dir.path()}, dir.path());
        const auto log = dir.filePath("main/games_mp.log");
        QSaveFile f(log);
        start = start.addSecs(-1);
        *failure = "Log discovery and table";
        if (!f.open(QIODevice::WriteOnly) ||
            f.write("InitGame: \\sv_hostname\\Casa\nJ;A;1;Lua\nJ;B;2;Sol\n") < 0 || !f.commit()) return false;
        poll({123, dir.path()}, dir.path());
        if (table->rowCount() != 2 || table->item(1,0)->text() != "Sol" ||
            table->item(0,1)->text() == "HOST" || !info->text().contains("Casa")) return false;
        filter->setText("lua");
        if (table->rowCount() != 1) return false;
        poll({});
        if (table->rowCount() || !filter->text().isEmpty() || exportButton->isEnabled()) return false;
        *failure = "Steam monitor replayed an earlier lobby";
        QTemporaryDir clientDir;
        if (!clientDir.isValid()) return false;
        const Game client{456, clientDir.path(), false, true};
        const auto monitor = [&]{ poll(client, client.root); };
        const auto append = [&](const QByteArray& events) {
            QFile stream(clientDir.filePath("ipc_SteamClient.log"));
            return stream.open(QIODevice::Append) && stream.write(events) == events.size() && stream.flush();
        };
        if (!append("0001 iw5mp.exe:04 > IClientMatchmaking::GetNumLobbyMembers( [L:1:1], ) = 1,\r\n"
                    "0002 iw5mp.exe:04 > IClientMatchmaking::GetLobbyMemberByIndex( [L:1:1], 0, ) = [U:1:8],\r\n"
                    "0003 iw5mp.exe:04 > IClientFriends::GetFriendPersonaName( [U:1:8], ) = \"Anterior\",\r\n")) return false;
        monitor();
        if (table->rowCount() || lobby.incomplete || exportButton->isEnabled()) return false;
        *failure = "Steam monitor exposed an unresolved member";
        if (!append("0004 iw5mp.exe:04 > IClientMatchmaking::GetNumLobbyMembers( [L:1:2], ) = 2,\r\n"
                    "0005 iw5mp.exe:04 > IClientMatchmaking::GetLobbyMemberByIndex( [L:1:2], 0, ) = [U:1:9],\r\n"
                    "0006 iw5mp.exe:04 > IClientMatchmaking::GetLobbyMemberByIndex( [L:1:2], 1, ) = [U:1:10],\r\n"
                    "0007 iw5mp.exe:04 > IClientMatchmaking::GetLobbyOwner( [L:1:2], ) = [U:1:9],\r\n"
                    "0008 iw5mp.exe:04 > IClientFriends::GetFriendPersonaName( [U:1:9], ) = \"[unknown]\",\r\n"
                    "0009 iw5mp.exe:04 > IClientUser::GetSteamID( ) = [U:1:10],\r\n"
                    "0010 iw5mp.exe:04 > IClientFriends::GetPersonaName( ) = \"LocalTeste\",\r\n")) return false;
        monitor();
        if (!lobby.incomplete || table->rowCount() || exportButton->isEnabled() ||
            !status->text().contains("Aguardando lista completa")) return false;
        *failure = "Steam delayed name and lobby owner separation";
        if (!append("0011 iw5mp.exe:04 > IClientFriends::GetFriendPersonaName( [U:1:9], ) = \"DonoTeste\",\r\n")) return false;
        monitor();
        if (table->rowCount() != 2 || table->item(0,0)->text() != "DonoTeste" ||
            table->item(1,0)->text() != "LocalTeste" || !info->text().contains("DonoTeste") ||
            table->item(0,1)->text().contains("HOST") || !host->text().contains("desconhecido") ||
            !exportButton->isEnabled()) return false;
        const auto privateReport = [this, &dir](const QString& expectedHost) {
            QString reason;
            QFile output(report(dir.path(), &reason));
            if (!output.open(QIODevice::ReadOnly)) return false;
            const auto text = QString::fromUtf8(output.readAll());
            return text.contains(QStringLiteral("Revisão  /  ") + QString::fromLatin1(MW3_REVISION)) &&
                text.contains("Steam  /  lista completa de membros do lobby") &&
                text.contains("Dono do lobby Steam  /  identificado") && text.contains(expectedHost) &&
                !text.contains("DonoTeste") && !text.contains("LocalTeste") &&
                !text.contains("192.0.2.1") && !text.contains("[U:1:9]") && !text.contains("IClient");
        };
        status->setText("IClient [U:1:9] 192.0.2.1");
        if (!privateReport("Host  /  desconhecido")) return false;
        *failure = "Steam independent local host evidence";
        if (!append("0012 iw5mp.exe:04 > IClientGameServer::GetSteamID( ) = [G:1:74],\r\n"
                    "0013 iw5mp.exe:04 > IClientMatchmaking::SetLobbyGameServer( [L:1:2], 0, 0, [G:1:74], )\r\n")) return false;
        monitor();
        if (table->rowCount() != 2 || table->item(1,1)->text() != "HOST LOCAL" ||
            table->item(0,1)->text().contains("HOST") ||
            !privateReport("Host  /  local, servidor anunciado coincide com o servidor local")) return false;
        *failure = "Steam lobby migration reused a previous name or role";
        if (!append("0014 iw5mp.exe:04 > IClientMatchmaking::GetNumLobbyMembers( [L:1:3], ) = 1,\r\n"
                    "0015 iw5mp.exe:04 > IClientMatchmaking::GetLobbyMemberByIndex( [L:1:3], 0, ) = [U:1:9],\r\n")) return false;
        monitor();
        if (!lobby.incomplete || table->rowCount() || !info->text().isEmpty() || exportButton->isEnabled()) return false;
        if (!append("0016 iw5mp.exe:04 > IClientFriends::GetFriendPersonaName( [U:1:9], ) = \"NovoTeste\",\r\n")) return false;
        monitor();
        if (table->rowCount() != 1 || table->item(0,0)->text() != "NovoTeste" ||
            table->item(0,1)->text().contains("HOST") || !info->text().isEmpty() ||
            !host->text().contains("desconhecido")) return false;
        *failure = "Steam monitor failed to clear on leave or shutdown";
        if (!append("0017 iw5mp.exe:04 > IClientMatchmaking::LeaveLobby( [L:1:3], )\r\n")) return false;
        monitor();
        if (lobby.incomplete || table->rowCount() || !info->text().isEmpty() || exportButton->isEnabled()) return false;
        poll({});
        if (steam.summary(lobby) != "monitor inativo" || table->rowCount()) return false;
        *failure = "Host column and exports";
        QSaveFile file(dir.filePath("players.json"));
        if (!file.open(QIODevice::WriteOnly) ||
            file.write(R"({"success":true,"players":[{"name":"=Teste"},{"name":"Lua","host":true}]})") < 0 ||
            !file.commit()) return false;
        openReview(dir.filePath("players.json"));
        if (table->rowCount() != 2 || table->item(1,1)->text() != "HOST" || !automatic->isVisible()) return false;
        QFile csv(dir.filePath("test.csv"));
        if (!saveCsv(csv.fileName()) || !csv.open(QIODevice::ReadOnly)) return false;
        const auto bytes = csv.readAll();
        if (!bytes.contains("\"Lua\";HOST") || !bytes.contains("\"'=Teste\";")) return false;
        QString error;
        QFile txt(report(dir.path(), &error));
        if (!txt.open(QIODevice::ReadOnly)) return false;
        const auto diagnostic = txt.readAll();
        if (diagnostic.contains("Lua") || diagnostic.contains("Teste") || !diagnostic.contains("MW3") ||
            !diagnostic.contains("Steam  /  monitor inativo") || !diagnostic.contains("Host  /  informado pela fonte"))
            return false;
        automatic->click();
        if (review || table->rowCount() || exportButton->isEnabled()) return false;
        failure->clear();
        return true;
    }
};
}

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    app.setApplicationName("MW3 Lobby Admin");
    const bool testing = app.arguments().contains("--self-test");
    Window window(testing);
    window.show();
    if (testing) QTimer::singleShot(50, &window, [&]{
        QString why;
        const bool ok = mw3host::testPanel(&why) && steamview::test(&why) && steamview::testTail(&why) &&
                        runMw3LogSelfTests(&why) && mw3list::selfTest(&why) &&
                        mw3local::selfTest(&why) && runDiagnosticIoSelfTests(&why) && window.testUi(&why);
        if (!ok) {
            QFile file("mw3-test-failure.txt");
            if (file.open(QIODevice::WriteOnly)) file.write(why.toUtf8());
        }
        app.exit(ok ? 0 : 1);
    });
    return app.exec();
}
