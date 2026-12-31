#pragma once
#include "server_console.h"
#include "mw3_local.h"
#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDesktopServices>
#include <QDialog>
#include <QElapsedTimer>
#include <QFileDialog>
#include <QGridLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QSettings>
#include <QShowEvent>
#include <QTimer>
#include <QTime>
#include <QUrl>

namespace mw3host {

// Accept a response only after the position captured before sending "status".
// Fail closed on buffer truncation or mixed responses.
inline Status response(const QString& before, const QString& after) {
    if (before.size() >= after.size() || !after.startsWith(before)) return {};
    auto delta = after.mid(before.size());
    delta.replace("\r\r\n", "\n").replace("\r\n", "\n");
    static const QRegularExpression marker(R"((?:^|\n)[ \t]*(?:\][ ]*status[ \t]*\n|map[ ]*:))",
                                            QRegularExpression::CaseInsensitiveOption);
    auto pos = marker.match(delta);
    if (!pos.hasMatch()) return {};
    delta = delta.mid(pos.capturedStart()).trimmed();
    if (delta.endsWith("\n]")) delta.chop(2);
    auto s = parseStatus(delta);
    if (s.map.isEmpty()) return {};
    return s;
}

class ServerPanel final : public QDialog {
    LocalServer server;
    QTimer timer;
    QElapsedTimer clock;
    qint64 nextQuery = 0, deadline = 0, expiry = 0;
    QString folder, before;
    bool connected = false, logList = false;
    QDateTime logSince;
    QLineEdit *path, *title, *message;
    QComboBox *mode, *level;
    QLabel *state, *summary, *feedback;
    QPushButton *install, *choose, *refresh, *launch, *attach, *detach, *stop;
    QListWidget* players;

    bool confirm(const QString& detail) {
        return QMessageBox::question(this, windowTitle(), detail,
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes;
    }
    void scan() {
        path->setText(QDir::toNativeSeparators(folder));
        path->setCursorPosition(0);
        const bool present = !executable(folder).isEmpty();
        const auto old = mode->currentText();
        mode->clear();
        if (present) mode->addItems(recipes(folder));
        const auto preferred = old.isEmpty() ? QStringLiteral("TDM_default") : old;
        const int index = mode->findText(preferred, Qt::MatchFixedString);
        if (index >= 0) mode->setCurrentIndex(index);
        else if (mode->count()) mode->setCurrentIndex(0);
        install->setVisible(!present);
        choose->setEnabled(!connected);
        refresh->setEnabled(!connected);
        launch->setEnabled(!connected && present && mode->count() > 0);
        attach->setEnabled(!connected && present);
        title->setEnabled(!connected);
        mode->setEnabled(!connected);
        stop->setEnabled(connected);
        detach->setEnabled(connected);
        if (connected) state->setText("Servidor local conectado • verificando o console");
        else if (!present) state->setText("Falta iw5mp_server.exe. Instale o servidor ou selecione a pasta correta.");
        else if (!mode->count()) state->setText("Faltam modos .dsr em admin ou players2. Confira a instalação na Steam.");
        else state->setText("Servidor disponível • escolha o modo e o mapa inicial");
    }
    void clearData() {
        before.clear();
        expiry = deadline = 0;
        logList = false;
        players->clear();
        summary->setText("Aguardando a lista do servidor");
    }
    void display(const Status& s, bool manual) {
        clearData();
        if (!s.valid) {
            summary->setText("Lista inválida. Copie o bloco completo de status, incluindo o cabeçalho.");
            return;
        }
        players->addItems(s.names);
        summary->setText(QString("%1   •   %2   •   %3 jogador(es)   •   %4")
            .arg(manual ? "Cópia manual" : "Host local", s.map.isEmpty() ? "Mapa desconhecido" : s.map)
            .arg(s.names.size()).arg(QTime::currentTime().toString("HH:mm:ss")));
        expiry = clock.elapsed() + (manual ? 30000 : 12000);
    }
    // Do not depend on the main monitor's process selection. A player can
    // run the client and the server simultaneously on the same computer.
    void checkLog(const QDateTime& now) {
        if (!logSince.isValid() || (expiry && !logList)) return;
        auto source = mw3local::discover(folder, {}, logSince, now);
        for (const auto& sub : QStringList{"logs","admin"}) {
            const QFileInfo dir(QDir(folder).filePath(sub));
            if (!dir.isDir() || dir.isSymLink() || dir.isJunction()) continue;
            for (const auto& name : QStringList{"game_mp.log","games_mp.log"}) {
                const QFileInfo f(QDir(dir.absoluteFilePath()).filePath(name));
                if (!detail::regularFile(f) || mw3source::checkDate(f.lastModified().toUTC(),logSince,now)
                    != mw3source::State::Ready) continue;
                if (!source.path.isEmpty()) source.conflict = true;
                source.path = f.absoluteFilePath();
                source.state = false;
            }
        }
        mw3local::Reader reader;
        reader.read(source, true, logSince, now);
        if (reader.status != mw3source::State::Ready || reader.roster.names.isEmpty() ||
            reader.modified.msecsTo(now) >= 12000) {
            if (logList) clearData();
            return;
        }
        display({true,reader.details.map,reader.roster.names},false);
        logList = true;
        summary->setText(QString("Registro local • lista parcial • %1 • %2 nome(s) • %3")
            .arg(reader.details.map.isEmpty() ? "Mapa desconhecido" : reader.details.map)
            .arg(players->count()).arg(reader.modified.toLocalTime().toString("HH:mm:ss")));
        expiry = clock.elapsed() + std::clamp<qint64>(12000 - reader.modified.msecsTo(now), 1, 12000);
    }
    void link(bool start) {
        QString error;
        if (connected || executable(folder).isEmpty()) return;
        if (start) {
            if (!LocalServer::instances().isEmpty()) {
                feedback->setText("Já existe um servidor ou a consulta falhou. Tente Conectar.");
                return;
            }
            if (!confirm(QString("Criar uma nova playlist mwla_*.dspl junto ao arquivo %1.dsr em\n%2\n"
                "e iniciar iw5mp_server.exe com o mapa %3?\n\nA sala pode ficar pública conforme a configuração do servidor. "
                "O painel consultará status e registros locais da partida a cada 5 segundos enquanto estiver aberto.")
                .arg(mode->currentText(), path->text(), level->currentText()))) return;
            auto args = prepare(folder, level->currentData().toString(), mode->currentText(), title->text(), &error);
            if (args.isEmpty() || !server.start(folder, args, error)) {
                feedback->setText(error);
                return;
            }
        } else {
            if (!confirm("Administrar o servidor local já aberto nesta pasta e consultar status e registros locais a cada 5 segundos enquanto o painel estiver visível?")) return;
            if (!server.attach(folder)) {
                feedback->setText("Mantenha um único iw5mp_server.exe aberto e confira a pasta selecionada.");
                return;
            }
        }
        logSince = QDateTime::currentDateTimeUtc();
        connected = true;
        clearData();
        nextQuery = 0;
        feedback->setText("Fechar o painel mantém o servidor em execução.");
        scan();
    }
    void unlinkServer() {
        server.release();
        connected = false;
        logSince = {};
        clearData();
        scan();
        feedback->setText("Conexão local encerrada.");
    }
    void sendCommand(const QString& cmd) {
        if (!allowed(cmd)) {
            feedback->setText("Use até 90 caracteres sem acentos. Comece com uma letra ou número e evite símbolos especiais.");
            return;
        }
        if (cmd == "quit" && (!connected || !confirm("Encerrar a sala e desconectar todos os jogadores?"))) return;
        if (cmd.startsWith("map") && connected && !confirm("Interromper a rodada atual e executar " + cmd + "?")) return;
        const bool sent = connected && server.controls().submit(cmd);
        if (!sent) {
            if (confirm("O envio automático está indisponível ou o campo do console está ocupado. "
                        "Confira a janela do servidor antes de repetir a ação.\n\nCopiar o comando para execução manual?\n" + cmd))
                QApplication::clipboard()->setText(cmd);
            return;
        }
        if (cmd.startsWith("map") || cmd == "quit") {
            clearData();
            logSince = QDateTime::currentDateTimeUtc();
            nextQuery = clock.elapsed() + 2000;
        }
        feedback->setText("Comando enviado ao console. Confira o resultado no servidor.");
    }
    void tick() {
        const auto now = clock.elapsed();
        if (expiry && now >= expiry) clearData();
        if (!connected) return;
        if (!server.alive()) { unlinkServer(); return; }
        if (!deadline && now < nextQuery) return;
        const auto ctl = server.controls();
        if (deadline) {
            QString after;
            if (ctl.ready() && ctl.read(ctl.output, after)) {
                auto data = response(before, after);
                if (data.valid) {
                    display(data, false);
                    state->setText("Servidor local • atualização automática a cada 5 segundos");
                    return;
                }
            }
            if (now >= deadline) {
                before.clear();
                deadline = 0;
                state->setText("Sem resposta válida. Execute status no console e use Ler status copiado.");
            }
            return;
        }
        nextQuery = now + 5000;
        checkLog(QDateTime::currentDateTimeUtc());
        if (ctl.ready() && ctl.read(ctl.output, before) && ctl.submit("status")) {
            deadline = now + 2000;
        } else {
            before.clear();
            state->setText("Console ocupado ou incompatível. Procurando registros locais da partida.");
        }
    }
    void showEvent(QShowEvent* e) override {
        QDialog::showEvent(e);
        if (!connected) scan();
        nextQuery = 0;
        timer.start(500);
    }
    void hideEvent(QHideEvent* e) override {
        timer.stop();
        clearData();
        QDialog::hideEvent(e);
    }
public:
    explicit ServerPanel(QWidget* parent) : QDialog(parent) {
        clock.start();
        setWindowTitle("Minha sala MW3");
        resize(740, 610);
        setStyleSheet("QDialog {background:#111827;color:#edf2ff;}"
            "QLabel {color:#cbd5e1;background:transparent;}"
            "QLineEdit,QPushButton,QComboBox,QListWidget {background:#202e43;color:#f1f5f9;border:1px solid #43516a;border-radius:5px;padding:7px;}"
            "QPushButton:hover {background:#354863;} QPushButton#launch {background:#11645b;}"
            "QPushButton:disabled,QPushButton#launch:disabled,QLineEdit:disabled,QComboBox:disabled {background:#192336;color:#8491a6;}"
            "QListWidget::item {padding:4px;} QListWidget::item:selected {background:#21516a;}");
        auto* g = new QGridLayout(this);
        g->setContentsMargins(18,16,18,16);
        g->setSpacing(9);
        auto label = [g](int row, const QString& text) {
            auto* l = new QLabel(text);
            l->setTextFormat(Qt::PlainText);
            l->setWordWrap(true);
            g->addWidget(l,row,0,1,4);
            return l;
        };
        auto button = [this,g](int row,int column,const QString& text,auto fn) {
            auto* b = new QPushButton(text);
            b->setAutoDefault(false);
            g->addWidget(b,row,column);
            connect(b,&QPushButton::clicked,this,fn);
            return b;
        };
        label(0,"MW3 Steam   /   Servidor dedicado sem ranking")->setStyleSheet("font-size:16pt;font-weight:600;color:#67e8d5;");
        state = label(1,QString());
        g->addWidget(path = new QLineEdit,2,0,1,2);
        path->setReadOnly(true);
        path->setPlaceholderText("Pasta com iw5mp_server.exe");
        choose = button(2,2,"Escolher pasta",[this]{
            auto dir = QFileDialog::getExistingDirectory(this,"Pasta com iw5mp_server.exe",folder);
            if (!dir.isEmpty()) { folder = dir; scan(); }
        });
        refresh = button(2,3,"Atualizar",[this]{ scan(); });
        install = button(3,0,"Instalar pela Steam",[this]{
            if (confirm("Abrir a instalação do MW3 Dedicated Server (42750) na Steam? A instalação adiciona arquivos à biblioteca do jogo.") &&
                !QDesktopServices::openUrl(QUrl("steam://install/42750")))
                feedback->setText("Abra a Steam e procure Modern Warfare 3 - Dedicated Server em Ferramentas.");
        });
        g->addWidget(title = new QLineEdit("MW3 Brasil"),4,0,1,2);
        title->setMaxLength(63);
        title->setPlaceholderText("Nome da sala");
        g->addWidget(mode = new QComboBox,4,2,1,2);
        mode->setPlaceholderText("Modo de jogo (.dsr)");
        mode->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        g->addWidget(level = new QComboBox,5,0,1,2);
        const QStringList names{"Lockdown","Bootleg","Mission","Carbon","Dome","Downturn","Hardhat","Interchange",
            "Fallen","Bakaara","Resistance","Arkaden","Outpost","Seatown","Underground","Village"};
        const auto ids = maps();
        for (int i=0; i<ids.size(); ++i) level->addItem(names.at(i) + "  /  " + ids.at(i), ids.at(i));
        level->setCurrentIndex(level->findData("mp_dome"));
        button(5,2,"Aplicar mapa",[this]{ sendCommand("map " + level->currentData().toString()); });
        button(5,3,"Reiniciar rodada",[this]{ sendCommand("map_restart"); });
        launch = button(6,0,"Iniciar sala",[this]{ link(true); });
        launch->setObjectName("launch");
        attach = button(6,1,"Conectar",[this]{ link(false); });
        detach = button(6,2,"Desconectar",[this]{ unlinkServer(); });
        stop = button(6,3,"Encerrar sala",[this]{ sendCommand("quit"); });
        g->addWidget(message = new QLineEdit,7,0,1,3);
        message->setMaxLength(90);
        message->setPlaceholderText("Anúncio sem acentos, por exemplo, Servidor MW3 em teste");
        button(7,3,"Anunciar",[this]{ sendCommand("say " + message->text().trimmed()); });
        feedback = label(8,"Os controles de mapa e anúncio permitem copiar o comando se o console estiver indisponível.");
        summary = label(9,QString());
        summary->setStyleSheet("font-weight:600;color:#67e8d5;");
        g->addWidget(players = new QListWidget,10,0,1,4);
        g->setRowStretch(10,1);
        auto* hint = new QLabel("No console, digite status e copie o bloco do mapa até a última linha da lista.");
        hint->setWordWrap(true);
        g->addWidget(hint,11,0,1,3);
        button(11,3,"Ler status copiado",[this]{
            display(parseStatus(QApplication::clipboard()->text()), true);
        });
        const auto root = QSettings("HKEY_CURRENT_USER\\Software\\Valve\\Steam", QSettings::NativeFormat).value("SteamPath").toString();
        if (!root.isEmpty()) folder = QDir(root).filePath("steamapps/common/Call of Duty Modern Warfare 3");
        connect(&timer,&QTimer::timeout,this,[this]{ tick(); });
        clearData();
        scan();
    }
    friend bool testPanel(QString*);
};

inline void wire(QPushButton* b, QWidget* parent) {
    QObject::connect(b,&QPushButton::clicked,parent,[parent, panel = static_cast<ServerPanel*>(nullptr)]() mutable {
        if (!panel) panel = new ServerPanel(parent);
        panel->show();
        panel->raise();
        panel->activateWindow();
    });
}
}
