#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <pcap.h>

#include <QApplication>
#include <QMainWindow>
#include <QWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPushButton>
#include <QComboBox>
#include <QTableWidget>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QFileDialog>
#include <QFile>
#include <QMessageBox>
#include <QProcess>
#include <QDateTime>
#include <QMetaObject>
#include <QPointer>
#include <QSet>
#include <QTextStream>
#include <QVector>
#include <QStringList>
#include <QByteArray>

#include <atomic>
#include <thread>

namespace {
struct PlayerRow {
    QString ip;
    QString port;
    QString nickname;
    QString status;
    QString seen;
};

QString ipv4String(const u_char* p) {
    char buf[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, p, buf, sizeof(buf)))
        return {};
    return QString::fromLatin1(buf);
}

// Portas observadas na configuração atual do projeto.
// Isso identifica tráfego que usa essas portas; não confirma, por si só,
// que o endpoint remoto seja o host ou um jogador.
bool isTargetPort(quint16 p) {
    return p == 28960 || (p >= 27014 && p <= 27016);
}

QString quoteForNetsh(const QString& s) {
    QString v = s;
    v.remove('"');
    return v;
}
}

class MainWindow final : public QMainWindow {
public:
    MainWindow() {
        setWindowTitle("MW Lobby Admin Roni - C++");
        resize(1050, 650);
        setStyleSheet(R"(
            QMainWindow, QWidget { background:#111827; color:#e5e7eb; font-family:Segoe UI; font-size:10pt; }
            QPushButton, QComboBox, QLineEdit { background:#263449; border:1px solid #42536b; border-radius:6px; padding:8px; }
            QPushButton:hover { background:#344861; }
            QPushButton:disabled { color:#78869a; }
            QTableWidget { background:#172235; alternate-background-color:#1d2b40; gridline-color:#334155; border:1px solid #334155; }
            QHeaderView::section { background:#263449; padding:8px; border:0; }
        )");

        auto* root = new QWidget(this);
        auto* layout = new QVBoxLayout(root);
        auto* top = new QHBoxLayout();
        top->addWidget(new QLabel("Interface de rede:"));
        adapters_ = new QComboBox();
        adapters_->setMinimumWidth(420);
        top->addWidget(adapters_, 1);
        refreshButton_ = new QPushButton("Atualizar interfaces");
        top->addWidget(refreshButton_);
        layout->addLayout(top);

        auto* controls = new QHBoxLayout();
        startButton_ = new QPushButton("Iniciar captura");
        stopButton_ = new QPushButton("Parar captura");
        stopButton_->setEnabled(false);
        blockButton_ = new QPushButton("Bloquear IP");
        unblockButton_ = new QPushButton("Desbloquear IP");
        exportButton_ = new QPushButton("Exportar CSV");
        controls->addWidget(startButton_);
        controls->addWidget(stopButton_);
        controls->addWidget(blockButton_);
        controls->addWidget(unblockButton_);
        controls->addStretch();
        controls->addWidget(exportButton_);
        layout->addLayout(controls);

        auto* searchRow = new QHBoxLayout();
        searchRow->addWidget(new QLabel("Pesquisar:"));
        search_ = new QLineEdit();
        search_->setPlaceholderText("Filtrar por IP, porta ou nickname...");
        searchRow->addWidget(search_, 1);
        layout->addLayout(searchRow);

        table_ = new QTableWidget(0, 5);
        table_->setHorizontalHeaderLabels(
            {"Endpoint remoto (IP)", "Porta remota", "Nickname", "Status", "Última atividade"});
        table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_->setSelectionMode(QAbstractItemView::SingleSelection);
        table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table_->setAlternatingRowColors(true);
        layout->addWidget(table_, 1);

        status_ = new QLabel("Pronto. Selecione uma interface e inicie a captura.");
        layout->addWidget(status_);
        setCentralWidget(root);

        connect(refreshButton_, &QPushButton::clicked, this, [this] { loadAdapters(); });
        connect(startButton_, &QPushButton::clicked, this, [this] { startCapture(); });
        connect(stopButton_, &QPushButton::clicked, this, [this] { stopCapture(); });
        connect(blockButton_, &QPushButton::clicked, this, [this] { changeFirewall(true); });
        connect(unblockButton_, &QPushButton::clicked, this, [this] { changeFirewall(false); });
        connect(exportButton_, &QPushButton::clicked, this, [this] { exportCsv(); });
        connect(search_, &QLineEdit::textChanged, this, [this] { filterRows(); });

        loadAdapters();
    }

    ~MainWindow() override {
        stopCapture();
    }

private:
    QComboBox* adapters_{};
    QPushButton *refreshButton_{}, *startButton_{}, *stopButton_{},
                *blockButton_{}, *unblockButton_{}, *exportButton_{};
    QLineEdit* search_{};
    QTableWidget* table_{};
    QLabel* status_{};

    pcap_t* captureHandle_{};
    std::thread captureThread_;
    std::atomic_bool running_{false};
    QSet<QString> blocked_;

    void loadAdapters() {
        adapters_->clear();

        char errbuf[PCAP_ERRBUF_SIZE]{};
        pcap_if_t* allDevices = nullptr;

        if (pcap_findalldevs(&allDevices, errbuf) == -1) {
            status_->setText("Npcap: " + QString::fromLocal8Bit(errbuf));
            return;
        }

        for (auto* device = allDevices; device; device = device->next) {
            QString label = QString::fromLocal8Bit(device->name);
            if (device->description)
                label += " — " + QString::fromLocal8Bit(device->description);
            adapters_->addItem(label, QString::fromLocal8Bit(device->name));
        }

        pcap_freealldevs(allDevices);

        if (adapters_->count() == 0)
            status_->setText("Nenhuma interface encontrada. Verifique se o Npcap está instalado.");
    }

    void startCapture() {
        if (running_)
            return;

        if (adapters_->currentIndex() < 0) {
            QMessageBox::warning(this, "Npcap", "Nenhuma interface de rede disponível.");
            return;
        }

        const QByteArray device = adapters_->currentData().toString().toLocal8Bit();
        char errbuf[PCAP_ERRBUF_SIZE]{};

        captureHandle_ = pcap_open_live(device.constData(), 65536, 1, 1000, errbuf);
        if (!captureHandle_) {
            QMessageBox::critical(this, "Erro ao iniciar captura",
                                  QString::fromLocal8Bit(errbuf));
            return;
        }

        bpf_program filter{};
        const char* expression = "udp and (port 28960 or portrange 27014-27016)";

        if (pcap_compile(captureHandle_, &filter, expression, 1, PCAP_NETMASK_UNKNOWN) == 0) {
            if (pcap_setfilter(captureHandle_, &filter) != 0)
                status_->setText("Aviso: não foi possível aplicar o filtro BPF.");
            pcap_freecode(&filter);
        } else {
            status_->setText("Aviso: filtro BPF não aplicado; serão analisados os pacotes capturados.");
        }

        running_ = true;
        startButton_->setEnabled(false);
        stopButton_->setEnabled(true);
        adapters_->setEnabled(false);
        status_->setText("Capturando UDP nas portas 28960 e 27014–27016...");

        QPointer<MainWindow> self(this);
        captureThread_ = std::thread([this, self] {
            pcap_pkthdr* header = nullptr;
            const u_char* packet = nullptr;

            while (running_) {
                const int result = pcap_next_ex(captureHandle_, &header, &packet);

                if (result == 1 && header && packet) {
                    processPacket(header, packet, self);
                } else if (result == -1 || result == -2) {
                    break;
                }
            }
        });
    }

    void stopCapture() {
        if (!running_ && !captureThread_.joinable())
            return;

        running_ = false;

        if (captureHandle_)
            pcap_breakloop(captureHandle_);

        if (captureThread_.joinable())
            captureThread_.join();

        if (captureHandle_) {
            pcap_close(captureHandle_);
            captureHandle_ = nullptr;
        }

        if (startButton_)
            startButton_->setEnabled(true);
        if (stopButton_)
            stopButton_->setEnabled(false);
        if (adapters_)
            adapters_->setEnabled(true);
        if (status_)
            status_->setText("Captura parada.");
    }

    void processPacket(const pcap_pkthdr* header,
                       const u_char* packet,
                       QPointer<MainWindow> self) {
        // Primeira versão: Ethernet + IPv4 + UDP.
        // VLAN, IPv6, loopback e fragmentação IP ainda não são tratados.
        if (!header || !packet || header->caplen < 14 + 20)
            return;

        const quint16 etherType =
            (quint16(packet[12]) << 8) | quint16(packet[13]);

        if (etherType != 0x0800)
            return;

        constexpr int ethernetHeaderLength = 14;
        const u_char* ip = packet + ethernetHeaderLength;

        if ((ip[0] >> 4) != 4 || ip[9] != 17)
            return;

        const int ipHeaderLength = int(ip[0] & 0x0f) * 4;
        if (ipHeaderLength < 20 ||
            header->caplen < unsigned(ethernetHeaderLength + ipHeaderLength + 8))
            return;

        const quint16 ipTotalLength =
            (quint16(ip[2]) << 8) | quint16(ip[3]);

        if (ipTotalLength < ipHeaderLength + 8)
            return;

        // Ignora fragmentos IPv4: a remontagem ainda não está implementada.
        const quint16 fragmentField =
            (quint16(ip[6]) << 8) | quint16(ip[7]);
        if ((fragmentField & 0x3fff) != 0)
            return;

        const u_char* udp = ip + ipHeaderLength;

        const quint16 srcPort =
            (quint16(udp[0]) << 8) | quint16(udp[1]);
        const quint16 dstPort =
            (quint16(udp[2]) << 8) | quint16(udp[3]);

        const bool sourceIsGamePort = isTargetPort(srcPort);
        const bool destinationIsGamePort = isTargetPort(dstPort);

        // O filtro considera tráfego com uma das portas configuradas.
        // Se ambos os lados usam portas-alvo (ou nenhum usa), não é possível
        // determinar aqui qual lado é o endpoint remoto com segurança.
        if (sourceIsGamePort == destinationIsGamePort)
            return;

        const QString srcIp = ipv4String(ip + 12);
        const QString dstIp = ipv4String(ip + 16);

        // Se a porta de origem é a porta local do jogo, o remoto é o destino.
        // Se a porta de destino é a porta local do jogo, o remoto é a origem.
        const QString remoteIp = sourceIsGamePort ? dstIp : srcIp;
        const quint16 remotePort = sourceIsGamePort ? dstPort : srcPort;

        const quint16 udpLength =
            (quint16(udp[4]) << 8) | quint16(udp[5]);

        if (udpLength < 8)
            return;

        const int declaredUdpPayload = int(udpLength - 8);
        const int declaredIpPayload = int(ipTotalLength - ipHeaderLength - 8);
        const int capturedPayload =
            int(header->caplen) - (ethernetHeaderLength + ipHeaderLength + 8);

        if (capturedPayload < 0)
            return;

        const int payloadLength =
            qMin(declaredUdpPayload, qMin(declaredIpPayload, capturedPayload));

        Q_UNUSED(payloadLength);

        // Não inferimos nickname de bytes arbitrários.
        // O protocolo MW2/MW3 precisa de decodificadores validados.
        const QString nickname;

        const QString port = QString::number(remotePort);
        const QString time =
            QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss");

        if (!self)
            return;

        QMetaObject::invokeMethod(
            self,
            [self, remoteIp, port, nickname, time] {
                if (!self)
                    return;
                self->upsertRow(remoteIp, port, nickname, time);
            },
            Qt::QueuedConnection);
    }

    void upsertRow(const QString& ip,
                   const QString& port,
                   const QString& nickname,
                   const QString& time) {
        int row = -1;

        for (int i = 0; i < table_->rowCount(); ++i) {
            if (table_->item(i, 0) && table_->item(i, 1) &&
                table_->item(i, 0)->text() == ip &&
                table_->item(i, 1)->text() == port) {
                row = i;
                break;
            }
        }

        if (row < 0) {
            row = table_->rowCount();
            table_->insertRow(row);
        }

        const QString status = blocked_.contains(ip) ? "Bloqueado" : "Observado";
        QString shownNickname = nickname;

        if (shownNickname.isEmpty()) {
            shownNickname = (table_->item(row, 2) && !table_->item(row, 2)->text().isEmpty())
                                ? table_->item(row, 2)->text()
                                : QStringLiteral("Não identificado");
        }

        const QString values[] = {ip, port, shownNickname, status, time};

        for (int column = 0; column < 5; ++column) {
            if (!table_->item(row, column))
                table_->setItem(row, column, new QTableWidgetItem());
            table_->item(row, column)->setText(values[column]);
        }

        filterRows();
        status_->setText(
            QString("Endpoints remotos observados: %1").arg(table_->rowCount()));
    }

    QString selectedIp() const {
        const int row = table_->currentRow();
        return row >= 0 && table_->item(row, 0)
                   ? table_->item(row, 0)->text()
                   : QString();
    }

    void changeFirewall(bool block) {
        const QString ip = selectedIp();

        if (ip.isEmpty()) {
            QMessageBox::information(
                this, "Seleção", "Selecione uma linha da tabela primeiro.");
            return;
        }

        const QString action = block ? "bloquear" : "desbloquear";
        if (QMessageBox::question(
                this, "Confirmar",
                QString("Deseja %1 o IP %2 no Firewall do Windows?")
                    .arg(action, ip)) != QMessageBox::Yes) {
            return;
        }

        const QString rule = "MWLobbyAdmin_" + ip;
        QStringList args;

        if (block) {
            args << "advfirewall" << "firewall" << "add" << "rule"
                 << ("name=" + quoteForNetsh(rule))
                 << "dir=in" << "action=block"
                 << ("remoteip=" + ip) << "enable=yes";
        } else {
            args << "advfirewall" << "firewall" << "delete" << "rule"
                 << ("name=" + quoteForNetsh(rule));
        }

        QProcess process;
        process.start("netsh", args);
        process.waitForFinished(10000);

        if (process.exitStatus() != QProcess::NormalExit ||
            process.exitCode() != 0) {
            QMessageBox::warning(
                this, "Firewall",
                "Não foi possível alterar o Firewall. Execute o programa como administrador.\n" +
                    QString::fromLocal8Bit(process.readAllStandardError()));
            return;
        }

        if (block)
            blocked_.insert(ip);
        else
            blocked_.remove(ip);

        for (int i = 0; i < table_->rowCount(); ++i) {
            if (table_->item(i, 0) && table_->item(i, 0)->text() == ip)
                table_->item(i, 3)->setText(block ? "Bloqueado" : "Observado");
        }
    }

    void exportCsv() {
        const QString path = QFileDialog::getSaveFileName(
            this, "Exportar CSV", "mw-lobby-endpoints.csv", "CSV (*.csv)");

        if (path.isEmpty())
            return;

        QFile file(path);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QMessageBox::warning(this, "CSV", "Não foi possível criar o arquivo.");
            return;
        }

        QTextStream out(&file);
        out << "IP remoto,Porta remota,Nickname,Status,Ultima atividade\n";

        for (int row = 0; row < table_->rowCount(); ++row) {
            QStringList fields;

            for (int column = 0; column < 5; ++column) {
                const QString value = table_->item(row, column)
                                          ? table_->item(row, column)->text()
                                          : QString();
                fields << ('"' + QString(value).replace('"', "\"\"") + '"');
            }

            out << fields.join(',') << '\n';
        }

        QMessageBox::information(this, "CSV", "Arquivo exportado com sucesso.");
    }

    void filterRows() {
        const QString term = search_->text().trimmed();

        for (int row = 0; row < table_->rowCount(); ++row) {
            bool matches = term.isEmpty();

            for (int column = 0; column < 5 && !matches; ++column) {
                if (table_->item(row, column))
                    matches = table_->item(row, column)->text().contains(
                        term, Qt::CaseInsensitive);
            }

            table_->setRowHidden(row, !matches);
        }
    }
};

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    MainWindow window;
    window.show();
    return app.exec();
}
