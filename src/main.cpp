#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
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
#include <QMap>
#include <QTextStream>
#include <QStringList>
#include <QByteArray>
#include <QGroupBox>
#include <QSpinBox>
#include <QAbstractItemView>

#include <atomic>
#include <thread>
#include <cstdint>

namespace {

struct EndpointStats {
    quint64 packetsIn  = 0;
    quint64 packetsOut = 0;
    QString lastSeen;
};

QString ipv4String(const u_char* p) {
    char buf[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, p, buf, sizeof(buf)))
        return {};
    return QString::fromLatin1(buf);
}

// Portas observadas. Identifica tráfego nessas portas; não confirma por si
// só que o endpoint remoto seja host ou jogador.
bool isTargetPort(quint16 p) {
    return p == 28960 || (p >= 27014 && p <= 27016);
}

QString quoteForNetsh(const QString& s) {
    QString v = s;
    v.remove('"');
    return v;
}

// --- Force Host externo (sem injeção de DLL) ---

DWORD findProcessId(const QString& processName) {
    const QString name = processName.trimmed().toLower();
    if (name.isEmpty())
        return 0;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return 0;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);

    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            const QString exe = QString::fromWCharArray(pe.szExeFile).toLower();
            if (exe == name) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }

    CloseHandle(snap);
    return pid;
}

bool writeProcessUInt32(DWORD pid, uintptr_t address, quint32 value) {
    if (pid == 0)
        return false;

    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
                           FALSE, pid);
    if (!h)
        return false;

    SIZE_T written = 0;
    const BOOL ok = WriteProcessMemory(h, reinterpret_cast<LPVOID>(address),
                                       &value, sizeof(value), &written);
    CloseHandle(h);
    return ok && written == sizeof(value);
}

bool readProcessUInt32(DWORD pid, uintptr_t address, quint32* out) {
    if (pid == 0 || !out)
        return false;

    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_OPERATION, FALSE, pid);
    if (!h)
        return false;

    SIZE_T read = 0;
    const BOOL ok = ReadProcessMemory(h, reinterpret_cast<LPCVOID>(address),
                                      out, sizeof(*out), &read);
    CloseHandle(h);
    return ok && read == sizeof(*out);
}

}  // namespace

class MainWindow final : public QMainWindow {
public:
    MainWindow() {
        setWindowTitle("MW Lobby Admin Roni - C++");
        resize(1180, 720);
        setStyleSheet(R"(
            QMainWindow, QWidget { background:#111827; color:#e5e7eb; font-family:Segoe UI; font-size:10pt; }
            QPushButton, QComboBox, QLineEdit, QSpinBox { background:#263449; border:1px solid #42536b; border-radius:6px; padding:8px; }
            QPushButton:hover { background:#344861; }
            QPushButton:disabled { color:#78869a; }
            QTableWidget { background:#172235; alternate-background-color:#1d2b40; gridline-color:#334155; border:1px solid #334155; }
            QHeaderView::section { background:#263449; padding:8px; border:0; }
            QGroupBox { border:1px solid #334155; border-radius:8px; margin-top:10px; padding-top:12px; }
            QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; }
        )");

        auto* root = new QWidget(this);
        auto* layout = new QVBoxLayout(root);

        // --- Interface de rede ---
        auto* top = new QHBoxLayout();
        top->addWidget(new QLabel("Interface de rede:"));
        adapters_ = new QComboBox();
        adapters_->setMinimumWidth(420);
        top->addWidget(adapters_, 1);
        refreshButton_ = new QPushButton("Atualizar interfaces");
        top->addWidget(refreshButton_);
        layout->addLayout(top);

        // --- Controles de captura e firewall ---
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

        // --- Force Host (externo, sem DLL) ---
        auto* fhBox = new QGroupBox("Force Host (externo — sem injeção de DLL)");
        auto* fhLayout = new QHBoxLayout(fhBox);

        fhLayout->addWidget(new QLabel("Processo:"));
        processNameEdit_ = new QLineEdit("iw4mp.exe");
        processNameEdit_->setMaximumWidth(140);
        processNameEdit_->setToolTip("Nome do executável do multiplayer (ex.: iw4mp.exe)");
        fhLayout->addWidget(processNameEdit_);

        fhLayout->addWidget(new QLabel("Offset (hex):"));
        offsetEdit_ = new QLineEdit("133A5A4");
        offsetEdit_->setMaximumWidth(120);
        offsetEdit_->setToolTip(
            "Endereço absoluto ou relativo usado pelo Force Host antigo.\n"
            "O valor padrão vem do projeto MW2-Force-Host e é específico de uma versão antiga.\n"
            "Atualize conforme a sua versão do jogo.");
        fhLayout->addWidget(offsetEdit_);

        fhLayout->addWidget(new QLabel("Valor:"));
        forceValueSpin_ = new QSpinBox();
        forceValueSpin_->setRange(0, 255);
        forceValueSpin_->setValue(1);
        forceValueSpin_->setMaximumWidth(70);
        forceValueSpin_->setToolTip("Valor escrito no offset (1 = forçar host no projeto original)");
        fhLayout->addWidget(forceValueSpin_);

        forceHostButton_ = new QPushButton("Ativar Force Host");
        forceHostButton_->setCheckable(true);
        fhLayout->addWidget(forceHostButton_);

        forceHostStatus_ = new QLabel("Inativo");
        forceHostStatus_->setMinimumWidth(180);
        fhLayout->addWidget(forceHostStatus_);
        fhLayout->addStretch();
        layout->addWidget(fhBox);

        // --- Pesquisa ---
        auto* searchRow = new QHBoxLayout();
        searchRow->addWidget(new QLabel("Pesquisar:"));
        search_ = new QLineEdit();
        search_->setPlaceholderText("Filtrar por IP, porta ou status...");
        searchRow->addWidget(search_, 1);
        layout->addLayout(searchRow);

        // --- Tabela melhorada ---
        // Colunas: IP | Porta | Pacotes (in/out) | Direção | Status | Última atividade
        table_ = new QTableWidget(0, 6);
        table_->setHorizontalHeaderLabels(
            {"Endpoint remoto (IP)", "Porta", "Pacotes (in / out)", "Direção",
             "Status", "Última atividade"});
        table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_->setSelectionMode(QAbstractItemView::SingleSelection);
        table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table_->setAlternatingRowColors(true);
        table_->setSortingEnabled(true);
        layout->addWidget(table_, 1);

        status_ = new QLabel(
            "Pronto. Selecione uma interface e inicie a captura. "
            "Force Host é externo (WriteProcessMemory) e não injeta DLL.");
        layout->addWidget(status_);
        setCentralWidget(root);

        // Conexões
        connect(refreshButton_, &QPushButton::clicked, this, [this] { loadAdapters(); });
        connect(startButton_, &QPushButton::clicked, this, [this] { startCapture(); });
        connect(stopButton_, &QPushButton::clicked, this, [this] { stopCapture(); });
        connect(blockButton_, &QPushButton::clicked, this, [this] { changeFirewall(true); });
        connect(unblockButton_, &QPushButton::clicked, this, [this] { changeFirewall(false); });
        connect(exportButton_, &QPushButton::clicked, this, [this] { exportCsv(); });
        connect(search_, &QLineEdit::textChanged, this, [this] { filterRows(); });
        connect(forceHostButton_, &QPushButton::toggled, this, [this](bool on) {
            if (on)
                startForceHost();
            else
                stopForceHost();
        });

        loadAdapters();
    }

    ~MainWindow() override {
        stopForceHost();
        stopCapture();
    }

private:
    QComboBox* adapters_{};
    QPushButton *refreshButton_{}, *startButton_{}, *stopButton_{},
                *blockButton_{}, *unblockButton_{}, *exportButton_{},
                *forceHostButton_{};
    QLineEdit *search_{}, *processNameEdit_{}, *offsetEdit_{};
    QSpinBox* forceValueSpin_{};
    QLabel *status_{}, *forceHostStatus_{};
    QTableWidget* table_{};

    pcap_t* captureHandle_{};
    std::thread captureThread_;
    std::atomic_bool running_{false};
    QSet<QString> blocked_;

    // key = "ip:port"
    QMap<QString, EndpointStats> stats_;

    // Force Host
    std::atomic_bool forceHostRunning_{false};
    std::thread forceHostThread_;

    void loadAdapters() {
        adapters_->clear();
        char errbuf[PCAP_ERRBUF_SIZE]{};
        pcap_if_t* allDevices = nullptr;

        if (pcap_findalldevs(&allDevices, errbuf) == -1) {
            status_->setText(
                QString("Erro ao listar interfaces: %1").arg(QString::fromLocal8Bit(errbuf)));
            return;
        }

        for (pcap_if_t* d = allDevices; d; d = d->next) {
            QString name = QString::fromLocal8Bit(d->name);
            QString desc = d->description
                               ? QString::fromLocal8Bit(d->description)
                               : name;
            adapters_->addItem(desc, name);
        }

        pcap_freealldevs(allDevices);

        if (adapters_->count() == 0)
            status_->setText("Nenhuma interface encontrada. Verifique se o Npcap está instalado.");
        else
            status_->setText(QString("%1 interface(s) disponível(is).").arg(adapters_->count()));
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
            status_->setText(
                "Aviso: filtro BPF não aplicado; serão analisados os pacotes capturados.");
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
        // Ethernet + IPv4 + UDP. VLAN, IPv6, loopback e fragmentação não tratados.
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

        // Ignora fragmentos IPv4.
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

        // Só processa quando exatamente um dos lados usa porta de jogo.
        if (sourceIsGamePort == destinationIsGamePort)
            return;

        const QString srcIp = ipv4String(ip + 12);
        const QString dstIp = ipv4String(ip + 16);

        // sourceIsGamePort == true  → pacote saindo do nosso jogo  → remoto = destino
        // sourceIsGamePort == false → pacote entrando no nosso jogo → remoto = origem
        const QString remoteIp   = sourceIsGamePort ? dstIp : srcIp;
        const quint16 remotePort = sourceIsGamePort ? dstPort : srcPort;
        const bool isOutgoing    = sourceIsGamePort;  // true = nós enviamos

        const QString port = QString::number(remotePort);
        const QString time =
            QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss");

        if (!self)
            return;

        QMetaObject::invokeMethod(
            self,
            [self, remoteIp, port, isOutgoing, time] {
                if (!self)
                    return;
                self->upsertRow(remoteIp, port, isOutgoing, time);
            },
            Qt::QueuedConnection);
    }

    void upsertRow(const QString& ip,
                   const QString& port,
                   bool isOutgoing,
                   const QString& time) {
        const QString key = ip + ":" + port;

        EndpointStats& st = stats_[key];
        if (isOutgoing)
            ++st.packetsOut;
        else
            ++st.packetsIn;
        st.lastSeen = time;

        // Localiza ou cria a linha
        int row = -1;
        for (int i = 0; i < table_->rowCount(); ++i) {
            if (table_->item(i, 0) && table_->item(i, 1) &&
                table_->item(i, 0)->text() == ip &&
                table_->item(i, 1)->text() == port) {
                row = i;
                break;
            }
        }

        const bool sortingWasEnabled = table_->isSortingEnabled();
        table_->setSortingEnabled(false);

        if (row < 0) {
            row = table_->rowCount();
            table_->insertRow(row);
        }

        const QString status = blocked_.contains(ip) ? "Bloqueado" : "Observado";
        const QString packets =
            QString("%1 / %2").arg(st.packetsIn).arg(st.packetsOut);

        QString direction;
        if (st.packetsIn > 0 && st.packetsOut > 0)
            direction = "Bidirecional";
        else if (st.packetsOut > 0)
            direction = "Saída";
        else
            direction = "Entrada";

        const QString values[] = {ip, port, packets, direction, status, time};

        for (int column = 0; column < 6; ++column) {
            if (!table_->item(row, column))
                table_->setItem(row, column, new QTableWidgetItem());
            table_->item(row, column)->setText(values[column]);

            // Ordenação numérica para a coluna de pacotes (usa total)
            if (column == 2)
                table_->item(row, column)->setData(
                    Qt::UserRole, qint64(st.packetsIn + st.packetsOut));
        }

        table_->setSortingEnabled(sortingWasEnabled);
        filterRows();
        status_->setText(
            QString("Endpoints remotos observados: %1").arg(table_->rowCount()));
    }

    QString selectedIp() const {
        const auto rows = table_->selectionModel()->selectedRows();
        if (rows.isEmpty())
            return {};
        const int row = rows.first().row();
        if (!table_->item(row, 0))
            return {};
        return table_->item(row, 0)->text();
    }

    void changeFirewall(bool block) {
        const QString ip = selectedIp();
        if (ip.isEmpty()) {
            QMessageBox::information(this, "Firewall",
                                     "Selecione um endpoint na tabela.");
            return;
        }

        const QString action = block ? "bloquear" : "desbloquear";
        if (QMessageBox::question(
                this, "Confirmar",
                QString("Deseja %1 o IP %2 no Firewall do Windows?")
                    .arg(action, ip)) != QMessageBox::Yes) {
            return;
        }

        const QString ruleName =
            QString("MWLobbyAdmin_Block_%1").arg(ip);
        QStringList args;

        if (block) {
            // Remove regra antiga se existir e cria nova de entrada
            QProcess::execute("netsh",
                              {"advfirewall", "firewall", "delete", "rule",
                               QString("name=%1").arg(quoteForNetsh(ruleName))});
            args = {"advfirewall", "firewall", "add", "rule",
                    QString("name=%1").arg(quoteForNetsh(ruleName)),
                    "dir=in", "action=block",
                    QString("remoteip=%1").arg(ip),
                    "enable=yes"};
        } else {
            args = {"advfirewall", "firewall", "delete", "rule",
                    QString("name=%1").arg(quoteForNetsh(ruleName))};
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
                table_->item(i, 4)->setText(block ? "Bloqueado" : "Observado");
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
        out << "IP remoto,Porta,Pacotes entrada,Pacotes saida,Direcao,Status,Ultima atividade\n";

        for (int row = 0; row < table_->rowCount(); ++row) {
            QStringList fields;
            for (int column = 0; column < 6; ++column) {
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

            for (int column = 0; column < 6 && !matches; ++column) {
                if (table_->item(row, column))
                    matches = table_->item(row, column)->text().contains(
                        term, Qt::CaseInsensitive);
            }

            table_->setRowHidden(row, !matches);
        }
    }

    // ---------- Force Host externo ----------

    uintptr_t parseOffset() const {
        QString s = offsetEdit_->text().trimmed();
        if (s.startsWith("0x", Qt::CaseInsensitive))
            s = s.mid(2);

        bool ok = false;
        const quint64 v = s.toULongLong(&ok, 16);
        if (!ok)
            return 0;
        return static_cast<uintptr_t>(v);
    }

    void startForceHost() {
        const QString procName = processNameEdit_->text().trimmed();
        if (procName.isEmpty()) {
            forceHostButton_->setChecked(false);
            QMessageBox::warning(this, "Force Host",
                                 "Informe o nome do processo (ex.: iw4mp.exe).");
            return;
        }

        const uintptr_t offset = parseOffset();
        if (offset == 0) {
            forceHostButton_->setChecked(false);
            QMessageBox::warning(this, "Force Host",
                                 "Offset inválido. Use valor hexadecimal (ex.: 133A5A4).");
            return;
        }

        const DWORD pid = findProcessId(procName);
        if (pid == 0) {
            forceHostButton_->setChecked(false);
            forceHostStatus_->setText("Processo não encontrado");
            QMessageBox::warning(
                this, "Force Host",
                QString("Processo \"%1\" não está em execução.\n"
                        "Inicie o multiplayer e tente novamente.")
                    .arg(procName));
            return;
        }

        // Testa se conseguimos abrir o processo
        HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
                               FALSE, pid);
        if (!h) {
            forceHostButton_->setChecked(false);
            forceHostStatus_->setText("Sem permissão");
            QMessageBox::warning(
                this, "Force Host",
                "Não foi possível abrir o processo.\n"
                "Execute este programa como Administrador.");
            return;
        }
        CloseHandle(h);

        forceHostRunning_ = true;
        forceHostButton_->setText("Desativar Force Host");
        forceHostStatus_->setText(QString("Ativo (PID %1)").arg(pid));

        const quint32 value = static_cast<quint32>(forceValueSpin_->value());
        const QString nameCopy = procName;

        forceHostThread_ = std::thread([this, nameCopy, offset, value] {
            while (forceHostRunning_) {
                const DWORD pid = findProcessId(nameCopy);
                if (pid != 0) {
                    // Lógica do projeto original: escreve o valor no
                    // (ReadInteger(host) + 12). Aqui aplicamos as duas formas:
                    // 1) escrita direta no offset
                    // 2) leitura do ponteiro + escrita em +12 (como o tool antigo)
                    writeProcessUInt32(pid, offset, value);

                    quint32 hostPtr = 0;
                    if (readProcessUInt32(pid, offset, &hostPtr) && hostPtr != 0) {
                        writeProcessUInt32(pid, static_cast<uintptr_t>(hostPtr) + 12, value);
                    }
                }

                // Intervalo curto como no timer do projeto original
                for (int i = 0; i < 10 && forceHostRunning_; ++i)
                    Sleep(50);
            }
        });
    }

    void stopForceHost() {
        forceHostRunning_ = false;
        if (forceHostThread_.joinable())
            forceHostThread_.join();

        if (forceHostButton_) {
            forceHostButton_->setChecked(false);
            forceHostButton_->setText("Ativar Force Host");
        }
        if (forceHostStatus_)
            forceHostStatus_->setText("Inativo");
    }
};

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    MainWindow window;
    window.show();
    return app.exec();
}
