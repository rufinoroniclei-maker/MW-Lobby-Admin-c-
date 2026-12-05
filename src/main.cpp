#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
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
#include <QCheckBox>
#include <QRegularExpression>
#include <QTimer>

#include <atomic>
#include <thread>
#include <cstdint>
#include <vector>
#include <cstring>
#include <algorithm>
#include <optional>

#pragma comment(lib, "psapi.lib")

namespace {

enum class GameKind { Unknown, MW2, MW3 };

struct EndpointStats {
    quint64 packetsIn = 0;
    quint64 packetsOut = 0;
    QString lastSeen;
    QString nick;
};

QString ipv4String(const u_char* p) {
    char buf[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, p, buf, sizeof(buf)))
        return {};
    return QString::fromLatin1(buf);
}

QString quoteForNetsh(const QString& s) {
    QString v = s;
    v.remove('"');
    return v;
}

// ---- Portas por jogo ----
bool isMw2Port(quint16 p) {
    return (p >= 28960 && p <= 29050) || (p >= 27014 && p <= 27016);
}
bool isMw3Port(quint16 p) {
    // 3074 padrao; faixa expandida + portas comuns de peer/VPN vistas no seu CSV (30000+)
    return (p >= 3074 && p <= 3200) || (p >= 30000 && p <= 30150);
}
bool isTargetPort(quint16 p, GameKind game) {
    if (game == GameKind::MW2)
        return isMw2Port(p) || (p >= 30000 && p <= 30150);
    if (game == GameKind::MW3)
        return isMw3Port(p);
    // auto: aceita ambos
    return isMw2Port(p) || isMw3Port(p);
}

const char* bpfForGame(GameKind game) {
    // Captura ampla o suficiente para lobby + peers
    if (game == GameKind::MW2)
        return "udp and (portrange 28960-29050 or portrange 27014-27016 or portrange 30000-30150)";
    if (game == GameKind::MW3)
        return "udp and (portrange 3074-3200 or portrange 30000-30150)";
    return "udp and (portrange 28960-29050 or portrange 3074-3200 or "
           "portrange 27014-27016 or portrange 30000-30150)";
}

// ---- Processo ----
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
            if (QString::fromWCharArray(pe.szExeFile).toLower() == name) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

GameKind detectGame(QString* processNameOut = nullptr) {
    if (findProcessId(QStringLiteral("iw4mp.exe"))) {
        if (processNameOut)
            *processNameOut = QStringLiteral("iw4mp.exe");
        return GameKind::MW2;
    }
    if (findProcessId(QStringLiteral("iw5mp.exe"))) {
        if (processNameOut)
            *processNameOut = QStringLiteral("iw5mp.exe");
        return GameKind::MW3;
    }
    return GameKind::Unknown;
}

bool isProcess64Bit(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return true;
    BOOL wow64 = FALSE;
    if (IsWow64Process(h, &wow64)) {
        CloseHandle(h);
        return !wow64;
    }
    CloseHandle(h);
    return true;
}

bool writeProcessUInt32(DWORD pid, uintptr_t address, quint32 value) {
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
    if (!h)
        return false;
    SIZE_T written = 0;
    const BOOL ok = WriteProcessMemory(h, reinterpret_cast<LPVOID>(address), &value, sizeof(value), &written);
    CloseHandle(h);
    return ok && written == sizeof(value);
}

bool readProcessUInt32(DWORD pid, uintptr_t address, quint32* out) {
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_OPERATION, FALSE, pid);
    if (!h)
        return false;
    SIZE_T n = 0;
    const BOOL ok = ReadProcessMemory(h, reinterpret_cast<LPCVOID>(address), out, sizeof(*out), &n);
    CloseHandle(h);
    return ok && n == sizeof(*out);
}

bool readProcessUInt64(DWORD pid, uintptr_t address, quint64* out) {
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_OPERATION, FALSE, pid);
    if (!h)
        return false;
    SIZE_T n = 0;
    const BOOL ok = ReadProcessMemory(h, reinterpret_cast<LPCVOID>(address), out, sizeof(*out), &n);
    CloseHandle(h);
    return ok && n == sizeof(*out);
}

bool readProcessPointer(DWORD pid, uintptr_t address, uintptr_t* out) {
    quint64 v = 0;
    if (!readProcessUInt64(pid, address, &v))
        return false;
    *out = static_cast<uintptr_t>(v);
    return true;
}

// ---- Nick: apenas ASCII de gamertag ----
QString stripColorCodes(const QString& name) {
    QString out = name;
    static const QRegularExpression re(QStringLiteral("\\^[0-9]"));
    out.replace(re, QString());
    return out.trimmed();
}

bool isPlausibleNick(const QString& s) {
    if (s.size() < 3 || s.size() > 18)
        return false;

    static const char* blocked[] = {
        "disconnect", "connect", "partystate", "memberjoin", "endlobby",
        "notpresent", "server", "client", "host", "steam", "error",
        "true", "false", "lobby", "party", "timeout", "update", nullptr
    };
    const QString low = s.toLower();
    for (int i = 0; blocked[i]; ++i) {
        if (low == QLatin1String(blocked[i]) || low.contains(QLatin1String(blocked[i])))
            return false;
    }

    int letters = 0, digits = 0, other = 0;
    for (const QChar& c : s) {
        const ushort u = c.unicode();
        // SOMENTE ASCII imprimivel - elimina "f->> qAa" binario
        if (u < 0x20 || u > 0x7E)
            return false;
        if ((u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z'))
            ++letters;
        else if (u >= '0' && u <= '9')
            ++digits;
        else if (u == '_' || u == '-' || u == '.' || u == ' ')
            ;
        else
            ++other;
    }
    if (letters < 3)
        return false;
    if (other > 2)
        return false;
    if (digits >= letters && digits >= 4)
        return false;
    // rejeita quase-hex
    int hexLetters = 0;
    for (const QChar& c : s) {
        const QChar l = c.toLower();
        if ((l >= QLatin1Char('a') && l <= QLatin1Char('f')) || c.isDigit())
            ++hexLetters;
    }
    if (hexLetters == s.size() && s.size() >= 6)
        return false;
    return true;
}

std::optional<QString> readCStringAscii(const u_char* data, int len, int offset, int maxLen = 18) {
    if (offset < 0 || offset >= len)
        return std::nullopt;
    int end = offset;
    while (end < len && end - offset < maxLen && data[end] >= 0x20 && data[end] <= 0x7E)
        ++end;
    if (end < len && data[end] != 0)
        return std::nullopt; // exige null-terminated
    const int n = end - offset;
    if (n < 3)
        return std::nullopt;
    QString s = QString::fromLatin1(reinterpret_cast<const char*>(data + offset), n);
    s = stripColorCodes(s);
    if (!isPlausibleNick(s))
        return std::nullopt;
    return s;
}

bool looksLikePartyPayload(const u_char* payload, int payloadLen) {
    if (!payload || payloadLen < 12)
        return false;
    if (payload[0] == 0xFF && payload[1] == 0xFF && payload[2] == 0xFF && payload[3] == 0xFF)
        return true;
    QByteArray all(reinterpret_cast<const char*>(payload), qMin(payloadLen, 256));
    if (all.contains("partystate") || all.contains("memberJoin") || all.contains("party"))
        return true;
    return false;
}

QStringList extractNicksFromPayload(const u_char* payload, int payloadLen) {
    QStringList found;
    if (!payload || payloadLen < 12)
        return found;
    if (!looksLikePartyPayload(payload, payloadLen) && payloadLen < 80)
        return found;

    QSet<QString> unique;
    auto add = [&](const QString& s) {
        if (!unique.contains(s)) {
            unique.insert(s);
            found.append(s);
        }
    };

    // OOB
    if (payload[0] == 0xFF && payload[1] == 0xFF && payload[2] == 0xFF && payload[3] == 0xFF) {
        for (int i = 4; i + 4 < payloadLen; ++i) {
            if (auto n = readCStringAscii(payload, payloadLen, i))
                add(*n);
        }
    }

    // Layout AlicanC: [id 0..18][3 bytes][name\0]
    for (int i = 0; i + 8 < payloadLen; ++i) {
        if (payload[i] > 18)
            continue;
        if (payload[i + 4] < 0x41 || payload[i + 4] > 0x7A) // nome deve comecar com letra-ish
            continue;
        if (auto n = readCStringAscii(payload, payloadLen, i + 4))
            add(*n);
    }

    while (found.size() > 18)
        found.removeLast();
    return found;
}

// ---- Scan de nomes na memoria do processo (fallback) ----
QStringList scanProcessForNicks(DWORD pid) {
    QStringList found;
    if (!pid)
        return found;

    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h)
        h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return found;

    QSet<QString> unique;
    MEMORY_BASIC_INFORMATION mbi{};
    uintptr_t addr = 0;
    std::vector<char> buf;

    while (VirtualQueryEx(h, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi))) {
        const bool okRegion =
            mbi.State == MEM_COMMIT &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                            PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY)) &&
            !(mbi.Protect & PAGE_GUARD);

        if (okRegion && mbi.RegionSize >= 64 && mbi.RegionSize <= 8 * 1024 * 1024) {
            buf.resize(static_cast<size_t>(mbi.RegionSize));
            SIZE_T got = 0;
            if (ReadProcessMemory(h, mbi.BaseAddress, buf.data(), buf.size(), &got) && got > 32) {
                for (size_t i = 0; i + 4 < got; ++i) {
                    if (buf[i] < 0x41 || buf[i] > 0x7A)
                        continue;
                    size_t end = i;
                    while (end < got && end - i < 18 &&
                           buf[end] >= 0x20 && buf[end] <= 0x7E)
                        ++end;
                    if (end >= got || buf[end] != 0)
                        continue;
                    const int n = static_cast<int>(end - i);
                    if (n < 3)
                        continue;
                    QString s = stripColorCodes(
                        QString::fromLatin1(buf.data() + i, n));
                    if (!isPlausibleNick(s))
                        continue;
                    if (!unique.contains(s)) {
                        unique.insert(s);
                        found.append(s);
                    }
                    if (found.size() >= 24)
                        break;
                    i = end;
                }
            }
        }
        if (found.size() >= 24)
            break;
        const uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= addr)
            break;
        addr = next;
    }
    CloseHandle(h);
    return found;
}

// ---- Pattern scan ----
std::vector<int> parsePattern(const QString& patternText) {
    std::vector<int> out;
    QString cleaned = patternText;
    cleaned.replace(',', ' ');
    cleaned.replace(':', ' ');
    for (const QString& t0 : cleaned.simplified().split(' ', Qt::SkipEmptyParts)) {
        QString t = t0.trimmed();
        if (t.startsWith(QLatin1String("0x"), Qt::CaseInsensitive))
            t = t.mid(2);
        if (t == QLatin1String("??") || t == QLatin1String("?") || t == QLatin1String("**")) {
            out.push_back(-1);
            continue;
        }
        if (t.size() > 2)
            continue;
        bool ok = false;
        const int v = t.toInt(&ok, 16);
        if (!ok || v < 0 || v > 255)
            continue;
        out.push_back(v);
    }
    return out;
}

bool matchPatternAt(const uint8_t* data, size_t len, const std::vector<int>& pattern) {
    if (len < pattern.size())
        return false;
    for (size_t j = 0; j < pattern.size(); ++j) {
        if (pattern[j] >= 0 && data[j] != static_cast<uint8_t>(pattern[j]))
            return false;
    }
    return true;
}

uintptr_t scanRegion(HANDLE hProcess, uintptr_t base, size_t size, const std::vector<int>& pattern) {
    if (pattern.empty() || size < pattern.size())
        return 0;
    constexpr size_t kChunk = 256 * 1024;
    std::vector<uint8_t> buffer(kChunk + pattern.size());
    size_t offset = 0;
    while (offset < size) {
        const size_t toRead = (std::min)(kChunk + pattern.size(), size - offset);
        SIZE_T bytesRead = 0;
        if (!ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(base + offset),
                               buffer.data(), toRead, &bytesRead) ||
            bytesRead < pattern.size()) {
            offset += kChunk;
            continue;
        }
        for (size_t i = 0; i + pattern.size() <= bytesRead; ++i) {
            if (matchPatternAt(buffer.data() + i, bytesRead - i, pattern))
                return base + offset + i;
        }
        offset += (bytesRead > pattern.size()) ? (bytesRead - pattern.size() + 1) : kChunk;
    }
    return 0;
}

uintptr_t scanProcessReadable(DWORD pid, const std::vector<int>& pattern, uintptr_t* moduleBaseOut) {
    if (!pid || pattern.empty())
        return 0;
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h)
        h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return 0;

    uintptr_t moduleBase = 0;
    size_t moduleSize = 0;
    HMODULE mods[1]{};
    DWORD needed = 0;
    if (EnumProcessModules(h, mods, sizeof(mods), &needed) && needed >= sizeof(HMODULE)) {
        MODULEINFO mi{};
        if (GetModuleInformation(h, mods[0], &mi, sizeof(mi))) {
            moduleBase = reinterpret_cast<uintptr_t>(mi.lpBaseOfDll);
            moduleSize = mi.SizeOfImage;
        }
    }
    if (moduleBaseOut)
        *moduleBaseOut = moduleBase;

    if (moduleBase && moduleSize) {
        if (const uintptr_t hit = scanRegion(h, moduleBase, moduleSize, pattern)) {
            CloseHandle(h);
            return hit;
        }
    }

    MEMORY_BASIC_INFORMATION mbi{};
    uintptr_t addr = 0;
    while (VirtualQueryEx(h, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi))) {
        const bool readable =
            mbi.State == MEM_COMMIT &&
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY | PAGE_WRITECOPY)) &&
            !(mbi.Protect & PAGE_GUARD);
        if (readable && mbi.RegionSize >= pattern.size()) {
            if (const uintptr_t hit = scanRegion(h, reinterpret_cast<uintptr_t>(mbi.BaseAddress),
                                                 mbi.RegionSize, pattern)) {
                CloseHandle(h);
                return hit;
            }
        }
        const uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= addr)
            break;
        addr = next;
    }
    CloseHandle(h);
    return 0;
}

struct ResolvedGlobal {
    uintptr_t instructionVa = 0;
    uintptr_t globalVa = 0;
};

std::vector<ResolvedGlobal> resolveRipGlobalsNear(DWORD pid, uintptr_t hitVa) {
    std::vector<ResolvedGlobal> out;
    if (!pid || !hitVa)
        return out;
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h)
        return out;
    const size_t before = 64, after = 128;
    const uintptr_t start = hitVa > before ? hitVa - before : hitVa;
    std::vector<uint8_t> buf(before + after);
    SIZE_T got = 0;
    if (!ReadProcessMemory(h, reinterpret_cast<LPCVOID>(start), buf.data(), buf.size(), &got) ||
        got < 7) {
        CloseHandle(h);
        return out;
    }
    CloseHandle(h);
    for (size_t i = 0; i + 7 <= got; ++i) {
        if (buf[i] == 0x48 && buf[i + 1] == 0x89 && buf[i + 2] == 0x05) {
            const int32_t disp = *reinterpret_cast<const int32_t*>(&buf[i + 3]);
            const uintptr_t instrVa = start + i;
            out.push_back({instrVa, instrVa + 7 + static_cast<int64_t>(disp)});
        }
    }
    return out;
}

QString defaultAobFor(GameKind g) {
    Q_UNUSED(g);
    // Mesmo AOB de xblive_hostingprivateparty (funciona como ancora nos dois bins analisados)
    return QStringLiteral("45 33 C0 48 8D 0D ?? ?? ?? ?? 33 D2 E8 ?? ?? ?? ?? 4C 8D 0D");
}

}  // namespace

class MainWindow final : public QMainWindow {
public:
    MainWindow() {
        setWindowTitle(QStringLiteral("MW Lobby Admin Roni"));
        resize(1280, 800);
        setStyleSheet(QStringLiteral(
            "QMainWindow, QWidget { background:#111827; color:#e5e7eb; font-family:Segoe UI; font-size:10pt; }"
            "QPushButton, QComboBox, QLineEdit, QSpinBox { background:#263449; border:1px solid #42536b; border-radius:6px; padding:8px; }"
            "QPushButton:hover { background:#344861; }"
            "QTableWidget { background:#172235; alternate-background-color:#1d2b40; gridline-color:#334155; border:1px solid #334155; }"
            "QHeaderView::section { background:#263449; padding:8px; border:0; }"
            "QGroupBox { border:1px solid #334155; border-radius:8px; margin-top:10px; padding-top:12px; }"));

        auto* root = new QWidget(this);
        auto* layout = new QVBoxLayout(root);

        // Jogo detectado
        auto* gameRow = new QHBoxLayout();
        gameLabel_ = new QLabel(QStringLiteral("Jogo: detectando..."));
        detectButton_ = new QPushButton(QStringLiteral("Detectar MW2/MW3"));
        gameRow->addWidget(gameLabel_, 1);
        gameRow->addWidget(detectButton_);
        layout->addLayout(gameRow);

        auto* top = new QHBoxLayout();
        top->addWidget(new QLabel(QStringLiteral("Interface:")));
        adapters_ = new QComboBox();
        adapters_->setMinimumWidth(400);
        top->addWidget(adapters_, 1);
        refreshButton_ = new QPushButton(QStringLiteral("Atualizar"));
        top->addWidget(refreshButton_);
        layout->addLayout(top);

        auto* controls = new QHBoxLayout();
        startButton_ = new QPushButton(QStringLiteral("Iniciar captura"));
        stopButton_ = new QPushButton(QStringLiteral("Parar captura"));
        stopButton_->setEnabled(false);
        memNickButton_ = new QPushButton(QStringLiteral("Ler nicks da memoria"));
        blockButton_ = new QPushButton(QStringLiteral("Bloquear IP"));
        unblockButton_ = new QPushButton(QStringLiteral("Desbloquear IP"));
        exportButton_ = new QPushButton(QStringLiteral("Exportar CSV"));
        controls->addWidget(startButton_);
        controls->addWidget(stopButton_);
        controls->addWidget(memNickButton_);
        controls->addWidget(blockButton_);
        controls->addWidget(unblockButton_);
        controls->addStretch();
        controls->addWidget(exportButton_);
        layout->addLayout(controls);

        // Force Host
        auto* fhBox = new QGroupBox(QStringLiteral("Force Host (externo, sem DLL)"));
        auto* fh = new QVBoxLayout(fhBox);
        auto* r1 = new QHBoxLayout();
        r1->addWidget(new QLabel(QStringLiteral("Processo:")));
        processNameEdit_ = new QLineEdit(QStringLiteral("iw4mp.exe"));
        processNameEdit_->setMaximumWidth(120);
        r1->addWidget(processNameEdit_);
        r1->addWidget(new QLabel(QStringLiteral("Offset/alvo (hex):")));
        offsetEdit_ = new QLineEdit(QStringLiteral("0"));
        offsetEdit_->setMaximumWidth(140);
        r1->addWidget(offsetEdit_);
        r1->addWidget(new QLabel(QStringLiteral("Valor:")));
        forceValueSpin_ = new QSpinBox();
        forceValueSpin_->setRange(0, 255);
        forceValueSpin_->setValue(1);
        forceValueSpin_->setMaximumWidth(70);
        r1->addWidget(forceValueSpin_);
        usePointerPlus12_ = new QCheckBox(QStringLiteral("ptr+12 (party*)"));
        usePointerPlus12_->setChecked(false);
        r1->addWidget(usePointerPlus12_);
        r1->addStretch();
        fh->addLayout(r1);

        auto* r2 = new QHBoxLayout();
        r2->addWidget(new QLabel(QStringLiteral("Pattern AOB:")));
        patternEdit_ = new QLineEdit(defaultAobFor(GameKind::MW2));
        r2->addWidget(patternEdit_, 1);
        scanButton_ = new QPushButton(QStringLiteral("Escanear pattern"));
        r2->addWidget(scanButton_);
        fh->addLayout(r2);

        auto* r3 = new QHBoxLayout();
        forceHostButton_ = new QPushButton(QStringLiteral("Ativar Force Host"));
        forceHostButton_->setCheckable(true);
        r3->addWidget(forceHostButton_);
        forceHostStatus_ = new QLabel(QStringLiteral("Inativo"));
        r3->addWidget(forceHostStatus_, 1);
        fh->addLayout(r3);
        layout->addWidget(fhBox);

        search_ = new QLineEdit();
        search_->setPlaceholderText(QStringLiteral("Filtrar..."));
        layout->addWidget(search_);

        table_ = new QTableWidget(0, 7);
        table_->setHorizontalHeaderLabels(
            {QStringLiteral("Nick"), QStringLiteral("IP"), QStringLiteral("Porta"),
             QStringLiteral("Pacotes in/out"), QStringLiteral("Direcao"),
             QStringLiteral("Status"), QStringLiteral("Ultima atividade")});
        table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_->setSelectionMode(QAbstractItemView::SingleSelection);
        table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table_->setAlternatingRowColors(true);
        table_->setSortingEnabled(true);
        layout->addWidget(table_, 1);

        status_ = new QLabel(QStringLiteral("Pronto."));
        layout->addWidget(status_);
        setCentralWidget(root);

        connect(detectButton_, &QPushButton::clicked, this, [this] { detectAndApplyGame(); });
        connect(refreshButton_, &QPushButton::clicked, this, [this] { loadAdapters(); });
        connect(startButton_, &QPushButton::clicked, this, [this] { startCapture(); });
        connect(stopButton_, &QPushButton::clicked, this, [this] { stopCapture(); });
        connect(memNickButton_, &QPushButton::clicked, this, [this] { readNicksFromMemory(); });
        connect(blockButton_, &QPushButton::clicked, this, [this] { changeFirewall(true); });
        connect(unblockButton_, &QPushButton::clicked, this, [this] { changeFirewall(false); });
        connect(exportButton_, &QPushButton::clicked, this, [this] { exportCsv(); });
        connect(search_, &QLineEdit::textChanged, this, [this] { filterRows(); });
        connect(scanButton_, &QPushButton::clicked, this, [this] { runPatternScan(); });
        connect(forceHostButton_, &QPushButton::toggled, this, [this](bool on) {
            if (on) startForceHost(); else stopForceHost();
        });

        loadAdapters();
        detectAndApplyGame();

        // redetect periodico
        auto* timer = new QTimer(this);
        connect(timer, &QTimer::timeout, this, [this] {
            if (game_ == GameKind::Unknown)
                detectAndApplyGame();
        });
        timer->start(5000);
    }

    ~MainWindow() override {
        stopForceHost();
        stopCapture();
    }

private:
    GameKind game_{GameKind::Unknown};
    QLabel* gameLabel_{};
    QPushButton* detectButton_{};
    QComboBox* adapters_{};
    QPushButton *refreshButton_{}, *startButton_{}, *stopButton_{}, *memNickButton_{};
    QPushButton *blockButton_{}, *unblockButton_{}, *exportButton_{};
    QPushButton *forceHostButton_{}, *scanButton_{};
    QLineEdit *search_{}, *processNameEdit_{}, *offsetEdit_{}, *patternEdit_{};
    QSpinBox* forceValueSpin_{};
    QCheckBox* usePointerPlus12_{};
    QLabel *status_{}, *forceHostStatus_{};
    QTableWidget* table_{};

    pcap_t* captureHandle_{};
    std::thread captureThread_;
    std::atomic_bool running_{false};
    QSet<QString> blocked_;
    QMap<QString, EndpointStats> stats_;
    QStringList memoryNicks_;

    std::atomic_bool forceHostRunning_{false};
    std::thread forceHostThread_;
    std::atomic<uintptr_t> resolvedAddress_{0};

    void detectAndApplyGame() {
        QString proc;
        game_ = detectGame(&proc);
        if (game_ == GameKind::MW2) {
            gameLabel_->setText(QStringLiteral("Jogo: MW2 (iw4mp.exe) | portas 28960+ / 30000+"));
            processNameEdit_->setText(QStringLiteral("iw4mp.exe"));
            patternEdit_->setText(defaultAobFor(GameKind::MW2));
        } else if (game_ == GameKind::MW3) {
            gameLabel_->setText(QStringLiteral("Jogo: MW3 (iw5mp.exe) | portas 3074+ / 30000+"));
            processNameEdit_->setText(QStringLiteral("iw5mp.exe"));
            patternEdit_->setText(defaultAobFor(GameKind::MW3));
        } else {
            gameLabel_->setText(QStringLiteral("Jogo: nao detectado - abra MW2 ou MW3"));
        }
        status_->setText(game_ == GameKind::Unknown
                             ? QStringLiteral("Aguardando iw4mp.exe ou iw5mp.exe...")
                             : QStringLiteral("Jogo detectado: %1").arg(proc));
    }

    void loadAdapters() {
        adapters_->clear();
        char errbuf[PCAP_ERRBUF_SIZE]{};
        pcap_if_t* all = nullptr;
        if (pcap_findalldevs(&all, errbuf) == -1) {
            status_->setText(QString::fromLocal8Bit(errbuf));
            return;
        }
        for (pcap_if_t* d = all; d; d = d->next) {
            const QString desc = d->description ? QString::fromLocal8Bit(d->description)
                                                : QString::fromLocal8Bit(d->name);
            adapters_->addItem(desc, QString::fromLocal8Bit(d->name));
        }
        pcap_freealldevs(all);
        status_->setText(QStringLiteral("%1 interface(s)").arg(adapters_->count()));
    }

    void startCapture() {
        if (running_)
            return;
        if (adapters_->currentIndex() < 0) {
            QMessageBox::warning(this, QStringLiteral("Npcap"), QStringLiteral("Sem interface."));
            return;
        }
        const QByteArray device = adapters_->currentData().toString().toLocal8Bit();
        char errbuf[PCAP_ERRBUF_SIZE]{};
        captureHandle_ = pcap_open_live(device.constData(), 65536, 1, 1000, errbuf);
        if (!captureHandle_) {
            QMessageBox::critical(this, QStringLiteral("Erro"), QString::fromLocal8Bit(errbuf));
            return;
        }
        bpf_program filter{};
        if (pcap_compile(captureHandle_, &filter, bpfForGame(game_), 1, PCAP_NETMASK_UNKNOWN) == 0) {
            pcap_setfilter(captureHandle_, &filter);
            pcap_freecode(&filter);
        }
        running_ = true;
        startButton_->setEnabled(false);
        stopButton_->setEnabled(true);
        adapters_->setEnabled(false);
        status_->setText(QStringLiteral("Capturando..."));

        QPointer<MainWindow> self(this);
        captureThread_ = std::thread([this, self] {
            pcap_pkthdr* header = nullptr;
            const u_char* packet = nullptr;
            while (running_) {
                const int r = pcap_next_ex(captureHandle_, &header, &packet);
                if (r == 1 && header && packet)
                    processPacket(header, packet, self);
                else if (r == -1 || r == -2)
                    break;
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
        if (startButton_) startButton_->setEnabled(true);
        if (stopButton_) stopButton_->setEnabled(false);
        if (adapters_) adapters_->setEnabled(true);
        if (status_) status_->setText(QStringLiteral("Captura parada."));
    }

    void processPacket(const pcap_pkthdr* header, const u_char* packet, QPointer<MainWindow> self) {
        if (!header || !packet || header->caplen < 42)
            return;
        if (((quint16(packet[12]) << 8) | packet[13]) != 0x0800)
            return;
        const u_char* ip = packet + 14;
        if ((ip[0] >> 4) != 4 || ip[9] != 17)
            return;
        const int ihl = int(ip[0] & 0x0f) * 4;
        if (ihl < 20 || header->caplen < unsigned(14 + ihl + 8))
            return;
        if (((quint16(ip[6]) << 8) | ip[7]) & 0x3fff)
            return;
        const u_char* udp = ip + ihl;
        const quint16 srcPort = (quint16(udp[0]) << 8) | udp[1];
        const quint16 dstPort = (quint16(udp[2]) << 8) | udp[3];
        const bool srcGame = isTargetPort(srcPort, game_);
        const bool dstGame = isTargetPort(dstPort, game_);
        if (srcGame == dstGame)
            return;

        const QString srcIp = ipv4String(ip + 12);
        const QString dstIp = ipv4String(ip + 16);
        const QString remoteIp = srcGame ? dstIp : srcIp;
        const quint16 remotePort = srcGame ? dstPort : srcPort;
        const bool outgoing = srcGame;

        QString nick;
        const int payOff = 14 + ihl + 8;
        const int payLen = int(header->caplen) - payOff;
        if (payLen >= 12) {
            const QStringList nicks = extractNicksFromPayload(packet + payOff, payLen);
            if (!nicks.isEmpty())
                nick = nicks.first();
        }

        const QString time = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        if (!self)
            return;
        QMetaObject::invokeMethod(self, [self, remoteIp, remotePort, outgoing, time, nick] {
            if (self)
                self->upsertRow(remoteIp, QString::number(remotePort), outgoing, time, nick);
        }, Qt::QueuedConnection);
    }

    void upsertRow(const QString& ip, const QString& port, bool outgoing,
                   const QString& time, const QString& nick) {
        const QString key = ip + QLatin1Char(':') + port;
        EndpointStats& st = stats_[key];
        if (outgoing) ++st.packetsOut; else ++st.packetsIn;
        st.lastSeen = time;
        if (!nick.isEmpty() && isPlausibleNick(nick))
            st.nick = nick;

        // tenta casar nick de memoria se ainda vazio
        if (st.nick.isEmpty() && !memoryNicks_.isEmpty() && st.packetsIn + st.packetsOut >= 3) {
            // nao associa automaticamente aleatorio - so mostra no status
        }

        int row = -1;
        for (int i = 0; i < table_->rowCount(); ++i) {
            if (table_->item(i, 1) && table_->item(i, 2) &&
                table_->item(i, 1)->text() == ip && table_->item(i, 2)->text() == port) {
                row = i;
                break;
            }
        }
        const bool sortOn = table_->isSortingEnabled();
        table_->setSortingEnabled(false);
        if (row < 0) {
            row = table_->rowCount();
            table_->insertRow(row);
        }

        QString dir = QStringLiteral("Entrada");
        if (st.packetsIn && st.packetsOut) dir = QStringLiteral("Bidirecional");
        else if (st.packetsOut) dir = QStringLiteral("Saida");

        const QString values[] = {
            st.nick.isEmpty() ? QStringLiteral("-") : st.nick,
            ip, port,
            QStringLiteral("%1 / %2").arg(st.packetsIn).arg(st.packetsOut),
            dir,
            blocked_.contains(ip) ? QStringLiteral("Bloqueado") : QStringLiteral("Observado"),
            time
        };
        for (int c = 0; c < 7; ++c) {
            if (!table_->item(row, c))
                table_->setItem(row, c, new QTableWidgetItem());
            table_->item(row, c)->setText(values[c]);
        }
        table_->setSortingEnabled(sortOn);
        filterRows();
        int nicks = 0;
        for (auto it = stats_.cbegin(); it != stats_.cend(); ++it)
            if (!it.value().nick.isEmpty()) ++nicks;
        status_->setText(QStringLiteral("Endpoints: %1 | Nicks rede: %2 | Nicks memoria: %3")
                             .arg(table_->rowCount()).arg(nicks).arg(memoryNicks_.size()));
    }

    void readNicksFromMemory() {
        const QString proc = processNameEdit_->text().trimmed();
        const DWORD pid = findProcessId(proc);
        if (!pid) {
            QMessageBox::warning(this, QStringLiteral("Memoria"),
                                 QStringLiteral("Processo nao encontrado. Abra o jogo."));
            return;
        }
        status_->setText(QStringLiteral("Varrendo memoria (pode levar alguns segundos)..."));
        QApplication::setOverrideCursor(Qt::WaitCursor);
        QApplication::processEvents();
        memoryNicks_ = scanProcessForNicks(pid);
        QApplication::restoreOverrideCursor();

        if (memoryNicks_.isEmpty()) {
            QMessageBox::information(
                this, QStringLiteral("Memoria"),
                QStringLiteral("Nenhum nick plausivel encontrado.\n"
                               "Entre em um lobby/party e tente de novo (Admin)."));
            return;
        }

        // Preenche linhas sem nick com lista separada no status; adiciona linhas "mem:"
        QString msg = QStringLiteral("Nicks encontrados na memoria (%1):\n").arg(memoryNicks_.size());
        for (const QString& n : memoryNicks_)
            msg += QStringLiteral(" - ") + n + QLatin1Char('\n');
        status_->setText(QStringLiteral("Nicks memoria: %1").arg(memoryNicks_.size()));
        QMessageBox::information(this, QStringLiteral("Nicks (memoria)"), msg);
    }

    QString selectedIp() const {
        const auto rows = table_->selectionModel()->selectedRows();
        if (rows.isEmpty() || !table_->item(rows.first().row(), 1))
            return {};
        return table_->item(rows.first().row(), 1)->text();
    }

    void changeFirewall(bool block) {
        const QString ip = selectedIp();
        if (ip.isEmpty()) {
            QMessageBox::information(this, QStringLiteral("Firewall"), QStringLiteral("Selecione uma linha."));
            return;
        }
        const QString rule = QStringLiteral("MWLobbyAdmin_Block_%1").arg(ip);
        QStringList args;
        if (block) {
            QProcess::execute(QStringLiteral("netsh"),
                              {QStringLiteral("advfirewall"), QStringLiteral("firewall"),
                               QStringLiteral("delete"), QStringLiteral("rule"),
                               QStringLiteral("name=%1").arg(quoteForNetsh(rule))});
            args = {QStringLiteral("advfirewall"), QStringLiteral("firewall"), QStringLiteral("add"),
                    QStringLiteral("rule"), QStringLiteral("name=%1").arg(quoteForNetsh(rule)),
                    QStringLiteral("dir=in"), QStringLiteral("action=block"),
                    QStringLiteral("remoteip=%1").arg(ip), QStringLiteral("enable=yes")};
        } else {
            args = {QStringLiteral("advfirewall"), QStringLiteral("firewall"), QStringLiteral("delete"),
                    QStringLiteral("rule"), QStringLiteral("name=%1").arg(quoteForNetsh(rule))};
        }
        QProcess p;
        p.start(QStringLiteral("netsh"), args);
        p.waitForFinished(10000);
        if (p.exitCode() != 0) {
            QMessageBox::warning(this, QStringLiteral("Firewall"),
                                 QStringLiteral("Falha. Execute como Administrador."));
            return;
        }
        if (block) blocked_.insert(ip); else blocked_.remove(ip);
    }

    void exportCsv() {
        const QString path = QFileDialog::getSaveFileName(
            this, QStringLiteral("CSV"), QStringLiteral("mw-lobby-endpoints.csv"),
            QStringLiteral("CSV (*.csv)"));
        if (path.isEmpty())
            return;
        QFile f(path);
        if (!f.open(QIODevice::WriteOnly | QIODevice::Text))
            return;
        QTextStream out(&f);
        out << "Nick,IP,Porta,In,Out,Direcao,Status,Ultima\n";
        for (int r = 0; r < table_->rowCount(); ++r) {
            QStringList cols;
            for (int c = 0; c < 7; ++c) {
                const QString v = table_->item(r, c) ? table_->item(r, c)->text() : QString();
                cols << QStringLiteral("\"%1\"").arg(QString(v).replace(QLatin1Char('"'), QStringLiteral("\"\"")));
            }
            out << cols.join(QLatin1Char(',')) << "\n";
        }
    }

    void filterRows() {
        const QString term = search_->text().trimmed();
        for (int r = 0; r < table_->rowCount(); ++r) {
            bool ok = term.isEmpty();
            for (int c = 0; c < 7 && !ok; ++c)
                if (table_->item(r, c))
                    ok = table_->item(r, c)->text().contains(term, Qt::CaseInsensitive);
            table_->setRowHidden(r, !ok);
        }
    }

    uintptr_t parseManualOffset() const {
        QString s = offsetEdit_->text().trimmed();
        if (s.startsWith(QLatin1String("0x"), Qt::CaseInsensitive))
            s = s.mid(2);
        bool ok = false;
        const quint64 v = s.toULongLong(&ok, 16);
        return ok ? static_cast<uintptr_t>(v) : 0;
    }

    void runPatternScan() {
        const QString proc = processNameEdit_->text().trimmed();
        const DWORD pid = findProcessId(proc);
        if (!pid) {
            QMessageBox::warning(this, QStringLiteral("Scan"), QStringLiteral("Processo nao encontrado."));
            return;
        }
        const bool is64 = isProcess64Bit(pid);
        const std::vector<int> pattern = parsePattern(patternEdit_->text());
        if (pattern.empty()) {
            QMessageBox::warning(this, QStringLiteral("Scan"),
                                 QStringLiteral("Pattern vazio/invalido. Use bytes hex e ??."));
            return;
        }
        forceHostStatus_->setText(QStringLiteral("Escaneando..."));
        QApplication::setOverrideCursor(Qt::WaitCursor);
        QApplication::processEvents();
        uintptr_t modBase = 0;
        const uintptr_t found = scanProcessReadable(pid, pattern, &modBase);
        QApplication::restoreOverrideCursor();
        if (!found) {
            forceHostStatus_->setText(QStringLiteral("Pattern nao encontrado"));
            QMessageBox::warning(this, QStringLiteral("Scan"),
                                 QStringLiteral("AOB nao encontrado. Base=0x%1").arg(modBase, 0, 16));
            return;
        }
        const auto globals = resolveRipGlobalsNear(pid, found);
        uintptr_t chosen = found;
        QStringList lines;
        if (!globals.empty()) {
            chosen = globals.front().globalVa;
            for (const auto& g : globals) {
                uintptr_t pointed = 0;
                QString extra;
                if (readProcessPointer(pid, g.globalVa, &pointed) && pointed)
                    extra = QStringLiteral(" -> *0x%1").arg(pointed, 0, 16);
                lines << QStringLiteral("0x%1%2").arg(g.globalVa, 0, 16).arg(extra);
            }
            offsetEdit_->setText(QString::number(chosen, 16));
        }
        resolvedAddress_ = chosen;
        forceHostStatus_->setText(
            QStringLiteral("PID %1 | %2-bit | alvo 0x%3")
                .arg(pid).arg(is64 ? 64 : 32).arg(chosen, 0, 16));
        QMessageBox::information(
            this, QStringLiteral("Scan OK"),
            QStringLiteral("Hit 0x%1\nAlvo 0x%2\n%3")
                .arg(found, 0, 16).arg(chosen, 0, 16)
                .arg(lines.isEmpty() ? QStringLiteral("(sem global RIP)") : lines.join(QLatin1Char('\n'))));
    }

    void startForceHost() {
        const QString proc = processNameEdit_->text().trimmed();
        const DWORD pid = findProcessId(proc);
        if (!pid) {
            forceHostButton_->setChecked(false);
            QMessageBox::warning(this, QStringLiteral("Force Host"), QStringLiteral("Processo nao encontrado."));
            return;
        }
        const bool is64 = isProcess64Bit(pid);
        uintptr_t target = resolvedAddress_.load();
        if (!target)
            target = parseManualOffset();
        if (!target) {
            forceHostButton_->setChecked(false);
            QMessageBox::warning(this, QStringLiteral("Force Host"),
                                 QStringLiteral("Sem endereco. Rode Escanear pattern antes."));
            return;
        }
        HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, pid);
        if (!h) {
            forceHostButton_->setChecked(false);
            QMessageBox::warning(this, QStringLiteral("Force Host"),
                                 QStringLiteral("Sem permissao. Execute como Admin."));
            return;
        }
        CloseHandle(h);

        forceHostRunning_ = true;
        forceHostButton_->setText(QStringLiteral("Desativar Force Host"));
        const quint32 value = static_cast<quint32>(forceValueSpin_->value());
        const bool plus12 = usePointerPlus12_->isChecked();
        forceHostStatus_->setText(
            QStringLiteral("Ativo | PID %1 | @ 0x%2 | val %3 | %4")
                .arg(pid).arg(target, 0, 16).arg(value)
                .arg(plus12 ? QStringLiteral("ptr+12") : QStringLiteral("dvar*")));

        const QString nameCopy = proc;
        const uintptr_t addrCopy = target;
        forceHostThread_ = std::thread([this, nameCopy, addrCopy, value, plus12, is64] {
            int okWrites = 0, failWrites = 0;
            while (forceHostRunning_) {
                const DWORD pid = findProcessId(nameCopy);
                if (pid) {
                    bool wrote = false;
                    if (plus12) {
                        if (is64) {
                            quint64 hostPtr = 0;
                            if (readProcessUInt64(pid, addrCopy, &hostPtr) && hostPtr > 0x10000) {
                                wrote = writeProcessUInt32(pid, static_cast<uintptr_t>(hostPtr) + 12, value);
                                writeProcessUInt32(pid, static_cast<uintptr_t>(hostPtr) + 0x10, value);
                            }
                        } else {
                            quint32 hostPtr = 0;
                            if (readProcessUInt32(pid, addrCopy, &hostPtr) && hostPtr) {
                                wrote = writeProcessUInt32(pid, static_cast<uintptr_t>(hostPtr) + 12, value);
                            }
                        }
                    } else if (is64) {
                        quint64 dvarPtr = 0;
                        if (readProcessUInt64(pid, addrCopy, &dvarPtr) && dvarPtr > 0x10000) {
                            wrote = writeProcessUInt32(pid, static_cast<uintptr_t>(dvarPtr) + 0x20, value);
                            writeProcessUInt32(pid, static_cast<uintptr_t>(dvarPtr) + 0x28, value);
                            writeProcessUInt32(pid, static_cast<uintptr_t>(dvarPtr) + 0x30, value);
                        } else {
                            wrote = writeProcessUInt32(pid, addrCopy, value);
                        }
                    } else {
                        wrote = writeProcessUInt32(pid, addrCopy, value);
                    }
                    if (wrote) ++okWrites; else ++failWrites;
                }
                for (int i = 0; i < 10 && forceHostRunning_; ++i)
                    Sleep(50);
            }
            Q_UNUSED(okWrites);
            Q_UNUSED(failWrites);
        });
    }

    void stopForceHost() {
        forceHostRunning_ = false;
        if (forceHostThread_.joinable())
            forceHostThread_.join();
        if (forceHostButton_) {
            forceHostButton_->setChecked(false);
            forceHostButton_->setText(QStringLiteral("Ativar Force Host"));
        }
        if (forceHostStatus_)
            forceHostStatus_->setText(QStringLiteral("Inativo"));
    }
};

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    MainWindow w;
    w.show();
    return app.exec();
}
