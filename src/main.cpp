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

#include <atomic>
#include <thread>
#include <cstdint>
#include <vector>
#include <string>
#include <optional>
#include <algorithm>
#include <cstring>

#pragma comment(lib, "psapi.lib")

namespace {

struct EndpointStats {
    quint64 packetsIn  = 0;
    quint64 packetsOut = 0;
    QString lastSeen;
    QString nick;       // nome extraído de partystate
    QString steamId;    // se disponível
};

QString ipv4String(const u_char* p) {
    char buf[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, p, buf, sizeof(buf)))
        return {};
    return QString::fromLatin1(buf);
}

bool isTargetPort(quint16 p) {
    // MW2: 28960 padrão (pode subir alguns números)
    // MW3: 3074 padrão (pode subir alguns números)
    // Steam auth/relay comum: 27014-27016
    if (p >= 28960 && p <= 29050)
        return true;
    if (p >= 3074 && p <= 3200)
        return true;
    if (p >= 27014 && p <= 27016)
        return true;
    return false;
}

QString quoteForNetsh(const QString& s) {
    QString v = s;
    v.remove('"');
    return v;
}

// ---------------------------------------------------------------------------
// Extração de nicks a partir de partystate (baseado em RE pública + MW2sa)
// Estrutura documentada (AlicanC / comunidade):
//   byte playerID
//   byte unknown[3]
//   char playerName[]  (null-terminated UTF-8, pode ter códigos ^0-^9)
//   ... steamID (u64), IPs, portas ...
// ---------------------------------------------------------------------------

QString stripColorCodes(const QString& name) {
    // Remove ^0 .. ^9 usados no motor CoD
    QString out = name;
    static const QRegularExpression re("\\^[0-9]");
    out.replace(re, "");
    return out.trimmed();
}

bool isPlausibleNick(const QString& s) {
    if (s.size() < 2 || s.size() > 24)
        return false;

    static const QStringList kBlocked = {
        QStringLiteral("disconnect"), QStringLiteral("connect"),
        QStringLiteral("partystate"), QStringLiteral("memberjoin"),
        QStringLiteral("endlobby"), QStringLiteral("notpresent"),
        QStringLiteral("host"), QStringLiteral("go"),
        QStringLiteral("true"), QStringLiteral("false"),
        QStringLiteral("steam"), QStringLiteral("xuid"),
        QStringLiteral("party"), QStringLiteral("lobby"),
        QStringLiteral("server"), QStringLiteral("client"),
        QStringLiteral("error"), QStringLiteral("timeout"),
    };
    const QString low = s.toLower();
    for (const QString& b : kBlocked) {
        if (low == b || low.contains(b))
            return false;
    }

    int letters = 0, digits = 0, hexish = 0, spaces = 0, other = 0;
    for (const QChar& c : s) {
        const ushort u = c.unicode();
        if (u < 0x20 || u == 0x7f)
            return false;
        if (c.isLetter()) {
            ++letters;
            const QChar l = c.toLower();
            if ((l >= QLatin1Char('a') && l <= QLatin1Char('f')))
                ++hexish;
        } else if (c.isDigit()) {
            ++digits;
            ++hexish;
        } else if (c.isSpace()) {
            ++spaces;
        } else if (c == QLatin1Char('_') || c == QLatin1Char('-') ||
                   c == QLatin1Char('.') || c == QLatin1Char('['') ||
                   c == QLatin1Char(']')) {
            // ok em gamertag
        } else {
            ++other;
        }
    }

    // precisa de letras de verdade (não só hex)
    if (letters < 2)
        return false;
    // rejeita dumps tipo "b4f7225c5c227fa0" ou "ng b4f7 40326"
    if (digits + hexish > letters * 2 && digits >= 4)
        return false;
    if (spaces >= 3)
        return false;
    if (other > 3)
        return false;
    // muito numérico
    if (digits > letters && digits >= 6)
        return false;

    return true;
}

// Tenta ler string null-terminated a partir de offset
std::optional<QString> readCString(const u_char* data, int len, int offset, int maxLen = 32) {
    if (offset < 0 || offset >= len)
        return std::nullopt;
    int end = offset;
    while (end < len && end - offset < maxLen && data[end] != 0)
        ++end;
    if (end == offset)
        return std::nullopt; // vazia
    if (end >= len) // não encontrou null dentro do limite — ainda aceita se parecer texto
        ;
    const int n = end - offset;
    if (n < 1 || n > maxLen)
        return std::nullopt;

    QString s = QString::fromUtf8(reinterpret_cast<const char*>(data + offset), n);
    // fallback latin1 se utf8 vier estranho
    if (s.contains(QChar::ReplacementCharacter))
        s = QString::fromLatin1(reinterpret_cast<const char*>(data + offset), n);

    s = stripColorCodes(s);
    if (!isPlausibleNick(s))
        return std::nullopt;
    return s;
}

// Procura entradas no estilo party_player / partystate player:
// [id:1][pad:3][name\0]
// Também aceita nomes null-terminated "soltos" em payloads que já passaram
// pelo filtro de porta do jogo (heurística usada por tools externos).
bool looksLikePartyPayload(const u_char* payload, int payloadLen);

QStringList extractNicksFromPayload(const u_char* payload, int payloadLen) {
    QStringList found;
    if (!payload || payloadLen < 8)
        return found;

    QSet<QString> unique;
    auto consider = [&](const QString& raw) {
        const QString s = stripColorCodes(raw).trimmed();
        if (!isPlausibleNick(s))
            return;
        if (!unique.contains(s)) {
            unique.insert(s);
            found.append(s);
        }
    };

    // Só tenta em candidatos a party / OOB (reduz lixo de relay)
    bool partyish = looksLikePartyPayload(payload, payloadLen);
    if (!partyish && payloadLen < 24)
        return found;

    // 1) OOB: FF FF FF FF + comando ASCII
    if (payloadLen >= 8 &&
        payload[0]==0xFF && payload[1]==0xFF &&
        payload[2]==0xFF && payload[3]==0xFF) {
        // pula comando até espaço/null, depois procura nomes
        int i = 4;
        while (i < payloadLen && payload[i] != 0 && payload[i] != ' ' && i < 64)
            ++i;
        while (i < payloadLen) {
            while (i < payloadLen && (payload[i] < 0x20 || payload[i] >= 0x7f))
                ++i;
            auto name = readCString(payload, payloadLen, i, 24);
            if (name) {
                consider(*name);
                i += name->toUtf8().size() + 1;
            } else {
                ++i;
            }
        }
    }

    // 2) Estrutura estilo AlicanC: [id<=18][3 bytes][name\0]
    if (partyish || payloadLen >= 40) {
        for (int i = 0; i + 8 < payloadLen; ++i) {
            if (payload[i] > 18)
                continue;
            // os 3 bytes seguintes não precisam ser zero, mas o nome deve ser C-string limpa
            if (payload[i + 4] < 0x20 || payload[i + 4] >= 0x7f)
                continue;
            auto name = readCString(payload, payloadLen, i + 4, 24);
            if (!name)
                continue;
            // após o nome, frequentemente steamID (8 bytes) — se couber, boa sinal
            const int after = i + 4 + name->toUtf8().size() + 1;
            consider(*name);
            if (found.size() >= 18)
                break;
            i = after;
        }
    }

    while (found.size() > 18)
        found.removeLast();
    return found;
}

bool looksLikePartyPayload(const u_char* payload, int payloadLen) {
    if (!payload || payloadLen < 12)
        return false;

    // OOB clássico Quake/CoD: FF FF FF FF + texto
    if (payloadLen >= 12 &&
        payload[0] == 0xFF && payload[1] == 0xFF &&
        payload[2] == 0xFF && payload[3] == 0xFF) {
        QByteArray head(reinterpret_cast<const char*>(payload + 4),
                        qMin(32, payloadLen - 4));
        if (head.contains("partystate") || head.contains("party") ||
            head.contains("memberJoin") || head.contains("connect"))
            return true;
    }

    // string "partystate" em qualquer lugar
    QByteArray all(reinterpret_cast<const char*>(payload), payloadLen);
    if (all.contains("partystate") || all.contains("memberJoin"))
        return true;

    // payloads binários de party costumam ter vários nulls e nomes legíveis
    int nulls = 0;
    int printable = 0;
    for (int i = 0; i < payloadLen; ++i) {
        if (payload[i] == 0)
            ++nulls;
        else if (payload[i] >= 0x20 && payload[i] < 0x7f)
            ++printable;
    }
    // heurística fraca: vários nulls + bastante texto
    if (nulls >= 3 && printable >= 8 && payloadLen >= 40)
        return true;

    return false;
}

// ---------------------------------------------------------------------------
// Processo / memória (Force Host — esqueleto)
// ---------------------------------------------------------------------------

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

bool writeProcessUInt64(DWORD pid, uintptr_t address, quint64 value) {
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

bool readProcessUInt64(DWORD pid, uintptr_t address, quint64* out) {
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

std::vector<int> parsePattern(const QString& patternText) {
    std::vector<int> out;
    // Aceita "45 33 C0 ??", "45 33 C0 ?? ??", e ignora lixo tipo "MW2" "64-bit:"
    QString cleaned = patternText;
    cleaned.replace(',', ' ');
    cleaned.replace(':', ' '); // "64-bit:" vira tokens separados e são ignorados
    const QStringList tokens = cleaned.simplified().split(' ', Qt::SkipEmptyParts);
    for (const QString& t0 : tokens) {
        QString t = t0.trimmed();
        if (t.startsWith("0x") || t.startsWith("0X"))
            t = t.mid(2);
        if (t == "??" || t == "?" || t == "**") {
            out.push_back(-1);
            continue;
        }
        // só bytes hex de 1-2 dígitos
        if (t.size() > 2)
            continue; // ignora palavras (MW2, bit, etc.)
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

uintptr_t scanRegion(HANDLE hProcess, uintptr_t base, size_t size,
                     const std::vector<int>& pattern) {
    if (pattern.empty() || size < pattern.size())
        return 0;

    constexpr size_t kChunk = 256 * 1024;
    std::vector<uint8_t> buffer(kChunk + pattern.size());

    size_t offset = 0;
    while (offset < size) {
        const size_t toRead = qMin(kChunk + pattern.size(), size - offset);
        SIZE_T bytesRead = 0;

        if (!ReadProcessMemory(hProcess,
                               reinterpret_cast<LPCVOID>(base + offset),
                               buffer.data(),
                               toRead,
                               &bytesRead) || bytesRead < pattern.size()) {
            offset += kChunk;
            continue;
        }

        for (size_t i = 0; i + pattern.size() <= bytesRead; ++i) {
            if (matchPatternAt(buffer.data() + i, bytesRead - i, pattern))
                return base + offset + i;
        }

        if (bytesRead > pattern.size())
            offset += bytesRead - pattern.size() + 1;
        else
            offset += kChunk;
    }
    return 0;
}

// Escaneia páginas committed/readable via VirtualQueryEx (mais confiável no 64-bit)
uintptr_t scanProcessReadable(DWORD pid, const std::vector<int>& pattern,
                              uintptr_t* moduleBaseOut = nullptr) {
    if (pid == 0 || pattern.empty())
        return 0;

    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h)
        h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return 0;

    uintptr_t moduleBase = 0;
    size_t moduleSize = 0;
    HMODULE modules[1]{};
    DWORD needed = 0;
    if (EnumProcessModules(h, modules, sizeof(modules), &needed) && needed >= sizeof(HMODULE)) {
        MODULEINFO mi{};
        if (GetModuleInformation(h, modules[0], &mi, sizeof(mi))) {
            moduleBase = reinterpret_cast<uintptr_t>(mi.lpBaseOfDll);
            moduleSize = mi.SizeOfImage;
        }
    }
    if (moduleBaseOut)
        *moduleBaseOut = moduleBase;

    // 1) tenta só o módulo principal (rápido)
    if (moduleBase && moduleSize) {
        const uintptr_t hit = scanRegion(h, moduleBase, moduleSize, pattern);
        if (hit) {
            CloseHandle(h);
            return hit;
        }
    }

    // 2) fallback: todas as regiões readable do processo
    MEMORY_BASIC_INFORMATION mbi{};
    uintptr_t addr = 0;
    while (VirtualQueryEx(h, reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi))) {
        const bool committed = (mbi.State == MEM_COMMIT);
        const bool readable =
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY | PAGE_WRITECOPY)) != 0
            && (mbi.Protect & PAGE_GUARD) == 0
            && (mbi.Protect & PAGE_NOACCESS) == 0;

        if (committed && readable && mbi.RegionSize >= pattern.size()) {
            const uintptr_t hit = scanRegion(
                h,
                reinterpret_cast<uintptr_t>(mbi.BaseAddress),
                mbi.RegionSize,
                pattern);
            if (hit) {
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

uintptr_t scanMainModule(DWORD pid, const std::vector<int>& pattern) {
    return scanProcessReadable(pid, pattern, nullptr);
}

// Após achar AOB no .text, procura mov [rip+disp], rax (48 89 05 xx xx xx xx)
// e resolve o VA do global (típico ponteiro de dvar no IW).
struct ResolvedGlobal {
    uintptr_t instructionVa = 0;
    uintptr_t globalVa = 0;
};

std::vector<ResolvedGlobal> resolveRipGlobalsNear(
    DWORD pid, uintptr_t hitVa, size_t windowBefore = 64, size_t windowAfter = 128)
{
    std::vector<ResolvedGlobal> out;
    if (pid == 0 || hitVa == 0)
        return out;

    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h)
        return out;

    const uintptr_t start = hitVa > windowBefore ? hitVa - windowBefore : hitVa;
    const size_t total = windowBefore + windowAfter;
    std::vector<uint8_t> buf(total);
    SIZE_T got = 0;
    if (!ReadProcessMemory(h, reinterpret_cast<LPCVOID>(start),
                           buf.data(), total, &got) || got < 7) {
        CloseHandle(h);
        return out;
    }
    CloseHandle(h);

    for (size_t i = 0; i + 7 <= got; ++i) {
        // 48 89 05 disp32  => mov qword ptr [rip+disp], rax
        if (buf[i] == 0x48 && buf[i + 1] == 0x89 && buf[i + 2] == 0x05) {
            const int32_t disp = *reinterpret_cast<const int32_t*>(&buf[i + 3]);
            const uintptr_t instrVa = start + i;
            const uintptr_t nextVa = instrVa + 7;
            const uintptr_t globalVa = nextVa + static_cast<int64_t>(disp);
            out.push_back({instrVa, globalVa});
        }
    }
    return out;
}

// Lê ponteiro de 8 bytes no processo (dvar* em global)
bool readProcessPointer(DWORD pid, uintptr_t address, uintptr_t* out) {
    if (pid == 0 || !out)
        return false;
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_OPERATION, FALSE, pid);
    if (!h)
        return false;
    SIZE_T read = 0;
    uint64_t val = 0;
    const BOOL ok = ReadProcessMemory(h, reinterpret_cast<LPCVOID>(address),
                                      &val, sizeof(val), &read);
    CloseHandle(h);
    if (!ok || read != sizeof(val))
        return false;
    *out = static_cast<uintptr_t>(val);
    return true;
}

}  // namespace

class MainWindow final : public QMainWindow {
public:
    MainWindow() {
        setWindowTitle("MW Lobby Admin Roni - C++");
        resize(1280, 780);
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

        // Force Host
        auto* fhBox = new QGroupBox(
            "Force Host (externo | Steam vanilla 64-bit: use pattern scan)");
        auto* fhOuter = new QVBoxLayout(fhBox);

        auto* row1 = new QHBoxLayout();
        row1->addWidget(new QLabel("Processo:"));
        processNameEdit_ = new QLineEdit("iw4mp.exe");
        processNameEdit_->setMaximumWidth(130);
        row1->addWidget(processNameEdit_);
        row1->addWidget(new QLabel("Offset manual (hex):"));
        offsetEdit_ = new QLineEdit("0");
        offsetEdit_->setMaximumWidth(110);
        row1->addWidget(offsetEdit_);
        row1->addWidget(new QLabel("Valor:"));
        forceValueSpin_ = new QSpinBox();
        forceValueSpin_->setRange(0, 255);
        forceValueSpin_->setValue(1); // 1 = host on na maioria dos flags/dvars
        forceValueSpin_->setMaximumWidth(70);
        row1->addWidget(forceValueSpin_);
        usePointerPlus12_ = new QCheckBox("ptr+12");
        usePointerPlus12_->setChecked(false); // 64-bit: global dvar* (desmarque ptr+12)
        row1->addWidget(usePointerPlus12_);
        row1->addStretch();
        fhOuter->addLayout(row1);

        auto* row2 = new QHBoxLayout();
        row2->addWidget(new QLabel("Pattern (AOB):"));
        patternEdit_ = new QLineEdit();
        patternEdit_->setText(
            "45 33 C0 48 8D 0D ?? ?? ?? ?? 33 D2 E8 ?? ?? ?? ?? 4C 8D 0D");
        patternEdit_->setPlaceholderText("MW2 64-bit: 45 33 C0 48 8D 0D ?? ?? ?? ?? 33 D2 E8 ?? ?? ?? ?? 4C 8D 0D");
        row2->addWidget(patternEdit_, 1);
        scanButton_ = new QPushButton("Escanear pattern");
        row2->addWidget(scanButton_);
        fhOuter->addLayout(row2);

        auto* row3 = new QHBoxLayout();
        forceHostButton_ = new QPushButton("Ativar Force Host");
        forceHostButton_->setCheckable(true);
        row3->addWidget(forceHostButton_);
        forceHostStatus_ = new QLabel("Inativo | 64-bit: desmarque ptr+12 e Valor=1 após o scan");
        row3->addWidget(forceHostStatus_, 1);
        fhOuter->addLayout(row3);
        layout->addWidget(fhBox);

        auto* searchRow = new QHBoxLayout();
        searchRow->addWidget(new QLabel("Pesquisar:"));
        search_ = new QLineEdit();
        search_->setPlaceholderText("Filtrar por nick, IP, porta...");
        searchRow->addWidget(search_, 1);
        layout->addLayout(searchRow);

        // Tabela: Nick | IP | Porta | Pacotes | Direção | Status | Última
        table_ = new QTableWidget(0, 7);
        table_->setHorizontalHeaderLabels(
            {"Nick", "Endpoint remoto (IP)", "Porta", "Pacotes (in / out)",
             "Direção", "Status", "Última atividade"});
        table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_->setSelectionMode(QAbstractItemView::SingleSelection);
        table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table_->setAlternatingRowColors(true);
        table_->setSortingEnabled(true);
        layout->addWidget(table_, 1);

        status_ = new QLabel(
            "Pronto. Nicks são extraídos de pacotes partystate (método MW2sa / RE pública).");
        layout->addWidget(status_);
        setCentralWidget(root);

        connect(refreshButton_, &QPushButton::clicked, this, [this] { loadAdapters(); });
        connect(startButton_, &QPushButton::clicked, this, [this] { startCapture(); });
        connect(stopButton_, &QPushButton::clicked, this, [this] { stopCapture(); });
        connect(blockButton_, &QPushButton::clicked, this, [this] { changeFirewall(true); });
        connect(unblockButton_, &QPushButton::clicked, this, [this] { changeFirewall(false); });
        connect(exportButton_, &QPushButton::clicked, this, [this] { exportCsv(); });
        connect(search_, &QLineEdit::textChanged, this, [this] { filterRows(); });
        connect(forceHostButton_, &QPushButton::toggled, this, [this](bool on) {
            if (on) startForceHost(); else stopForceHost();
        });
        connect(scanButton_, &QPushButton::clicked, this, [this] { runPatternScan(); });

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
                *forceHostButton_{}, *scanButton_{};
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

    std::atomic_bool forceHostRunning_{false};
    std::thread forceHostThread_;
    std::atomic<uintptr_t> resolvedAddress_{0};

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
        const char* expression = "udp and (portrange 28960-29050 or portrange 3074-3200 or portrange 27014-27016)";
        if (pcap_compile(captureHandle_, &filter, expression, 1, PCAP_NETMASK_UNKNOWN) == 0) {
            pcap_setfilter(captureHandle_, &filter);
            pcap_freecode(&filter);
        }

        running_ = true;
        startButton_->setEnabled(false);
        stopButton_->setEnabled(true);
        adapters_->setEnabled(false);
        status_->setText("Capturando MW2 (28960+) e MW3 (3074+)...");

        QPointer<MainWindow> self(this);
        captureThread_ = std::thread([this, self] {
            pcap_pkthdr* header = nullptr;
            const u_char* packet = nullptr;
            while (running_) {
                const int result = pcap_next_ex(captureHandle_, &header, &packet);
                if (result == 1 && header && packet)
                    processPacket(header, packet, self);
                else if (result == -1 || result == -2)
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
        if (status_) status_->setText("Captura parada.");
    }

    void processPacket(const pcap_pkthdr* header,
                       const u_char* packet,
                       QPointer<MainWindow> self) {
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

        const quint16 fragmentField =
            (quint16(ip[6]) << 8) | quint16(ip[7]);
        if ((fragmentField & 0x3fff) != 0)
            return;

        const u_char* udp = ip + ipHeaderLength;
        const quint16 srcPort = (quint16(udp[0]) << 8) | quint16(udp[1]);
        const quint16 dstPort = (quint16(udp[2]) << 8) | quint16(udp[3]);

        const bool sourceIsGamePort = isTargetPort(srcPort);
        const bool destinationIsGamePort = isTargetPort(dstPort);
        if (sourceIsGamePort == destinationIsGamePort)
            return;

        const QString srcIp = ipv4String(ip + 12);
        const QString dstIp = ipv4String(ip + 16);
        const QString remoteIp   = sourceIsGamePort ? dstIp : srcIp;
        const quint16 remotePort = sourceIsGamePort ? dstPort : srcPort;
        const bool isOutgoing    = sourceIsGamePort;

        // Payload UDP (após 8 bytes de header UDP)
        const int udpPayloadOffset = ethernetHeaderLength + ipHeaderLength + 8;
        const int udpPayloadLen = int(header->caplen) - udpPayloadOffset;
        QString extractedNick;

        if (udpPayloadLen >= 8) {
            const u_char* payload = packet + udpPayloadOffset;
            if (looksLikePartyPayload(payload, udpPayloadLen) || udpPayloadLen >= 64) {
                const QStringList nicks = extractNicksFromPayload(payload, udpPayloadLen);
                if (!nicks.isEmpty())
                    extractedNick = nicks.first();
            }
        }

        const QString port = QString::number(remotePort);
        const QString time =
            QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss");

        if (!self)
            return;

        QMetaObject::invokeMethod(
            self,
            [self, remoteIp, port, isOutgoing, time, extractedNick] {
                if (!self)
                    return;
                self->upsertRow(remoteIp, port, isOutgoing, time, extractedNick);
            },
            Qt::QueuedConnection);
    }

    void upsertRow(const QString& ip,
                   const QString& port,
                   bool isOutgoing,
                   const QString& time,
                   const QString& nick) {
        const QString key = ip + ":" + port;

        EndpointStats& st = stats_[key];
        if (isOutgoing)
            ++st.packetsOut;
        else
            ++st.packetsIn;
        st.lastSeen = time;
        if (!nick.isEmpty())
            st.nick = nick; // atualiza quando chega partystate

        int row = -1;
        for (int i = 0; i < table_->rowCount(); ++i) {
            if (table_->item(i, 1) && table_->item(i, 2) &&
                table_->item(i, 1)->text() == ip &&
                table_->item(i, 2)->text() == port) {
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

        const QString values[] = {
            st.nick.isEmpty() ? QString("-") : st.nick,
            ip, port, packets, direction, status, time
        };

        for (int column = 0; column < 7; ++column) {
            if (!table_->item(row, column))
                table_->setItem(row, column, new QTableWidgetItem());
            table_->item(row, column)->setText(values[column]);
            if (column == 3)
                table_->item(row, column)->setData(
                    Qt::UserRole, qint64(st.packetsIn + st.packetsOut));
        }

        table_->setSortingEnabled(sortingWasEnabled);
        filterRows();
        status_->setText(
            QString("Endpoints: %1 | Nicks resolvidos: %2")
                .arg(table_->rowCount())
                .arg(countResolvedNicks()));
    }

    int countResolvedNicks() const {
        int n = 0;
        for (auto it = stats_.constBegin(); it != stats_.constEnd(); ++it)
            if (!it.value().nick.isEmpty())
                ++n;
        return n;
    }

    QString selectedIp() const {
        const auto rows = table_->selectionModel()->selectedRows();
        if (rows.isEmpty())
            return {};
        const int row = rows.first().row();
        if (!table_->item(row, 1))
            return {};
        return table_->item(row, 1)->text();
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

        const QString ruleName = QString("MWLobbyAdmin_Block_%1").arg(ip);
        QStringList args;
        if (block) {
            QProcess::execute("netsh",
                              {"advfirewall", "firewall", "delete", "rule",
                               QString("name=%1").arg(quoteForNetsh(ruleName))});
            args = {"advfirewall", "firewall", "add", "rule",
                    QString("name=%1").arg(quoteForNetsh(ruleName)),
                    "dir=in", "action=block",
                    QString("remoteip=%1").arg(ip), "enable=yes"};
        } else {
            args = {"advfirewall", "firewall", "delete", "rule",
                    QString("name=%1").arg(quoteForNetsh(ruleName))};
        }

        QProcess process;
        process.start("netsh", args);
        process.waitForFinished(10000);

        if (process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0) {
            QMessageBox::warning(
                this, "Firewall",
                "Não foi possível alterar o Firewall. Execute como administrador.\n" +
                    QString::fromLocal8Bit(process.readAllStandardError()));
            return;
        }

        if (block)
            blocked_.insert(ip);
        else
            blocked_.remove(ip);

        for (int i = 0; i < table_->rowCount(); ++i) {
            if (table_->item(i, 1) && table_->item(i, 1)->text() == ip)
                table_->item(i, 5)->setText(block ? "Bloqueado" : "Observado");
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
        out << "Nick,IP remoto,Porta,Pacotes entrada,Pacotes saida,Direcao,Status,Ultima atividade\n";

        for (int row = 0; row < table_->rowCount(); ++row) {
            QStringList fields;
            for (int column = 0; column < 7; ++column) {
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
            for (int column = 0; column < 7 && !matches; ++column) {
                if (table_->item(row, column))
                    matches = table_->item(row, column)->text().contains(
                        term, Qt::CaseInsensitive);
            }
            table_->setRowHidden(row, !matches);
        }
    }

    uintptr_t parseManualOffset() const {
        QString s = offsetEdit_->text().trimmed();
        if (s.startsWith("0x", Qt::CaseInsensitive))
            s = s.mid(2);
        bool ok = false;
        const quint64 v = s.toULongLong(&ok, 16);
        if (!ok)
            return 0;
        return static_cast<uintptr_t>(v);
    }

    void runPatternScan() {
        const QString procName = processNameEdit_->text().trimmed();
        if (procName.isEmpty()) {
            QMessageBox::warning(this, "Scan", "Informe o nome do processo.");
            return;
        }
        const DWORD pid = findProcessId(procName);
        if (pid == 0) {
            forceHostStatus_->setText("Processo não encontrado");
            QMessageBox::warning(this, "Scan",
                                 QString("Processo \"%1\" não está em execução.").arg(procName));
            return;
        }
        const bool is64 = isProcess64Bit(pid);
        const QString patText = patternEdit_->text().trimmed();
        if (patText.isEmpty()) {
            const uintptr_t off = parseManualOffset();
            resolvedAddress_ = off;
            forceHostStatus_->setText(
                QString("PID %1 | %2-bit | offset manual 0x%3")
                    .arg(pid).arg(is64 ? "64" : "32").arg(off, 0, 16));
            return;
        }
        const std::vector<int> pattern = parsePattern(patText);
        if (pattern.empty()) {
            QMessageBox::warning(
                this, "Scan",
                "Pattern inválido ou vazio.\n\n"
                "Use só bytes hex e ??, por exemplo:\n"
                "45 33 C0 48 8D 0D ?? ?? ?? ?? 33 D2 E8 ?? ?? ?? ?? 4C 8D 0D\n\n"
                "Não deixe só o texto cinza do placeholder — o campo precisa ter valor.");
            return;
        }
        forceHostStatus_->setText(
            QString("PID %1 | %2-bit | escaneando %3 bytes...")
                .arg(pid).arg(is64 ? "64" : "32").arg(pattern.size()));
        QApplication::setOverrideCursor(Qt::WaitCursor);
        QApplication::processEvents();
        uintptr_t modBase = 0;
        const uintptr_t found = scanProcessReadable(pid, pattern, &modBase);
        QApplication::restoreOverrideCursor();
        if (found == 0) {
            resolvedAddress_ = 0;
            forceHostStatus_->setText(
                QString("PID %1 | %2-bit | pattern NÃO encontrado (%3 bytes)")
                    .arg(pid).arg(is64 ? "64" : "32").arg(pattern.size()));
            QMessageBox::warning(
                this, "Scan",
                QString("Pattern não encontrado.\n"
                        "Bytes do pattern: %1\n"
                        "Base do módulo: 0x%2\n\n"
                        "Confirme que o jogo está aberto, o app está como Admin, "
                        "e o AOB corresponde a este build.")
                    .arg(pattern.size())
                    .arg(modBase, 0, 16));
            return;
        }

        // Resolve mov [rip+disp], rax próximos ao hit → globais (dvar*)
        const auto globals = resolveRipGlobalsNear(pid, found);
        QStringList globalLines;
        uintptr_t chosen = found;
        if (!globals.empty()) {
            chosen = globals.front().globalVa;
            for (const auto& g : globals) {
                uintptr_t pointed = 0;
                QString ptrInfo;
                if (readProcessPointer(pid, g.globalVa, &pointed) && pointed != 0)
                    ptrInfo = QString(" -> *0x%1").arg(pointed, 0, 16);
                globalLines << QString("  global 0x%1%2")
                                   .arg(g.globalVa, 0, 16)
                                   .arg(ptrInfo);
            }
            offsetEdit_->setText(QString::number(chosen, 16));
        }

        resolvedAddress_ = chosen;
        forceHostStatus_->setText(
            QString("PID %1 | %2-bit | hit 0x%3 | alvo 0x%4")
                .arg(pid).arg(is64 ? "64" : "32")
                .arg(found, 0, 16).arg(chosen, 0, 16));

        QString msg = QString("Pattern em 0x%1.\n").arg(found, 0, 16);
        if (globalLines.isEmpty()) {
            msg += "Nenhum mov [rip+disp] próximo — usando endereço do pattern.";
        } else {
            msg += QString("Globais RIP resolvidos (%1):\n").arg(globals.size());
            msg += globalLines.join("\n");
            msg += "\n\nOffset manual = primeiro global. Force Host usa esse alvo.";
        }
        status_->setText(QString("Scan OK — alvo 0x%1").arg(chosen, 0, 16));
        QMessageBox::information(this, "Pattern scan", msg);
    }

    void startForceHost() {
        const QString procName = processNameEdit_->text().trimmed();
        if (procName.isEmpty()) {
            forceHostButton_->setChecked(false);
            return;
        }
        const DWORD pid = findProcessId(procName);
        if (pid == 0) {
            forceHostButton_->setChecked(false);
            forceHostStatus_->setText("Processo não encontrado");
            return;
        }
        const bool is64 = isProcess64Bit(pid);
        uintptr_t target = resolvedAddress_.load();
        if (target == 0)
            target = parseManualOffset();
        if (target == 0) {
            forceHostButton_->setChecked(false);
            QMessageBox::warning(this, "Force Host",
                                 "Nenhum endereço resolvido. Use pattern scan ou offset.");
            return;
        }
        HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
                               FALSE, pid);
        if (!h) {
            forceHostButton_->setChecked(false);
            forceHostStatus_->setText("Sem permissão (Admin?)");
            return;
        }
        CloseHandle(h);

        forceHostRunning_ = true;
        forceHostButton_->setText("Desativar Force Host");
        forceHostStatus_->setText(
            QString("Ativo | PID %1 | %2-bit | @ 0x%3")
                .arg(pid).arg(is64 ? "64" : "32").arg(target, 0, 16));

        const quint32 value = static_cast<quint32>(forceValueSpin_->value());
        const bool usePlus12 = usePointerPlus12_->isChecked();
        const QString nameCopy = procName;
        const uintptr_t addrCopy = target;

        forceHostThread_ = std::thread([this, nameCopy, addrCopy, value, usePlus12, is64] {
            while (forceHostRunning_) {
                const DWORD pid = findProcessId(nameCopy);
                if (pid != 0) {
                    if (usePlus12) {
                        // Party pointer clássico
                        if (is64) {
                            quint64 hostPtr = 0;
                            if (readProcessUInt64(pid, addrCopy, &hostPtr) && hostPtr > 0x10000) {
                                writeProcessUInt32(pid, static_cast<uintptr_t>(hostPtr) + 12, value);
                                writeProcessUInt32(pid, static_cast<uintptr_t>(hostPtr) + 0x10, value);
                            }
                        } else {
                            quint32 hostPtr = 0;
                            if (readProcessUInt32(pid, addrCopy, &hostPtr) && hostPtr != 0)
                                writeProcessUInt32(pid, static_cast<uintptr_t>(hostPtr) + 12, value);
                        }
                    } else {
                        // Global de dvar*: lê ponteiro e grava current em offsets comuns
                        if (is64) {
                            quint64 dvarPtr = 0;
                            if (readProcessUInt64(pid, addrCopy, &dvarPtr) && dvarPtr > 0x10000) {
                                writeProcessUInt32(pid, static_cast<uintptr_t>(dvarPtr) + 0x20, value);
                                writeProcessUInt32(pid, static_cast<uintptr_t>(dvarPtr) + 0x28, value);
                            } else {
                                writeProcessUInt32(pid, addrCopy, value);
                            }
                        } else {
                            writeProcessUInt32(pid, addrCopy, value);
                        }
                    }
                }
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
