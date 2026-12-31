#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iphlpapi.h>
#include <winsvc.h>
#include <pcap.h>

#include <QApplication>
#include <QEvent>
#include <QPlainTextEdit>
#include "mw3_periods.h"
#include "mw3_periods_tests.h"
#include <QMainWindow>
#include <QWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPushButton>
#include <QMenu>
#include <QAction>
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
#include <QElapsedTimer>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QDir>
#include <QFileInfo>
#include <QCryptographicHash>
#include <QInputDialog>
#include <QVector>
#include <QClipboard>
#include "x64_disassembler.h"
#include "mw2_forcehost_profile.h"
#include "mw3_steam_x64_profile.h"
#include "iw4x_x64_reference.h"
#include "iw4x_nat_migration_profile.h"
#include "iw4x_oob_protocol.h"
#include <QSignalBlocker>
#include "mw_diagnostics_tests.h"
#include "mw3_list.h"
#include "mw3_local.h"
#include "../mw3/steam_tail.h"
#include "../mw3/server_tests.h"
#include "mw3_sources.h"

#include <atomic>
#include <thread>
#include <mutex>
#include <cstdint>
#include <vector>
#include <cstring>
#include <algorithm>
#include <iterator>
#include <limits>
#include <optional>
#include <utility>
#include <string>

#pragma comment(lib, "psapi.lib")

#ifndef MW2_LOBBY_ADMIN_GIT_COMMIT
#define MW2_LOBBY_ADMIN_GIT_COMMIT "unknown"
#endif

namespace {

enum class GameKind { Unknown, MW2, MW3 };

struct EndpointStats {
    QString nick;
    quint64 packetsSent = 0;
    quint64 packetsReceived = 0;
    quint64 bytesSent = 0;
    quint64 bytesReceived = 0;
    QMap<QString, quint64> oobCommandsSent;
    QMap<QString, quint64> oobCommandsReceived;
    quint64 playlistResponsePackets = 0;
    quint64 playlistHashMatches = 0;
    quint64 playlistHashMismatches = 0;
    quint64 playlistDecodeFailures = 0;
    quint64 lastPlaylistCompressedBytes = 0;
    bool lastPlaylistHashFieldPresent = false;
    bool lastPlaylistBufferFieldPresent = false;
    quint32 lastPlaylistExpectedHash = 0;
    quint32 lastPlaylistComputedHash = 0;
    QString lastPlaylistStatus;
    mw3diag::History local3074;
    std::uint64_t captureOrdinal = 0;
};

bool ensureNpcapRuntime() {
    HMODULE wpcap = LoadLibraryW(L"wpcap.dll");
    if (!wpcap)
        return false;
    FreeLibrary(wpcap);
    return true;
}

QString ipv4String(const u_char* p) {
    char buf[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, p, buf, sizeof(buf)))
        return {};
    return QString::fromLatin1(buf);
}

QSet<QString> getAdapterIPv4Addresses(const QString& deviceName) {
    QSet<QString> result;
    char errbuf[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* devices = nullptr;
    if (pcap_findalldevs(&devices, errbuf) != 0)
        return result;
    for (pcap_if_t* device = devices; device; device = device->next) {
        if (!device->name || QString::fromLocal8Bit(device->name) != deviceName)
            continue;
        for (pcap_addr_t* address = device->addresses; address; address = address->next) {
            if (!address->addr || address->addr->sa_family != AF_INET)
                continue;
            const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(address->addr);
            char text[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &ipv4->sin_addr, text, sizeof(text)))
                result.insert(QString::fromLatin1(text));
        }
        break;
    }
    pcap_freealldevs(devices);
    return result;
}

QString normalizeNpcapAdapterIdentifier(QString identifier) {
    identifier = identifier.trimmed().toLower();
    const QString npfPrefix = QStringLiteral("\\device\\npf_");
    if (identifier.startsWith(npfPrefix))
        identifier.remove(0, npfPrefix.size());
    identifier.remove(QRegularExpression(QStringLiteral("[^a-z0-9]")));
    return identifier;
}

bool isRealtekAdapterText(const QString& text) {
    return text.contains(QStringLiteral("realtek"), Qt::CaseInsensitive);
}

QMap<QString, QString> getWindowsAdapterDescriptions() {
    QMap<QString, QString> result;
    ULONG bytes = 0;
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                        GAA_FLAG_SKIP_DNS_SERVER;
    if (GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, nullptr, &bytes) != ERROR_BUFFER_OVERFLOW ||
        bytes == 0)
        return result;

    std::vector<unsigned char> storage(bytes);
    auto* adapters = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(storage.data());
    if (GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, adapters, &bytes) != NO_ERROR)
        return result;

    for (auto* adapter = adapters; adapter; adapter = adapter->Next) {
        if (!adapter->AdapterName)
            continue;
        const QString identifier = normalizeNpcapAdapterIdentifier(
            QString::fromLocal8Bit(adapter->AdapterName));
        if (identifier.isEmpty())
            continue;

        QStringList labels;
        if (adapter->Description)
            labels << QString::fromWCharArray(adapter->Description);
        if (adapter->FriendlyName)
            labels << QString::fromWCharArray(adapter->FriendlyName);
        result.insert(identifier, labels.join(QStringLiteral(" | ")));
    }
    return result;
}

bool isRealtekNpcapDevice(const pcap_if_t* device,
                          const QMap<QString, QString>& windowsAdapters) {
    if (!device || !device->name)
        return false;

    const QString deviceName = QString::fromLocal8Bit(device->name);
    const QString description = device->description
        ? QString::fromLocal8Bit(device->description) : QString();
    if (isRealtekAdapterText(description) || isRealtekAdapterText(deviceName))
        return true;

    const QString identifier = normalizeNpcapAdapterIdentifier(deviceName);
    const QString windowsLabel = windowsAdapters.value(identifier);
    return !windowsLabel.isEmpty() && isRealtekAdapterText(windowsLabel);
}

QString realtekNpcapDisplayName(const pcap_if_t* device,
                               const QMap<QString, QString>& windowsAdapters) {
    if (!device || !device->name)
        return QStringLiteral("Realtek");

    const QString deviceName = QString::fromLocal8Bit(device->name);
    const QString npcapLabel = device->description
        ? QString::fromLocal8Bit(device->description) : deviceName;
    const QString windowsLabel = windowsAdapters.value(
        normalizeNpcapAdapterIdentifier(deviceName));
    if (!windowsLabel.isEmpty() && isRealtekAdapterText(windowsLabel)) {
        if (!npcapLabel.isEmpty() && !isRealtekAdapterText(npcapLabel)) {
            return QStringLiteral("%1 [Npcap: %2]").arg(windowsLabel, npcapLabel);
        }
        return windowsLabel;
    }
    return npcapLabel;
}

bool isRealtekNpcapDeviceName(const QString& deviceName) {
    char errbuf[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* devices = nullptr;
    if (pcap_findalldevs(&devices, errbuf) != 0)
        return false;

    const QMap<QString, QString> windowsAdapters = getWindowsAdapterDescriptions();
    bool found = false;
    for (pcap_if_t* device = devices; device; device = device->next) {
        if (device->name &&
            QString::fromLocal8Bit(device->name) == deviceName) {
            found = isRealtekNpcapDevice(device, windowsAdapters);
            break;
        }
    }
    pcap_freealldevs(devices);
    return found;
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
bool isPrimaryGamePort(quint16 p, GameKind game) {
    if (game == GameKind::MW2)
        return isMw2Port(p);
    if (game == GameKind::MW3)
        return p >= 3074 && p <= 3200;
    return isMw2Port(p) || (p >= 3074 && p <= 3200);
}

const char* bpfForGame(GameKind game) {
    Q_UNUSED(game);
    // Capture all IPv4 UDP fragments (including non-initial fragments); exact
    // game/peer ports are filtered in user space after UDP reassembly.
    return "ip proto 17 or (vlan and ip proto 17) or "
           "(vlan and vlan and ip proto 17)";
}

bool isTargetPort(quint16 port, GameKind game) {
    if (game == GameKind::MW2)
        return isMw2Port(port) || (port >= 30000 && port <= 30150);
    if (game == GameKind::MW3)
        return isMw3Port(port);
    return isMw2Port(port) || isMw3Port(port) ||
           (port >= 30000 && port <= 30150);
}

// A process-owned UDP port is evidence about the LOCAL socket only.
// Never compare it against an unclassified remote port: that creates false
// positives when a peer happens to use the same numeric port.
bool isGamePacketRelevant(GameKind game, quint16 sourcePort, quint16 destinationPort,
                          bool sourceAddressIsLocal, bool destinationAddressIsLocal,
                          const QSet<quint16>& processOwnedPorts) {
    return isTargetPort(sourcePort, game) ||
           isTargetPort(destinationPort, game) ||
           (sourceAddressIsLocal && processOwnedPorts.contains(sourcePort)) ||
           (destinationAddressIsLocal && processOwnedPorts.contains(destinationPort));
}

// Used only as a fallback when Windows cannot match either packet IP to a local
// adapter. In that case PID-owned ports cannot safely identify packet direction.
bool isPrimaryGameTrafficPort(quint16 port, GameKind game) {
    return isPrimaryGamePort(port, game);
}

constexpr quint64 kMw3PeerDisplayPacketThreshold = 3;
constexpr auto kMw3PeerPendingIdentity = "Endpoint MW3 (identidade não confirmada)";

bool shouldDisplayMw3PeerCandidate(GameKind game,
                                   bool endpointDirectionKnown,
                                   bool targetGamePort,
                                   const QString& remoteIp,
                                   quint16 remotePort,
                                   quint64 observedPackets) {
    return game == GameKind::MW3 &&
           endpointDirectionKnown &&
           targetGamePort &&
           !remoteIp.isEmpty() &&
           remotePort != 0 &&
           observedPackets >= kMw3PeerDisplayPacketThreshold;
}

bool hasMw2PartystateMarker(const u_char* payload, int length) {
    static constexpr char marker[] = "partystate";
    return payload && length >= 16 &&
           payload[0] == 0xFF && payload[1] == 0xFF &&
           payload[2] == 0xFF && payload[3] == 0xFF &&
           payload[4] == 0x30 &&
           memcmp(payload + 5, marker, 10) == 0 &&
           payload[15] == 0;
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

std::optional<bool> processIs64Bit(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return std::nullopt;
    BOOL wow64 = FALSE;
    const BOOL ok = IsWow64Process(h, &wow64);
    CloseHandle(h);
    if (!ok)
        return std::nullopt;
    return !wow64;
}

QString processImagePath(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h)
        return {};
    std::vector<wchar_t> path(32768);
    DWORD length = static_cast<DWORD>(path.size());
    const BOOL ok = QueryFullProcessImageNameW(h, 0, path.data(), &length);
    CloseHandle(h);
    return ok ? QString::fromWCharArray(path.data(), int(length)) : QString();
}

QString processSha256(DWORD pid) {
    const QString path = processImagePath(pid);
    if (path.isEmpty())
        return {};
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return {};
    QCryptographicHash hash(QCryptographicHash::Sha256);
    while (!file.atEnd()) {
        const QByteArray chunk = file.read(1024 * 1024);
        if (chunk.isEmpty() && file.error() != QFileDevice::NoError)
            return {};
        hash.addData(chunk);
    }
    return QString::fromLatin1(hash.result().toHex());
}


// ---- Remote bridge loader for the verified MW2 Steam x64 profile ----
uintptr_t remoteModuleBase(DWORD pid, const QString& moduleName) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;

    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    uintptr_t base = 0;
    if (Module32FirstW(snapshot, &entry)) {
        do {
            if (QString::fromWCharArray(entry.szModule).compare(
                    moduleName, Qt::CaseInsensitive) == 0) {
                base = reinterpret_cast<uintptr_t>(entry.modBaseAddr);
                break;
            }
        } while (Module32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return base;
}

bool injectRemoteBridgeDll(HANDLE process, DWORD pid, const QString& dllPath,
                           QString* error) {
    const QString dllName = QFileInfo(dllPath).fileName();
    if (remoteModuleBase(pid, dllName) != 0)
        return true;

    const std::wstring widePath = QDir::toNativeSeparators(dllPath).toStdWString();
    if (widePath.empty()) {
        if (error) *error = QStringLiteral("Caminho da DLL vazio.");
        return false;
    }

    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC localLoadLibrary = kernel32
        ? GetProcAddress(kernel32, "LoadLibraryW") : nullptr;
    if (!localLoadLibrary) {
        if (error) *error = QStringLiteral("Nao foi possivel resolver LoadLibraryW.");
        return false;
    }

    HMODULE localOwner = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(localLoadLibrary), &localOwner) ||
        !localOwner) {
        if (error) *error = QStringLiteral("Nao foi possivel localizar o modulo que contem LoadLibraryW.");
        return false;
    }

    std::vector<wchar_t> ownerPath(32768);
    const DWORD ownerPathLength = GetModuleFileNameW(
        localOwner, ownerPath.data(), static_cast<DWORD>(ownerPath.size()));
    if (ownerPathLength == 0 || ownerPathLength >= ownerPath.size()) {
        if (error) *error = QStringLiteral("Nao foi possivel identificar o modulo de LoadLibraryW.");
        return false;
    }

    const QString ownerName = QFileInfo(
        QString::fromWCharArray(ownerPath.data(), static_cast<int>(ownerPathLength))).fileName();
    const uintptr_t remoteOwner = remoteModuleBase(pid, ownerName);
    if (!remoteOwner) {
        if (error) *error = QStringLiteral("O modulo remoto %1 nao foi encontrado.").arg(ownerName);
        return false;
    }

    const uintptr_t localOwnerBase = reinterpret_cast<uintptr_t>(localOwner);
    const uintptr_t localLoadAddress = reinterpret_cast<uintptr_t>(localLoadLibrary);
    if (localLoadAddress < localOwnerBase) {
        if (error) *error = QStringLiteral("Endereco local de LoadLibraryW inconsistente.");
        return false;
    }
    const uintptr_t loadLibraryRva = localLoadAddress - localOwnerBase;
    const uintptr_t remoteLoadAddress = remoteOwner + loadLibraryRva;

    const SIZE_T pathBytes = (widePath.size() + 1) * sizeof(wchar_t);
    void* remotePath = VirtualAllocEx(
        process, nullptr, pathBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remotePath) {
        if (error) *error = QStringLiteral("VirtualAllocEx falhou ao preparar o caminho da DLL (erro %1).")
            .arg(GetLastError());
        return false;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(process, remotePath, widePath.c_str(), pathBytes, &written) ||
        written != pathBytes) {
        const DWORD code = GetLastError();
        VirtualFreeEx(process, remotePath, 0, MEM_RELEASE);
        if (error) *error = QStringLiteral("WriteProcessMemory falhou ao enviar o caminho da DLL (erro %1).")
            .arg(code);
        return false;
    }

    HANDLE thread = CreateRemoteThread(
        process, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(remoteLoadAddress),
        remotePath, 0, nullptr);
    if (!thread) {
        const DWORD code = GetLastError();
        VirtualFreeEx(process, remotePath, 0, MEM_RELEASE);
        if (error) *error = QStringLiteral("CreateRemoteThread para LoadLibraryW falhou (erro %1).")
            .arg(code);
        return false;
    }

    const DWORD wait = WaitForSingleObject(thread, 20000);
    DWORD threadResult = 0;
    const bool completed = wait == WAIT_OBJECT_0 &&
                           GetExitCodeThread(thread, &threadResult);
    CloseHandle(thread);

    if (completed)
        VirtualFreeEx(process, remotePath, 0, MEM_RELEASE);

    if (!completed) {
        if (error) *error = QStringLiteral(
            "A chamada remota de LoadLibraryW nao terminou corretamente (wait=%1).")
            .arg(wait);
        return false;
    }

    for (int attempt = 0; attempt < 30; ++attempt) {
        if (remoteModuleBase(pid, dllName) != 0)
            return true;
        Sleep(50);
    }

    if (error) *error = QStringLiteral(
        "LoadLibraryW terminou, mas %1 nao apareceu na lista de modulos do jogo.")
        .arg(dllName);
    return false;
}

bool callRemoteBridgeExport(DWORD pid, const QString& dllPath,
                            const char* exportName, uintptr_t argument,
                            DWORD* returnedValue, QString* error) {
    if (returnedValue)
        *returnedValue = 0;
    if (!pid || !exportName) {
        if (error) *error = QStringLiteral("PID ou nome de exportacao invalido.");
        return false;
    }

    constexpr DWORD access =
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ;
    HANDLE process = OpenProcess(access, FALSE, pid);
    if (!process) {
        if (error) *error = QStringLiteral(
            "OpenProcess falhou (erro %1). Execute o MW Lobby Admin com a mesma elevacao do jogo.")
            .arg(GetLastError());
        return false;
    }

    if (!injectRemoteBridgeDll(process, pid, dllPath, error)) {
        CloseHandle(process);
        return false;
    }

    const std::wstring widePath = QDir::toNativeSeparators(dllPath).toStdWString();
    HMODULE localDll = LoadLibraryExW(
        widePath.c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!localDll) {
        const DWORD code = GetLastError();
        CloseHandle(process);
        if (error) *error = QStringLiteral("Nao foi possivel mapear localmente a DLL para resolver exports (erro %1).")
            .arg(code);
        return false;
    }

    FARPROC localExport = GetProcAddress(localDll, exportName);
    const uintptr_t remoteDll = remoteModuleBase(pid, QFileInfo(dllPath).fileName());
    if (!localExport || !remoteDll) {
        FreeLibrary(localDll);
        CloseHandle(process);
        if (error) *error = QStringLiteral("Exportacao %1 ou modulo remoto nao encontrado.")
            .arg(QString::fromLatin1(exportName));
        return false;
    }

    const uintptr_t localBase = reinterpret_cast<uintptr_t>(localDll);
    const uintptr_t localAddress = reinterpret_cast<uintptr_t>(localExport);
    if (localAddress < localBase) {
        FreeLibrary(localDll);
        CloseHandle(process);
        if (error) *error = QStringLiteral("RVA da exportacao remota inconsistente.");
        return false;
    }

    const uintptr_t remoteAddress = remoteDll + (localAddress - localBase);
    HANDLE thread = CreateRemoteThread(
        process, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(remoteAddress),
        reinterpret_cast<void*>(argument), 0, nullptr);

    if (!thread) {
        const DWORD code = GetLastError();
        FreeLibrary(localDll);
        CloseHandle(process);
        if (error) *error = QStringLiteral("CreateRemoteThread para %1 falhou (erro %2).")
            .arg(QString::fromLatin1(exportName)).arg(code);
        return false;
    }

    const DWORD wait = WaitForSingleObject(thread, 15000);
    DWORD exitCode = 0;
    const bool completed = wait == WAIT_OBJECT_0 &&
                           GetExitCodeThread(thread, &exitCode);
    CloseHandle(thread);
    FreeLibrary(localDll);
    CloseHandle(process);

    if (!completed) {
        if (error) *error = QStringLiteral(
            "A chamada remota %1 nao terminou corretamente (wait=%2).")
            .arg(QString::fromLatin1(exportName)).arg(wait);
        return false;
    }

    if (returnedValue)
        *returnedValue = exitCode;
    return true;
}




// ---- Inventario de processos, rede e servicos relacionados ao MW2/Steam ----
// Este subsistema e estritamente observacional: nao suspende, termina, injeta,
// altera prioridade ou escreve em memoria de qualquer processo.
struct DiagnosticProcess {
    DWORD pid = 0;
    DWORD parentPid = 0;
    QString name;
};

struct DiagnosticNetworkEndpoint {
    DWORD pid = 0;
    QString protocol;
    QString local;
    QString remote;
    QString state;
    quint16 localPort = 0;
    quint16 remotePort = 0;
};

struct ProcessEcosystemResult {
    QString report;
    bool gameFound = false;
    bool steamFound = false;
    int processCount = 0;
    int networkEndpointCount = 0;
};

QString processDiagnosticRole(QString executableName) {
    executableName = executableName.trimmed().toLower();
    if (executableName == QStringLiteral("iw4mp.exe"))
        return QStringLiteral("Jogo alvo MW2 Steam");
    if (executableName == QStringLiteral("iw5mp.exe"))
        return QStringLiteral("Jogo alvo MW3 Steam");
    if (executableName == QStringLiteral("steam.exe"))
        return QStringLiteral("Cliente Steam");
    if (executableName == QStringLiteral("steamwebhelper.exe"))
        return QStringLiteral("Componente web do Steam");
    if (executableName == QStringLiteral("steamservice.exe"))
        return QStringLiteral("Servico auxiliar Steam");
    if (executableName == QStringLiteral("gameoverlayui.exe"))
        return QStringLiteral("Overlay Steam");
    if (executableName == QStringLiteral("steamerrorreporter.exe") ||
        executableName == QStringLiteral("steamerrorreporter64.exe"))
        return QStringLiteral("Relatorio de falhas Steam");
    if (executableName == QStringLiteral("discord.exe") ||
        executableName == QStringLiteral("discordptb.exe") ||
        executableName == QStringLiteral("discordcanary.exe"))
        return QStringLiteral("Comunicacao/overlay Discord");
    if (executableName == QStringLiteral("overwolf.exe") ||
        executableName == QStringLiteral("overwolfbrowser.exe"))
        return QStringLiteral("Plataforma de overlay Overwolf");
    if (executableName == QStringLiteral("obs64.exe") ||
        executableName == QStringLiteral("obs32.exe") ||
        executableName == QStringLiteral("obs.exe") ||
        executableName == QStringLiteral("xsplit.core.exe") ||
        executableName == QStringLiteral("xsplit.gamecaster.exe") ||
        executableName == QStringLiteral("medal.exe") ||
        executableName == QStringLiteral("outplayed.exe"))
        return QStringLiteral("Captura/gravacao de jogo");
    if (executableName == QStringLiteral("rtss.exe") ||
        executableName == QStringLiteral("msiafterburner.exe"))
        return QStringLiteral("Monitoramento/overlay de desempenho");
    if (executableName == QStringLiteral("nvidia share.exe") ||
        executableName == QStringLiteral("nvidia app.exe") ||
        executableName == QStringLiteral("nvcontainer.exe") ||
        executableName == QStringLiteral("radeonsoftware.exe") ||
        executableName == QStringLiteral("amdsoftware.exe"))
        return QStringLiteral("Driver/GPU/overlay");
    if (executableName == QStringLiteral("gamebar.exe") ||
        executableName == QStringLiteral("gamebarftserver.exe") ||
        executableName == QStringLiteral("xboxgamebarwidgets.exe") ||
        executableName == QStringLiteral("gamingservices.exe") ||
        executableName == QStringLiteral("gamingservicesnet.exe") ||
        executableName == QStringLiteral("gameinputsvc.exe"))
        return QStringLiteral("Xbox/Game Bar/Gaming Services");
    return {};
}

bool isDiagnosticNetworkPort(quint16 port, GameKind game) {
    if (isTargetPort(port, game))
        return true;
    // Portas usuais de cliente/relay Steam; a associacao ainda e confirmada
    // pelo PID dono da conexao, nao apenas pelo numero da porta.
    return (port >= 27000 && port <= 27100) ||
           port == 3478 || port == 4379 || port == 4380;
}

QString diagnosticIpv4(DWORD networkAddress) {
    IN_ADDR address{};
    address.S_un.S_addr = networkAddress;
    char text[INET_ADDRSTRLEN]{};
    if (!inet_ntop(AF_INET, &address, text, sizeof(text)))
        return QStringLiteral("?");
    return QString::fromLatin1(text);
}

QString diagnosticIpv6(const UCHAR* addressBytes) {
    char text[INET6_ADDRSTRLEN]{};
    if (!addressBytes || !inet_ntop(AF_INET6, addressBytes, text, sizeof(text)))
        return QStringLiteral("?");
    return QString::fromLatin1(text);
}

QString diagnosticTcpState(DWORD state) {
    switch (state) {
    case MIB_TCP_STATE_CLOSED: return QStringLiteral("CLOSED");
    case MIB_TCP_STATE_LISTEN: return QStringLiteral("LISTEN");
    case MIB_TCP_STATE_SYN_SENT: return QStringLiteral("SYN_SENT");
    case MIB_TCP_STATE_SYN_RCVD: return QStringLiteral("SYN_RCVD");
    case MIB_TCP_STATE_ESTAB: return QStringLiteral("ESTABLISHED");
    case MIB_TCP_STATE_FIN_WAIT1: return QStringLiteral("FIN_WAIT1");
    case MIB_TCP_STATE_FIN_WAIT2: return QStringLiteral("FIN_WAIT2");
    case MIB_TCP_STATE_CLOSE_WAIT: return QStringLiteral("CLOSE_WAIT");
    case MIB_TCP_STATE_CLOSING: return QStringLiteral("CLOSING");
    case MIB_TCP_STATE_LAST_ACK: return QStringLiteral("LAST_ACK");
    case MIB_TCP_STATE_TIME_WAIT: return QStringLiteral("TIME_WAIT");
    case MIB_TCP_STATE_DELETE_TCB: return QStringLiteral("DELETE_TCB");
    default: return QStringLiteral("STATE_%1").arg(state);
    }
}

template <typename TableCall>
bool readOwnerTable(TableCall call, ULONG addressFamily, ULONG tableClass,
                    std::vector<unsigned char>* storage) {
    if (!storage)
        return false;
    DWORD bytes = 0;
    DWORD status = call(nullptr, &bytes, FALSE, addressFamily, tableClass, 0);
    if (status != ERROR_INSUFFICIENT_BUFFER || bytes == 0)
        return false;
    storage->resize(bytes);
    status = call(storage->data(), &bytes, FALSE, addressFamily, tableClass, 0);
    if (status != NO_ERROR) {
        storage->clear();
        return false;
    }
    storage->resize(bytes);
    return true;
}

bool queryProcessOwnedUdpPorts(DWORD targetPid, QSet<quint16>* ports) {
    if (!targetPid || !ports)
        return false;

    // Capture/parser path is IPv4-only; do not mix IPv6 socket ports into
    // the IPv4 UDP classifier, where equal port numbers could be unrelated.
    QSet<quint16> discovered;
    std::vector<unsigned char> storage;

    if (readOwnerTable([](PVOID table, PDWORD size, BOOL order, ULONG family,
                          ULONG tableClass, ULONG reserved) {
            return GetExtendedUdpTable(table, size, order, family,
                                       static_cast<UDP_TABLE_CLASS>(tableClass), reserved);
        }, AF_INET, UDP_TABLE_OWNER_PID, &storage)) {
        const auto* table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(storage.data());
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& row = table->table[i];
            if (row.dwOwningPid != targetPid)
                continue;
            const quint16 port = ntohs(static_cast<u_short>(row.dwLocalPort));
            if (port != 0)
                discovered.insert(port);
        }
    }

    if (storage.empty())
        return false;

    *ports = discovered;
    return true;
}

QList<DiagnosticNetworkEndpoint> collectDiagnosticNetworkEndpoints(
    GameKind game, const QSet<DWORD>& alreadyRelevantPids, QSet<DWORD>* networkOwnerPids) {
    QList<DiagnosticNetworkEndpoint> result;
    if (networkOwnerPids)
        networkOwnerPids->clear();

    auto add = [&](const DiagnosticNetworkEndpoint& row) {
        const bool relevantPort = isDiagnosticNetworkPort(row.localPort, game) ||
                                  isDiagnosticNetworkPort(row.remotePort, game);
        if (!relevantPort && !alreadyRelevantPids.contains(row.pid))
            return;
        result.push_back(row);
        if (networkOwnerPids && relevantPort && row.pid != 0)
            networkOwnerPids->insert(row.pid);
    };

    std::vector<unsigned char> storage;
    if (readOwnerTable([](PVOID table, PDWORD size, BOOL order, ULONG family,
                          ULONG tableClass, ULONG reserved) {
            return GetExtendedUdpTable(table, size, order, family,
                                       static_cast<UDP_TABLE_CLASS>(tableClass), reserved);
        }, AF_INET, UDP_TABLE_OWNER_PID, &storage)) {
        const auto* table = reinterpret_cast<const MIB_UDPTABLE_OWNER_PID*>(storage.data());
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& source = table->table[i];
            DiagnosticNetworkEndpoint row;
            row.pid = source.dwOwningPid;
            row.protocol = QStringLiteral("UDP4");
            row.localPort = ntohs(static_cast<u_short>(source.dwLocalPort));
            row.local = QStringLiteral("%1:%2").arg(diagnosticIpv4(source.dwLocalAddr)).arg(row.localPort);
            row.remote = QStringLiteral("(sem peer TCP)");
            row.state = QStringLiteral("BOUND");
            add(row);
        }
    }

    storage.clear();
    if (readOwnerTable([](PVOID table, PDWORD size, BOOL order, ULONG family,
                          ULONG tableClass, ULONG reserved) {
            return GetExtendedUdpTable(table, size, order, family,
                                       static_cast<UDP_TABLE_CLASS>(tableClass), reserved);
        }, AF_INET6, UDP_TABLE_OWNER_PID, &storage)) {
        const auto* table = reinterpret_cast<const MIB_UDP6TABLE_OWNER_PID*>(storage.data());
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& source = table->table[i];
            DiagnosticNetworkEndpoint row;
            row.pid = source.dwOwningPid;
            row.protocol = QStringLiteral("UDP6");
            row.localPort = ntohs(static_cast<u_short>(source.dwLocalPort));
            row.local = QStringLiteral("[%1]:%2").arg(diagnosticIpv6(source.ucLocalAddr)).arg(row.localPort);
            row.remote = QStringLiteral("(sem peer TCP)");
            row.state = QStringLiteral("BOUND");
            add(row);
        }
    }

    storage.clear();
    if (readOwnerTable([](PVOID table, PDWORD size, BOOL order, ULONG family,
                          ULONG tableClass, ULONG reserved) {
            return GetExtendedTcpTable(table, size, order, family,
                                       static_cast<TCP_TABLE_CLASS>(tableClass), reserved);
        }, AF_INET, TCP_TABLE_OWNER_PID_ALL, &storage)) {
        const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(storage.data());
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& source = table->table[i];
            DiagnosticNetworkEndpoint row;
            row.pid = source.dwOwningPid;
            row.protocol = QStringLiteral("TCP4");
            row.localPort = ntohs(static_cast<u_short>(source.dwLocalPort));
            row.remotePort = ntohs(static_cast<u_short>(source.dwRemotePort));
            row.local = QStringLiteral("%1:%2").arg(diagnosticIpv4(source.dwLocalAddr)).arg(row.localPort);
            row.remote = QStringLiteral("%1:%2").arg(diagnosticIpv4(source.dwRemoteAddr)).arg(row.remotePort);
            row.state = diagnosticTcpState(source.dwState);
            add(row);
        }
    }

    storage.clear();
    if (readOwnerTable([](PVOID table, PDWORD size, BOOL order, ULONG family,
                          ULONG tableClass, ULONG reserved) {
            return GetExtendedTcpTable(table, size, order, family,
                                       static_cast<TCP_TABLE_CLASS>(tableClass), reserved);
        }, AF_INET6, TCP_TABLE_OWNER_PID_ALL, &storage)) {
        const auto* table = reinterpret_cast<const MIB_TCP6TABLE_OWNER_PID*>(storage.data());
        for (DWORD i = 0; i < table->dwNumEntries; ++i) {
            const auto& source = table->table[i];
            DiagnosticNetworkEndpoint row;
            row.pid = source.dwOwningPid;
            row.protocol = QStringLiteral("TCP6");
            row.localPort = ntohs(static_cast<u_short>(source.dwLocalPort));
            row.remotePort = ntohs(static_cast<u_short>(source.dwRemotePort));
            row.local = QStringLiteral("[%1]:%2").arg(diagnosticIpv6(source.ucLocalAddr)).arg(row.localPort);
            row.remote = QStringLiteral("[%1]:%2").arg(diagnosticIpv6(source.ucRemoteAddr)).arg(row.remotePort);
            row.state = diagnosticTcpState(source.dwState);
            add(row);
        }
    }

    std::sort(result.begin(), result.end(), [](const DiagnosticNetworkEndpoint& a,
                                               const DiagnosticNetworkEndpoint& b) {
        if (a.pid != b.pid) return a.pid < b.pid;
        if (a.protocol != b.protocol) return a.protocol < b.protocol;
        if (a.localPort != b.localPort) return a.localPort < b.localPort;
        return a.remote < b.remote;
    });
    return result;
}

QString diagnosticServiceState(const QString& serviceName) {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager)
        return QStringLiteral("indisponivel (OpenSCManager erro %1)").arg(GetLastError());
    const std::wstring serviceWide = serviceName.toStdWString();
    SC_HANDLE service = OpenServiceW(manager, serviceWide.c_str(), SERVICE_QUERY_STATUS);
    if (!service) {
        const DWORD error = GetLastError();
        CloseServiceHandle(manager);
        if (error == ERROR_SERVICE_DOES_NOT_EXIST)
            return QStringLiteral("nao instalado/nao registrado");
        if (error == ERROR_ACCESS_DENIED)
            return QStringLiteral("acesso negado");
        return QStringLiteral("consulta falhou (erro %1)").arg(error);
    }
    SERVICE_STATUS_PROCESS status{};
    DWORD bytesNeeded = 0;
    const BOOL ok = QueryServiceStatusEx(service, SC_STATUS_PROCESS_INFO,
        reinterpret_cast<LPBYTE>(&status), sizeof(status), &bytesNeeded);
    const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    if (!ok)
        return QStringLiteral("consulta falhou (erro %1)").arg(error);
    switch (status.dwCurrentState) {
    case SERVICE_RUNNING: return QStringLiteral("RUNNING");
    case SERVICE_STOPPED: return QStringLiteral("STOPPED");
    case SERVICE_START_PENDING: return QStringLiteral("START_PENDING");
    case SERVICE_STOP_PENDING: return QStringLiteral("STOP_PENDING");
    case SERVICE_CONTINUE_PENDING: return QStringLiteral("CONTINUE_PENDING");
    case SERVICE_PAUSE_PENDING: return QStringLiteral("PAUSE_PENDING");
    case SERVICE_PAUSED: return QStringLiteral("PAUSED");
    default: return QStringLiteral("STATE_%1").arg(status.dwCurrentState);
    }
}

QStringList relevantLoadedModules(DWORD pid, bool* querySucceeded) {
    QStringList result;
    if (querySucceeded)
        *querySucceeded = false;
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process)
        return result;
    std::vector<HMODULE> modules(512);
    DWORD needed = 0;
    BOOL ok = EnumProcessModulesEx(process, modules.data(),
        static_cast<DWORD>(modules.size() * sizeof(HMODULE)), &needed, LIST_MODULES_ALL);
    if (ok && needed > modules.size() * sizeof(HMODULE)) {
        modules.resize(needed / sizeof(HMODULE) + 32);
        ok = EnumProcessModulesEx(process, modules.data(),
            static_cast<DWORD>(modules.size() * sizeof(HMODULE)), &needed, LIST_MODULES_ALL);
    }
    if (ok && querySucceeded)
        *querySucceeded = true;
    if (ok) {
        const size_t count = (std::min)(modules.size(),
            static_cast<size_t>(needed / sizeof(HMODULE)));
        for (size_t i = 0; i < count; ++i) {
            std::vector<wchar_t> path(32768);
            const DWORD length = GetModuleFileNameExW(process, modules[i],
                path.data(), static_cast<DWORD>(path.size()));
            if (!length)
                continue;
            const QString fullPath = QString::fromWCharArray(path.data(), int(length));
            const QString lower = fullPath.toLower();
            if (lower.contains(QStringLiteral("overlay")) ||
                lower.contains(QStringLiteral("hook")) ||
                lower.contains(QStringLiteral("capture")) ||
                lower.contains(QStringLiteral("steam")) ||
                lower.contains(QStringLiteral("discord")) ||
                lower.contains(QStringLiteral("rtss")) ||
                lower.contains(QStringLiteral("nvspcap")) ||
                lower.contains(QStringLiteral("nvidia")) ||
                lower.contains(QStringLiteral("amd")) ||
                lower.contains(QStringLiteral("radeon")) ||
                lower.contains(QStringLiteral("obs")) ||
                lower.contains(QStringLiteral("medal")) ||
                lower.contains(QStringLiteral("outplayed")) ||
                lower.contains(QStringLiteral("gamebar")) ||
                lower.contains(QStringLiteral("xbox"))) {
                result << fullPath;
            }
        }
    }
    CloseHandle(process);
    result.removeDuplicates();
    return result;
}

ProcessEcosystemResult buildProcessEcosystemDiagnostic(DWORD targetGamePid) {
    ProcessEcosystemResult output;
    QStringList lines;
    lines << QStringLiteral("ESCOPO: inventario de processos/servicos e endpoints TCP/UDP relacionados ao MW2 Steam.");
    lines << QStringLiteral("MODO: somente leitura; nao encerra processos, nao altera prioridades, nao injeta DLL e nao escreve em memoria.");

    std::vector<DiagnosticProcess> allProcesses;
    QMap<DWORD, DiagnosticProcess> processByPid;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (Process32FirstW(snapshot, &entry)) {
            do {
                DiagnosticProcess process;
                process.pid = entry.th32ProcessID;
                process.parentPid = entry.th32ParentProcessID;
                process.name = QString::fromWCharArray(entry.szExeFile);
                allProcesses.push_back(process);
                processByPid.insert(process.pid, process);
            } while (Process32NextW(snapshot, &entry));
        }
        CloseHandle(snapshot);
    } else {
        lines << QStringLiteral("ERRO: CreateToolhelp32Snapshot falhou (%1).").arg(GetLastError());
    }

    QSet<DWORD> selectedPids;
    QSet<DWORD> steamTreePids;
    QSet<DWORD> gameTreePids;
    QSet<DWORD> gameAncestorPids;
    if (targetGamePid)
        gameTreePids.insert(targetGamePid);
    DWORD gameParentPid = processByPid.value(targetGamePid).parentPid;
    for (int depth = 0; depth < 6 && gameParentPid != 0; ++depth) {
        if (!processByPid.contains(gameParentPid))
            break;
        gameAncestorPids.insert(gameParentPid);
        gameParentPid = processByPid.value(gameParentPid).parentPid;
    }
    for (int depth = 0; depth < 8; ++depth) {
        bool changed = false;
        for (const auto& process : allProcesses) {
            if (!gameTreePids.contains(process.pid) &&
                gameTreePids.contains(process.parentPid)) {
                gameTreePids.insert(process.pid);
                changed = true;
            }
        }
        if (!changed)
            break;
    }
    DWORD steamPid = 0;
    for (const auto& process : allProcesses) {
        if (process.name.compare(QStringLiteral("steam.exe"), Qt::CaseInsensitive) == 0) {
            steamPid = process.pid;
            break;
        }
    }
    if (steamPid)
        steamTreePids.insert(steamPid);
    // Inclui descendentes do Steam, como steamwebhelper, sem presumir que
    // todos os processos filhos participem diretamente da partida.
    for (int depth = 0; depth < 8; ++depth) {
        bool changed = false;
        for (const auto& process : allProcesses) {
            if (!steamTreePids.contains(process.pid) &&
                steamTreePids.contains(process.parentPid)) {
                steamTreePids.insert(process.pid);
                changed = true;
            }
        }
        if (!changed)
            break;
    }

    for (const auto& process : allProcesses) {
        if (!processDiagnosticRole(process.name).isEmpty() ||
            steamTreePids.contains(process.pid) ||
            gameTreePids.contains(process.pid) ||
            gameAncestorPids.contains(process.pid))
            selectedPids.insert(process.pid);
    }
    if (targetGamePid)
        selectedPids.insert(targetGamePid);

    QSet<DWORD> networkOwnerPids;
    const QList<DiagnosticNetworkEndpoint> endpoints =
        collectDiagnosticNetworkEndpoints(GameKind::MW2, selectedPids, &networkOwnerPids);
    for (DWORD pid : networkOwnerPids)
        selectedPids.insert(pid);

    output.gameFound = targetGamePid != 0 && processByPid.contains(targetGamePid);
    output.steamFound = steamPid != 0;
    output.processCount = selectedPids.size();
    output.networkEndpointCount = endpoints.size();

    lines << QStringLiteral("Snapshot Windows: %1 processos; relacionados/selecionados: %2.")
        .arg(allProcesses.size()).arg(selectedPids.size());
    lines << QStringLiteral("iw4mp.exe alvo: %1 | PID %2")
        .arg(output.gameFound ? QStringLiteral("DETECTADO") : QStringLiteral("NAO ENCONTRADO"))
        .arg(targetGamePid);
    lines << QStringLiteral("steam.exe: %1%2")
        .arg(output.steamFound ? QStringLiteral("DETECTADO") : QStringLiteral("NAO ENCONTRADO"))
        .arg(steamPid ? QStringLiteral(" | PID %1").arg(steamPid) : QString());

    QList<DWORD> orderedPids = selectedPids.values();
    std::sort(orderedPids.begin(), orderedPids.end());
    lines << QStringLiteral("");
    lines << QStringLiteral("PROCESSOS RELACIONADOS (ate 100 registros):");
    if (orderedPids.isEmpty()) {
        lines << QStringLiteral("(nenhum processo relacionado identificado)");
    } else {
        int displayed = 0;
        for (DWORD pid : orderedPids) {
            if (displayed >= 100) {
                lines << QStringLiteral("(demais processos omitidos pelo limite de seguranca do relatorio)");
                break;
            }
            const DiagnosticProcess process = processByPid.value(pid);
            const QString name = process.name.isEmpty()
                ? QStringLiteral("(processo saiu durante a coleta)") : process.name;
            const QString role = processDiagnosticRole(name);
            const bool steamChild = steamTreePids.contains(pid) && pid != steamPid;
            const bool gameChild = gameTreePids.contains(pid) && pid != targetGamePid;
            const bool gameAncestor = gameAncestorPids.contains(pid);
            const bool networkOwner = networkOwnerPids.contains(pid);
            QStringList labels;
            if (!role.isEmpty()) labels << role;
            if (steamChild) labels << QStringLiteral("descendente da arvore Steam");
            if (gameChild) labels << QStringLiteral("descendente do processo do jogo");
            if (gameAncestor) labels << QStringLiteral("ancestral na cadeia de inicializacao do jogo");
            if (networkOwner) labels << QStringLiteral("dono de porta relacionada a jogo/Steam");
            if (labels.isEmpty()) labels << QStringLiteral("processo associado por PID de rede");
            const QString path = processImagePath(pid);
            const auto architecture = processIs64Bit(pid);
            QString architectureText = architecture
                ? (*architecture ? QStringLiteral("x64") : QStringLiteral("x86"))
                : QStringLiteral("indisponivel/acesso negado");
            lines << QStringLiteral("[%1] PID=%2 | PPID=%3 | %4 | arquitetura=%5")
                .arg(displayed + 1).arg(pid).arg(process.parentPid).arg(name, architectureText);
            lines << QStringLiteral("    Papel: %1").arg(labels.join(QStringLiteral("; ")));
            lines << QStringLiteral("    Caminho: %1").arg(path.isEmpty()
                ? QStringLiteral("(indisponivel; processo pode ter encerrado ou acesso negado)") : path);
            if (pid == targetGamePid || pid == steamPid) {
                const QString hash = processSha256(pid);
                lines << QStringLiteral("    SHA-256 do arquivo: %1").arg(hash.isEmpty()
                    ? QStringLiteral("(indisponivel)") : hash);
            }
            ++displayed;
        }
    }

    lines << QStringLiteral("");
    lines << QStringLiteral("ENDPOINTS TCP/UDP ATRIBUIDOS POR PID (ate 120 registros):");
    lines << QStringLiteral("Filtro: portas MW2/peer observadas e faixas/portas comuns Steam; tambem inclui as conexoes dos processos conhecidos.");
    if (endpoints.isEmpty()) {
        lines << QStringLiteral("(nenhum endpoint correspondente observado nas tabelas TCP/UDP do Windows)");
    } else {
        for (int i = 0; i < endpoints.size() && i < 120; ++i) {
            const auto& endpoint = endpoints.at(i);
            const QString processName = processByPid.value(endpoint.pid).name;
            lines << QStringLiteral("[%1] PID=%2 (%3) | %4 | local=%5 | remoto=%6 | estado=%7")
                .arg(i + 1).arg(endpoint.pid)
                .arg(processName.isEmpty() ? QStringLiteral("nome indisponivel") : processName,
                     endpoint.protocol, endpoint.local, endpoint.remote, endpoint.state);
        }
        if (endpoints.size() > 120)
            lines << QStringLiteral("(mais %1 endpoints omitidos)").arg(endpoints.size() - 120);
    }

    lines << QStringLiteral("");
    lines << QStringLiteral("MODULOS DE OVERLAY/CAPTURA CARREGADOS NO iw4mp.exe:");
    bool moduleQueryOk = false;
    const QStringList modules = targetGamePid
        ? relevantLoadedModules(targetGamePid, &moduleQueryOk) : QStringList{};
    if (!targetGamePid) {
        lines << QStringLiteral("(processo do jogo indisponivel)");
    } else if (!moduleQueryOk) {
        lines << QStringLiteral("(EnumProcessModulesEx indisponivel; pode exigir permissao elevada ou processo ativo)");
    } else if (modules.isEmpty()) {
        lines << QStringLiteral("(nenhum modulo com nome/caminho de overlay conhecido foi identificado)");
    } else {
        for (const QString& module : modules)
            lines << QStringLiteral("- %1").arg(module);
    }
    lines << QStringLiteral("Nota: modulo carregado e evidencia de presenca, nao prova de interferencia ou injecao maliciosa.");

    lines << QStringLiteral("");
    lines << QStringLiteral("ESTADO DOS SERVICOS RELACIONADOS:");
    lines << QStringLiteral("npcap: %1").arg(diagnosticServiceState(QStringLiteral("npcap")));
    lines << QStringLiteral("npf (driver legado alternativo): %1").arg(diagnosticServiceState(QStringLiteral("npf")));
    lines << QStringLiteral("Steam Client Service: %1").arg(diagnosticServiceState(QStringLiteral("Steam Client Service")));
    lines << QStringLiteral("GamingServices: %1").arg(diagnosticServiceState(QStringLiteral("GamingServices")));
    lines << QStringLiteral("GamingServicesNet: %1").arg(diagnosticServiceState(QStringLiteral("GamingServicesNet")));

    lines << QStringLiteral("");
    lines << QStringLiteral("LIMITACOES:");
    lines << QStringLiteral("- O Windows pode ocultar caminho, arquitetura ou modulos quando o processo termina ou o acesso e negado.");
    lines << QStringLiteral("- UDP nao possui estado de conexao nem endpoint remoto na tabela de sockets; a captura Npcap continua sendo a fonte para pares UDP observados.");
    lines << QStringLiteral("- A tabela de sockets e um retrato instantaneo; portas dinamicas podem desaparecer entre consultas.");
    lines << QStringLiteral("- Nao e feita inspecao de conteudo privado, command line, credenciais, tokens ou chaves.");
    lines << QStringLiteral("RESULTADO: inventario de processos e sockets concluido sem alterar processos ou configuracoes.");

    output.report = lines.join(QLatin1Char('\n'));
    return output;
}

bool runProcessDiagnosticSelfTests(QString* failure) {
    auto fail = [&](const QString& message) {
        if (failure) *failure = message;
        return false;
    };
    if (processDiagnosticRole(QStringLiteral("iw4mp.exe")) !=
        QStringLiteral("Jogo alvo MW2 Steam"))
        return fail(QStringLiteral("iw4mp.exe deve ser identificado como jogo alvo"));
    if (processDiagnosticRole(QStringLiteral("IW5MP.EXE")) !=
        QStringLiteral("Jogo alvo MW3 Steam"))
        return fail(QStringLiteral("iw5mp.exe deve ser identificado como jogo alvo MW3"));
    if (!isMw3Port(3074) || !isMw3Port(30050) ||
        isMw3Port(5000) || !isPrimaryGamePort(3074, GameKind::MW3) ||
        isPrimaryGamePort(30050, GameKind::MW3))
        return fail(QStringLiteral("faixas de porta primaria/peer MW3 incorretas"));
    if (shouldDisplayMw3PeerCandidate(GameKind::MW3, true, true,
            QStringLiteral("203.0.113.8"), 30050, 2) ||
        !shouldDisplayMw3PeerCandidate(GameKind::MW3, true, true,
            QStringLiteral("203.0.113.8"), 30050, 3) ||
        shouldDisplayMw3PeerCandidate(GameKind::MW2, true, true,
            QStringLiteral("203.0.113.8"), 30050, 10) ||
        shouldDisplayMw3PeerCandidate(GameKind::MW3, false, true,
            QStringLiteral("203.0.113.8"), 30050, 10))
        return fail(QStringLiteral("limiar/guardas de endpoints candidatos MW3 incorretos"));

    const QSet<quint16> dynamicMw3Ports{49876};
    if (!isGamePacketRelevant(GameKind::MW3, 49876, 12345, true, false,
                              dynamicMw3Ports) ||
        isGamePacketRelevant(GameKind::MW3, 12345, 49876, false, false,
                             dynamicMw3Ports) ||
        isGamePacketRelevant(GameKind::MW3, 49876, 12345, false, false,
                             dynamicMw3Ports) ||
        !isGamePacketRelevant(GameKind::MW3, 3074, 12345, false, false,
                              dynamicMw3Ports) ||
        isGamePacketRelevant(GameKind::MW2, 12345, 49876, false, false,
                             dynamicMw3Ports) ||
        isPrimaryGameTrafficPort(49876, GameKind::MW3))
        return fail(QStringLiteral("portas UDP dinamicas MW3 devem identificar apenas a ponta local; colisao com porta remota deve ser rejeitada"));
    if (processDiagnosticRole(QStringLiteral("SteamWebHelper.exe")) !=
        QStringLiteral("Componente web do Steam"))
        return fail(QStringLiteral("steamwebhelper.exe deve ser identificado independentemente de maiusculas"));
    if (processDiagnosticRole(QStringLiteral("GameOverlayUI.exe")) !=
        QStringLiteral("Overlay Steam"))
        return fail(QStringLiteral("GameOverlayUI.exe deve ser identificado como overlay Steam"));
    if (processDiagnosticRole(QStringLiteral("obs64.exe")).isEmpty() ||
        processDiagnosticRole(QStringLiteral("RTSS.exe")).isEmpty())
        return fail(QStringLiteral("processos de captura/overlay devem ser identificados"));
    if (!processDiagnosticRole(QStringLiteral("notepad.exe")).isEmpty())
        return fail(QStringLiteral("processo sem relacao conhecida nao deve ser classificado"));
    if (!isDiagnosticNetworkPort(28960, GameKind::MW2) ||
        !isDiagnosticNetworkPort(30008, GameKind::MW2) ||
        !isDiagnosticNetworkPort(27015, GameKind::MW2) ||
        !isDiagnosticNetworkPort(3478, GameKind::MW2))
        return fail(QStringLiteral("portas MW2/Steam esperadas devem entrar no inventario"));
    if (isDiagnosticNetworkPort(80, GameKind::MW2))
        return fail(QStringLiteral("porta web generica nao deve ser classificada como porta MW2/Steam"));

    QString command;
    QByteArray body;
    const QByteArray infoPacket =
        QByteArray::fromHex("ffffffff") +
        QByteArray("infoResponse\n\\challenge\\abc123\\hostname\\IW4x Host\\xuid\\ABCDEF");
    if (!parseIw4xOobDatagram(infoPacket, &command, &body) ||
        command != QLatin1String("inforesponse"))
        return fail(QStringLiteral("OOB IW4x infoResponse nao foi reconhecido"));
    const auto info = parseIw4xInfoString(body);
    if (info.value(QStringLiteral("challenge")) != QLatin1String("abc123") ||
        info.value(QStringLiteral("hostname")) != QLatin1String("IW4x Host") ||
        info.value(QStringLiteral("xuid")) != QLatin1String("ABCDEF"))
        return fail(QStringLiteral("InfoString IW4x nao extraiu challenge/hostname/XUID"));

    const QByteArray statusPacket =
        QByteArray::fromHex("ffffffff") +
        QByteArray("statusResponse\n\\challenge\\abc123\\sv_hostname\\IW4x Host\\sv_maxclients\\18\n") +
        QByteArray("0 0 \"mw2 dedi gwar2\"\n") +
        QByteArray("0 0 \"Steam Player\"\n\n");
    if (!parseIw4xOobDatagram(statusPacket, &command, &body) ||
        command != QLatin1String("statusresponse"))
        return fail(QStringLiteral("OOB IW4x statusResponse nao foi reconhecido"));
    const auto statusInfo = parseIw4xInfoString(body);
    const auto players = parseIw4xStatusPlayers(body);
    if (statusInfo.value(QStringLiteral("challenge")) != QLatin1String("abc123") ||
        statusInfo.value(QStringLiteral("sv_maxclients")) != QLatin1String("18") ||
        players.size() != 2 ||
        players.at(0).name != QLatin1String("mw2 dedi gwar2") ||
        players.at(1).name != QLatin1String("Steam Player"))
        return fail(QStringLiteral("Roster IW4x score/ping/nickname nao foi decodificado corretamente"));

    if (parseIw4xOobDatagram(QByteArray("not-an-oob-packet"), &command, &body))
        return fail(QStringLiteral("pacote sem marcador FF FF FF FF foi aceito como OOB"));
    if (failure) failure->clear();
    return true;
}


constexpr uintptr_t kLegacyForceHostPointerSlotVa = 0x01333D24;
constexpr uintptr_t kLegacyForceHostFieldOffset = 12;
constexpr quint32 kLegacyForceHostEnableValue = 1;
constexpr quint32 kLegacyForceHostDisableValue = 4;
constexpr uintptr_t kExpectedLegacyImageBase = 0x00400000;

bool readProcessUInt32(DWORD pid, uintptr_t address, quint32* out);

struct MainModuleInfo {
    uintptr_t base = 0;
    size_t imageSize = 0;
};

bool getMainModuleInfo(DWORD pid, MainModuleInfo* out) {
    if (!pid || !out)
        return false;
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process)
        return false;
    HMODULE modules[1]{};
    DWORD needed = 0;
    MODULEINFO info{};
    const bool ok = EnumProcessModules(process, modules, sizeof(modules), &needed) &&
                    needed >= sizeof(HMODULE) &&
                    GetModuleInformation(process, modules[0], &info, sizeof(info));
    CloseHandle(process);
    if (!ok)
        return false;
    out->base = reinterpret_cast<uintptr_t>(info.lpBaseOfDll);
    out->imageSize = static_cast<size_t>(info.SizeOfImage);
    return out->base != 0 && out->imageSize != 0;
}

bool queryRemoteRange(DWORD pid, uintptr_t address, size_t length,
                      bool requireWritable, MEMORY_BASIC_INFORMATION* outInfo = nullptr) {
    if (!pid || !address || !length ||
        address > (std::numeric_limits<uintptr_t>::max)() - length)
        return false;
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
        return false;
    MEMORY_BASIC_INFORMATION info{};
    const SIZE_T queried = VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address),
                                          &info, sizeof(info));
    CloseHandle(process);
    if (queried != sizeof(info) || info.State != MEM_COMMIT ||
        (info.Protect & PAGE_GUARD) || (info.Protect & 0xFF) == PAGE_NOACCESS)
        return false;

    const uintptr_t regionStart = reinterpret_cast<uintptr_t>(info.BaseAddress);
    if (regionStart > (std::numeric_limits<uintptr_t>::max)() - info.RegionSize)
        return false;
    const uintptr_t regionEnd = regionStart + info.RegionSize;
    const uintptr_t requestedEnd = address + length;
    if (address < regionStart || requestedEnd > regionEnd)
        return false;

    const DWORD protection = info.Protect & 0xFF;
    const bool readable =
        protection == PAGE_READONLY || protection == PAGE_READWRITE ||
        protection == PAGE_WRITECOPY || protection == PAGE_EXECUTE_READ ||
        protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
    const bool writable =
        protection == PAGE_READWRITE || protection == PAGE_WRITECOPY ||
        protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
    if (!readable || (requireWritable && !writable))
        return false;
    if (outInfo)
        *outInfo = info;
    return true;
}

bool sha256ExecutableSections(DWORD pid, const MainModuleInfo& module,
                            bool expected64Bit, QString* outHash,
                            quint64* outBytes, QString* error) {
    if (outHash)
        outHash->clear();
    if (outBytes)
        *outBytes = 0;
    if (!pid || !module.base || !module.imageSize || !outHash || !outBytes) {
        if (error) *error = QStringLiteral("Argumentos invalidos");
        return false;
    }

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process) {
        if (error) *error = QStringLiteral("OpenProcess falhou: %1").arg(GetLastError());
        return false;
    }

    auto readRemote = [&](uintptr_t address, void* destination, size_t length) {
        if (!destination || !length || address < module.base ||
            address - module.base > module.imageSize ||
            length > module.imageSize - static_cast<size_t>(address - module.base))
            return false;
        SIZE_T received = 0;
        return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address),
                                 destination, length, &received) && received == length;
    };

    IMAGE_DOS_HEADER dos{};
    if (!readRemote(module.base, &dos, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("Cabecalho DOS do modulo invalido");
        return false;
    }

    const uint64_t ntOffset = static_cast<uint32_t>(dos.e_lfanew);
    const uint64_t fileHeaderOffset = ntOffset + sizeof(DWORD);
    if (fileHeaderOffset + sizeof(IMAGE_FILE_HEADER) > module.imageSize) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("Cabecalho PE fora da imagem");
        return false;
    }

    DWORD signature = 0;
    IMAGE_FILE_HEADER fileHeader{};
    if (!readRemote(module.base + static_cast<uintptr_t>(ntOffset), &signature, sizeof(signature)) ||
        signature != IMAGE_NT_SIGNATURE ||
        !readRemote(module.base + static_cast<uintptr_t>(fileHeaderOffset),
                    &fileHeader, sizeof(fileHeader)) ||
        fileHeader.NumberOfSections == 0 || fileHeader.NumberOfSections > 96) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("Cabecalho NT/numero de secoes invalido");
        return false;
    }

    const uint64_t optionalHeaderOffset = fileHeaderOffset + sizeof(IMAGE_FILE_HEADER);
    WORD optionalMagic = 0;
    if (fileHeader.SizeOfOptionalHeader < sizeof(WORD) ||
        optionalHeaderOffset + fileHeader.SizeOfOptionalHeader > module.imageSize ||
        !readRemote(module.base + static_cast<uintptr_t>(optionalHeaderOffset),
                    &optionalMagic, sizeof(optionalMagic))) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("Cabecalho opcional PE invalido");
        return false;
    }

    const bool pe64 = optionalMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    const bool pe32 = optionalMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC;
    if ((!pe32 && !pe64) || pe64 != expected64Bit) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("Arquitetura PE nao corresponde ao processo");
        return false;
    }

    const uint64_t sectionTableOffset = optionalHeaderOffset + fileHeader.SizeOfOptionalHeader;
    const uint64_t sectionTableBytes =
        uint64_t(fileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
    if (sectionTableOffset + sectionTableBytes > module.imageSize) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("Tabela de secoes fora da imagem");
        return false;
    }

    std::vector<IMAGE_SECTION_HEADER> sections(fileHeader.NumberOfSections);
    if (!readRemote(module.base + static_cast<uintptr_t>(sectionTableOffset),
                    sections.data(), static_cast<size_t>(sectionTableBytes))) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("Nao foi possivel ler a tabela de secoes");
        return false;
    }

    QCryptographicHash hash(QCryptographicHash::Sha256);
    std::vector<char> buffer(1024 * 1024);
    quint64 totalBytes = 0;
    int executableSections = 0;
    for (const IMAGE_SECTION_HEADER& section : sections) {
        if (!(section.Characteristics & IMAGE_SCN_MEM_EXECUTE))
            continue;
        const size_t sectionSize = static_cast<size_t>(section.Misc.VirtualSize);
        const size_t sectionRva = static_cast<size_t>(section.VirtualAddress);
        if (!sectionSize)
            continue;
        if (sectionRva > module.imageSize || sectionSize > module.imageSize - sectionRva) {
            CloseHandle(process);
            if (error) *error = QStringLiteral("Secao executavel excede os limites da imagem");
            return false;
        }

        ++executableSections;
        size_t offset = 0;
        while (offset < sectionSize) {
            const size_t chunk = (std::min)(buffer.size(), sectionSize - offset);
            const uintptr_t address = module.base + sectionRva + offset;
            SIZE_T received = 0;
            if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address),
                                  buffer.data(), chunk, &received) || received != chunk) {
                CloseHandle(process);
                if (error) *error = QStringLiteral("Falha ao ler secao executavel em 0x%1")
                                        .arg(address, 0, 16);
                return false;
            }
            hash.addData(buffer.data(), static_cast<qsizetype>(chunk));
            offset += chunk;
            totalBytes += chunk;
        }
    }
    CloseHandle(process);

    if (executableSections == 0 || totalBytes == 0) {
        if (error) *error = QStringLiteral("Nenhuma secao executavel encontrada");
        return false;
    }
    *outHash = QString::fromLatin1(hash.result().toHex()).toUpper();
    *outBytes = totalBytes;
    if (error)
        error->clear();
    return true;
}

QString memoryProtectionName(DWORD protection) {
    switch (protection & 0xFF) {
    case PAGE_READONLY: return QStringLiteral("READONLY");
    case PAGE_READWRITE: return QStringLiteral("READWRITE");
    case PAGE_WRITECOPY: return QStringLiteral("WRITECOPY");
    case PAGE_EXECUTE: return QStringLiteral("EXECUTE");
    case PAGE_EXECUTE_READ: return QStringLiteral("EXECUTE_READ");
    case PAGE_EXECUTE_READWRITE: return QStringLiteral("EXECUTE_READWRITE");
    case PAGE_EXECUTE_WRITECOPY: return QStringLiteral("EXECUTE_WRITECOPY");
    case PAGE_NOACCESS: return QStringLiteral("NOACCESS");
    default: return QStringLiteral("UNKNOWN(0x%1)").arg(protection, 0, 16);
    }
}

QString buildLegacyForceHostDiagnostic(DWORD pid) {
    QStringList lines;
    lines << QStringLiteral("MW2 FORCE HOST - DIAGNOSTICO SOMENTE LEITURA");
    lines << QStringLiteral("PID: %1").arg(pid);
    const QString imagePath = processImagePath(pid);
    const QString imageHash = processSha256(pid);
    lines << QStringLiteral("Executavel: %1").arg(imagePath.isEmpty()
        ? QStringLiteral("(indisponivel)") : imagePath);
    lines << QStringLiteral("SHA256: %1").arg(imageHash.isEmpty()
        ? QStringLiteral("(indisponivel)") : imageHash);

    const auto bitness = processIs64Bit(pid);
    if (!bitness) {
        lines << QStringLiteral("Arquitetura: nao foi possivel consultar");
        lines << QStringLiteral("RESULTADO: INCONCLUSIVO - nenhum acesso de escrita realizado");
        return lines.join(QLatin1Char('\n'));
    }
    lines << QStringLiteral("Arquitetura: %1-bit").arg(*bitness ? 64 : 32);

    MainModuleInfo module;
    if (!getMainModuleInfo(pid, &module)) {
        lines << QStringLiteral("Modulo principal: nao foi possivel consultar");
        lines << QStringLiteral("RESULTADO: INCONCLUSIVO - nenhum acesso de escrita realizado");
        return lines.join(QLatin1Char('\n'));
    }
    lines << QStringLiteral("Base do modulo: 0x%1").arg(module.base, 0, 16);
    lines << QStringLiteral("Tamanho da imagem: 0x%1").arg(module.imageSize, 0, 16);
    QString codeHashError;
    QString codeHash;
    quint64 codeBytes = 0;
    if (sha256ExecutableSections(pid, module, *bitness, &codeHash, &codeBytes,
                                 &codeHashError)) {
        lines << QStringLiteral("SHA256 das secoes executaveis em memoria: %1").arg(codeHash);
        lines << QStringLiteral("Bytes executaveis incluidos: %1").arg(codeBytes);
    } else {
        lines << QStringLiteral("SHA256 do codigo em memoria: indisponivel (%1)").arg(codeHashError);
    }
    lines << QStringLiteral("Slot legado (VA absoluto): 0x%1")
                 .arg(kLegacyForceHostPointerSlotVa, 0, 16);
    lines << QStringLiteral("Offset do campo: +0x%1").arg(kLegacyForceHostFieldOffset, 0, 16);
    lines << QStringLiteral("Valores encontrados no fonte legado: ON=%1 / OFF=%2")
                 .arg(kLegacyForceHostEnableValue).arg(kLegacyForceHostDisableValue);

    if (*bitness) {
        lines << QStringLiteral("Compatibilidade estrutural: BLOQUEADA - o projeto original e x86");
        lines << QStringLiteral("RESULTADO: PERFIL NAO APLICAVEL - nenhum acesso de escrita realizado");
        return lines.join(QLatin1Char('\n'));
    }
    if (module.base != kExpectedLegacyImageBase) {
        lines << QStringLiteral("Compatibilidade estrutural: BLOQUEADA - base esperada 0x%1, atual 0x%2")
                     .arg(kExpectedLegacyImageBase, 0, 16).arg(module.base, 0, 16);
        lines << QStringLiteral("O codigo C# original usa endereco absoluto e nao aplica relocacao.");
        lines << QStringLiteral("RESULTADO: PERFIL NAO APLICAVEL - nenhum acesso de escrita realizado");
        return lines.join(QLatin1Char('\n'));
    }
    if (kLegacyForceHostPointerSlotVa < module.base ||
        kLegacyForceHostPointerSlotVa > module.base + module.imageSize - sizeof(quint32)) {
        lines << QStringLiteral("Compatibilidade estrutural: BLOQUEADA - slot fora da imagem principal");
        lines << QStringLiteral("RESULTADO: PERFIL NAO APLICAVEL - nenhum acesso de escrita realizado");
        return lines.join(QLatin1Char('\n'));
    }

    MEMORY_BASIC_INFORMATION slotInfo{};
    if (!queryRemoteRange(pid, kLegacyForceHostPointerSlotVa, sizeof(quint32), false, &slotInfo)) {
        lines << QStringLiteral("Slot legado: nao esta em uma regiao comprometida e legivel");
        lines << QStringLiteral("RESULTADO: PERFIL NAO APLICAVEL - nenhum acesso de escrita realizado");
        return lines.join(QLatin1Char('\n'));
    }

    quint32 targetPointer = 0;
    if (!readProcessUInt32(pid, kLegacyForceHostPointerSlotVa, &targetPointer) ||
        targetPointer < 0x10000 || targetPointer > 0x7FFEFFF0 ||
        (targetPointer & 0x3) != 0) {
        lines << QStringLiteral("Ponteiro lido no slot: invalido, nulo ou desalinhado");
        lines << QStringLiteral("RESULTADO: PERFIL NAO APLICAVEL - nenhum acesso de escrita realizado");
        return lines.join(QLatin1Char('\n'));
    }

    const uintptr_t fieldAddress = static_cast<uintptr_t>(targetPointer) +
                                   kLegacyForceHostFieldOffset;
    MEMORY_BASIC_INFORMATION fieldInfo{};
    const bool fieldReadable = queryRemoteRange(pid, fieldAddress, sizeof(quint32),
                                                 false, &fieldInfo);
    const bool fieldWritable = queryRemoteRange(pid, fieldAddress, sizeof(quint32),
                                                 true, nullptr);
    lines << QStringLiteral("Ponteiro lido: 0x%1").arg(targetPointer, 0, 16);
    lines << QStringLiteral("Campo legado (+0xC): 0x%1").arg(fieldAddress, 0, 16);
    lines << QStringLiteral("Regiao do campo: %1").arg(fieldReadable
        ? memoryProtectionName(fieldInfo.Protect) : QStringLiteral("NAO LEGIVEL"));
    lines << QStringLiteral("Pagina gravavel: %1").arg(fieldWritable
        ? QStringLiteral("SIM") : QStringLiteral("NAO"));
    quint32 currentValue = 0;
    if (fieldReadable && readProcessUInt32(pid, fieldAddress, &currentValue))
        lines << QStringLiteral("Valor atual no campo: %1 (0x%2)")
                     .arg(currentValue).arg(currentValue, 0, 16);
    else
        lines << QStringLiteral("Valor atual no campo: indisponivel");

    lines << QStringLiteral("RESULTADO: CANDIDATO ESTRUTURAL, NAO PERFIL VALIDADO");
    lines << QStringLiteral("A gravação permanece bloqueada ate confirmar o SHA256 exato do iw4mp.exe e validar o significado desse campo.");
    lines << QStringLiteral("Este diagnostico NAO modifica memoria do jogo.");
    return lines.join(QLatin1Char('\n'));
}


bool readProcessUInt32(DWORD pid, uintptr_t address, quint32* out) {
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h)
        return false;
    SIZE_T n = 0;
    const BOOL ok = ReadProcessMemory(h, reinterpret_cast<LPCVOID>(address), out, sizeof(*out), &n);
    CloseHandle(h);
    return ok && n == sizeof(*out);
}

bool readProcessUInt64(DWORD pid, uintptr_t address, quint64* out) {
    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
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

// ============================================================================
// Parser de partystate no estilo MW2sa.exe
// MW2sa: captura UDP, remonta fragmentos (hdr/frag/last), extrai name+steamID+host
// Formato de log do proprio MW2sa:
//   [%c PS %d, hdr %d frag %d last %d] host %s:%d with %d plyrs
//   Found steamID %llu to be %u
//   {"name":...,"steamID":...,"host":...}
// ============================================================================

struct PartyPlayerInfo {
    QString name;
    quint8 wirePlayerId = 0;
    quint64 steamId = 0;
    QString externalIp;
    quint16 externalPort = 0;
    QString internalIp;
    quint16 internalPort = 0;
    bool isHost = false;
};

struct PartySnapshot {
    QString hostIp;
    QString hostInternalIp;
    quint16 hostPort = 0;
    quint16 hostInternalPort = 0;
    int playerCount = 0; // PlayerCount byte from the packet header
    int parsedPlayerCount = 0;
    int payloadLength = 0;
    int playerDataOffset = 0;
    int playerBytesConsumed = 0;
    int trailingBytes = 0;
    QString parserStopReason;
    bool stoppedOnInvalidPlayer = false;
    quint8 packetKind = 0;
    quint64 lobbyId = 0;
    QList<PartyPlayerInfo> players;
    qint64 updatedMs = 0;
};

static QString ipFromBytes(const u_char* b) {
    if (!b || (b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0))
        return {};
    return QStringLiteral("%1.%2.%3.%4")
        .arg(int(b[0])).arg(int(b[1])).arg(int(b[2])).arg(int(b[3]));
}

static bool parseOnePartyPlayer(const u_char* p, int len, int& off,
                               PartyPlayerInfo* out, bool followUp,
                               bool shortened, const QString& hostIp) {
    if (!p || !out || off < 0 || off + 5 >= len)
        return false;
    const int start = off;
    const int nameStart = start + 4;
    int nameEnd = nameStart;
    while (nameEnd < len && nameEnd - nameStart <= 64 && p[nameEnd] != 0)
        ++nameEnd;
    if (nameEnd >= len || nameEnd == nameStart || nameEnd - nameStart > 64)
        return false;

    const int nameBytes = nameEnd - nameStart;
    QString name = QString::fromUtf8(reinterpret_cast<const char*>(p + nameStart), nameBytes);
    static const QRegularExpression colorCodes(QStringLiteral("\\^[0-9]"));
    name.replace(colorCodes, QString());
    name = name.trimmed();
    // The wire field is bounded to 64 UTF-8 bytes above. Do not impose
    // an extra 32-character UI heuristic that can reject valid long names.
    if (name.isEmpty())
        return false;
    for (const QChar& ch : name) {
        if (ch.isNull() || ch.category() == QChar::Other_Control)
            return false;
    }

    // Offsets from MW2KT PckPartystatePlayer.
    const int playerNameOffset = 4 + nameBytes + 1;
    const int steamOffset = start + playerNameOffset + 4;
    const int internalIpOffset = start + playerNameOffset + 12;
    const int externalIpOffset = start + playerNameOffset + 16;
    const int internalPortOffset = start + playerNameOffset + 20;
    const int externalPortOffset = start + playerNameOffset + 22;
    const int partyIdOffset = start + playerNameOffset + 48;
    const int levelOffset = start + playerNameOffset + 56 +
                            (followUp ? 4 : (shortened ? 3 : 4));
    if (levelOffset + 2 > len || partyIdOffset + 8 > len ||
        externalPortOffset + 2 > len)
        return false;

    quint64 steamId = 0;
    quint16 internalPort = 0;
    quint16 externalPort = 0;
    memcpy(&steamId, p + steamOffset, sizeof(steamId));
    memcpy(&internalPort, p + internalPortOffset, sizeof(internalPort));
    memcpy(&externalPort, p + externalPortOffset, sizeof(externalPort));

    const QString internalIp = ipFromBytes(p + internalIpOffset);
    const QString externalIp = ipFromBytes(p + externalIpOffset);
    const int playerLength = (shortened ? 73 : 74) + nameBytes + 1;
    if (start + playerLength > len)
        return false;

    out->name = name;
    out->wirePlayerId = p[start];
    out->steamId = steamId;
    out->internalIp = internalIp;
    out->externalIp = externalIp;
    out->internalPort = internalPort;
    out->externalPort = externalPort;
    out->isHost = !hostIp.isEmpty() && externalIp == hostIp;
    off = start + playerLength;
    return true;
}

// Localiza "partystate" no payload (como MW2sa) e tenta extrair players
static bool parsePartystatePayload(const u_char* payload, int payloadLen,
                                   PartySnapshot* snap) {
    if (!payload || !snap || payloadLen < 22)
        return false;

    // MW2KT PckPartystate: UDP payload begins FF FF FF FF 30 "partystate" 00.
    static const char marker[] = "partystate";
    if (payload[0] != 0xFF || payload[1] != 0xFF ||
        payload[2] != 0xFF || payload[3] != 0xFF ||
        payload[4] != 0x30 || memcmp(payload + 5, marker, 10) != 0 ||
        payload[15] != 0)
        return false;

    const quint8 packetType = payload[20];
    const quint8 packetKind = packetType & 0x0F;
    if (packetType == 0x39 ||
        (packetKind != 0x4 && packetKind != 0x8 && packetKind != 0x9))
        return false;

    snap->packetKind = packetKind;
    // MW2KT reads PlayerCount at byte 21 for every packet variant,
    // including the short 0x?9 continuation packet.
    snap->playerCount = payload[21];
    const bool followUp = packetKind == 0x9;
    int pos = followUp ? 22 : 130;

    if (!followUp) {
        // MW2KT offsets: PlayerCount 21, ValidationByte 46, LobbyID 47,
        // Host internal/external IP 55/59 and ports 63/65.
        if (payloadLen < 67)
            return false;
        const quint8 validationKind = payload[46] & 0x0F;
        if (validationKind != 0x4 && validationKind != 0x0C)
            return false;
        memcpy(&snap->lobbyId, payload + 47, sizeof(snap->lobbyId));
        snap->hostInternalIp = ipFromBytes(payload + 55);
        snap->hostIp = ipFromBytes(payload + 59);
        memcpy(&snap->hostInternalPort, payload + 63, sizeof(snap->hostInternalPort));
        memcpy(&snap->hostPort, payload + 65, sizeof(snap->hostPort));
    }

    if (pos >= payloadLen)
        return false;
    const int playerDataStart = pos;
    QList<PartyPlayerInfo> players;
    int playerIndex = 0;
    while (payloadLen - pos >= 73 && playerIndex < 18) {
        const bool shortened = followUp
            ? (playerIndex == 1 || (((playerIndex - 1) % 4) == 0))
            : (playerIndex == 0 || ((playerIndex % 4) == 0));
        PartyPlayerInfo player;
        const int before = pos;
        if (!parseOnePartyPlayer(payload, payloadLen, pos, &player,
                                 followUp, shortened, snap->hostIp)) {
            pos = before;
            snap->stoppedOnInvalidPlayer = true;
            break;
        }
        players.append(player);
        ++playerIndex;
    }

    snap->payloadLength = payloadLen;
    snap->playerDataOffset = playerDataStart;
    snap->playerBytesConsumed = pos - playerDataStart;
    snap->trailingBytes = payloadLen - pos;
    if (snap->stoppedOnInvalidPlayer) {
        snap->parserStopReason = QStringLiteral("REGISTRO_INVALIDO");
    } else if (playerIndex >= 18 && snap->trailingBytes >= 73) {
        snap->parserStopReason = QStringLiteral("LIMITE_DE_18_REGISTROS");
    } else if (snap->trailingBytes > 0) {
        snap->parserStopReason = QStringLiteral("CAUDA_MENOR_QUE_73_BYTES");
    } else {
        snap->parserStopReason = QStringLiteral("FIM_EXATO_DO_PAYLOAD");
    }

    if (players.isEmpty())
        return false;

    snap->players = players;
    snap->parsedPlayerCount = players.size();
    snap->updatedMs = QDateTime::currentMSecsSinceEpoch();
    return true;
}

struct ParsedPlayers {
    quint8 packetKind = 0;
    int advertisedPlayerCount = 0;
    int packetDecodedPlayerCount = 0;
    int combinedPlayerCount = 0;
    int payloadLength = 0;
    int playerDataOffset = 0;
    int playerBytesConsumed = 0;
    int trailingBytes = 0;
    QString parserStopReason;
    bool stoppedOnInvalidPlayer = false;
    bool pendingFirstHalfAvailable = false;
    int pendingFirstHalfCount = 0;
    int pendingFollowUpPackets = 0;
    qint64 pendingStateAgeMs = -1;
    QMap<QString, QString> byIp;
    QSet<QString> ambiguousIps;
    QMap<QString, QString> byEndpoint;
    QSet<QString> ambiguousEndpoints;
    QList<PartyPlayerInfo> players;
    QString hostIp;
    QString hostInternalIp;
    quint64 lobbyId = 0;
    quint16 hostPort = 0;
    quint16 hostInternalPort = 0;
};

// API usada pelo captura: devolve mapa IP -> nick (e steam opcional via stats)
static QString endpointKey(const QString& ip, quint16 port) {
    return ip + QLatin1Char(':') + QString::number(port);
}

static bool isLocalPartyPlayer(const PartyPlayerInfo& player,
                               const QSet<QString>& localIPv4) {
    return !player.internalIp.isEmpty() &&
           localIPv4.contains(player.internalIp);
}

static QString describeTrafficPlayerGroup(QStringList playerLabels) {
    playerLabels.removeDuplicates();
    if (playerLabels.isEmpty())
        return QStringLiteral("(sem jogador associado no roster)");
    if (playerLabels.size() == 1)
        return playerLabels.first();
    return QStringLiteral("GRUPO AMBIGUO (%1 jogadores): %2")
        .arg(playerLabels.size())
        .arg(playerLabels.join(QStringLiteral(" | ")));
}

static bool isBidirectionalTrafficLeader(quint64 bytesSent,
                                         quint64 bytesReceived,
                                         quint64 maxBytesSent,
                                         quint64 maxBytesReceived,
                                         bool uniqueSendLeader,
                                         bool uniqueReceiveLeader) {
    return uniqueSendLeader && uniqueReceiveLeader &&
           bytesSent > 0 && bytesReceived > 0 &&
           bytesSent == maxBytesSent &&
           bytesReceived == maxBytesReceived;
}

// PlayerCount de 0x?9 e comparado ao roster agregado, mas a igualdade
// numerica nao substitui a observacao do pacote 0x?4 (variante completa).
static QString describePartystateRosterStatus(quint8 packetKind,
                                               bool hasFirstHalf,
                                               int combinedCount,
                                               int advertisedCount,
                                               bool invalidRecord = false) {
    if (invalidRecord || packetKind == 0x4) {
        if (!invalidRecord && advertisedCount > 0 && combinedCount == advertisedCount)
            return QStringLiteral("COMPLETO (pacote 0x?4)");
        return QStringLiteral("PARCIAL/NAO CONFIRMADO - %1/%2 registros (%3)")
            .arg(combinedCount)
            .arg(advertisedCount > 0 ? QString::number(advertisedCount) : QStringLiteral("?"))
            .arg(invalidRecord ? QStringLiteral("registro invalido") : QStringLiteral("contagem nao confirmada"));
    }

    if (!hasFirstHalf) {
        return QStringLiteral(
            "PARCIAL/NAO CONFIRMADO - ainda sem 0x?8; nenhum 0x?4 recebido");
    }

    if (advertisedCount <= 0) {
        return QStringLiteral(
            "MULTIPART - %1 jogadores agregados; PlayerCount indisponivel; sem 0x?4")
            .arg(combinedCount);
    }

    const QString coverage = QStringLiteral("%1/%2")
        .arg(combinedCount).arg(advertisedCount);
    if (combinedCount == advertisedCount) {
        return QStringLiteral(
            "MULTIPART - roster agregado %1 coincide com PlayerCount; "
            "pacote 0x?4 nao observado (marcador de conclusao ausente)")
            .arg(coverage);
    }
    if (combinedCount < advertisedCount) {
        return QStringLiteral(
            "MULTIPART - roster agregado %1 abaixo do PlayerCount; "
            "captura/continuacoes podem estar incompletas; sem 0x?4")
            .arg(coverage);
    }
    return QStringLiteral(
        "MULTIPART - roster agregado %1 acima do PlayerCount; "
        "revisar duplicatas/mesclagem; sem 0x?4")
        .arg(coverage);
}

static ParsedPlayers extractPlayersMw2saStyle(const u_char* payload, int payloadLen,
                                                   bool resetState = false) {
    ParsedPlayers result;
    static QList<PartyPlayerInfo> pendingPlayers;
    static QString pendingHostIp;
    static QString pendingHostInternalIp;
    static quint16 pendingHostPort = 0;
    static quint16 pendingHostInternalPort = 0;
    static quint64 pendingLobbyId = 0;
    static qint64 pendingAtMs = 0;
    static int pendingFirstHalfCount = 0;
    static int pendingFollowUpPackets = 0;
    static bool pendingFirstHalfSeen = false;

    if (resetState) {
        pendingPlayers.clear();
        pendingHostIp.clear();
        pendingHostInternalIp.clear();
        pendingHostPort = 0;
        pendingHostInternalPort = 0;
        pendingLobbyId = 0;
        pendingAtMs = 0;
        pendingFirstHalfCount = 0;
        pendingFollowUpPackets = 0;
        pendingFirstHalfSeen = false;
        return result;
    }

    PartySnapshot snap;
    if (!parsePartystatePayload(payload, payloadLen, &snap))
        return result;

    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (pendingAtMs != 0 && now - pendingAtMs > 10000) {
        pendingPlayers.clear();
        pendingHostIp.clear();
        pendingHostInternalIp.clear();
        pendingHostPort = 0;
        pendingHostInternalPort = 0;
        pendingLobbyId = 0;
        pendingAtMs = 0;
        pendingFirstHalfCount = 0;
        pendingFollowUpPackets = 0;
        pendingFirstHalfSeen = false;
    }

    const bool pendingFresh = pendingAtMs != 0 && now - pendingAtMs <= 10000;
    if (snap.packetKind == 0x8) {
        // A new 0x?8 packet is the start of a multipart roster.
        pendingPlayers = snap.players;
        pendingHostIp = snap.hostIp;
        pendingHostInternalIp = snap.hostInternalIp;
        pendingHostPort = snap.hostPort;
        pendingHostInternalPort = snap.hostInternalPort;
        pendingLobbyId = snap.lobbyId;
        pendingAtMs = now;
        pendingFirstHalfCount = pendingPlayers.size();
        pendingFollowUpPackets = 0;
        pendingFirstHalfSeen = true;
        snap.players = pendingPlayers;
    } else if (snap.packetKind == 0x9) {
        // Some captures begin after the 0x?8 first half was already sent.
        // Keep accumulating 0x?9 datagrams in that case instead of showing
        // each continuation as an isolated, incomplete three-player roster.
        if (!pendingFresh) {
            pendingPlayers.clear();
            pendingHostIp.clear();
            pendingHostInternalIp.clear();
            pendingHostPort = 0;
            pendingHostInternalPort = 0;
            pendingLobbyId = 0;
            pendingFirstHalfCount = 0;
            pendingFollowUpPackets = 0;
            pendingFirstHalfSeen = false;
        }

        QSet<QString> seen;
        QList<PartyPlayerInfo> combined;
        const auto rosterKey = [](const PartyPlayerInfo& player) {
            if (player.steamId != 0)
                return QStringLiteral("steam:%1").arg(player.steamId);
            return QStringLiteral("endpoint:%1|%2|%3")
                .arg(player.externalIp.isEmpty() ? player.internalIp : player.externalIp)
                .arg(player.externalPort ? player.externalPort : player.internalPort)
                .arg(player.name);
        };
        for (const PartyPlayerInfo& player : pendingPlayers) {
            const QString key = rosterKey(player);
            if (!seen.contains(key) && combined.size() < 18) {
                seen.insert(key);
                combined.append(player);
            }
        }
        for (const PartyPlayerInfo& player : snap.players) {
            const QString key = rosterKey(player);
            if (!seen.contains(key) && combined.size() < 18) {
                seen.insert(key);
                combined.append(player);
            }
        }

        pendingPlayers = combined;
        pendingAtMs = now;
        ++pendingFollowUpPackets;
        snap.players = pendingPlayers;
        snap.hostIp = pendingHostIp;
        snap.hostInternalIp = pendingHostInternalIp;
        snap.hostPort = pendingHostPort;
        snap.hostInternalPort = pendingHostInternalPort;
        snap.lobbyId = pendingLobbyId;
    } else if (snap.packetKind == 0x4) {
        // 0x?4 is an authoritative, complete roster packet, not a match-end marker.
        pendingPlayers.clear();
        pendingHostIp.clear();
        pendingHostInternalIp.clear();
        pendingHostPort = 0;
        pendingHostInternalPort = 0;
        pendingLobbyId = 0;
        pendingAtMs = 0;
        pendingFirstHalfCount = 0;
        pendingFollowUpPackets = 0;
        pendingFirstHalfSeen = false;
    }

    result.packetKind = snap.packetKind;
    result.advertisedPlayerCount = snap.playerCount;
    result.packetDecodedPlayerCount = snap.parsedPlayerCount;
    result.combinedPlayerCount = snap.players.size();
    result.payloadLength = snap.payloadLength;
    result.playerDataOffset = snap.playerDataOffset;
    result.playerBytesConsumed = snap.playerBytesConsumed;
    result.trailingBytes = snap.trailingBytes;
    result.parserStopReason = snap.parserStopReason;
    result.stoppedOnInvalidPlayer = snap.stoppedOnInvalidPlayer;
    result.pendingFirstHalfAvailable = pendingFirstHalfSeen &&
        pendingAtMs != 0 && now - pendingAtMs <= 10000;
    result.pendingFirstHalfCount = pendingFirstHalfCount;
    result.pendingFollowUpPackets = pendingFollowUpPackets;
    result.pendingStateAgeMs = pendingAtMs != 0
        ? now - pendingAtMs : -1;
    result.hostIp = snap.hostIp;
    result.hostInternalIp = snap.hostInternalIp;
    result.hostPort = snap.hostPort;
    result.hostInternalPort = snap.hostInternalPort;
    result.lobbyId = snap.lobbyId;
    result.players = snap.players;
    result.combinedPlayerCount = result.players.size();

    QMap<QString, QString> ipCandidates;
    QMap<QString, QString> endpointIdentity;
    for (PartyPlayerInfo& player : result.players) {
        const auto addEndpoint = [&](const QString& ip, quint16 port) {
            if (ip.isEmpty() || ip == QLatin1String("0.0.0.0") || port == 0)
                return;
            const QString key = endpointKey(ip, port);
            if (result.ambiguousEndpoints.contains(key))
                return;
            const QString identity = player.steamId != 0
                ? QStringLiteral("steam:%1").arg(player.steamId)
                : QStringLiteral("name:%1").arg(player.name);
            const QString previousIdentity = endpointIdentity.value(key);
            if (!previousIdentity.isEmpty() && previousIdentity != identity) {
                result.byEndpoint.remove(key);
                result.ambiguousEndpoints.insert(key);
                return;
            }
            endpointIdentity.insert(key, identity);
            result.byEndpoint[key] = player.name;
        };
        addEndpoint(player.externalIp, player.externalPort);
        addEndpoint(player.internalIp, player.internalPort);

        const auto addIpCandidate = [&](const QString& ip) {
            if (ip.isEmpty() || ip == QLatin1String("0.0.0.0") ||
                result.ambiguousIps.contains(ip))
                return;
            if (ipCandidates.contains(ip) && ipCandidates.value(ip) != player.name) {
                result.byIp.remove(ip);
                result.ambiguousIps.insert(ip);
                return;
            }
            ipCandidates[ip] = player.name;
            result.byIp[ip] = player.name;
        };
        addIpCandidate(player.externalIp);
        addIpCandidate(player.internalIp);
    }

    // Decide host identity only after endpoint collisions are known. A shared
    // public IP:port must never mark every member behind that relay/NAT as host.
    const auto hostEndpointIsAmbiguous = [&](const QString& ip, quint16 port) {
        if (ip.isEmpty() || ip == QLatin1String("0.0.0.0"))
            return false;
        return port != 0
            ? result.ambiguousEndpoints.contains(endpointKey(ip, port))
            : result.ambiguousIps.contains(ip);
    };
    const bool externalHostEndpointAmbiguous =
        hostEndpointIsAmbiguous(result.hostIp, result.hostPort);
    const bool internalHostEndpointAmbiguous =
        hostEndpointIsAmbiguous(result.hostInternalIp, result.hostInternalPort);

    for (PartyPlayerInfo& player : result.players) {
        const bool externalHostMatch = !result.hostIp.isEmpty() &&
            player.externalIp == result.hostIp &&
            (result.hostPort == 0 || player.externalPort == result.hostPort);
        const bool internalHostMatch = !result.hostInternalIp.isEmpty() &&
            player.internalIp == result.hostInternalIp &&
            (result.hostInternalPort == 0 || player.internalPort == result.hostInternalPort);
        player.isHost =
            (externalHostMatch && !externalHostEndpointAmbiguous) ||
            (internalHostMatch && !internalHostEndpointAmbiguous);
    }
    return result;
}

static QByteArray makeSyntheticPlayer(quint8 playerId, const QString& name,
                                         quint64 steamId, const QByteArray& internalIp,
                                         const QByteArray& externalIp,
                                         quint16 internalPort, quint16 externalPort,
                                         bool followUp, bool shortened) {
    const QByteArray utf8Name = name.toUtf8();
    const int nameBytes = utf8Name.size();
    const int length = (shortened ? 73 : 74) + nameBytes + 1;
    QByteArray record(length, '\0');
    record[0] = char(playerId);
    memcpy(record.data() + 4, utf8Name.constData(), size_t(nameBytes));
    const int nameOffset = 4 + nameBytes + 1;
    const quint64 partyId = 0x1122334455667788ULL;
    memcpy(record.data() + nameOffset + 4, &steamId, sizeof(steamId));
    memcpy(record.data() + nameOffset + 12, internalIp.constData(), 4);
    memcpy(record.data() + nameOffset + 16, externalIp.constData(), 4);
    record[nameOffset + 20] = char(internalPort & 0xFF);
    record[nameOffset + 21] = char((internalPort >> 8) & 0xFF);
    record[nameOffset + 22] = char(externalPort & 0xFF);
    record[nameOffset + 23] = char((externalPort >> 8) & 0xFF);
    memcpy(record.data() + nameOffset + 48, &partyId, sizeof(partyId));
    const int levelOffset = nameOffset + 56 + (followUp ? 4 : (shortened ? 3 : 4));
    record[levelOffset] = char(10);
    record[levelOffset + 1] = char(0);
    return record;
}

static QByteArray makeSyntheticPartystate(quint8 packetKind, quint8 validation,
                                          quint64 lobbyId, const QByteArray& hostInternalIp,
                                          const QByteArray& hostExternalIp,
                                          quint16 hostInternalPort, quint16 hostExternalPort,
                                          quint8 advertisedPlayerCount = 3) {
    QByteArray packet(packetKind == 0x9 ? 22 : 130, '\0');
    for (int i = 0; i < 4; ++i)
        packet[i] = static_cast<char>(-1);
    packet[4] = char(0x30);
    memcpy(packet.data() + 5, "partystate", 10);
    packet[15] = '\0';
    packet[20] = char(packetKind == 0x9 ? 0x19 : (packetKind == 0x8 ? 0x18 : 0x14));
    packet[21] = char(advertisedPlayerCount);
    if (packetKind != 0x9) {
        packet[43] = char(18);
        packet[46] = char(validation);
        memcpy(packet.data() + 47, &lobbyId, sizeof(lobbyId));
        memcpy(packet.data() + 55, hostInternalIp.constData(), 4);
        memcpy(packet.data() + 59, hostExternalIp.constData(), 4);
        packet[63] = char(hostInternalPort & 0xFF);
        packet[64] = char((hostInternalPort >> 8) & 0xFF);
        packet[65] = char(hostExternalPort & 0xFF);
        packet[66] = char((hostExternalPort >> 8) & 0xFF);
    }
    return packet;
}

struct X64DecodedInstruction {
    size_t offset = 0;
    size_t length = 0;
    bool isDirectCall = false;
    bool isDirectBranch = false;
    uintptr_t targetVa = 0;
};

// Conservative x64 length decoder for common integer/control-flow instructions.
// Unknown encodings stop the walk; byte-pattern hits are never promoted to
// instruction boundaries unless this decoder reaches them sequentially.
bool decodeCommonX64Instruction(const QByteArray& code, size_t offset,
                                X64DecodedInstruction* decoded,
                                uintptr_t baseVa = 0) {
    if (!decoded || offset >= static_cast<size_t>(code.size()))
        return false;
    size_t p = offset;
    bool rexW = false;
    bool addressOverride = false;
    for (int prefixes = 0; prefixes < 8 && p < static_cast<size_t>(code.size()); ++prefixes) {
        const uint8_t b = static_cast<uint8_t>(code.at(static_cast<qsizetype>(p)));
        if (b >= 0x40 && b <= 0x4F) { rexW = (b & 0x08) != 0; ++p; continue; }
        if (b == 0x66 || b == 0xF2 || b == 0xF3) { ++p; continue; }
        if (b == 0x67) { addressOverride = true; ++p; continue; }
        break;
    }
    if (p >= static_cast<size_t>(code.size()))
        return false;
    const uint8_t op = static_cast<uint8_t>(code.at(static_cast<qsizetype>(p++)));
    auto available = [&](size_t n) { return p <= static_cast<size_t>(code.size()) &&
                                            n <= static_cast<size_t>(code.size()) - p; };
    auto readRelative = [&](size_t n, bool call, bool branch) {
        if (!available(n)) return false;
        int64_t displacement = 0;
        if (n == 1) displacement = static_cast<int8_t>(code.at(static_cast<qsizetype>(p)));
        else {
            int32_t d = 0;
            memcpy(&d, code.constData() + p, sizeof(d));
            displacement = d;
        }
        p += n;
        decoded->isDirectCall = call;
        decoded->isDirectBranch = branch;
        if (baseVa && baseVa <= (std::numeric_limits<uintptr_t>::max)() - p) {
            const uintptr_t next = baseVa + p;
            if (displacement >= 0) {
                const uintptr_t d = static_cast<uintptr_t>(displacement);
                if (next <= (std::numeric_limits<uintptr_t>::max)() - d)
                    decoded->targetVa = next + d;
            } else {
                const uintptr_t d = static_cast<uintptr_t>(-displacement);
                if (next >= d) decoded->targetVa = next - d;
            }
        }
        return true;
    };
    if ((op >= 0x50 && op <= 0x5F) || op == 0x90 || op == 0xC3 ||
        op == 0xCC || op == 0xC9 || op == 0x9C || op == 0x9D) {
        // Single-byte register, NOP, RET, INT3, LEAVE, PUSHF/POPF.
    } else if (op == 0x68) {
        if (!available(4)) return false; p += 4;
    } else if (op == 0x6A) {
        if (!available(1)) return false; p += 1;
    } else if (op >= 0xB8 && op <= 0xBF) {
        const size_t imm = rexW ? 8 : 4;
        if (!available(imm)) return false; p += imm;
    } else if (op == 0xE8 || op == 0xE9) {
        if (!readRelative(4, op == 0xE8, op == 0xE9)) return false;
    } else if (op == 0xEB || (op >= 0x70 && op <= 0x7F)) {
        if (!readRelative(1, false, true)) return false;
    } else if (op == 0x0F) {
        if (!available(1)) return false;
        const uint8_t op2 = static_cast<uint8_t>(code.at(static_cast<qsizetype>(p++)));
        if (op2 >= 0x80 && op2 <= 0x8F) {
            if (!readRelative(4, false, true)) return false;
        } else if (op2 == 0x1F || op2 == 0xB6 || op2 == 0xB7 ||
                   op2 == 0xBE || op2 == 0xBF || op2 == 0xAF) {
            if (!available(1)) return false;
            const uint8_t modrm = static_cast<uint8_t>(code.at(static_cast<qsizetype>(p++)));
            const uint8_t mod = modrm >> 6, rm = modrm & 7;
            if (mod != 3 && rm == 4 && !addressOverride) {
                if (!available(1)) return false;
                const uint8_t sib = static_cast<uint8_t>(code.at(static_cast<qsizetype>(p++)));
                if (mod == 0 && (sib & 7) == 5) { if (!available(4)) return false; p += 4; }
            }
            if (mod == 0 && rm == 5 && !addressOverride) { if (!available(4)) return false; p += 4; }
            else if (mod == 1) { if (!available(1)) return false; p += 1; }
            else if (mod == 2) { if (!available(4)) return false; p += 4; }
        } else return false;
    } else {
        const bool hasModRm = op == 0x89 || op == 0x8B || op == 0x8D ||
            op == 0x39 || op == 0x3B || op == 0x84 || op == 0x85 ||
            op == 0x31 || op == 0x33 || op == 0x01 || op == 0x03 ||
            op == 0x29 || op == 0x2B || op == 0xFF || op == 0xC7 ||
            op == 0x83 || op == 0x81 || op == 0x80 || op == 0xF7 ||
            op == 0x88 || op == 0x8A || op == 0x63 || op == 0x69 ||
            op == 0x6B || op == 0xD1 || op == 0xD3 || op == 0xC1 ||
            op == 0xC6;
        if (!hasModRm || !available(1)) return false;
        const uint8_t modrm = static_cast<uint8_t>(code.at(static_cast<qsizetype>(p++)));
        const uint8_t mod = modrm >> 6, rm = modrm & 7, group = (modrm >> 3) & 7;
        if (mod != 3 && rm == 4 && !addressOverride) {
            if (!available(1)) return false;
            const uint8_t sib = static_cast<uint8_t>(code.at(static_cast<qsizetype>(p++)));
            if (mod == 0 && (sib & 7) == 5) { if (!available(4)) return false; p += 4; }
        }
        if (mod == 0 && rm == 5 && !addressOverride) { if (!available(4)) return false; p += 4; }
        else if (mod == 1) { if (!available(1)) return false; p += 1; }
        else if (mod == 2) { if (!available(4)) return false; p += 4; }
        size_t imm = 0;
        if (op == 0xC7 || op == 0x81 || op == 0x69) imm = 4;
        else if (op == 0x83 || op == 0x80 || op == 0x6B ||
                 op == 0xC1 || op == 0xC6) imm = 1;
        else if (op == 0xF7 && group == 0) imm = 4;
        if (!available(imm)) return false;
        p += imm;
    }
    if (p <= offset || p - offset > 15)
        return false;
    decoded->offset = offset;
    decoded->length = p - offset;
    return true;
}

std::vector<X64DecodedInstruction> decodeX64InstructionStream(
    const QByteArray& code, uintptr_t baseVa = 0, size_t maxInstructions = 4096) {
    std::vector<X64DecodedInstruction> result;
    size_t offset = 0;
    while (offset < static_cast<size_t>(code.size()) &&
           result.size() < maxInstructions) {
        X64DecodedInstruction instruction;
        if (!decodeCommonX64Instruction(code, offset, &instruction, baseVa))
            break;
        result.push_back(instruction);
        offset += instruction.length;
    }
    return result;
}

bool validateX64UnwindCodeSlots(const QByteArray& info, uint8_t codeCount,
                               uint8_t prologSize, QString* issue,
                               QStringList* decoded = nullptr) {
    if (decoded) decoded->clear();
    if (info.size() < 4 + static_cast<qsizetype>(codeCount) * 2) {
        if (issue) *issue = QStringLiteral("UNWIND_CODE array truncada");
        return false;
    }
    int slot = 0;
    int previousCodeOffset = 0xFF;
    while (slot < codeCount) {
        const qsizetype entry = 4 + static_cast<qsizetype>(slot) * 2;
        const uint8_t codeOffset = static_cast<uint8_t>(info.at(entry));
        const uint8_t opAndInfo = static_cast<uint8_t>(info.at(entry + 1));
        const uint8_t unwindOp = opAndInfo & 0x0F;
        const uint8_t opInfo = opAndInfo >> 4;
        if (codeOffset > prologSize || codeOffset > previousCodeOffset) {
            if (issue) *issue = QStringLiteral("UNWIND_CODE primario com CodeOffset fora de ordem/faixa");
            return false;
        }
        previousCodeOffset = codeOffset;
        int extraSlots = 0;
        QString operation;
        switch (unwindOp) {
        case 0: operation = QStringLiteral("PUSH_NONVOL"); break;
        case 1:
            operation = QStringLiteral("ALLOC_LARGE");
            if (opInfo == 0) extraSlots = 1;
            else if (opInfo == 1) extraSlots = 2;
            else {
                if (issue) *issue = QStringLiteral("UWOP_ALLOC_LARGE com OpInfo invalido");
                return false;
            }
            break;
        case 2: operation = QStringLiteral("ALLOC_SMALL"); break;
        case 3:
            operation = QStringLiteral("SET_FPREG");
            if (opInfo != 0) {
                if (issue) *issue = QStringLiteral("UWOP_SET_FPREG exige OpInfo zero");
                return false;
            }
            break;
        case 4: operation = QStringLiteral("SAVE_NONVOL"); extraSlots = 1; break;
        case 5: operation = QStringLiteral("SAVE_NONVOL_FAR"); extraSlots = 2; break;
        case 8: operation = QStringLiteral("SAVE_XMM128"); extraSlots = 1; break;
        case 9: operation = QStringLiteral("SAVE_XMM128_FAR"); extraSlots = 2; break;
        case 10:
            operation = QStringLiteral("PUSH_MACHFRAME");
            if (opInfo > 1) {
                if (issue) *issue = QStringLiteral("UWOP_PUSH_MACHFRAME com OpInfo invalido");
                return false;
            }
            break;
        default:
            if (issue) *issue = QStringLiteral("UNWIND_OP %1 nao suportado nesta validacao conservadora").arg(unwindOp);
            return false;
        }
        if (slot + extraSlots >= codeCount) {
            if (issue) *issue = QStringLiteral("UNWIND_OP %1 excede CountOfCodes").arg(operation);
            return false;
        }
        if (decoded) {
            decoded->append(QStringLiteral("slot %1: CodeOffset=0x%2 op=%3 OpInfo=%4 slots=%5")
                .arg(slot).arg(codeOffset, 0, 16).arg(operation).arg(opInfo)
                .arg(extraSlots + 1));
        }
        slot += extraSlots + 1;
    }
    if (issue) *issue = QStringLiteral("UNWIND_CODE primarios ordenados; slots auxiliares contabilizados");
    return true;
}

bool hasAsciiIdentifierBoundaries(const QByteArray& bytes, qsizetype offset, qsizetype length);

static bool runPartystateParserSelfTests(QString* failure) {
    if (!describePartystateRosterStatus(0x4, true, 10, 12).contains(QStringLiteral("10/12")) ||
        !describePartystateRosterStatus(0x4, true, 12, 12, true).startsWith(QStringLiteral("PARCIAL")) ||
        !describePartystateRosterStatus(0x4, true, 12, 0).startsWith(QStringLiteral("PARCIAL")) ||
        !describePartystateRosterStatus(0x4, true, 13, 12).startsWith(QStringLiteral("PARCIAL"))) {
        if (failure) *failure = QStringLiteral("Unexpected complete status for an incomplete roster");
        return false;
    }
    const QString matchingRoster = describePartystateRosterStatus(0x9, true, 15, 15);
    if (!matchingRoster.contains(QStringLiteral("15/15")) ||
        !matchingRoster.contains(QStringLiteral("0x?4")) ||
        !matchingRoster.contains(QStringLiteral("marcador de conclusao ausente"))) {
        return failure ? (*failure = QStringLiteral(
            "Roster status regression: matching multipart count was treated as 0x?4 completion"), false) : false;
    }

    const QString incompleteRoster = describePartystateRosterStatus(0x9, true, 12, 15);
    if (!incompleteRoster.contains(QStringLiteral("12/15")) ||
        !incompleteRoster.contains(QStringLiteral("abaixo do PlayerCount"))) {
        return failure ? (*failure = QStringLiteral(
            "Roster status regression: incomplete multipart count was not identified"), false) : false;
    }

    const QString oversizedRoster = describePartystateRosterStatus(0x9, true, 16, 15);
    if (!oversizedRoster.contains(QStringLiteral("16/15")) ||
        !oversizedRoster.contains(QStringLiteral("acima do PlayerCount"))) {
        return failure ? (*failure = QStringLiteral(
            "Roster status regression: oversized multipart count was not identified"), false) : false;
    }

    const QString noFirstHalf = describePartystateRosterStatus(0x9, false, 5, 15);
    if (!noFirstHalf.contains(QStringLiteral("PARCIAL/NAO CONFIRMADO"))) {
        return failure ? (*failure = QStringLiteral(
            "Roster status regression: 0x?9 without 0x?8 was not marked partial"), false) : false;
    }

    if (describePartystateRosterStatus(0x4, true, 15, 15) !=
        QStringLiteral("COMPLETO (pacote 0x?4)")) {
        return failure ? (*failure = QStringLiteral(
            "Roster status regression: 0x?4 must remain the complete-packet marker"), false) : false;
    }

    // Regression from the user's exact x64 PartyHost_Frame bytes: the E8 byte
    // inside "45 8B E8" is a MOV operand byte, not a CALL instruction.
    const QByteArray partyHostBytes = QByteArray::fromHex(
        "44894424188954241057415441554881ECA0000000458BE8448BE2488BF9"
        "E89DCB120084C00F8535080000E8A0CB120084C00F8428080000"
        "E803C81200483987001800000F851608000083BF7018000000");
    const auto decodedPartyHost = decodeX64InstructionStream(partyHostBytes, 0x100000);
    int decodedCalls = 0;
    bool falseE8WasDecodedAsCall = false;
    for (const auto& instruction : decodedPartyHost) {
        if (instruction.isDirectCall) {
            ++decodedCalls;
            if (instruction.offset == 0x17) falseE8WasDecodedAsCall = true;
        }
    }
    if (decodedPartyHost.size() != 19 || decodedCalls != 3 || falseE8WasDecodedAsCall)
        return failure ? (*failure = QStringLiteral("x64 decoder failed PartyHost_Frame boundary regression"), false) : false;

    QByteArray identifierSamples;
    identifierSamples.append("party_host");
    identifierSamples.append('\0');
    identifierSamples.append("party_hostmigration");
    identifierSamples.append('\0');
    identifierSamples.append("xblive_hostingprivateparty");
    identifierSamples.append('\0');
    identifierSamples.append("onlinegameandhost");
    identifierSamples.append('\0');
    const qsizetype standaloneHost = identifierSamples.indexOf("party_host");
    const qsizetype migrationHost = identifierSamples.indexOf("party_hostmigration");
    const qsizetype embeddedHosting = identifierSamples.indexOf("hostingprivateparty");
    const qsizetype embeddedOnline = identifierSamples.indexOf("onlinegame");
    if (!hasAsciiIdentifierBoundaries(identifierSamples, standaloneHost, 10) ||
        hasAsciiIdentifierBoundaries(identifierSamples, migrationHost, 10) ||
        hasAsciiIdentifierBoundaries(identifierSamples, embeddedHosting, 19) ||
        hasAsciiIdentifierBoundaries(identifierSamples, embeddedOnline, 10))
        return failure ? (*failure = QStringLiteral("ASCII identifier boundary regression: prefix/suffix matched as standalone name"), false) : false;

    // Regression: ALLOC_LARGE uses the next slot as payload, not a
    // second UNWIND_CODE. Payload byte 0x80 would falsely exceed prologSize.
    const QByteArray validUnwind = QByteArray::fromHex(
        "01150500150180000E300C400A70");
    QString unwindIssue;
    QStringList unwindOperations;
    if (!validateX64UnwindCodeSlots(validUnwind, 5, 0x15,
                                    &unwindIssue, &unwindOperations) ||
        unwindOperations.size() != 4)
        return failure ? (*failure = QStringLiteral("UNWIND_INFO multi-slot operation regression failed: %1").arg(unwindIssue), false) : false;
    const QByteArray invalidUnwindOrder = QByteArray::fromHex(
        "010C02000A000C20");
    if (validateX64UnwindCodeSlots(invalidUnwindOrder, 2, 0x0C, &unwindIssue))
        return failure ? (*failure = QStringLiteral("UNWIND_INFO invalid primary CodeOffset order was accepted"), false) : false;

    const QByteArray hostInternal = QByteArray::fromHex("C0A8000A");
    const QByteArray hostExternal = QByteArray::fromHex("CB007107"); // 203.0.113.7
    const QByteArray guestInternal = QByteArray::fromHex("C0A8000B");
    const QByteArray guestExternal = hostExternal; // two players behind the same NAT
    const QByteArray thirdInternal = QByteArray::fromHex("C0A8000C");
    const QByteArray thirdExternal = QByteArray::fromHex("C6336409"); // 198.51.100.9
    const quint64 lobbyId = 0x8877665544332211ULL;

    QByteArray first = makeSyntheticPartystate(0x8, 0x04, lobbyId,
                                                hostInternal, hostExternal, 28960, 31001);
    first.append(makeSyntheticPlayer(0, QStringLiteral("HostAlpha"), 1001,
                                     hostInternal, hostExternal, 28960, 31001,
                                     false, true));
    first.append(makeSyntheticPlayer(1, QStringLiteral("JogadorÇ"), 1002,
                                     guestInternal, guestExternal, 28961, 31002,
                                     false, false));
    const ParsedPlayers firstResult = extractPlayersMw2saStyle(
        reinterpret_cast<const u_char*>(first.constData()), first.size());
    if (firstResult.players.size() != 2 || firstResult.hostIp != QStringLiteral("203.0.113.7") ||
        firstResult.hostPort != 31001 || firstResult.lobbyId != lobbyId)
        return failure ? (*failure = QStringLiteral("MW2 partystate 0x?8 header/player decode failed"), false) : false;
    if (firstResult.byEndpoint.value(endpointKey(QStringLiteral("203.0.113.7"), 31001)) !=
            QStringLiteral("HostAlpha") ||
        firstResult.byEndpoint.value(endpointKey(QStringLiteral("203.0.113.7"), 31002)) !=
            QStringLiteral("JogadorÇ"))
        return failure ? (*failure = QStringLiteral("IP:port association failed for shared NAT IP"), false) : false;
    if (!firstResult.ambiguousIps.contains(QStringLiteral("203.0.113.7")) ||
        firstResult.players[0].isHost == firstResult.players[1].isHost)
        return failure ? (*failure = QStringLiteral("Host/NAT ambiguity handling failed"), false) : false;

    QByteArray follow = makeSyntheticPartystate(0x9, 0, 0, {}, {}, 0, 0);
    follow.append(makeSyntheticPlayer(2, QStringLiteral("ThirdPlayer"), 1003,
                                      thirdInternal, thirdExternal, 28962, 31003,
                                      true, false));
    const ParsedPlayers combined = extractPlayersMw2saStyle(
        reinterpret_cast<const u_char*>(follow.constData()), follow.size());
    if (combined.players.size() != 3 || combined.lobbyId != lobbyId ||
        combined.hostIp != QStringLiteral("203.0.113.7"))
        return failure ? (*failure = QStringLiteral("MW2 partystate 0x?9 merge/lobby restore failed"), false) : false;

    QByteArray repeatedFollow = makeSyntheticPartystate(0x9, 0, 0, {}, {}, 0, 0);
    repeatedFollow.append(makeSyntheticPlayer(3, QStringLiteral("FourthPlayer"), 1004,
                                              thirdInternal, thirdExternal, 28963, 31004,
                                              true, false));
    const ParsedPlayers repeated = extractPlayersMw2saStyle(
        reinterpret_cast<const u_char*>(repeatedFollow.constData()), repeatedFollow.size());
    if (repeated.players.size() != 4 || repeated.combinedPlayerCount != 4 ||
        repeated.pendingFollowUpPackets != 2 ||
        repeated.byEndpoint.value(endpointKey(QStringLiteral("203.0.113.7"), 31002)) !=
            QStringLiteral("JogadorÇ") ||
        repeated.byEndpoint.value(endpointKey(QStringLiteral("198.51.100.9"), 31003)) !=
            QStringLiteral("ThirdPlayer") ||
        repeated.byEndpoint.value(endpointKey(QStringLiteral("198.51.100.9"), 31004)) !=
            QStringLiteral("FourthPlayer"))
        return failure ? (*failure = QStringLiteral("Repeated 0x?9 packets were not accumulated/deduplicated against first half"), false) : false;

    QByteArray malformed = makeSyntheticPartystate(0x4, 0x03, lobbyId,
                                                    hostInternal, hostExternal, 28960, 31001);
    malformed.append(makeSyntheticPlayer(0, QStringLiteral("HostAlpha"), 1001,
                                         hostInternal, hostExternal, 28960, 31001,
                                         false, true));
    PartySnapshot rejected;
    if (parsePartystatePayload(reinterpret_cast<const u_char*>(malformed.constData()),
                               malformed.size(), &rejected))
        return failure ? (*failure = QStringLiteral("Invalid validation byte was accepted"), false) : false;

    QByteArray complete = makeSyntheticPartystate(0x4, 0x0C, lobbyId + 1,
                                                   hostInternal, hostExternal, 28960, 31001);
    complete.append(makeSyntheticPlayer(0, QStringLiteral("HostAlpha"), 2001,
                                        hostInternal, hostExternal, 28960, 31001,
                                        false, true));
    const ParsedPlayers full = extractPlayersMw2saStyle(
        reinterpret_cast<const u_char*>(complete.constData()), complete.size());
    if (full.players.size() != 1 || full.lobbyId != lobbyId + 1)
        return failure ? (*failure = QStringLiteral("MW2 partystate 0x?4 complete packet failed"), false) : false;

    extractPlayersMw2saStyle(nullptr, 0, true);
    const QByteArray sharedExternal = QByteArray::fromHex("D83AC74E");
    const QByteArray sharedInternalOne = QByteArray::fromHex("C0A80021");
    const QByteArray sharedInternalTwo = QByteArray::fromHex("C0A80022");
    QByteArray collisionPacket = makeSyntheticPartystate(
        0x4, 0x0C, lobbyId + 10, sharedInternalOne, sharedExternal, 28961, 28960, 2);
    collisionPacket.append(makeSyntheticPlayer(1, QStringLiteral("NatPlayerOne"), 9011,
        sharedInternalOne, sharedExternal, 28961, 28960, false, true));
    collisionPacket.append(makeSyntheticPlayer(2, QStringLiteral("NatPlayerTwo"), 9012,
        sharedInternalTwo, sharedExternal, 28962, 28960, false, false));
    const ParsedPlayers collisionResult = extractPlayersMw2saStyle(
        reinterpret_cast<const u_char*>(collisionPacket.constData()), collisionPacket.size());
    const QString sharedEndpoint = endpointKey(QStringLiteral("216.58.199.78"), 28960);
    if (collisionResult.players.size() != 2 ||
        !collisionResult.ambiguousEndpoints.contains(sharedEndpoint) ||
        collisionResult.byEndpoint.contains(sharedEndpoint) ||
        collisionResult.byEndpoint.value(endpointKey(QStringLiteral("192.168.0.33"), 28961)) !=
            QStringLiteral("NatPlayerOne") ||
        !collisionResult.players[0].isHost || collisionResult.players[1].isHost)
        return failure ? (*failure = QStringLiteral(
            "Shared public host endpoint marked multiple players as host instead of resolving via the unique internal endpoint"), false) : false;

    // Regression: a 12-player lobby split over 0x?8 + 0x?9 packets.
    // The first 0x?9 record repeats the final 0x?8 player and must be deduped.
    extractPlayersMw2saStyle(nullptr, 0, true);
    const QByteArray manyHostInternal = QByteArray::fromHex("C0A80014");
    const QByteArray manyHostExternal = QByteArray::fromHex("C6336414");
    QByteArray firstTen = makeSyntheticPartystate(
        0x8, 0x04, lobbyId + 2, manyHostInternal, manyHostExternal,
        28960, 31014, 12);
    auto appendManyPlayer = [&](QByteArray& packet, int index,
                                bool followUpPackage, bool shortened) {
        QByteArray internalIp = QByteArray::fromHex("C0A80014");
        QByteArray externalIp = QByteArray::fromHex("C6336414");
        internalIp[3] = char(20 + index);
        externalIp[3] = char(20 + index);
        const QString name = QStringLiteral("RoomPlayer%1").arg(index, 2, 10, QLatin1Char('0'));
        packet.append(makeSyntheticPlayer(
            static_cast<quint8>(index), name, 3000 + static_cast<quint64>(index),
            internalIp, externalIp, static_cast<quint16>(28960 + index),
            static_cast<quint16>(31014 + index), followUpPackage, shortened));
    };
    for (int i = 0; i < 10; ++i)
        appendManyPlayer(firstTen, i, false, i == 0 || (i % 4) == 0);

    const ParsedPlayers tenParsed = extractPlayersMw2saStyle(
        reinterpret_cast<const u_char*>(firstTen.constData()), firstTen.size());
    if (tenParsed.players.size() != 10 || tenParsed.advertisedPlayerCount != 12 ||
        tenParsed.packetDecodedPlayerCount != 10)
        return failure ? (*failure = QStringLiteral("12-player regression: first 0x?8 half did not decode 10 advertised members"), false) : false;

    // The 17 in the short header is not used as a byte-count for this
    // datagram; decode by payload boundaries, and support multiple 0x?9 parts.
    QByteArray followPartOne = makeSyntheticPartystate(0x9, 0, 0, {}, {}, 0, 0, 17);
    appendManyPlayer(followPartOne, 9, true, false); // overlap with the last 0x?8 member
    appendManyPlayer(followPartOne, 10, true, true);
    const ParsedPlayers firstFollow = extractPlayersMw2saStyle(
        reinterpret_cast<const u_char*>(followPartOne.constData()), followPartOne.size());
    if (firstFollow.players.size() != 11 || firstFollow.pendingFollowUpPackets != 1 ||
        !firstFollow.pendingFirstHalfAvailable || firstFollow.pendingFirstHalfCount != 10)
        return failure ? (*failure = QStringLiteral("12-player regression: first 0x?9 continuation was not merged with 0x?8"), false) : false;

    QByteArray followPartTwo = makeSyntheticPartystate(0x9, 0, 0, {}, {}, 0, 0, 17);
    appendManyPlayer(followPartTwo, 10, true, false); // overlap with previous 0x?9 part
    appendManyPlayer(followPartTwo, 11, true, true);
    const ParsedPlayers allTwelve = extractPlayersMw2saStyle(
        reinterpret_cast<const u_char*>(followPartTwo.constData()), followPartTwo.size());
    if (allTwelve.players.size() != 12 || allTwelve.combinedPlayerCount != 12 ||
        allTwelve.advertisedPlayerCount != 17 ||
        allTwelve.packetDecodedPlayerCount != 2 ||
        allTwelve.pendingFollowUpPackets != 2 ||
        !allTwelve.pendingFirstHalfAvailable || allTwelve.pendingFirstHalfCount != 10 ||
        allTwelve.trailingBytes != 0 ||
        !allTwelve.byEndpoint.contains(endpointKey(QStringLiteral("198.51.100.31"), 31025))) {
        QStringList decodedNames;
        for (const PartyPlayerInfo& player : allTwelve.players)
            decodedNames << player.name;
        const QString details = QStringLiteral(
            "12-player multi-0x?9 regression: list=%1 combined=%2 header=%3 packet=%4 followups=%5 firstHalf=%6 tail=%7 endpointLast=%8 names=[%9]")
            .arg(allTwelve.players.size())
            .arg(allTwelve.combinedPlayerCount)
            .arg(allTwelve.advertisedPlayerCount)
            .arg(allTwelve.packetDecodedPlayerCount)
            .arg(allTwelve.pendingFollowUpPackets)
            .arg(allTwelve.pendingFirstHalfCount)
            .arg(allTwelve.trailingBytes)
            .arg(allTwelve.byEndpoint.contains(endpointKey(QStringLiteral("198.51.100.31"), 31025))
                     ? QStringLiteral("yes") : QStringLiteral("no"))
            .arg(decodedNames.join(QStringLiteral(", ")));
        return failure ? (*failure = details, false) : false;
    }

    // Regression: capture can start after the 0x?8 first half. In that
    // case, successive 0x?9 datagrams must still accumulate into one roster.
    extractPlayersMw2saStyle(nullptr, 0, true);
    QByteArray orphanFollowOne = makeSyntheticPartystate(0x9, 0, 0, {}, {}, 0, 0, 13);
    orphanFollowOne.append(makeSyntheticPlayer(20, QStringLiteral("LateJoinOne"), 5020,
                                                thirdInternal, thirdExternal, 29020, 31020,
                                                true, false));
    orphanFollowOne.append(makeSyntheticPlayer(21, QStringLiteral("LateJoinTwo"), 5021,
                                                thirdInternal, thirdExternal, 29021, 31021,
                                                true, true));
    const ParsedPlayers orphanFirst = extractPlayersMw2saStyle(
        reinterpret_cast<const u_char*>(orphanFollowOne.constData()), orphanFollowOne.size());
    QByteArray orphanFollowTwo = makeSyntheticPartystate(0x9, 0, 0, {}, {}, 0, 0, 13);
    orphanFollowTwo.append(makeSyntheticPlayer(21, QStringLiteral("LateJoinTwo"), 5021,
                                                thirdInternal, thirdExternal, 29021, 31021,
                                                true, false));
    orphanFollowTwo.append(makeSyntheticPlayer(22, QStringLiteral("LateJoinThree"), 5022,
                                                thirdInternal, thirdExternal, 29022, 31022,
                                                true, true));
    const ParsedPlayers orphanSecond = extractPlayersMw2saStyle(
        reinterpret_cast<const u_char*>(orphanFollowTwo.constData()), orphanFollowTwo.size());
    if (orphanFirst.players.size() != 2 || orphanFirst.pendingFirstHalfAvailable ||
        orphanFirst.pendingFollowUpPackets != 1 || orphanFirst.pendingStateAgeMs < 0 ||
        orphanSecond.players.size() != 3 || orphanSecond.pendingFirstHalfAvailable ||
        orphanSecond.pendingFirstHalfCount != 0 || orphanSecond.pendingFollowUpPackets != 2 ||
        orphanSecond.pendingStateAgeMs < 0)
        return failure ? (*failure = QStringLiteral("0x?9-only capture regression: continuations or pending age were not accumulated without a 0x?8 first half"), false) : false;

    // A valid name may exceed 32 characters while remaining inside the
    // protocol's bounded 64-byte name field.
    extractPlayersMw2saStyle(nullptr, 0, true);
    const QString longNick(40, QLatin1Char('L'));
    QByteArray longNamePacket = makeSyntheticPartystate(
        0x4, 0x04, lobbyId + 3, hostInternal, hostExternal, 28960, 31001, 1);
    longNamePacket.append(makeSyntheticPlayer(0, longNick, 4001,
                                              hostInternal, hostExternal,
                                              28960, 31001, false, true));
    const ParsedPlayers longNameResult = extractPlayersMw2saStyle(
        reinterpret_cast<const u_char*>(longNamePacket.constData()), longNamePacket.size());
    if (longNameResult.players.size() != 1 ||
        longNameResult.players.first().name != longNick)
        return failure ? (*failure = QStringLiteral("Long UTF-8 nickname regression failed"), false) : false;

    if (failure)
        failure->clear();
    return true;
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
            return {};
        bool ok = false;
        const int v = t.toInt(&ok, 16);
        if (!ok || v < 0 || v > 255)
            return {};
        out.push_back(v);
    }
    return out.size() >= 8 ? out : std::vector<int>{};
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

    uintptr_t hit = 0;
    if (moduleBase && moduleSize)
        hit = scanRegion(h, moduleBase, moduleSize, pattern);
    CloseHandle(h);
    return hit;
}


std::vector<uintptr_t> scanModuleExecutablePatternHits(
    DWORD pid, const MainModuleInfo& module,
    const std::vector<int>& pattern, size_t maxHits = 16) {
    std::vector<uintptr_t> hits;
    if (!pid || !module.base || !module.imageSize || pattern.size() < 8 ||
        maxHits == 0 ||
        module.base > (std::numeric_limits<uintptr_t>::max)() - module.imageSize)
        return hits;

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process)
        return hits;

    constexpr size_t kChunkBytes = 256 * 1024;
    const uintptr_t moduleEnd = module.base + module.imageSize;
    uintptr_t cursor = module.base;
    while (cursor < moduleEnd && hits.size() < maxHits) {
        MEMORY_BASIC_INFORMATION info{};
        const SIZE_T queried = VirtualQueryEx(
            process, reinterpret_cast<LPCVOID>(cursor), &info, sizeof(info));
        if (queried != sizeof(info) || info.RegionSize == 0)
            break;

        const uintptr_t regionStart = reinterpret_cast<uintptr_t>(info.BaseAddress);
        if (regionStart > (std::numeric_limits<uintptr_t>::max)() - info.RegionSize)
            break;
        const uintptr_t regionEnd = regionStart + info.RegionSize;
        const uintptr_t scanStart = (std::max)(cursor, regionStart);
        const uintptr_t scanEnd = (std::min)(moduleEnd, regionEnd);
        if (scanEnd <= cursor)
            break;

        const DWORD protection = info.Protect & 0xFF;
        const bool executableReadable = info.State == MEM_COMMIT &&
            !(info.Protect & PAGE_GUARD) &&
            (protection == PAGE_EXECUTE_READ ||
             protection == PAGE_EXECUTE_READWRITE ||
             protection == PAGE_EXECUTE_WRITECOPY);

        if (executableReadable && scanEnd > scanStart) {
            const size_t regionLength = static_cast<size_t>(scanEnd - scanStart);
            size_t offset = 0;
            while (offset < regionLength && hits.size() < maxHits) {
                const size_t primary = (std::min)(kChunkBytes, regionLength - offset);
                const size_t request = (std::min)(
                    regionLength - offset, primary + pattern.size() - 1);
                std::vector<uint8_t> buffer(request);
                SIZE_T received = 0;
                const uintptr_t readAddress = scanStart + offset;
                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(readAddress),
                                      buffer.data(), request, &received) &&
                    received >= pattern.size()) {
                    const size_t available = static_cast<size_t>(received);
                    for (size_t i = 0; i < primary &&
                         i + pattern.size() <= available && hits.size() < maxHits; ++i) {
                        if (matchPatternAt(buffer.data() + i, available - i, pattern))
                            hits.push_back(readAddress + i);
                    }
                }
                offset += primary;
            }
        }
        cursor = scanEnd;
    }

    CloseHandle(process);
    return hits;
}

struct Ipv4FragmentAssembly {
    QMap<int, QByteArray> pieces;
    int totalLength = -1;
    qint64 lastSeenMs = 0;
};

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
            int32_t disp = 0;
            memcpy(&disp, buf.data() + i + 3, sizeof(disp));
            const uintptr_t instrVa = start + i;
            out.push_back({instrVa, instrVa + 7 + static_cast<int64_t>(disp)});
        }
    }
    return out;
}


bool readProcessBytes(DWORD pid, uintptr_t address, size_t length, QByteArray* out) {
    if (!pid || !address || !length || !out ||
        address > (std::numeric_limits<uintptr_t>::max)() - length)
        return false;
    HANDLE process = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!process)
        return false;
    QByteArray bytes(static_cast<qsizetype>(length), '\0');
    SIZE_T received = 0;
    const BOOL ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address),
                                      bytes.data(), length, &received);
    CloseHandle(process);
    if (!ok || received != length)
        return false;
    *out = std::move(bytes);
    return true;
}


struct X64RuntimeFunctionRange {
    uintptr_t beginVa = 0;
    uintptr_t endVa = 0;
    DWORD unwindInfoRva = 0;
};

// Reads the PE x64 exception directory (.pdata) to obtain compiler-emitted
// function ranges. This is metadata inspection only; it does not invoke code.
std::vector<X64RuntimeFunctionRange> readX64RuntimeFunctionTable(
    DWORD pid, const MainModuleInfo& module) {
    std::vector<X64RuntimeFunctionRange> ranges;
    if (!pid || !module.base || module.imageSize < sizeof(IMAGE_DOS_HEADER))
        return ranges;

    QByteArray dosBytes;
    if (!readProcessBytes(pid, module.base, sizeof(IMAGE_DOS_HEADER), &dosBytes))
        return ranges;
    IMAGE_DOS_HEADER dos{};
    memcpy(&dos, dosBytes.constData(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<size_t>(dos.e_lfanew) > 1024 * 1024)
        return ranges;

    if (module.base > (std::numeric_limits<uintptr_t>::max)() -
                      static_cast<uintptr_t>(dos.e_lfanew))
        return ranges;
    QByteArray ntBytes;
    if (!readProcessBytes(pid, module.base + static_cast<uintptr_t>(dos.e_lfanew),
                          sizeof(IMAGE_NT_HEADERS64), &ntBytes))
        return ranges;
    IMAGE_NT_HEADERS64 nt{};
    memcpy(&nt, ntBytes.constData(), sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION)
        return ranges;

    const IMAGE_DATA_DIRECTORY directory =
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    constexpr size_t kRuntimeFunctionBytes = 3 * sizeof(DWORD);
    constexpr size_t kMaximumDirectoryBytes = 16 * 1024 * 1024;
    if (!directory.VirtualAddress || directory.Size < kRuntimeFunctionBytes ||
        directory.Size > kMaximumDirectoryBytes ||
        directory.Size % kRuntimeFunctionBytes != 0 ||
        directory.VirtualAddress > module.imageSize ||
        directory.Size > module.imageSize - directory.VirtualAddress ||
        module.base > (std::numeric_limits<uintptr_t>::max)() -
                      directory.VirtualAddress)
        return ranges;

    QByteArray table;
    if (!readProcessBytes(pid, module.base + directory.VirtualAddress,
                          directory.Size, &table))
        return ranges;

    ranges.reserve(static_cast<size_t>(directory.Size / kRuntimeFunctionBytes));
    for (qsizetype offset = 0;
         offset + static_cast<qsizetype>(kRuntimeFunctionBytes) <= table.size();
         offset += static_cast<qsizetype>(kRuntimeFunctionBytes)) {
        DWORD beginRva = 0, endRva = 0, unwindRva = 0;
        memcpy(&beginRva, table.constData() + offset, sizeof(beginRva));
        memcpy(&endRva, table.constData() + offset + 4, sizeof(endRva));
        memcpy(&unwindRva, table.constData() + offset + 8, sizeof(unwindRva));
        if (beginRva >= endRva || endRva > module.imageSize ||
            unwindRva >= module.imageSize)
            continue;
        if (module.base > (std::numeric_limits<uintptr_t>::max)() - endRva)
            continue;
        ranges.push_back({module.base + beginRva, module.base + endRva, unwindRva});
    }
    return ranges;
}


struct X64UnwindInfoSummary {
    bool readable = false;
    bool structurallyValid = false;
    uint8_t version = 0;
    uint8_t flags = 0;
    uint8_t prologSize = 0;
    uint8_t codeCount = 0;
    uint8_t frameRegister = 0;
    uint8_t frameOffset = 0;
    size_t totalBytes = 0;
    QString issue;
    QByteArray rawBytes;
    QStringList decodedOperations;
};

// Performs bounded sanity checks on the PE UNWIND_INFO header and trailing
// record size. It does not emulate unwind operations or prove function meaning.
X64UnwindInfoSummary inspectX64UnwindInfo(
    DWORD pid, const MainModuleInfo& module, const X64RuntimeFunctionRange& range) {
    X64UnwindInfoSummary result;
    if (!pid || !module.base || range.unwindInfoRva >= module.imageSize ||
        module.base > (std::numeric_limits<uintptr_t>::max)() - range.unwindInfoRva) {
        result.issue = QStringLiteral("RVA UNWIND_INFO fora dos limites");
        return result;
    }

    QByteArray header;
    const uintptr_t unwindVa = module.base + range.unwindInfoRva;
    if (!readProcessBytes(pid, unwindVa, 4, &header)) {
        result.issue = QStringLiteral("cabecalho UNWIND_INFO nao legivel");
        return result;
    }
    result.readable = true;
    const auto byteAt = [&](qsizetype i) {
        return static_cast<uint8_t>(header.at(i));
    };
    const uint8_t versionAndFlags = byteAt(0);
    result.version = versionAndFlags & 0x07;
    result.flags = versionAndFlags >> 3;
    result.prologSize = byteAt(1);
    result.codeCount = byteAt(2);
    result.frameRegister = byteAt(3) & 0x0F;
    result.frameOffset = byteAt(3) >> 4;

    const size_t functionSize = range.endVa > range.beginVa
        ? static_cast<size_t>(range.endVa - range.beginVa) : 0;
    if (result.version != 1 && result.version != 2) {
        result.issue = QStringLiteral("versao UNWIND_INFO nao suportada");
        return result;
    }
    if ((result.flags & ~0x07) != 0 ||
        ((result.flags & 0x04) && (result.flags & 0x03))) {
        result.issue = QStringLiteral("combinacao de flags UNWIND_INFO invalida");
        return result;
    }
    if (result.prologSize > functionSize) {
        result.issue = QStringLiteral("SizeOfProlog excede o tamanho da faixa .pdata");
        return result;
    }

    size_t bytes = 4 + static_cast<size_t>(result.codeCount) * 2;
    bytes = (bytes + 3) & ~static_cast<size_t>(3);
    if (result.flags & 0x04) // UNW_FLAG_CHAININFO: trailing RUNTIME_FUNCTION
        bytes += 3 * sizeof(DWORD);
    else if (result.flags & 0x03) // EHANDLER / UHANDLER: trailing handler RVA
        bytes += sizeof(DWORD);

    result.totalBytes = bytes;
    if (bytes > 4096 || range.unwindInfoRva > module.imageSize ||
        bytes > module.imageSize - range.unwindInfoRva) {
        result.issue = QStringLiteral("tamanho do UNWIND_INFO excede os limites da imagem");
        return result;
    }
    QByteArray fullInfo;
    if (!readProcessBytes(pid, unwindVa, bytes, &fullInfo)) {
        result.issue = QStringLiteral("registro UNWIND_INFO completo nao legivel");
        return result;
    }

    result.rawBytes = fullInfo;
    if (!validateX64UnwindCodeSlots(fullInfo, result.codeCount,
                                    result.prologSize, &result.issue,
                                    &result.decodedOperations))
        return result;

    result.structurallyValid = true;
    return result;
}

struct RipIndirectControlCandidate {
    uintptr_t instructionVa = 0;
    uintptr_t slotVa = 0;
    uintptr_t pointerValue = 0;
    bool isJump = false;
    bool pointerReadable = false;
};

// Finds FF 15 / FF 25 RIP-relative call/jump byte candidates in a bounded
// function range. This is not complete decoding; hits may occur inside data.
std::vector<RipIndirectControlCandidate> scanRuntimeFunctionForRipIndirectControl(
    DWORD pid, const MainModuleInfo& module,
    const X64RuntimeFunctionRange& range, size_t maxResults = 64) {
    std::vector<RipIndirectControlCandidate> results;
    if (!pid || !module.base || range.endVa <= range.beginVa)
        return results;
    const size_t functionSize = static_cast<size_t>(range.endVa - range.beginVa);
    if (functionSize > 64 * 1024)
        return results;
    QByteArray bytes;
    if (!readProcessBytes(pid, range.beginVa, functionSize, &bytes))
        return results;

    for (qsizetype i = 0; i + 6 <= bytes.size() && results.size() < maxResults; ++i) {
        const uint8_t b0 = static_cast<uint8_t>(bytes.at(i));
        const uint8_t b1 = static_cast<uint8_t>(bytes.at(i + 1));
        if (b0 != 0xFF || (b1 != 0x15 && b1 != 0x25))
            continue;
        int32_t displacement = 0;
        memcpy(&displacement, bytes.constData() + i + 2, sizeof(displacement));
        const uintptr_t instructionVa = range.beginVa + static_cast<uintptr_t>(i);
        if (instructionVa > (std::numeric_limits<uintptr_t>::max)() - 6)
            continue;
        const uintptr_t nextInstruction = instructionVa + 6;
        uintptr_t slotVa = 0;
        if (displacement >= 0) {
            const uintptr_t positive = static_cast<uintptr_t>(displacement);
            if (nextInstruction > (std::numeric_limits<uintptr_t>::max)() - positive)
                continue;
            slotVa = nextInstruction + positive;
        } else {
            const uintptr_t negative =
                static_cast<uintptr_t>(-static_cast<int64_t>(displacement));
            if (nextInstruction < negative)
                continue;
            slotVa = nextInstruction - negative;
        }
        uintptr_t pointerValue = 0;
        QByteArray pointerBytes;
        const bool pointerReadable =
            readProcessBytes(pid, slotVa, sizeof(pointerValue), &pointerBytes);
        if (pointerReadable)
            memcpy(&pointerValue, pointerBytes.constData(), sizeof(pointerValue));
        results.push_back({instructionVa, slotVa, pointerValue,
                           b1 == 0x25, pointerReadable});
    }
    return results;
}


const X64RuntimeFunctionRange* findX64RuntimeFunctionRange(
    const std::vector<X64RuntimeFunctionRange>& ranges, uintptr_t address) {
    const X64RuntimeFunctionRange* match = nullptr;
    for (const auto& range : ranges) {
        if (address < range.beginVa || address >= range.endVa)
            continue;
        if (match)
            return nullptr; // overlapping entries are treated as ambiguous
        match = &range;
    }
    return match;
}

struct RelativeCallCandidate {
    uintptr_t instructionVa = 0;
    uintptr_t targetVa = 0;
};

// This searches a PE/.pdata-bounded function for E8 rel32 byte sequences.
// It is intentionally labelled a candidate scan, not full instruction decoding.
std::vector<RelativeCallCandidate> scanRuntimeFunctionForDirectCalls(
    DWORD pid, const X64RuntimeFunctionRange& range, uintptr_t wantedTarget,
    size_t maxResults = 64, bool* truncated = nullptr) {
    std::vector<RelativeCallCandidate> results;
    if (truncated)
        *truncated = false;
    if (!pid || !range.beginVa || range.endVa <= range.beginVa)
        return results;

    constexpr size_t kMaximumFunctionRead = 64 * 1024;
    const size_t functionSize = static_cast<size_t>(range.endVa - range.beginVa);
    const size_t readSize = (std::min)(functionSize, kMaximumFunctionRead);
    if (truncated)
        *truncated = functionSize > readSize;

    QByteArray bytes;
    if (!readProcessBytes(pid, range.beginVa, readSize, &bytes))
        return results;

    for (qsizetype i = 0; i + 5 <= bytes.size() && results.size() < maxResults; ++i) {
        if (static_cast<unsigned char>(bytes.at(i)) != 0xE8)
            continue;
        int32_t displacement = 0;
        memcpy(&displacement, bytes.constData() + i + 1, sizeof(displacement));
        const uintptr_t instructionVa = range.beginVa + static_cast<uintptr_t>(i);
        if (instructionVa > (std::numeric_limits<uintptr_t>::max)() - 5)
            continue;
        const uintptr_t nextInstruction = instructionVa + 5;
        uintptr_t target = 0;
        if (displacement >= 0) {
            const uintptr_t positive = static_cast<uintptr_t>(displacement);
            if (nextInstruction > (std::numeric_limits<uintptr_t>::max)() - positive)
                continue;
            target = nextInstruction + positive;
        } else {
            const uintptr_t negative =
                static_cast<uintptr_t>(-static_cast<int64_t>(displacement));
            if (nextInstruction < negative)
                continue;
            target = nextInstruction - negative;
        }
        if (!wantedTarget || target == wantedTarget)
            results.push_back({instructionVa, target});
    }
    return results;
}

// Walk instructions sequentially and report only E8 instructions reached at a
// decoded boundary. If an unsupported opcode appears, decoding stops safely.
std::vector<RelativeCallCandidate> decodeRuntimeFunctionDirectCalls(
    DWORD pid, const X64RuntimeFunctionRange& range, size_t maxResults = 64,
    size_t* decodedInstructionCount = nullptr, size_t* decodedByteCount = nullptr) {
    std::vector<RelativeCallCandidate> results;
    if (decodedInstructionCount) *decodedInstructionCount = 0;
    if (decodedByteCount) *decodedByteCount = 0;
    if (!pid || !range.beginVa || range.endVa <= range.beginVa)
        return results;
    const size_t functionSize = static_cast<size_t>(range.endVa - range.beginVa);
    if (functionSize > 64 * 1024)
        return results;
    QByteArray bytes;
    if (!readProcessBytes(pid, range.beginVa, functionSize, &bytes))
        return results;
    const auto decoded = decodeX64InstructionStream(bytes, range.beginVa);
    size_t consumed = 0;
    for (const auto& instruction : decoded) {
        consumed = instruction.offset + instruction.length;
        if (!instruction.isDirectCall)
            continue;
        if (results.size() >= maxResults)
            break;
        results.push_back({range.beginVa + instruction.offset, instruction.targetVa});
    }
    if (decodedInstructionCount) *decodedInstructionCount = decoded.size();
    if (decodedByteCount) *decodedByteCount = consumed;
    return results;
}


bool resolveRipRelativeOperand(DWORD pid, uintptr_t instructionVa,
                               const QByteArray& opcode, int instructionLength,
                               uintptr_t* target) {
    if (!target || opcode.isEmpty() || instructionLength < opcode.size() + 4)
        return false;
    QByteArray instruction;
    if (!readProcessBytes(pid, instructionVa, static_cast<size_t>(instructionLength),
                          &instruction) ||
        !instruction.startsWith(opcode))
        return false;

    int32_t displacement = 0;
    memcpy(&displacement, instruction.constData() + opcode.size(), sizeof(displacement));
    if (instructionVa > (std::numeric_limits<uintptr_t>::max)() -
                        static_cast<uintptr_t>(instructionLength))
        return false;
    const uintptr_t nextInstruction = instructionVa + static_cast<uintptr_t>(instructionLength);
    if (displacement >= 0) {
        const uintptr_t positive = static_cast<uintptr_t>(displacement);
        if (nextInstruction > (std::numeric_limits<uintptr_t>::max)() - positive)
            return false;
        *target = nextInstruction + positive;
    } else {
        const uintptr_t negative = static_cast<uintptr_t>(-static_cast<int64_t>(displacement));
        if (nextInstruction < negative)
            return false;
        *target = nextInstruction - negative;
    }
    return *target != 0;
}

QString remoteMemoryPreview(DWORD pid, uintptr_t address, size_t maxBytes = 40) {
    if (!pid || !address || maxBytes == 0)
        return QStringLiteral("(endereco invalido)");
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process)
        return QStringLiteral("(OpenProcess falhou: %1)").arg(GetLastError());

    MEMORY_BASIC_INFORMATION info{};
    const SIZE_T queried = VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address),
                                          &info, sizeof(info));
    if (queried != sizeof(info) || info.State != MEM_COMMIT ||
        (info.Protect & PAGE_GUARD) || (info.Protect & 0xFF) == PAGE_NOACCESS) {
        CloseHandle(process);
        return QStringLiteral("(regiao nao comprometida/legivel)");
    }
    const DWORD protection = info.Protect & 0xFF;
    const bool readable = protection == PAGE_READONLY || protection == PAGE_READWRITE ||
        protection == PAGE_WRITECOPY || protection == PAGE_EXECUTE_READ ||
        protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
    const uintptr_t regionStart = reinterpret_cast<uintptr_t>(info.BaseAddress);
    if (!readable || regionStart > (std::numeric_limits<uintptr_t>::max)() - info.RegionSize) {
        CloseHandle(process);
        return QStringLiteral("(protecao nao legivel: %1)").arg(memoryProtectionName(info.Protect));
    }
    const uintptr_t regionEnd = regionStart + info.RegionSize;
    if (address < regionStart || address >= regionEnd) {
        CloseHandle(process);
        return QStringLiteral("(endereco fora da regiao consultada)");
    }

    const size_t available = static_cast<size_t>(regionEnd - address);
    const size_t request = (std::min)(maxBytes, available);
    QByteArray bytes(static_cast<qsizetype>(request), '\0');
    SIZE_T received = 0;
    const BOOL ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address),
                                      bytes.data(), request, &received);
    CloseHandle(process);
    if (!ok || received == 0)
        return QStringLiteral("(leitura indisponivel: %1 bytes)").arg(received);
    bytes.resize(static_cast<qsizetype>(received));

    QStringList hex;
    QString ascii;
    hex.reserve(bytes.size());
    ascii.reserve(bytes.size());
    for (const char raw : bytes) {
        const unsigned char ch = static_cast<unsigned char>(raw);
        hex << QStringLiteral("%1").arg(ch, 2, 16, QLatin1Char('0')).toUpper();
        ascii += (ch >= 0x20 && ch <= 0x7E) ? QLatin1Char(ch) : QLatin1Char('.');
    }
    return QStringLiteral("protecao=%1 | %2 bytes | hex=%3 | ascii=\"%4\"")
        .arg(memoryProtectionName(info.Protect))
        .arg(received)
        .arg(hex.join(QLatin1Char(' ')))
        .arg(ascii);
}



bool isAsciiIdentifierByte(unsigned char value) {
    return (value >= 'A' && value <= 'Z') ||
           (value >= 'a' && value <= 'z') ||
           (value >= '0' && value <= '9') || value == '_';
}

bool hasAsciiIdentifierBoundaries(const QByteArray& bytes, qsizetype offset,
                                  qsizetype length) {
    if (offset < 0 || length <= 0 || offset + length > bytes.size())
        return false;
    if (offset > 0 &&
        isAsciiIdentifierByte(static_cast<unsigned char>(bytes.at(offset - 1))))
        return false;
    const qsizetype after = offset + length;
    if (after < bytes.size() &&
        isAsciiIdentifierByte(static_cast<unsigned char>(bytes.at(after))))
        return false;
    return true;
}

QMap<QString, QList<uintptr_t>> scanModuleForAsciiStrings(
    DWORD pid, const MainModuleInfo& module, const QStringList& strings,
    int maxHitsPerString = 8) {
    QMap<QString, QList<uintptr_t>> results;
    if (!pid || !module.base || !module.imageSize || strings.isEmpty() ||
        module.base > (std::numeric_limits<uintptr_t>::max)() - module.imageSize)
        return results;

    struct SearchNeedle {
        QString label;
        QByteArray bytes;
    };
    QList<SearchNeedle> needles;
    size_t overlap = 0;
    for (const QString& value : strings) {
        const QByteArray bytes = value.toLatin1();
        if (bytes.isEmpty())
            continue;
        needles.append({value, bytes});
        overlap = (std::max)(overlap, static_cast<size_t>(bytes.size() - 1));
        results.insert(value, {});
    }
    if (needles.isEmpty())
        return results;

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process)
        return results;

    constexpr size_t kChunkBytes = 256 * 1024;
    const uintptr_t moduleEnd = module.base + module.imageSize;
    uintptr_t cursor = module.base;
    while (cursor < moduleEnd) {
        MEMORY_BASIC_INFORMATION info{};
        const SIZE_T queried = VirtualQueryEx(process, reinterpret_cast<LPCVOID>(cursor),
                                              &info, sizeof(info));
        if (queried != sizeof(info) || info.RegionSize == 0)
            break;

        const uintptr_t regionStart = reinterpret_cast<uintptr_t>(info.BaseAddress);
        if (regionStart > (std::numeric_limits<uintptr_t>::max)() - info.RegionSize)
            break;
        const uintptr_t regionEnd = regionStart + info.RegionSize;
        const uintptr_t scanStart = (std::max)(cursor, regionStart);
        const uintptr_t scanEnd = (std::min)(moduleEnd, regionEnd);
        if (scanEnd <= cursor)
            break;

        const DWORD protection = info.Protect & 0xFF;
        const bool readable = info.State == MEM_COMMIT &&
            !(info.Protect & PAGE_GUARD) &&
            (protection == PAGE_READONLY || protection == PAGE_READWRITE ||
             protection == PAGE_WRITECOPY || protection == PAGE_EXECUTE_READ ||
             protection == PAGE_EXECUTE_READWRITE ||
             protection == PAGE_EXECUTE_WRITECOPY);

        if (readable && scanEnd > scanStart) {
            const size_t regionLength = static_cast<size_t>(scanEnd - scanStart);
            size_t offset = 0;
            while (offset < regionLength) {
                const size_t primary = (std::min)(kChunkBytes, regionLength - offset);
                const size_t request = (std::min)(regionLength - offset, primary + overlap);
                std::vector<char> buffer(request);
                SIZE_T received = 0;
                const uintptr_t readAddress = scanStart + offset;
                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(readAddress),
                                      buffer.data(), request, &received) && received > 0) {
                    const QByteArray window(buffer.data(), static_cast<qsizetype>(received));
                    for (const SearchNeedle& needle : needles) {
                        QList<uintptr_t>& hits = results[needle.label];
                        if (hits.size() >= maxHitsPerString)
                            continue;
                        qsizetype position = 0;
                        while (hits.size() < maxHitsPerString) {
                            const qsizetype foundAt = window.indexOf(needle.bytes, position);
                            if (foundAt < 0)
                                break;
                            // Only own matches whose first byte lies in this chunk's primary range.
                            if (static_cast<size_t>(foundAt) < primary) {
                                const uintptr_t hitVa = readAddress + static_cast<uintptr_t>(foundAt);
                                // The search list contains identifiers, not arbitrary
                                // substrings. Reject party_host inside party_hostmigration,
                                // onlinegame inside onlinegameandhost, and similar prefixes.
                                bool leftBoundary = hitVa == module.base;
                                if (hitVa > module.base) {
                                    unsigned char previousByte = 0;
                                    SIZE_T previousRead = 0;
                                    leftBoundary = ReadProcessMemory(
                                        process, reinterpret_cast<LPCVOID>(hitVa - 1),
                                        &previousByte, 1, &previousRead) &&
                                        previousRead == 1 &&
                                        !isAsciiIdentifierByte(previousByte);
                                }
                                const qsizetype afterOffset = foundAt + needle.bytes.size();
                                unsigned char nextByte = 0;
                                bool haveNextByte = false;
                                if (afterOffset < window.size()) {
                                    nextByte = static_cast<unsigned char>(window.at(afterOffset));
                                    haveNextByte = true;
                                } else {
                                    SIZE_T nextRead = 0;
                                    haveNextByte = ReadProcessMemory(
                                        process,
                                        reinterpret_cast<LPCVOID>(hitVa + needle.bytes.size()),
                                        &nextByte, 1, &nextRead) && nextRead == 1;
                                }
                                const bool rightBoundary = haveNextByte &&
                                    !isAsciiIdentifierByte(nextByte);
                                if (leftBoundary && rightBoundary && !hits.contains(hitVa))
                                    hits.append(hitVa);
                            }
                            position = foundAt + 1;
                        }
                    }
                }
                offset += primary;
            }
        }

        cursor = scanEnd;
    }

    CloseHandle(process);
    return results;
}

QString remoteAsciiCString(DWORD pid, uintptr_t address, size_t maxBytes = 96) {
    QByteArray bytes;
    if (!readProcessBytes(pid, address, maxBytes, &bytes))
        return {};
    const qsizetype terminator = bytes.indexOf('\0');
    if (terminator >= 0)
        bytes.truncate(terminator);
    if (bytes.size() < 3)
        return {};
    for (const char raw : bytes) {
        const unsigned char ch = static_cast<unsigned char>(raw);
        if (ch < 0x20 || ch > 0x7E)
            return {};
    }
    return QString::fromLatin1(bytes);
}


struct RipStringReference {
    QString label;
    uintptr_t instructionVa = 0;
    uintptr_t targetVa = 0;
    uintptr_t pointerSlotVa = 0;
    bool viaPointerTable = false;
    QByteArray instructionBytes;
};

// Finds direct RIP-relative references to known strings and one-level indirect
// references through native pointer slots in readable, non-executable module
// pages (.rdata/.data). This is read-only triage, not proof of runtime use.
std::vector<RipStringReference> scanModuleForRipStringReferences(
    DWORD pid, const MainModuleInfo& module,
    const QMap<QString, QList<uintptr_t>>& stringHits,
    size_t maxResults = 4096) {
    std::vector<RipStringReference> results;
    if (!pid || !module.base || !module.imageSize || stringHits.isEmpty() ||
        module.base > (std::numeric_limits<uintptr_t>::max)() - module.imageSize ||
        maxResults == 0)
        return results;

    QMap<uintptr_t, QString> labelsByStringAddress;
    for (auto it = stringHits.constBegin(); it != stringHits.constEnd(); ++it) {
        for (const uintptr_t address : it.value())
            labelsByStringAddress.insert(address, it.key());
    }
    if (labelsByStringAddress.isEmpty())
        return results;

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process)
        return results;

    constexpr size_t kChunkBytes = 1024 * 1024;
    constexpr size_t kPointerOverlapBytes = sizeof(uintptr_t) - 1;
    constexpr size_t kCodeOverlapBytes = 15;
    const size_t maxPointerSlots = (std::min)(
        static_cast<size_t>(16384),
        (std::min)(maxResults, static_cast<size_t>(4096)) * 4);
    const uintptr_t moduleEnd = module.base + module.imageSize;

    // Pass 1: find aligned native-width pointer slots in readable data pages
    // whose current value exactly equals an address of a known ASCII string.
    // Executable pages are excluded; no target bytes are changed.
    QMap<uintptr_t, QString> labelsByPointerSlot;
    QMap<uintptr_t, uintptr_t> stringAddressByPointerSlot;
    uintptr_t dataCursor = module.base;
    while (dataCursor < moduleEnd &&
           stringAddressByPointerSlot.size() < static_cast<qsizetype>(maxPointerSlots)) {
        MEMORY_BASIC_INFORMATION info{};
        const SIZE_T queried = VirtualQueryEx(
            process, reinterpret_cast<LPCVOID>(dataCursor), &info, sizeof(info));
        if (queried != sizeof(info) || info.RegionSize == 0)
            break;

        const uintptr_t regionStart = reinterpret_cast<uintptr_t>(info.BaseAddress);
        if (regionStart > (std::numeric_limits<uintptr_t>::max)() - info.RegionSize)
            break;
        const uintptr_t regionEnd = regionStart + info.RegionSize;
        const uintptr_t scanStart = (std::max)(dataCursor, regionStart);
        const uintptr_t scanEnd = (std::min)(moduleEnd, regionEnd);
        if (scanEnd <= dataCursor)
            break;

        const DWORD protection = info.Protect & 0xFF;
        const bool readableDataPage = info.State == MEM_COMMIT &&
            !(info.Protect & PAGE_GUARD) &&
            (protection == PAGE_READONLY ||
             protection == PAGE_READWRITE ||
             protection == PAGE_WRITECOPY);

        if (readableDataPage && scanEnd > scanStart) {
            const size_t regionLength = static_cast<size_t>(scanEnd - scanStart);
            size_t offset = 0;
            while (offset < regionLength &&
                   stringAddressByPointerSlot.size() < static_cast<qsizetype>(maxPointerSlots)) {
                const size_t primary = (std::min)(kChunkBytes, regionLength - offset);
                const size_t request = (std::min)(
                    regionLength - offset, primary + kPointerOverlapBytes);
                std::vector<uint8_t> buffer(request);
                SIZE_T received = 0;
                const uintptr_t readAddress = scanStart + offset;

                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(readAddress),
                                      buffer.data(), request, &received) &&
                    received >= sizeof(uintptr_t)) {
                    const size_t firstAligned =
                        (sizeof(uintptr_t) - (readAddress % sizeof(uintptr_t))) %
                        sizeof(uintptr_t);
                    for (size_t i = firstAligned;
                         i < primary && i + sizeof(uintptr_t) <= received;
                         i += sizeof(uintptr_t)) {
                        uintptr_t pointerValue = 0;
                        memcpy(&pointerValue, buffer.data() + i, sizeof(pointerValue));
                        const auto stringLabel =
                            labelsByStringAddress.constFind(pointerValue);
                        if (stringLabel == labelsByStringAddress.constEnd())
                            continue;

                        const uintptr_t slotAddress = readAddress + i;
                        if (stringAddressByPointerSlot.contains(slotAddress))
                            continue;
                        stringAddressByPointerSlot.insert(slotAddress, pointerValue);
                        labelsByPointerSlot.insert(slotAddress, stringLabel.value());
                        if (stringAddressByPointerSlot.size() >=
                            static_cast<qsizetype>(maxPointerSlots))
                            break;
                    }
                }
                offset += primary;
            }
        }
        dataCursor = scanEnd;
    }

    // Merge direct string addresses and pointer-slot addresses for one Capstone
    // pass over executable pages, avoiding a second full decode of the module.
    QMap<uintptr_t, QString> labelsByAnyTarget = labelsByStringAddress;
    for (auto it = labelsByPointerSlot.constBegin();
         it != labelsByPointerSlot.constEnd(); ++it) {
        labelsByAnyTarget.insert(it.key(), it.value());
    }

    // Pass 2: decode committed executable pages. The 15-byte overlap keeps
    // instructions crossing chunk boundaries readable; each hit belongs to
    // the chunk containing its first byte.
    uintptr_t codeCursor = module.base;
    while (codeCursor < moduleEnd && results.size() < maxResults) {
        MEMORY_BASIC_INFORMATION info{};
        const SIZE_T queried = VirtualQueryEx(
            process, reinterpret_cast<LPCVOID>(codeCursor), &info, sizeof(info));
        if (queried != sizeof(info) || info.RegionSize == 0)
            break;

        const uintptr_t regionStart = reinterpret_cast<uintptr_t>(info.BaseAddress);
        if (regionStart > (std::numeric_limits<uintptr_t>::max)() - info.RegionSize)
            break;
        const uintptr_t regionEnd = regionStart + info.RegionSize;
        const uintptr_t scanStart = (std::max)(codeCursor, regionStart);
        const uintptr_t scanEnd = (std::min)(moduleEnd, regionEnd);
        if (scanEnd <= codeCursor)
            break;

        const DWORD protection = info.Protect & 0xFF;
        const bool executableReadable = info.State == MEM_COMMIT &&
            !(info.Protect & PAGE_GUARD) &&
            (protection == PAGE_EXECUTE_READ ||
             protection == PAGE_EXECUTE_READWRITE ||
             protection == PAGE_EXECUTE_WRITECOPY);

        if (executableReadable && scanEnd > scanStart) {
            const size_t regionLength = static_cast<size_t>(scanEnd - scanStart);
            size_t offset = 0;
            while (offset < regionLength && results.size() < maxResults) {
                const size_t primary = (std::min)(kChunkBytes, regionLength - offset);
                const size_t request = (std::min)(
                    regionLength - offset, primary + kCodeOverlapBytes);
                std::vector<uint8_t> buffer(request);
                SIZE_T received = 0;
                const uintptr_t readAddress = scanStart + offset;

                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(readAddress),
                                      buffer.data(), request, &received) && received >= 6) {
                    const QByteArray window(
                        reinterpret_cast<const char*>(buffer.data()),
                        static_cast<qsizetype>(received));
                    const auto decodedReferences = findX64RipRelativeReferences(
                        window, readAddress, labelsByAnyTarget,
                        maxResults - results.size());

                    for (const X64RipReference& reference : decodedReferences) {
                        if (reference.instructionAddress < readAddress ||
                            reference.instructionAddress - readAddress >= primary)
                            continue;

                        const auto pointerTarget =
                            stringAddressByPointerSlot.constFind(reference.targetAddress);
                        const bool viaPointerTable =
                            pointerTarget != stringAddressByPointerSlot.constEnd();
                        const auto label = viaPointerTable
                            ? labelsByPointerSlot.constFind(reference.targetAddress)
                            : labelsByStringAddress.constFind(reference.targetAddress);
                        if (label == (viaPointerTable
                                ? labelsByPointerSlot.constEnd()
                                : labelsByStringAddress.constEnd()))
                            continue;

                        const uintptr_t stringAddress = viaPointerTable
                            ? pointerTarget.value() : reference.targetAddress;
                        const uintptr_t pointerSlot = viaPointerTable
                            ? reference.targetAddress : 0;
                        const bool duplicate = std::any_of(
                            results.cbegin(), results.cend(),
                            [&](const RipStringReference& existing) {
                                return existing.instructionVa == reference.instructionAddress &&
                                       existing.targetVa == stringAddress &&
                                       existing.pointerSlotVa == pointerSlot;
                            });
                        if (duplicate)
                            continue;

                        results.push_back({
                            label.value(),
                            reference.instructionAddress,
                            stringAddress,
                            pointerSlot,
                            viaPointerTable,
                            reference.bytes
                        });
                        if (results.size() >= maxResults)
                            break;
                    }
                }
                offset += primary;
            }
        }
        codeCursor = scanEnd;
    }

    CloseHandle(process);
    return results;
}

std::vector<X64RipReference> scanModuleForRipRelativeTargets(
    DWORD pid, const MainModuleInfo& module,
    const QMap<uintptr_t, QString>& targetLabels, size_t maxResults = 4096) {
    std::vector<X64RipReference> results;
    if (!pid || !module.base || !module.imageSize || targetLabels.isEmpty() || maxResults == 0 ||
        module.base > (std::numeric_limits<uintptr_t>::max)() - module.imageSize)
        return results;
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process) return results;
    constexpr size_t chunkBytes = 1024 * 1024;
    constexpr size_t overlapBytes = 15;
    const uintptr_t moduleEnd = module.base + module.imageSize;
    uintptr_t cursor = module.base;
    while (cursor < moduleEnd && results.size() < maxResults) {
        MEMORY_BASIC_INFORMATION info{};
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(cursor), &info, sizeof(info)) != sizeof(info) ||
            info.RegionSize == 0) break;
        const uintptr_t regionStart = reinterpret_cast<uintptr_t>(info.BaseAddress);
        if (regionStart > (std::numeric_limits<uintptr_t>::max)() - info.RegionSize) break;
        const uintptr_t regionEnd = regionStart + info.RegionSize;
        const uintptr_t start = (std::max)(cursor, regionStart);
        const uintptr_t end = (std::min)(moduleEnd, regionEnd);
        if (end <= cursor) break;
        const DWORD protection = info.Protect & 0xFF;
        const bool executableReadable = info.State == MEM_COMMIT && !(info.Protect & PAGE_GUARD) &&
            (protection == PAGE_EXECUTE_READ || protection == PAGE_EXECUTE_READWRITE ||
             protection == PAGE_EXECUTE_WRITECOPY);
        if (executableReadable && end > start) {
            const size_t regionLength = static_cast<size_t>(end - start);
            size_t offset = 0;
            while (offset < regionLength && results.size() < maxResults) {
                const size_t primary = (std::min)(chunkBytes, regionLength - offset);
                const size_t request = (std::min)(regionLength - offset, primary + overlapBytes);
                std::vector<uint8_t> buffer(request);
                SIZE_T received = 0;
                const uintptr_t readAddress = start + offset;
                if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(readAddress), buffer.data(), request, &received) &&
                    received >= 6) {
                    const QByteArray window(reinterpret_cast<const char*>(buffer.data()),
                                             static_cast<qsizetype>(received));
                    const auto decoded = findX64RipRelativeReferences(window, readAddress, targetLabels,
                                                                        maxResults - results.size());
                    for (const X64RipReference& reference : decoded) {
                        if (reference.instructionAddress < readAddress ||
                            reference.instructionAddress - readAddress >= primary) continue;
                        const bool duplicate = std::any_of(results.cbegin(), results.cend(),
                            [&](const X64RipReference& old) {
                                return old.instructionAddress == reference.instructionAddress &&
                                       old.targetAddress == reference.targetAddress;
                            });
                        if (!duplicate) results.push_back(reference);
                        if (results.size() >= maxResults) break;
                    }
                }
                offset += primary;
            }
        }
        cursor = end;
    }
    CloseHandle(process);
    return results;
}

QString defaultAobFor(GameKind g) {
    Q_UNUSED(g);
    // Ancora AOB experimental de uma rotina de inicializacao/DVAR; nao identifica por si so Force Host.
    return QStringLiteral("45 33 C0 48 8D 0D ?? ?? ?? ?? 33 D2 E8 ?? ?? ?? ?? 4C 8D 0D");
}


QString lobbyParameterCategory(const QString& name) {
    if (name == QStringLiteral("party_host"))
        return QStringLiteral("Estado/indicador de host (semantica da build a confirmar)");
    if (name == QStringLiteral("party_hostmigration") ||
        name.startsWith(QStringLiteral("partymigrate_")))
        return QStringLiteral("Migracao do host");
    if (name.startsWith(QStringLiteral("badhost_")))
        return QStringLiteral("Qualidade do host / criterio de encerramento");
    if (name.startsWith(QStringLiteral("bandwidthtest_")))
        return QStringLiteral("Teste de largura de banda / capacidade de rede");
    if (name == QStringLiteral("requireOpenNat") ||
        name == QStringLiteral("Live_CanHostServer") ||
        name == QStringLiteral("CanHostServer") ||
        name == QStringLiteral("xblive_hostingprivateparty"))
        return QStringLiteral("Elegibilidade/seleção de host");
    if (name.startsWith(QStringLiteral("party_search")) ||
        name == QStringLiteral("party_connectToOthers") ||
        name == QStringLiteral("party_currentSearchTier") ||
        name == QStringLiteral("party_defaultSearchTier") ||
        name == QStringLiteral("party_maxSearchTier") ||
        name == QStringLiteral("party_minplayers"))
        return QStringLiteral("Busca e matchmaking");
    if (name == QStringLiteral("party_enable") ||
        name == QStringLiteral("sv_lanonly") ||
        name == QStringLiteral("net_port") ||
        name.startsWith(QStringLiteral("sv_")))
        return QStringLiteral("Parametro de servidor/engine (nao prova modo dedicado)");
    if (name.startsWith(QStringLiteral("party_")))
        return QStringLiteral("Configuracao de party/lobby");
    return {};
}

QStringList buildIw4xDediResearchGuide() {
    return {
        QStringLiteral("MW2 / IW4x / DEDI - NOTAS DE COMPATIBILIDADE"),
        QStringLiteral("Escopo: referencias documentais e diagnostico somente leitura; nao aplica configuracoes."),
        QStringLiteral(""),
        QStringLiteral("1. IW4x x64 - party_host"),
        QStringLiteral("No codigo atual do IW4x, party_host e registrado como DVAR_ROM (somente leitura para o usuario). O proprio codigo o atualiza internamente ao iniciar/parar uma party e durante a migracao. A presenca da string nao autoriza usar 'set party_host' como Force Host."),
        QStringLiteral(""),
        QStringLiteral("2. IW4x x64 - party_hostmigration"),
        QStringLiteral("A fonte do IW4x informa que, em x64, a condicao foi compilada como sempre verdadeira e nao resta um DVAR equivalente para desligar a migracao. O projeto contorna comportamentos de migracao por alteracoes internas especificas dessa build. O antigo conselho x86 'party_hostmigration 0' nao deve ser transplantado para IW4x x64."),
        QStringLiteral(""),
        QStringLiteral("3. IW4x x64 - correspondencia com o Steam x64"),
        QStringLiteral("O IW4x atual foi portado para x64 (commit 9c71fabef3, 24/11/2026) e usa ImageBase preferida 0x140000000. O relatorio deste iw4mp.exe tambem encontra PartyHost_Frame em +0x10FE70 e confirma em +0x10EC64 o Jcc 0F 84 CD 00 00 00; a fonte IW4x altera exatamente o byte +0x10EC66 de CD para EB. Isso e correspondencia de codigo e pre-imagem no alvo, nao apenas semelhanca nominal. O perfil ainda exige SHA-256 exato e validacao de cada ponto antes da escrita."),
        QStringLiteral(""),
        QStringLiteral("4. Servidor dedicado IW4x versus lobby MW2 DEDI"),
        QStringLiteral("O IW4x documenta servidor dedicado iniciado pelo proprio iw4x.exe com -dedicated. Parametros como party_enable, sv_lanonly, net_port e sv_maxclients pertencem ao contexto de configuracao de servidor IW4x; sua presenca/ausencia no iw4mp.exe original nao prova equivalencia."),
        QStringLiteral("No MW2 Steam original, a discussao publica sobre DediGamer descreve uma hipotese de peer persistente/super-peer eleito pelo matchmaking. Isso e relato comunitario, nao especificacao oficial nem prova dos parametros internos do produto. O programa nao presume que exista um executavel dedicado separado ou uma lista de DVARs confirmada para DediGamer."),
        QStringLiteral(""),
        QStringLiteral("5. Como interpretar a varredura"),
        QStringLiteral("Encontrar uma string comprova somente que os bytes do nome existem no modulo. Nao comprova que seja um DVAR ativo, que aceite comando, que seja gravavel ou que altere a eleicao do host. Ausencia tambem nao prova inexistencia: nomes podem ser removidos, hashados ou montados dinamicamente."),
        QStringLiteral(""),
        QStringLiteral("6. Protecoes mantidas"),
        QStringLiteral("O Force Host Steam x64 e um recurso separado deste guia: exige SHA-256 exato do iw4mp.exe, assinaturas unicas em funcoes executaveis e validacao .pdata antes de carregar o bridge. Este guia IW4x nao escreve na memoria, permanece somente leitura e nao aplica configuracoes. Builds diferentes sao recusadas."),
        QStringLiteral(""),
        QStringLiteral("Fontes de referencia:"),
        QStringLiteral("IW4x x64 support commit: https://github.com/iw4x/iw4x-client/commit/9c71fabef3bba056863d8b9ac38f10224908ea1b"),
        QStringLiteral("IW4x Party.cpp: https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Party.cpp"),
        QStringLiteral("IW4x Network.cpp: https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Network.cpp"),
        QStringLiteral("IW4x Dvar.cpp: https://github.com/iw4x/iw4x-client/blob/main/src/Components/Modules/Dvar.cpp"),
        QStringLiteral("IW4x Structs.hpp (flag DVAR_ROM): https://github.com/iw4x/iw4x-client/blob/main/src/Game/Structs.hpp"),
        QStringLiteral("IW4x README/dedicated: https://github.com/iw4x/iw4x-client"),
        QStringLiteral("Discussao comunitaria DediGamer (13/08/2025): https://steamcommunity.com/app/10190/discussions/0/595157217621064942/")
    };
}

bool runResearchGuardSelfTests(QString* failure) {
    const auto fail = [failure](const QString& message) {
        if (failure) *failure = QStringLiteral("Research guard self-test: ") + message;
        return false;
    };

    if (iw4x_reference::kMaxPartyMembers != 18 ||
        iw4x_reference::kPartyStatePartCount != 2 ||
        iw4x_reference::kPartyStatePartBufferBytes != 1400) {
        return fail(QStringLiteral("IW4x x64 party capacity/PartyState reference regression"));
    }
    iw4x_reference::PartyHostControlSnapshot hostSnapshot;
    iw4x_reference::MigrationRuntimeSnapshot migrationSnapshot;
    if (hostSnapshot.currentHost.hostNum != -1 ||
        hostSnapshot.potentialHost.hostNum != -1 ||
        migrationSnapshot.bestHostNominee != -1) {
        return fail(QStringLiteral("IW4x host roles must start as unknown and remain distinct"));
    }
    if (iw4x_reference::capPartyJoinRequestPlayerLimit(24) != 18 ||
        iw4x_reference::capPartyJoinRequestPlayerLimit(18) != 18 ||
        iw4x_reference::capPartyJoinRequestPlayerLimit(4) != 4 ||
        iw4x_reference::capPartyJoinRequestPlayerLimit(-2) != -2) {
        return fail(QStringLiteral("IW4x PartyHost_HandleJoinPartyRequest player-limit cap regression"));
    }
    using KickOutcome = iw4x_reference::HostKickOutcome;
    if (iw4x_reference::hostKickOutcome(false, false, true) !=
            KickOutcome::RemoteClientDropped ||
        iw4x_reference::hostKickOutcome(true, true, true) !=
            KickOutcome::HostKickDenied ||
        iw4x_reference::hostKickOutcome(true, false, false) !=
            KickOutcome::HostKickDenied ||
        iw4x_reference::hostKickOutcome(true, false, true) !=
            KickOutcome::StartHostMigration) {
        return fail(QStringLiteral("IW4x host kick/migration branch regression"));
    }
    if (!iw4x_reference::inactiveSlotNeedsCleanup(true, 0, 30000) ||
        iw4x_reference::inactiveSlotNeedsCleanup(false, 29999, 30000) ||
        !iw4x_reference::inactiveSlotNeedsCleanup(false, 30000, 30000)) {
        return fail(QStringLiteral("IW4x inactive party member cleanup/rejoin-timeout regression"));
    }

    using iw4x_reference::MatchType;
    MatchType parsedMatchType = MatchType::NoMatch;
    if (!iw4x_reference::parseMatchType("1", &parsedMatchType) ||
        parsedMatchType != MatchType::PublicParty ||
        iw4x_reference::matchTypeInfo(parsedMatchType).joinFlow !=
            iw4x_reference::JoinFlow::SteamJoinLobby ||
        !iw4x_reference::parseMatchType("2", &parsedMatchType) ||
        parsedMatchType != MatchType::DedicatedMatch ||
        iw4x_reference::matchTypeInfo(parsedMatchType).joinFlow !=
            iw4x_reference::JoinFlow::ConnectFromParty ||
        !iw4x_reference::parseMatchType("3", &parsedMatchType) ||
        !iw4x_reference::isPartyJoinFlow(parsedMatchType) ||
        iw4x_reference::parseMatchType("4", &parsedMatchType) ||
        iw4x_reference::parseMatchType("1x", &parsedMatchType) ||
        iw4x_reference::parseMatchType("", &parsedMatchType)) {
        return fail(QStringLiteral("IW4x matchtype mapping/parser regression"));
    }
    if (!iw4x_reference::partyHostMarkerValue(
            iw4x_reference::PartyHostMarkerTransition::PartyHostStartParty) ||
        !iw4x_reference::partyHostMarkerValue(
            iw4x_reference::PartyHostMarkerTransition::HostMigration) ||
        iw4x_reference::partyHostMarkerValue(
            iw4x_reference::PartyHostMarkerTransition::PartyStopParty)) {
        return fail(QStringLiteral("IW4x party_host marker transition regression"));
    }

    // OOB packets use the four-byte connectionless marker, command line and body.
    const QByteArray oobSample = QByteArray::fromHex("ffffffff") +
        QByteArray("STATUSRESPONSE\n\\challenge\\probe-123\\hostname\\Test Host\n"
                   "15 42 \"Player One\"\n");
    QString oobCommand;
    QByteArray oobBody;
    if (!parseIw4xOobDatagram(oobSample, &oobCommand, &oobBody) ||
        oobCommand != QStringLiteral("statusresponse") ||
        !oobBody.startsWith(QByteArray("\\challenge\\probe-123"))) {
        return fail(QStringLiteral("OOB parser must normalize commands and preserve the response body"));
    }
    const auto oobFields = parseIw4xInfoString(oobBody);
    const auto oobPlayers = parseIw4xStatusPlayers(oobBody);
    if (oobFields.value(QStringLiteral("challenge")) != QStringLiteral("probe-123") ||
        oobFields.value(QStringLiteral("hostname")) != QStringLiteral("Test Host") ||
        oobPlayers.size() != 1 || oobPlayers.first().score != 15 ||
        oobPlayers.first().ping != 42 ||
        oobPlayers.first().name != QStringLiteral("Player One")) {
        return fail(QStringLiteral("statusResponse parser must separate InfoString metadata from score/ping/nickname rows"));
    }

    const char playlistSampleBytes[] = {
        'z', 'l', 'i', 'b', '\0', static_cast<char>(0x80), static_cast<char>(0xFF)
    };
    const std::string compressedPlaylistSample(
        playlistSampleBytes, sizeof(playlistSampleBytes));
    const std::uint32_t playlistHash =
        iw4x_reference::jenkinsOneAtATime(compressedPlaylistSample);
    if (playlistHash != 0x53D8BD5Du) {
        return fail(QStringLiteral("IW4x JenkinsOneAtATime signed-byte golden vector regression"));
    }
    auto appendProtoVarint = [](std::string& output, std::uint64_t value) {
        while (value >= 0x80u) {
            output.push_back(static_cast<char>((value & 0x7Fu) | 0x80u));
            value >>= 7u;
        }
        output.push_back(static_cast<char>(value));
    };
    std::string playlistProto;
    playlistProto.push_back(char(0x08)); // field 1, uint32 hash
    appendProtoVarint(playlistProto, playlistHash);
    playlistProto.push_back(char(0x12)); // field 2, bytes buffer
    appendProtoVarint(playlistProto, compressedPlaylistSample.size());
    playlistProto.append(compressedPlaylistSample);
    iw4x_reference::PlaylistEnvelope playlistEnvelope;
    if (!iw4x_reference::parsePlaylistEnvelope(playlistProto, &playlistEnvelope) ||
        !playlistEnvelope.hasHash || !playlistEnvelope.hasBuffer ||
        playlistEnvelope.hash != playlistHash ||
        playlistEnvelope.compressedBuffer != compressedPlaylistSample ||
        iw4x_reference::jenkinsOneAtATime(playlistEnvelope.compressedBuffer) != playlistHash) {
        return fail(QStringLiteral("IW4x playlist protobuf/Jenkins hash regression"));
    }
    std::string mismatchedPlaylistProto;
    mismatchedPlaylistProto.push_back(char(0x08));
    appendProtoVarint(mismatchedPlaylistProto, playlistHash ^ 1u);
    mismatchedPlaylistProto.push_back(char(0x12));
    appendProtoVarint(mismatchedPlaylistProto, compressedPlaylistSample.size());
    mismatchedPlaylistProto.append(compressedPlaylistSample);
    if (!iw4x_reference::parsePlaylistEnvelope(mismatchedPlaylistProto, &playlistEnvelope) ||
        iw4x_reference::jenkinsOneAtATime(playlistEnvelope.compressedBuffer) ==
            playlistEnvelope.hash) {
        return fail(QStringLiteral("IW4x playlist hash mismatch regression"));
    }
    std::string badPlaylistProto;
    badPlaylistProto.push_back(char(0x08));
    appendProtoVarint(badPlaylistProto, 0x100000000ull);
    badPlaylistProto.push_back(char(0x12));
    appendProtoVarint(badPlaylistProto, 1);
    badPlaylistProto.push_back('x');
    if (iw4x_reference::parsePlaylistEnvelope(badPlaylistProto, &playlistEnvelope)) {
        return fail(QStringLiteral("IW4x playlist parser accepted uint32 hash overflow"));
    }
    const char truncatedPlaylistBytes[] = {
        char(0x12), char(0x20), 'a', 'b', 'c'
    };
    const std::string truncatedPlaylistProto(
        truncatedPlaylistBytes, sizeof(truncatedPlaylistBytes));
    if (iw4x_reference::parsePlaylistEnvelope(truncatedPlaylistProto, &playlistEnvelope)) {
        return fail(QStringLiteral("IW4x playlist parser accepted a truncated buffer field"));
    }
    if (!iw4x_reference::parsePlaylistEnvelope(std::string_view{}, &playlistEnvelope) ||
        playlistEnvelope.hasHash || playlistEnvelope.hasBuffer ||
        playlistEnvelope.hash != 0 || !playlistEnvelope.compressedBuffer.empty()) {
        return fail(QStringLiteral("IW4x proto3 playlist fields must default to zero/empty when omitted"));
    }
    std::string playlistWithUnknownField = playlistProto;
    playlistWithUnknownField.push_back(char(0x18)); // unknown field 3, varint
    appendProtoVarint(playlistWithUnknownField, 7);
    if (!iw4x_reference::parsePlaylistEnvelope(playlistWithUnknownField, &playlistEnvelope) ||
        playlistEnvelope.hash != playlistHash ||
        playlistEnvelope.compressedBuffer != compressedPlaylistSample) {
        return fail(QStringLiteral("IW4x playlist decoder must skip supported unknown protobuf fields"));
    }

    PartyPlayerInfo localPlayer;
    localPlayer.internalIp = QStringLiteral("192.168.0.207");
    if (!isLocalPartyPlayer(localPlayer, QSet<QString>{QStringLiteral("192.168.0.207")}))
        return fail(QStringLiteral("the local roster member must be excluded from remote host candidates"));
    if (!describeTrafficPlayerGroup(
            QStringList{QStringLiteral("player A"), QStringLiteral("player B")})
             .contains(QStringLiteral("GRUPO AMBIGUO")) ||
        describeTrafficPlayerGroup(QStringList{QStringLiteral("player A")}) !=
            QStringLiteral("player A"))
        return fail(QStringLiteral("shared endpoint must remain a group, not be assigned to one nickname"));
    if (!isBidirectionalTrafficLeader(100, 80, 100, 80, true, true) ||
        isBidirectionalTrafficLeader(100, 50, 100, 80, true, true))
        return fail(QStringLiteral("traffic candidate must lead both directions to qualify as bidirectional"));
    if (!isRealtekAdapterText(QStringLiteral("Realtek PCIe GbE Family Controller")) ||
        !isRealtekAdapterText(QStringLiteral("REALTEK USB 2.5GbE Family Controller")))
        return fail(QStringLiteral("Realtek filtering must be case-insensitive and match adapter descriptions"));
    if (isRealtekAdapterText(QStringLiteral("Intel(R) Ethernet Controller I225-V")) ||
        isRealtekAdapterText(QStringLiteral("Microsoft Wi-Fi Direct Virtual Adapter")) ||
        isRealtekAdapterText(QStringLiteral("Qualcomm Wireless Adapter")))
        return fail(QStringLiteral("non-Realtek network adapters must remain excluded"));
    if (normalizeNpcapAdapterIdentifier(QStringLiteral("\\Device\\NPF_{A1-B2-C3}")) !=
            QStringLiteral("a1b2c3") ||
        normalizeNpcapAdapterIdentifier(QStringLiteral("{A1-B2-C3}")) !=
            QStringLiteral("a1b2c3"))
        return fail(QStringLiteral("Npcap device path and Windows adapter GUID must normalize to the same identifier"));
    const QString hostCategory = lobbyParameterCategory(QStringLiteral("party_host"));
    if (!hostCategory.contains(QStringLiteral("semantica da build")) ||
        hostCategory.contains(QStringLiteral("DVAR_ROM")))
        return fail(QStringLiteral("party_host no Steam nao deve herdar a flag DVAR_ROM do IW4x"));
    if (lobbyParameterCategory(QStringLiteral("party_hostmigration")) !=
        QStringLiteral("Migracao do host"))
        return fail(QStringLiteral("party_hostmigration deve ser classificado como migracao"));
    if (lobbyParameterCategory(QStringLiteral("partymigrate_timeout")) !=
        QStringLiteral("Migracao do host"))
        return fail(QStringLiteral("partymigrate_* deve ser classificado como migracao"));
    if (lobbyParameterCategory(QStringLiteral("party_searchRandomDelay")) !=
        QStringLiteral("Busca e matchmaking"))
        return fail(QStringLiteral("party_search* deve ser classificado como matchmaking"));
    if (lobbyParameterCategory(QStringLiteral("party_connectToOthers")) !=
        QStringLiteral("Busca e matchmaking"))
        return fail(QStringLiteral("party_connectToOthers deve ser classificado como matchmaking"));
    if (lobbyParameterCategory(QStringLiteral("badhost_maxHappyPingTime")) !=
        QStringLiteral("Qualidade do host / criterio de encerramento"))
        return fail(QStringLiteral("badhost_* deve ser classificado como qualidade/continuidade do host"));
    if (lobbyParameterCategory(QStringLiteral("bandwidthtest_enable")) !=
        QStringLiteral("Teste de largura de banda / capacidade de rede"))
        return fail(QStringLiteral("bandwidthtest_* deve ser classificado como teste de capacidade de rede"));
    if (lobbyParameterCategory(QStringLiteral("sv_lanonly")) !=
        QStringLiteral("Parametro de servidor/engine (nao prova modo dedicado)"))
        return fail(QStringLiteral("sv_lanonly deve ser classificado como parametro de servidor sem presumir dedicated"));
    const QString guide = buildIw4xDediResearchGuide().join(QLatin1Char('\n'));
    if (!guide.contains(QStringLiteral("DVAR_ROM")) ||
        !guide.contains(QStringLiteral("sempre verdadeira")) ||
        !guide.contains(QStringLiteral("peer persistente/super-peer")) ||
        !guide.contains(QStringLiteral("nao escreve na memoria")))
        return fail(QStringLiteral("guia deve preservar as ressalvas tecnicas e de seguranca"));
    if (failure) failure->clear();
    return true;
}


struct Mw2SteamSavedPatch {
    uintptr_t address = 0;
    QByteArray original;
    QByteArray replacement;
    QString label;
};

bool isCommittedRemoteImageRange(HANDLE process, uintptr_t moduleBase,
                                 uintptr_t address, size_t length,
                                 bool requireExecutable, QString* error) {
    if (!process || !moduleBase || !address || !length ||
        address > (std::numeric_limits<uintptr_t>::max)() - length) {
        if (error) *error = QStringLiteral("Endereco ou tamanho remoto invalido.");
        return false;
    }

    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address),
                       &info, sizeof(info)) != sizeof(info)) {
        if (error) *error = QStringLiteral("VirtualQueryEx falhou em 0x%1.")
            .arg(static_cast<qulonglong>(address), 0, 16);
        return false;
    }

    const uintptr_t regionBase = reinterpret_cast<uintptr_t>(info.BaseAddress);
    if (regionBase > (std::numeric_limits<uintptr_t>::max)() - info.RegionSize) {
        if (error) *error = QStringLiteral("Regiao remota com limites invalidos.");
        return false;
    }
    const uintptr_t regionEnd = regionBase + info.RegionSize;
    const uintptr_t requestedEnd = address + length;
    if (info.State != MEM_COMMIT ||
        info.AllocationBase != reinterpret_cast<LPCVOID>(moduleBase) ||
        (info.Protect & PAGE_GUARD) != 0 ||
        (info.Protect & 0xFF) == PAGE_NOACCESS ||
        address < regionBase || requestedEnd > regionEnd) {
        if (error) *error = QStringLiteral(
            "O alvo 0x%1 nao pertence a uma regiao comprometida da imagem principal.")
            .arg(static_cast<qulonglong>(address), 0, 16);
        return false;
    }

    const DWORD protection = info.Protect & 0xFF;
    const bool readable =
        protection == PAGE_READONLY || protection == PAGE_READWRITE ||
        protection == PAGE_WRITECOPY || protection == PAGE_EXECUTE_READ ||
        protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
    const bool executable =
        protection == PAGE_EXECUTE || protection == PAGE_EXECUTE_READ ||
        protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
    if (!readable || (requireExecutable && !executable)) {
        if (error) *error = QStringLiteral(
            "Protecao da pagina remota incompativel no endereco 0x%1.")
            .arg(static_cast<qulonglong>(address), 0, 16);
        return false;
    }
    return true;
}

bool readRemoteBytes(HANDLE process, uintptr_t address, size_t length, QByteArray* out) {
    if (!process || !address || !length || !out ||
        length > static_cast<size_t>((std::numeric_limits<qsizetype>::max)()))
        return false;
    QByteArray bytes(static_cast<qsizetype>(length), '\0');
    SIZE_T received = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address),
                           bytes.data(), length, &received) || received != length)
        return false;
    *out = std::move(bytes);
    return true;
}

bool writeRemoteBytes(HANDLE process, uintptr_t address, const QByteArray& bytes,
                      QString* error) {
    if (!process || !address || bytes.isEmpty()) {
        if (error) *error = QStringLiteral("Escrita remota com argumentos invalidos.");
        return false;
    }

    DWORD oldProtection = 0;
    if (!VirtualProtectEx(process, reinterpret_cast<LPVOID>(address),
                          static_cast<SIZE_T>(bytes.size()),
                          PAGE_EXECUTE_READWRITE, &oldProtection)) {
        if (error) *error = QStringLiteral("VirtualProtectEx falhou (erro %1).").arg(GetLastError());
        return false;
    }

    SIZE_T written = 0;
    const BOOL writeOk = WriteProcessMemory(
        process, reinterpret_cast<LPVOID>(address),
        bytes.constData(), static_cast<SIZE_T>(bytes.size()), &written);
    const BOOL flushOk = writeOk && written == static_cast<SIZE_T>(bytes.size())
        ? FlushInstructionCache(process, reinterpret_cast<LPCVOID>(address),
                                static_cast<SIZE_T>(bytes.size()))
        : FALSE;
    DWORD ignored = 0;
    const BOOL protectOk = VirtualProtectEx(
        process, reinterpret_cast<LPVOID>(address),
        static_cast<SIZE_T>(bytes.size()), oldProtection, &ignored);

    if (!writeOk || written != static_cast<SIZE_T>(bytes.size()) ||
        !flushOk || !protectOk) {
        if (error) *error = QStringLiteral(
            "A escrita remota nao foi concluida integralmente (write=%1, bytes=%2/%3, flush=%4, restoreProtect=%5, erro=%6).")
            .arg(writeOk ? 1 : 0)
            .arg(static_cast<qulonglong>(written))
            .arg(bytes.size())
            .arg(flushOk ? 1 : 0)
            .arg(protectOk ? 1 : 0)
            .arg(GetLastError());
        return false;
    }
    return true;
}

bool isExpectedMw2SteamImageBase(std::uint64_t headerImageBase,
                                  std::uintptr_t loadedImageBase) {
    if (!loadedImageBase)
        return false;
    return headerImageBase == mw2steamprofile::kPreferredImageBase ||
           headerImageBase == static_cast<std::uint64_t>(loadedImageBase);
}

bool verifyMw2SteamLoadedImageHeaders(DWORD pid, const MainModuleInfo& module,
                                      QString* error) {
    QByteArray dosBytes;
    if (!readProcessBytes(pid, module.base, sizeof(IMAGE_DOS_HEADER), &dosBytes)) {
        if (error) *error = QStringLiteral("Cabecalho DOS da imagem principal nao legivel.");
        return false;
    }
    IMAGE_DOS_HEADER dos{};
    memcpy(&dos, dosBytes.constData(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        static_cast<size_t>(dos.e_lfanew) > 1024 * 1024) {
        if (error) *error = QStringLiteral("Cabecalho DOS/PE invalido.");
        return false;
    }

    QByteArray ntBytes;
    if (!readProcessBytes(pid, module.base + static_cast<uintptr_t>(dos.e_lfanew),
                          sizeof(IMAGE_NT_HEADERS64), &ntBytes)) {
        if (error) *error = QStringLiteral("Cabecalho PE x64 nao legivel.");
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    memcpy(&nt, ntBytes.constData(), sizeof(nt));

    // IMAGE_OPTIONAL_HEADER.ImageBase e a base preferida do PE, nao a VA
    // escolhida pelo ASLR. Alguns loaders/fixtures podem refletir a base viva;
    // aceitamos apenas a preferida do perfil ou a base viva informada por
    // MODULEINFO. Todos os RVAs sao somados a module.base, nunca a VA fixa.
    const auto loadedImageBase = static_cast<std::uint64_t>(module.base);
    const auto preferredImageBase =
        static_cast<std::uint64_t>(mw2steamprofile::kPreferredImageBase);
    if (nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        !isExpectedMw2SteamImageBase(nt.OptionalHeader.ImageBase, module.base) ||
        nt.OptionalHeader.SizeOfImage != module.imageSize ||
        module.imageSize != mw2steamprofile::kExpectedSizeOfImage) {
        if (error) *error = QStringLiteral(
            "Cabecalho PE em memoria inconsistente: ImageBase=0x%1 "
            "(preferida=0x%2, carregada=0x%3), SizeOfImage PE=0x%4 "
            "(esperado=0x%5), modulo=0x%6.")
            .arg(static_cast<qulonglong>(nt.OptionalHeader.ImageBase), 0, 16)
            .arg(static_cast<qulonglong>(preferredImageBase), 0, 16)
            .arg(static_cast<qulonglong>(loadedImageBase), 0, 16)
            .arg(nt.OptionalHeader.SizeOfImage, 0, 16)
            .arg(static_cast<qulonglong>(mw2steamprofile::kExpectedSizeOfImage), 0, 16)
            .arg(static_cast<qulonglong>(module.imageSize), 0, 16);
        return false;
    }
    return true;
}

bool findUniqueRuntimeRangeForPatch(
    DWORD pid, const MainModuleInfo& module,
    const std::vector<X64RuntimeFunctionRange>& ranges,
    uintptr_t address, size_t length,
    X64RuntimeFunctionRange* out, QByteArray* functionCode,
    QString* error) {
    if (!out || !functionCode || !length ||
        address > (std::numeric_limits<uintptr_t>::max)() - length) {
        if (error) *error = QStringLiteral("Argumentos invalidos na validacao .pdata.");
        return false;
    }

    const uintptr_t endAddress = address + length;
    const X64RuntimeFunctionRange* found = nullptr;
    for (const auto& range : ranges) {
        if (range.beginVa <= address && range.endVa >= endAddress) {
            if (found) {
                if (error) *error = QStringLiteral("O alvo pertence a faixas .pdata sobrepostas.");
                return false;
            }
            found = &range;
        }
    }
    if (!found) {
        if (error) *error = QStringLiteral(
            "O alvo 0x%1 nao esta dentro de uma funcao valida de .pdata.")
            .arg(static_cast<qulonglong>(address), 0, 16);
        return false;
    }

    const size_t functionSize = static_cast<size_t>(found->endVa - found->beginVa);
    if (functionSize == 0 || functionSize > 64 * 1024) {
        if (error) *error = QStringLiteral("Tamanho da funcao .pdata fora do limite seguro.");
        return false;
    }
    const auto unwind = inspectX64UnwindInfo(pid, module, *found);
    if (!unwind.readable || !unwind.structurallyValid) {
        if (error) *error = QStringLiteral("UNWIND_INFO nao passou na validacao: %1").arg(unwind.issue);
        return false;
    }
    if (!readProcessBytes(pid, found->beginVa, functionSize, functionCode)) {
        if (error) *error = QStringLiteral("Nao foi possivel ler a funcao completa de .pdata.");
        return false;
    }
    *out = *found;
    return true;
}

bool applyMw2SteamNatMigrationPattern(
    DWORD pid, std::vector<Mw2SteamSavedPatch>* ownedPatches,
    uintptr_t* outModuleBase, QString* outSummary, QString* error) {
    if (ownedPatches) ownedPatches->clear();
    if (outModuleBase) *outModuleBase = 0;
    if (!pid || !ownedPatches || !outModuleBase || !outSummary) {
        if (error) *error = QStringLiteral("PID ou saidas do perfil MW2 Steam invalidos.");
        return false;
    }

    const auto is64 = processIs64Bit(pid);
    if (!is64 || !*is64) {
        if (error) *error = QStringLiteral("O processo nao foi confirmado como x64.");
        return false;
    }

    const QString executableName = QFileInfo(processImagePath(pid)).fileName();
    if (executableName.compare(
            QString::fromLatin1(mw2steamprofile::kTargetExecutableName),
            Qt::CaseInsensitive) != 0) {
        if (error) *error = QStringLiteral(
            "O perfil exige o iw4mp.exe original; processo detectado: %1.")
            .arg(executableName.isEmpty() ? QStringLiteral("(indisponivel)") : executableName);
        return false;
    }

    const QString observedHash = processSha256(pid);
    const QString expectedHash = QString::fromLatin1(mw2steamprofile::kTargetExeSha256);
    if (observedHash.compare(expectedHash, Qt::CaseInsensitive) != 0) {
        if (error) *error = QStringLiteral(
            "SHA-256 do iw4mp.exe nao reconhecido. Detectado: %1 | esperado: %2. Nenhuma escrita foi feita.")
            .arg(observedHash.isEmpty() ? QStringLiteral("(indisponivel)") : observedHash,
                 expectedHash);
        return false;
    }

    MainModuleInfo module;
    if (!getMainModuleInfo(pid, &module) ||
        !verifyMw2SteamLoadedImageHeaders(pid, module, error)) {
        if (error && error->isEmpty())
            *error = QStringLiteral("Nao foi possivel validar a imagem principal x64.");
        return false;
    }

    const uintptr_t natRva =
        mw2steamprofile::kOpenNatPreferredVa - mw2steamprofile::kPreferredImageBase;
    if (natRva > module.imageSize || sizeof(std::int32_t) > module.imageSize - natRva ||
        module.base > (std::numeric_limits<uintptr_t>::max)() - natRva) {
        if (error) *error = QStringLiteral("RVA do ajuste de NAT fora da imagem principal.");
        return false;
    }
    const uintptr_t natAddress = module.base + natRva;

    HANDLE process = OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE |
            PROCESS_VM_OPERATION,
        FALSE, pid);
    if (!process) {
        if (error) *error = QStringLiteral("OpenProcess para o perfil MW2 Steam falhou (erro %1).")
            .arg(GetLastError());
        return false;
    }

    struct PendingPatch {
        uintptr_t address = 0;
        QByteArray original;
        QByteArray replacement;
        QString label;
    };
    std::vector<PendingPatch> pending;
    pending.reserve(2 + mw2steamprofile::kMigrationPatchCount);

    QString regionError;
    if (!isCommittedRemoteImageRange(process, module.base, natAddress,
                                     sizeof(std::int32_t), false, &regionError)) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("A regiao do ajuste NAT foi recusada: %1").arg(regionError);
        return false;
    }

    QByteArray natOriginal;
    if (!readRemoteBytes(process, natAddress, sizeof(std::int32_t), &natOriginal)) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("Nao foi possivel ler o valor atual do NAT.");
        return false;
    }
    std::int32_t natValue = 0;
    memcpy(&natValue, natOriginal.constData(), sizeof(natValue));
    QByteArray natReplacement(static_cast<qsizetype>(sizeof(std::int32_t)), '\0');
    const std::int32_t openNat = mw2steamprofile::kOpenNatValue;
    memcpy(natReplacement.data(), &openNat, sizeof(openNat));
    if (natValue == mw2steamprofile::kOpenNatValue) {
        // The target process already has this desired value. Do not claim ownership.
    } else if (natValue == 0) {
        pending.push_back({natAddress, natOriginal, natReplacement,
                           QStringLiteral("NAT aberto (0x%1)").arg(natRva, 0, 16)});
    } else {
        CloseHandle(process);
        if (error) *error = QStringLiteral(
            "Valor atual do NAT (%1) nao e um estado conhecido (0/1); nenhuma alteracao foi feita.")
            .arg(natValue);
        return false;
    }

    const auto runtimeRanges = readX64RuntimeFunctionTable(pid, module);
    if (runtimeRanges.empty()) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("Diretorio PE .pdata ausente ou ilegivel.");
        return false;
    }

    std::size_t alreadyApplied = natValue == mw2steamprofile::kOpenNatValue ? 1 : 0;

    // Reproduce IW4x x64 Network.cpp: NET_IsNatPunchReady -> mov al, 1; ret.
    const auto& natPunchSite = mw2steamprofile::kNatPunchReadyPatch;
    const uintptr_t natPunchRva =
        natPunchSite.preferredVa - mw2steamprofile::kPreferredImageBase;
    if (natPunchRva >= module.imageSize ||
        natPunchSite.length > module.imageSize - natPunchRva ||
        module.base > (std::numeric_limits<uintptr_t>::max)() - natPunchRva) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("RVA de NET_IsNatPunchReady fora da imagem.");
        return false;
    }
    const uintptr_t natPunchAddress = module.base + natPunchRva;
    if (!isCommittedRemoteImageRange(process, module.base, natPunchAddress,
                                     natPunchSite.length, true, &regionError)) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("Regiao de NET_IsNatPunchReady recusada: %1")
            .arg(regionError);
        return false;
    }

    X64RuntimeFunctionRange natPunchFunction;
    QByteArray natPunchFunctionCode;
    const auto natPunchPdataIt = std::find_if(
        runtimeRanges.begin(), runtimeRanges.end(),
        [&](const X64RuntimeFunctionRange& range) {
            return range.beginVa <= natPunchAddress && natPunchAddress < range.endVa;
        });
    if (natPunchPdataIt == runtimeRanges.end()) {
        CloseHandle(process);
        if (error) *error = QStringLiteral(
            "NET_IsNatPunchReady deveria possuir a entrada .pdata confirmada no relatorio; patch recusado.");
        return false;
    }
    QString natPunchRangeError;
    if (!findUniqueRuntimeRangeForPatch(
            pid, module, runtimeRanges, natPunchAddress, natPunchSite.length,
            &natPunchFunction, &natPunchFunctionCode, &natPunchRangeError)) {
        CloseHandle(process);
        if (error) *error = QStringLiteral(
            "NET_IsNatPunchReady tem entrada .pdata, mas a faixa/UNWIND_INFO falhou: %1")
            .arg(natPunchRangeError);
        return false;
    }
    if (natPunchFunction.beginVa != natPunchAddress) {
        CloseHandle(process);
        if (error) *error = QStringLiteral(
            "NET_IsNatPunchReady nao coincide com o inicio de sua funcao .pdata.");
        return false;
    }

    QByteArray natPunchCurrent;
    if (!readRemoteBytes(process, natPunchAddress, natPunchSite.length, &natPunchCurrent)) {
        CloseHandle(process);
        if (error) *error = QStringLiteral("Nao foi possivel ler NET_IsNatPunchReady.");
        return false;
    }
    const QByteArray natPunchDesired(
        reinterpret_cast<const char*>(natPunchSite.replacement), natPunchSite.length);
    const QByteArray natPunchExpectedOriginal(
        reinterpret_cast<const char*>(natPunchSite.original), natPunchSite.length);
    if (natPunchCurrent == natPunchDesired) {
        ++alreadyApplied;
    } else {
        if (natPunchCurrent != natPunchExpectedOriginal) {
            CloseHandle(process);
            if (error) *error = QStringLiteral(
                "NET_IsNatPunchReady nao corresponde aos 6 bytes originais confirmados "
                "(40 53 48 83 EC 70); nenhuma escrita foi feita.");
            return false;
        }
        if (!x64HasCompleteInstructionSpanAt(
                natPunchFunctionCode, natPunchFunction.beginVa,
                natPunchAddress, natPunchSite.length)) {
            CloseHandle(process);
            if (error) *error = QStringLiteral(
                "NET_IsNatPunchReady nao passa a validacao Capstone das duas instrucoes "
                "originais completas (6 bytes); nenhuma escrita foi feita.");
            return false;
        }
        pending.push_back({natPunchAddress, natPunchCurrent, natPunchDesired,
                           QStringLiteral("NET_IsNatPunchReady -> mov al,1; ret + 3 NOPs")});
    }

    for (std::size_t i = 0; i < mw2steamprofile::kMigrationPatchCount; ++i) {
        const auto& site = mw2steamprofile::kMigrationPatches[i];
        const uintptr_t rva = site.preferredVa - mw2steamprofile::kPreferredImageBase;
        if (rva > module.imageSize || site.length > module.imageSize - rva ||
            module.base > (std::numeric_limits<uintptr_t>::max)() - rva) {
            CloseHandle(process);
            if (error) *error = QStringLiteral("RVA do patch %1 fora da imagem.").arg(
                QString::fromLatin1(site.name));
            return false;
        }
        const uintptr_t address = module.base + rva;
        if (!isCommittedRemoteImageRange(process, module.base, address,
                                         site.length, true, &regionError)) {
            CloseHandle(process);
            if (error) *error = QStringLiteral("Regiao do patch %1 recusada: %2")
                .arg(QString::fromLatin1(site.name), regionError);
            return false;
        }

        X64RuntimeFunctionRange functionRange;
        QByteArray functionCode;
        if (!findUniqueRuntimeRangeForPatch(
                pid, module, runtimeRanges, address, site.length,
                &functionRange, &functionCode, error)) {
            CloseHandle(process);
            return false;
        }

        QByteArray current;
        if (!readRemoteBytes(process, address, site.length, &current)) {
            CloseHandle(process);
            if (error) *error = QStringLiteral("Nao foi possivel ler o patch %1.")
                .arg(QString::fromLatin1(site.name));
            return false;
        }

        const QByteArray desired(
            reinterpret_cast<const char*>(site.replacement), site.length);
        if (current == desired) {
            ++alreadyApplied;
            continue;
        }

        bool expectedOriginal = false;
        switch (site.originalInstruction) {
        case mw2steamprofile::OriginalInstruction::ShortConditionalJump:
            expectedOriginal = x64IsShortConditionalJumpAt(
                functionCode, functionRange.beginVa, address);
            break;
        case mw2steamprofile::OriginalInstruction::DirectRelativeCall5:
            expectedOriginal = x64IsDirectRelativeCall5At(
                functionCode, functionRange.beginVa, address);
            break;
        case mw2steamprofile::OriginalInstruction::NearConditionalJumpRel32LowByte:
            if (address >= 2) {
                expectedOriginal = x64IsNearConditionalJumpRel32LowByteAt(
                    functionCode, functionRange.beginVa, address - 2, address,
                    QByteArray::fromHex("0F84CD000000"));
            }
            break;
        }
        if (!expectedOriginal) {
            CloseHandle(process);
            if (error) *error = QStringLiteral(
                "Bytes/instrucao do patch %1 nao correspondem ao pre-patch oficial; nenhuma escrita foi feita.")
                .arg(QString::fromLatin1(site.name));
            return false;
        }

        pending.push_back({address, current, desired, QString::fromLatin1(site.name)});
    }

    std::vector<Mw2SteamSavedPatch> applied;
    applied.reserve(pending.size());
    for (const auto& item : pending) {
        QString writeError;
        if (!writeRemoteBytes(process, item.address, item.replacement, &writeError)) {
            bool rollbackOk = true;
            QString rollbackError;
            std::vector<Mw2SteamSavedPatch> stillApplied;
            auto rememberIfChanged = [&](uintptr_t address,
                                         const QByteArray& original,
                                         const QString& label) {
                QByteArray currentBytes;
                if (readRemoteBytes(process, address,
                                    static_cast<size_t>(original.size()), &currentBytes) &&
                    currentBytes != original) {
                    stillApplied.push_back({address, original, currentBytes, label});
                }
            };

            QString currentRollbackError;
            if (!writeRemoteBytes(process, item.address, item.original, &currentRollbackError)) {
                rollbackOk = false;
                rollbackError += QStringLiteral("%1: rollback do item em andamento falhou (%2); ")
                    .arg(item.label, currentRollbackError);
            }
            rememberIfChanged(item.address, item.original, item.label);

            for (auto it = applied.rbegin(); it != applied.rend(); ++it) {
                QString oneError;
                if (!writeRemoteBytes(process, it->address, it->original, &oneError)) {
                    rollbackOk = false;
                    rollbackError += QStringLiteral("%1: %2; ")
                        .arg(it->label, oneError);
                }
                rememberIfChanged(it->address, it->original, it->label);
            }

            *ownedPatches = std::move(stillApplied);
            if (!ownedPatches->empty())
                *outModuleBase = module.base;
            CloseHandle(process);
            if (error) {
                *error = QStringLiteral(
                    "Falha aplicando %1: %2. Rollback automatico: %3%4%5")
                    .arg(item.label, writeError,
                         rollbackOk ? QStringLiteral("concluido") : QStringLiteral("FALHOU"),
                         rollbackError.isEmpty() ? QString() :
                             QStringLiteral(" | ") + rollbackError,
                         ownedPatches->empty() ? QString() :
                             QStringLiteral(" | %1 alteracao(oes) ainda registrada(s) para restauracao.")
                                 .arg(static_cast<qulonglong>(ownedPatches->size())));
            }
            return false;
        }
        applied.push_back({item.address, item.original, item.replacement, item.label});
    }

    CloseHandle(process);
    *ownedPatches = std::move(applied);
    *outModuleBase = module.base;
    const std::size_t changedCount = ownedPatches->size();
    const std::size_t total = 2 + mw2steamprofile::kMigrationPatchCount;
    *outSummary = QStringLiteral(
        "Perfil IW4x x64 verificado: NAT aberto + NET_IsNatPunchReady pronto + migracao neutralizada; %1/%2 pontos ja estavam no estado desejado; %3 alterados por este aplicativo.")
        .arg(static_cast<qulonglong>(alreadyApplied))
        .arg(static_cast<qulonglong>(total))
        .arg(static_cast<qulonglong>(changedCount));
    if (error) error->clear();
    return true;
}

bool restoreMw2SteamNatMigrationPattern(
    DWORD pid, uintptr_t expectedModuleBase,
    std::vector<Mw2SteamSavedPatch>* ownedPatches, QString* summary, QString* error) {
    if (!ownedPatches || !summary) {
        if (error) *error = QStringLiteral("Estado de restauracao MW2 Steam invalido.");
        return false;
    }
    if (ownedPatches->empty()) {
        *summary = QStringLiteral(
            "Nenhuma escrita propria para restaurar. Patches ja existentes no processo foram mantidos.");
        if (error) error->clear();
        return true;
    }

    HANDLE process = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_QUERY_INFORMATION |
            PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
        FALSE, pid);
    if (!process) {
        if (GetLastError() == ERROR_INVALID_PARAMETER) {
            ownedPatches->clear(); // The target process no longer exists.
            *summary = QStringLiteral("O processo MW2 Steam terminou; nao ha memoria ativa para restaurar.");
            if (error) error->clear();
            return true;
        }
        if (error) *error = QStringLiteral("Nao foi possivel reabrir o processo MW2 Steam para restauracao (erro %1).")
            .arg(GetLastError());
        return false;
    }

    DWORD exitCode = 0;
    if (!GetExitCodeProcess(process, &exitCode) || exitCode != STILL_ACTIVE) {
        CloseHandle(process);
        ownedPatches->clear();
        *summary = QStringLiteral("O processo MW2 Steam terminou; memoria liberada pelo Windows.");
        if (error) error->clear();
        return true;
    }

    const QString executableName = QFileInfo(processImagePath(pid)).fileName();
    const QString currentHash = processSha256(pid);
    if (executableName.compare(
            QString::fromLatin1(mw2steamprofile::kTargetExecutableName),
            Qt::CaseInsensitive) != 0 ||
        currentHash.compare(
            QString::fromLatin1(mw2steamprofile::kTargetExeSha256),
            Qt::CaseInsensitive) != 0) {
        CloseHandle(process);
        if (error) *error = QStringLiteral(
            "O PID deixou de corresponder ao iw4mp.exe Steam perfilado; restauracao remota recusada para evitar escrever em outro processo.");
        return false;
    }

    MainModuleInfo module;
    if (!getMainModuleInfo(pid, &module) || module.base != expectedModuleBase) {
        CloseHandle(process);
        if (error) *error = QStringLiteral(
            "A imagem principal mudou desde a aplicacao; restauracao remota recusada.");
        return false;
    }

    QStringList restored;
    QStringList conflicts;
    for (auto it = ownedPatches->rbegin(); it != ownedPatches->rend(); ++it) {
        QByteArray current;
        if (!readRemoteBytes(process, it->address,
                             static_cast<size_t>(it->replacement.size()), &current)) {
            conflicts.append(it->label + QStringLiteral(": leitura falhou"));
            continue;
        }
        if (current == it->original) {
            restored.append(it->label + QStringLiteral(" (ja restaurado)"));
            continue;
        }
        if (current != it->replacement) {
            conflicts.append(it->label + QStringLiteral(": bytes mudaram externamente; preservados"));
            continue;
        }
        QString rangeError;
        if (!isCommittedRemoteImageRange(
                process, module.base, it->address,
                static_cast<size_t>(it->original.size()), false, &rangeError)) {
            conflicts.append(it->label + QStringLiteral(": regiao recusada na restauracao (%1)").arg(rangeError));
            continue;
        }
        QString writeError;
        if (!writeRemoteBytes(process, it->address, it->original, &writeError)) {
            conflicts.append(it->label + QStringLiteral(": ") + writeError);
            continue;
        }
        restored.append(it->label);
    }
    CloseHandle(process);

    if (!conflicts.isEmpty()) {
        *summary = QStringLiteral("Restauracao parcial: %1 item(ns) restaurados; %2 conflito(s).")
            .arg(static_cast<qulonglong>(restored.size()))
            .arg(static_cast<qulonglong>(conflicts.size()));
        if (error) *error = conflicts.join(QStringLiteral("; "));
        return false;
    }

    ownedPatches->clear();
    *summary = QStringLiteral("Restauracao concluida: %1 item(ns); bytes originais do iw4mp.exe restaurados.")
        .arg(static_cast<qulonglong>(restored.size()));
    if (error) error->clear();
    return true;
}

bool runMw2SteamNatMigrationProfileSelfTests(QString* failure) {
    const auto fail = [failure](const QString& message) {
        if (failure)
            *failure = QStringLiteral("MW2 Steam NAT/migration self-test: ") + message;
        return false;
    };
    if (std::strcmp(mw2steamprofile::kTargetExecutableName, "iw4mp.exe") != 0 ||
        std::strcmp(mw2steamprofile::kTargetExeSha256,
            "926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492") != 0 ||
        mw2steamprofile::kPreferredImageBase != 0x140000000 ||
        mw2steamprofile::kExpectedSizeOfImage != 0x952C000 ||
        mw2steamprofile::kOpenNatPreferredVa != 0x140426830 ||
        mw2steamprofile::kOpenNatValue != 1 ||
        mw2steamprofile::kMigrationPatchCount != 3) {
        return fail(QStringLiteral("perfil fixo x64 incompleto ou alterado"));
    }
    if (mw2steamprofile::kMigrationPatches[0].preferredVa != 0x14010EC66 ||
        mw2steamprofile::kMigrationPatches[1].preferredVa != 0x140109A69 ||
        mw2steamprofile::kMigrationPatches[2].preferredVa != 0x14010688D ||
        mw2steamprofile::kMigrationPatches[0].replacement[0] != 0xEB ||
        mw2steamprofile::kMigrationPatches[1].length != 5 ||
        mw2steamprofile::kMigrationPatches[1].replacement[0] != 0x90 ||
        mw2steamprofile::kMigrationPatches[1].replacement[4] != 0x90 ||
        mw2steamprofile::kMigrationPatches[2].replacement[0] != 0xEB) {
        return fail(QStringLiteral("enderecos/bytes de migracao nao correspondem ao Party.cpp oficial"));
    }
    if (mw2steamprofile::kMigrationPatches[0].originalInstruction !=
            mw2steamprofile::OriginalInstruction::NearConditionalJumpRel32LowByte ||
        mw2steamprofile::kMigrationPatches[1].originalInstruction !=
            mw2steamprofile::OriginalInstruction::DirectRelativeCall5 ||
        mw2steamprofile::kMigrationPatches[2].originalInstruction !=
            mw2steamprofile::OriginalInstruction::ShortConditionalJump) {
        return fail(QStringLiteral("guardas de pre-imagem dos tres patches inconsistentes"));
    }
    if (mw2steamprofile::kNatPunchReadyPatch.preferredVa != 0x1401B2500 ||
        mw2steamprofile::kNatPunchReadyPatch.length != 6 ||
        mw2steamprofile::kNatPunchReadyPatch.original[0] != 0x40 ||
        mw2steamprofile::kNatPunchReadyPatch.original[1] != 0x53 ||
        mw2steamprofile::kNatPunchReadyPatch.original[2] != 0x48 ||
        mw2steamprofile::kNatPunchReadyPatch.original[3] != 0x83 ||
        mw2steamprofile::kNatPunchReadyPatch.original[4] != 0xEC ||
        mw2steamprofile::kNatPunchReadyPatch.original[5] != 0x70 ||
        mw2steamprofile::kNatPunchReadyPatch.replacement[0] != 0xB0 ||
        mw2steamprofile::kNatPunchReadyPatch.replacement[1] != 0x01 ||
        mw2steamprofile::kNatPunchReadyPatch.replacement[2] != 0xC3 ||
        mw2steamprofile::kNatPunchReadyPatch.replacement[3] != 0x90 ||
        mw2steamprofile::kNatPunchReadyPatch.replacement[4] != 0x90 ||
        mw2steamprofile::kNatPunchReadyPatch.replacement[5] != 0x90) {
        return fail(QStringLiteral(
            "NET_IsNatPunchReady original/stub de retorno e padding de 6 bytes inconsistentes"));
    }
    constexpr std::uintptr_t aslrBase = 0x00007FF6A8680000ULL;
    if (!isExpectedMw2SteamImageBase(mw2steamprofile::kPreferredImageBase, aslrBase) ||
        !isExpectedMw2SteamImageBase(aslrBase, aslrBase) ||
        isExpectedMw2SteamImageBase(0x150000000ULL, aslrBase)) {
        return fail(QStringLiteral("PE ImageBase deve aceitar a preferida ou a base ASLR real, e rejeitar outras"));
    }
    if (failure) failure->clear();
    return true;
}


// Builds a bounded, strictly read-only map of PE sections, printable references
// and compiler-described x64 functions for the exact Steam executable.
QString buildMw2SteamNatMigrationReadOnlyScan(DWORD pid) {
    QStringList report;
    report << QStringLiteral("MW2 STEAM x64 - SCAN DE FUNCOES NAT / PARTY / MIGRACAO");
    report << QStringLiteral("MODO: SOMENTE LEITURA - nenhuma memoria sera escrita");
    report << QStringLiteral("Steam AppID informado: 10190 | BuildID informado: 25374019 | Depot multiplayer: 10184");
    report << QStringLiteral("PID: %1").arg(pid);

    const QString executableName = QFileInfo(processImagePath(pid)).fileName();
    const QString observedHash = processSha256(pid);
    report << QStringLiteral("Executavel: %1").arg(
        executableName.isEmpty() ? QStringLiteral("(indisponivel)") : executableName);
    report << QStringLiteral("SHA-256: %1").arg(
        observedHash.isEmpty() ? QStringLiteral("(indisponivel)") : observedHash);
    report << QStringLiteral("SHA-256 esperado: %1")
                  .arg(QString::fromLatin1(mw2steamprofile::kTargetExeSha256));

    if (!pid ||
        executableName.compare(QString::fromLatin1(mw2steamprofile::kTargetExecutableName),
                               Qt::CaseInsensitive) != 0 ||
        observedHash.compare(QString::fromLatin1(mw2steamprofile::kTargetExeSha256),
                             Qt::CaseInsensitive) != 0) {
        report << QStringLiteral("RESULTADO: processo nao corresponde ao executavel Steam perfilado; scan interrompido.");
        return report.join(QLatin1Char('\n'));
    }

    const auto is64 = processIs64Bit(pid);
    MainModuleInfo module;
    QString headerError;
    if (!is64 || !*is64 || !getMainModuleInfo(pid, &module) ||
        !verifyMw2SteamLoadedImageHeaders(pid, module, &headerError)) {
        report << QStringLiteral("RESULTADO: imagem principal x64 nao validada: %1")
                      .arg(headerError.isEmpty()
                          ? QStringLiteral("arquitetura/modulo indisponivel")
                          : headerError);
        return report.join(QLatin1Char('\n'));
    }

    report << QStringLiteral("Base carregada: 0x%1")
                  .arg(static_cast<qulonglong>(module.base), 0, 16);
    report << QStringLiteral("SizeOfImage: 0x%1")
                  .arg(static_cast<qulonglong>(module.imageSize), 0, 16);

    QByteArray dosBytes;
    if (!readProcessBytes(pid, module.base, sizeof(IMAGE_DOS_HEADER), &dosBytes)) {
        report << QStringLiteral("RESULTADO: nao foi possivel reler IMAGE_DOS_HEADER.");
        return report.join(QLatin1Char('\n'));
    }
    IMAGE_DOS_HEADER dos{};
    memcpy(&dos, dosBytes.constData(), sizeof(dos));

    QByteArray ntBytes;
    if (!readProcessBytes(pid, module.base + static_cast<uintptr_t>(dos.e_lfanew),
                          sizeof(IMAGE_NT_HEADERS64), &ntBytes)) {
        report << QStringLiteral("RESULTADO: nao foi possivel reler IMAGE_NT_HEADERS64.");
        return report.join(QLatin1Char('\n'));
    }
    IMAGE_NT_HEADERS64 nt{};
    memcpy(&nt, ntBytes.constData(), sizeof(nt));

    if (nt.FileHeader.NumberOfSections == 0 ||
        nt.FileHeader.NumberOfSections > 96) {
        report << QStringLiteral("RESULTADO: numero de secoes PE fora do limite seguro.");
        return report.join(QLatin1Char('\n'));
    }

    const uint64_t sectionOffset =
        static_cast<uint64_t>(dos.e_lfanew) + sizeof(DWORD) +
        sizeof(IMAGE_FILE_HEADER) + nt.FileHeader.SizeOfOptionalHeader;
    const uint64_t sectionBytesLength =
        static_cast<uint64_t>(nt.FileHeader.NumberOfSections) *
        sizeof(IMAGE_SECTION_HEADER);
    if (sectionOffset > module.imageSize ||
        sectionBytesLength > module.imageSize - sectionOffset ||
        module.base > (std::numeric_limits<uintptr_t>::max)() - sectionOffset) {
        report << QStringLiteral("RESULTADO: tabela de secoes fora da imagem PE.");
        return report.join(QLatin1Char('\n'));
    }

    QByteArray sectionBytes;
    if (!readProcessBytes(pid, module.base + static_cast<uintptr_t>(sectionOffset),
                          static_cast<size_t>(sectionBytesLength), &sectionBytes)) {
        report << QStringLiteral("RESULTADO: nao foi possivel ler a tabela de secoes PE.");
        return report.join(QLatin1Char('\n'));
    }

    struct ScanSection {
        QString name;
        DWORD virtualAddress = 0;
        DWORD virtualSize = 0;
        DWORD rawSize = 0;
        DWORD characteristics = 0;
        size_t mappedSize = 0;
    };
    QVector<ScanSection> sections;
    sections.reserve(nt.FileHeader.NumberOfSections);
    for (WORD index = 0; index < nt.FileHeader.NumberOfSections; ++index) {
        IMAGE_SECTION_HEADER header{};
        memcpy(&header,
               sectionBytes.constData() + static_cast<qsizetype>(index) * sizeof(header),
               sizeof(header));
        int nameLength = 0;
        while (nameLength < IMAGE_SIZEOF_SHORT_NAME && header.Name[nameLength] != 0)
            ++nameLength;
        ScanSection section;
        section.name = QString::fromLatin1(
            reinterpret_cast<const char*>(header.Name), nameLength);
        section.virtualAddress = header.VirtualAddress;
        section.virtualSize = header.Misc.VirtualSize;
        section.rawSize = header.SizeOfRawData;
        section.characteristics = header.Characteristics;
        const uint64_t preferredSize = section.virtualSize
            ? section.virtualSize : section.rawSize;
        if (section.virtualAddress < module.imageSize) {
            section.mappedSize = static_cast<size_t>(
                (std::min)(preferredSize,
                    static_cast<uint64_t>(module.imageSize - section.virtualAddress)));
        }
        sections.append(section);
    }

    const auto findSection = [&](const QString& name) -> const ScanSection* {
        for (const auto& section : sections) {
            if (section.name.compare(name, Qt::CaseInsensitive) == 0)
                return &section;
        }
        return nullptr;
    };
    const ScanSection* textSection = findSection(QStringLiteral(".text"));
    const ScanSection* rdataSection = findSection(QStringLiteral(".rdata"));

    report << QStringLiteral("");
    report << QStringLiteral("SECOES PE:");
    for (const auto& section : sections) {
        const bool executable = (section.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        report << QStringLiteral(
            "%1 | RVA=0x%2 | VirtualSize=0x%3 | RawSize=0x%4 | %5")
            .arg(section.name)
            .arg(section.virtualAddress, 0, 16)
            .arg(section.virtualSize, 0, 16)
            .arg(section.rawSize, 0, 16)
            .arg(executable ? QStringLiteral("EXECUTAVEL") : QStringLiteral("nao executavel"));
    }

    if (!textSection || !rdataSection ||
        textSection->mappedSize == 0 || rdataSection->mappedSize == 0) {
        report << QStringLiteral("RESULTADO: secoes .text/.rdata ausentes ou vazias.");
        return report.join(QLatin1Char('\n'));
    }

    constexpr size_t kMaximumTextScanBytes = 128u * 1024u * 1024u;
    constexpr size_t kMaximumRdataScanBytes = 32u * 1024u * 1024u;
    const size_t textScanSize = (std::min)(textSection->mappedSize, kMaximumTextScanBytes);
    const size_t rdataScanSize = (std::min)(rdataSection->mappedSize, kMaximumRdataScanBytes);
    const bool textTruncated = textScanSize < textSection->mappedSize;
    const bool rdataTruncated = rdataScanSize < rdataSection->mappedSize;

    QByteArray textBytes;
    QByteArray rdataBytes;
    const uintptr_t textBase = module.base + textSection->virtualAddress;
    const uintptr_t rdataBase = module.base + rdataSection->virtualAddress;
    if (!readProcessBytes(pid, textBase, textScanSize, &textBytes)) {
        report << QStringLiteral("RESULTADO: falha ao ler a secao .text em memoria.");
        return report.join(QLatin1Char('\n'));
    }
    if (!readProcessBytes(pid, rdataBase, rdataScanSize, &rdataBytes)) {
        report << QStringLiteral("RESULTADO: falha ao ler a secao .rdata em memoria.");
        return report.join(QLatin1Char('\n'));
    }

    report << QStringLiteral("");
    report << QStringLiteral("SCAN .text: base=0x%1, bytes lidos=0x%2%3")
                  .arg(static_cast<qulonglong>(textBase), 0, 16)
                  .arg(static_cast<qulonglong>(textScanSize), 0, 16)
                  .arg(textTruncated ? QStringLiteral(" (TRUNCADO PELO LIMITE DE SEGURANCA)") : QString());
    report << QStringLiteral("SCAN .rdata: base=0x%1, bytes lidos=0x%2%3")
                  .arg(static_cast<qulonglong>(rdataBase), 0, 16)
                  .arg(static_cast<qulonglong>(rdataScanSize), 0, 16)
                  .arg(rdataTruncated ? QStringLiteral(" (TRUNCADO PELO LIMITE DE SEGURANCA)") : QString());

    const QStringList keywords = {
        QStringLiteral("party"), QStringLiteral("host"),
        QStringLiteral("migrat"), QStringLiteral("nat"),
        QStringLiteral("timeout"), QStringLiteral("timed out"),
        QStringLiteral("session"), QStringLiteral("lobby"),
        QStringLiteral("dvar"), QStringLiteral("net_"),
        QStringLiteral("match"), QStringLiteral("join")
    };
    QMap<uintptr_t, QString> targetLabels;
    QSet<QString> uniqueStrings;
    for (qsizetype index = 0; index < rdataBytes.size();) {
        const auto byte = static_cast<unsigned char>(rdataBytes.at(index));
        if (byte < 0x20 || byte > 0x7E) {
            ++index;
            continue;
        }
        const qsizetype start = index;
        while (index < rdataBytes.size()) {
            const auto current = static_cast<unsigned char>(rdataBytes.at(index));
            if (current < 0x20 || current > 0x7E)
                break;
            ++index;
        }
        const qsizetype length = index - start;
        if (length < 4 || length > 160)
            continue;

        const QString value = QString::fromLatin1(rdataBytes.constData() + start,
                                                  static_cast<int>(length)).trimmed();
        if (value.isEmpty())
            continue;
        const QString lower = value.toLower();
        bool relevant = false;
        for (const QString& keyword : keywords) {
            if (lower.contains(keyword)) {
                relevant = true;
                break;
            }
        }
        if (!relevant)
            continue;

        const QString dedupeKey = lower;
        if (uniqueStrings.contains(dedupeKey))
            continue;
        uniqueStrings.insert(dedupeKey);
        const uintptr_t address = rdataBase + static_cast<uintptr_t>(start);
        targetLabels.insert(address, value.left(120));
        if (targetLabels.size() >= 512)
            break;
    }

    report << QStringLiteral("");
    report << QStringLiteral("STRINGS CANDIDAS EM .rdata: %1")
                  .arg(targetLabels.size());
    for (auto it = targetLabels.cbegin(); it != targetLabels.cend(); ++it) {
        report << QStringLiteral("0x%1 (RVA 0x%2): %3")
                      .arg(static_cast<qulonglong>(it.key()), 0, 16)
                      .arg(static_cast<qulonglong>(it.key() - module.base), 0, 16)
                      .arg(it.value());
    }

    const auto runtimeRangesUnsorted = readX64RuntimeFunctionTable(pid, module);
    auto runtimeRanges = runtimeRangesUnsorted;
    std::sort(runtimeRanges.begin(), runtimeRanges.end(),
        [](const X64RuntimeFunctionRange& left, const X64RuntimeFunctionRange& right) {
            return left.beginVa < right.beginVa;
        });
    report << QStringLiteral("");
    report << QStringLiteral("FUNCOES .pdata validas lidas: %1")
                  .arg(static_cast<qulonglong>(runtimeRanges.size()));
    if (runtimeRanges.empty()) {
        report << QStringLiteral("Sem tabela .pdata legivel; nao e possivel atribuir xrefs a limites de funcao.");
        return report.join(QLatin1Char('\n'));
    }

    // Keep the former IW4x NAT RVA only as an unverified data xref anchor.
    // Its section and live value must be explained before assigning it semantics.
    QMap<uintptr_t, QString> ripTargetLabels = targetLabels;
    const uintptr_t legacyNatRva = 0x426830;
    if (legacyNatRva < module.imageSize &&
        module.base <= (std::numeric_limits<uintptr_t>::max)() - legacyNatRva) {
        ripTargetLabels.insert(
            module.base + legacyNatRva,
            QStringLiteral("UNVERIFIED legacy NAT RVA 0x426830 (.data anchor)"));
    }
    const auto references = findX64RipRelativeReferences(
        textBytes, textBase, ripTargetLabels, 8000);
    report << QStringLiteral("REFERENCIAS RIP-RELATIVAS A STRINGS CANDIDATAS E ANCHOR NAT LEGADO: %1")
                  .arg(static_cast<qulonglong>(references.size()));

    QMap<qulonglong, std::vector<X64RipReference>> candidateFunctions;
    size_t referencesWithoutFunction = 0;
    size_t omittedCandidateFunctions = 0;
    for (const auto& reference : references) {
        const auto upper = std::upper_bound(
            runtimeRanges.begin(), runtimeRanges.end(), reference.instructionAddress,
            [](uintptr_t address, const X64RuntimeFunctionRange& range) {
                return address < range.beginVa;
            });
        if (upper == runtimeRanges.begin()) {
            ++referencesWithoutFunction;
            continue;
        }
        const auto found = upper - 1;
        if (reference.instructionAddress < found->beginVa ||
            reference.instructionAddress >= found->endVa) {
            ++referencesWithoutFunction;
            continue;
        }

        const qulonglong functionKey = static_cast<qulonglong>(found->beginVa);
        if (!candidateFunctions.contains(functionKey) &&
            candidateFunctions.size() >= 512) {
            ++omittedCandidateFunctions;
            continue;
        }
        auto& functionReferences = candidateFunctions[functionKey];
        if (functionReferences.size() < 48)
            functionReferences.push_back(reference);
    }

    struct RankedFunctionCandidate {
        qulonglong functionStart = 0;
        int priority = 0;
        size_t referenceCount = 0;
        QStringList reasons;
    };
    const auto labelPriority = [](const QString& label) {
        const QString lower = label.toLower();
        int score = 0;
        if (lower.contains(QStringLiteral("opennat")) ||
            lower.contains(QStringLiteral("open nat")))
            score += 160;
        if (lower.contains(QStringLiteral("legacy nat")))
            score += 90;
        if (lower.contains(QStringLiteral("migrat")))
            score += 120;
        if (lower.contains(QStringLiteral("hostquit")))
            score += 70;
        if (lower.contains(QStringLiteral("timeout")))
            score += 45;
        if (lower.contains(QStringLiteral("host")))
            score += 35;
        if (lower.contains(QStringLiteral("party")))
            score += 20;
        if (lower.contains(QStringLiteral("lobby")))
            score += 8;
        if (lower.startsWith(QStringLiteral("xstart")) ||
            lower.startsWith(QStringLiteral("xstop")) ||
            lower.startsWith(QStringLiteral("xparty")))
            score += 12;
        return score;
    };

    QVector<RankedFunctionCandidate> rankedCandidates;
    rankedCandidates.reserve(static_cast<int>(candidateFunctions.size()));
    for (auto it = candidateFunctions.cbegin(); it != candidateFunctions.cend(); ++it) {
        RankedFunctionCandidate candidate;
        candidate.functionStart = it.key();
        candidate.referenceCount = it.value().size();
        int bestReferencePriority = 0;
        for (const auto& reference : it.value()) {
            const QString label = ripTargetLabels.value(reference.targetAddress);
            const int score = labelPriority(label);
            bestReferencePriority = (std::max)(bestReferencePriority, score);
            if (score >= 35 && !candidate.reasons.contains(label))
                candidate.reasons.append(label);
        }
        // Prefer the strongest semantic signal first; reference count is only
        // a tie-breaker so a generic party-registration routine cannot outrank
        // a function that explicitly references NAT or migration state.
        candidate.priority = bestReferencePriority * 100 +
            static_cast<int>((std::min)(candidate.referenceCount, size_t{99}));
        rankedCandidates.append(std::move(candidate));
    }
    std::sort(rankedCandidates.begin(), rankedCandidates.end(),
        [](const RankedFunctionCandidate& left, const RankedFunctionCandidate& right) {
            if (left.priority != right.priority)
                return left.priority > right.priority;
            if (left.referenceCount != right.referenceCount)
                return left.referenceCount > right.referenceCount;
            return left.functionStart < right.functionStart;
        });

    report << QStringLiteral("FUNCOES CANDIDATAS ASSOCIADAS A .pdata: %1")
                  .arg(candidateFunctions.size());
    report << QStringLiteral("Referencias sem funcao .pdata: %1 | funcoes nao armazenadas pelo limite: %2")
                  .arg(static_cast<qulonglong>(referencesWithoutFunction))
                  .arg(static_cast<qulonglong>(omittedCandidateFunctions));
    report << QStringLiteral("Ordenacao: prioridade semantica de OpenNAT/migracao/host/timeout/party, depois quantidade de referencias.");
    constexpr size_t kMaximumReportedCandidateFunctions = 80;
    report << QStringLiteral("Funcoes detalhadas: %1 de %2")
                  .arg(static_cast<qulonglong>((std::min)(
                       static_cast<size_t>(rankedCandidates.size()),
                       kMaximumReportedCandidateFunctions)))
                  .arg(static_cast<qulonglong>(rankedCandidates.size()));

    size_t emittedFunctions = 0;
    for (const auto& ranked : rankedCandidates) {
        if (emittedFunctions >= kMaximumReportedCandidateFunctions)
            break;
        const qulonglong functionKey = ranked.functionStart;
        const uintptr_t functionStart = static_cast<uintptr_t>(functionKey);
        const auto it = candidateFunctions.constFind(functionKey);
        if (it == candidateFunctions.cend())
            continue;
        report << QStringLiteral("Prioridade semantica: %1 | XREFs: %2 | motivos: %3")
                      .arg(ranked.priority)
                      .arg(static_cast<qulonglong>(ranked.referenceCount))
                      .arg(ranked.reasons.isEmpty()
                          ? QStringLiteral("(referencias genericas)")
                          : ranked.reasons.join(QStringLiteral(", ")));
        const auto rangeIt = std::lower_bound(
            runtimeRanges.begin(), runtimeRanges.end(), functionStart,
            [](const X64RuntimeFunctionRange& range, uintptr_t address) {
                return range.beginVa < address;
            });
        if (rangeIt == runtimeRanges.end() || rangeIt->beginVa != functionStart)
            continue;

        const size_t functionSize = static_cast<size_t>(rangeIt->endVa - rangeIt->beginVa);
        report << QStringLiteral("");
        report << QStringLiteral("=== FUNCAO CANDIDATA %1 ===")
                      .arg(++emittedFunctions);
        report << QStringLiteral("Inicio: 0x%1 | Fim: 0x%2 | Tamanho: 0x%3 | UNWIND RVA: 0x%4")
                      .arg(static_cast<qulonglong>(rangeIt->beginVa), 0, 16)
                      .arg(static_cast<qulonglong>(rangeIt->endVa), 0, 16)
                      .arg(static_cast<qulonglong>(functionSize), 0, 16)
                      .arg(rangeIt->unwindInfoRva, 0, 16);

        for (const auto& reference : it.value()) {
            report << QStringLiteral("XREF -> %1 | %2")
                           .arg(ripTargetLabels.value(reference.targetAddress))
                          .arg(reference.instruction);
        }

        if (functionSize == 0 || functionSize > 64 * 1024) {
            report << QStringLiteral("Disassembly omitido: tamanho fora do limite de 64 KiB.");
            continue;
        }
        QByteArray functionCode;
        if (!readProcessBytes(pid, rangeIt->beginVa, functionSize, &functionCode)) {
            report << QStringLiteral("Disassembly omitido: falha ao ler a funcao.");
            continue;
        }
        const auto unwind = inspectX64UnwindInfo(pid, module, *rangeIt);
        report << QStringLiteral("UNWIND_INFO: %1%2")
                      .arg(unwind.structurallyValid ? QStringLiteral("valido") : QStringLiteral("invalido/indisponivel"))
                      .arg(unwind.issue.isEmpty() ? QString() : QStringLiteral(" - ") + unwind.issue);
        const auto disassembly = disassembleX64ReadOnly(
            functionCode, rangeIt->beginVa, ripTargetLabels, 18);
        if (!disassembly.available) {
            report << QStringLiteral("Capstone: %1").arg(disassembly.error);
            continue;
        }
        report << QStringLiteral("Instrucoes relevantes decodificadas (%1 bytes, %2 instrucoes):")
                      .arg(static_cast<qulonglong>(disassembly.bytesDecoded))
                      .arg(static_cast<qulonglong>(disassembly.instructionCount));
        for (const QString& line : disassembly.relevantInstructions)
            report << line;
    }

    // Resolve the old hard-coded code locations to their actual .pdata functions.
    // This is diagnostic metadata only; no writes are attempted.
    report << QStringLiteral("");
    report << QStringLiteral("NAT DATA ANCHOR - REFERENCIA ANTIGA, NAO VALIDADA:");
    report << QStringLiteral("RVA 0x426830 | VA 0x%1")
                  .arg(static_cast<qulonglong>(module.base + 0x426830), 0, 16);
    for (const auto& section : sections) {
        const uint64_t sectionEnd =
            static_cast<uint64_t>(section.virtualAddress) + section.mappedSize;
        if (legacyNatRva >= section.virtualAddress && legacyNatRva < sectionEnd) {
            report << QStringLiteral("Secao: %1 | inicio RVA=0x%2 | tamanho mapeado=0x%3 | executavel=%4")
                          .arg(section.name)
                          .arg(section.virtualAddress, 0, 16)
                          .arg(static_cast<qulonglong>(section.mappedSize), 0, 16)
                          .arg((section.characteristics & IMAGE_SCN_MEM_EXECUTE)
                                   ? QStringLiteral("sim") : QStringLiteral("nao"));
            break;
        }
    }
    {
        const uintptr_t natAddress = module.base + legacyNatRva;
        const uintptr_t windowStart = natAddress >= module.base + 32 ? natAddress - 32 : module.base;
        const size_t windowSize = 80;
        QByteArray natWindow;
        if (readProcessBytes(pid, windowStart, windowSize, &natWindow)) {
            QStringList hex;
            for (unsigned char byte : natWindow)
                hex.append(QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0')).toUpper());
            report << QStringLiteral("Janela de dados ao redor do anchor (%1 bytes): %2")
                          .arg(static_cast<qulonglong>(windowSize))
                          .arg(hex.join(QLatin1Char(' ')));
        } else {
            report << QStringLiteral("Janela de dados ao redor do anchor: leitura falhou.");
        }
    }

    report << QStringLiteral("");
    report << QStringLiteral("FUNCOES QUE CONTEM PONTOS IW4x x64 (DIAGNOSTICO SOMENTE LEITURA):");
    const struct LegacyCodeSite {
        const char* name;
        uintptr_t rva;
    } legacyCodeSites[] = {
        {"NET_IsNatPunchReady", 0x1B2500},
        {"Dvar_SetPartyHost call (PartyHost_StartParty)", 0x1122DF},
        {"Dvar_SetPartyHost call (host migration)", 0x111DB8},
        {"Dvar_ClearPartyHost call (Party_StopParty)", 0x10C1DC},
        {"Party migration branch rel32 byte", 0x10EC66},
        {"PartyMigrate_Frame", 0x109A69},
        {"PartyClient_HostTimedOut", 0x10688D},
        {"PartyHost_TimeoutMembers (inlined x64)", 0x110214},
        {"Steam_JoinLobby migration CALL", 0x107310},
        {"Steam_JoinLobby migration branch", 0x10731F}
    };
    for (const auto& site : legacyCodeSites) {
        const uintptr_t address = module.base + site.rva;
        const auto rangeIt = std::find_if(
            runtimeRanges.begin(), runtimeRanges.end(),
            [&](const X64RuntimeFunctionRange& range) {
                return range.beginVa <= address && address < range.endVa;
            });
        report << QStringLiteral("");
        report << QStringLiteral("%1 | RVA=0x%2 | endereco=0x%3")
                      .arg(QString::fromLatin1(site.name))
                      .arg(static_cast<qulonglong>(site.rva), 0, 16)
                      .arg(static_cast<qulonglong>(address), 0, 16);
        if (rangeIt == runtimeRanges.end()) {
            report << QStringLiteral("Nenhuma funcao .pdata contem este endereco (possivel leaf x64); sera mostrada uma janela executavel.");
            if (std::strcmp(site.name, "NET_IsNatPunchReady") == 0) {
                QByteArray leafBytes;
                if (readProcessBytes(pid, address, 32, &leafBytes)) {
                    QStringList hex;
                    for (unsigned char byte : leafBytes)
                        hex.append(QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0')).toUpper());
                    report << QStringLiteral("Janela leaf (32 bytes): %1")
                                  .arg(hex.join(QLatin1Char(' ')));
                    const auto leafDisassembly = disassembleX64ReadOnly(
                        leafBytes, address, ripTargetLabels, 32);
                    if (leafDisassembly.available) {
                        report << QStringLiteral("Capstone leaf: bytes=%1/%2 | instrucoes=%3")
                                      .arg(static_cast<qulonglong>(leafDisassembly.bytesDecoded))
                                      .arg(static_cast<qulonglong>(leafBytes.size()))
                                      .arg(static_cast<qulonglong>(leafDisassembly.instructionCount));
                        for (const QString& line : leafDisassembly.relevantInstructions)
                            report << line;
                    }
                } else {
                    report << QStringLiteral("Falha ao ler a janela leaf de NET_IsNatPunchReady.");
                }
            }
            continue;
        }
        report << QStringLiteral("Funcao .pdata: inicio=0x%1 | fim=0x%2 | tamanho=0x%3 | UNWIND RVA=0x%4")
                      .arg(static_cast<qulonglong>(rangeIt->beginVa), 0, 16)
                      .arg(static_cast<qulonglong>(rangeIt->endVa), 0, 16)
                      .arg(static_cast<qulonglong>(rangeIt->endVa - rangeIt->beginVa), 0, 16)
                      .arg(rangeIt->unwindInfoRva, 0, 16);

        const uintptr_t windowStart = (std::max)(
            rangeIt->beginVa,
            address > rangeIt->beginVa + 48 ? address - 48 : rangeIt->beginVa);
        const uintptr_t windowEnd = (std::min)(rangeIt->endVa, address + 64);
        const size_t windowSize = static_cast<size_t>(windowEnd - windowStart);
        QByteArray windowBytes;
        if (windowSize == 0 || !readProcessBytes(pid, windowStart, windowSize, &windowBytes)) {
            report << QStringLiteral("Janela de bytes ao redor do endereco: falha de leitura.");
            continue;
        }
        QStringList hexBytes;
        for (unsigned char byte : windowBytes)
            hexBytes.append(QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0')).toUpper());
        report << QStringLiteral("Janela de bytes (%1): %2")
                      .arg(static_cast<qulonglong>(windowSize))
                      .arg(hexBytes.join(QLatin1Char(' ')));
        const auto unwind = inspectX64UnwindInfo(pid, module, *rangeIt);
        report << QStringLiteral("UNWIND_INFO: %1%2")
                      .arg(unwind.structurallyValid ? QStringLiteral("valido")
                                                   : QStringLiteral("invalido/indisponivel"))
                      .arg(unwind.issue.isEmpty() ? QString() : QStringLiteral(" - ") + unwind.issue);
        const auto around = disassembleX64ReadOnly(windowBytes, windowStart, ripTargetLabels, 24);
        if (around.available) {
            report << QStringLiteral("Instrucoes de fluxo/RIP na janela:");
            for (const QString& line : around.relevantInstructions)
                report << line;
        } else {
            report << QStringLiteral("Capstone: %1").arg(around.error);
        }
    }

    // Keep the legacy addresses visible for comparison, but never interpret
    // these values as authorized write sites.
    report << QStringLiteral("");
    report << QStringLiteral("PONTOS IW4x x64 (REFERENCIA FONTE; BYTES EM MEMORIA, SOMENTE LEITURA):");
    const struct LegacySite { const char* name; uintptr_t rva; size_t length; } legacySites[] = {
        {"NAT global", 0x426830, 4},
        {"NET_IsNatPunchReady", 0x1B2500, 32},
        {"Dvar_SetPartyHost call (PartyHost_StartParty)", 0x1122DF, 16},
        {"Dvar_SetPartyHost call (host migration)", 0x111DB8, 16},
        {"Dvar_ClearPartyHost call (Party_StopParty)", 0x10C1DC, 16},
        {"Party migration branch rel32 byte", 0x10EC66, 16},
        {"PartyMigrate_Frame", 0x109A69, 16},
        {"PartyClient_HostTimedOut", 0x10688D, 16},
        {"PartyHost_TimeoutMembers (inlined x64)", 0x110214, 16},
        {"Steam_JoinLobby migration CALL", 0x107310, 16},
        {"Steam_JoinLobby migration branch", 0x10731F, 16}
    };
    for (const auto& site : legacySites) {
        QByteArray bytes;
        const uintptr_t address = module.base + site.rva;
        report << QStringLiteral("%1 | RVA=0x%2 | VA=0x%3")
                      .arg(QString::fromLatin1(site.name))
                      .arg(static_cast<qulonglong>(site.rva), 0, 16)
                      .arg(static_cast<qulonglong>(address), 0, 16);
        if (site.rva >= module.imageSize ||
            site.length > module.imageSize - site.rva ||
            !readProcessBytes(pid, address, site.length, &bytes)) {
            report << QStringLiteral("  bytes: indisponiveis");
        } else {
            QStringList hex;
            for (unsigned char byte : bytes)
                hex.append(QStringLiteral("%1").arg(byte, 2, 16, QLatin1Char('0')).toUpper());
            report << QStringLiteral("  bytes: %1").arg(hex.join(QLatin1Char(' ')));
        }
    }

    report << QStringLiteral("");
    report << QStringLiteral("RESULTADO: scan concluido sem escrita. Candidatas exigem revisao semantica; xrefs de strings nao provam funcao NAT/migracao.");
    return report.join(QLatin1Char('\n'));
}


}  // namespace

class MainWindow final : public QMainWindow {
public:
    explicit MainWindow(bool offlineTest = false) {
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

        // Interface principal: controles operacionais, sem botoes de teste/sondas internas.
        auto* gameRow = new QHBoxLayout();
        gameLabel_ = new QLabel(QStringLiteral("Jogo: detectando MW2 ou MW3 Steam x64..."));
        gameLabel_->setWordWrap(true);
        autoCaptureCheck_ = new QCheckBox(QStringLiteral("Captura automatica"));
        autoCaptureCheck_->setChecked(true);
        gameRow->addWidget(gameLabel_, 1);
        auto* manageRoom = new QPushButton(QStringLiteral("Minha sala MW3"));
        gameRow->addWidget(manageRoom);
        mw3host::wire(manageRoom, this);
        gameRow->addWidget(autoCaptureCheck_);
        layout->addLayout(gameRow);

        auto* adapterRow = new QHBoxLayout();
        adapterRow->addWidget(new QLabel(QStringLiteral("Interface de rede:")));
        adapters_ = new QComboBox();
        adapters_->setMinimumWidth(360);
        adapters_->setToolTip(QStringLiteral(
            "Interface Npcap identificada como Realtek. A captura utiliza somente a interface selecionada."));
        adapterRow->addWidget(adapters_, 1);
        refreshButton_ = new QPushButton(QStringLiteral("Atualizar interfaces"));
        adapterRow->addWidget(refreshButton_);
        layout->addLayout(adapterRow);

        auto* actions = new QHBoxLayout();
        startButton_ = new QPushButton(QStringLiteral("Iniciar captura"));
        stopButton_ = new QPushButton(QStringLiteral("Parar captura"));
        stopButton_->setEnabled(false);
        diagnosticButton_ = new QPushButton(QStringLiteral("Diagnóstico"));
        diagnosticButton_->setToolTip(QStringLiteral(
            "Um único menu reúne relatório do jogo atual, captura ampla com PCAP e consulta OOB compatível com IW4x."));
        exportButton_ = new QPushButton(QStringLiteral("Exportar jogadores CSV"));
        actions->addWidget(startButton_);
        actions->addWidget(stopButton_);
        actions->addWidget(diagnosticButton_);
        actions->addStretch();
        actions->addWidget(exportButton_);
        layout->addLayout(actions);

        // Mantido oculto: recebe habilitação interna quando um diagnóstico de roster fica disponível.
        copyPartyDiagnosticButton_ = new QPushButton(QStringLiteral("Copiar diagnóstico dos jogadores"), root);
        copyPartyDiagnosticButton_->hide();
        copyPartyDiagnosticButton_->setEnabled(false);

        processNameEdit_ = new QLineEdit(QStringLiteral("iw4mp.exe"));
        processNameEdit_->hide();
        offsetEdit_ = new QLineEdit(QStringLiteral("—"));
        offsetEdit_->hide();
        patternEdit_ = new QLineEdit(defaultAobFor(GameKind::MW2), root);
        patternEdit_->hide();

        auto* hostBox = new QGroupBox(QStringLiteral("ELEGIBILIDADE DO CANDIDATO LOCAL — MW2"));
        auto* hostLayout = new QHBoxLayout(hostBox);
        forceHostButton_ = new QPushButton(QStringLiteral("Permitir loopback MW2 (experimental)"));
        forceHostButton_->setCheckable(true);
        forceHostButton_->setEnabled(false);
        forceHostButton_->setMinimumHeight(38);
        forceHostButton_->setToolTip(QStringLiteral(
            "Aplica um patch reversível de um byte que ignora as comparações restantes quando o primeiro octeto é 127. "
            "Na prática, esse teste passa a aceitar toda a faixa IPv4 127.0.0.0/8."));
        forceHostStatus_ = new QLabel(QStringLiteral(
            "Modo experimental e limitado: ao encontrar o primeiro octeto 127, o patch pula os testes dos outros três octetos. "
            "Assim, libera toda a faixa 127.0.0.0/8 nesse filtro; não altera a pontuação da eleição nem garante o host."));
        forceHostStatus_->setWordWrap(true);
        hostLayout->addWidget(forceHostButton_);
        hostLayout->addWidget(forceHostStatus_, 1);
        layout->addWidget(hostBox);
        mw2Controls_ = hostBox;
        hostBox->hide();

        localRoster_ = new QPlainTextEdit(root);
        localRoster_->setReadOnly(true);
        localRoster_->setMaximumHeight(144);
        localRoster_->setMinimumHeight(80);
        localRoster_->setStyleSheet(QStringLiteral("background:#172235; padding:6px; color:#b4ecdd;"));
        localRoster_->hide();
        layout->addWidget(localRoster_);

        search_ = new QLineEdit();
        search_->setPlaceholderText(QStringLiteral("Filtrar jogadores..."));
        layout->addWidget(search_);

        table_ = new QTableWidget(0, 4);
        table_->setHorizontalHeaderLabels(
            {QStringLiteral("Nickname / endpoint"), QStringLiteral("IP"), QStringLiteral("Porta"),
             QStringLiteral("Host")});
        table_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
        table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        table_->setSelectionMode(QAbstractItemView::SingleSelection);
        table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table_->setAlternatingRowColors(true);
        table_->setSortingEnabled(true);
        layout->addWidget(table_, 1);

        status_ = new QLabel(QStringLiteral("Pronto — aguardando MW2 ou MW3 Steam."));
        layout->addWidget(status_);
        setCentralWidget(root);

        connect(refreshButton_, &QPushButton::clicked, this, [this] {
            loadAdapters();
            autoCaptureAttemptedPid_ = 0;
            manualCaptureStopSuppressed_ = false;
            monitorGameProcess();
        });
        connect(startButton_, &QPushButton::clicked, this, [this] { startCapture(false); });
        connect(stopButton_, &QPushButton::clicked, this, [this] {
            if (roomDiagnosticMode_)
                finishRoomDiagnostic();
            else
                stopCapture(true);
        });
        connect(diagnosticButton_, &QPushButton::clicked, this,
                [this] { showDiagnosticsMenu(); });
        connect(autoCaptureCheck_, &QCheckBox::toggled, this, [this](bool enabled) {
            manualCaptureStopSuppressed_ = false;
            autoCaptureAttemptedPid_ = 0;
            if (!enabled && roomDiagnosticMode_)
                finishRoomDiagnostic();
            else if (!enabled && running_)
                stopCapture(false);
            else if (enabled)
                monitorGameProcess();
        });
        connect(exportButton_, &QPushButton::clicked, this, [this] { exportCsv(); });
        connect(forceHostButton_, &QPushButton::toggled, this, [this](bool on) {
            if (on) startForceHost(); else stopForceHost();
        });
        connect(search_, &QLineEdit::textChanged, this, [this] { filterRows(); });

        if (offlineTest) return;
        loadAdapters();
        monitorGameProcess();

        // Monitora o processo continuamente para iniciar a captura antes
        // de o primeiro partystate (0x?8) do lobby ser perdido.
        gameMonitorTimer_ = new QTimer(this);
        connect(gameMonitorTimer_, &QTimer::timeout, this,
                [this] { monitorGameProcess(); });
        connect(gameMonitorTimer_, &QTimer::timeout, this, [this] { refreshMw3Roster(); });
        gameMonitorTimer_->start(1500);

        telemetryTimer_ = new QTimer(this);
        telemetryTimer_->setInterval(250);
        connect(telemetryTimer_, &QTimer::timeout, this, [this] { updateTelemetryCollection(); });
    }

    bool testRosterUi(QString* failure) {
        if (!mw3host::testPanel(failure)) return false;
        const auto fail = [failure](const QString& why) {
            *failure = QStringLiteral("Roster UI: ") + why;
            return false;
        };
        showLocalList({QStringLiteral("Lua"), QStringLiteral("Lua")}, QStringLiteral("log local"));
        search_->setText(QStringLiteral("ZZZ"));
        if (localReport().count(QStringLiteral("  - [—] \"Lua\"")) != 2 ||
            !localReport().contains(QStringLiteral("log local")) || !csvText().contains(QStringLiteral("Lua")))
            return fail(QStringLiteral("offline list report lost source or duplicate names"));
        resetPlayerSessionUi();
        if (!search_->text().isEmpty() || !localReport().isEmpty())
            return fail(QStringLiteral("offline list or search leaked into game"));
        updateDetectedGameUi(GameKind::MW3, QStringLiteral("offline"));
        roomTotals_.observe(3074, 3075, true, false, false);
        roomTotals_.observe(51000, 3074, true, false, false);
        roomTotals_.observe(3074, 3074, false, true, false);
        roomTotals_.observe(5000, 6000, false, false, true);
        auto reversed = roomTotals_;
        reversed.observe(3075, 3074, false, true, false);
        reversed.observe(3074, 51000, false, true, false);
        reversed.observe(3074, 3075, false, false, false);
        reversed.observe(3075, 3074, true, true, false);
        if (reversed.localOnly != 2 || reversed.remoteOnly != 2 || reversed.unknownSide != 2 ||
            reversed.oneSide != 6 || reversed.bothSides != 1 || reversed.matching() != 7 ||
            reversed.local3074Remote3075 != 2 || reversed.udp != 8 || reversed.empty != 1 ||
            reversed.noLocalEnd != 2 || reversed.twoLocalEnds != 1)
            return fail(QStringLiteral("MW3 local and remote port direction"));
        mw3diag::Comparison check;
        if (check.pattern() != mw3diag::Pattern::Insufficient)
            return fail(QStringLiteral("MW3 empty traffic"));
        check.add({12, 0, 200, 0});
        if (check.pattern() != mw3diag::Pattern::Insufficient)
            return fail(QStringLiteral("MW3 one-way traffic"));
        check.add({5, 10, 300, 400});
        if (check.pattern() != mw3diag::Pattern::Split)
            return fail(QStringLiteral("MW3 different leaders"));
        check.add({12, 15, 350, 500}, true);
        if (check.pattern() != mw3diag::Pattern::Split || check.alternativePort())
            return fail(QStringLiteral("MW3 tie"));
        check.add({13, 16, 400, 450}, true);
        if (check.pattern() != mw3diag::Pattern::Packets || !check.alternativePort())
            return fail(QStringLiteral("MW3 bytes differ"));
        check.add({18, 25, 500, 700});
        if (check.pattern() != mw3diag::Pattern::PacketsAndBytes || check.alternativePort())
            return fail(QStringLiteral("MW3 shared maxima"));
        mw3diag::Comparison tiny;
        tiny.add({2, 1, 200, 100}, true);
        if (tiny.hasLeader() || tiny.alternativePort())
            return fail(QStringLiteral("MW3 tiny sample produced a host signal"));
        auto& history = stats_[QStringLiteral("test")].local3074;
        history.alternativePort = true;
        history.add(10, true, 100);
        history.add(10, false, 50);
        history.add(10, true, 100);
        if (history.recent(24).sent != 2 || history.recent(25).sent != 0 ||
            history.recent(9).received != 0 || history.whole.receivedBytes != 50)
            return fail(QStringLiteral("MW3 sliding window"));
        history.add(25, false, 80);
        history.add(10, true, 100); // delayed sample cannot erase second 25
        history.add(26, false, 80);
        if (history.recent(25).receivedBytes != 80 || history.recent(25).sent != 0 ||
            !buildRoomDiagnosticReport().contains(QStringLiteral("captura inteira | mesmo líder em pacotes e bytes | porta remota alternativa")) ||
            !buildRoomDiagnosticReport().contains(QStringLiteral("Force Host não confirmado")))
            return fail(QStringLiteral("MW3 rotation and host summary"));
        stats_.clear();
        const auto beforeStop = captureGeneration_.load();
        QMetaObject::invokeMethod(&mw3PacketEvents_, [this, beforeStop] {
            if (captureGeneration_.load() != beforeStop) return;
            auto& queued = stats_[QStringLiteral("queued")].local3074;
            const auto now = QDateTime::currentSecsSinceEpoch();
            for (int i = 0; i < 3; ++i) {
                queued.add(now, true, 100);
                queued.add(now, false, 80);
            }
        }, Qt::QueuedConnection);
        running_ = true; // No device or worker is opened by this offline case.
        stopCapture(false);
        if (running_ || mw3StoppedSecond_ < 0 || captureGeneration_.load() == beforeStop ||
            !trafficPattern(true).hasLeader() || !trafficPattern(false).hasLeader())
            return fail(QStringLiteral("MW3 stop lost queued events"));
        mw3StoppedSecond_ = 12;
        if (trafficPattern(true).hasLeader() || !trafficPattern(false).hasLeader())
            return fail(QStringLiteral("MW3 frozen time or lifetime totals"));
        mw3StoppedSecond_ = -1;
        stats_.clear();
        const auto mw3Report = buildRoomDiagnosticReport();
        if (!mw3Report.startsWith(QStringLiteral("MW3 (iw5mp.exe)")) ||
            !mw3Report.contains(QStringLiteral("captura ampla: 4 | porta 3074: 3 | uma ponta: 2 | ambas: 1")) ||
            !mw3Report.contains(QStringLiteral("só local 1 | só remota 1 | ambas 1 | lado indeterminado 0")) ||
            !mw3Report.contains(QStringLiteral("3074 local e 3075 remota 1")) ||
            !mw3Report.contains(QStringLiteral("sem ponta local 1 | duas pontas locais 0 | sem dados 1")) ||
            !mw3Report.contains(QStringLiteral("captura inteira | dados insuficientes")) ||
            mw3Report.contains(QStringLiteral("porta remota alternativa")) ||
            !mw3Report.contains(QStringLiteral("NAT aberto e UDP 3074 aberta")) ||
            mw3Report.contains(QStringLiteral("IW4x")) ||
            mw3Report.contains(QStringLiteral("partystate")) ||
            !mw3Report.contains(QStringLiteral("\nHost da partida: nao confirmado\n")) ||
            !mw3Report.contains(QStringLiteral("\nTOTAIS: ")))
            return fail(QStringLiteral("incorrect MW3 diagnostic or missing newlines"));
        if (!mw3diag::testPeriods()) return fail(QStringLiteral("MW3 period boundaries or counts"));
        auto& synthetic = stats_[QStringLiteral("fixture")];
        for (const qint64 when : {100, 117}) {
            for (int i = 0; i < 4; ++i) {
                recordMw3Sample(synthetic, when, true, 90, false);
                recordMw3Sample(synthetic, when, false, 120, false);
            }
        }
        recordMw3Sample(synthetic, 200, true, 10, false);
        refreshMw3Label();
        const auto segments = buildRoomDiagnosticReport();
        if (!segments.contains(QStringLiteral("Períodos com tráfego nos dois sentidos | 2")) ||
            !segments.contains(QStringLiteral("Mesma conexão dominante do período anterior")) ||
            !segments.contains(QStringLiteral("Conexão dominante | enviados 4 | recebidos 4")) ||
            !gameLabel_->text().contains(QStringLiteral("Última atividade bidirecional")) ||
            gameLabel_->text().contains(QStringLiteral("Host provável")))
            return fail(QStringLiteral("MW3 idle summary or historical host shown as active"));
        resetPlayerSessionUi();
        if (activity_.snapshot().recorded || nextOrdinal_)
            return fail(QStringLiteral("MW3 historical data survived a session change"));
        const QString ip = QStringLiteral("192.0.2.15");
        showPendingEndpoint(ip, 3001);
        showPendingEndpoint(ip, 3001);
        showLocalList({QStringLiteral("Lobo Azul"), QStringLiteral("Lobo Azul")}, QStringLiteral("log local"));
        const auto csv = csvText();
        if (!buildRoomDiagnosticReport().contains(localList_.title()) ||
            buildRoomDiagnosticReport().contains(QStringLiteral("Lobo Azul")) ||
            table_->rowCount() != 1 || !isPendingRow(0) || localRoster_->isHidden() ||
            !mw2Controls_->isHidden() || csv.contains(QString::fromUtf8(kMw3PeerPendingIdentity)) ||
            csv.count(QStringLiteral("\"Lobo Azul\",,,,\"log local\"")) != 2 ||
            !csv.contains(QStringLiteral("\"\",\"192.0.2.15\",\"3001\",\"\"")))
            return fail(QStringLiteral("pending identity, duplicate endpoint or local name linked to traffic"));
        showLocalList({QStringLiteral("Luna"), QStringLiteral("Sol")}, QStringLiteral("log local"));
        search_->setText(QStringLiteral("LUN"));
        if (localRoster_->toPlainText().contains(QStringLiteral("Sol")) ||
            !localRoster_->toPlainText().contains(QStringLiteral("Luna")) ||
            !csvText().contains(QStringLiteral("Sol")))
            return fail(QStringLiteral("filtering must not change the export"));
        search_->clear();
        QTemporaryDir folder(QDir::temp().filePath(QStringLiteral("mw3-ui-XXXXXX")));
        if (!folder.isValid()) return fail(folder.errorString());
        clearLocalList();
        rosterSource_ = folder.filePath(QStringLiteral("test.log"));
        const auto writeSample = [this](const QByteArray& bytes) {
            QSaveFile file(rosterSource_);
            if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size() || !file.commit())
                return false;
            refreshMw3Roster();
            return true;
        };
        if (!writeSample("J;abc;1;Lua") || localList_.names != QStringList{QStringLiteral("Lua")} ||
            !writeSample("J;abc;1;Lua\nQ;abc;1") || localList_.imported.isValid() ||
            !writeSample("J;abc;1;Lua\nQ;abc;1;Lua\nJ;xyz;2;Sol") ||
            localList_.names != QStringList{QStringLiteral("Sol")} ||
            !QFile::remove(rosterSource_))
            return fail(QStringLiteral("failed to recover from partial server log"));
        refreshMw3Roster();
        if (localList_.imported.isValid() || !writeSample("J;xyz;3;Cris") ||
            localList_.names != QStringList{QStringLiteral("Cris")})
            return fail(QStringLiteral("failed to recover from log rotation"));
        // Same byte length and timestamp as the prior log, but different contents.
        const auto modified = QFileInfo(rosterSource_).lastModified();
        QFile replaced(rosterSource_);
        if (!replaced.open(QIODevice::WriteOnly | QIODevice::Truncate) ||
            replaced.write("J;xyz;3;Luna") != 12 || !replaced.flush() ||
            !replaced.setFileTime(modified, QFileDevice::FileModificationTime))
            return fail(QStringLiteral("unable to stage same-size log replacement"));
        replaced.close();
        refreshMw3Roster();
        if (localList_.names != QStringList{QStringLiteral("Luna")})
            return fail(QStringLiteral("log replacement was not detected"));
        const auto timestamp = localList_.imported;
        refreshMw3Roster();
        if (localList_.imported != timestamp)
            return fail(QStringLiteral("unchanged log advanced timestamp"));
        clearLocalList();
        autoStatePath_ = folder.filePath(QStringLiteral("state.json"));
        stateStart_ = QDateTime::currentDateTimeUtc().addSecs(-1);
        const auto publish = [this](const QByteArray& data) {
            QSaveFile file(autoStatePath_);
            if (!file.open(QIODevice::WriteOnly) || file.write(data) != data.size() || !file.commit())
                return false;
            refreshMw3Roster();
            return true;
        };
        const QByteArray first = R"({"success":true,"players":[{"name":"^1Lua"},{"name":"Sol","host":true}]})";
        if (!publish(first) || !localReport().contains(QStringLiteral("[HOST] \"Sol\"")) ||
            !csvText().contains(QStringLiteral("\"Sol\",,,HOST,")) ||
            buildRoomDiagnosticReport().contains(QStringLiteral("Sol")) ||
            localList_.names.size() != 2 || localList_.names.first() != QStringLiteral("Lua") ||
            !publish(R"({"success":true,"players":[{"name":"Lua","host":true}]})") ||
            !localRoster_->toPlainText().contains(QStringLiteral("[HOST] \"Lua\"")) ||
            localReport().contains(QStringLiteral("Sol")) || !publish("{") || localList_.imported.isValid() ||
            !publish(first) || localList_.hostIndex != 1)
            return fail(QStringLiteral("MW3 state refresh, migration, departure or partial write"));
        if (!publish(R"({"success":true,"players":[{"name":"[HOST] Lua"},{"name":"Sol","host":true}]})") ||
            localList_.entry(0).startsWith(QStringLiteral("[HOST]")) ||
            !localList_.entry(1).startsWith(QStringLiteral("[HOST]")) ||
            !publish(R"({"success":true,"players":[]})") || sourceState_ != mw3source::State::Empty ||
            !publish("{") || sourceState_ != mw3source::State::Invalid ||
            !QFile::remove(autoStatePath_)) return fail(QStringLiteral("MW3 status or role label"));
        refreshMw3Roster();
        if (sourceState_ != mw3source::State::Missing || !publish(first) ||
            sourceState_ != mw3source::State::Ready) return fail(QStringLiteral("MW3 recovery after file removal"));
        stateStart_ = QDateTime::currentDateTimeUtc().addSecs(5);
        refreshMw3Roster();
        if (localList_.imported.isValid() || csvText().contains(QStringLiteral("Lua")))
            return fail(QStringLiteral("stale lobby carried into new session"));
        rosterSource_ = autoStatePath_;
        stateFile_ = true;
        refreshMw3Roster();
        if (sourceState_ != mw3source::State::PriorSession || localList_.imported.isValid())
            return fail(QStringLiteral("manually selected file predates monitored game"));
        const auto now = QDateTime::currentDateTimeUtc();
        if (mw3source::checkDate(now.addSecs(-31), now.addSecs(-60), now) != mw3source::State::Expired ||
            mw3source::checkDate(now.addSecs(-30), now.addSecs(-60), now) != mw3source::State::Ready ||
            mw3source::checkDate(now.addSecs(2), now.addSecs(-60), now) != mw3source::State::FutureDate)
            return fail(QStringLiteral("MW3 source time boundaries"));
        mw3source::Retry retry;
        if (retry.due(0)) return fail(QStringLiteral("retry before failure"));
        qint64 tick = 0;
        for (const int delay : {3000, 6000, 12000}) {
            retry.failed(tick);
            tick += delay;
            if (retry.due(tick-1) || !retry.due(tick)) return fail(QStringLiteral("MW3 retry delay"));
        }
        retry.failed(tick);
        if (retry.due(tick+60000)) return fail(QStringLiteral("MW3 exceeded retry limit"));
        const auto fakeExe = autoStatePath_; // only its parent directory is used
        if (mw3source::inspectDemoDirectory(fakeExe, now, now) != mw3source::Demo::NoDirectory ||
            !QDir(folder.path()).mkpath(QStringLiteral("main/demo"))) return fail(QStringLiteral("demo missing"));
        QFile demo(folder.filePath(QStringLiteral("main/demo/test.demo")));
        if (!demo.open(QIODevice::WriteOnly) || demo.write("test") != 4) return fail(demo.errorString());
        demo.close();
        const auto modifiedDemo = QFileInfo(demo).lastModified().toUTC();
        if (mw3source::inspectDemoDirectory(fakeExe, modifiedDemo, modifiedDemo) != mw3source::Demo::Recent ||
            mw3source::inspectDemoDirectory(fakeExe, modifiedDemo.addSecs(1), modifiedDemo.addSecs(2)) != mw3source::Demo::NoRecent)
            return fail(QStringLiteral("MW3 replay timestamp"));
        clearLocalList();
        gameRoot_ = folder.path();
        stateStart_ = QDateTime::currentDateTimeUtc().addSecs(-2);
        QSaveFile currentLog(folder.filePath(QStringLiteral("main/games_mp.log")));
        const QByteArray current = "InitGame: \\sv_hostname\\Casa\\mapname\\mp_alpha\\g_gametype\\war\nJ;A;2;Lua\n";
        if (!QFile::remove(autoStatePath_) || !currentLog.open(QIODevice::WriteOnly) ||
            currentLog.write(current) != current.size() || !currentLog.commit())
            return fail(QStringLiteral("MW3 automatic log setup"));
        refreshMw3Roster();
        if (!localRoster_->toPlainText().contains(QStringLiteral("Servidor: Casa")) ||
            !localReport().contains(QStringLiteral("Mapa: mp_alpha")) ||
            !localReport().contains(QStringLiteral("Modo: war")) || localList_.hostIndex >= 0 ||
            !publish(first) || !rosterContext_.isEmpty() || localList_.hostIndex != 1)
            return fail(QStringLiteral("MW3 automatic log context or JSON priority"));
        if (!QFile::remove(autoStatePath_) || !QFile::remove(currentLog.fileName()))
            return fail(QStringLiteral("MW3 Steam fixture setup"));
        QFile steamFixture(folder.filePath(QStringLiteral("synthetic-steam.log")));
        const auto appendSteam = [&](const QByteArray& sample) {
            if (!steamFixture.open(QIODevice::Append)) return false;
            const bool written = steamFixture.write(sample) == sample.size();
            steamFixture.close();
            refreshMw3Roster();
            return written;
        };
        const QByteArray members =
            "0001 iw5mp.exe:04 > IClientMatchmaking::GetNumLobbyMembers( [L:1:1], ) = 1,\r\n"
            "0002 iw5mp.exe:04 > IClientMatchmaking::GetLobbyMemberByIndex( [L:1:1], 0, ) = [U:1:9],\r\n";
        const QByteArray nick =
            "0003 iw5mp.exe:04 > IClientFriends::GetFriendPersonaName( [U:1:9], ) = \"Alba\",\r\n";
        if (!appendSteam(members + nick)) return fail(QStringLiteral("MW3 Steam seed"));
        beginSteamRoster(steamFixture.fileName());
        refreshMw3Roster();
        if (localList_.imported.isValid() || !appendSteam(members) || localList_.imported.isValid() ||
            !buildRoomDiagnosticReport().contains(QStringLiteral("lista incompleta de membros")) ||
            !gameLabel_->text().contains(QStringLiteral("posições 1/1 | nicks 0/1")))
            return fail(QStringLiteral("MW3 Steam stale or partial list"));
        if (!appendSteam(nick) || !showingSteam_ || localList_.names != QStringList{QStringLiteral("Alba")} ||
            !localRoster_->toPlainText().contains(QStringLiteral("Alba")) || localList_.hostIndex >= 0 ||
            !buildRoomDiagnosticReport().contains(QStringLiteral("Nomes disponíveis na lista: 1")) ||
            buildRoomDiagnosticReport().contains(QStringLiteral("Alba")))
            return fail(QStringLiteral("MW3 Steam fallback or diagnostic privacy"));
        if (!publish(R"({"success":true,"players":[]})") || showingSteam_ || !localList_.names.isEmpty() ||
            !publish(first) || localList_.hostIndex != 1 || !QFile::remove(autoStatePath_))
            return fail(QStringLiteral("MW3 Steam overrode an explicit roster"));
        refreshMw3Roster();
        if (!showingSteam_ || !appendSteam("0004 iw5mp.exe:04 > IClientMatchmaking::LeaveLobby( [L:1:1], ) = void,\r\n") ||
            showingSteam_ || localList_.imported.isValid() || csvText().contains(QStringLiteral("Alba")))
            return fail(QStringLiteral("MW3 Steam stale name after leave"));
        resetPlayerSessionUi();
        if (mw3Totals().udp || !autoStatePath_.isEmpty() || !gameRoot_.isEmpty() ||
            !localReader_.loadedPath.isEmpty() || !rosterContext_.isEmpty())
            return fail(QStringLiteral("MW3 state carried into MW2"));
        updateDetectedGameUi(GameKind::MW2, QStringLiteral("offline"));
        const auto mw2Report = buildRoomDiagnosticReport();
        if (!mw2Report.startsWith(QStringLiteral("MW2 (iw4mp.exe)")) ||
            !mw2Report.contains(QStringLiteral("\nHost no cabecalho partystate: ")) ||
            !mw2Report.contains(QStringLiteral("\nTOTAIS: ")))
            return fail(QStringLiteral("missing MW2 diagnostic fields"));
        if (table_->rowCount() || !rosterSource_.isEmpty() || !localList_.names.isEmpty() || !localRoster_->isHidden() ||
            mw2Controls_->isHidden() || csvText() != QStringLiteral("Nickname,IP,Porta,Host\n"))
            return fail(QStringLiteral("session state leaked between games"));
        for (int i = 1; i <= 12; ++i) {
            PartyPlayerInfo player;
            player.steamId = i;
            player.name = QStringLiteral("Nome %1").arg(i);
            if (i <= 10) {
                player.externalIp = ip;
                player.externalPort = 3001;
            }
            upsertPartyPlayerRow(player, {});
            upsertPartyPlayerRow(player, {});
        }
        if (table_->rowCount() != 12 || csvText().count(ip) != 10)
            return fail(QStringLiteral("repeat or missing endpoint changed roster count"));
        return true;
    }

    ~MainWindow() override {
        stopTelemetryCollection();
        stopForceHost();
        stopMw2SteamNatMigrationPattern();
        stopCapture(false);
    }

private:
    GameKind game_{GameKind::Unknown};
    QLabel* gameLabel_{};
    QGroupBox* mw2Controls_{};
    QPlainTextEdit* localRoster_{};
    quint64 localListGeneration_ = 0;
    mw3diag::Totals roomTotals_;
    mw3diag::PeriodLog activity_;
    std::uint64_t nextOrdinal_ = 0;
    // A dedicated receiver allows flushing only pending MW3 samples at stop.
    QObject mw3PacketEvents_;
    qint64 mw3StoppedSecond_ = -1;
    mw3list::Snapshot localList_;
    QString rosterSource_;
    QString autoStatePath_;
    QString gameRoot_;
    mw3local::Reader localReader_;
    steamview::Tail steamTail_;
    QElapsedTimer steamClock_;
    QString steamSummary_;
    bool showingSteam_ = false;

    void beginSteamRoster(const QString& path) {
        steamTail_.begin(path);
        steamClock_.start();
        steamSummary_ = steamTail_.summary({});
    }

    void appendRosterStatus(QStringList& report) const {
        report << QStringLiteral("Lista de jogadores: ") + mw3source::describe(sourceState_);
        report << QStringLiteral("Nomes disponíveis na lista: %1").arg(localList_.names.size());
        report << QStringLiteral("Leitor Steam | ") +
            (steamSummary_.isEmpty() ? QStringLiteral("monitor inativo") : steamSummary_);
    }
    QString rosterContext_;
    QDateTime stateStart_;
    bool stateFile_ = false;
    mw3source::State sourceState_ = mw3source::State::Idle;
    QDateTime sourceUpdated_;
    mw3source::Retry captureRetry_;
    QByteArray lastRosterDigest_;
    QPushButton* detectButton_{};
    QCheckBox* autoCaptureCheck_{};
    QTimer* gameMonitorTimer_{};
    QComboBox* adapters_{};
    QPushButton *refreshButton_{}, *startButton_{}, *stopButton_{}, *memNickButton_{};
    QPushButton *blockButton_{}, *unblockButton_{}, *exportButton_{}, *diagnosticButton_{};
    QPushButton *copyPartyDiagnosticButton_{};
    QPushButton *forceHostButton_{}, *scanButton_{}, *forceHostXrefButton_{};
    QPushButton* steamNatMigrationButton_{};
    QPushButton* natMigrationScanButton_{};
    QLabel* natMigrationScanStatus_{};
    QString lastNatMigrationScanReport_;
    QLabel* steamNatMigrationStatus_{};
    DWORD steamNatMigrationProcessId_ = 0;
    uintptr_t steamNatMigrationModuleBase_ = 0;
    std::vector<Mw2SteamSavedPatch> steamOwnedNatMigrationPatches_;
    QPushButton *legacyDiagnosticButton_{};
    QPushButton *iw4xDediGuideButton_{}, *generateReportButton_{}, *saveReportButton_{};
    QLineEdit *search_{}, *processNameEdit_{}, *offsetEdit_{}, *patternEdit_{};
    QSpinBox* forceValueSpin_{};
    QCheckBox* usePointerPlus12_{};
    QLabel *status_{}, *forceHostStatus_{};
    QPushButton *monitorStartButton_{}, *monitorStopButton_{};
    QLabel *monitorElapsedLabel_{}, *monitorStateLabel_{}, *monitorDetailsLabel_{};
    QTimer* telemetryTimer_{};
    QElapsedTimer telemetryElapsed_;
    QFile telemetryLogFile_;
    qint64 telemetryLastWrittenSecond_ = -1;
    quint64 telemetryRecordCount_ = 0;
    QTableWidget* table_{};

    pcap_t* captureHandle_{};
    pcap_dumper_t* roomDiagnosticDumper_{};
    QString roomDiagnosticCapturePath_;
    bool roomDiagnosticMode_ = false;
    bool roomFlushOk_ = false;
    QSet<QString> localIPv4_;
    int captureLinkType_ = DLT_EN10MB;
    QMap<QString, Ipv4FragmentAssembly> fragmentCache_;
    std::thread captureThread_;
    std::atomic_bool running_{false};
    // Invalidates queued UI updates when a capture session stops/restarts.
    std::atomic<quint64> captureGeneration_{0};
    DWORD monitoredProcessId_ = 0;
    DWORD forceHostProcessId_ = 0;
    mutable std::mutex gameUdpPortsMutex_;
    QSet<quint16> activeGameUdpPorts_;
    DWORD udpPortsProcessId_ = 0;
    DWORD autoCaptureAttemptedPid_ = 0;
    bool manualCaptureStopSuppressed_ = false;
    bool partySessionActive_ = false;
    qint64 partySessionStartedAtMs_ = 0;
    qint64 lastPartystateAtMs_ = 0;
    QSet<QString> blocked_;
    QMap<QString, EndpointStats> stats_;
    QList<PartyPlayerInfo> lastPartyPlayers_;
    qint64 trafficCaptureStartedAtMs_ = 0;
    QString hostIp_;
    QString hostInternalIp_;
    quint16 hostPort_ = 0;
    quint16 hostInternalPort_ = 0;
    quint64 lobbyId_ = 0;
    QStringList memoryNicks_;

    QString lastForceHostReport_;
    QString lastPartyDiagnosticReport_;

    void detectAndApplyGame() {
        monitorGameProcess();
    }

    void updateDetectedGameUi(GameKind detected, const QString& proc) {
        game_ = detected;
        mw2Controls_->setVisible(game_ == GameKind::MW2);
        if (game_ == GameKind::MW2) {
            gameLabel_->setText(QStringLiteral("Jogo: MW2 Steam (iw4mp.exe) | portas 28960+ / 30000+"));
            processNameEdit_->setText(QStringLiteral("iw4mp.exe"));
        } else if (game_ == GameKind::MW3) {
            refreshMw3Label();
            processNameEdit_->setText(QStringLiteral("iw5mp.exe"));
        } else {
            gameLabel_->setText(QStringLiteral("Jogo: nao detectado - abra MW2 ou MW3"));
        }
        status_->setText(game_ == GameKind::Unknown
                             ? QStringLiteral("Aguardando iw4mp.exe Steam ou iw5mp.exe...")
                             : QStringLiteral("Jogo detectado: %1").arg(proc));
    }

    void resetPlayerSessionUi() {
        clearLocalList();
        autoStatePath_.clear();
        gameRoot_.clear();
        stateStart_ = QDateTime();
        captureRetry_ = {};
        roomTotals_ = {};
        activity_ = {};
        nextOrdinal_ = 0;
        mw3StoppedSecond_ = -1;
        search_->clear();
        extractPlayersMw2saStyle(nullptr, 0, true);
        fragmentCache_.clear();
        stats_.clear();
        lastPartyPlayers_.clear();
        trafficCaptureStartedAtMs_ = 0;
        if (table_)
            table_->setRowCount(0);
        hostIp_.clear();
        hostInternalIp_.clear();
        hostPort_ = 0;
        hostInternalPort_ = 0;
        lobbyId_ = 0;
        partySessionActive_ = false;
        partySessionStartedAtMs_ = 0;
        lastPartystateAtMs_ = 0;
        lastPartyDiagnosticReport_.clear();
        if (copyPartyDiagnosticButton_)
            copyPartyDiagnosticButton_->setEnabled(false);
    }

    void monitorGameProcess() {
        QString proc;
        const GameKind detected = detectGame(&proc);
        DWORD pid = 0;
        if (detected == GameKind::MW2 || detected == GameKind::MW3)
            pid = findProcessId(proc);

        if (detected == GameKind::Unknown || pid == 0) {
            std::lock_guard<std::mutex> lock(gameUdpPortsMutex_);
            activeGameUdpPorts_.clear();
            udpPortsProcessId_ = 0;
        } else {
            QSet<quint16> discoveredPorts;
            if (queryProcessOwnedUdpPorts(pid, &discoveredPorts)) {
                std::lock_guard<std::mutex> lock(gameUdpPortsMutex_);
                activeGameUdpPorts_ = discoveredPorts;
                udpPortsProcessId_ = pid;
            } else {
                // A failed owner-table query must not keep ports from an older
                // socket set for the same PID; known game ranges remain fallback.
                std::lock_guard<std::mutex> lock(gameUdpPortsMutex_);
                activeGameUdpPorts_.clear();
                udpPortsProcessId_ = pid;
            }
        }

        const bool isRetailMw2Process =
            detected == GameKind::MW2 &&
            proc.compare(QStringLiteral("iw4mp.exe"), Qt::CaseInsensitive) == 0;
        // O patch de candidato MW2 só é habilitado para o processo alvo conhecido.
        forceHostButton_->setEnabled(
            mw2fh::kSteamX64HostCandidatePatchValidated &&
            isRetailMw2Process && pid != 0);

        const auto steamProcessIs64 = isRetailMw2Process && pid != 0
            ? processIs64Bit(pid) : std::optional<bool>{};
        if (steamNatMigrationButton_) {
            const bool restorationPending = steamNatMigrationProcessId_ != 0;
            const bool profileCandidate = isRetailMw2Process && pid != 0 &&
                steamProcessIs64 && *steamProcessIs64;
            // IW4x x64 and this Steam image now have direct code-layout evidence
            // (PartyHost_Frame signature and the +0x10EC66 pre-image). The runtime
            // still enforces the exact SHA-256 and every patch-site pre-image.
            // A estratégia copiada como referência do IW4x não pode ser aplicada ao Steam
            // apenas por coincidência de assinatura/bytes. Manter disponível somente
            // o botão de rollback quando este próprio app tiver patches pendentes.
            steamNatMigrationButton_->setEnabled(restorationPending);
            if (!restorationPending && steamNatMigrationStatus_) {
                if (profileCandidate && steamNatMigrationProcessId_ == 0) {
                    steamNatMigrationStatus_->setText(QStringLiteral(
                        "MW2 Steam x64 detectado (PID %1). Perfil pronto para validar SHA-256 e todos os bytes antes de qualquer escrita.")
                        .arg(pid));
                } else if (isRetailMw2Process && (!steamProcessIs64 || !*steamProcessIs64)) {
                    steamNatMigrationStatus_->setText(QStringLiteral(
                        "iw4mp.exe detectado (PID %1), mas a arquitetura x64 nao foi confirmada.")
                        .arg(pid));
                } else if (detected == GameKind::MW2) {
                    steamNatMigrationStatus_->setText(QStringLiteral(
                        "O perfil exige o iw4mp.exe original da Steam."));
                } else {
                    steamNatMigrationStatus_->setText(QStringLiteral(
                        "Aguardando iw4mp.exe Steam x64."));
                }
            }
        }

        if (detected == GameKind::Unknown || pid == 0) {
            if (forceHostProcessId_ != 0)
                stopForceHost();
            if (steamNatMigrationProcessId_ != 0)
                stopMw2SteamNatMigrationPattern();
            if (forceHostButton_)
                forceHostButton_->setEnabled(false);
            if (roomDiagnosticMode_)
                finishRoomDiagnostic(false);
            else if (running_ || captureThread_.joinable())
                stopCapture(false);
            if (monitoredProcessId_ != 0 || game_ != GameKind::Unknown) {
                resetPlayerSessionUi();
                monitoredProcessId_ = 0;
                autoCaptureAttemptedPid_ = 0;
                manualCaptureStopSuppressed_ = false;
                updateDetectedGameUi(GameKind::Unknown, QString());
                status_->setText(QStringLiteral("Jogo encerrado; captura e sessao do lobby finalizadas."));
            } else if (game_ == GameKind::Unknown) {
                gameLabel_->setText(QStringLiteral("Jogo: aguardando MW2 ou MW3 Steam x64"));
                if (!running_)
                    status_->setText(QStringLiteral("Aguardando MW2 ou MW3 Steam. A captura iniciara automaticamente."));
            }
            return;
        }

        if (detected != game_ || pid != monitoredProcessId_) {
            if (forceHostProcessId_ != 0)
                stopForceHost();
            if (steamNatMigrationProcessId_ != 0)
                stopMw2SteamNatMigrationPattern();
            if (roomDiagnosticMode_)
                finishRoomDiagnostic(false);
            else if (running_ || captureThread_.joinable())
                stopCapture(false);
            resetPlayerSessionUi();
            monitoredProcessId_ = pid;
            autoCaptureAttemptedPid_ = 0;
            manualCaptureStopSuppressed_ = false;
            updateDetectedGameUi(detected, proc);
            if (detected == GameKind::MW3) {
                stateStart_ = QDateTime::currentDateTimeUtc();
                beginSteamRoster(steamview::knownLog());
                const auto executable = processImagePath(pid);
                if (!executable.isEmpty()) gameRoot_ = QFileInfo(executable).absolutePath();
                autoStatePath_ = QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("mw3/state.json"));
            }
        }

        if (detected == GameKind::MW2 && autoCaptureCheck_ &&
            autoCaptureCheck_->isChecked() && !running_ &&
            !manualCaptureStopSuppressed_ && autoCaptureAttemptedPid_ != pid) {
            autoCaptureAttemptedPid_ = pid;
            startCapture(true);
        } else if (detected == GameKind::MW3 && autoCaptureCheck_ &&
                   autoCaptureCheck_->isChecked() && !running_ && !captureThread_.joinable() &&
                   !manualCaptureStopSuppressed_ && !roomDiagnosticMode_) {
            const auto now = QDateTime::currentMSecsSinceEpoch();
            const bool first = autoCaptureAttemptedPid_ != pid;
            if (!first && !captureRetry_.due(now)) return;
            if (first) captureRetry_ = {};
            else loadAdapters();
            autoCaptureAttemptedPid_ = pid;
            startCapture(true);
            if (trafficCaptureStartedAtMs_ == 0 && !running_ && !captureThread_.joinable())
                captureRetry_.failed(QDateTime::currentMSecsSinceEpoch());
        }
    }

    void loadAdapters() {
        const QString previousDevice = adapters_->currentData().toString();
        adapters_->clear();
        if (!ensureNpcapRuntime()) {
            status_->setText(QStringLiteral("Npcap nao instalado: instale o runtime para capturar."));
            startButton_->setEnabled(false);
            return;
        }

        char errbuf[PCAP_ERRBUF_SIZE]{};
        pcap_if_t* all = nullptr;
        if (pcap_findalldevs(&all, errbuf) == -1) {
            status_->setText(QStringLiteral("Falha ao listar interfaces Npcap: %1")
                .arg(QString::fromLocal8Bit(errbuf)));
            startButton_->setEnabled(false);
            return;
        }

        const QMap<QString, QString> windowsAdapters = getWindowsAdapterDescriptions();
        for (pcap_if_t* d = all; d; d = d->next) {
            if (!isRealtekNpcapDevice(d, windowsAdapters))
                continue;
            const QString desc = realtekNpcapDisplayName(d, windowsAdapters);
            adapters_->addItem(desc, QString::fromLocal8Bit(d->name));
        }
        pcap_freealldevs(all);

        if (!previousDevice.isEmpty()) {
            const int previousIndex = adapters_->findData(previousDevice);
            if (previousIndex >= 0)
                adapters_->setCurrentIndex(previousIndex);
        }

        const int realtekCount = adapters_->count();
        startButton_->setEnabled(realtekCount > 0);
        refreshButton_->setEnabled(!running_);
        if (realtekCount == 0) {
            status_->setText(QStringLiteral(
                "Nenhuma interface Realtek foi identificada pelo Npcap/Windows. "
                "Verifique o driver Realtek e atualize a lista."));
        } else {
            status_->setText(QStringLiteral(
                "Filtro Realtek ativo: %1 interface(s) disponivel(is). "
                "As demais interfaces estao ocultas.")
                .arg(realtekCount));
        }
    }

    static void appendMw3PortSummary(QStringList& report, const mw3diag::Totals& totals) {
        report << QStringLiteral("UDP 3074 | só local %1 | só remota %2 | ambas %3 | lado indeterminado %4")
            .arg(totals.localOnly).arg(totals.remoteOnly).arg(totals.bothSides).arg(totals.unknownSide);
        report << QStringLiteral("Do total só local, 3074 local e 3075 remota %1").arg(totals.local3074Remote3075);
        report << QStringLiteral("Interface inteira | sem ponta local %1 | duas pontas locais %2 | sem dados %3")
            .arg(totals.noLocalEnd).arg(totals.twoLocalEnds).arg(totals.empty);
        report << QStringLiteral("A direção usa o IPv4 da interface. Contagens sem dados podem incluir qualquer direção.");
        report << QStringLiteral("A captura UDP não registra as chamadas locais de lobby da Steam.");
    }

    void recordMw3Sample(EndpointStats& row, qint64 second, bool outgoing,
                         quint64 bytes, bool alternative) {
        if (!row.captureOrdinal) row.captureOrdinal = ++nextOrdinal_;
        row.local3074.alternativePort = alternative;
        row.local3074.add(second, outgoing, bytes);
        activity_.add(second, row.captureOrdinal, alternative, outgoing, bytes);
    }

    mw3diag::Comparison trafficPattern(bool recent) const {
        mw3diag::Comparison comparison;
        const auto now = mw3StoppedSecond_ >= 0 ? mw3StoppedSecond_ : QDateTime::currentSecsSinceEpoch();
        for (const auto& row : stats_) {
            const auto& h = row.local3074;
            comparison.add(recent ? h.recent(now) : h.whole, h.alternativePort);
        }
        return comparison;
    }

    static QString describeTraffic(const mw3diag::Comparison& result) {
        if (result.pattern() == mw3diag::Pattern::Insufficient)
            return QStringLiteral("dados insuficientes");
        if (!result.hasLeader()) return QStringLiteral("empate ou líderes diferentes");
        auto summary = result.pattern() == mw3diag::Pattern::PacketsAndBytes
            ? QStringLiteral("mesmo líder em pacotes e bytes")
            : QStringLiteral("mesmo líder em pacotes, bytes divergentes ou empatados");
        summary += result.alternativePort()
            ? QStringLiteral(" | porta remota alternativa | Force Host não confirmado")
            : QStringLiteral(" | porta remota 3074");
        return summary;
    }

    static QString periodTime(qint64 second) {
        return QDateTime::fromSecsSinceEpoch(second).toString(QStringLiteral("HH:mm:ss"));
    }

    void appendMw3Periods(QStringList& report) const {
        const auto history = activity_.snapshot();
        auto number = history.recorded - history.periods.size();
        report << QStringLiteral("Períodos com tráfego nos dois sentidos | %1").arg(history.recorded);
        if (number)
            report << QStringLiteral("Exibindo os 12 períodos mais recentes.");
        if (history.late)
            report << QStringLiteral("Pacotes atrasados incluídos só no total da captura | %1").arg(history.late);
        if (history.periods.empty()) return;
        report << QStringLiteral("UDP 3074 local | pausa de %1 s separa períodos | mínimo de 3 pacotes por sentido na mesma conexão")
            .arg(mw3diag::PeriodLog::gap);
        report << QStringLiteral("Os intervalos mostram atividade de rede. Uma pausa pode ocorrer dentro da mesma sala.");
        for (const auto& segment : history.periods) {
            report << QStringLiteral("Período %1 | %2 a %3 | enviados %4 | recebidos %5")
                .arg(++number).arg(periodTime(segment.first), periodTime(segment.last))
                .arg(segment.total.sent).arg(segment.total.received);
            report << QStringLiteral("  ") + describeTraffic(segment.comparison);
            if (!segment.comparison.hasLeader()) continue;
            report << QStringLiteral("  Conexão dominante | enviados %1 | recebidos %2 | bytes enviados %3 | bytes recebidos %4")
                .arg(segment.leader.sent).arg(segment.leader.received)
                .arg(segment.leader.sentBytes).arg(segment.leader.receivedBytes);
            if (segment.sameLeader)
                report << QStringLiteral("  Mesma conexão dominante do período anterior.");
        }
    }

    void appendMw3TrafficSummary(QStringList& report) const {
        report << QStringLiteral("Regra de host por tráfego | maior envio e recebimento na UDP 3074 local");
        report << QStringLiteral("Últimos 15 s | ") + describeTraffic(trafficPattern(true));
        report << QStringLiteral("Na captura inteira | ") + describeTraffic(trafficPattern(false));
        appendMw3Periods(report);
        report << QStringLiteral("Critérios locais de elegibilidade | NAT aberto e UDP 3074 aberta");
        bool bound = false;
        {
            std::lock_guard<std::mutex> lock(gameUdpPortsMutex_);
            bound = monitoredProcessId_ && udpPortsProcessId_ == monitoredProcessId_ &&
                    activeGameUdpPorts_.contains(3074);
        }
        report << (bound ? QStringLiteral("UDP 3074 vinculada ao processo local do MW3")
                         : QStringLiteral("Vínculo da UDP 3074 ao processo local do MW3 não observado"));
        report << QStringLiteral("NAT e acesso externo à porta | não medidos");
    }

    QString buildRoomDiagnosticReport() const {
        QStringList report;
        const QString gameName = game_ == GameKind::MW3 ? QStringLiteral("MW3 (iw5mp.exe)")
            : game_ == GameKind::MW2 ? QStringLiteral("MW2 (iw4mp.exe)")
                                     : QStringLiteral("Jogo nao identificado");
        report << gameName + QStringLiteral(" - DIAGNOSTICO DE SALA (CAPTURA UDP AMPLA)");
        report << QStringLiteral("Versao do aplicativo: %1").arg(QString::fromLatin1(MW2_LOBBY_ADMIN_GIT_COMMIT));
        report << QStringLiteral("Modo: somente leitura; nenhuma memoria do jogo foi alterada.");
        report << QStringLiteral("Filtro de captura: UDP IPv4, sem restricao por porta de jogo.");
        report << QStringLiteral("A captura ampla pode incluir outros aplicativos. A tabela exclui datagramas sem dados.");
        report << QStringLiteral("O volume de trafego nao comprova o uso de Force Host.");
        report << QStringLiteral("Inicio: %1").arg(
            trafficCaptureStartedAtMs_ > 0
                ? QDateTime::fromMSecsSinceEpoch(trafficCaptureStartedAtMs_).toString(Qt::ISODate)
                : QStringLiteral("(indisponivel)"));
        report << QStringLiteral("Fim: %1").arg(QDateTime::currentDateTime().toString(Qt::ISODate));
        report << QStringLiteral("IPv4 locais da interface: %1").arg(
            localIPv4_.isEmpty() ? QStringLiteral("(nao identificados)")
                                 : QStringList(localIPv4_.values()).join(QStringLiteral(", ")));
        report << QStringLiteral("Endpoints remotos observados: %1").arg(stats_.size());
        if (game_ == GameKind::MW2) {
            report << QStringLiteral("Lobby ID (se anunciado por partystate): 0x%1")
                          .arg(lobbyId_, 0, 16);
            report << QStringLiteral("Host no cabecalho partystate: %1").arg(
                !hostIp_.isEmpty() && hostPort_ != 0
                    ? QStringLiteral("%1:%2").arg(hostIp_).arg(hostPort_)
                    : QStringLiteral("(nao identificado por partystate)"));
            report << QStringLiteral("Host interno no cabecalho: %1").arg(
                !hostInternalIp_.isEmpty() && hostInternalPort_ != 0
                    ? QStringLiteral("%1:%2").arg(hostInternalIp_).arg(hostInternalPort_)
                    : QStringLiteral("(nao identificado por partystate)"));
            report << QStringLiteral("Partystate recente: %1").arg(
                lastPartystateAtMs_ > 0
                    ? QDateTime::fromMSecsSinceEpoch(lastPartystateAtMs_).toString(Qt::ISODate)
                    : QStringLiteral("nao observado"));
        } else {
            report << QStringLiteral("Host da partida: nao confirmado");
            report << QStringLiteral("Os dados UDP nao confirmam nomes, servidor ou dono da sala.");
            if (game_ == GameKind::MW3) {
                report << QStringLiteral("UDP válidos na captura ampla: %1 | porta 3074: %2 | uma ponta: %3 | ambas: %4")
                    .arg(roomTotals_.udp).arg(roomTotals_.matching()).arg(roomTotals_.oneSide).arg(roomTotals_.bothSides);
                appendMw3PortSummary(report, roomTotals_);
                appendMw3TrafficSummary(report);
                appendRosterStatus(report);
                report << QStringLiteral("Totais da interface, inclusive datagramas vazios e tráfego de outros aplicativos.");
                if (localList_.imported.isValid()) report << localList_.title(false);
            }
        }
        report << QStringLiteral("");
        report << QStringLiteral("ENDPOINTS UDP (IP:PORTA REMOTO):");
        report << QStringLiteral("Endpoint | Enviados | Recebidos | Bytes enviados | Bytes recebidos | Nick conhecido | OOB enviados | OOB recebidos | Playlist protobuf/hash");
        auto summarizeOob = [](const QMap<QString, quint64>& commands) {
            QStringList values;
            for (auto it = commands.cbegin(); it != commands.cend(); ++it)
                values << QStringLiteral("%1=%2").arg(it.key()).arg(it.value());
            return values.isEmpty() ? QStringLiteral("-") : values.join(QStringLiteral(", "));
        };
        auto summarizePlaylist = [](const EndpointStats& value) {
            if (value.playlistResponsePackets == 0)
                return QStringLiteral("-");
            return QStringLiteral("pacotes=%1, hash_ok=%2, divergente=%3, protobuf_invalido=%4, comp=%5B, esperado=0x%6, calculado=0x%7, %8")
                .arg(value.playlistResponsePackets)
                .arg(value.playlistHashMatches)
                .arg(value.playlistHashMismatches)
                .arg(value.playlistDecodeFailures)
                .arg(value.lastPlaylistCompressedBytes)
                .arg(value.lastPlaylistExpectedHash, 8, 16, QLatin1Char('0'))
                .arg(value.lastPlaylistComputedHash, 8, 16, QLatin1Char('0'))
                .arg(value.lastPlaylistStatus);
        };
        quint64 totalSent = 0, totalReceived = 0, totalBytesSent = 0, totalBytesReceived = 0;
        for (auto it = stats_.constBegin(); it != stats_.constEnd(); ++it) {
            const EndpointStats& value = it.value();
            report << QStringLiteral("%1 | %2 | %3 | %4 | %5 | %6 | %7 | %8 | %9")
                .arg(it.key())
                .arg(value.packetsSent)
                .arg(value.packetsReceived)
                .arg(value.bytesSent)
                .arg(value.bytesReceived)
                .arg(value.nick.isEmpty() ? QStringLiteral("(nao identificado)") : value.nick)
                .arg(summarizeOob(value.oobCommandsSent))
                .arg(summarizeOob(value.oobCommandsReceived))
                .arg(summarizePlaylist(value));
            totalSent += value.packetsSent;
            totalReceived += value.packetsReceived;
            totalBytesSent += value.bytesSent;
            totalBytesReceived += value.bytesReceived;
        }
        report << QStringLiteral("");
        report << QStringLiteral("TOTAIS: enviados=%1 | recebidos=%2 | bytes enviados=%3 | bytes recebidos=%4")
            .arg(totalSent).arg(totalReceived).arg(totalBytesSent).arg(totalBytesReceived);
        report << QStringLiteral("");
        report << QStringLiteral("INTERPRETACAO:");
        report << QStringLiteral("- A captura inclui UDP IPv4 em portas variaveis; nao pressupoe 28960, 3000 ou 3001.");
        report << QStringLiteral("- IP:porta representa o endpoint observado pelo seu computador, possivelmente apos NAT.");
        report << QStringLiteral("- Maior volume de trafego nao prova, isoladamente, que um endpoint seja o host.");
        report << QStringLiteral("- O roster e o host so sao marcados quando os dados do protocolo fornecem evidencia suficiente.");
        if (game_ == GameKind::MW2) {
            report << QStringLiteral("- playlistResponse e analisado apenas como protobuf/hash: hash Jenkins e calculado sobre o buffer comprimido; o programa nao solicita playlist, nao valida senha e nao injeta a playlist no jogo.");
            report << QStringLiteral("- CUIDADO COM PCAP: no fluxo IW4x, getplaylist carrega a senha no corpo OOB UDP; o PCAP bruto pode conter essa senha. Restrinja o acesso ao arquivo e sanitize-o antes de compartilhar.");
            report << QStringLiteral("- A validacao do hash nao comprova que o payload descomprimido e uma playlist semantica valida; o IW4x executa adicionalmente zlib inflate e Playlist_ParsePlaylists.");
        } else {
            report << QStringLiteral("- Preserve o PCAP em local privado. Ele pode conter dados de outras aplicacoes.");
        }
        report << QStringLiteral("- O PCAP salvo contem os pacotes capturados na interface selecionada e pode ser aberto no Wireshark.");
        return report.join(QLatin1Char('\n'));
    }

    QString bestObservedIw4xEndpoint() const {
        QString bestEndpoint;
        quint64 bestScore = 0;
        for (auto it = stats_.constBegin(); it != stats_.constEnd(); ++it) {
            const EndpointStats& value = it.value();
            if (value.packetsSent < 20 || value.packetsReceived < 20 ||
                value.bytesReceived < 8192)
                continue;
            const quint64 score = value.bytesReceived * 2 + value.bytesSent;
            if (score > bestScore) {
                bestScore = score;
                bestEndpoint = it.key();
            }
        }
        return bestEndpoint;
    }

    void queryIw4xHostStatus() {
        bool accepted = false;
        const QString suggestedEndpoint = bestObservedIw4xEndpoint();
        const QString endpointText = QInputDialog::getText(
            this, QStringLiteral("Consultar endpoint OOB (teste de protocolo)"),
            QStringLiteral("Endpoint remoto IPv4:porta (a porta e variavel):"),
            QLineEdit::Normal, suggestedEndpoint, &accepted).trimmed();
        if (!accepted || endpointText.isEmpty())
            return;

        const qsizetype separator = endpointText.lastIndexOf(QLatin1Char(':'));
        if (separator <= 0 || separator == endpointText.size() - 1) {
            QMessageBox::warning(this, QStringLiteral("Endpoint invalido"),
                QStringLiteral("Informe o endpoint no formato IP:PORTA, por exemplo 103.137.15.3:30014."));
            return;
        }

        const QString ipText = endpointText.left(separator).trimmed();
        bool portOk = false;
        const uint portValue = endpointText.mid(separator + 1).toUInt(&portOk);
        in_addr parsedAddress{};
        const QByteArray ipBytes = ipText.toLatin1();
        if (!portOk || portValue == 0 || portValue > 65535 ||
            inet_pton(AF_INET, ipBytes.constData(), &parsedAddress) != 1) {
            QMessageBox::warning(this, QStringLiteral("Endpoint invalido"),
                QStringLiteral("O IP deve ser IPv4 valido e a porta deve estar entre 1 e 65535."));
            return;
        }

        diagnosticButton_->setEnabled(false);
        status_->setText(QStringLiteral("Consultando getinfo/getstatus em %1...").arg(endpointText));
        QApplication::setOverrideCursor(Qt::WaitCursor);

        QStringList report;
        report << QStringLiteral("MW2 / IW4x x64 - CONSULTA OOB getinfo + getstatus");
        report << QStringLiteral("Modo: consulta de metadados publicos; nenhuma memoria do jogo foi lida ou alterada.");
        report << QStringLiteral("Destino consultado: %1").arg(endpointText);
        report << QStringLiteral("Porta remota tratada como variavel; nao foi assumida a porta 28960.");

        WSADATA wsaData{};
        const int startupResult = WSAStartup(MAKEWORD(2, 2), &wsaData);
        if (startupResult != 0) {
            report << QStringLiteral("ERRO: WSAStartup falhou (%1).").arg(startupResult);
        } else {
            SOCKET querySocket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            if (querySocket == INVALID_SOCKET) {
                report << QStringLiteral("ERRO: socket UDP falhou (Winsock %1).").arg(WSAGetLastError());
            } else {
                sockaddr_in target{};
                target.sin_family = AF_INET;
                target.sin_port = htons(static_cast<u_short>(portValue));
                target.sin_addr = parsedAddress;

                const QByteArray challenge = QCryptographicHash::hash(
                    QByteArray::number(QDateTime::currentMSecsSinceEpoch()) +
                        QByteArray::number(GetCurrentProcessId()),
                    QCryptographicHash::Sha256).toHex().left(12);
                const QByteArray prefix = QByteArray::fromHex("ffffffff");
                const QByteArray getInfo = prefix + QByteArray("getinfo\n") + challenge;
                const QByteArray getStatus = prefix + QByteArray("getstatus\n") + challenge;
                const int sentInfo = sendto(querySocket, getInfo.constData(),
                    static_cast<int>(getInfo.size()), 0,
                    reinterpret_cast<const sockaddr*>(&target), sizeof(target));
                const int sentStatus = sendto(querySocket, getStatus.constData(),
                    static_cast<int>(getStatus.size()), 0,
                    reinterpret_cast<const sockaddr*>(&target), sizeof(target));

                report << QStringLiteral("getinfo enviado: %1")
                    .arg(sentInfo == getInfo.size() ? QStringLiteral("sim") : QStringLiteral("nao"));
                report << QStringLiteral("getstatus enviado: %1")
                    .arg(sentStatus == getStatus.size() ? QStringLiteral("sim") : QStringLiteral("nao"));

                bool gotInfo = false;
                bool gotStatus = false;
                QMap<QString, QString> infoFields;
                QMap<QString, QString> statusFields;
                QList<Iw4xStatusPlayer> players;
                QStringList rawResponses;
                QMap<QString, int> observedCommands;
                int datagramsFromEndpoint = 0;
                int datagramsFromOtherEndpoints = 0;
                int nonOobDatagrams = 0;
                int challengeMismatches = 0;
                int unexpectedOobCommands = 0;
                QElapsedTimer waitTimer;
                waitTimer.start();

                while (waitTimer.elapsed() < 3000 && (!gotInfo || !gotStatus)) {
                    fd_set readSet;
                    FD_ZERO(&readSet);
                    FD_SET(querySocket, &readSet);
                    timeval timeout{};
                    timeout.tv_sec = 0;
                    timeout.tv_usec = 200000;
                    const int ready = select(0, &readSet, nullptr, nullptr, &timeout);
                    if (ready == SOCKET_ERROR) {
                        report << QStringLiteral("ERRO: select Winsock falhou (%1).").arg(WSAGetLastError());
                        break;
                    }
                    if (ready == 0)
                        continue;

                    char buffer[65536]{};
                    sockaddr_in sender{};
                    int senderLength = sizeof(sender);
                    const int received = recvfrom(querySocket, buffer, sizeof(buffer), 0,
                        reinterpret_cast<sockaddr*>(&sender), &senderLength);
                    if (received <= 0)
                        continue;
                    if (sender.sin_addr.s_addr != target.sin_addr.s_addr ||
                        sender.sin_port != target.sin_port) {
                        ++datagramsFromOtherEndpoints;
                        continue;
                    }
                    ++datagramsFromEndpoint;

                    const QByteArray packet(buffer, received);
                    QString command;
                    QByteArray body;
                    if (!parseIw4xOobDatagram(packet, &command, &body)) {
                        ++nonOobDatagrams;
                        continue;
                    }
                    ++observedCommands[command];

                    if (command == QLatin1String("infoResponse")) {
                        const auto fields = parseIw4xInfoString(body);
                        if (fields.value(QStringLiteral("challenge")).toLatin1() != challenge) {
                            ++challengeMismatches;
                            continue;
                        }
                        infoFields = fields;
                        gotInfo = true;
                        rawResponses << QStringLiteral("infoResponse:\n%1")
                            .arg(QString::fromUtf8(body).trimmed());
                    } else if (command == QLatin1String("statusResponse")) {
                        const auto fields = parseIw4xInfoString(body);
                        if (fields.value(QStringLiteral("challenge")).toLatin1() != challenge) {
                            ++challengeMismatches;
                            continue;
                        }
                        statusFields = fields;
                        players = parseIw4xStatusPlayers(body);
                        gotStatus = true;
                        rawResponses << QStringLiteral("statusResponse:\n%1")
                            .arg(QString::fromUtf8(body).trimmed());
                    } else {
                        ++unexpectedOobCommands;
                    }
                }

                closesocket(querySocket);
                report << QStringLiteral("Resposta getinfo: %1").arg(gotInfo ? QStringLiteral("recebida e challenge validado") : QStringLiteral("nao recebida"));
                report << QStringLiteral("Resposta getstatus: %1").arg(gotStatus ? QStringLiteral("recebida e challenge validado") : QStringLiteral("nao recebida"));
                report << QStringLiteral("Datagramas recebidos do endpoint consultado: %1").arg(datagramsFromEndpoint);
                report << QStringLiteral("Datagramas recebidos de outros endpoints (ignorados): %1").arg(datagramsFromOtherEndpoints);
                report << QStringLiteral("Datagramas do endpoint sem cabecalho OOB valido: %1").arg(nonOobDatagrams);
                report << QStringLiteral("Respostas com challenge diferente/ausente: %1").arg(challengeMismatches);
                report << QStringLiteral("Outros comandos OOB recebidos: %1").arg(unexpectedOobCommands);
                if (!observedCommands.isEmpty()) {
                    QStringList commandSummary;
                    for (auto it = observedCommands.cbegin(); it != observedCommands.cend(); ++it)
                        commandSummary << QStringLiteral("%1=%2").arg(it.key()).arg(it.value());
                    report << QStringLiteral("Comandos OOB observados: %1").arg(commandSummary.join(QStringLiteral(", ")));
                }

                auto field = [](const QMap<QString, QString>& values,
                                const QString& key, const QString& fallbackKey = QString()) {
                    const QString primary = values.value(key);
                    return !primary.isEmpty() ? primary : values.value(fallbackKey);
                };
                auto serverField = [&](const QString& key) {
                    const QString fromInfo = infoFields.value(key);
                    return !fromInfo.isEmpty() ? fromInfo : statusFields.value(key);
                };

                const QString hostname = field(infoFields, QStringLiteral("hostname"),
                                                QStringLiteral("sv_hostname"));
                if (!hostname.isEmpty())
                    report << QStringLiteral("Hostname informado pelo endpoint: %1").arg(hostname);
                const QString xuid = infoFields.value(QStringLiteral("xuid"));
                if (!xuid.isEmpty())
                    report << QStringLiteral("XUID do processo host (getinfo): %1").arg(xuid);
                const QString mapname = field(infoFields, QStringLiteral("mapname"),
                                               QStringLiteral("ui_mapname"));
                const QString gametype = field(infoFields, QStringLiteral("gametype"),
                                                QStringLiteral("g_gametype"));
                if (!mapname.isEmpty())
                    report << QStringLiteral("Mapa: %1").arg(mapname);
                if (!gametype.isEmpty())
                    report << QStringLiteral("Modo de jogo: %1").arg(gametype);

                const QString matchTypeFromInfo = infoFields.value(QStringLiteral("matchtype"));
                const QString matchTypeFromStatus = statusFields.value(QStringLiteral("matchtype"));
                if (!matchTypeFromInfo.isEmpty())
                    report << QStringLiteral("matchtype em infoResponse: %1").arg(matchTypeFromInfo);
                if (!matchTypeFromStatus.isEmpty())
                    report << QStringLiteral("matchtype em statusResponse: %1").arg(matchTypeFromStatus);
                if (!matchTypeFromInfo.isEmpty() && !matchTypeFromStatus.isEmpty() &&
                    matchTypeFromInfo != matchTypeFromStatus) {
                    report << QStringLiteral(
                        "DIFERENCA ENTRE HANDLERS: infoResponse usa Party::getInfo (matchtype de handshake); "
                        "statusResponse usa ServerInfo::GetInfo (metadados de status). Preservando ambos.");
                }

                const QString matchTypeText = !matchTypeFromInfo.isEmpty()
                    ? matchTypeFromInfo : matchTypeFromStatus;
                iw4x_reference::MatchType matchType = iw4x_reference::MatchType::NoMatch;
                if (iw4x_reference::parseMatchType(matchTypeText.toStdString(), &matchType)) {
                    const auto matchInfo = iw4x_reference::matchTypeInfo(matchType);
                    report << QStringLiteral("MATCHTYPE IW4x: %1 (%2)")
                        .arg(QString::fromLatin1(matchInfo.label), matchTypeText);
                    report << QStringLiteral("Fluxo de entrada declarado pelo IW4x: %1")
                        .arg(QString::fromLatin1(matchInfo.joinFlowLabel));
                    if (!matchInfo.joinable)
                        report << QStringLiteral("RESULTADO: o endpoint informa que nao ha partida/party disponivel para conexao.");
                } else if (!matchTypeText.isEmpty()) {
                    report << QStringLiteral("MATCHTYPE: valor desconhecido/invalido (%1)").arg(matchTypeText);
                } else {
                    report << QStringLiteral("MATCHTYPE: nao informado na resposta OOB.");
                }

                for (const QString& key : {
                         QStringLiteral("gamename"), QStringLiteral("gametype"),
                         QStringLiteral("fs_game"), QStringLiteral("clients"),
                         QStringLiteral("bots"), QStringLiteral("sv_maxclients"),
                         QStringLiteral("protocol"), QStringLiteral("version"),
                         QStringLiteral("checksum"), QStringLiteral("mapname"),
                         QStringLiteral("isPrivate"), QStringLiteral("hc"),
                         QStringLiteral("securityLevel"), QStringLiteral("sv_running"),
                         QStringLiteral("matchtype"), QStringLiteral("wwwDownload"),
                         QStringLiteral("wwwUrl"), QStringLiteral("usermaphash"),
                         QStringLiteral("aimAssist"), QStringLiteral("voiceChat")}) {
                    const QString value = serverField(key);
                    if (!value.isEmpty())
                        report << QStringLiteral("%1: %2").arg(key, value);
                }

                report << QStringLiteral("");
                report << QStringLiteral("JOGADORES RETORNADOS POR getstatus: %1").arg(players.size());
                for (qsizetype index = 0; index < players.size(); ++index) {
                    const auto& player = players.at(index);
                    report << QStringLiteral("[%1] %2 | score=%3 | ping=%4")
                        .arg(index + 1).arg(player.name).arg(player.score).arg(player.ping);
                }
                if (players.isEmpty() && gotStatus)
                    report << QStringLiteral("A resposta statusResponse chegou, mas nenhuma linha de jogador correspondeu ao formato score ping \"nome\".");

                report << QStringLiteral("");
                report << QStringLiteral("OBSERVACOES / TRANSCRICAO DO CODIGO IW4x x64:");
                report << QStringLiteral("- matchtype 0 = NO_MATCH; 1 = PARTY_LOBBY publico; 2 = DEDICATED_MATCH; 3 = PRIVATE_PARTY.");
                report << QStringLiteral("- matchtype 1 e 3 usam Steam_JoinLobby; matchtype 2 usa CL_ConnectFromParty.");
                report << QStringLiteral("- getinfo inclui hostname, gametype, fs_game, XUID do processo host, clients, bots, sv_maxclients, protocol, version, mapname, isPrivate, securityLevel, sv_running e matchtype, entre outros campos.");
                report << QStringLiteral("- O XUID em getinfo pertence ao host; nao e uma lista de XUIDs dos participantes.");
                report << QStringLiteral("- getstatus em party chama PartyHost_GetMemberName por slot. Score e ping sao definidos como zero porque nao sao relevantes nesse caminho.");
                report << QStringLiteral("- getstatus fornece nickname/score/ping, nao XUID individual nem IP individual por jogador.");
                report << QStringLiteral("- A linha de getstatus nao marca explicitamente qual nickname e HOST; nao atribua host apenas por ordem ou por maior trafego.");
                report << QStringLiteral("- party_host e um marcador read-only no IW4x: setado no PartyHost_StartParty e no caminho de host migration; limpo por Party_StopParty.");
                report << QStringLiteral("- PartyData.currentHost, PartyData.potentialHost e PartyData.migrateData.bestHost.nominee sao campos/estruturas diferentes.");
                report << QStringLiteral("- NomineeInfo expõe upload, NAT, onLSP, connectivity, cpuSpeed e avgPing; o codigo-fonte consultado nao revela os pesos/ordem do algoritmo nativo que compara esses valores.");
                report << QStringLiteral("- NAT punch pronto, tipo NAT, conectividade de peer e elegibilidade de host sao sinais separados.");
                report << QStringLiteral("- O IW4x altera handshake/aceitacao de non-party joinees no processo host. Isso explica a compatibilidade mista; nao prova que esses hooks devam ser copiados para iw4mp.exe Steam.");

                if (!rawResponses.isEmpty()) {
                    report << QStringLiteral("");
                    report << QStringLiteral("RESPOSTAS OOB BRUTAS (UTF-8):");
                    report << rawResponses;
                }
            }
            WSACleanup();
        }

        QApplication::restoreOverrideCursor();
        const QString output = report.join(QLatin1Char('\n'));
        QApplication::clipboard()->setText(output);
        const QString diagnosticsDirectory = QDir::current().filePath(QStringLiteral("diagnostics"));
        QDir().mkpath(diagnosticsDirectory);
        const QString reportPath = QDir(diagnosticsDirectory).filePath(
            QStringLiteral("iw4x-status-%1.txt").arg(
                QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"))));
        QFile reportFile(reportPath);
        if (reportFile.open(QIODevice::WriteOnly | QIODevice::Text)) {
            reportFile.write(output.toUtf8());
            reportFile.close();
        }
        diagnosticButton_->setEnabled(true);
        status_->setText(QStringLiteral("Consulta IW4x concluida. Relatorio copiado e salvo em diagnostics."));
        QMessageBox::information(this, QStringLiteral("Resultado da consulta IW4x"),
            output + QStringLiteral("\n\nRelatorio salvo em:\n%1").arg(reportPath));
    }


    void clearLocalList() {
        ++localListGeneration_;
        rosterSource_.clear();
        localReader_ = {};
        steamTail_ = {};
        steamClock_.invalidate();
        steamSummary_.clear();
        showingSteam_ = false;
        rosterContext_.clear();
        stateFile_ = false;
        sourceUpdated_ = QDateTime();
        sourceState_ = mw3source::State::Idle;
        lastRosterDigest_.clear();
        localList_ = {};
        localRoster_->clear();
        localRoster_->hide();
    }

    void showLocalList(const QStringList& names, const QString& source) {
        localList_ = {names, source, QDateTime::currentDateTime()};
        sourceState_ = names.isEmpty() ? mw3source::State::Empty : mw3source::State::Ready;
        renderLocalList();
        localRoster_->show();
    }

    void renderLocalList() {
        if (!localList_.imported.isValid()) return;
        const auto term = search_->text().trimmed();
        QStringList visible;
        for (int i = 0; i < localList_.names.size(); ++i)
            if (localList_.names.at(i).contains(term, Qt::CaseInsensitive)) visible << localList_.entry(i);
        const auto summary = term.isEmpty() ? localList_.title()
            : localList_.title() + QStringLiteral(" | %1 na busca").arg(visible.size());
        QStringList lines{summary};
        if (!rosterContext_.isEmpty()) lines << rosterContext_;
        lines << visible.join(QStringLiteral("   •   "));
        localRoster_->setPlainText(lines.join(QLatin1Char('\n')));
    }

    mw3diag::Totals mw3Totals() const {
        std::lock_guard<std::mutex> lock(gameUdpPortsMutex_);
        return roomTotals_;
    }

    void refreshMw3Label() {
        if (game_ != GameKind::MW3) return;
        const auto totals = mw3Totals();
        const auto state = !running_ ? QStringLiteral("captura parada") :
            totals.matching() == 0 ? QStringLiteral("aguardando UDP 3074") :
            QStringLiteral("UDP 3074 em qualquer ponta %1").arg(totals.matching());
        QString signalText;
        if (running_) {
            const auto pattern = trafficPattern(true);
            if (pattern.hasLeader())
                signalText = pattern.alternativePort()
                    ? QStringLiteral(" | Host provável por tráfego · porta remota alternativa")
                    : QStringLiteral(" | Host provável por tráfego · UDP remota 3074");
        }
        const auto history = activity_.snapshot();
        if (!history.periods.empty()) {
            const auto& latest = history.periods.back();
            if (signalText.isEmpty())
                signalText = QStringLiteral(" | Última atividade bidirecional até %1").arg(periodTime(latest.last));
            if (history.recorded > 1) {
                signalText += QStringLiteral(" | %1 períodos").arg(history.recorded);
                if (latest.sameLeader)
                    signalText += QStringLiteral(" | mesma conexão nos dois últimos");
            }
        }
        auto source = mw3source::describe(sourceState_);
        if (!localList_.imported.isValid() && steamClock_.isValid() && !steamSummary_.isEmpty())
            source += QStringLiteral(" | Steam · ") + steamSummary_;
        gameLabel_->setText(QStringLiteral("MW3 Steam | ") + state + signalText +
            QStringLiteral(" | ") + source);
    }

    void refreshMw3Roster() {
        refreshRosterSource();
        refreshMw3Label();
    }

    void refreshRosterSource() {
        if (game_ == GameKind::MW2) return;
        if (rosterSource_.isEmpty()) {
            if (game_ != GameKind::MW3 || autoStatePath_.isEmpty()) return;
            const auto now = QDateTime::currentDateTimeUtc();
            const auto source = mw3local::discover(gameRoot_, autoStatePath_, stateStart_, now);
            const auto previousDigest = localReader_.digest;
            const auto previousPath = localReader_.loadedPath;
            const auto previousReason = localReader_.reason;
            localReader_.read(source, true, stateStart_, now);
            const bool wasSteam = showingSteam_;
            showingSteam_ = false;
            if (steamClock_.isValid()) {
                const auto lobby = steamTail_.read(steamClock_.elapsed());
                steamSummary_ = steamTail_.progress(lobby);
                // Keep explicit lists (including empty ones) authoritative. Never
                // merge Steam names into a session file, a log or a network row.
                const auto state = localReader_.status;
                if (!lobby.roster.names.isEmpty() && (state == mw3source::State::Missing ||
                    state == mw3source::State::Expired || state == mw3source::State::PriorSession)) {
                    showingSteam_ = true;
                    if (wasSteam && localList_.names == lobby.roster.names &&
                        localList_.hostIndex == lobby.roster.hostIndex) return;
                    localList_ = lobby.roster;
                    sourceUpdated_ = localList_.imported.toUTC();
                    sourceState_ = mw3source::State::Ready;
                    rosterContext_ = QStringLiteral("Membros do lobby Steam. A composição da partida pode mudar.");
                    renderLocalList();
                    localRoster_->show();
                    return;
                }
            }
            sourceUpdated_ = localReader_.modified;
            if (!wasSteam && sourceState_ == localReader_.status && previousDigest == localReader_.digest &&
                previousPath == localReader_.loadedPath && previousReason == localReader_.reason) return;
            sourceState_ = localReader_.status;
            localList_ = localReader_.roster;
            rosterContext_ = mw3local::context(localReader_.details);
            if (localList_.imported.isValid()) {
                renderLocalList();
                localRoster_->show();
            } else if (!localReader_.reason.isEmpty()) {
                localRoster_->setPlainText(QStringLiteral("MW3 | ") + localReader_.reason);
                localRoster_->show();
            } else {
                localRoster_->clear();
                localRoster_->hide();
            }
            return;
        }
        const auto path = rosterSource_;
        const bool state = stateFile_;
        const QFileInfo info(path);
        sourceUpdated_ = info.lastModified().toUTC();
        auto validity = mw3source::State::Ready;
        if (!info.exists()) validity = mw3source::State::Missing;
        else if (!info.isFile() || info.isSymLink()) validity = mw3source::State::Invalid;
        else if (state && game_ == GameKind::MW3)
            validity = mw3source::checkDate(sourceUpdated_, stateStart_, QDateTime::currentDateTimeUtc());
        if (validity != mw3source::State::Ready) {
            lastRosterDigest_.clear();
            rosterContext_.clear();
            localList_ = {};
            sourceState_ = validity;
            localRoster_->setPlainText(QStringLiteral("MW3 | ") + mw3source::describe(sourceState_));
            localRoster_->show();
            return;
        }
        QString error;
        const auto data = mw3list::readFile(path, state, &error);
        mw3list::Snapshot next;
        mw3log::Details details;
        if (error.isEmpty()) {
            const auto digest = QCryptographicHash::hash(data, QCryptographicHash::Sha256);
            if (lastRosterDigest_ == digest) return;
            lastRosterDigest_ = digest;
            if (state) {
                next = mw3list::parseState(data, &error);
            } else {
                next = {mw3log::parse(data, &error, &details), QStringLiteral("log local do servidor"),
                        QDateTime::currentDateTime()};
            }
        } else {
            lastRosterDigest_.clear();
        }
        rosterContext_ = mw3local::context(details);
        if (!error.isEmpty()) {
            localList_ = {};
            sourceState_ = mw3source::State::Invalid;
            localRoster_->setPlainText(QStringLiteral("MW3 | ") + error);
        } else {
            // Replace the entire snapshot, including departures and host changes.
            localList_ = next;
            sourceState_ = next.names.isEmpty() ? mw3source::State::Empty : mw3source::State::Ready;
            renderLocalList();
        }
        localRoster_->show();
    }

    void chooseRosterSource() {
        const auto generation = localListGeneration_;
        const QString path = QFileDialog::getOpenFileName(this,
            QStringLiteral("MW3 | Acompanhar fonte local"), QString(),
            QStringLiteral("Estado MW3sa ou log de servidor próprio (*.json *.log *.txt)"));
        if (path.isEmpty() || generation != localListGeneration_ || game_ == GameKind::MW2) return;
        clearLocalList();
        rosterSource_ = path;
        stateFile_ = path.endsWith(QStringLiteral(".json"), Qt::CaseInsensitive);
        refreshMw3Roster();
    }

    static QString saveDiagnostic(const QString& prefix, const QString& output, bool* saved) {
        QString error;
        const auto path = mwdiag::saveReport(QDir::current().filePath(QStringLiteral("diagnostics")),
                                             prefix, output, &error);
        *saved = !path.isEmpty();
        return *saved ? QStringLiteral("TXT salvo em %1").arg(QDir::toNativeSeparators(path))
                      : QStringLiteral("Falha ao salvar TXT. %1").arg(error);
    }

    bool refreshBeforeExport() {
        if (game_ == GameKind::MW3) {
            const auto pid = findProcessId(QStringLiteral("iw5mp.exe"));
            if (!pid || pid != monitoredProcessId_) {
                clearLocalList();
                autoStatePath_.clear();
                status_->setText(QStringLiteral("O processo do MW3 mudou. Exportação cancelada para evitar misturar sessões."));
                return false;
            }
        }
        if (game_ != GameKind::MW2) refreshMw3Roster();
        return true;
    }

    void generateMw3NetworkDiagnosticReport() {
        if (!refreshBeforeExport()) return;
        const DWORD pid = monitoredProcessId_;
        QStringList report;
        report << QStringLiteral("MW3 STEAM - DIAGNOSTICO DE REDE / DETECCAO DE PEERS");
        report << QStringLiteral("Versão: ") + QString::fromLatin1(MW2_LOBBY_ADMIN_GIT_COMMIT);
        appendRosterStatus(report);
        if (sourceUpdated_.isValid())
            report << QStringLiteral("Última alteração da fonte: ") + sourceUpdated_.toString(Qt::ISODateWithMs);
        report << QStringLiteral("Falhas de início da captura automática: %1").arg(captureRetry_.failures);
        report << QStringLiteral("Data: %1").arg(QDateTime::currentDateTime().toString(Qt::ISODate));
        report << QStringLiteral("PID: %1").arg(pid);
        const QString executablePath = processImagePath(pid);
        const auto replay = mw3source::inspectDemoDirectory(executablePath, stateStart_, QDateTime::currentDateTimeUtc());
        report << QStringLiteral("Theater (somente metadados): ") + mw3source::describe(replay);
        const QString observedHash = processSha256(pid);
        const QString expectedHash = QString::fromLatin1(mw3steamprofile::kTargetExeSha256);
        report << QStringLiteral("Executavel: %1").arg(executablePath);
        report << QStringLiteral("SHA-256: %1").arg(
            observedHash.isEmpty() ? QStringLiteral("(indisponivel)") : observedHash);
        report << QStringLiteral("Hash da build MW3 analisada: %1").arg(expectedHash);
        report << QStringLiteral("Identidade do binario: %1").arg(
            observedHash.compare(expectedHash, Qt::CaseInsensitive) == 0
                ? QStringLiteral("CORRESPONDE ao iw5mp.exe fornecido para engenharia reversa")
                : QStringLiteral("DIFERENTE ou NAO VERIFICAVEL; nao reutilizar perfil de enderecos"));
        const QFileInfo executableInfo(executablePath);
        report << QStringLiteral("Tamanho do arquivo: %1 bytes").arg(
            executableInfo.exists() ? QString::number(executableInfo.size())
                                    : QStringLiteral("(indisponivel)"));
        const auto bitness = processIs64Bit(pid);
        report << QStringLiteral("Arquitetura: %1").arg(
            !bitness ? QStringLiteral("indisponivel")
                     : (*bitness ? QStringLiteral("x64") : QStringLiteral("x86")));
        report << QStringLiteral("Captura ativa: %1").arg(running_ ? QStringLiteral("SIM") : QStringLiteral("NAO"));
        report << QStringLiteral("Interface: %1").arg(adapters_->currentText().isEmpty()
            ? QStringLiteral("(nenhuma)") : adapters_->currentText());
        QStringList localAddresses = localIPv4_.values();
        localAddresses.sort();
        report << QStringLiteral("IPv4 locais usados para distinguir o peer: %1").arg(
            localAddresses.isEmpty() ? QStringLiteral("(indisponiveis)")
                                     : localAddresses.join(QStringLiteral(", ")));
        QStringList ownedPortTexts;
        {
            std::lock_guard<std::mutex> lock(gameUdpPortsMutex_);
            if (udpPortsProcessId_ == pid) {
                QList<quint16> ports = activeGameUdpPorts_.values();
                std::sort(ports.begin(), ports.end());
                for (quint16 port : ports)
                    ownedPortTexts << QString::number(port);
            }
        }
        report << QStringLiteral("Portas UDP IPv4 vinculadas ao PID do jogo: %1")
            .arg(ownedPortTexts.isEmpty()
                ? QStringLiteral("(nenhuma observada neste instante)")
                : ownedPortTexts.join(QStringLiteral(", ")));
        report << QStringLiteral("Fallback de portas conhecidas: UDP 3074-3200 e 30000-30150.");
        report << QStringLiteral("Endpoints em diagnostico: %1").arg(stats_.size());
        report << QStringLiteral("Endpoints exibidos na tabela: %1").arg(table_->rowCount());
        report << QStringLiteral("Observacao: a linha 'Endpoint MW3 (identidade nao confirmada)' representa apenas trafego UDP recorrente em porta associada ao processo; pode ser peer, relay ou servico, nao e nickname nem prova de participante ou host.");
        report << QStringLiteral("");

        int candidateCount = 0;
        int namedCount = 0;
        for (int row = 0; row < table_->rowCount(); ++row) {
            const QString identity = table_->item(row, 0)
                ? table_->item(row, 0)->text() : QString();
            const QString ip = table_->item(row, 1)
                ? table_->item(row, 1)->text() : QString();
            const QString port = table_->item(row, 2)
                ? table_->item(row, 2)->text() : QString();
            const QString key = ip + QLatin1Char(':') + port;
            const EndpointStats traffic = stats_.value(key);
            if (!mwdiag::hasNickname(identity, isPendingRow(row)))
                ++candidateCount;
            else
                ++namedCount;
            report << QStringLiteral("[%1] %2 | %3:%4 | enviado=%5 pacotes/%6 bytes | recebido=%7 pacotes/%8 bytes | host=%9")
                .arg(row + 1).arg(identity, ip, port)
                .arg(traffic.packetsSent).arg(traffic.bytesSent)
                .arg(traffic.packetsReceived).arg(traffic.bytesReceived)
                .arg(table_->item(row, 3) ? table_->item(row, 3)->text() : QStringLiteral("—"));
        }
        report << QStringLiteral("");
        report << QStringLiteral("Peers de identidade pendente: %1").arg(candidateCount);
        report << QStringLiteral("Linhas com nome fornecido por parser: %1").arg(namedCount);
        const auto totals = mw3Totals();
        report << QStringLiteral("UDP 3074 na interface: %1 | uma ponta: %2 | ambas: %3")
            .arg(totals.matching()).arg(totals.oneSide).arg(totals.bothSides);
        appendMw3PortSummary(report, totals);
        appendMw3TrafficSummary(report);
        report << QStringLiteral("A captura UDP não confirma a identidade dos jogadores ou o host.");
        if (!localList_.imported.isValid()) report << QStringLiteral("Lista MW3 indisponível.");
        if (localList_.imported.isValid()) report << QString() << localReport();
        publishMw3Report(report.join(QLatin1Char('\n')), QStringLiteral("mw3-network"));
    }

    QString localReport() const {
        if (!localList_.imported.isValid()) return {};
        QStringList report{localList_.title(), localList_.imported.toString(Qt::ISODate),
            QStringLiteral("Fonte local independente. Não associar a endereços por ordem ou contagem.")};
        if (!rosterContext_.isEmpty()) report << rosterContext_;
        for (int i = 0; i < localList_.names.size(); ++i)
            report << QStringLiteral("  - ") + localList_.entry(i);
        return report.join(QLatin1Char('\n'));
    }

    void publishMw3Report(const QString& output, const QString& prefix) {
        QApplication::clipboard()->setText(output);
        bool saved = false;
        const QString result = saveDiagnostic(prefix, output, &saved);
        status_->setText(saved ? QStringLiteral("MW3 | TXT salvo") : QStringLiteral("MW3 | Falha ao salvar TXT"));
        QMessageBox box(this);
        box.setIcon(saved ? QMessageBox::Information : QMessageBox::Warning);
        box.setWindowTitle(QStringLiteral("Diagnóstico MW3"));
        box.setTextFormat(Qt::PlainText);
        box.setText(QStringLiteral("Relatório copiado.\n") + result);
        box.setDetailedText(output);
        box.exec();
    }

    void showDiagnosticsMenu() {
        if (roomDiagnosticMode_) {
            finishRoomDiagnostic();
            return;
        }

        QMenu menu(this);
        const auto menuGeneration = localListGeneration_;
        QAction* currentReport = menu.addAction(game_ == GameKind::Unknown ?
            QStringLiteral("Relatório da lista local (TXT)") : QStringLiteral("Relatório do jogo atual"));
        QAction* pcapCapture = menu.addAction(QStringLiteral("Captura ampla e salvar PCAP"));
        QAction* oobQuery = menu.addAction(QStringLiteral("Consulta OOB (IW4x)"));
        QAction *source = nullptr, *clear = nullptr;
        if (game_ != GameKind::MW2) {
            menu.addSeparator();
            source = menu.addAction(QStringLiteral("MW3 | Acompanhar estado local ou log de servidor…"));
            clear = menu.addAction(QStringLiteral("MW3 | Limpar lista e parar leitura nesta sessão"));
            clear->setEnabled(!localRoster_->isHidden() || !rosterSource_.isEmpty() || !autoStatePath_.isEmpty());
        }
        currentReport->setEnabled(game_ != GameKind::Unknown || localList_.imported.isValid());
        oobQuery->setEnabled(game_ == GameKind::MW2);
        QAction* selected = menu.exec(
            diagnosticButton_->mapToGlobal(QPoint(0, diagnosticButton_->height())));
        if (!selected || menuGeneration != localListGeneration_) return;
        if (selected == clear) {
            clearLocalList();
            autoStatePath_.clear();
            refreshMw3Label();
            status_->setText(QStringLiteral("Leitura da lista encerrada."));
        } else if (selected == source && game_ != GameKind::MW2) {
            chooseRosterSource();
        } else if (selected == currentReport) {
            if (game_ == GameKind::MW2)
                generateCompleteDiagnosticReport();
            else if (game_ == GameKind::MW3)
                generateMw3NetworkDiagnosticReport();
            else if (refreshBeforeExport() && localList_.imported.isValid())
                publishMw3Report(localReport(), QStringLiteral("mw3-lista"));
        } else if (selected == pcapCapture) {
            startRoomDiagnostic();
        } else if (selected == oobQuery) {
            queryIw4xHostStatus();
        }
    }

    void startRoomDiagnostic() {
        if (roomDiagnosticMode_) {
            finishRoomDiagnostic();
            return;
        }
        if (running_ && QMessageBox::question(
                this, QStringLiteral("Reiniciar captura para diagnóstico"),
                QStringLiteral("A captura atual sera reiniciada em modo amplo para gerar o PCAP. Deseja continuar?"),
                QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) {
            return;
        }
        const auto privacyChoice = QMessageBox::warning(
            this, QStringLiteral("Privacidade da captura ampla"),
            QStringLiteral(
                "O PCAP registra o trafego UDP da interface selecionada. Dependendo do jogo e da sessao, "
                "o arquivo pode conter metadados, dados privados da party ou informacoes de conexao. "
                "Armazene com seguranca e sanitize antes de compartilhar.\n\n"
                "Deseja continuar com a captura ampla?"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (privacyChoice != QMessageBox::Yes)
            return;

        const QString directory = QDir::current().filePath(QStringLiteral("diagnostics"));
        QDir().mkpath(directory);
        const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
        const QString path = QFileDialog::getSaveFileName(
            this, QStringLiteral("Salvar captura da sala"),
            QDir(directory).filePath(QStringLiteral("mw-lobby-diagnostic-%1.pcap").arg(stamp)),
            QStringLiteral("Captura PCAP (*.pcap)"));
        if (path.isEmpty())
            return;
        if (running_)
            stopCapture(false);
        roomFlushOk_ = false;
        roomDiagnosticCapturePath_ = path;
        roomDiagnosticMode_ = true;
        startCapture(false);
        if (!running_) {
            roomDiagnosticMode_ = false;
            roomDiagnosticCapturePath_.clear();
            diagnosticButton_->setText(QStringLiteral("Diagnóstico"));
            return;
        }
        diagnosticButton_->setText(QStringLiteral("Finalizar diagnóstico"));
        diagnosticButton_->setEnabled(true);
        status_->setText(QStringLiteral(
            "Diagnóstico amplo ativo. Entre na sala e clique em Finalizar diagnóstico ao terminar."));
    }

    void finishRoomDiagnostic(bool interactive = true) {
        if (!roomDiagnosticMode_)
            return;
        stopCapture(false);
        roomDiagnosticMode_ = false;
        if (diagnosticButton_) {
            diagnosticButton_->setText(QStringLiteral("Diagnóstico"));
            diagnosticButton_->setEnabled(true);
        }
        if (game_ == GameKind::MW3) refreshRosterSource();
        const QString report = buildRoomDiagnosticReport();
        if (interactive) QApplication::clipboard()->setText(report);
        const QString reportPath = roomDiagnosticCapturePath_ + QStringLiteral(".txt");
        QSaveFile reportFile(reportPath);
        const auto bytes = report.toUtf8();
        const bool txtOk = reportFile.open(QIODevice::WriteOnly) &&
            reportFile.write(bytes) == bytes.size() && reportFile.commit();
        const bool pcapOk = roomFlushOk_ && QFileInfo(roomDiagnosticCapturePath_).size() > 24;
        QStringList messages;
        messages << (pcapOk ? QStringLiteral("PCAP salvo em %1").arg(roomDiagnosticCapturePath_)
                            : QStringLiteral("PCAP vazio ou com falha de gravação. Confira %1").arg(roomDiagnosticCapturePath_));
        messages << (txtOk ? QStringLiteral("Relatório salvo em %1").arg(reportPath)
                           : QStringLiteral("Falha ao salvar %1. %2").arg(reportPath, reportFile.errorString()));
        if (interactive) messages << QStringLiteral("O relatório foi copiado para a área de transferência.");
        const bool ok = pcapOk && txtOk;
        const QString summary = ok ? QStringLiteral("Diagnóstico salvo em PCAP e TXT.")
                                   : QStringLiteral("Diagnóstico incompleto. Verifique os arquivos.");
        roomDiagnosticCapturePath_.clear();
        status_->setText(summary);
        if (!interactive && ok) return;
        QMessageBox box(ok ? QMessageBox::Information : QMessageBox::Warning, summary,
                        messages.join(QLatin1Char('\n')), QMessageBox::Ok, this);
        box.setTextFormat(Qt::PlainText);
        box.exec();
    }

    void startCapture(bool automatic = false) {
        if (running_)
            return;
        if (!automatic)
            manualCaptureStopSuppressed_ = false;
        if (game_ == GameKind::Unknown) {
            const QString message = QStringLiteral("Abra o MW2 ou MW3 antes de iniciar a captura.");
            status_->setText(message);
            if (!automatic)
                QMessageBox::warning(this, QStringLiteral("Captura"), message);
            return;
        }
        if (!ensureNpcapRuntime()) {
            const QString message = QStringLiteral("Npcap nao encontrado. Instale o runtime para capturar.");
            status_->setText(message);
            if (!automatic)
                QMessageBox::warning(this, QStringLiteral("Npcap"), message);
            return;
        }
        if (adapters_->currentIndex() < 0) {
            const QString message = QStringLiteral("Nenhuma interface Npcap disponivel. Atualize a lista de interfaces.");
            status_->setText(message);
            if (!automatic)
                QMessageBox::warning(this, QStringLiteral("Npcap"), message);
            return;
        }
        const QString selectedDevice = adapters_->currentData().toString();
        if (!isRealtekNpcapDeviceName(selectedDevice)) {
            const QString message = QStringLiteral(
                "Captura bloqueada: a interface selecionada nao foi confirmada como Realtek.");
            status_->setText(message);
            if (!automatic)
                QMessageBox::warning(this, QStringLiteral("Somente Realtek"), message);
            loadAdapters();
            return;
        }
        // Deliberately use only addresses attached to the selected Realtek
        // Npcap device. Never mix in IPs from Intel, Wi-Fi, VPN or virtual NICs.
        localIPv4_ = getAdapterIPv4Addresses(selectedDevice);
        roomTotals_ = {};
        activity_ = {};
        nextOrdinal_ = 0;
        mw3StoppedSecond_ = -1;
        fragmentCache_.clear();
        extractPlayersMw2saStyle(nullptr, 0, true);
        lastPartyDiagnosticReport_.clear();
        copyPartyDiagnosticButton_->setEnabled(false);
        stats_.clear();
        lastPartyPlayers_.clear();
        trafficCaptureStartedAtMs_ = 0;
        table_->setRowCount(0);
        hostIp_.clear();
        hostInternalIp_.clear();
        hostPort_ = 0;
        hostInternalPort_ = 0;
        lobbyId_ = 0;
        partySessionActive_ = false;
        partySessionStartedAtMs_ = 0;
        lastPartystateAtMs_ = 0;
        const QByteArray device = selectedDevice.toLocal8Bit();
        char errbuf[PCAP_ERRBUF_SIZE]{};
        captureHandle_ = pcap_open_live(device.constData(), 65536, 1, 1000, errbuf);
        if (!captureHandle_) {
            const QString message = QString::fromLocal8Bit(errbuf);
            status_->setText(QStringLiteral("Falha ao abrir interface: %1").arg(message));
            if (!automatic)
                QMessageBox::critical(this, QStringLiteral("Erro"), message);
            return;
        }
        captureLinkType_ = pcap_datalink(captureHandle_);
        if (roomDiagnosticMode_) {
            const QByteArray dumpPath = roomDiagnosticCapturePath_.toLocal8Bit();
            roomDiagnosticDumper_ = pcap_dump_open(captureHandle_, dumpPath.constData());
            if (!roomDiagnosticDumper_) {
                const QString error = QString::fromLocal8Bit(pcap_geterr(captureHandle_));
                pcap_close(captureHandle_);
                captureHandle_ = nullptr;
                status_->setText(QStringLiteral("Falha ao criar PCAP: %1").arg(error));
                QMessageBox::critical(this, QStringLiteral("Captura PCAP"), error);
                return;
            }
        }
        bpf_program filter{};
        if (pcap_compile(captureHandle_, &filter, bpfForGame(game_), 1,
                         PCAP_NETMASK_UNKNOWN) != 0) {
            const QString error = QString::fromLocal8Bit(pcap_geterr(captureHandle_));
            if (roomDiagnosticDumper_) {
                pcap_dump_close(roomDiagnosticDumper_);
                roomDiagnosticDumper_ = nullptr;
            }
            pcap_close(captureHandle_);
            captureHandle_ = nullptr;
            status_->setText(QStringLiteral("Falha ao compilar filtro UDP: %1").arg(error));
            if (!automatic)
                QMessageBox::critical(this, QStringLiteral("Filtro Npcap"),
                    QStringLiteral("Nao foi possivel compilar o filtro de captura UDP.\n\n%1")
                        .arg(error));
            return;
        }
        if (pcap_setfilter(captureHandle_, &filter) != 0) {
            const QString error = QString::fromLocal8Bit(pcap_geterr(captureHandle_));
            pcap_freecode(&filter);
            if (roomDiagnosticDumper_) {
                pcap_dump_close(roomDiagnosticDumper_);
                roomDiagnosticDumper_ = nullptr;
            }
            pcap_close(captureHandle_);
            captureHandle_ = nullptr;
            status_->setText(QStringLiteral("Falha ao instalar filtro UDP: %1").arg(error));
            if (!automatic)
                QMessageBox::critical(this, QStringLiteral("Filtro Npcap"),
                    QStringLiteral("Nao foi possivel instalar o filtro de captura UDP.\n\n%1")
                        .arg(error));
            return;
        }
        pcap_freecode(&filter);
        captureRetry_ = {};
        trafficCaptureStartedAtMs_ = QDateTime::currentMSecsSinceEpoch();
        running_ = true;
        startButton_->setEnabled(false);
        stopButton_->setEnabled(true);
        adapters_->setEnabled(false);
        refreshButton_->setEnabled(false);
        if (detectButton_) detectButton_->setEnabled(false);
        const QString gameLabel = game_ == GameKind::MW3
            ? QStringLiteral("MW3") : QStringLiteral("MW2");
        status_->setText(automatic
            ? QStringLiteral("Captura automatica ativa para %1; aguardando trafego de lobby...").arg(gameLabel)
            : QStringLiteral("Capturando trafego %1...").arg(gameLabel));

        QPointer<MainWindow> self(this);
        const quint64 captureGeneration = captureGeneration_.fetch_add(1) + 1;
        captureThread_ = std::thread([this, self, captureGeneration] {
            pcap_pkthdr* header = nullptr;
            const u_char* packet = nullptr;
            QString captureError;
            while (running_) {
                const int r = pcap_next_ex(captureHandle_, &header, &packet);
                if (r == 1 && header && packet) {
                    if (roomDiagnosticMode_ && roomDiagnosticDumper_)
                        pcap_dump(reinterpret_cast<u_char*>(roomDiagnosticDumper_), header, packet);
                    processPacket(header, packet, self, captureGeneration);
                } else if (r == -1) {
                    captureError = QString::fromLocal8Bit(pcap_geterr(captureHandle_));
                    break;
                } else if (r == -2) {
                    break;
                }
            }

            // If Npcap stops unexpectedly, restore the UI on the GUI thread.
            // Manual stop already clears running_, so it will not schedule a
            // second stop or overwrite the user's status message.
            const bool unexpectedExit = running_.exchange(false);
            if (unexpectedExit && self) {
                QMetaObject::invokeMethod(self, [self, captureError, captureGeneration] {
                    if (!self || self->captureGeneration_.load() != captureGeneration)
                        return;
                    if (self->roomDiagnosticMode_)
                        self->finishRoomDiagnostic(false);
                    else
                        self->stopCapture(false);
                    if (!captureError.isEmpty())
                        self->status_->setText(
                            QStringLiteral("Falha na captura: %1").arg(captureError));
                }, Qt::QueuedConnection);
            }
        });
    }

    void stopCapture(bool userInitiated = true) {
        if (userInitiated && monitoredProcessId_ != 0)
            manualCaptureStopSuppressed_ = true;
        if (!running_ && !captureThread_.joinable())
            return;
        const bool flushMw3 = game_ == GameKind::MW3;
        if (!flushMw3) captureGeneration_.fetch_add(1);
        running_ = false;
        if (captureHandle_)
            pcap_breakloop(captureHandle_);
        if (captureThread_.joinable())
            captureThread_.join();
        if (flushMw3) {
            mw3StoppedSecond_ = QDateTime::currentSecsSinceEpoch();
            // No producer remains. Do not pump timers, clicks or other GUI calls.
            QCoreApplication::sendPostedEvents(&mw3PacketEvents_, QEvent::MetaCall);
            captureGeneration_.fetch_add(1);
            refreshMw3Label();
        }
        if (roomDiagnosticDumper_) {
            roomFlushOk_ = pcap_dump_flush(roomDiagnosticDumper_) == 0;
            pcap_dump_close(roomDiagnosticDumper_);
            roomDiagnosticDumper_ = nullptr;
        }
        if (captureHandle_) {
            pcap_close(captureHandle_);
            captureHandle_ = nullptr;
        }
        if (startButton_) startButton_->setEnabled(true);
        if (stopButton_) stopButton_->setEnabled(false);
        if (adapters_) adapters_->setEnabled(true);
        if (refreshButton_) refreshButton_->setEnabled(true);
        if (detectButton_) detectButton_->setEnabled(true);
        extractPlayersMw2saStyle(nullptr, 0, true);
        fragmentCache_.clear();
        if (status_) status_->setText(userInitiated
            ? QStringLiteral("Captura parada manualmente. A captura automatica volta quando o jogo for reaberto ou reativada.")
            : QStringLiteral("Captura encerrada."));
    }

    void processPacket(const pcap_pkthdr* header, const u_char* packet,
                       QPointer<MainWindow> self, quint64 captureGeneration) {
        if (!header || !packet)
            return;

        int ipOffset = 0;
        if (captureLinkType_ == DLT_EN10MB) {
            if (header->caplen < 14)
                return;
            quint16 etherType = (quint16(packet[12]) << 8) | packet[13];
            ipOffset = 14;
            // Support 802.1Q, 802.1ad and common provider VLAN tags.
            while (etherType == 0x8100 || etherType == 0x88A8 || etherType == 0x9100) {
                if (header->caplen < unsigned(ipOffset + 4))
                    return;
                etherType = (quint16(packet[ipOffset + 2]) << 8) | packet[ipOffset + 3];
                ipOffset += 4;
            }
            if (etherType != 0x0800)
                return;
        }
#ifdef DLT_RAW
        else if (captureLinkType_ == DLT_RAW) {
            ipOffset = 0;
        }
#endif
#ifdef DLT_NULL
        else if (captureLinkType_ == DLT_NULL) {
            if (header->caplen < 4)
                return;
            quint32 family = 0;
            memcpy(&family, packet, sizeof(family));
            if (family != AF_INET)
                return;
            ipOffset = 4;
        }
#endif
#ifdef DLT_LOOP
        else if (captureLinkType_ == DLT_LOOP) {
            if (header->caplen < 4)
                return;
            const quint32 family = (quint32(packet[0]) << 24) |
                                   (quint32(packet[1]) << 16) |
                                   (quint32(packet[2]) << 8) | packet[3];
            if (family != AF_INET)
                return;
            ipOffset = 4;
        }
#endif
        else {
            return;
        }

        if (header->caplen < unsigned(ipOffset + 20))
            return;
        const u_char* ip = packet + ipOffset;
        if ((ip[0] >> 4) != 4 || ip[9] != 17)
            return;
        const int ihl = int(ip[0] & 0x0f) * 4;
        if (ihl < 20 || header->caplen < unsigned(ipOffset + ihl + 8))
            return;
        const quint16 ipTotalLength = (quint16(ip[2]) << 8) | ip[3];
        if (ipTotalLength < ihl)
            return;
        const int fragmentPayloadLength = int(ipTotalLength) - ihl;
        const int ipPayloadOffset = ipOffset + ihl;
        const QString srcIp = ipv4String(ip + 12);
        const QString dstIp = ipv4String(ip + 16);
        const quint16 fragmentField = (quint16(ip[6]) << 8) | ip[7];
        const int fragmentOffset = int(fragmentField & 0x1FFF) * 8;
        const bool moreFragments = (fragmentField & 0x2000) != 0;
        const bool fragmented = moreFragments || fragmentOffset != 0;
        if (fragmentPayloadLength <= 0 ||
            (!fragmented && fragmentPayloadLength < 8) ||
            (fragmented && fragmentOffset == 0 && fragmentPayloadLength < 8))
            return;
        const int capturedFragmentLength = (std::min)(
            fragmentPayloadLength, int(header->caplen) - ipPayloadOffset);
        if (capturedFragmentLength <= 0)
            return;

        QByteArray reassembledDatagram;
        const u_char* udp = nullptr;
        int udpAvailable = 0;
        if (fragmented) {
            // Do not attempt to decode truncated fragments or malformed overlaps.
            if (capturedFragmentLength != fragmentPayloadLength ||
                (moreFragments && (fragmentPayloadLength % 8) != 0))
                return;

            const quint16 identification = (quint16(ip[4]) << 8) | ip[5];
            const QString fragmentKey = QStringLiteral("%1|%2|%3|%4")
                .arg(srcIp, dstIp)
                .arg(identification)
                .arg(ip[9]);
            const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();

            for (auto it = fragmentCache_.begin(); it != fragmentCache_.end();) {
                if (nowMs - it.value().lastSeenMs > 10000)
                    it = fragmentCache_.erase(it);
                else
                    ++it;
            }
            if (!fragmentCache_.contains(fragmentKey) && fragmentCache_.size() >= 128) {
                auto oldest = fragmentCache_.begin();
                for (auto it = fragmentCache_.begin(); it != fragmentCache_.end(); ++it) {
                    if (it.value().lastSeenMs < oldest.value().lastSeenMs)
                        oldest = it;
                }
                fragmentCache_.erase(oldest);
            }

            Ipv4FragmentAssembly& assembly = fragmentCache_[fragmentKey];
            assembly.lastSeenMs = nowMs;
            const QByteArray bytes(reinterpret_cast<const char*>(ip + ihl),
                                   fragmentPayloadLength);
            const int fragmentEnd = fragmentOffset + fragmentPayloadLength;
            if (fragmentEnd > 65535 ||
                (assembly.totalLength >= 0 && fragmentEnd > assembly.totalLength)) {
                fragmentCache_.remove(fragmentKey);
                return;
            }

            bool duplicate = false;
            for (auto it = assembly.pieces.constBegin(); it != assembly.pieces.constEnd(); ++it) {
                const int oldStart = it.key();
                const int oldEnd = oldStart + it.value().size();
                if (oldStart == fragmentOffset && it.value() == bytes) {
                    duplicate = true;
                    break;
                }
                if (fragmentOffset < oldEnd && oldStart < fragmentEnd) {
                    fragmentCache_.remove(fragmentKey);
                    return;
                }
            }
            if (!duplicate)
                assembly.pieces.insert(fragmentOffset, bytes);

            if (!moreFragments) {
                if (assembly.totalLength >= 0 && assembly.totalLength != fragmentEnd) {
                    fragmentCache_.remove(fragmentKey);
                    return;
                }
                assembly.totalLength = fragmentEnd;
            }
            if (assembly.pieces.size() > 64) {
                fragmentCache_.remove(fragmentKey);
                return;
            }
            if (assembly.totalLength < 8 || !assembly.pieces.contains(0))
                return;

            int cursor = 0;
            for (auto it = assembly.pieces.constBegin(); it != assembly.pieces.constEnd(); ++it) {
                if (it.key() != cursor)
                    return;
                reassembledDatagram.append(it.value());
                cursor += it.value().size();
                if (cursor > assembly.totalLength) {
                    fragmentCache_.remove(fragmentKey);
                    return;
                }
            }
            if (cursor != assembly.totalLength)
                return;

            fragmentCache_.remove(fragmentKey);
            udp = reinterpret_cast<const u_char*>(reassembledDatagram.constData());
            udpAvailable = reassembledDatagram.size();
        } else {
            udp = ip + ihl;
            udpAvailable = capturedFragmentLength;
        }

        if (!udp || udpAvailable < 8)
            return;
        const quint16 udpLength = (quint16(udp[4]) << 8) | udp[5];
        if (udpLength < 8 || udpLength > udpAvailable)
            return;
        const quint16 srcPort = (quint16(udp[0]) << 8) | udp[1];
        const quint16 dstPort = (quint16(udp[2]) << 8) | udp[3];
        const bool srcLocal = localIPv4_.contains(srcIp);
        const bool dstLocal = localIPv4_.contains(dstIp);
        QSet<quint16> processOwnedUdpPorts;
        {
            std::lock_guard<std::mutex> lock(gameUdpPortsMutex_);
            if (game_ == GameKind::MW3)
                roomTotals_.observe(srcPort, dstPort, srcLocal, dstLocal, udpLength == 8);
            processOwnedUdpPorts = activeGameUdpPorts_;
        }
        const int payLen = int(udpLength) - 8;
        if (payLen <= 0)
            return;
        const u_char* udpPayload = udp + 8;
        QString oobCommand;
        QByteArray oobBody;
        const bool isOobPacket = parseIw4xOobDatagram(
            QByteArray(reinterpret_cast<const char*>(udpPayload), payLen),
            &oobCommand, &oobBody);
        const bool isPlaylistResponse = isOobPacket &&
            oobCommand == QLatin1String("playlistresponse");
        bool playlistEnvelopeDecoded = false;
        bool playlistHashMatches = false;
        bool playlistHasHashField = false;
        bool playlistHasBufferField = false;
        quint64 playlistCompressedBytes = 0;
        quint32 playlistExpectedHash = 0;
        quint32 playlistComputedHash = 0;
        QString playlistParseStatus;
        if (isPlaylistResponse) {
            iw4x_reference::PlaylistEnvelope envelope;
            const std::string_view serialized(
                oobBody.constData(), static_cast<size_t>(oobBody.size()));
            if (iw4x_reference::parsePlaylistEnvelope(serialized, &envelope)) {
                playlistEnvelopeDecoded = true;
                playlistHasHashField = envelope.hasHash;
                playlistHasBufferField = envelope.hasBuffer;
                playlistExpectedHash = envelope.hash;
                playlistCompressedBytes =
                    static_cast<quint64>(envelope.compressedBuffer.size());
                playlistComputedHash =
                    iw4x_reference::jenkinsOneAtATime(envelope.compressedBuffer);
                playlistHashMatches = playlistExpectedHash == playlistComputedHash;
                const QString fieldPresence = QStringLiteral("hash=%1, buffer=%2")
                    .arg(playlistHasHashField ? QStringLiteral("presente") : QStringLiteral("default 0"))
                    .arg(playlistHasBufferField ? QStringLiteral("presente") : QStringLiteral("default vazio"));
                playlistParseStatus = playlistHashMatches
                    ? QStringLiteral("Protobuf valido (%1); Jenkins hash confirmado; buffer comprimido preservado")
                        .arg(fieldPresence)
                    : QStringLiteral("Protobuf valido (%1); Jenkins hash divergente")
                        .arg(fieldPresence);
            } else {
                playlistParseStatus = QStringLiteral("Protobuf Playlist invalido/truncado");
            }
        }
        const bool isPartystatePacket = game_ == GameKind::MW2 &&
            hasMw2PartystateMarker(udpPayload, payLen);
        const bool targetGamePort = isGamePacketRelevant(
            game_, srcPort, dstPort, srcLocal, dstLocal, processOwnedUdpPorts);
        // MW2 partystate is self-identifying. Do not drop it merely because
        // Steam/P2P selected a peer port outside the observed game-port range.
        if (!roomDiagnosticMode_ && !targetGamePort && !isPartystatePacket)
            return;
        bool outgoing = false;
        bool endpointDirectionKnown = true;
        if (srcLocal && dstLocal)
            return; // trafego entre enderecos locais nao representa jogador remoto
        if (srcLocal != dstLocal) {
            // Preferir a interface local: a outra ponta e o endpoint remoto.
            outgoing = srcLocal;
        } else {
            // Fallback para interfaces em que o IP local nao foi enumerado.
            // Portas peer podem estar fora da faixa habitual ou iguais entre si.
            const bool srcPrimary =
                isPrimaryGameTrafficPort(srcPort, game_);
            const bool dstPrimary =
                isPrimaryGameTrafficPort(dstPort, game_);
            if (srcPrimary == dstPrimary) {
                if (!isPartystatePacket)
                    return;
                // A lista partystate identifica os jogadores por si; avoid
                // inventing a remote endpoint when packet direction is ambiguous.
                endpointDirectionKnown = false;
            } else {
                outgoing = srcPrimary;
            }
        }

        const QString remoteIp = endpointDirectionKnown
            ? (outgoing ? dstIp : srcIp) : QString();
        const quint16 remotePort = endpointDirectionKnown
            ? (outgoing ? dstPort : srcPort) : 0;
        if (endpointDirectionKnown &&
            (localIPv4_.contains(remoteIp) || remoteIp == QLatin1String("255.255.255.255")))
            return;

        ParsedPlayers parsedPlayers;
        if (isPartystatePacket && payLen >= 32)
            parsedPlayers = extractPlayersMw2saStyle(udpPayload, payLen);
        const QSet<QString> ambiguousPlayerIps = parsedPlayers.ambiguousIps;
        const auto rosterNames = parsedPlayers.byEndpoint;
        const QSet<QString> ambiguousPartyEndpoints = parsedPlayers.ambiguousEndpoints;
        const QList<PartyPlayerInfo> partyPlayers = parsedPlayers.players;
        const QString packetHostIp = parsedPlayers.hostIp;
        const QString packetHostInternalIp = parsedPlayers.hostInternalIp;
        const quint16 packetHostPort = parsedPlayers.hostPort;
        const quint16 packetHostInternalPort = parsedPlayers.hostInternalPort;
        const quint64 packetLobbyId = parsedPlayers.lobbyId;
        const quint8 partyPacketKind = parsedPlayers.packetKind;
        const int advertisedPlayerCount = parsedPlayers.advertisedPlayerCount;
        const int packetDecodedPlayerCount = parsedPlayers.packetDecodedPlayerCount;
        const int combinedPlayerCount = parsedPlayers.combinedPlayerCount;
        const int packetPayloadLength = parsedPlayers.payloadLength;
        const int playerDataOffset = parsedPlayers.playerDataOffset;
        const int playerBytesConsumed = parsedPlayers.playerBytesConsumed;
        const int trailingBytes = parsedPlayers.trailingBytes;
        const QString parserStopReason = parsedPlayers.parserStopReason;
        const bool stoppedOnInvalidPlayer = parsedPlayers.stoppedOnInvalidPlayer;
        const bool pendingFirstHalfAvailable = parsedPlayers.pendingFirstHalfAvailable;
        const int pendingFirstHalfCount = parsedPlayers.pendingFirstHalfCount;
        const int pendingFollowUpPackets = parsedPlayers.pendingFollowUpPackets;
        const qint64 pendingStateAgeMs = parsedPlayers.pendingStateAgeMs;

        if (!self)
            return;

        const quint64 trafficBytes = static_cast<quint64>(udpLength);
        const bool mw3Local3074 = game_ == GameKind::MW3 && srcLocal != dstLocal &&
                                  (srcLocal ? srcPort : dstPort) == 3074;
        const qint64 packetObservedAtMs = QDateTime::currentMSecsSinceEpoch();
        const qint64 sampleSecond = header->ts.tv_sec > 0
            ? qint64(header->ts.tv_sec) : packetObservedAtMs / 1000;
        QObject* receiver = game_ == GameKind::MW3 ? &mw3PacketEvents_ : static_cast<QObject*>(self.data());
        QMetaObject::invokeMethod(receiver, [self, remoteIp, remotePort,
                                         partyPlayers, rosterNames, ambiguousPartyEndpoints,
                                         ambiguousPlayerIps,
                                         packetHostIp, packetHostInternalIp,
                                         packetHostPort, packetHostInternalPort, packetLobbyId,
                                         partyPacketKind, advertisedPlayerCount,
                                         packetDecodedPlayerCount, combinedPlayerCount,
                                         packetPayloadLength, playerDataOffset,
                                         playerBytesConsumed, trailingBytes,
                                         parserStopReason, stoppedOnInvalidPlayer,
                                         pendingFirstHalfAvailable, pendingFirstHalfCount,
                                         pendingFollowUpPackets, pendingStateAgeMs,
                                         endpointDirectionKnown, outgoing,
                                         trafficBytes, packetObservedAtMs, mw3Local3074, sampleSecond,
                                         isOobPacket, oobCommand,
                                         isPlaylistResponse, playlistEnvelopeDecoded,
                                         playlistHashMatches, playlistHasHashField,
                                         playlistHasBufferField, playlistCompressedBytes,
                                         playlistExpectedHash, playlistComputedHash,
                                         playlistParseStatus,
                                         targetGamePort,
                                         captureGeneration] {
            if (!self || self->captureGeneration_.load() != captureGeneration)
                return;
            if (packetLobbyId != 0 && self->lobbyId_ != 0 &&
                packetLobbyId != self->lobbyId_) {
                self->table_->setRowCount(0);
                self->stats_.clear();
                self->lastPartyPlayers_.clear();
                self->trafficCaptureStartedAtMs_ = packetObservedAtMs;
                self->hostIp_.clear();
                self->hostInternalIp_.clear();
                self->hostPort_ = 0;
                self->hostInternalPort_ = 0;
            }
            if (endpointDirectionKnown && !remoteIp.isEmpty() && remotePort != 0) {
                EndpointStats& traffic = self->stats_[endpointKey(remoteIp, remotePort)];
                if (mw3Local3074) {
                    self->recordMw3Sample(traffic, sampleSecond, outgoing, trafficBytes, remotePort != 3074);
                }
                // UDP length counts the datagram (header + payload) once after
                // IPv4 fragment reassembly; it is not Ethernet wire size.
                if (outgoing) {
                    ++traffic.packetsSent;
                    traffic.bytesSent += trafficBytes;
                    if (isOobPacket && !oobCommand.isEmpty())
                        ++traffic.oobCommandsSent[oobCommand];
                } else {
                    ++traffic.packetsReceived;
                    traffic.bytesReceived += trafficBytes;
                    if (isOobPacket && !oobCommand.isEmpty())
                        ++traffic.oobCommandsReceived[oobCommand];
                }
                if (isPlaylistResponse) {
                    ++traffic.playlistResponsePackets;
                    traffic.lastPlaylistStatus = playlistParseStatus;
                    traffic.lastPlaylistCompressedBytes = playlistCompressedBytes;
                    traffic.lastPlaylistHashFieldPresent = playlistHasHashField;
                    traffic.lastPlaylistBufferFieldPresent = playlistHasBufferField;
                    traffic.lastPlaylistExpectedHash = playlistExpectedHash;
                    traffic.lastPlaylistComputedHash = playlistComputedHash;
                    if (!playlistEnvelopeDecoded) {
                        ++traffic.playlistDecodeFailures;
                    } else if (playlistHashMatches) {
                        ++traffic.playlistHashMatches;
                    } else {
                        ++traffic.playlistHashMismatches;
                    }
                }
            }
            if (packetLobbyId != 0)
                self->lobbyId_ = packetLobbyId;
            if (partyPacketKind != 0) {
                self->hostIp_ = packetHostIp;
                self->hostInternalIp_ = packetHostInternalIp;
                self->hostPort_ = packetHostPort;
                self->hostInternalPort_ = packetHostInternalPort;
                // Render the current snapshot, including the accumulated parts.
                // A partial read must not inherit absent names from a previous list.
                self->table_->setRowCount(0);
                for (auto it = self->stats_.begin(); it != self->stats_.end(); ++it)
                    it.value().nick = rosterNames.value(it.key());
                if (!self->partySessionActive_) {
                    self->partySessionActive_ = true;
                    self->partySessionStartedAtMs_ = QDateTime::currentMSecsSinceEpoch();
                }
                self->lastPartystateAtMs_ = packetObservedAtMs;
                self->lastPartyPlayers_ = partyPlayers;
            }

            // The roster is the only source of MW2 player rows. An observation
            // of the same connection must not create an extra generic player.
            for (const auto& player : partyPlayers)
                self->upsertPartyPlayerRow(player, ambiguousPartyEndpoints);
            if (self->game_ == GameKind::MW3 && !remoteIp.isEmpty() && remotePort != 0) {
                const auto observed = self->stats_.constFind(endpointKey(remoteIp, remotePort));
                if (observed != self->stats_.cend() && shouldDisplayMw3PeerCandidate(
                        self->game_, endpointDirectionKnown, targetGamePort, remoteIp, remotePort,
                        observed->packetsSent + observed->packetsReceived))
                    self->showPendingEndpoint(remoteIp, remotePort);
            }

            if (partyPacketKind != 0) {
                QStringList report;
                report << QStringLiteral("MW2 PARTYSTATE - DIAGNOSTICO DE JOGADORES");
                report << QStringLiteral("Tipo do pacote: 0x%1").arg(partyPacketKind, 1, 16);
                report << QStringLiteral("PlayerCount no cabecalho: %1").arg(advertisedPlayerCount);
                report << QStringLiteral("Registros decodificados neste pacote: %1")
                              .arg(packetDecodedPlayerCount);
                report << QStringLiteral("Jogadores unicos apos combinar 0x?8/0x?9: %1")
                              .arg(combinedPlayerCount);
                report << QStringLiteral("Payload MW2 bytes: %1").arg(packetPayloadLength);
                report << QStringLiteral("Inicio dos registros: offset %1").arg(playerDataOffset);
                report << QStringLiteral("Bytes consumidos pelos registros: %1").arg(playerBytesConsumed);
                report << QStringLiteral("Bytes restantes no final: %1").arg(trailingBytes);
                report << QStringLiteral("Motivo do fim da leitura: %1").arg(parserStopReason);
                report << QStringLiteral("Registro invalido: %1")
                              .arg(stoppedOnInvalidPlayer ? QStringLiteral("SIM") : QStringLiteral("NAO"));
                report << QStringLiteral("Primeira metade 0x?8 disponivel: %1")
                              .arg(pendingFirstHalfAvailable ? QStringLiteral("SIM") : QStringLiteral("NAO"));
                report << QStringLiteral("Registros guardados da primeira metade: %1").arg(pendingFirstHalfCount);
                report << QStringLiteral("Pacotes 0x?9 acumulados: %1").arg(pendingFollowUpPackets);
                report << QStringLiteral("Idade do estado pendente (ms): %1").arg(pendingStateAgeMs);
                report << QStringLiteral("Lobby ID: 0x%1").arg(packetLobbyId, 0, 16);
                report << QStringLiteral("Status do roster: %1")
                    .arg(describePartystateRosterStatus(
                        partyPacketKind, pendingFirstHalfAvailable,
                        combinedPlayerCount, advertisedPlayerCount, stoppedOnInvalidPlayer));
                report << QStringLiteral("Host externo no cabecalho: %1")
                    .arg(packetHostIp.isEmpty() || packetHostPort == 0
                        ? QStringLiteral("(indisponivel)")
                        : QStringLiteral("%1:%2").arg(packetHostIp).arg(packetHostPort));
                report << QStringLiteral("Host interno no cabecalho: %1")
                    .arg(packetHostInternalIp.isEmpty() || packetHostInternalPort == 0
                        ? QStringLiteral("(indisponivel)")
                        : QStringLiteral("%1:%2").arg(packetHostInternalIp).arg(packetHostInternalPort));
                const bool hostExternalAmbiguous = !packetHostIp.isEmpty() &&
                    (packetHostPort != 0
                        ? ambiguousPartyEndpoints.contains(endpointKey(packetHostIp, packetHostPort))
                        : ambiguousPlayerIps.contains(packetHostIp));
                const bool hostInternalAmbiguous = !packetHostInternalIp.isEmpty() &&
                    (packetHostInternalPort != 0
                        ? ambiguousPartyEndpoints.contains(endpointKey(packetHostInternalIp, packetHostInternalPort))
                        : ambiguousPlayerIps.contains(packetHostInternalIp));
                QStringList headerHostPlayers;
                for (const PartyPlayerInfo& player : partyPlayers) {
                    if (player.isHost)
                        headerHostPlayers << QStringLiteral("%1 (slot=%2)")
                            .arg(player.name).arg(player.wirePlayerId);
                }
                const QString hostResolution = !headerHostPlayers.isEmpty()
                    ? QStringLiteral("ASSOCIADO: %1").arg(headerHostPlayers.join(QStringLiteral(", ")))
                    : ((hostExternalAmbiguous || hostInternalAmbiguous)
                        ? QStringLiteral("AMBIGUO - endpoint do cabecalho compartilhado; nenhum jogador foi marcado por esse endpoint")
                        : QStringLiteral("NAO ASSOCIADO a um jogador do roster"));
                report << QStringLiteral("Associacao do host pelo cabecalho: %1").arg(hostResolution);
                report << QStringLiteral("Endpoints IP:porta ambiguos: %1")
                              .arg(ambiguousPartyEndpoints.size());
                report << QStringLiteral("");
                report << QStringLiteral("CORRELACAO DE JOGADOR LOCAL / INTERFACE REALTEK:");
                QStringList selectedLocalAddresses = self->localIPv4_.values();
                selectedLocalAddresses.sort();
                report << QStringLiteral("IPv4 locais da interface selecionada: %1")
                    .arg(selectedLocalAddresses.isEmpty()
                        ? QStringLiteral("(indisponiveis)")
                        : selectedLocalAddresses.join(QStringLiteral(", ")));
                int localPlayerMatches = 0;
                for (const PartyPlayerInfo& player : partyPlayers) {
                    if (player.internalIp.isEmpty() || player.internalPort == 0 ||
                        !self->localIPv4_.contains(player.internalIp))
                        continue;
                    ++localPlayerMatches;
                    const QString localSteam = player.steamId != 0
                        ? QString::fromLatin1(QCryptographicHash::hash(
                            QByteArray::number(player.steamId), QCryptographicHash::Sha256)
                                .toHex().left(10))
                        : QStringLiteral("(ausente)");
                    const bool localEndpointCollision = ambiguousPartyEndpoints.contains(
                        endpointKey(player.internalIp, player.internalPort));
                    report << QStringLiteral("JOGADOR LOCAL: %1 | slot=%2 | SteamID-hash=%3 | interno=%4:%5%6%7")
                        .arg(player.name).arg(player.wirePlayerId).arg(localSteam)
                        .arg(player.internalIp).arg(player.internalPort)
                        .arg(localEndpointCollision
                            ? QStringLiteral(" | ENDPOINT LOCAL AMBIGUO")
                            : QString())
                        .arg(player.isHost
                            ? QStringLiteral(" | HOST INDICADO PELO CABECALHO")
                            : QString());
                }
                if (localPlayerMatches == 0)
                    report << QStringLiteral("(nenhum jogador do roster corresponde aos IPv4 internos da interface selecionada)");
                report << QStringLiteral("A correspondencia compara apenas o IP interno do jogador com a interface Realtek selecionada; ela identifica o jogador local, mas nao prova papel de host quando o cabecalho nao informa o host.");
                report << QStringLiteral("");
                report << QStringLiteral("Jogadores decodificados (identidade por SteamID):");
                int playerNumber = 0;
                for (const PartyPlayerInfo& player : partyPlayers) {
                    ++playerNumber;
                    const QString external = player.externalIp.isEmpty()
                        ? QStringLiteral("(ausente)")
                        : QStringLiteral("%1:%2").arg(player.externalIp).arg(player.externalPort);
                    const QString internal = player.internalIp.isEmpty()
                        ? QStringLiteral("(ausente)")
                        : QStringLiteral("%1:%2").arg(player.internalIp).arg(player.internalPort);
                    const QString steam = player.steamId != 0
                        ? QString::fromLatin1(QCryptographicHash::hash(
                            QByteArray::number(player.steamId), QCryptographicHash::Sha256)
                                .toHex().left(10))
                        : QStringLiteral("(ausente)");
                    const bool collision =
                        (!player.externalIp.isEmpty() && player.externalPort != 0 &&
                         ambiguousPartyEndpoints.contains(endpointKey(player.externalIp, player.externalPort))) ||
                        (!player.internalIp.isEmpty() && player.internalPort != 0 &&
                         ambiguousPartyEndpoints.contains(endpointKey(player.internalIp, player.internalPort)));
                    const QString hostMarker = player.isHost
                        ? QStringLiteral(" | HOST INDICADO PELO CABECALHO")
                        : QString();
                    report << QStringLiteral("[%1] %2 | slot=%3 | SteamID-hash=%4 | externo=%5 | interno=%6%7%8")
                        .arg(playerNumber).arg(player.name).arg(player.wirePlayerId)
                        .arg(steam).arg(external).arg(internal)
                        .arg(collision ? QStringLiteral(" | COLISAO IP:PORTA") : QString())
                        .arg(hostMarker);
                }
                report << QStringLiteral("");
                report << QStringLiteral("Observacao: PlayerCount e o byte bruto do cabecalho; no 0x?9 ele nao e usado como quantidade de registros neste datagrama.");
                report << QStringLiteral("Sem 0x?8/0x?4, a lista de 0x?9 e parcial/nao confirmada; os pacotes sao acumulados por ate 10 segundos.");
                report << QStringLiteral("Jogadores continuam distintos pelo SteamID mesmo quando compartilham exatamente o mesmo endpoint publico.");
                report << QStringLiteral("Um endpoint ambiguo nao e usado para associar automaticamente pacotes UDP a um unico nickname.");
                self->lastPartyDiagnosticReport_ = report.join(QLatin1Char('\n'));
                self->copyPartyDiagnosticButton_->setEnabled(true);
                self->status_->setText(
                    QStringLiteral("Lobby detectado | jogadores=%1 | partystate 0x%2: cabecalho=%3, pacote=%4, combinados=%5%6")
                        .arg(self->table_->rowCount())
                        .arg(partyPacketKind, 1, 16)
                        .arg(advertisedPlayerCount)
                        .arg(packetDecodedPlayerCount)
                        .arg(combinedPlayerCount)
                        .arg(stoppedOnInvalidPlayer
                            ? QStringLiteral(" | registro invalido detectado")
                            : QString()));
            }
        }, Qt::QueuedConnection);
    }

    bool isPendingRow(int row) const {
        const auto* cell = table_->item(row, 0);
        return cell && cell->data(Qt::UserRole).toString().startsWith(QStringLiteral("mw3-peer:"));
    }

    void showPendingEndpoint(const QString& ip, quint16 port) {
        const auto key = QStringLiteral("mw3-peer:") + endpointKey(ip, port);
        for (int i = 0; i < table_->rowCount(); ++i) {
            const auto* cell = table_->item(i, 0);
            if (cell && cell->data(Qt::UserRole).toString() == key)
                return;
        }
        const bool sorting = table_->isSortingEnabled();
        table_->setSortingEnabled(false);
        const int row = table_->rowCount();
        table_->insertRow(row);
        auto* label = new QTableWidgetItem(QString::fromUtf8(kMw3PeerPendingIdentity));
        label->setData(Qt::UserRole, key);
        label->setToolTip(QStringLiteral("Tráfego recorrente. Pode ser um jogador, relay ou serviço. Identidade e host desconhecidos."));
        table_->setItem(row, 0, label);
        table_->setItem(row, 1, new QTableWidgetItem(ip));
        table_->setItem(row, 2, new QTableWidgetItem(QString::number(port)));
        table_->setItem(row, 3, new QTableWidgetItem(QStringLiteral("—")));
        table_->setSortingEnabled(sorting);
        filterRows();
        status_->setText(QStringLiteral("MW3 | %1 endpoints UDP recorrentes | identidades de rede não confirmadas")
                             .arg(table_->rowCount()));
    }

    void upsertPartyPlayerRow(const PartyPlayerInfo& player,
                              const QSet<QString>& ambiguousEndpoints) {
        const QString identityKey = player.steamId != 0
            ? QStringLiteral("steam:%1").arg(player.steamId)
            : QStringLiteral("party:%1|%2|%3|%4|%5")
                .arg(player.name, player.externalIp)
                .arg(player.externalPort)
                .arg(player.internalIp + QLatin1Char(':') + QString::number(player.internalPort))
                .arg(player.wirePlayerId);

        const bool hasExternal =
            !player.externalIp.isEmpty() && player.externalIp != QLatin1String("0.0.0.0") &&
            player.externalPort != 0;
        const bool hasInternal =
            !player.internalIp.isEmpty() && player.internalIp != QLatin1String("0.0.0.0") &&
            player.internalPort != 0;
        const QString ip = hasExternal ? player.externalIp
            : (hasInternal ? player.internalIp : QStringLiteral("—"));
        const QString port = hasExternal ? QString::number(player.externalPort)
            : (hasInternal ? QString::number(player.internalPort) : QStringLiteral("—"));
        const bool hostKnown = !hostIp_.isEmpty() || !hostInternalIp_.isEmpty();
        const bool endpointAmbiguous =
            (hasExternal && ambiguousEndpoints.contains(endpointKey(player.externalIp, player.externalPort))) ||
            (hasInternal && ambiguousEndpoints.contains(endpointKey(player.internalIp, player.internalPort)));

        int row = -1;
        for (int i = 0; i < table_->rowCount(); ++i) {
            if (table_->item(i, 0) &&
                table_->item(i, 0)->data(Qt::UserRole).toString() == identityKey) {
                row = i;
                break;
            }
        }

        const bool sorting = table_->isSortingEnabled();
        table_->setSortingEnabled(false);
        if (row < 0) {
            row = table_->rowCount();
            table_->insertRow(row);
        }
        const QString values[] = {
            player.name,
            ip,
            port,
            !hostKnown ? QStringLiteral("—")
                       : (player.isHost ? QStringLiteral("SIM") : QStringLiteral("NÃO"))
        };
        for (int column = 0; column < 4; ++column) {
            if (!table_->item(row, column))
                table_->setItem(row, column, new QTableWidgetItem());
            table_->item(row, column)->setText(values[column]);
        }
        table_->item(row, 0)->setData(Qt::UserRole, identityKey);
        table_->item(row, 0)->setData(Qt::UserRole + 1, player.isHost);
        table_->item(row, 0)->setToolTip(endpointAmbiguous
            ? QStringLiteral("SteamID distinto preservado. Este IP:porta e compartilhado/ambiguo; nao use o endpoint isoladamente para identificar o jogador.")
            : QStringLiteral("Identidade da linha: SteamID quando disponivel."));
        table_->setSortingEnabled(sorting);
        filterRows();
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
        if (!refreshBeforeExport()) return;
        const QByteArray data = csvText().toUtf8();
        const QString path = QFileDialog::getSaveFileName(
            this, QStringLiteral("CSV"), QStringLiteral("mw-lobby-endpoints.csv"),
            QStringLiteral("CSV (*.csv)"));
        if (path.isEmpty())
            return;
        QSaveFile file(path);
        if (file.open(QIODevice::WriteOnly)) {
            if (file.write(data) == data.size() && file.commit()) {
                status_->setText(QStringLiteral("CSV salvo em %1").arg(path));
                return;
            }
        }
        QMessageBox::warning(this, QStringLiteral("CSV"),
            QStringLiteral("Falha ao salvar o arquivo. ") + file.errorString());
    }

    QString csvText() const {
        QString csv;
        QTextStream out(&csv);
        const bool withSource = game_ == GameKind::MW3 || localList_.imported.isValid();
        out << "Nickname,IP,Porta,Host" << (withSource ? ",Origem\n" : "\n");
        for (int i = 0; i < localList_.names.size(); ++i) {
            out << mwdiag::csvCell(localList_.names.at(i)) << ",,,";
            if (i == localList_.hostIndex) out << "HOST";
            out << "," << mwdiag::csvCell(localList_.source) << "\n";
        }
        for (int r = 0; r < table_->rowCount(); ++r) {
            QStringList cols;
            for (int c = 0; c < 4; ++c) {
                QString value = table_->item(r, c) ? table_->item(r, c)->text() : QString();
                if (isPendingRow(r) && (c == 0 || c == 3)) value.clear();
                cols << mwdiag::csvCell(value);
            }
            if (withSource) cols << mwdiag::csvCell(isPendingRow(r)
                ? QStringLiteral("UDP sem identidade") : QStringLiteral("Jogo"));
            out << cols.join(QLatin1Char(',')) << "\n";
        }
        out.flush();
        return csv;
    }

    void filterRows() {
        renderLocalList();
        const QString term = search_->text().trimmed();
        for (int r = 0; r < table_->rowCount(); ++r) {
            bool ok = term.isEmpty();
            for (int c = 0; c < 4 && !ok; ++c)
                if (table_->item(r, c))
                    ok = table_->item(r, c)->text().contains(term, Qt::CaseInsensitive);
            table_->setRowHidden(r, !ok);
        }
    }

    QString buildHostTrafficReport() const {
        QStringList report;
        report << QStringLiteral("ESCOPO: bytes/pacotes UDP observados no seu PC para/de cada endpoint remoto.");
        report << QStringLiteral("Os bytes representam o tamanho do datagrama UDP (cabecalho + payload), nao o tamanho Ethernet nem o trafego total do peer.");
        report << QStringLiteral("A captura mede a conversa entre este PC e o endpoint; volume alto e uma heuristica, nao prova isolada de host.");

        const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
        if (trafficCaptureStartedAtMs_ > 0) {
            const qint64 elapsedMs = (std::max)(qint64(0), nowMs - trafficCaptureStartedAtMs_);
            report << QStringLiteral("Janela contabilizada: %1 s | endpoints observados: %2")
                .arg(elapsedMs / 1000).arg(stats_.size());
        } else {
            report << QStringLiteral("Janela contabilizada: indisponivel (captura ainda nao iniciou nesta sessao).");
        }

        if (lastPartyPlayers_.isEmpty()) {
            report << QStringLiteral("Sem roster armazenado para associar endpoints a jogadores.");
            return report.join(QLatin1Char('\n'));
        }

        if (lastPartystateAtMs_ > 0) {
            const qint64 ageMs = (std::max)(qint64(0), nowMs - lastPartystateAtMs_);
            report << QStringLiteral("Idade do roster usado na associacao: %1 ms").arg(ageMs);
            if (ageMs > 10000)
                report << QStringLiteral("ATENCAO: roster desatualizado; nomes/slots sao apenas a ultima associacao conhecida.");
        }
        if (lastPartyDiagnosticReport_.contains(QStringLiteral("PARCIAL/NAO CONFIRMADO")))
            report << QStringLiteral("ATENCAO: roster parcial/nao confirmado; a associacao entre endpoint e SteamID ainda pode estar incompleta.");

        QStringList localPlayers;
        QMap<QString, QStringList> playerLabelsByEndpoint;
        for (const PartyPlayerInfo& player : lastPartyPlayers_) {
            const QString name = player.name.isEmpty()
                ? QStringLiteral("(sem nickname)") : player.name;
            QString label = QStringLiteral("%1 [slot=%2]").arg(name).arg(player.wirePlayerId);
            if (player.steamId != 0) {
                const QString steamHash = QString::fromLatin1(QCryptographicHash::hash(
                    QByteArray::number(player.steamId), QCryptographicHash::Sha256)
                        .toHex().left(10));
                label += QStringLiteral(" [SteamID-hash=%1]").arg(steamHash);
            }

            if (isLocalPartyPlayer(player, localIPv4_)) {
                localPlayers << label;
                continue;
            }

            const bool hasExternal = !player.externalIp.isEmpty() &&
                player.externalIp != QLatin1String("0.0.0.0") && player.externalPort != 0;
            const bool hasInternal = !player.internalIp.isEmpty() &&
                player.internalIp != QLatin1String("0.0.0.0") && player.internalPort != 0;
            if (hasExternal && !localIPv4_.contains(player.externalIp))
                playerLabelsByEndpoint[endpointKey(player.externalIp, player.externalPort)] << label;
            if (hasInternal && !localIPv4_.contains(player.internalIp)) {
                const QString internalEndpoint = endpointKey(player.internalIp, player.internalPort);
                if (!hasExternal ||
                    internalEndpoint != endpointKey(player.externalIp, player.externalPort))
                    playerLabelsByEndpoint[internalEndpoint] << label;
            }
        }

        report << QStringLiteral("JOGADOR(ES) LOCAL(IS) EXCLUIDO(S) DOS CANDIDATOS: %1")
            .arg(localPlayers.isEmpty()
                ? QStringLiteral("(nao identificado no roster atual)")
                : localPlayers.join(QStringLiteral(" | ")));

        struct TrafficCandidate {
            QString endpoint;
            QStringList playerLabels;
            quint64 packetsSent = 0;
            quint64 packetsReceived = 0;
            quint64 bytesSent = 0;
            quint64 bytesReceived = 0;
        };
        QList<TrafficCandidate> candidates;
        for (auto it = playerLabelsByEndpoint.constBegin();
             it != playerLabelsByEndpoint.constEnd(); ++it) {
            const EndpointStats traffic = stats_.value(it.key());
            if (traffic.bytesSent == 0 && traffic.bytesReceived == 0)
                continue;
            TrafficCandidate candidate;
            candidate.endpoint = it.key();
            candidate.playerLabels = it.value();
            candidate.playerLabels.removeDuplicates();
            candidate.packetsSent = traffic.packetsSent;
            candidate.packetsReceived = traffic.packetsReceived;
            candidate.bytesSent = traffic.bytesSent;
            candidate.bytesReceived = traffic.bytesReceived;
            candidates.push_back(candidate);
        }

        if (candidates.isEmpty()) {
            report << QStringLiteral("Nenhum endpoint de jogador remoto do roster atual teve trafego UDP direcional contabilizado.");
            report << QStringLiteral("Isso pode ocorrer quando o roster esta incompleto/desatualizado, o peer usa outro endpoint/porta ou a captura ainda nao observou pacotes de jogo.");
            return report.join(QLatin1Char('\n'));
        }

        std::sort(candidates.begin(), candidates.end(),
                  [](const TrafficCandidate& a, const TrafficCandidate& b) {
            const quint64 totalA = a.bytesSent + a.bytesReceived;
            const quint64 totalB = b.bytesSent + b.bytesReceived;
            if (totalA != totalB)
                return totalA > totalB;
            return a.endpoint < b.endpoint;
        });

        quint64 maxSent = 0;
        quint64 maxReceived = 0;
        QList<int> sendLeaders;
        QList<int> receiveLeaders;
        for (int i = 0; i < candidates.size(); ++i) {
            const TrafficCandidate& candidate = candidates.at(i);
            if (candidate.bytesSent > maxSent) {
                maxSent = candidate.bytesSent;
                sendLeaders.clear();
                sendLeaders << i;
            } else if (candidate.bytesSent == maxSent && maxSent > 0) {
                sendLeaders << i;
            }
            if (candidate.bytesReceived > maxReceived) {
                maxReceived = candidate.bytesReceived;
                receiveLeaders.clear();
                receiveLeaders << i;
            } else if (candidate.bytesReceived == maxReceived && maxReceived > 0) {
                receiveLeaders << i;
            }
        }

        report << QStringLiteral("RANKING POR ENDPOINT (ordenado pelo total enviado + recebido):");
        const int shown = (std::min)(static_cast<int>(candidates.size()), 20);
        for (int i = 0; i < shown; ++i) {
            const TrafficCandidate& candidate = candidates.at(i);
            report << QStringLiteral("[%1] %2 | jogadores=%3 | enviado=%4 bytes / %5 datagramas | recebido=%6 bytes / %7 datagramas | total=%8 bytes")
                .arg(i + 1)
                .arg(candidate.endpoint)
                .arg(describeTrafficPlayerGroup(candidate.playerLabels))
                .arg(candidate.bytesSent)
                .arg(candidate.packetsSent)
                .arg(candidate.bytesReceived)
                .arg(candidate.packetsReceived)
                .arg(candidate.bytesSent + candidate.bytesReceived);
        }

        auto leaderDescription = [&](const QList<int>& leaders, const QString& label,
                                     quint64 bytes) {
            if (leaders.isEmpty())
                return QStringLiteral("%1: sem trafego").arg(label);
            if (leaders.size() != 1)
                return QStringLiteral("%1: empate entre %2 endpoints (%3 bytes)")
                    .arg(label).arg(leaders.size()).arg(bytes);
            const TrafficCandidate& leader = candidates.at(leaders.first());
            return QStringLiteral("%1: %2 | %3 | %4 bytes")
                .arg(label, leader.endpoint,
                     describeTrafficPlayerGroup(leader.playerLabels))
                .arg(bytes);
        };
        report << leaderDescription(sendLeaders, QStringLiteral("LIDER DE ENVIO DO SEU PC"), maxSent);
        report << leaderDescription(receiveLeaders, QStringLiteral("LIDER DE RECEBIMENTO NO SEU PC"), maxReceived);

        const bool uniqueBidirectionalLeader =
            !sendLeaders.isEmpty() && !receiveLeaders.isEmpty() &&
            sendLeaders.size() == 1 && receiveLeaders.size() == 1 &&
            sendLeaders.first() == receiveLeaders.first() &&
            isBidirectionalTrafficLeader(
                candidates.at(sendLeaders.first()).bytesSent,
                candidates.at(sendLeaders.first()).bytesReceived,
                maxSent, maxReceived, true, true);
        if (uniqueBidirectionalLeader) {
            const TrafficCandidate& leader = candidates.at(sendLeaders.first());
            report << QStringLiteral("CANDIDATO BIDIRECIONAL MAIS FORTE (HEURISTICA): %1 | %2")
                .arg(leader.endpoint, describeTrafficPlayerGroup(leader.playerLabels));
            if (leader.playerLabels.size() > 1)
                report << QStringLiteral("O endpoint lider e compartilhado por varios SteamIDs; nao e possivel escolher um nickname apenas pelo trafego agregado.");
            else
                report << QStringLiteral("Um unico jogador do roster corresponde ao endpoint, mas o papel de host ainda precisa de confirmacao independente.");
        } else {
            report << QStringLiteral("SEM CANDIDATO BIDIRECIONAL UNICO: os lideres de envio/recebimento diferem, ha empate ou falta trafego em uma das direcoes.");
        }
        report << QStringLiteral("A classificacao exclui o jogador local identificado pelo IP interno Realtek; ela nao declara automaticamente o host quando os dados sao ambiguos.");
        return report.join(QLatin1Char('\n'));
    }

    void copyIw4xDediGuide() {
        lastForceHostReport_ = buildIw4xDediResearchGuide().join(QLatin1Char('\n'));
        QApplication::clipboard()->setText(lastForceHostReport_);
        forceHostStatus_->setText(QStringLiteral("Guia IW4x / DEDI copiado | Force Host permanece somente leitura"));
        QMessageBox box(this);
        box.setIcon(QMessageBox::Information);
        box.setWindowTitle(QStringLiteral("Guia IW4x / DEDI"));
        box.setText(QStringLiteral("O guia de compatibilidade foi copiado. Ele separa o servidor dedicado IW4x do modelo de lobby P2P do MW2 Steam."));
        box.setDetailedText(lastForceHostReport_);
        box.exec();
    }

    void scanForceHostXrefs(bool showDialog = true) {
        const QString proc = processNameEdit_->text().trimmed();
        if (proc.compare(QStringLiteral("iw4mp.exe"), Qt::CaseInsensitive) != 0) {
            QMessageBox::warning(this, QStringLiteral("Force Host - referencias x64"),
                QStringLiteral("Este scan foi preparado para o multiplayer MW2 (iw4mp.exe)."));
            return;
        }

        const DWORD pid = findProcessId(proc);
        if (!pid) {
            QMessageBox::warning(this, QStringLiteral("Force Host - referencias x64"),
                QStringLiteral("Processo iw4mp.exe nao encontrado. Abra o MW2 antes do scan."));
            return;
        }

        const auto bitness = processIs64Bit(pid);
        if (!bitness || !*bitness) {
            QMessageBox::warning(this, QStringLiteral("Force Host - referencias x64"),
                QStringLiteral("O processo detectado nao e x64 ou sua arquitetura nao pode ser confirmada. "
                               "Nenhum scan foi executado."));
            return;
        }

        MainModuleInfo module;
        if (!getMainModuleInfo(pid, &module)) {
            QMessageBox::warning(this, QStringLiteral("Force Host - referencias x64"),
                QStringLiteral("Nao foi possivel consultar o modulo principal."));
            return;
        }

        const QString imagePath = processImagePath(pid);
        const QString imageHash = processSha256(pid);
        const QString scannerPath = processImagePath(GetCurrentProcessId());
        const QString scannerHash = processSha256(GetCurrentProcessId());
        const QStringList names = {
            QStringLiteral("Live_CanHostServer"),
            QStringLiteral("CanHostServer"),
            QStringLiteral("requireOpenNat"),
            QStringLiteral("xblive_hostingprivateparty"),
            QStringLiteral("hostingprivateparty"),
            QStringLiteral("xblive_privatematch"),
            QStringLiteral("party_host"),
            QStringLiteral("party_hostmigration"),
            QStringLiteral("party_connectTimeout"),
            QStringLiteral("party_connecttimeout"),
            QStringLiteral("party_minplayers"),
            QStringLiteral("party_IAmSelected"),
            QStringLiteral("force_host"),
            QStringLiteral("party_maxplayers"),
            QStringLiteral("party_matchedPlayerCount"),
            QStringLiteral("party_searchPauseTime"),
            QStringLiteral("party_maxTeamDiff"),
            // Additional NAT/host-eligibility names observed in the public
            // x86 reference implementation; presence/effect must be checked
            // independently in the stock Steam x64 executable.
            QStringLiteral("bandwidthtest_enable"),
            QStringLiteral("party_autoTeams"),
            // Candidate names collected from public MW2 PC command/DVAR
            // inventories. Presence and effect must be confirmed per build.
            QStringLiteral("party_connectToOthers"),
            QStringLiteral("party_currentSearchTier"),
            QStringLiteral("party_defaultSearchTier"),
            QStringLiteral("party_maxSearchTier"),
            QStringLiteral("party_maxPrivatePartyPlayers"),
            QStringLiteral("party_minLobbyTime"),
            QStringLiteral("party_msPerTier"),
            QStringLiteral("party_searchRandomDelay"),
            QStringLiteral("party_searchResultsLifetime"),
            QStringLiteral("party_searchResultsMin"),
            QStringLiteral("party_autoteams"),
            QStringLiteral("party_gametype"),
            QStringLiteral("party_mapname"),
            QStringLiteral("party_pregameStartTimerLength"),
            QStringLiteral("party_gameStartTimerLength"),
            QStringLiteral("party_teambased"),
            QStringLiteral("partymigrate_broadcast_interval"),
            QStringLiteral("partymigrate_cpuBonusPing"),
            QStringLiteral("partymigrate_cpuBonusThreshold"),
            QStringLiteral("partymigrate_pingtest_retry"),
            QStringLiteral("partymigrate_pingtest_timeout"),
            QStringLiteral("partymigrate_selectiontime"),
            QStringLiteral("partymigrate_timeout"),
            QStringLiteral("partymigrate_timeoutmax"),
            QStringLiteral("badhost_endGameIfISuck"),
            QStringLiteral("badhost_debug"),
            QStringLiteral("badhost_maxDoISuckFrames"),
            QStringLiteral("badhost_maxHappyPingTime"),
            QStringLiteral("badhost_minPercentClientsUnhappyToSuck"),
            QStringLiteral("badhost_minTotalClientsForHappyTest"),
            QStringLiteral("bandwidthtest_announceinterval"),
            QStringLiteral("bandwidthtest_duration"),
            QStringLiteral("bandwidthtest_maxpacketsize"),
            QStringLiteral("bandwidthtest_quota"),
            QStringLiteral("bandwidthtest_rounds"),
            QStringLiteral("bandwidthtest_timeout"),
            QStringLiteral("onlinegame"),
            QStringLiteral("onlinegameandhost"),
            QStringLiteral("onlineunrankedgameandhost"),
            QStringLiteral("sv_maxclients"),
            // Dedicated-server DVARs documented by IW4x. These are not
            // presumed to exist or behave the same in stock Steam iw4mp.exe.
            QStringLiteral("party_enable"),
            QStringLiteral("sv_lanonly"),
            QStringLiteral("net_port"),
            QStringLiteral("sv_timeout"),
            QStringLiteral("sv_reconnectlimit"),
            QStringLiteral("sv_replaceBots"),
            QStringLiteral("sv_voice"),
            QStringLiteral("sv_voicequality"),
            QStringLiteral("sv_hostname")
        };

        forceHostStatus_->setText(QStringLiteral("Buscando referências x64 no código (somente leitura)..."));
        QApplication::setOverrideCursor(Qt::WaitCursor);
        QApplication::processEvents();
        const auto stringHits = scanModuleForAsciiStrings(pid, module, names, 32);
        const auto references = scanModuleForRipStringReferences(
            pid, module, stringHits, 4096);
        QMap<uintptr_t, QString> knownStringLabels;
        for (auto it = stringHits.constBegin(); it != stringHits.constEnd(); ++it) {
            for (const uintptr_t address : it.value())
                knownStringLabels.insert(address, it.key());
        }

        // Signatures published by the community IW4 MP x64 controller source.
        // They are candidates only until match counts and the target build are checked.
        const QString partyHostFrameSignature =
            QStringLiteral("44 89 44 24 ?? 89 54 24 ?? 57");
        const QString dvarFindVarSignature =
            QStringLiteral("48 89 5C 24 ?? 57 48 83 EC 20 48 89 6C 24");
        // Croella's g_lobbyData symbol resolves the LEA at match+7 to the
        // global PartyData* slot. This is used only for bounded read-only
        // pointer-chain inspection; it is never used as a write target.
        const QString lobbyDataSignature =
            QStringLiteral("48 83 EC 28 45 33 C0 48 8D 0D ?? ?? ?? ?? "
                           "41 8D 50 02 E8 ?? ?? ?? ?? 45 33 C0 "
                           "48 8D 0D ?? ?? ?? ?? 41 8D 50 02 "
                           "48 83 C4 28 E9 ?? ?? ?? ??");
        // Independent read-only server-state anchor published by the same
        // x64 IW4 MP reference. The first RIP operand is g_svsClientCount;
        // the second names the g_svsClients array base. Both are candidates
        // until the anchor is unique, a complete .pdata entry, and resolves
        // to readable/writable data in the current process.
        const QString serverClientCountAnchorSignature =
            QStringLiteral("48 89 5C 24 ?? 57 48 83 EC 20 8B 05 ?? ?? ?? ?? "
                           "48 8D 1D ?? ?? ?? ?? 33 FF 85 C0 7E ?? 0F 1F 00 "
                           "83 3B 01 7E ?? 48 8B CB E8 ?? ?? ?? ?? 8B 05");
        const auto partyHostFrameHits = scanModuleExecutablePatternHits(
            pid, module, parsePattern(partyHostFrameSignature), 16);
        const auto dvarFindVarPatternHits = scanModuleExecutablePatternHits(
            pid, module, parsePattern(dvarFindVarSignature), 16);
        const auto lobbyDataHits = scanModuleExecutablePatternHits(
            pid, module, parsePattern(lobbyDataSignature), 16);
        const auto serverClientCountAnchorPatternHits = scanModuleExecutablePatternHits(
            pid, module, parsePattern(serverClientCountAnchorSignature), 16);
        const auto runtimeFunctionRanges = readX64RuntimeFunctionTable(pid, module);
        // A function signature must fit wholly inside one .pdata runtime
        // function. The previous report demonstrated a 14-byte pattern made
        // from the tail of one function plus the prologue of the next.
        std::vector<uintptr_t> dvarFindVarHits;
        const size_t dvarFindVarPatternSize = parsePattern(dvarFindVarSignature).size();
        for (const uintptr_t hit : dvarFindVarPatternHits) {
            const X64RuntimeFunctionRange* owner =
                findX64RuntimeFunctionRange(runtimeFunctionRanges, hit);
            if (owner && hit <= owner->endVa &&
                dvarFindVarPatternSize <= owner->endVa - hit)
                dvarFindVarHits.push_back(hit);
        }
        std::vector<uintptr_t> serverClientCountAnchorHits;
        const size_t serverClientCountAnchorPatternSize =
            parsePattern(serverClientCountAnchorSignature).size();
        for (const uintptr_t hit : serverClientCountAnchorPatternHits) {
            const X64RuntimeFunctionRange* owner =
                findX64RuntimeFunctionRange(runtimeFunctionRanges, hit);
            if (owner && hit == owner->beginVa && hit <= owner->endVa &&
                serverClientCountAnchorPatternSize <= owner->endVa - hit)
                serverClientCountAnchorHits.push_back(hit);
        }
        QApplication::restoreOverrideCursor();

        QStringList lines;
        lines << QStringLiteral("MW2 FORCE HOST - REFERENCIAS RIP-RELATIVAS x64");
        lines << QStringLiteral("IDENTIFICACAO DO SCANNER:");
        lines << QStringLiteral("Versao do scanner: 2.4.3 (XREFs de slots DVAR selecionados confirmados a partir de entradas .pdata)");
        lines << QStringLiteral("Formato do relatorio: 9");
        lines << QStringLiteral("Commit fonte: %1").arg(QString::fromLatin1(MW2_LOBBY_ADMIN_GIT_COMMIT));
        lines << QStringLiteral("Executavel do scanner: %1").arg(scannerPath.isEmpty()
            ? QStringLiteral("(indisponivel)") : scannerPath);
        lines << QStringLiteral("SHA256 do scanner: %1").arg(scannerHash.isEmpty()
            ? QStringLiteral("(indisponivel)") : scannerHash);
        lines << QStringLiteral("Modo: SOMENTE LEITURA");
        lines << QStringLiteral("PID: %1").arg(pid);
        lines << QStringLiteral("Executavel: %1").arg(imagePath.isEmpty()
            ? QStringLiteral("(indisponivel)") : imagePath);
        lines << QStringLiteral("SHA256 do arquivo: %1").arg(imageHash.isEmpty()
            ? QStringLiteral("(indisponivel)") : imageHash);
        lines << QStringLiteral("Arquitetura: 64-bit (confirmada)");
        lines << QStringLiteral("Base do modulo: 0x%1").arg(module.base, 0, 16);
        lines << QStringLiteral("Tamanho da imagem: 0x%1").arg(module.imageSize, 0, 16);
        lines << QStringLiteral("");
        lines << QStringLiteral("STRINGS NO MODULO PRINCIPAL:");
        for (const QString& name : names) {
            const QList<uintptr_t> hits = stringHits.value(name);
            if (hits.isEmpty()) {
                lines << QStringLiteral("%1: nao encontrada").arg(name);
                continue;
            }
            QStringList addresses;
            for (const uintptr_t address : hits) {
                const QString rva = address >= module.base
                    ? QStringLiteral(" (RVA +0x%1)").arg(address - module.base, 0, 16)
                    : QString();
                addresses << QStringLiteral("0x%1%2").arg(address, 0, 16).arg(rva);
            }
            lines << QStringLiteral("%1: %2 ocorrencia(s): %3")
                         .arg(name).arg(hits.size()).arg(addresses.join(QStringLiteral(", ")));
        }

        lines << QStringLiteral("");
        lines << QStringLiteral("CLASSIFICACAO DOS NOMES CANDIDATOS:");
        lines << QStringLiteral("Grupo e quantidade de strings encontradas; a classificacao e contextual, nao confirma DVAR ativo ou editavel.");
        for (const QString& name : names) {
            const QString category = lobbyParameterCategory(name);
            if (category.isEmpty())
                continue;
            const QList<uintptr_t> hits = stringHits.value(name);
            lines << QStringLiteral("%1 | grupo=%2 | ocorrencias=%3")
                         .arg(name).arg(category).arg(hits.size());
        }

        lines << QStringLiteral("");
        lines << QStringLiteral("ASSINATURAS CANDIDATAS DO PROJETO IW4 MP x64:");
        auto appendSignatureHits = [&](const QString& label, const QString& signature,
                                       const std::vector<uintptr_t>& hits) {
            lines << QStringLiteral("%1 | pattern=%2 | ocorrencias=%3")
                         .arg(label).arg(signature).arg(hits.size());
            for (const uintptr_t address : hits) {
                const QString rva = address >= module.base
                    ? QStringLiteral(" (RVA +0x%1)").arg(address - module.base, 0, 16)
                    : QString();
                lines << QStringLiteral("  0x%1%2").arg(address, 0, 16).arg(rva);
            }
            if (hits.size() >= 16)
                lines << QStringLiteral("  (limite de 16 resultados atingido; pode haver mais ocorrencias)");
        };
        appendSignatureHits(QStringLiteral("PartyHost_Frame"),
                            partyHostFrameSignature, partyHostFrameHits);
        appendSignatureHits(QStringLiteral("Dvar_FindVar (hit bruto de bytes)"),
                            dvarFindVarSignature, dvarFindVarPatternHits);
        appendSignatureHits(QStringLiteral("Dvar_FindVar (assinatura inteira em uma faixa .pdata)"),
                            dvarFindVarSignature, dvarFindVarHits);
        appendSignatureHits(QStringLiteral("g_lobbyData (referencia Croella; cadeia rejeitada no hash anterior)"),
                            lobbyDataSignature, lobbyDataHits);
        appendSignatureHits(QStringLiteral("g_svsClientCount anchor (hit bruto)"),
                            serverClientCountAnchorSignature, serverClientCountAnchorPatternHits);
        appendSignatureHits(QStringLiteral("g_svsClientCount anchor (.pdata exata + assinatura completa)"),
                            serverClientCountAnchorSignature, serverClientCountAnchorHits);

        lines << QStringLiteral("");
        lines << QStringLiteral("VALIDACAO PE x64 (.pdata / RUNTIME_FUNCTION):");
        lines << QStringLiteral("Entradas de funcao x64 validas lidas: %1")
                     .arg(runtimeFunctionRanges.size());
        const X64RuntimeFunctionRange* partyHostRange =
            partyHostFrameHits.size() == 1
                ? findX64RuntimeFunctionRange(runtimeFunctionRanges, partyHostFrameHits.front())
                : nullptr;
        const X64RuntimeFunctionRange* dvarFindRange =
            dvarFindVarHits.size() == 1
                ? findX64RuntimeFunctionRange(runtimeFunctionRanges, dvarFindVarHits.front())
                : nullptr;
        auto appendRuntimeRange = [&](const QString& label, uintptr_t hit,
                                      const X64RuntimeFunctionRange* range) {
            if (!range) {
                lines << QStringLiteral("%1: sem faixa .pdata unica correspondente (nao validado)")
                             .arg(label);
                return;
            }
            const uintptr_t beginRva = range->beginVa - module.base;
            const uintptr_t endRva = range->endVa - module.base;
            const bool exactEntry = hit == range->beginVa;
            const size_t functionSize = static_cast<size_t>(range->endVa - range->beginVa);
            const size_t signatureSize = label == QStringLiteral("Dvar_FindVar")
                ? parsePattern(dvarFindVarSignature).size()
                : parsePattern(partyHostFrameSignature).size();
            const bool signatureFits = hit >= range->beginVa &&
                hit <= range->endVa && signatureSize <= range->endVa - hit;
            lines << QStringLiteral("%1: inicio=0x%2 (RVA +0x%3), fim=0x%4 (RVA +0x%5), tamanho=0x%6, unwindRVA=+0x%7, assinatura_no_inicio=%8, assinatura_completa_na_faixa=%9 (bytes=%10)")
                         .arg(label)
                         .arg(range->beginVa, 0, 16)
                         .arg(beginRva, 0, 16)
                         .arg(range->endVa, 0, 16)
                         .arg(endRva, 0, 16)
                         .arg(functionSize, 0, 16)
                         .arg(range->unwindInfoRva, 0, 16)
                         .arg(exactEntry ? QStringLiteral("sim") : QStringLiteral("nao; offset +0x%1").arg(hit - range->beginVa))
                         .arg(signatureFits ? QStringLiteral("sim") : QStringLiteral("NAO"))
                         .arg(signatureSize);
            const X64UnwindInfoSummary unwind = inspectX64UnwindInfo(pid, module, *range);
            lines << QStringLiteral("  UNWIND_INFO: legivel=%1 | estruturalmente_coerente=%2 | version=%3 | flags=0x%4 | prologSize=0x%5 | codeCount=%6 | frameReg=%7 | frameOffset=%8 | bytes=%9 | verificacao=%10")
                         .arg(unwind.readable ? QStringLiteral("sim") : QStringLiteral("nao"))
                         .arg(unwind.structurallyValid ? QStringLiteral("sim") : QStringLiteral("NAO"))
                         .arg(unwind.version)
                         .arg(unwind.flags, 0, 16)
                         .arg(unwind.prologSize, 0, 16)
                         .arg(unwind.codeCount)
                         .arg(unwind.frameRegister)
                         .arg(unwind.frameOffset)
                         .arg(unwind.totalBytes)
                         .arg(unwind.issue);
            if (!unwind.rawBytes.isEmpty()) {
                lines << QStringLiteral("  UNWIND_INFO bruto: %1")
                             .arg(QString::fromLatin1(unwind.rawBytes.toHex(' ').toUpper()));
                for (const QString& operation : unwind.decodedOperations)
                    lines << QStringLiteral("    %1").arg(operation);
            }
            lines << QStringLiteral("  bytes iniciais: %1")
                         .arg(remoteMemoryPreview(pid, range->beginVa, (std::min)(functionSize, static_cast<size_t>(160))));
            if (unwind.structurallyValid && functionSize > 0 && functionSize <= 64 * 1024) {
                QByteArray runtimeFunctionCode;
                if (readProcessBytes(pid, range->beginVa, functionSize, &runtimeFunctionCode)) {
                    const X64DisassemblySummary runtimeDisassembly = disassembleX64ReadOnly(
                        runtimeFunctionCode, range->beginVa, knownStringLabels, 64);
                    lines << QStringLiteral("  Capstone corpo completo: disponivel=%1 | completo=%2 | instrucoes=%3 | bytes=%4/%5")
                        .arg(runtimeDisassembly.available ? QStringLiteral("sim") : QStringLiteral("nao"))
                        .arg(runtimeDisassembly.complete ? QStringLiteral("sim") : QStringLiteral("nao"))
                        .arg(static_cast<qulonglong>(runtimeDisassembly.instructionCount))
                        .arg(static_cast<qulonglong>(runtimeDisassembly.bytesDecoded))
                        .arg(static_cast<qulonglong>(functionSize));
                    if (runtimeDisassembly.available) {
                        for (const QString& instruction : runtimeDisassembly.relevantInstructions)
                            lines << QStringLiteral("    %1").arg(instruction);
                    } else if (!runtimeDisassembly.error.isEmpty()) {
                        lines << QStringLiteral("    Capstone: %1").arg(runtimeDisassembly.error);
                    }
                } else {
                    lines << QStringLiteral("  Capstone omitido: leitura integral da funcao falhou.");
                }
            } else {
                lines << QStringLiteral("  Capstone omitido: tamanho ou UNWIND_INFO nao passou na validacao.");
            }
        };
        if (partyHostFrameHits.size() == 1)
            appendRuntimeRange(QStringLiteral("PartyHost_Frame"), partyHostFrameHits.front(), partyHostRange);
        else
            lines << QStringLiteral("PartyHost_Frame: faixa nao consultada porque a assinatura nao e unica");
        if (dvarFindVarHits.size() == 1)
            appendRuntimeRange(QStringLiteral("Dvar_FindVar"), dvarFindVarHits.front(), dvarFindRange);
        else
            lines << QStringLiteral("Dvar_FindVar: nenhum hit validado; assinatura bruta nao pode cruzar limites .pdata");

        // Cross-check the community IsHost() heuristic without writing or
        // invoking game code. This reads only the resolved integer global.
        lines << QStringLiteral("");
        lines << QStringLiteral("SINAL READ-ONLY g_svsClientCount (CANDIDATO DE SERVIDOR ATIVO):");
        if (serverClientCountAnchorPatternHits.size() != 1) {
            lines << QStringLiteral("Âncora bruta ausente/ambígua: %1 hit(s); contador não resolvido.")
                         .arg(serverClientCountAnchorPatternHits.size());
        } else if (serverClientCountAnchorHits.size() != 1) {
            const uintptr_t rawHit = serverClientCountAnchorPatternHits.front();
            const X64RuntimeFunctionRange* rawOwner =
                findX64RuntimeFunctionRange(runtimeFunctionRanges, rawHit);
            if (!rawOwner)
                lines << QStringLiteral("Âncora rejeitada: sem faixa .pdata única.");
            else if (rawHit != rawOwner->beginVa)
                lines << QStringLiteral("Âncora rejeitada: padrão começa dentro da função (offset +0x%1).")
                             .arg(rawHit - rawOwner->beginVa, 0, 16);
            else
                lines << QStringLiteral("Âncora rejeitada: assinatura não cabe integralmente na faixa .pdata.");
        } else {
            const uintptr_t anchor = serverClientCountAnchorHits.front();
            const X64RuntimeFunctionRange* owner =
                findX64RuntimeFunctionRange(runtimeFunctionRanges, anchor);
            const X64UnwindInfoSummary unwind = owner
                ? inspectX64UnwindInfo(pid, module, *owner) : X64UnwindInfoSummary{};
            lines << QStringLiteral("Âncora única em RVA +0x%1; início .pdata exato; assinatura completa=%2; UNWIND_INFO=%3")
                         .arg(anchor - module.base, 0, 16)
                         .arg(owner && anchor == owner->beginVa &&
                              serverClientCountAnchorPatternSize <= owner->endVa - anchor
                                  ? QStringLiteral("sim") : QStringLiteral("NAO"))
                         .arg(unwind.structurallyValid
                                  ? QStringLiteral("coerente") : QStringLiteral("não validado"));
            uintptr_t countGlobal = 0;
            uintptr_t clientsArrayBase = 0;
            const bool countResolved =
                anchor <= (std::numeric_limits<uintptr_t>::max)() - 10 &&
                resolveRipRelativeOperand(pid, anchor + 10,
                    QByteArray::fromHex("8B05"), 6, &countGlobal);
            const bool clientsResolved =
                anchor <= (std::numeric_limits<uintptr_t>::max)() - 16 &&
                resolveRipRelativeOperand(pid, anchor + 16,
                    QByteArray::fromHex("488D1D"), 7, &clientsArrayBase);
            const bool countGlobalInImage = countResolved &&
                countGlobal >= module.base &&
                countGlobal - module.base <= module.imageSize - sizeof(int32_t);
            const bool countGlobalAligned = countResolved &&
                (countGlobal % alignof(int32_t)) == 0;
            const bool clientsArrayInImage = clientsResolved &&
                clientsArrayBase >= module.base &&
                clientsArrayBase - module.base < module.imageSize;
            lines << QStringLiteral("g_svsClientCount global: %1")
                         .arg(countResolved
                             ? QStringLiteral("0x%1 (RVA %2)").arg(static_cast<qulonglong>(countGlobal), 0, 16)
                                 .arg(countGlobalInImage
                                     ? QStringLiteral("+0x%1").arg(countGlobal - module.base, 0, 16)
                                     : QStringLiteral("fora da imagem do módulo"))
                             : QStringLiteral("RIP-relative não resolvido"));
            lines << QStringLiteral("g_svsClients array base (sem leitura de slots): %1")
                         .arg(clientsResolved
                             ? QStringLiteral("0x%1 (RVA %2)").arg(static_cast<qulonglong>(clientsArrayBase), 0, 16)
                                 .arg(clientsArrayInImage
                                     ? QStringLiteral("+0x%1").arg(clientsArrayBase - module.base, 0, 16)
                                     : QStringLiteral("fora da imagem do módulo"))
                             : QStringLiteral("RIP-relative não resolvido"));
            if (!owner || !unwind.structurallyValid || !countGlobalInImage ||
                !countGlobalAligned) {
                lines << QStringLiteral("Contador não lido: âncora/UNWIND_INFO/operando, pertencimento à imagem ou alinhamento não passou nas verificações.");
            } else {
                MEMORY_BASIC_INFORMATION countInfo{};
                if (!queryRemoteRange(pid, countGlobal, sizeof(int32_t), true, &countInfo)) {
                    lines << QStringLiteral("Contador não lido: destino não está em uma região READWRITE legível.");
                } else {
                    QByteArray countBytes;
                    if (!readProcessBytes(pid, countGlobal, sizeof(int32_t), &countBytes)) {
                        lines << QStringLiteral("Contador não lido: ReadProcessMemory falhou.");
                    } else {
                        int32_t clientCount = -1;
                        memcpy(&clientCount, countBytes.constData(), sizeof(clientCount));
                        const bool plausible = clientCount >= 0 && clientCount <= 18;
                        lines << QStringLiteral("Valor atual de g_svsClientCount: %1 | intervalo plausível 0..18=%2 | região=%3")
                                     .arg(clientCount)
                                     .arg(plausible ? QStringLiteral("sim") : QStringLiteral("não"))
                                     .arg(memoryProtectionName(countInfo.Protect));
                        lines << QStringLiteral("Leitura comunitária: gscr::IsHost() retorna (*g_svsClientCount > 0). Aqui isso é tratado apenas como candidato a servidor local ativo, não como prova isolada de que a máquina venceu a eleição do host.");
                    }
                }
            }
        }

        // The prior report showed a 0x0A .pdata range for a 14-byte
        // Dvar_FindVar signature. Print the bytes beyond that range and the
        // immediately adjacent unwind entries so a short thunk/fragment can
        // be distinguished from a false positive. This remains read-only.
        lines << QStringLiteral("");
        lines << QStringLiteral("CONTEXTO ESTENDIDO Dvar_FindVar (.pdata adjacente):");
        if (dvarFindVarPatternHits.size() == 1) {
            const uintptr_t rawDvarHit = dvarFindVarPatternHits.front();
            const X64RuntimeFunctionRange* rawDvarRange =
                findX64RuntimeFunctionRange(runtimeFunctionRanges, rawDvarHit);
            lines << QStringLiteral("bytes a partir do hit bruto (ate 96 bytes): %1")
                         .arg(remoteMemoryPreview(pid, rawDvarHit, 96));
            const bool rawPatternFits = rawDvarRange &&
                rawDvarHit <= rawDvarRange->endVa &&
                dvarFindVarPatternSize <= rawDvarRange->endVa - rawDvarHit;
            if (!rawPatternFits && rawDvarRange) {
                lines << QStringLiteral("REJEITADO: o hit bruto tem apenas 0x%1 bytes restantes na faixa .pdata, mas a assinatura exige 0x%2 bytes.")
                             .arg(rawDvarRange->endVa - rawDvarHit, 0, 16)
                             .arg(dvarFindVarPatternSize, 0, 16);
                lines << QStringLiteral("Os bytes restantes pertencem a outra entrada .pdata; este hit nao identifica Dvar_FindVar.");
            }
            if (rawDvarRange) {
                auto rangeIt = std::find_if(runtimeFunctionRanges.cbegin(),
                    runtimeFunctionRanges.cend(),
                    [&](const X64RuntimeFunctionRange& item) {
                        return item.beginVa == rawDvarRange->beginVa &&
                               item.endVa == rawDvarRange->endVa &&
                               item.unwindInfoRva == rawDvarRange->unwindInfoRva;
                    });
                if (rangeIt != runtimeFunctionRanges.cend()) {
                    const size_t index = static_cast<size_t>(
                        std::distance(runtimeFunctionRanges.cbegin(), rangeIt));
                    const auto appendAdjacent = [&](const QString& label,
                                                     const X64RuntimeFunctionRange& range) {
                        const size_t length = static_cast<size_t>(range.endVa - range.beginVa);
                        const X64UnwindInfoSummary info =
                            inspectX64UnwindInfo(pid, module, range);
                        lines << QStringLiteral("%1: inicioRVA=+0x%2 fimRVA=+0x%3 tamanho=0x%4 unwindRVA=+0x%5 unwind=%6")
                                     .arg(label)
                                     .arg(range.beginVa - module.base, 0, 16)
                                     .arg(range.endVa - module.base, 0, 16)
                                     .arg(length, 0, 16)
                                     .arg(range.unwindInfoRva, 0, 16)
                                     .arg(info.structurallyValid
                                         ? QStringLiteral("coerente")
                                         : QStringLiteral("NAO validado: %1").arg(info.issue));
                        lines << QStringLiteral("  bytes: %1")
                                     .arg(remoteMemoryPreview(pid, range.beginVa,
                                         (std::min)(length, static_cast<size_t>(64))));
                    };
                    if (index > 0)
                        appendAdjacent(QStringLiteral("Faixa .pdata anterior"), runtimeFunctionRanges[index - 1]);
                    else
                        lines << QStringLiteral("Faixa .pdata anterior: inexistente na tabela");
                    if (index + 1 < runtimeFunctionRanges.size())
                        appendAdjacent(QStringLiteral("Faixa .pdata seguinte"), runtimeFunctionRanges[index + 1]);
                    else
                        lines << QStringLiteral("Faixa .pdata seguinte: inexistente na tabela");
                } else {
                    lines << QStringLiteral("Nao foi possivel localizar o indice da faixa na tabela .pdata");
                }
            }
        } else if (dvarFindVarPatternHits.size() > 1) {
            lines << QStringLiteral("Contexto estendido omitido: hit bruto Dvar_FindVar ambiguo");
        } else {
            lines << QStringLiteral("Nenhum hit bruto Dvar_FindVar nesta build.");
        }

        // Croella's public symbol resolves a global PartyData* slot. Follow
        // only the first two pointer fields and read the reference-derived
        // publicSlots candidate as an integer. Never dump XSESSION_INFO,
        // session keys, or the rest of the session object.
        lines << QStringLiteral("");
        lines << QStringLiteral("VALIDACAO READ-ONLY PartyData / SessionData:");
        if (lobbyDataHits.size() != 1) {
            lines << QStringLiteral("g_lobbyData: assinatura ausente/ambigua (%1 hits); cadeia nao seguida")
                         .arg(lobbyDataHits.size());
        } else {
            uintptr_t globalPartySlot = 0;
            const bool resolvedSlot = lobbyDataHits.front() <=
                    (std::numeric_limits<uintptr_t>::max)() - 7 &&
                resolveRipRelativeOperand(pid, lobbyDataHits.front() + 7,
                    QByteArray::fromHex("488D0D"), 7, &globalPartySlot);
            lines << QStringLiteral("g_lobbyData hit: RVA +0x%1")
                         .arg(lobbyDataHits.front() - module.base, 0, 16);
            if (!resolvedSlot) {
                lines << QStringLiteral("LEA RIP-relative do g_lobbyData nao foi resolvida");
            } else {
                lines << QStringLiteral("slot global PartyData*: 0x%1 (RVA %2)")
                             .arg(globalPartySlot, 0, 16)
                             .arg(globalPartySlot >= module.base
                                 ? QStringLiteral("+0x%1").arg(globalPartySlot - module.base, 0, 16)
                                 : QStringLiteral("fora do modulo"));
                QByteArray partyPointerBytes;
                uintptr_t partyPointer = 0;
                if (!readProcessBytes(pid, globalPartySlot, sizeof(partyPointer),
                                      &partyPointerBytes)) {
                    lines << QStringLiteral("ponteiro global nao legivel");
                } else {
                    memcpy(&partyPointer, partyPointerBytes.constData(), sizeof(partyPointer));
                    lines << QStringLiteral("PartyData* atual: 0x%1")
                                 .arg(partyPointer, 0, 16);
                    if (!partyPointer) {
                        lines << QStringLiteral("PartyData* nulo (entre em uma party/lobby e repita o scan)");
                    } else if (partyPointer > (std::numeric_limits<uintptr_t>::max)() -
                                               sizeof(uintptr_t)) {
                        lines << QStringLiteral("PartyData* fora do intervalo de endereco valido");
                    } else {
                        lines << QStringLiteral("bytes do objeto apontado por g_lobbyData (primeiros 32): %1")
                                     .arg(remoteMemoryPreview(pid, partyPointer, 32));
                        QByteArray sessionPointerBytes;
                        uintptr_t sessionPointer = 0;
                        if (!readProcessBytes(pid, partyPointer, sizeof(sessionPointer),
                                              &sessionPointerBytes)) {
                            lines << QStringLiteral("primeiro campo de PartyData nao legivel");
                        } else {
                            memcpy(&sessionPointer, sessionPointerBytes.constData(),
                                   sizeof(sessionPointer));
                            lines << QStringLiteral("PartyData.session (primeiro campo segundo Croella): 0x%1")
                                         .arg(sessionPointer, 0, 16);
                            if (!sessionPointer) {
                                lines << QStringLiteral("Ponteiro do primeiro campo nulo");
                            } else if (sessionPointer >
                                       (std::numeric_limits<uintptr_t>::max)() - 0x22C - sizeof(int32_t)) {
                                lines << QStringLiteral("Ponteiro do primeiro campo fora do intervalo de endereco valido");
                            } else {
                                const bool sessionTargetWritable =
                                    queryRemoteRange(pid, sessionPointer, 16, true);
                                lines << QStringLiteral("primeiro campo aponta para: %1")
                                             .arg(remoteMemoryPreview(pid, sessionPointer, 16));
                                const QString pointedAscii = remoteAsciiCString(pid, sessionPointer, 48);
                                if (!pointedAscii.isEmpty())
                                    lines << QStringLiteral("texto ASCII no destino: \"%1\"")
                                                 .arg(pointedAscii);
                                if (!sessionTargetWritable) {
                                    lines << QStringLiteral("CADEIA CROELLA REJEITADA: o primeiro campo aponta para uma regiao que nao e READWRITE; nao e tratado como SessionData e o offset publicSlots nao sera lido.");
                                } else {
                                    constexpr uintptr_t kCroellaPublicSlotsOffsetInSessionData = 0x22C;
                                    if (!queryRemoteRange(pid,
                                            sessionPointer + kCroellaPublicSlotsOffsetInSessionData,
                                            sizeof(int32_t), true)) {
                                        lines << QStringLiteral("publicSlots +0x22C nao consultado: campo nao esta em regiao READWRITE confirmada");
                                    } else {
                                        QByteArray publicSlotsBytes;
                                        if (readProcessBytes(pid,
                                                sessionPointer + kCroellaPublicSlotsOffsetInSessionData,
                                                sizeof(int32_t), &publicSlotsBytes)) {
                                            int32_t publicSlotsCandidate = 0;
                                            memcpy(&publicSlotsCandidate, publicSlotsBytes.constData(),
                                                   sizeof(publicSlotsCandidate));
                                            lines << QStringLiteral("publicSlots candidato (SessionData +0x22C, layout publicado Croella): %1 | plausivel_0_a_18=%2")
                                                         .arg(publicSlotsCandidate)
                                                         .arg(publicSlotsCandidate >= 0 && publicSlotsCandidate <= 18
                                                             ? QStringLiteral("sim") : QStringLiteral("nao"));
                                        } else {
                                            lines << QStringLiteral("publicSlots candidato +0x22C: leitura indisponivel");
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        lines << QStringLiteral("Aviso: g_lobbyData/PartyData e publicSlots sao probes de diagnostico derivados da referencia Croella. Um ponteiro para string, regiao somente leitura ou valor fora de 0..18 invalida a hipotese de layout; nenhum valor e escrito.");

        // Map every RIP-string candidate to its unique PE/.pdata owner. This
        // identifies which bounded code functions reference the lobby DVARs,
        // without guessing a function name or treating byte hits as calls.
        QMap<uintptr_t, const X64RuntimeFunctionRange*> ownerRanges;
        QMap<uintptr_t, QStringList> labelsByOwner;
        QMap<uintptr_t, QSet<QString>> uniqueTargetsByOwner;
        int referencesWithoutUniqueOwner = 0;
        for (const RipStringReference& ref : references) {
            const X64RuntimeFunctionRange* owner =
                findX64RuntimeFunctionRange(runtimeFunctionRanges, ref.instructionVa);
            if (!owner) {
                ++referencesWithoutUniqueOwner;
                continue;
            }
            ownerRanges.insert(owner->beginVa, owner);
            QStringList& labels = labelsByOwner[owner->beginVa];
            if (!labels.contains(ref.label))
                labels.append(ref.label);
            uniqueTargetsByOwner[owner->beginVa].insert(
                QStringLiteral("%1|0x%2").arg(ref.label).arg(ref.targetVa, 0, 16));
        }

        lines << QStringLiteral("");
        lines << QStringLiteral("");
        lines << QStringLiteral("METODO DE REFERENCIAS RIP-RELATIVAS:");
        lines << QStringLiteral("Capstone x64 percorreu paginas executaveis legiveis do modulo principal, com blocos de 1 MiB e sobreposicao de 15 bytes.");
        lines << QStringLiteral("A decodificacao tenta ressincronizar byte a byte quando encontra dados/alinhamento nao decodificavel. Cada ocorrencia e um operando RIP-relative que aponta exatamente para uma string encontrada; nao prova, isoladamente, leitura do valor do DVAR nem chamada de funcao.");
        lines << QStringLiteral("Limite global de referencias emitidas: 4096. Se o limite for atingido, a lista pode estar truncada.");

        lines << QStringLiteral("");
        lines << QStringLiteral("REFERENCIAS INDIRETAS VIA TABELAS DE PONTEIROS:");
        lines << QStringLiteral("Esta etapa localiza slots alinhados de uintptr_t em paginas legiveis nao-executaveis que apontam exatamente para strings pesquisadas; depois procura operandos RIP-relative do codigo que apontam para esses slots.");
        lines << QStringLiteral("A etapa cobre somente uma indirecao por ponteiro nativo; nao resolve hash, ponteiros codificados, construcao dinamica de nomes ou cadeias mais profundas.");
        size_t indirectReferenceCount = 0;
        for (const RipStringReference& reference : references) {
            if (!reference.viaPointerTable)
                continue;
            ++indirectReferenceCount;
            lines << QStringLiteral("%1 | instrRVA=+0x%2 | slotRVA=+0x%3 | stringRVA=+0x%4 | bytes=%5")
                .arg(reference.label)
                .arg(reference.instructionVa - module.base, 0, 16)
                .arg(reference.pointerSlotVa >= module.base
                    ? QStringLiteral("%1").arg(reference.pointerSlotVa - module.base, 0, 16)
                    : QStringLiteral("(fora do modulo)"))
                .arg(reference.targetVa >= module.base
                    ? QStringLiteral("%1").arg(reference.targetVa - module.base, 0, 16)
                    : QStringLiteral("(fora do modulo)"))
                .arg(QString::fromLatin1(reference.instructionBytes.toHex(' ').toUpper()));
        }
        lines << QStringLiteral("Referencias RIP indiretas encontradas: %1").arg(indirectReferenceCount);

        lines << QStringLiteral("");
        lines << QStringLiteral("RESUMO DE REFERENCIAS RIP PARA DVARS DE HOST / NAT / PARTY / MIGRACAO:");
        lines << QStringLiteral("A tabela mede referencias ao nome da string, nao prova que o valor do DVAR seja consultado em tempo de execucao ou altere a eleicao do host.");
        const QStringList trackedDvars = {
            QStringLiteral("party_host"),
            QStringLiteral("party_hostmigration"),
            QStringLiteral("party_IAmSelected"),
            QStringLiteral("requireOpenNat"),
            QStringLiteral("xblive_hostingprivateparty"),
            QStringLiteral("xblive_privatematch"),
            QStringLiteral("Live_CanHostServer"),
            QStringLiteral("CanHostServer"),
            QStringLiteral("party_connectTimeout"),
            QStringLiteral("party_minplayers"),
            QStringLiteral("party_maxplayers"),
            QStringLiteral("party_matchedPlayerCount"),
            QStringLiteral("party_searchPauseTime"),
            QStringLiteral("party_maxTeamDiff"),
            QStringLiteral("bandwidthtest_enable"),
            QStringLiteral("bandwidthtest_duration"),
            QStringLiteral("bandwidthtest_maxpacketsize"),
            QStringLiteral("bandwidthtest_quota"),
            QStringLiteral("bandwidthtest_rounds"),
            QStringLiteral("bandwidthtest_timeout"),
            QStringLiteral("party_autoTeams"),
            QStringLiteral("party_connectToOthers"),
            QStringLiteral("badhost_endGameIfISuck"),
            QStringLiteral("badhost_maxDoISuckFrames"),
            QStringLiteral("badhost_maxHappyPingTime"),
            QStringLiteral("badhost_minPercentClientsUnhappyToSuck"),
            QStringLiteral("badhost_minTotalClientsForHappyTest"),
            QStringLiteral("partymigrate_pingtest_retry"),
            QStringLiteral("partymigrate_pingtest_timeout"),
            QStringLiteral("partymigrate_selectiontime"),
            QStringLiteral("partymigrate_cpuBonusThreshold"),
            QStringLiteral("partymigrate_cpuBonusPing"),
            QStringLiteral("partymigrate_broadcast_interval"),
            QStringLiteral("partymigrate_timeout"),
            QStringLiteral("partymigrate_timeoutmax")
        };
        for (const QString& dvarName : trackedDvars) {
            const int stringCount = stringHits.value(dvarName).size();
            const int directCount = static_cast<int>(std::count_if(
                references.cbegin(), references.cend(),
                [&](const RipStringReference& reference) {
                    return reference.label == dvarName && !reference.viaPointerTable;
                }));
            const int indirectCount = static_cast<int>(std::count_if(
                references.cbegin(), references.cend(),
                [&](const RipStringReference& reference) {
                    return reference.label == dvarName && reference.viaPointerTable;
                }));
            QString state;
            if (stringCount == 0)
                state = QStringLiteral("NOME NAO ENCONTRADO");
            else if (directCount > 0 || indirectCount > 0)
                state = QStringLiteral("REFERENCIA ENCONTRADA; SEMANTICA PENDENTE");
            else
                state = QStringLiteral("STRING PRESENTE; XREF NAO ENCONTRADO");
            lines << QStringLiteral("%1 | strings=%2 | RIP direto=%3 | RIP indireto=%4 | %5")
                .arg(dvarName).arg(stringCount).arg(directCount).arg(indirectCount).arg(state);
        }
        lines << QStringLiteral("IMPORTANTE: referencias na rotina +0x10A740 e na rotina +0x292600 podem pertencer ao registro/inicializacao dos DVARs; nao devem ser interpretadas como leitura do valor em uma decisao de host.");
        lines << QStringLiteral("Ausencia de referencia direta ou desta forma simples de indirecao nao exclui lookup por hash, ponteiros codificados, acesso por registrador, cadeias mais profundas ou construcao dinamica de nomes.");

        lines << QStringLiteral("FUNCOES .pdata QUE CONTEM REFERENCIAS RIP AOS NOMES/DVARS:");
        lines << QStringLiteral("Funcoes com faixa .pdata unica: %1 | referencias sem faixa unica: %2")
                     .arg(ownerRanges.size()).arg(referencesWithoutUniqueOwner);
        if (ownerRanges.isEmpty()) {
            lines << QStringLiteral("(nenhuma referencia RIP foi associada a uma funcao .pdata unica)");
        } else {
            for (auto it = ownerRanges.constBegin(); it != ownerRanges.constEnd(); ++it) {
                const X64RuntimeFunctionRange* range = it.value();
                if (!range)
                    continue;
                const uintptr_t beginRva = range->beginVa - module.base;
                const uintptr_t endRva = range->endVa - module.base;
                const size_t functionSize =
                    static_cast<size_t>(range->endVa - range->beginVa);
                QStringList labels = labelsByOwner.value(it.key());
                labels.sort();
                lines << QStringLiteral("Funcao: inicio=0x%1 (RVA +0x%2), fim=0x%3 (RVA +0x%4), tamanho=0x%5, unwindRVA=+0x%6")
                             .arg(range->beginVa, 0, 16)
                             .arg(beginRva, 0, 16)
                             .arg(range->endVa, 0, 16)
                             .arg(endRva, 0, 16)
                             .arg(functionSize, 0, 16)
                             .arg(range->unwindInfoRva, 0, 16);
                lines << QStringLiteral("  strings/DVARs distintos: %1 | destinos RIP distintos: %2 | nomes=%3")
                             .arg(labels.size())
                             .arg(uniqueTargetsByOwner.value(it.key()).size())
                             .arg(labels.join(QStringLiteral(", ")));
                const X64UnwindInfoSummary unwind =
                    inspectX64UnwindInfo(pid, module, *range);
                lines << QStringLiteral("  UNWIND_INFO: legivel=%1 | coerente=%2 | version=%3 | flags=0x%4 | prologSize=0x%5 | codeCount=%6 | verificacao=%7")
                             .arg(unwind.readable ? QStringLiteral("sim") : QStringLiteral("nao"))
                             .arg(unwind.structurallyValid ? QStringLiteral("sim") : QStringLiteral("NAO"))
                             .arg(unwind.version)
                             .arg(unwind.flags, 0, 16)
                             .arg(unwind.prologSize, 0, 16)
                             .arg(unwind.codeCount)
                             .arg(unwind.issue);
                lines << QStringLiteral("  bytes iniciais: %1")
                             .arg(remoteMemoryPreview(pid, range->beginVa,
                                 (std::min)(functionSize, static_cast<size_t>(96))));
            }
        }

        lines << QStringLiteral("");
        lines << QStringLiteral("CHAMADAS E REFERENCIAS DENTRO DA FAIXA PartyHost_Frame:");
        if (!partyHostRange) {
            lines << QStringLiteral("(sem faixa .pdata unica; chamadas nao foram classificadas)");
        } else {
            size_t decodedInstructionCount = 0;
            size_t decodedByteCount = 0;
            const auto allCalls = decodeRuntimeFunctionDirectCalls(
                pid, *partyHostRange, 64, &decodedInstructionCount, &decodedByteCount);
            std::vector<RelativeCallCandidate> dvarCalls;
            if (dvarFindVarHits.size() == 1) {
                for (const auto& call : allCalls)
                    if (call.targetVa == dvarFindVarHits.front())
                        dvarCalls.push_back(call);
            }
            lines << QStringLiteral("Instrucoes x64 decodificadas sequencialmente: %1 | bytes consumidos: %2 de %3")
                         .arg(decodedInstructionCount).arg(decodedByteCount)
                         .arg(partyHostRange->endVa - partyHostRange->beginVa);
            lines << QStringLiteral("CALL rel32 confirmados por limite de instrucao: %1")
                         .arg(allCalls.size());
            for (const auto& call : allCalls) {
                const uintptr_t instructionRva = call.instructionVa - module.base;
                const QString relation = call.targetVa == (dvarFindVarHits.size() == 1 ? dvarFindVarHits.front() : 0)
                    ? QStringLiteral(" [alvo coincide com assinatura Dvar_FindVar]")
                    : QString();
                lines << QStringLiteral("  E8 candidato=0x%1 (RVA +0x%2) -> alvo=0x%3 (RVA +0x%4)%5")
                             .arg(call.instructionVa, 0, 16).arg(instructionRva, 0, 16)
                             .arg(call.targetVa, 0, 16)
                             .arg(call.targetVa >= module.base ? call.targetVa - module.base : 0, 0, 16)
                             .arg(relation);
            }
            if (dvarFindVarHits.size() == 1) {
                lines << QStringLiteral("Chamadas diretas ao endereco Dvar_FindVar validado: %1")
                             .arg(dvarCalls.size());
            } else {
                lines << QStringLiteral("Chamadas diretas a Dvar_FindVar: NAO AVALIADAS (nenhum endereco validado)");
            }
            const auto indirectControls = scanRuntimeFunctionForRipIndirectControl(
                pid, module, *partyHostRange, 64);
            lines << QStringLiteral("Padroes FF 15/FF 25 RIP-relative candidatos: %1")
                         .arg(indirectControls.size());
            for (const auto& control : indirectControls) {
                const uintptr_t instructionRva = control.instructionVa - module.base;
                const uintptr_t slotRva = control.slotVa >= module.base
                    ? control.slotVa - module.base : 0;
                lines << QStringLiteral("  %1 candidato=0x%2 (RVA +0x%3), slot=0x%4 (RVA +0x%5), ponteiro=%6")
                             .arg(control.isJump ? QStringLiteral("JMP [RIP]") : QStringLiteral("CALL [RIP]"))
                             .arg(control.instructionVa, 0, 16)
                             .arg(instructionRva, 0, 16)
                             .arg(control.slotVa, 0, 16)
                             .arg(slotRva, 0, 16)
                             .arg(control.pointerReadable
                                 ? QStringLiteral("0x%1").arg(control.pointerValue, 0, 16)
                                 : QStringLiteral("(nao legivel)"));
            }
            if (allCalls.empty())
                lines << QStringLiteral("(nenhuma sequencia E8 rel32 encontrada)");
            if (indirectControls.empty())
                lines << QStringLiteral("(nenhum padrao FF 15/FF 25 encontrado)");
            lines << QStringLiteral("Campos observados em PartyHost_Frame: cmp qword ptr [RDI+0x1800], RAX e cmp dword ptr [RDI+0x1870], 0, apos chamadas auxiliares.");
            lines << QStringLiteral("Os papeis desses campos e a estrutura apontada por RDI ainda nao foram identificados para este hash x64. A coincidencia de +0x1800 com campo de layout comunitario x86 nao valida o layout.");
            lines << QStringLiteral("");
            lines << QStringLiteral("FUNCOES-ALVO DAS CHAMADAS DE PartyHost_Frame:");
            QSet<uintptr_t> inspectedCallTargets;
            int callTargetIndex = 0;
            for (const auto& call : allCalls) {
                if (!inspectedCallTargets.contains(call.targetVa)) {
                    inspectedCallTargets.insert(call.targetVa);
                    ++callTargetIndex;
                    const X64RuntimeFunctionRange* targetRange =
                        findX64RuntimeFunctionRange(runtimeFunctionRanges, call.targetVa);
                    lines << QStringLiteral("CALL[%1] alvoRVA=+0x%2")
                                 .arg(callTargetIndex)
                                 .arg(call.targetVa >= module.base
                                     ? call.targetVa - module.base : 0, 0, 16);
                    if (!targetRange) {
                        lines << QStringLiteral("  sem faixa .pdata unica (nao validado)");
                        lines << QStringLiteral("  bytes no alvo: %1")
                                     .arg(remoteMemoryPreview(pid, call.targetVa, 64));
                        continue;
                    }
                    const size_t targetSize = static_cast<size_t>(
                        targetRange->endVa - targetRange->beginVa);
                    const X64UnwindInfoSummary targetUnwind =
                        inspectX64UnwindInfo(pid, module, *targetRange);
                    lines << QStringLiteral("  funcaoRVA=+0x%1 fimRVA=+0x%2 tamanho=0x%3 unwind=%4")
                                 .arg(targetRange->beginVa - module.base, 0, 16)
                                 .arg(targetRange->endVa - module.base, 0, 16)
                                 .arg(targetSize, 0, 16)
                                 .arg(targetUnwind.structurallyValid
                                     ? QStringLiteral("coerente")
                                     : QStringLiteral("NAO validado: %1").arg(targetUnwind.issue));
                    lines << QStringLiteral("  bytes: %1")
                                 .arg(remoteMemoryPreview(pid, targetRange->beginVa,
                                     (std::min)(targetSize, static_cast<size_t>(96))));
                    if (targetUnwind.structurallyValid && targetSize > 0 && targetSize <= 64 * 1024) {
                        QByteArray targetCode;
                        if (readProcessBytes(pid, targetRange->beginVa, targetSize, &targetCode)) {
                            const X64DisassemblySummary targetDisassembly = disassembleX64ReadOnly(
                                targetCode, targetRange->beginVa, knownStringLabels, 64);
                            lines << QStringLiteral("  Capstone corpo do alvo: disponivel=%1 | completo=%2 | instrucoes=%3 | bytes=%4/%5")
                                .arg(targetDisassembly.available ? QStringLiteral("sim") : QStringLiteral("nao"))
                                .arg(targetDisassembly.complete ? QStringLiteral("sim") : QStringLiteral("nao"))
                                .arg(static_cast<qulonglong>(targetDisassembly.instructionCount))
                                .arg(static_cast<qulonglong>(targetDisassembly.bytesDecoded))
                                .arg(static_cast<qulonglong>(targetSize));
                            if (targetDisassembly.available) {
                                for (const QString& instruction : targetDisassembly.relevantInstructions)
                                    lines << QStringLiteral("    %1").arg(instruction);
                            } else if (!targetDisassembly.error.isEmpty()) {
                                lines << QStringLiteral("    Capstone: %1").arg(targetDisassembly.error);
                            }
                        } else {
                            lines << QStringLiteral("  Capstone omitido: leitura integral do alvo falhou.");
                        }
                    } else {
                        lines << QStringLiteral("  Capstone omitido: tamanho ou UNWIND_INFO nao passou na validacao.");
                    }
                    size_t nestedInstructions = 0;
                    size_t nestedBytes = 0;
                    const auto nestedCalls = decodeRuntimeFunctionDirectCalls(
                        pid, *targetRange, 24, &nestedInstructions, &nestedBytes);
                    lines << QStringLiteral("  decoder: %1 instrucoes, %2/%3 bytes, CALLs=%4")
                                 .arg(nestedInstructions).arg(nestedBytes).arg(targetSize)
                                 .arg(nestedCalls.size());
                    for (const auto& nested : nestedCalls) {
                        lines << QStringLiteral("    CALL instrRVA=+0x%1 -> alvoRVA=%2")
                                     .arg(nested.instructionVa - module.base, 0, 16)
                                     .arg(nested.targetVa >= module.base
                                         ? QStringLiteral("+0x%1").arg(nested.targetVa - module.base, 0, 16)
                                         : QStringLiteral("(externo)"));
                    }
                }
            }
            if (allCalls.empty())
                lines << QStringLiteral("(PartyHost_Frame nao apresentou CALLs diretos decodificaveis)");
            lines << QStringLiteral("Nota: decoder conservador; para no primeiro opcode nao suportado. CALLs listados foram encontrados em limites decodificados, nao por busca cega do byte E8.");

            int inFunctionStringRefs = 0;
            for (const RipStringReference& ref : references) {
                if (ref.instructionVa < partyHostRange->beginVa ||
                    ref.instructionVa >= partyHostRange->endVa)
                    continue;
                ++inFunctionStringRefs;
                lines << QStringLiteral("  referencia RIP candidate: %1 instr=0x%2 -> string=0x%3 bytes=%4")
                             .arg(ref.label)
                             .arg(ref.instructionVa, 0, 16)
                             .arg(ref.targetVa, 0, 16)
                             .arg(QString::fromLatin1(ref.instructionBytes.toHex(' ').toUpper()));
            }
            lines << QStringLiteral("Referencias RIP a strings pesquisadas dentro da faixa: %1")
                         .arg(inFunctionStringRefs);
        }

        lines << QStringLiteral("");
        lines << QStringLiteral("REFERENCIAS ENCONTRADAS NO CODIGO EXECUTAVEL:");
        if (references.empty()) {
            lines << QStringLiteral("(nenhuma referencia RIP-relativa direta para as strings pesquisadas)");
        } else {
            for (size_t i = 0; i < references.size(); ++i) {
                const RipStringReference& ref = references[i];
                const QString instructionRva = ref.instructionVa >= module.base
                    ? QStringLiteral(" RVA +0x%1").arg(ref.instructionVa - module.base, 0, 16)
                    : QString();
                const QString targetRva = ref.targetVa >= module.base
                    ? QStringLiteral(" RVA +0x%1").arg(ref.targetVa - module.base, 0, 16)
                    : QString();
                lines << QStringLiteral("[%1] string=\"%2\" instrucao=0x%3%4 destino=0x%5%6 bytes=%7")
                             .arg(i + 1)
                             .arg(ref.label)
                             .arg(ref.instructionVa, 0, 16)
                             .arg(instructionRva)
                             .arg(ref.targetVa, 0, 16)
                             .arg(targetRva)
                             .arg(QString::fromLatin1(ref.instructionBytes.toHex(' ').toUpper()));
            }
        }

        lines << QStringLiteral("");
        lines << QStringLiteral("INVESTIGACAO DE RVAs CONHECIDOS - SOMENTE PARA SHA256 EXATO:");
        const QString expectedAnalysisHash = QStringLiteral("926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492");
        if (imageHash.compare(expectedAnalysisHash, Qt::CaseInsensitive) != 0) {
            lines << QStringLiteral("PULADO: hash do executavel nao corresponde ao binario de referencia. Nenhum RVA especifico foi presumido.");
        } else {
            struct KnownProbe { uintptr_t rva; const char* label; };
            static const KnownProbe probes[] = {
                {0x10FE70, "PartyHost_Frame - rotina candidata de host"},
                {0x1106D0, "Destino de branch condicional de PartyHost_Frame"},
                {0x1106E0, "CALL alvo de consumidor DVAR +0x10EBBD"},
                {0xFC2DF, "Inicializador que grava campos +0x228/+0x22C do objeto global +0x94DAAB0"},
                {0xFE232, "Segundo inicializador dos campos +0x228/+0x22C do objeto global +0x94DAAB0"},
                {0x111260, "Consumidor que soma os campos +0x228 e +0x22C"},
                {0x23CA40, "CALL alvo 0x23CA40 - funcao de interesse"},
                {0x23AAB0, "CALL aninhado 0x23AAB0"},
                {0x10A740, "Rotina candidata de registro/inicializacao de DVARs"},
                {0x292600, "Rotina candidata com referencias requireOpenNat/hostingprivateparty"},
                {0x274840, "Alvo direto de registro DVAR booleano chamado em +0x292600"},
                {0x274D50, "Alvo direto de registro DVAR com parametros chamado em +0x292600"},
                {0x2750F0, "Helper de registro observado na rotina +0x292600 (chamada a confirmar)"},
                {0x3168B0, "Alvo de chamada da rotina de registro DVAR +0x10A740"}
            };
            for (const KnownProbe& probe : probes) {
                lines << QStringLiteral("");
                lines << QStringLiteral("%1 | RVA +0x%2").arg(QString::fromLatin1(probe.label)).arg(probe.rva, 0, 16);
                if (probe.rva >= module.imageSize) {
                    lines << QStringLiteral("REJEITADO: RVA fora dos limites da imagem");
                    continue;
                }
                const uintptr_t targetVa = module.base + probe.rva;
                const X64RuntimeFunctionRange* range =
                    findX64RuntimeFunctionRange(runtimeFunctionRanges, targetVa);
                if (!range) {
                    lines << QStringLiteral("SEM FAIXA .pdata UNICA: funcao nao identificada; bytes nao serao interpretados como funcao");
                    lines << QStringLiteral("bytes no RVA: %1").arg(remoteMemoryPreview(pid, targetVa, 48));
                    continue;
                }
                const size_t rangeSize = static_cast<size_t>(range->endVa - range->beginVa);
                const X64UnwindInfoSummary unwind = inspectX64UnwindInfo(pid, module, *range);
                lines << QStringLiteral("Faixa .pdata: +0x%1 ate +0x%2 | tamanho=0x%3 | entrada_exata=%4")
                    .arg(range->beginVa - module.base, 0, 16)
                    .arg(range->endVa - module.base, 0, 16)
                    .arg(rangeSize, 0, 16)
                    .arg(range->beginVa == targetVa ? QStringLiteral("sim") : QStringLiteral("nao; RVA no interior da funcao"));
                lines << QStringLiteral("UNWIND_INFO: legivel=%1 | coerente=%2 | versao=%3 | flags=0x%4 | prologo=0x%5 | codigos=%6 | detalhe=%7")
                    .arg(unwind.readable ? QStringLiteral("sim") : QStringLiteral("nao"))
                    .arg(unwind.structurallyValid ? QStringLiteral("sim") : QStringLiteral("nao"))
                    .arg(unwind.version).arg(unwind.flags, 0, 16)
                    .arg(unwind.prologSize, 0, 16).arg(unwind.codeCount).arg(unwind.issue);
                lines << QStringLiteral("bytes iniciais: %1").arg(remoteMemoryPreview(
                    pid, range->beginVa, (std::min)(rangeSize, static_cast<size_t>(96))));
                size_t decodedInstructions = 0;
                size_t decodedBytes = 0;
                const auto calls = decodeRuntimeFunctionDirectCalls(
                    pid, *range, 128, &decodedInstructions, &decodedBytes);
                lines << QStringLiteral("Decoder conservador: %1 instrucoes | %2/%3 bytes | CALLs diretos=%4")
                    .arg(decodedInstructions).arg(decodedBytes).arg(rangeSize).arg(calls.size());
                for (const auto& call : calls)
                    lines << QStringLiteral("  CALL instrRVA=+0x%1 -> alvoRVA=%2")
                        .arg(call.instructionVa - module.base, 0, 16)
                        .arg(call.targetVa >= module.base
                            ? QStringLiteral("+0x%1").arg(call.targetVa - module.base, 0, 16)
                            : QStringLiteral("(fora do modulo)"));

                QByteArray capstoneCode;
                if (readProcessBytes(pid, range->beginVa, rangeSize, &capstoneCode)) {
                    const X64DisassemblySummary capstone = disassembleX64ReadOnly(
                        capstoneCode, range->beginVa, knownStringLabels, 160);
                    lines << QStringLiteral("Capstone 5.0.9 x64: disponivel=%1 | completo=%2 | instrucoes=%3 | bytes=%4/%5 | CALL diretos=%6 | CALL indiretos=%7 | branches diretos=%8 | operandos RIP=%9")
                        .arg(capstone.available ? QStringLiteral("sim") : QStringLiteral("nao"))
                        .arg(capstone.complete ? QStringLiteral("sim") : QStringLiteral("NAO"))
                        .arg(static_cast<qulonglong>(capstone.instructionCount))
                        .arg(static_cast<qulonglong>(capstone.bytesDecoded))
                        .arg(static_cast<qulonglong>(rangeSize))
                        .arg(static_cast<qulonglong>(capstone.directCallCount))
                        .arg(static_cast<qulonglong>(capstone.indirectCallCount))
                        .arg(static_cast<qulonglong>(capstone.directBranchCount))
                        .arg(static_cast<qulonglong>(capstone.ripRelativeOperandCount));
                    if (!capstone.error.isEmpty())
                        lines << QStringLiteral("  Capstone erro: %1").arg(capstone.error);
                    for (const QString& instruction : capstone.relevantInstructions)
                        lines << QStringLiteral("  %1").arg(instruction);
                } else {
                    lines << QStringLiteral("Capstone x64: nao foi possivel ler a faixa completa da funcao");
                }

                const auto indirects = scanRuntimeFunctionForRipIndirectControl(
                    pid, module, *range, 128);
                lines << QStringLiteral("CALL/JMP RIP indireto FF15/FF25 candidatos=%1").arg(indirects.size());
                for (const auto& indirect : indirects)
                    lines << QStringLiteral("  %1 instrRVA=+0x%2 slotRVA=%3 ponteiro=%4")
                        .arg(indirect.isJump ? QStringLiteral("JMP") : QStringLiteral("CALL"))
                        .arg(indirect.instructionVa - module.base, 0, 16)
                        .arg(indirect.slotVa >= module.base
                            ? QStringLiteral("+0x%1").arg(indirect.slotVa - module.base, 0, 16)
                            : QStringLiteral("(fora do modulo)"))
                        .arg(indirect.pointerReadable
                            ? QStringLiteral("0x%1").arg(indirect.pointerValue, 0, 16)
                            : QStringLiteral("(nao legivel)"));
                int ownedStringRefs = 0;
                for (const RipStringReference& ref : references) {
                    if (ref.instructionVa >= range->beginVa && ref.instructionVa < range->endVa) {
                        ++ownedStringRefs;
                        lines << QStringLiteral("  STRING/DVAR RIP: %1 instrRVA=+0x%2 destinoRVA=%3 bytes=%4")
                            .arg(ref.label)
                            .arg(ref.instructionVa - module.base, 0, 16)
                            .arg(ref.targetVa >= module.base
                                ? QStringLiteral("+0x%1").arg(ref.targetVa - module.base, 0, 16)
                                : QStringLiteral("(fora do modulo)"))
                            .arg(QString::fromLatin1(ref.instructionBytes.toHex(' ').toUpper()));
                    }
                }
                lines << QStringLiteral("Referencias a strings/DVARs pesquisados dentro da funcao=%1").arg(ownedStringRefs);
            }

            // Follow the two session-capacity data targets discovered in the
            // previous report. Scan executable pages only, resolve each RIP
            // operand to its owning .pdata range, and query the target page.
            // This remains bounded read-only triage; no pointer chain is read.
            lines << QStringLiteral("");
            lines << QStringLiteral("XREFS RIP-RELATIVAS PARA GLOBAIS DA SESSAO E SLOT DVAR requireOpenNat:");
            QMap<uintptr_t, QString> sessionGlobalTargets;
            if (0x94DAAB0 < module.imageSize &&
                module.base <= (std::numeric_limits<uintptr_t>::max)() - 0x94DAAB0)
                sessionGlobalTargets.insert(module.base + 0x94DAAB0,
                    QStringLiteral("GLOBAL_EMBUTIDO_94DAAB0 (campos observados +0x228/+0x22C)"));
            if (0x94D8620 < module.imageSize &&
                module.base <= (std::numeric_limits<uintptr_t>::max)() - 0x94D8620)
                sessionGlobalTargets.insert(module.base + 0x94D8620,
                    QStringLiteral("SLOT_GLOBAL_94D8620 (objeto DVAR/ponteiro a identificar)"));
            // requireOpenNat is registered in +0x292600; the following
            // qword store at +0x2928BA resolves to this pointer slot. Trace
            // references to the slot to find actual readers/writers.
            if (0x65981C0 < module.imageSize &&
                module.base <= (std::numeric_limits<uintptr_t>::max)() - 0x65981C0)
                sessionGlobalTargets.insert(module.base + 0x65981C0,
                    QStringLiteral("DVAR_SLOT_65981C0 (requireOpenNat; registro em +0x292600)"));
            const auto rawSessionGlobalReferences = scanModuleForRipRelativeTargets(
                pid, module, sessionGlobalTargets, 2048);
            std::vector<X64RipReference> sessionGlobalReferences;
            QSet<QString> verifiedSessionReferenceKeys;
            size_t rejectedSessionReferences = 0;
            // The first pass is a fast executable-page triage. Re-decode every
            // candidate from its exact .pdata function entry and retain it only
            // when the same instruction/target is reproduced from that boundary.
            // This rejects most linear-sweep artifacts from embedded tables,
            // padding and instruction streams entered at the wrong byte.
            for (const X64RipReference& candidate : rawSessionGlobalReferences) {
                const X64RuntimeFunctionRange* owner =
                    findX64RuntimeFunctionRange(runtimeFunctionRanges, candidate.instructionAddress);
                if (!owner || owner->endVa <= owner->beginVa) {
                    ++rejectedSessionReferences;
                    continue;
                }
                const size_t functionSize = static_cast<size_t>(owner->endVa - owner->beginVa);
                if (functionSize == 0 || functionSize > 64 * 1024) {
                    ++rejectedSessionReferences;
                    continue;
                }
                const X64UnwindInfoSummary unwind = inspectX64UnwindInfo(pid, module, *owner);
                if (!unwind.readable || !unwind.structurallyValid) {
                    ++rejectedSessionReferences;
                    continue;
                }
                QByteArray functionCode;
                if (!readProcessBytes(pid, owner->beginVa, functionSize, &functionCode)) {
                    ++rejectedSessionReferences;
                    continue;
                }
                const auto decodedFromEntry = findX64RipRelativeReferences(
                    functionCode, owner->beginVa, sessionGlobalTargets, 128);
                const auto exact = std::find_if(decodedFromEntry.cbegin(), decodedFromEntry.cend(),
                    [&](const X64RipReference& decoded) {
                        return decoded.instructionAddress == candidate.instructionAddress &&
                               decoded.targetAddress == candidate.targetAddress;
                    });
                if (exact == decodedFromEntry.cend()) {
                    ++rejectedSessionReferences;
                    continue;
                }
                const QString key = QStringLiteral("%1:%2")
                    .arg(candidate.instructionAddress, 0, 16)
                    .arg(candidate.targetAddress, 0, 16);
                if (!verifiedSessionReferenceKeys.contains(key)) {
                    verifiedSessionReferenceKeys.insert(key);
                    sessionGlobalReferences.push_back(*exact);
                }
            }
            lines << QStringLiteral("Candidatas brutas=%1 | confirmadas por redissembly desde entrada .pdata=%2 | rejeitadas/nao verificadas=%3 (limite bruto 2048; funcao <=64 KiB; UNWIND_INFO coerente)")
                .arg(static_cast<qulonglong>(rawSessionGlobalReferences.size()))
                .arg(static_cast<qulonglong>(sessionGlobalReferences.size()))
                .arg(static_cast<qulonglong>(rejectedSessionReferences));
            for (const X64RipReference& reference : sessionGlobalReferences) {
                const QString targetLabel = sessionGlobalTargets.value(reference.targetAddress);
                const QString instructionRva = reference.instructionAddress >= module.base
                    ? QStringLiteral("+0x%1").arg(reference.instructionAddress - module.base, 0, 16)
                    : QStringLiteral("(fora do modulo)");
                const QString targetRva = reference.targetAddress >= module.base
                    ? QStringLiteral("+0x%1").arg(reference.targetAddress - module.base, 0, 16)
                    : QStringLiteral("(fora do modulo)");
                const X64RuntimeFunctionRange* owner =
                    findX64RuntimeFunctionRange(runtimeFunctionRanges, reference.instructionAddress);
                lines << QStringLiteral("  %1 | instrRVA=%2 | alvoRVA=%3 | bytes=%4")
                    .arg(targetLabel, instructionRva, targetRva,
                         QString::fromLatin1(reference.bytes.toHex(' ').toUpper()));
                if (owner) {
                    const X64UnwindInfoSummary ownerUnwind =
                        inspectX64UnwindInfo(pid, module, *owner);
                    lines << QStringLiteral("    .pdata proprietaria=+0x%1..+0x%2 | entrada_exata=%3 | UNWIND valido=%4")
                        .arg(owner->beginVa - module.base, 0, 16)
                        .arg(owner->endVa - module.base, 0, 16)
                        .arg(owner->beginVa == reference.instructionAddress
                            ? QStringLiteral("sim") : QStringLiteral("nao"))
                        .arg(ownerUnwind.structurallyValid
                            ? QStringLiteral("sim") : QStringLiteral("nao"));
                } else {
                    lines << QStringLiteral("    SEM FAIXA .pdata proprietaria unica");
                }
                MEMORY_BASIC_INFORMATION targetInfo{};
                if (queryRemoteRange(pid, reference.targetAddress, sizeof(uintptr_t),
                                     false, &targetInfo)) {
                    const DWORD protection = targetInfo.Protect & 0xFF;
                    lines << QStringLiteral("    pagina: state=0x%1 | protect=0x%2 | type=0x%3 | regionBase=0x%4 | regionSize=0x%5")
                        .arg(targetInfo.State, 0, 16)
                        .arg(protection, 0, 16)
                        .arg(targetInfo.Type, 0, 16)
                        .arg(reinterpret_cast<uintptr_t>(targetInfo.BaseAddress), 0, 16)
                        .arg(static_cast<qulonglong>(targetInfo.RegionSize), 0, 16);
                } else {
                    lines << QStringLiteral("    pagina do alvo nao validada para leitura");
                }
            }
        }

        lines << QStringLiteral("");
        lines << QStringLiteral("RASTREAMENTO DE SLOTS GLOBAIS DOS DVARS (REGISTRO RAX -> GLOBAL -> XREF DE CODIGO):");
        const QStringList pointerTrackedDvars = {
            QStringLiteral("party_IAmSelected"), QStringLiteral("requireOpenNat"),
            QStringLiteral("bandwidthtest_enable"), QStringLiteral("party_connectTimeout"),
            QStringLiteral("party_minplayers"), QStringLiteral("party_maxplayers"),
            QStringLiteral("party_matchedPlayerCount"), QStringLiteral("party_searchPauseTime"),
            QStringLiteral("party_maxTeamDiff"), QStringLiteral("party_connectToOthers"),
            QStringLiteral("badhost_endGameIfISuck"), QStringLiteral("badhost_maxDoISuckFrames"),
            QStringLiteral("badhost_maxHappyPingTime"),
            QStringLiteral("badhost_minPercentClientsUnhappyToSuck"),
            QStringLiteral("badhost_minTotalClientsForHappyTest"),
            QStringLiteral("bandwidthtest_duration"), QStringLiteral("bandwidthtest_maxpacketsize"),
            QStringLiteral("bandwidthtest_quota"), QStringLiteral("bandwidthtest_rounds"),
            QStringLiteral("bandwidthtest_timeout"), QStringLiteral("partymigrate_pingtest_retry"),
            QStringLiteral("partymigrate_pingtest_timeout"), QStringLiteral("partymigrate_selectiontime"),
            QStringLiteral("partymigrate_cpuBonusThreshold"), QStringLiteral("partymigrate_cpuBonusPing"),
            QStringLiteral("partymigrate_broadcast_interval"), QStringLiteral("partymigrate_timeout"),
            QStringLiteral("partymigrate_timeoutmax"), QStringLiteral("xblive_hostingprivateparty"),
            QStringLiteral("xblive_privatematch")
        };
        QMap<uintptr_t, QString> trackedDvarStringAddresses;
        for (const QString& dvarName : pointerTrackedDvars)
            for (const uintptr_t address : stringHits.value(dvarName))
                trackedDvarStringAddresses.insert(address, dvarName);

        const uintptr_t dvarRegistrationAddress = module.base + 0x10A740;
        const X64RuntimeFunctionRange* dvarRegistrationRange =
            imageHash.compare(expectedAnalysisHash, Qt::CaseInsensitive) == 0
                ? findX64RuntimeFunctionRange(runtimeFunctionRanges, dvarRegistrationAddress) : nullptr;
        if (!dvarRegistrationRange || dvarRegistrationRange->beginVa != dvarRegistrationAddress) {
            lines << QStringLiteral("PULADO: +0x10A740 nao e entrada .pdata exata nesta execucao.");
        } else {
            QByteArray registrationCode;
            if (!readProcessBytes(pid, dvarRegistrationRange->beginVa,
                    static_cast<size_t>(dvarRegistrationRange->endVa - dvarRegistrationRange->beginVa),
                    &registrationCode)) {
                lines << QStringLiteral("PULADO: nao foi possivel ler integralmente +0x10A740.");
            } else {
                const auto dvarPointerSlots = findX64DvarPointerSlots(registrationCode,
                    dvarRegistrationRange->beginVa, trackedDvarStringAddresses, 256);
                QMap<uintptr_t, QString> slotLabels;
                QMap<uintptr_t, QString> dvarBySlot;
                lines << QStringLiteral("Slots inferidos por LEA RCX(nome) -> CALL -> MOV [RIP], RAX: %1")
                             .arg(static_cast<qulonglong>(dvarPointerSlots.size()));
                for (const X64DvarPointerSlot& slot : dvarPointerSlots) {
                    const QString slotRva = slot.slotAddress >= module.base
                        ? QStringLiteral("+0x%1").arg(slot.slotAddress - module.base, 0, 16)
                        : QStringLiteral("(fora do modulo)");
                    lines << QStringLiteral("%1 | LEA=+0x%2 | CALL=+0x%3 -> %4 | STORE=+0x%5 | SLOT=%6")
                        .arg(slot.dvarName)
                        .arg(slot.nameLoadInstructionAddress - module.base, 0, 16)
                        .arg(slot.registrationCallAddress - module.base, 0, 16)
                        .arg(slot.registrationCallTarget >= module.base
                            ? QStringLiteral("+0x%1").arg(slot.registrationCallTarget - module.base, 0, 16)
                            : QStringLiteral("(externo)"))
                        .arg(slot.storeInstructionAddress - module.base, 0, 16)
                        .arg(slotRva);
                    if (slotLabels.contains(slot.slotAddress)) {
                        slotLabels[slot.slotAddress] += QStringLiteral(" / %1").arg(slot.dvarName);
                        dvarBySlot[slot.slotAddress] += QStringLiteral(" / %1").arg(slot.dvarName);
                    } else {
                        slotLabels.insert(slot.slotAddress, QStringLiteral("DVAR pointer slot: %1").arg(slot.dvarName));
                        dvarBySlot.insert(slot.slotAddress, slot.dvarName);
                    }
                }
                if (slotLabels.isEmpty()) {
                    lines << QStringLiteral("Nenhum slot global foi associado; outras convencoes de registro nao sao excluidas.");
                } else {
                    const auto refsToSlots = scanModuleForRipRelativeTargets(pid, module, slotLabels, 4096);
                    size_t insideRegistration = 0;
                    size_t outsideRegistration = 0;
                    for (const X64RipReference& ref : refsToSlots) {
                        if (ref.instructionAddress >= dvarRegistrationRange->beginVa &&
                            ref.instructionAddress < dvarRegistrationRange->endVa) ++insideRegistration;
                        else ++outsideRegistration;
                    }
                    lines << QStringLiteral("XREF RIP a slots: %1 | dentro do registro: %2 | fora do registro: %3")
                        .arg(static_cast<qulonglong>(refsToSlots.size()))
                        .arg(static_cast<qulonglong>(insideRegistration))
                        .arg(static_cast<qulonglong>(outsideRegistration));
                    for (const X64RipReference& ref : refsToSlots) {
                        const X64RuntimeFunctionRange* owner =
                            findX64RuntimeFunctionRange(runtimeFunctionRanges, ref.instructionAddress);
                        const QString ownerRva = owner
                            ? QStringLiteral("+0x%1").arg(owner->beginVa - module.base, 0, 16)
                            : QStringLiteral("(sem faixa .pdata unica)");
                        lines << QStringLiteral("%1 | instrRVA=+0x%2 | funcaoRVA=%3 | slotRVA=+0x%4 | %5")
                            .arg(dvarBySlot.value(ref.targetAddress))
                            .arg(ref.instructionAddress - module.base, 0, 16)
                            .arg(ownerRva)
                            .arg(ref.targetAddress >= module.base
                                ? QStringLiteral("%1").arg(ref.targetAddress - module.base, 0, 16)
                                : QStringLiteral("(fora do modulo)"))
                            .arg(ref.instruction);
                    }
                    lines << QStringLiteral("Um XREF identifica acesso ao slot; nao prova sozinho uso do valor na eleicao de host.");

                    lines << QStringLiteral("");
                    lines << QStringLiteral("FUNCOES CONSUMIDORAS DE DVARS - DISASSEMBLY DOS CORPOS .pdata (SOMENTE LEITURA):");
                    QMap<qulonglong, QSet<QString>> consumerDvars;
                    QMap<qulonglong, QMap<QString, int>> consumerDvarReferenceCounts;
                    QMap<qulonglong, int> consumerReferenceTotals;
                    for (const X64RipReference& ref : refsToSlots) {
                        if (ref.instructionAddress >= dvarRegistrationRange->beginVa &&
                            ref.instructionAddress < dvarRegistrationRange->endVa)
                            continue;
                        const X64RuntimeFunctionRange* owner =
                            findX64RuntimeFunctionRange(runtimeFunctionRanges, ref.instructionAddress);
                        if (!owner || owner->endVa <= owner->beginVa)
                            continue;
                        const qulonglong functionKey = static_cast<qulonglong>(owner->beginVa);
                        const QString dvarName = dvarBySlot.value(
                            ref.targetAddress, QStringLiteral("(DVAR sem nome)"));
                        consumerDvars[functionKey].insert(dvarName);
                        ++consumerDvarReferenceCounts[functionKey][dvarName];
                        ++consumerReferenceTotals[functionKey];
                    }

                    QList<qulonglong> consumerFunctionKeys = consumerDvars.keys();
                    std::sort(consumerFunctionKeys.begin(), consumerFunctionKeys.end(),
                        [&](qulonglong left, qulonglong right) {
                            const int leftNames = consumerDvars.value(left).size();
                            const int rightNames = consumerDvars.value(right).size();
                            if (leftNames != rightNames)
                                return leftNames > rightNames;
                            const int leftReferences = consumerReferenceTotals.value(left);
                            const int rightReferences = consumerReferenceTotals.value(right);
                            if (leftReferences != rightReferences)
                                return leftReferences > rightReferences;
                            return left < right;
                        });

                    lines << QStringLiteral("Funcoes consumidoras unicas fora do registro: %1")
                        .arg(static_cast<qulonglong>(consumerFunctionKeys.size()));
                    lines << QStringLiteral("Ordenacao: quantidade de nomes DVAR distintos, depois referencias RIP ao slot; limite de 40 funcoes.");
                    constexpr int kMaximumDvarConsumerFunctions = 40;
                    constexpr size_t kMaximumDvarConsumerInstructions = 48;
                    constexpr size_t kMaximumDvarConsumerCalls = 20;
                    int emittedConsumerFunctions = 0;
                    for (const qulonglong functionKey : consumerFunctionKeys) {
                        if (emittedConsumerFunctions >= kMaximumDvarConsumerFunctions)
                            break;
                        const uintptr_t functionStart = static_cast<uintptr_t>(functionKey);
                        const X64RuntimeFunctionRange* consumerRange =
                            findX64RuntimeFunctionRange(runtimeFunctionRanges, functionStart);
                        if (!consumerRange) {
                            lines << QStringLiteral("Funcao +0x%1: faixa .pdata ausente/ambigua; ignorada.")
                                .arg(functionStart >= module.base
                                    ? functionStart - module.base : 0, 0, 16);
                            continue;
                        }

                        const size_t functionSize = static_cast<size_t>(
                            consumerRange->endVa - consumerRange->beginVa);
                        const QSet<QString> names = consumerDvars.value(functionKey);
                        int referenceCount = 0;
                        const QMap<QString, int> perNameCounts =
                            consumerDvarReferenceCounts.value(functionKey);
                        QStringList nameSummaries;
                        for (auto it = perNameCounts.cbegin(); it != perNameCounts.cend(); ++it) {
                            referenceCount += it.value();
                            nameSummaries.append(QStringLiteral("%1 (%2)")
                                .arg(it.key()).arg(it.value()));
                        }

                        lines << QStringLiteral("");
                        lines << QStringLiteral("=== CONSUMIDOR DVAR %1 ===")
                            .arg(++emittedConsumerFunctions);
                        lines << QStringLiteral("Funcao RVA=+0x%1 ate +0x%2 | tamanho=0x%3 | DVARs distintos=%4 | XREFs=%5")
                            .arg(consumerRange->beginVa - module.base, 0, 16)
                            .arg(consumerRange->endVa - module.base, 0, 16)
                            .arg(static_cast<qulonglong>(functionSize), 0, 16)
                            .arg(names.size())
                            .arg(referenceCount);
                        lines << QStringLiteral("Slots referenciados: %1")
                            .arg(nameSummaries.join(QStringLiteral(", ")));

                        if (functionSize == 0 || functionSize > 64 * 1024) {
                            lines << QStringLiteral("Disassembly omitido: tamanho da funcao fora do limite de 64 KiB.");
                            continue;
                        }
                        const X64UnwindInfoSummary consumerUnwind =
                            inspectX64UnwindInfo(pid, module, *consumerRange);
                        lines << QStringLiteral("UNWIND_INFO: legivel=%1 | estruturalmente_coerente=%2%3")
                            .arg(consumerUnwind.readable ? QStringLiteral("sim") : QStringLiteral("nao"))
                            .arg(consumerUnwind.structurallyValid ? QStringLiteral("sim") : QStringLiteral("nao"))
                            .arg(consumerUnwind.issue.isEmpty()
                                ? QString() : QStringLiteral(" | motivo=%1").arg(consumerUnwind.issue));
                        if (!consumerUnwind.readable || !consumerUnwind.structurallyValid) {
                            lines << QStringLiteral("Disassembly omitido: UNWIND_INFO nao passou na verificacao estrutural.");
                            continue;
                        }

                        QByteArray consumerCode;
                        if (!readProcessBytes(pid, consumerRange->beginVa, functionSize, &consumerCode)) {
                            lines << QStringLiteral("Disassembly omitido: leitura integral da funcao falhou.");
                            continue;
                        }
                        const X64DisassemblySummary consumerDisassembly =
                            disassembleX64ReadOnly(consumerCode, consumerRange->beginVa,
                                slotLabels, kMaximumDvarConsumerInstructions);
                        lines << QStringLiteral("Capstone x64: disponivel=%1 | completo=%2 | instrucoes=%3 | bytes=%4/%5")
                            .arg(consumerDisassembly.available ? QStringLiteral("sim") : QStringLiteral("nao"))
                            .arg(consumerDisassembly.complete ? QStringLiteral("sim") : QStringLiteral("nao"))
                            .arg(static_cast<qulonglong>(consumerDisassembly.instructionCount))
                            .arg(static_cast<qulonglong>(consumerDisassembly.bytesDecoded))
                            .arg(static_cast<qulonglong>(functionSize));
                        if (!consumerDisassembly.available) {
                            lines << QStringLiteral("Capstone: %1").arg(consumerDisassembly.error);
                        } else {
                            for (const QString& instruction : consumerDisassembly.relevantInstructions)
                                lines << QStringLiteral("  %1").arg(instruction);
                        }

                        size_t decodedConsumerInstructions = 0;
                        size_t decodedConsumerBytes = 0;
                        const auto consumerCalls = decodeRuntimeFunctionDirectCalls(
                            pid, *consumerRange, kMaximumDvarConsumerCalls,
                            &decodedConsumerInstructions, &decodedConsumerBytes);
                        lines << QStringLiteral("CALLs diretos decodificados sequencialmente: %1 | instrucoes=%2 | bytes=%3/%4")
                            .arg(static_cast<qulonglong>(consumerCalls.size()))
                            .arg(static_cast<qulonglong>(decodedConsumerInstructions))
                            .arg(static_cast<qulonglong>(decodedConsumerBytes))
                            .arg(static_cast<qulonglong>(functionSize));
                        for (const RelativeCallCandidate& call : consumerCalls) {
                            const X64RuntimeFunctionRange* calleeRange =
                                findX64RuntimeFunctionRange(runtimeFunctionRanges, call.targetVa);
                            lines << QStringLiteral("  CALL instrRVA=+0x%1 -> alvo=%2 | .pdata_unica=%3")
                                .arg(call.instructionVa - module.base, 0, 16)
                                .arg(call.targetVa >= module.base
                                    ? QStringLiteral("+0x%1").arg(call.targetVa - module.base, 0, 16)
                                    : QStringLiteral("fora do modulo"))
                                .arg(calleeRange ? QStringLiteral("sim") : QStringLiteral("nao"));
                        }
                    }
                    if (consumerFunctionKeys.size() > kMaximumDvarConsumerFunctions) {
                        lines << QStringLiteral("Funcoes consumidoras adicionais omitidas pelo limite: %1")
                            .arg(consumerFunctionKeys.size() - kMaximumDvarConsumerFunctions);
                    }
                    lines << QStringLiteral("A leitura do slot e do corpo da funcao continua sendo evidencia de referencia; nao atribui semantica ao DVAR nem prova participacao na eleicao do host.");

                }
            }
        }

        lines << QStringLiteral("");
        lines << QStringLiteral("TRIAGEM DE ELEGIBILIDADE NAT / FORCE HOST (REFERENCIA X86, NAO TRANSPLANTADA):");
        lines << QStringLiteral("A referencia publica Scoudcorp/Ultimate x86 ajusta party_connectTimeout=1, bandwidthtest_enable=false, party_autoTeams=true, party_maxTeamDiff=18, requireOpenNat=false, doWeSuckAsHost=false e natType=NAT_OPEN.");
        lines << QStringLiteral("A referencia MW2 Lobby Tools mais antiga usa requireOpenNat=true, portanto as fontes divergem. Nao assumir true/false sem validar a semantica no iw4mp.exe Steam x64.");
        lines << QStringLiteral("Na build examinada, +0x292600 prepara RCX=&requireOpenNat, DL=1 e R8D=0x2000 antes de chamar diretamente +0x274840. O destino +0x274840 e o alvo observado no CALL rel32; a antiga sonda +0x1B4840 nao e esse helper: ela cai no interior da faixa .pdata +0x1B46B4..+0x1B486C e nao e entrada de funcao. A semantica/ABI de +0x274840 ainda precisa ser confirmada pelo corpo completo e pelos chamadores.");
        lines << QStringLiteral("doWeSuckAsHost e natType sao estados internos da referencia x86; seus enderecos/layouts nao foram transportados. O programa apenas procura referencias RIP as strings e decodifica funcoes; nao altera esses estados.");
        lines << QStringLiteral("Os campos natType/doWeSuckAsHost nao precisam existir como strings no binario: a busca textual nao prova nem exclui sua presenca como dados globais.");
        lines << QStringLiteral("A presenca de requireOpenNat, bandwidthtest_enable ou party_autoTeams nao comprova que o valor controla a eleicao, que esteja ativo ou que seja editavel nesta build.");

        lines << QStringLiteral("");
        lines << QStringLiteral("NOTAS DE PESQUISA IW4X / MW2 DEDI:");
        for (const QString& note : buildIw4xDediResearchGuide())
            lines << note;

        lines << QStringLiteral("");
        lines << QStringLiteral("INTERPRETACAO:");
        lines << QStringLiteral("- Cada linha e um candidato Capstone x64: ou aponta diretamente para a string, ou aponta para um slot de ponteiro alinhado que contem o endereco da string pesquisada.");
        lines << QStringLiteral("- Referencias por tabela representam uma unica indirecao de ponteiro; nenhuma delas prova, isoladamente, leitura de valor DVAR, decisao de elegibilidade ou participacao na eleicao do host.");
        lines << QStringLiteral("- As assinaturas PartyHost_Frame e Dvar_FindVar foram encontradas em uma referencia comunitaria de IW4 multiplayer x64; uma ocorrencia unica e necessaria, mas ainda nao prova identidade de build nem ABI.");
        lines << QStringLiteral("- Se uma assinatura aparecer zero vezes, ela pode pertencer a outra revisao; se aparecer mais de uma vez, permanece ambigua e nao deve ser usada como endereco.");
        lines << QStringLiteral("- A tabela PE .pdata/RUNTIME_FUNCTION delimita faixas de funcoes; o cabecalho UNWIND_INFO e checado quanto a limites e coerencia estrutural basica.");
        lines << QStringLiteral("- A referencia Croella/all-source implementa o Force Host x64 dentro de PartyHost_Frame e registra seu proprio DVAR force_host; por isso force_host nao precisa existir como string no iw4mp.exe.");
        lines << QStringLiteral("- Logica publicada pela referencia (apenas documental, nao executada aqui): ON usa publicSlots=party_maxplayers, party_connectTimeout=0, party_matchedPlayerCount=party_maxplayers, party_searchPauseTime=0x7FFFFFFF e party_maxTeamDiff=18; OFF restaura 1000, 4, 2000 e 1, respectivamente.");
        lines << QStringLiteral("- O decoder conservador original permanece como verificacao independente; Capstone 5.0.9 agora decodifica as faixas .pdata completas, resume CALLs, branches e operandos RIP-relative, e mostra janelas de instrucoes relevantes.");
        lines << QStringLiteral("- Capstone e vinculado estaticamente, com suporte x86 habilitado, release estavel 5.0.9 fixada por commit e licenca incluida em third_party/CAPSTONE-LICENSE.txt.");
        lines << QStringLiteral("- A correlacao JOGADOR LOCAL compara o IP interno do roster com os IPv4 da interface Realtek selecionada; nao infere HOST quando os campos do cabecalho estao ausentes.");
        lines << QStringLiteral("- Helpers +0x1B4840, +0x1B4D50 e +0x1B50F0 sao analisados como funcoes-alvo candidatas; o nome/ABI de cada helper continua pendente ate validar prologo, argumentos e fluxo de chamadas.");
        lines << QStringLiteral("- O teste de regressao usa os bytes reais reportados de PartyHost_Frame e verifica que o byte E8 dentro de 45 8B E8 nao seja confundido com uma instrucao CALL.");
        lines << QStringLiteral("- Mesmo com a assinatura PartyHost_Frame e UNWIND_INFO coerentes, a identidade semantica, ABI, Dvar_FindVar e layouts de PartyData/SessionDynamicData ainda precisam de validacao independente para o hash exato do usuario.");
        lines << QStringLiteral("- Uma assinatura que ultrapassa o fim da faixa .pdata nao e aceita como identificacao de funcao, mesmo que o padrao seja unico.");
        lines << QStringLiteral("- E8 rel32 e FF 15/FF 25 sao apenas candidatos de bytes; o scanner nao e um disassembler completo e nao resolve chamadas indiretas via registrador.");
        lines << QStringLiteral("- Referencias RIP duplicadas ou sobrepostas nao devem ser contadas como chamadas independentes.");
        lines << QStringLiteral("- A estrutura dvar_t e SessionDynamicData da fonte comunitaria ainda nao e considerada validada para este hash de executavel.");
        lines << QStringLiteral("- Nomes ausentes podem estar removidos, armazenados por hash ou construidos dinamicamente.");
        lines << QStringLiteral("- Enderecos e offsets de fontes x86/iw4sp.exe nao foram reutilizados no iw4mp.exe.");
        lines << QStringLiteral("RESULTADO: TRIAGEM ESTATICA x64 - nenhuma memoria foi modificada.");
        lastForceHostReport_ = lines.join(QLatin1Char('\n'));
        QApplication::clipboard()->setText(lastForceHostReport_);
        forceHostStatus_->setText(QStringLiteral("Scan x64 concluido | %1 referencia(s) candidata(s) | SHA256 %2")
            .arg(references.size())
            .arg(imageHash.isEmpty() ? QStringLiteral("indisponivel") : imageHash));

        if (showDialog) {
            QMessageBox box(this);
            box.setIcon(QMessageBox::Information);
            box.setWindowTitle(QStringLiteral("Force Host - referencias x64"));
            box.setText(QStringLiteral("Relatorio de referencias x64 concluido. O resultado e somente leitura."));
            box.setDetailedText(lastForceHostReport_);
            box.exec();
        }
    }

    void saveReportToTxt() {
        if (lastForceHostReport_.trimmed().isEmpty()) {
            QMessageBox::information(this, QStringLiteral("Salvar relatorio"),
                QStringLiteral("Gere primeiro o relatorio completo."));
            if (saveReportButton_) saveReportButton_->setEnabled(false);
            return;
        }
        const QString suggestedName = QStringLiteral("MW-Lobby-Admin-Relatorio-%1.txt")
            .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss")));
        QString path = QFileDialog::getSaveFileName(this,
            QStringLiteral("Salvar relatorio em TXT"), suggestedName,
            QStringLiteral("Arquivo de texto (*.txt)"));
        if (path.isEmpty()) return;
        if (QFileInfo(path).suffix().compare(QStringLiteral("txt"), Qt::CaseInsensitive) != 0)
            path += QStringLiteral(".txt");
        QFile file(path);
        if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            QMessageBox::warning(this, QStringLiteral("Salvar relatorio"),
                QStringLiteral("Nao foi possivel criar o arquivo:\n%1\n\nErro: %2")
                    .arg(QDir::toNativeSeparators(path), file.errorString()));
            return;
        }
        const QByteArray utf8 = lastForceHostReport_.toUtf8();
        const qint64 written = file.write(utf8);
        const bool ok = written == utf8.size() && file.flush();
        file.close();
        if (!ok) {
            QMessageBox::warning(this, QStringLiteral("Salvar relatorio"),
                QStringLiteral("Falha ao gravar o relatorio completo em:\n%1")
                    .arg(QDir::toNativeSeparators(path)));
            return;
        }
        forceHostStatus_->setText(QStringLiteral("Relatorio TXT salvo: %1")
            .arg(QDir::toNativeSeparators(path)));
        QMessageBox::information(this, QStringLiteral("Relatorio salvo"),
            QStringLiteral("Arquivo TXT criado com sucesso:\n%1")
                .arg(QDir::toNativeSeparators(path)));
    }

    void generateCompleteDiagnosticReport() {
        const QString proc = processNameEdit_->text().trimmed();
        if (proc.compare(QStringLiteral("iw4mp.exe"), Qt::CaseInsensitive) != 0) {
            QMessageBox::warning(this, QStringLiteral("Relatorio completo"),
                QStringLiteral("Selecione iw4mp.exe. Esta bateria foi preparada para o MW2 Steam x64."));
            return;
        }
        const DWORD pid = findProcessId(proc);
        if (!pid) {
            QMessageBox::warning(this, QStringLiteral("Relatorio completo"),
                QStringLiteral("Abra o MW2 (iw4mp.exe) antes de gerar o relatorio."));
            return;
        }
        const auto bitness = processIs64Bit(pid);
        if (!bitness || !*bitness) {
            QMessageBox::warning(this, QStringLiteral("Relatorio completo"),
                QStringLiteral("O processo nao foi confirmado como x64. Nenhuma analise de RVA foi executada."));
            return;
        }

        forceHostStatus_->setText(QStringLiteral("Executando bateria completa de diagnosticos somente leitura..."));
        generateReportButton_->setEnabled(false);
        QApplication::setOverrideCursor(Qt::WaitCursor);
        QApplication::processEvents();
        lastForceHostReport_.clear();
        if (saveReportButton_) saveReportButton_->setEnabled(false);
        scanForceHostXrefs(false);
        QApplication::restoreOverrideCursor();
        generateReportButton_->setEnabled(true);
        if (lastForceHostReport_.isEmpty()) {
            forceHostStatus_->setText(QStringLiteral("Relatorio incompleto: analise do executavel nao foi concluida."));
            return;
        }

        QStringList report;
        report << QStringLiteral("MW LOBBY ADMIN - RELATORIO AUTOMATICO COMPLETO");
        report << QStringLiteral("Data local: %1").arg(QDateTime::currentDateTime().toString(Qt::ISODate));
        report << QStringLiteral("PID: %1 | processo: %2").arg(pid).arg(proc);
        report << QStringLiteral("Arquitetura confirmada: x64");
        report << QStringLiteral("Captura ativa: %1").arg(running_ ? QStringLiteral("SIM") : QStringLiteral("NAO"));
        report << QStringLiteral("Interface selecionada: %1").arg(adapters_->currentText().isEmpty()
            ? QStringLiteral("(nenhuma)") : adapters_->currentText());
        report << QStringLiteral("Jogadores exibidos na tabela: %1").arg(table_->rowCount());
        report << QStringLiteral("Ultimo partystate: %1").arg(lastPartystateAtMs_ > 0
            ? QStringLiteral("%1 ms atras").arg(QDateTime::currentMSecsSinceEpoch() - lastPartystateAtMs_)
            : QStringLiteral("nao observado nesta sessao"));
        report << QStringLiteral("");

        int passed = 0;
        int failed = 0;
        int warnings = 0;
        int information = 0;
        auto addCheck = [&](const QString& label, bool ok, const QString& detail) {
            report << QStringLiteral("[%1] %2 - %3")
                .arg(ok ? QStringLiteral("PASSOU") : QStringLiteral("FALHOU"), label, detail);
            ok ? ++passed : ++failed;
        };
        auto addWarning = [&](const QString& label, const QString& detail) {
            report << QStringLiteral("[ATENCAO] %1 - %2").arg(label, detail);
            ++warnings;
        };
        auto addInformation = [&](const QString& label, const QString& detail) {
            report << QStringLiteral("[INFO] %1 - %2").arg(label, detail);
            ++information;
        };

        QString testFailure;
        const bool parserOk = runPartystateParserSelfTests(&testFailure);
        addCheck(QStringLiteral("Self-test do protocolo partystate MW2"),
                 parserOk, parserOk ? QStringLiteral("0x?8/0x?9/0x?4, acumulacao, SteamID, NAT, validacao e UTF-8 aprovados")
                                    : testFailure);
        testFailure.clear();
        const bool researchOk = runResearchGuardSelfTests(&testFailure);
        addCheck(QStringLiteral("Self-test de filtros e guardas de compatibilidade"),
                 researchOk, researchOk ? QStringLiteral("filtro Realtek, identificadores, categorias DVAR e ressalvas IW4x aprovados")
                                        : testFailure);
        addCheck(QStringLiteral("Processo MW2 x64"),
                 bitness.has_value() && *bitness,
                 QStringLiteral("iw4mp.exe localizado e arquitetura x64 confirmada"));
        addInformation(QStringLiteral("Force Host x64"),
            QStringLiteral("bloqueado: ABI de PartyHost_Frame/acessores DVAR e layout PartyData/SessionData ainda nao validados; nenhum hook ou escrita sera permitido"));

        const QString exeHash = processSha256(pid).toLower();
        const QString expectedHash = QStringLiteral("926f8a47959f2b24420898d07f599883e0866050d42d5289f94eef546a4a3492");
        if (exeHash == expectedHash)
            addCheck(QStringLiteral("Identidade do executavel de referencia"),
                     true, QStringLiteral("SHA-256 coincide com o binario para o qual os RVAs foram mapeados"));
        else
            addWarning(QStringLiteral("Identidade do executavel de referencia"),
                QStringLiteral("SHA-256 atual=%1; esperado=%2. Analise de RVA especifico sera pulada.")
                    .arg(exeHash.isEmpty() ? QStringLiteral("indisponivel") : exeHash, expectedHash));

        const bool npcapReady = ensureNpcapRuntime();
        addCheck(QStringLiteral("Runtime Npcap"),
                 npcapReady, npcapReady ? QStringLiteral("wpcap.dll carregavel") :
                                          QStringLiteral("wpcap.dll indisponivel; captura de rede nao pode ser validada"));
        QStringList realtekNames;
        if (npcapReady) {
            char errbuf[PCAP_ERRBUF_SIZE]{};
            pcap_if_t* devices = nullptr;
            if (pcap_findalldevs(&devices, errbuf) == 0) {
                const auto windowsAdapters = getWindowsAdapterDescriptions();
                for (pcap_if_t* device = devices; device; device = device->next)
                    if (isRealtekNpcapDevice(device, windowsAdapters))
                        realtekNames << realtekNpcapDisplayName(device, windowsAdapters);
                pcap_freealldevs(devices);
            } else {
                addWarning(QStringLiteral("Enumeracao Npcap"), QString::fromLocal8Bit(errbuf));
            }
        }
        if (!realtekNames.isEmpty())
            addCheck(QStringLiteral("Interface(s) Realtek"), true, realtekNames.join(QStringLiteral(" || ")));
        else
            addWarning(QStringLiteral("Interface(s) Realtek"), QStringLiteral("nenhuma interface Realtek enumerada; outras placas continuam excluidas do filtro"));

        if (running_)
            addCheck(QStringLiteral("Estado da captura"), true, QStringLiteral("captura em execucao"));
        else
            addWarning(QStringLiteral("Estado da captura"), QStringLiteral("captura parada; entre em uma sala com a captura ativa para validar trafego real"));

        if (lastPartystateAtMs_ > 0) {
            const qint64 ageMs = QDateTime::currentMSecsSinceEpoch() - lastPartystateAtMs_;
            if (ageMs <= 10000)
                addCheck(QStringLiteral("Partystate recente"), true, QStringLiteral("ultimo pacote ha %1 ms").arg(ageMs));
            else
                addWarning(QStringLiteral("Partystate recente"), QStringLiteral("ultimo pacote ha %1 ms; o lobby atual ainda precisa ser observado").arg(ageMs));
        } else {
            addWarning(QStringLiteral("Partystate recebido"), QStringLiteral("nenhum pacote partystate observado nesta sessao"));
        }
        if (!lastPartyDiagnosticReport_.isEmpty()) {
            report << QStringLiteral("");
            report << QStringLiteral("DIAGNOSTICO DE JOGADORES / ULTIMO PARTYSTATE:");
            report << lastPartyDiagnosticReport_;
        } else {
            addWarning(QStringLiteral("Relatorio de roster"), QStringLiteral("sem partystate valido nesta sessao; lista de jogadores nao confirmada"));
        }

        report << QStringLiteral("");
        report << QStringLiteral("========== TRAFEGO UDP / RANKING DE CANDIDATOS A HOST ==========");
        report << buildHostTrafficReport();

        report << QStringLiteral("");
        const ProcessEcosystemResult processEcosystem = buildProcessEcosystemDiagnostic(pid);
        addCheck(QStringLiteral("Inventario de processos do MW2/Steam"),
                 processEcosystem.gameFound,
                 QStringLiteral("%1 processos relacionados; iw4mp.exe %2")
                    .arg(processEcosystem.processCount)
                    .arg(processEcosystem.gameFound ? QStringLiteral("presente") : QStringLiteral("nao localizado")));
        if (processEcosystem.steamFound)
            addCheck(QStringLiteral("Cliente Steam"), true, QStringLiteral("steam.exe localizado no snapshot de processos"));
        else
            addWarning(QStringLiteral("Cliente Steam"), QStringLiteral("steam.exe nao apareceu no snapshot; confirme se o cliente esta aberto"));
        if (processEcosystem.networkEndpointCount > 0)
            addCheck(QStringLiteral("Sockets TCP/UDP relacionados"), true,
                     QStringLiteral("%1 endpoints atribuidos a PID via tabelas do Windows")
                        .arg(processEcosystem.networkEndpointCount));
        else
            addWarning(QStringLiteral("Sockets TCP/UDP relacionados"),
                       QStringLiteral("nenhum endpoint nas portas filtradas foi observado neste instante"));
        report << QStringLiteral("");
        report << QStringLiteral("========== INVENTARIO DE PROCESSOS / REDE / SERVICOS ==========");
        report << processEcosystem.report;
        report << QStringLiteral("");
        report << QStringLiteral("RESUMO DOS TESTES: %1 aprovados | %2 falharam | %3 avisos/validacoes de campo pendentes | %4 informacoes")
            .arg(passed).arg(failed).arg(warnings).arg(information);
        report << QStringLiteral("Avisos de campo dependem de jogo aberto, Npcap, interface Realtek selecionada e trafego real.");
        report << QStringLiteral("");
        report << QStringLiteral("========== DIAGNOSTICO DO PERFIL LEGADO x86 (SOMENTE LEITURA) ==========");
        report << buildLegacyForceHostDiagnostic(pid);
        report << QStringLiteral("");
        report << QStringLiteral("========== ANALISE ESTATICA x64 / DVAR / PARTYHOST ==========");
        report << lastForceHostReport_;
        report << QStringLiteral("");
        report << QStringLiteral("CONCLUSAO: nenhuma memoria do jogo foi modificada; nenhum hook/DLL foi instalado; Force Host automatico continua bloqueado.");

        lastForceHostReport_ = report.join(QLatin1Char('\n'));
        if (saveReportButton_) saveReportButton_->setEnabled(true);
        QApplication::clipboard()->setText(lastForceHostReport_);
        bool saved = false;
        const QString result = saveDiagnostic(QStringLiteral("mw2-lobby"), lastForceHostReport_, &saved);
        forceHostStatus_->setText(QStringLiteral("Relatorio completo copiado | %1 aprovados | %2 falhas | %3 avisos | %4 informacoes")
            .arg(passed).arg(failed).arg(warnings).arg(information));
        QMessageBox box(this);
        box.setIcon(saved && failed == 0 ? QMessageBox::Information : QMessageBox::Warning);
        box.setTextFormat(Qt::PlainText);
        box.setWindowTitle(QStringLiteral("Relatorio automatico completo"));
        box.setText(QStringLiteral("Relatorio gerado e copiado. %1 testes aprovados, %2 falhas, %3 avisos e %4 informacoes.")
            .arg(passed).arg(failed).arg(warnings).arg(information) + QLatin1Char('\n') + result);
        box.setDetailedText(lastForceHostReport_);
        box.exec();
    }

    void diagnoseLegacyForceHostProfile() {
        const QString proc = processNameEdit_->text().trimmed();
        const DWORD pid = findProcessId(proc);
        if (!pid) {
            QMessageBox::warning(this, QStringLiteral("Force Host"),
                                 QStringLiteral("Processo nao encontrado. Abra o MW2 antes de diagnosticar."));
            return;
        }
        lastForceHostReport_ = buildLegacyForceHostDiagnostic(pid);
        QApplication::clipboard()->setText(lastForceHostReport_);
        forceHostStatus_->setText(QStringLiteral("Diagnostico somente leitura copiado. Force Host continua bloqueado."));
        QMessageBox box(this);
        box.setIcon(QMessageBox::Information);
        box.setWindowTitle(QStringLiteral("Diagnostico Force Host"));
        box.setText(QStringLiteral("Relatorio copiado para a area de transferencia.\n\n"
                                   "Nenhuma memoria foi alterada. Cole o relatorio aqui para validarmos o perfil."));
        box.setDetailedText(lastForceHostReport_);
        box.exec();
    }

    void runPatternScan() {
        const QString proc = processNameEdit_->text().trimmed();
        const DWORD pid = findProcessId(proc);
        if (!pid) {
            QMessageBox::warning(this, QStringLiteral("Scan"), QStringLiteral("Processo nao encontrado."));
            return;
        }
        const auto bitness = processIs64Bit(pid);
        if (!bitness) {
            QMessageBox::warning(this, QStringLiteral("Scan"),
                                 QStringLiteral("Nao foi possivel determinar a arquitetura do processo."));
            return;
        }

        const bool is64 = *bitness;
        const QString imagePath = processImagePath(pid);
        const QString imageHash = processSha256(pid);
        const std::vector<int> pattern = parsePattern(patternEdit_->text());
        if (pattern.empty()) {
            QMessageBox::warning(this, QStringLiteral("Scan"),
                                 QStringLiteral("Pattern vazio/invalido. Use bytes hex e ??."));
            return;
        }

        forceHostStatus_->setText(QStringLiteral("Escaneando (somente leitura)..."));
        QApplication::setOverrideCursor(Qt::WaitCursor);
        QApplication::processEvents();
        uintptr_t moduleBase = 0;
        const uintptr_t found = scanProcessReadable(pid, pattern, &moduleBase);
        QApplication::restoreOverrideCursor();
        if (!found) {
            forceHostStatus_->setText(QStringLiteral("Pattern nao encontrado"));
            QMessageBox::warning(this, QStringLiteral("Scan"),
                                 QStringLiteral("AOB nao encontrado. Base=0x%1").arg(moduleBase, 0, 16));
            return;
        }

        MainModuleInfo module;
        const bool haveModule = getMainModuleInfo(pid, &module);
        const auto globals = resolveRipGlobalsNear(pid, found);
        const QStringList hostStrings = {
            QStringLiteral("xblive_hostingprivateparty"),
            QStringLiteral("hostingprivateparty"),
            QStringLiteral("xblive_privatematch"),
            QStringLiteral("party_host"),
            QStringLiteral("party_hostmigration"),
            QStringLiteral("party_connectTimeout"),
            QStringLiteral("party_connecttimeout"),
            QStringLiteral("party_minplayers"),
            QStringLiteral("party_IAmSelected"),
            QStringLiteral("requireOpenNat"),
            QStringLiteral("Live_CanHostServer"),
            QStringLiteral("CanHostServer"),
            QStringLiteral("com_statmon")
        };
        const auto stringHits = haveModule
            ? scanModuleForAsciiStrings(pid, module, hostStrings)
            : QMap<QString, QList<uintptr_t>>{};
        QStringList lines;
        lines << QStringLiteral("MW2 FORCE HOST - SCAN AVANCADO SOMENTE LEITURA");
        lines << QStringLiteral("PID: %1").arg(pid);
        lines << QStringLiteral("Executavel: %1").arg(imagePath);
        lines << QStringLiteral("SHA256 do arquivo: %1")
                     .arg(imageHash.isEmpty() ? QStringLiteral("(indisponivel)") : imageHash);
        lines << QStringLiteral("Arquitetura: %1-bit").arg(is64 ? 64 : 32);
        if (haveModule) {
            lines << QStringLiteral("Base do modulo: 0x%1").arg(module.base, 0, 16);
            lines << QStringLiteral("Tamanho da imagem: 0x%1").arg(module.imageSize, 0, 16);
        }
        lines << QStringLiteral("Pattern: %1").arg(patternEdit_->text().trimmed());
        lines << QStringLiteral("Hit: 0x%1").arg(found, 0, 16);
        if (haveModule && found >= module.base)
            lines << QStringLiteral("Hit RVA: +0x%1").arg(found - module.base, 0, 16);

        // AOB padrao: xor r8d,r8d; lea rcx,[rip+disp32]; xor edx,edx;
        // call rel32; lea r9,[rip+disp32]. Decodifica apenas apos validar opcodes.
        lines << QStringLiteral("");
        lines << QStringLiteral("DESTINOS RIP-RELATIVOS DA ANCORA (opcodes conferidos):");
        auto appendDecodedTarget = [&](const QString& label, uintptr_t instructionVa,
                                       const QByteArray& opcode, int instructionLength) {
            uintptr_t target = 0;
            if (!resolveRipRelativeOperand(pid, instructionVa, opcode,
                                           instructionLength, &target)) {
                lines << QStringLiteral("%1: instrucao nao corresponde ao opcode esperado")
                             .arg(label);
                return;
            }
            QString relative;
            if (haveModule && target >= module.base)
                relative = QStringLiteral(" (RVA +0x%1)").arg(target - module.base, 0, 16);
            lines << QStringLiteral("%1: instr=0x%2 -> destino=0x%3%4")
                         .arg(label)
                         .arg(instructionVa, 0, 16)
                         .arg(target, 0, 16)
                         .arg(relative);
            lines << QStringLiteral("  leitura: %1").arg(remoteMemoryPreview(pid, target, 40));
        };

        appendDecodedTarget(QStringLiteral("LEA RCX [RIP+disp32]"), found + 3,
                            QByteArray::fromHex("488D0D"), 7);
        appendDecodedTarget(QStringLiteral("CALL rel32"), found + 12,
                            QByteArray::fromHex("E8"), 5);
        appendDecodedTarget(QStringLiteral("LEA R9 [RIP+disp32]"), found + 17,
                            QByteArray::fromHex("4C8D0D"), 7);

        lines << QStringLiteral("");
        lines << QStringLiteral("BUSCA DE NOMES/DVARS NO MODULO PRINCIPAL:");
        lines << QStringLiteral("(busca ASCII exata, somente nas regioes legiveis do iw4mp.exe)");
        for (const QString& name : hostStrings) {
            const QList<uintptr_t> hits = stringHits.value(name);
            if (hits.isEmpty()) {
                lines << QStringLiteral("%1: nao encontrado").arg(name);
                continue;
            }
            QStringList addresses;
            for (const uintptr_t address : hits) {
                QString rva;
                if (haveModule && address >= module.base)
                    rva = QStringLiteral(" (RVA +0x%1)").arg(address - module.base, 0, 16);
                addresses << QStringLiteral("0x%1%2").arg(address, 0, 16).arg(rva);
            }
            lines << QStringLiteral("%1: %2 ocorrencia(s): %3")
                         .arg(name).arg(hits.size()).arg(addresses.join(QStringLiteral(", ")));
        }

        lines << QStringLiteral("");
        lines << QStringLiteral("REFERENCIAS RIP-RELATIVAS 48 89 05 PROXIMAS AO HIT:");
        if (globals.empty()) {
            lines << QStringLiteral("(nenhuma referencia encontrada na janela analisada)");
        } else {
            int index = 0;
            for (const auto& global : globals) {
                if (index >= 16) {
                    lines << QStringLiteral("(demais referencias omitidas)");
                    break;
                }
                QString instructionRva;
                QString globalRva;
                if (haveModule && global.instructionVa >= module.base)
                    instructionRva = QStringLiteral(" RVA +0x%1")
                                         .arg(global.instructionVa - module.base, 0, 16);
                if (haveModule && global.globalVa >= module.base)
                    globalRva = QStringLiteral(" RVA +0x%1")
                                    .arg(global.globalVa - module.base, 0, 16);
                lines << QStringLiteral("[%1] instrucao=0x%2%3 -> global=0x%4%5")
                             .arg(index + 1)
                             .arg(global.instructionVa, 0, 16)
                             .arg(instructionRva)
                             .arg(global.globalVa, 0, 16)
                             .arg(globalRva);

                uintptr_t pointed = 0;
                bool pointerRead = false;
                if (is64) {
                    pointerRead = readProcessPointer(pid, global.globalVa, &pointed);
                } else {
                    quint32 pointer32 = 0;
                    pointerRead = readProcessUInt32(pid, global.globalVa, &pointer32);
                    pointed = pointer32;
                }
                if (pointerRead && pointed) {
                    lines << QStringLiteral("    valor do global: 0x%1").arg(pointed, 0, 16);
                    const QString firstFieldString = remoteAsciiCString(pid, pointed);
                    if (!firstFieldString.isEmpty())
                        lines << QStringLiteral("    qword[0] como string ASCII: \"%1\"")
                                     .arg(firstFieldString);
                    lines << QStringLiteral("    destino: %1")
                                 .arg(remoteMemoryPreview(pid, pointed, 48));
                } else {
                    lines << QStringLiteral("    valor do global: leitura indisponivel ou nula");
                }
                lines << QStringLiteral("    bytes do global: %1")
                             .arg(remoteMemoryPreview(pid, global.globalVa, is64 ? 8 : 4));
                ++index;
            }
            offsetEdit_->setText(QString::number(globals.front().globalVa, 16));
        }

        lines << QStringLiteral("");
        lines << QStringLiteral("INTERPRETACAO:");
        lines << QStringLiteral("- Neste executavel, o LEA RCX informado anteriormente apontou para a string com_statmon; isso identifica a ancora atual como rotina de registro/configuracao, nao como perfil Force Host confirmado.");
        lines << QStringLiteral("- O scanner agora procura os nomes conhecidos de DVAR/rotina diretamente no modulo; ausencia de string pode indicar string ausente, armazenada por hash ou gerada dinamicamente.");
        lines << QStringLiteral("- Enderecos 48 89 05 sao referencias RIP-relative proximas ao Hit, nao prova de referencia semantica ao Force Host.");
        lines << QStringLiteral("- Um ponteiro legivel ou uma regiao gravavel nao confirma o significado semantico do campo.");
        lines << QStringLiteral("RESULTADO: SOMENTE LEITURA - Force Host automatico permanece bloqueado.");
        lines << QStringLiteral("Nenhuma memoria do jogo foi modificada.");

        lastForceHostReport_ = lines.join(QLatin1Char('\n'));
        QApplication::clipboard()->setText(lastForceHostReport_);
        forceHostStatus_->setText(
            QStringLiteral("Scan de leitura concluido | candidato nao validado | SHA256 %1")
                .arg(imageHash.isEmpty() ? QStringLiteral("indisponivel") : imageHash));

        QMessageBox box(this);
        box.setIcon(QMessageBox::Information);
        box.setWindowTitle(QStringLiteral("Scan avancado - somente leitura"));
        box.setText(QStringLiteral("Relatorio completo copiado para a area de transferencia.\n"
                                   "Nenhuma memoria foi alterada. O Force Host automatico continua bloqueado."));
        box.setDetailedText(lastForceHostReport_);
        box.exec();
    }

    void startTelemetryCollection() {
        if (telemetryElapsed_.isValid() && telemetryTimer_ && telemetryTimer_->isActive())
            return;

        const QString directory = QDir::current().filePath(QStringLiteral("diagnostics"));
        if (!QDir().mkpath(directory)) {
            QMessageBox::warning(this, QStringLiteral("Monitor"), QStringLiteral("Nao foi possivel criar a pasta diagnostics."));
            return;
        }
        const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
        const QString path = QDir(directory).filePath(QStringLiteral("mw2-monitor-%1.jsonl").arg(stamp));
        telemetryLogFile_.setFileName(path);
        if (!telemetryLogFile_.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text)) {
            QMessageBox::warning(this, QStringLiteral("Monitor"),
                                 QStringLiteral("Nao foi possivel criar o arquivo de coleta: %1").arg(path));
            return;
        }

        telemetryElapsed_.start();
        telemetryLastWrittenSecond_ = -1;
        telemetryRecordCount_ = 0;
        if (telemetryTimer_)
            telemetryTimer_->start();
        monitorStartButton_->setEnabled(false);
        monitorStopButton_->setEnabled(true);
        monitorStateLabel_->setText(QStringLiteral("Coletando | arquivo: %1").arg(QFileInfo(path).fileName()));
        updateTelemetryCollection();
    }

    void stopTelemetryCollection() {
        if (telemetryTimer_)
            telemetryTimer_->stop();
        if (telemetryLogFile_.isOpen()) {
            telemetryLogFile_.flush();
            telemetryLogFile_.close();
        }
        if (monitorStartButton_)
            monitorStartButton_->setEnabled(true);
        if (monitorStopButton_)
            monitorStopButton_->setEnabled(false);
        if (monitorStateLabel_ && telemetryElapsed_.isValid())
            monitorStateLabel_->setText(QStringLiteral("Coleta interrompida/concluida | %1 registros")
                                            .arg(telemetryRecordCount_));
    }

    void updateTelemetryCollection() {
        if (!telemetryElapsed_.isValid() || !telemetryTimer_ || !telemetryTimer_->isActive())
            return;

        const qint64 elapsedMs = telemetryElapsed_.elapsed();
        const qint64 elapsedSeconds = elapsedMs / 1000;
        const qint64 remainingSeconds = (std::max)(qint64(0), qint64(120) - elapsedSeconds);
        const QString elapsedText = QStringLiteral("%1:%2")
            .arg(elapsedSeconds / 60, 2, 10, QLatin1Char('0'))
            .arg(elapsedSeconds % 60, 2, 10, QLatin1Char('0'));
        const QString remainingText = QStringLiteral("%1:%2")
            .arg(remainingSeconds / 60, 2, 10, QLatin1Char('0'))
            .arg(remainingSeconds % 60, 2, 10, QLatin1Char('0'));
        if (monitorElapsedLabel_)
            monitorElapsedLabel_->setText(QStringLiteral("Tempo: %1 | referencia: %2").arg(elapsedText, remainingText));

        const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
        const qint64 partystateAge = lastPartystateAtMs_ > 0
            ? (std::max)(qint64(0), nowMs - lastPartystateAtMs_) : -1;
        const bool processFound = findProcessId(processNameEdit_ ? processNameEdit_->text() : QStringLiteral("iw4mp.exe")) != 0;
        const bool rosterAvailable = !lastPartyPlayers_.isEmpty();
        const bool networkAvailable = !stats_.isEmpty();
        const bool partystateRecent = partystateAge >= 0 && partystateAge <= 10000;
        const bool captureRunning = running_.load();
        const bool minimumWindowElapsed = elapsedMs >= 120000;
        const bool dataReady = minimumWindowElapsed && processFound && captureRunning &&
                               networkAvailable && rosterAvailable && partystateRecent;

        if (monitorDetailsLabel_) {
            monitorDetailsLabel_->setText(
                QStringLiteral("Registros: %1 | Endpoints: %2 | Jogadores: %3 | Partystate: %4")
                    .arg(telemetryRecordCount_).arg(stats_.size()).arg(lastPartyPlayers_.size())
                    .arg(partystateAge < 0 ? QStringLiteral("nao observado")
                         : QStringLiteral("%1 ms atras").arg(partystateAge)));
        }
        if (monitorStateLabel_) {
            if (dataReady)
                monitorStateLabel_->setText(QStringLiteral("Amostra minima atingida; dados recentes disponiveis"));
            else if (minimumWindowElapsed)
                monitorStateLabel_->setText(QStringLiteral("Coleta continua: aguardando processo, captura ativa, rede, roster e partystate recente"));
            else
                monitorStateLabel_->setText(QStringLiteral("Coletando; janela inicial de 120 s"));
        }

        // Persistencia em intervalos de 1 s; UI atualizada a cada 250 ms.
        if (elapsedSeconds == telemetryLastWrittenSecond_ || !telemetryLogFile_.isOpen())
            return;
        telemetryLastWrittenSecond_ = elapsedSeconds;

        QJsonObject record;
        record.insert(QStringLiteral("timestamp_utc"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs));
        record.insert(QStringLiteral("elapsed_ms"), elapsedMs);
        record.insert(QStringLiteral("process_name"), processNameEdit_ ? processNameEdit_->text() : QStringLiteral("iw4mp.exe"));
        record.insert(QStringLiteral("process_found"), processFound);
        record.insert(QStringLiteral("capture_running"), running_.load());
        record.insert(QStringLiteral("endpoint_count"), stats_.size());
        record.insert(QStringLiteral("player_count"), lastPartyPlayers_.size());
        record.insert(QStringLiteral("partystate_age_ms"), partystateAge);
        record.insert(QStringLiteral("sample_window_elapsed"), minimumWindowElapsed);
        record.insert(QStringLiteral("sample_ready"), dataReady);

        QJsonArray endpoints;
        for (auto it = stats_.cbegin(); it != stats_.cend(); ++it) {
            QJsonObject endpoint;
            endpoint.insert(QStringLiteral("endpoint"), it.key());
            endpoint.insert(QStringLiteral("packets_sent"), static_cast<qint64>(it.value().packetsSent));
            endpoint.insert(QStringLiteral("packets_received"), static_cast<qint64>(it.value().packetsReceived));
            endpoint.insert(QStringLiteral("bytes_sent"), static_cast<qint64>(it.value().bytesSent));
            endpoint.insert(QStringLiteral("bytes_received"), static_cast<qint64>(it.value().bytesReceived));
            endpoints.append(endpoint);
        }
        record.insert(QStringLiteral("udp_endpoints"), endpoints);

        const QByteArray line = QJsonDocument(record).toJson(QJsonDocument::Compact) + '\n';
        if (telemetryLogFile_.write(line) == line.size()) {
            telemetryLogFile_.flush();
            ++telemetryRecordCount_;
        } else if (monitorStateLabel_) {
            monitorStateLabel_->setText(QStringLiteral("Erro ao gravar o arquivo de coleta"));
        }
    }

    void startForceHost() {
        auto bridgeStatusError = [](DWORD status) -> QString {
            const DWORD code = (status >> 16) & 0x7FFFu;
            switch (code) {
            case mw2fh::ErrorInvalidImage:
                return QStringLiteral("Imagem PE x64 do processo invalida.");
            case mw2fh::ErrorCandidatePattern:
                return QStringLiteral("Assinatura do teste de elegibilidade de host ausente ou duplicada.");
            case mw2fh::ErrorCandidateFunction:
                return QStringLiteral("A assinatura nao pertence a funcao x64 esperada no .pdata.");
            case mw2fh::ErrorPatchProtection:
                return QStringLiteral("Falha ao proteger/restaurar a pagina de codigo ou confirmar o patch.");
            case mw2fh::ErrorPatchConflict:
                return QStringLiteral("O byte do jogo mudou inesperadamente; alteracao externa preservada.");
            case mw2fh::ErrorNone:
                return QStringLiteral("Nenhum erro interno informado.");
            default:
                return QStringLiteral("Erro interno do bridge: %1").arg(code);
            }
        };
        auto fail = [this](const QString& reason) {
            if (forceHostButton_) {
                QSignalBlocker blocker(forceHostButton_);
                forceHostButton_->setChecked(false);
                forceHostButton_->setText(QStringLiteral("Permitir loopback MW2 (experimental)"));
            }
            if (forceHostStatus_)
                forceHostStatus_->setText(reason);
            QMessageBox::warning(this, QStringLiteral("Patch loopback MW2"), reason);
        };

        if (!mw2fh::kSteamX64HostCandidatePatchValidated) {
            fail(QStringLiteral(
                "Patch experimental de elegibilidade MW2 indisponivel para este executavel."));
            return;
        }
        const DWORD pid = monitoredProcessId_;
        const QString executableName = QFileInfo(processImagePath(pid)).fileName();
        if (game_ != GameKind::MW2 || pid == 0 ||
            executableName.compare(QStringLiteral("iw4mp.exe"), Qt::CaseInsensitive) != 0) {
            fail(QStringLiteral("O patch loopback requer especificamente o iw4mp.exe Steam x64 conhecido."));
            return;
        }

        const auto is64Bit = processIs64Bit(pid);
        if (!is64Bit || !*is64Bit) {
            fail(QStringLiteral("O processo detectado nao foi confirmado como x64."));
            return;
        }

        const QString imageHash = processSha256(pid);
        const QString expectedHash = QString::fromLatin1(mw2fh::kTargetExeSha256);
        if (imageHash.compare(expectedHash, Qt::CaseInsensitive) != 0) {
            fail(QStringLiteral(
                "Build do iw4mp.exe nao reconhecida.\\nSHA-256 detectado: %1\\n"
                "SHA-256 perfilado: %2\\n\\nNenhum patch foi aplicado.")
                .arg(imageHash.isEmpty() ? QStringLiteral("(indisponivel)") : imageHash,
                     expectedHash));
            return;
        }

        const QString dllPath = QDir(QCoreApplication::applicationDirPath())
            .filePath(QStringLiteral("mw2_forcehost_x64.dll"));
        if (!QFileInfo::exists(dllPath)) {
            fail(QStringLiteral(
                "A DLL mw2_forcehost_x64.dll nao esta ao lado do executavel do MW Lobby Admin. "
                "Extraia o ZIP completo, mantendo os dois arquivos na mesma pasta."));
            return;
        }

        const auto riskChoice = QMessageBox::warning(
            this, QStringLiteral("Patch experimental / risco de anti-cheat"),
            QStringLiteral(
                "Este procedimento injeta uma DLL no processo iw4mp.exe e altera um byte de código em memória. "
                "Ele NÃO desativa nem contorna VAC ou qualquer anti-cheat. Modificações/injeção em partidas públicas "
                "podem violar regras do jogo e resultar em medidas da plataforma.\n\n"
                "Use somente em ambiente privado/offline e por sua conta e risco. "
                "O patch apenas altera um filtro de elegibilidade local; não garante que você será o host.\n\n"
                "Deseja continuar?"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (riskChoice != QMessageBox::Yes) {
            if (forceHostButton_) {
                QSignalBlocker blocker(forceHostButton_);
                forceHostButton_->setChecked(false);
            }
            if (forceHostStatus_)
                forceHostStatus_->setText(QStringLiteral("Operacao cancelada; nenhum patch foi aplicado."));
            return;
        }

        if (forceHostStatus_)
            forceHostStatus_->setText(QStringLiteral("Validando assinatura, funcao .pdata e preparando patch reversivel..."));
        QApplication::setOverrideCursor(Qt::WaitCursor);

        DWORD initStatus = 0;
        QString remoteError;
        const bool initialized = callRemoteBridgeExport(
            pid, dllPath, "MW2ForceHost_Initialize", 0, &initStatus, &remoteError);
        if (!initialized ||
            (initStatus & mw2fh::StatusProfileResolved) == 0 ||
            (initStatus & mw2fh::StatusFailed) != 0) {
            QApplication::restoreOverrideCursor();
            fail(QStringLiteral(
                "O bridge x64 recusou aplicar o patch de elegibilidade.\\n%1\\nStatus: 0x%2\\n\\n"
                "A assinatura, a funcao ou os bytes atuais nao passaram pela validacao; "
                "nenhuma alteracao foi mantida.")
                .arg(remoteError.isEmpty()
                    ? bridgeStatusError(initStatus)
                    : remoteError)
                .arg(initStatus, 8, 16, QLatin1Char('0')));
            return;
        }

        DWORD setResult = 0;
        if (!callRemoteBridgeExport(
                pid, dllPath, "MW2ForceHost_SetEnabled", 1, &setResult, &remoteError) ||
            setResult != 1) {
            QApplication::restoreOverrideCursor();
            fail(QStringLiteral("Nao foi possivel aplicar o patch experimental de elegibilidade no jogo. %1")
                .arg(remoteError));
            return;
        }

        forceHostProcessId_ = pid;
        if (forceHostButton_)
            forceHostButton_->setText(QStringLiteral("Desativar patch loopback MW2"));

        DWORD runtimeStatus = initStatus;
        for (int attempt = 0; attempt < 20; ++attempt) {
            DWORD current = 0;
            QString statusError;
            if (callRemoteBridgeExport(
                    pid, dllPath, "MW2ForceHost_GetStatus", 0, &current, &statusError))
                runtimeStatus = current;
            if ((runtimeStatus & mw2fh::StatusPatchActive) != 0)
                break;
            Sleep(100);
        }
        QApplication::restoreOverrideCursor();

        if ((runtimeStatus & mw2fh::StatusPatchActive) != 0) {
            forceHostStatus_->setText(QStringLiteral(
                "Patch aplicado: o teste passa a aceitar toda a faixa 127.0.0.0/8 nesse ponto. "
                "Isso nao muda a pontuacao/ordem dos candidatos nem confirma o host final."));
        } else if ((runtimeStatus & mw2fh::StatusFailed) != 0) {
            forceHostStatus_->setText(QStringLiteral(
                "O patch nao foi mantido: %1").arg(bridgeStatusError(runtimeStatus)));
        } else {
            forceHostStatus_->setText(QStringLiteral(
                "Assinatura validada. O patch ainda nao foi confirmado como ativo."));
        }
    }


    void startMw2SteamNatMigrationPattern() {
        auto fail = [this](const QString& reason) {
            if (steamNatMigrationButton_) {
                QSignalBlocker blocker(steamNatMigrationButton_);
                steamNatMigrationButton_->setChecked(false);
                steamNatMigrationButton_->setText(QStringLiteral("Perfil de referência IW4x — aplicação Steam bloqueada"));
            }
            if (steamNatMigrationStatus_)
                steamNatMigrationStatus_->setText(reason);
            QMessageBox::warning(this, QStringLiteral("Perfil MW2 Steam x64"), reason);
        };

        if (steamNatMigrationProcessId_ != 0) {
            fail(QStringLiteral(
                "Ja existe um perfil MW2 Steam aplicado ou uma restauracao pendente. "
                "Finalize essa operacao antes de iniciar outra."));
            return;
        }

        const DWORD pid = monitoredProcessId_;
        const QString executableName = QFileInfo(processImagePath(pid)).fileName();
        if (game_ != GameKind::MW2 || pid == 0 ||
            executableName.compare(
                QString::fromLatin1(mw2steamprofile::kTargetExecutableName),
                Qt::CaseInsensitive) != 0) {
            fail(QStringLiteral("O perfil exige o processo MW2 Steam iw4mp.exe em execucao."));
            return;
        }

        const auto confirmation = QMessageBox::question(
            this, QStringLiteral("Aplicar estratégia principal de host"),
            QStringLiteral(
                "O perfil vai aplicar o stub IW4x x64 NET_IsNatPunchReady (retornar true), abrir o NAT "
                "e neutralizar três caminhos de migração. Isso NÃO substitui a função de elegibilidade "
                "Live_CanHostServer nem escolhe seu PC como host inicial. "
                "Como a migração será bloqueada, se o host atual desconectar a sala poderá terminar.\n\n"
                "A aplicação só continua se o SHA-256 exato e todos os bytes/estruturas esperados forem confirmados.\n\n"
                "Deseja aplicar?"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (confirmation != QMessageBox::Yes) {
            if (steamNatMigrationButton_) {
                QSignalBlocker blocker(steamNatMigrationButton_);
                steamNatMigrationButton_->setChecked(false);
                steamNatMigrationButton_->setText(QStringLiteral(
                    "Perfil de referência IW4x — aplicação Steam bloqueada"));
            }
            if (steamNatMigrationStatus_)
                steamNatMigrationStatus_->setText(QStringLiteral(
                    "Aplicação cancelada; nenhuma alteração foi feita."));
            return;
        }

        if (steamNatMigrationStatus_)
            steamNatMigrationStatus_->setText(QStringLiteral(
                "Validando SHA-256, PE x64/ASLR, .pdata e pré-imagem das instruções..."));
        QApplication::setOverrideCursor(Qt::WaitCursor);

        std::vector<Mw2SteamSavedPatch> owned;
        uintptr_t moduleBase = 0;
        QString summary;
        QString error;
        const bool ok = applyMw2SteamNatMigrationPattern(
            pid, &owned, &moduleBase, &summary, &error);

        QApplication::restoreOverrideCursor();
        if (!ok) {
            if (!owned.empty() && moduleBase != 0) {
                steamNatMigrationProcessId_ = pid;
                steamNatMigrationModuleBase_ = moduleBase;
                steamOwnedNatMigrationPatches_ = std::move(owned);
                if (steamNatMigrationButton_) {
                    QSignalBlocker blocker(steamNatMigrationButton_);
                    steamNatMigrationButton_->setChecked(true);
                    steamNatMigrationButton_->setText(QStringLiteral("Tentar restaurar alteracoes MW2 Steam"));
                }
                const QString reason = QStringLiteral(
                    "A aplicacao falhou e o rollback automatico foi parcial. As alteracoes restantes estao registradas para restauracao.\\n%1")
                    .arg(error);
                if (steamNatMigrationStatus_)
                    steamNatMigrationStatus_->setText(reason);
                QMessageBox::warning(this, QStringLiteral("Perfil MW2 Steam x64"), reason);
            } else {
                fail(QStringLiteral(
                    "Perfil MW2 Steam recusado; nenhuma alteracao foi mantida.\\n%1").arg(error));
            }
            return;
        }

        steamNatMigrationProcessId_ = pid;
        steamNatMigrationModuleBase_ = moduleBase;
        steamOwnedNatMigrationPatches_ = std::move(owned);
        if (steamNatMigrationButton_)
            steamNatMigrationButton_->setText(QStringLiteral("Restaurar alteracoes deste app"));
        if (steamNatMigrationStatus_) {
            steamNatMigrationStatus_->setText(
                summary + QStringLiteral(
                    " NET_IsNatPunchReady=TRUE; NAT=aberto; três pontos de migração neutralizados. "
                    "A elegibilidade Live_CanHostServer e a eleição inicial do host continuam separadas."));
        }
    }

    void stopMw2SteamNatMigrationPattern() {
        const DWORD pid = steamNatMigrationProcessId_;
        if (pid == 0) {
            if (steamNatMigrationButton_) {
                QSignalBlocker blocker(steamNatMigrationButton_);
                steamNatMigrationButton_->setChecked(false);
                steamNatMigrationButton_->setText(QStringLiteral("Perfil de referência IW4x — aplicação Steam bloqueada"));
            }
            return;
        }

        QString summary;
        QString error;
        const bool ok = restoreMw2SteamNatMigrationPattern(
            pid, steamNatMigrationModuleBase_, &steamOwnedNatMigrationPatches_, &summary, &error);

        if (steamNatMigrationButton_) {
            QSignalBlocker blocker(steamNatMigrationButton_);
            steamNatMigrationButton_->setChecked(!ok);
            steamNatMigrationButton_->setText(ok
                ? QStringLiteral("Perfil de referência IW4x — aplicação Steam bloqueada")
                : QStringLiteral("Tentar restaurar alteracoes MW2 Steam"));
        }
        if (ok) {
            steamNatMigrationProcessId_ = 0;
            steamNatMigrationModuleBase_ = 0;
            if (steamNatMigrationStatus_)
                steamNatMigrationStatus_->setText(summary);
        } else if (steamNatMigrationStatus_) {
            steamNatMigrationStatus_->setText(
                QStringLiteral("Restauracao nao concluida; os bytes em conflito foram preservados. %1")
                    .arg(error));
        }
    }

    void stopForceHost() {
        DWORD pid = forceHostProcessId_;
        if (pid == 0 && forceHostButton_ && forceHostButton_->isChecked())
            pid = monitoredProcessId_;

        bool deactivationSent = false;
        QString remoteError;
        if (pid != 0) {
            const QString dllPath = QDir(QCoreApplication::applicationDirPath())
                .filePath(QStringLiteral("mw2_forcehost_x64.dll"));
            DWORD result = 0;
            deactivationSent = callRemoteBridgeExport(
                pid, dllPath, "MW2ForceHost_SetEnabled", 0, &result, &remoteError) &&
                result == 1;
        }

        if (forceHostButton_) {
            QSignalBlocker blocker(forceHostButton_);
            forceHostButton_->setChecked(false);
            forceHostButton_->setText(QStringLiteral("Permitir loopback MW2 (experimental)"));
        }

        if (deactivationSent) {
            forceHostProcessId_ = 0;
            if (forceHostStatus_)
                forceHostStatus_->setText(QStringLiteral(
                    "Desativacao enviada | o byte original da verificacao de loopback foi restaurado."));
        } else if (pid != 0) {
            if (forceHostStatus_)
                forceHostStatus_->setText(QStringLiteral(
                    "Nao foi possivel confirmar a desativacao remota: %1").arg(remoteError));
        } else if (forceHostStatus_) {
            forceHostStatus_->setText(QStringLiteral("Force Host inativo."));
        }
    }
};

bool runForceHostProfileSelfTests(QString* failure) {
    auto fail = [&](const QString& message) {
        if (failure) *failure = message;
        return false;
    };
    if (mw2fh::kSteamX64ForceHostRuntimeValidated)
        return fail(QStringLiteral(
            "Force Host completo nao pode ser marcado validado sem reconstruir a eleicao inicial."));
    if (!mw2fh::kSteamX64HostCandidatePatchValidated)
        return fail(QStringLiteral("Perfil do patch loopback MW2 nao habilitado."));
    if (std::strlen(mw2fh::kTargetExeSha256) != 64)
        return fail(QStringLiteral("SHA-256 do perfil MW2 invalido."));
    if (std::strlen(mw2fh::kPartyHostTestPotentialHostPrologue) < 20 ||
        std::strlen(mw2fh::kPartyHostLoopbackTestPattern) < 20)
        return fail(QStringLiteral("Assinaturas do teste de loopback incompletas."));
    if (mw2fh::kPartyHostLoopbackFunctionOffset != 0x13B ||
        mw2fh::kPartyHostLoopbackBranchOffset != 3 ||
        mw2fh::kPartyHostLoopbackBranchOriginal != 0x75 ||
        mw2fh::kPartyHostLoopbackBranchPatched != 0xEB)
        return fail(QStringLiteral("Offsets ou bytes do patch loopback divergentes."));
    if (mw2fh::StatusProfileResolved != (1u << 1) ||
        mw2fh::StatusPatchActive != (1u << 3) ||
        mw2fh::StatusFailed != (1u << 31))
        return fail(QStringLiteral("Contrato de estados do bridge loopback divergente."));
    return true;
}

int main(int argc, char* argv[]) {
    if (argc > 1 && QString::fromLocal8Bit(argv[1]) == QLatin1String("--self-test")) {
        QApplication app(argc, argv);
        QString failure;
        if (runDiagnosticIoSelfTests(&failure) &&
            runMw3LogSelfTests(&failure) &&
            mw3list::selfTest(&failure) &&
            mw3local::selfTest(&failure) &&
            runPartystateParserSelfTests(&failure) &&
            runResearchGuardSelfTests(&failure) &&
            runProcessDiagnosticSelfTests(&failure) &&
            runCapstoneX64SelfTests(&failure) &&
            runForceHostProfileSelfTests(&failure) &&
            runMw2SteamNatMigrationProfileSelfTests(&failure) &&
            MainWindow(true).testRosterUi(&failure)) {
            QFile::remove(QStringLiteral("partystate-self-test-failure.txt"));
            return 0;
        }
        QFile report(QStringLiteral("partystate-self-test-failure.txt"));
        if (report.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QTextStream out(&report);
            out << failure;
        }
        return 1;
    }
    QApplication app(argc, argv);
    MainWindow w;
    w.show();
    return app.exec();
}
