#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iphlpapi.h>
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

QSet<QString> getLocalIPv4Addresses() {
    QSet<QString> result;
    ULONG bytes = 0;
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                        GAA_FLAG_SKIP_DNS_SERVER;
    if (GetAdaptersAddresses(AF_INET, flags, nullptr, nullptr, &bytes) != ERROR_BUFFER_OVERFLOW ||
        bytes == 0)
        return result;

    std::vector<unsigned char> storage(bytes);
    auto* adapters = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(storage.data());
    if (GetAdaptersAddresses(AF_INET, flags, nullptr, adapters, &bytes) != NO_ERROR)
        return result;

    for (auto* adapter = adapters; adapter; adapter = adapter->Next) {
        for (auto* address = adapter->FirstUnicastAddress; address; address = address->Next) {
            if (!address->Address.lpSockaddr ||
                address->Address.lpSockaddr->sa_family != AF_INET)
                continue;
            const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(address->Address.lpSockaddr);
            char text[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &ipv4->sin_addr, text, sizeof(text)))
                result.insert(QString::fromLatin1(text));
        }
    }
    return result;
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
        return isMw3Port(p) || (p >= 30000 && p <= 30150);
    return isMw2Port(p) || isMw3Port(p) || (p >= 30000 && p <= 30150);
}

bool isPrimaryGamePort(quint16 p, GameKind game) {
    if (game == GameKind::MW2)
        return isMw2Port(p);
    if (game == GameKind::MW3)
        return p >= 3074 && p <= 3200;
    return isMw2Port(p) || (p >= 3074 && p <= 3200);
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
    quint64 steamId = 0;
    QString externalIp;
    quint16 externalPort = 0;
    QString internalIp;
    quint16 internalPort = 0;
    bool isHost = false;
};

struct PartySnapshot {
    QString hostIp;
    quint16 hostPort = 0;
    int playerCount = 0;
    quint8 packetKind = 0;
    quint64 lobbyId = 0;
    QList<PartyPlayerInfo> players;
    qint64 updatedMs = 0;
};

static QString readNullAscii(const u_char* p, int len, int& offset, int maxLen = 64) {
    if (offset < 0 || offset >= len)
        return {};
    const int start = offset;
    while (offset < len && offset - start < maxLen && p[offset] != 0) {
        if (p[offset] < 0x20 || p[offset] > 0x7E)
            return {};
        ++offset;
    }
    if (offset >= len)
        return {};
    const int n = offset - start;
    ++offset; // skip null
    if (n <= 0)
        return {};
    return QString::fromLatin1(reinterpret_cast<const char*>(p + start), n);
}

static QString readNullUtf8Loose(const u_char* p, int len, int& offset, int maxLen = 32) {
    if (offset < 0 || offset >= len)
        return {};
    const int start = offset;
    while (offset < len && offset - start < maxLen && p[offset] != 0)
        ++offset;
    if (offset >= len && start == offset)
        return {};
    const int n = offset - start;
    if (offset < len && p[offset] == 0)
        ++offset;
    if (n < 1 || n > maxLen)
        return {};
    QString s = QString::fromUtf8(reinterpret_cast<const char*>(p + start), n);
    if (s.contains(QChar::ReplacementCharacter))
        s = QString::fromLatin1(reinterpret_cast<const char*>(p + start), n);
    // strip CoD colors ^0-^9
    static const QRegularExpression re(QStringLiteral("\\^[0-9]"));
    s.replace(re, QString());
    s = s.trimmed();
    return s;
}

static bool readU32(const u_char* p, int len, int& off, quint32* out) {
    if (off + 4 > len) return false;
    memcpy(out, p + off, 4);
    off += 4;
    return true;
}
static bool readU64(const u_char* p, int len, int& off, quint64* out) {
    if (off + 8 > len) return false;
    memcpy(out, p + off, 8);
    off += 8;
    return true;
}
static bool readU16(const u_char* p, int len, int& off, quint16* out) {
    if (off + 2 > len) return false;
    memcpy(out, p + off, 2);
    off += 2;
    return true;
}
static bool readByte(const u_char* p, int len, int& off, u_char* out) {
    if (off >= len) return false;
    *out = p[off++];
    return true;
}
static QString ipFromBytes(const u_char* b) {
    return QStringLiteral("%1.%2.%3.%4")
        .arg(b[0]).arg(b[1]).arg(b[2]).arg(b[3]);
}

// MW2sa so aceita nomes "de verdade" (ASCII gamertag)
static bool mw2saNickOk(const QString& s) {
    if (s.size() < 2 || s.size() > 18)
        return false;
    int letters = 0;
    for (const QChar& c : s) {
        const ushort u = c.unicode();
        if (u < 0x20 || u > 0x7E)
            return false;
        if ((u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z'))
            ++letters;
        else if ((u >= '0' && u <= '9') || u == '_' || u == '-' || u == '.' || u == ' ')
            ;
        else
            return false;
    }
    if (letters < 2)
        return false;
    const QString low = s.toLower();
    if (low.contains(QLatin1String("partystate")) || low == QLatin1String("disconnect") ||
        low == QLatin1String("server") || low == QLatin1String("host"))
        return false;
    return true;
}

// Parseia um player no layout que o MW2sa interpreta (partystate member):
// byte id | 3 pad | name\\0 | u32 | steamID u64 | intIP[4] | extIP[4] | intPort u16 | extPort u16 | ...
static bool parseOnePartyPlayer(const u_char* p, int len, int& off,
                               PartyPlayerInfo* out, bool followUp,
                               bool shortened, const QString& hostIp) {
    if (!p || !out || off < 0 || off + 5 >= len)
        return false;
    const int start = off;
    if (p[start] > 18)
        return false;
    const int nameStart = start + 4;
    int nameEnd = nameStart;
    while (nameEnd < len && nameEnd - nameStart <= 64 && p[nameEnd] != 0)
        ++nameEnd;
    if (nameEnd >= len || nameEnd - nameStart < 1 || nameEnd - nameStart > 64)
        return false;

    QString name = QString::fromUtf8(reinterpret_cast<const char*>(p + nameStart),
                                     nameEnd - nameStart);
    static const QRegularExpression colorCodes(QStringLiteral("\\^[0-9]"));
    name.replace(colorCodes, QString());
    name = name.trimmed();
    if (name.isEmpty() || name.size() > 32)
        return false;
    for (const QChar& ch : name) {
        if (ch.isNull() || ch.category() == QChar::Other_Control)
            return false;
    }

    const int afterName = nameEnd + 1;
    const int steamOffset = afterName + 4;
    const int internalIpOffset = afterName + 12;
    const int externalIpOffset = afterName + 16;
    const int internalPortOffset = afterName + 20;
    const int externalPortOffset = afterName + 22;
    const int partyIdOffset = afterName + 48;
    const int levelOffset = afterName + 56 + (followUp ? 4 : (shortened ? 3 : 4));
    if (levelOffset + 2 > len || partyIdOffset + 8 > len ||
        externalPortOffset + 2 > len)
        return false;

    quint64 steamId = 0;
    quint64 partyId = 0;
    quint16 internalPort = 0;
    quint16 externalPort = 0;
    memcpy(&steamId, p + steamOffset, sizeof(steamId));
    memcpy(&partyId, p + partyIdOffset, sizeof(partyId));
    memcpy(&internalPort, p + internalPortOffset, sizeof(internalPort));
    memcpy(&externalPort, p + externalPortOffset, sizeof(externalPort));

    const QString internalIp = ipFromBytes(p + internalIpOffset);
    const QString externalIp = ipFromBytes(p + externalIpOffset);
    if (steamId == 0 || externalIp == QLatin1String("0.0.0.0"))
        return false;

    const int playerLength = (shortened ? 73 : 74) + (nameEnd - nameStart) + 1;
    if (start + playerLength > len)
        return false;

    out->name = name;
    out->steamId = steamId;
    out->internalIp = internalIp;
    out->externalIp = externalIp;
    out->internalPort = internalPort;
    out->externalPort = externalPort;
    out->isHost = !hostIp.isEmpty() && externalIp == hostIp;
    off = start + playerLength;
    Q_UNUSED(partyId);
    return true;
}

// Localiza "partystate" no payload (como MW2sa) e tenta extrair players
static bool parsePartystatePayload(const u_char* payload, int payloadLen,
                                   PartySnapshot* snap) {
    if (!payload || !snap || payloadLen < 22)
        return false;

    // MW2KT: FF FF FF FF 30 "partystate" 00, seguido do header binario.
    static const char marker[] = "partystate";
    if (payload[0] != 0xFF || payload[1] != 0xFF ||
        payload[2] != 0xFF || payload[3] != 0xFF ||
        payload[4] != 0x30 || memcmp(payload + 5, marker, 10) != 0 ||
        payload[15] != 0)
        return false;

    const quint8 packetType = payload[20];
    const quint8 kind = packetType & 0x0F;
    if (packetType == 0x39 || (kind != 0x4 && kind != 0x8 && kind != 0x9))
        return false;

    snap->packetKind = kind;
    const bool followUp = kind == 0x9;
    int pos = followUp ? 22 : 130;
    if (pos >= payloadLen)
        return false;

    if (!followUp) {
        if (payloadLen < 67)
            return false;
        snap->playerCount = payload[21];
        memcpy(&snap->lobbyId, payload + 47, sizeof(snap->lobbyId));
        snap->hostIp = ipFromBytes(payload + 59);
        memcpy(&snap->hostPort, payload + 65, sizeof(snap->hostPort));
    }

    QList<PartyPlayerInfo> players;
    int playerIndex = 0;
    while (pos + 73 <= payloadLen && playerIndex < 18) {
        const bool shortened = followUp
            ? (playerIndex == 1 || (((playerIndex - 1) % 4) == 0))
            : (playerIndex == 0 || ((playerIndex % 4) == 0));
        PartyPlayerInfo player;
        const int before = pos;
        if (!parseOnePartyPlayer(payload, payloadLen, pos, &player,
                                 followUp, shortened, snap->hostIp)) {
            pos = before;
            break;
        }
        players.append(player);
        ++playerIndex;
    }
    if (players.isEmpty())
        return false;

    snap->players = players;
    snap->playerCount = players.size();
    snap->updatedMs = QDateTime::currentMSecsSinceEpoch();
    return true;
}

struct ParsedPlayers {
    QMap<QString, QString> byIp;
    QList<PartyPlayerInfo> players;
    QString hostIp;
    quint16 hostPort = 0;
};

// API usada pelo captura: devolve mapa IP -> nick (e steam opcional via stats)
static ParsedPlayers extractPlayersMw2saStyle(const u_char* payload, int payloadLen) {
    ParsedPlayers result;
    PartySnapshot snap;
    if (!parsePartystatePayload(payload, payloadLen, &snap))
        return result;

    // MW2KT: tipo 8 guarda a primeira metade; tipo 9 completa e remove duplicados.
    static QList<PartyPlayerInfo> pendingPlayers;
    static QString pendingHostIp;
    static quint16 pendingHostPort = 0;

    if (snap.packetKind == 0x8) {
        pendingPlayers = snap.players;
        pendingHostIp = snap.hostIp;
        pendingHostPort = snap.hostPort;
        return result;
    }
    if (snap.packetKind == 0x9) {
        QSet<quint64> seen;
        QList<PartyPlayerInfo> combined;
        for (const PartyPlayerInfo& player : pendingPlayers) {
            combined.append(player);
            seen.insert(player.steamId);
        }
        for (const PartyPlayerInfo& player : snap.players) {
            if (!seen.contains(player.steamId)) {
                combined.append(player);
                seen.insert(player.steamId);
            }
        }
        snap.players = combined;
        snap.hostIp = pendingHostIp;
        snap.hostPort = pendingHostPort;
        pendingPlayers.clear();
        pendingHostIp.clear();
        pendingHostPort = 0;
    }

    result.hostIp = snap.hostIp;
    result.hostPort = snap.hostPort;
    result.players = snap.players;
    for (const PartyPlayerInfo& player : snap.players) {
        if (!player.externalIp.isEmpty() && player.externalIp != QLatin1String("0.0.0.0"))
            result.byIp[player.externalIp] = player.name;
        if (!player.internalIp.isEmpty() && player.internalIp != QLatin1String("0.0.0.0"))
            result.byIp[player.internalIp] = player.name;
    }
    return result;
}

// Mantido para compat: lista so de nicks
QStringList extractNicksFromPayload(const u_char* payload, int payloadLen) {
    QStringList names;
    PartySnapshot snap;
    if (!parsePartystatePayload(payload, payloadLen, &snap))
        return names;
    for (const PartyPlayerInfo& pl : snap.players)
        names.append(pl.name);
    return names;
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

        table_ = new QTableWidget(0, 4);
        table_->setHorizontalHeaderLabels(
            {QStringLiteral("Nickname"), QStringLiteral("IP"), QStringLiteral("Porta"),
             QStringLiteral("Host")});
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
    QSet<QString> localIPv4_;
    std::thread captureThread_;
    std::atomic_bool running_{false};
    QSet<QString> blocked_;
    QMap<QString, EndpointStats> stats_;
    QMap<QString, QString> playerNickByIp_;
    QString hostIp_;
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
        localIPv4_ = getLocalIPv4Addresses();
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
        const QString srcIp = ipv4String(ip + 12);
        const QString dstIp = ipv4String(ip + 16);

        const bool srcLocal = localIPv4_.contains(srcIp);
        const bool dstLocal = localIPv4_.contains(dstIp);
        bool outgoing = false;
        if (srcLocal != dstLocal) {
            // Preferir a interface local: a outra ponta e o endpoint remoto.
            outgoing = srcLocal;
        } else {
            // Fallback para interfaces em que o IP local nao foi enumerado.
            // Portas 30000+ podem ser portas peer, nao identificam sozinhas o host.
            const bool srcPrimary = isPrimaryGamePort(srcPort, game_);
            const bool dstPrimary = isPrimaryGamePort(dstPort, game_);
            if (srcPrimary == dstPrimary)
                return;
            outgoing = srcPrimary;
        }

        const QString remoteIp = outgoing ? dstIp : srcIp;
        const quint16 remotePort = outgoing ? dstPort : srcPort;
        if (localIPv4_.contains(remoteIp) || remoteIp == QLatin1String("255.255.255.255"))
            return;

        const int payOff = 14 + ihl + 8;
        const quint16 ipTotalLength = (quint16(ip[2]) << 8) | ip[3];
        const int ipPayloadLength = int(ipTotalLength) - ihl - 8;
        const int capturedPayloadLength = int(header->caplen) - payOff;
        const int payLen = (std::min)(ipPayloadLength, capturedPayloadLength);
        if (payLen < 0)
            return;
        ParsedPlayers parsedPlayers;
        if (game_ == GameKind::MW2 && payLen >= 32)
            parsedPlayers = extractPlayersMw2saStyle(packet + payOff, payLen);
        const QMap<QString, QString> ipToNick = parsedPlayers.byIp;
        const QList<PartyPlayerInfo> partyPlayers = parsedPlayers.players;
        const QString packetHostIp = parsedPlayers.hostIp;

        const QString time = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
        if (!self)
            return;

        // Atualiza o endpoint remoto do pacote
        QString nick = ipToNick.value(remoteIp);
        if (nick.isEmpty() && !ipToNick.isEmpty())
            nick = ipToNick.value(remoteIp); // keep

        QMetaObject::invokeMethod(self, [self, remoteIp, remotePort, outgoing, time, nick,
                                         ipToNick, partyPlayers, packetHostIp] {
            if (!self)
                return;
            if (!packetHostIp.isEmpty()) {
                self->hostIp_ = packetHostIp;
                self->refreshHostColumn();
            }
            // Popula a lista diretamente dos membros do partystate, incluindo
            // o proprio host quando ele e o jogador local desta maquina.
            for (const PartyPlayerInfo& player : partyPlayers) {
                const QString playerIp = player.externalIp != QLatin1String("0.0.0.0")
                    ? player.externalIp : player.internalIp;
                const quint16 playerPort = player.externalPort != 0
                    ? player.externalPort : player.internalPort;
                if (!playerIp.isEmpty() && playerPort != 0)
                    self->upsertRow(playerIp, QString::number(playerPort), false,
                                    time, player.name);
            }
            self->upsertRow(remoteIp, QString::number(remotePort), outgoing, time, nick);
            for (auto it = ipToNick.constBegin(); it != ipToNick.constEnd(); ++it) {
                if (it.key() == remoteIp)
                    continue;
                self->applyNickToIp(it.key(), it.value());
            }
        }, Qt::QueuedConnection);
    }

    void upsertRow(const QString& ip, const QString& port, bool outgoing,
                   const QString& time, const QString& nick) {
        const QString key = ip + QLatin1Char(':') + port;
        EndpointStats& st = stats_[key];
        if (outgoing) ++st.packetsOut; else ++st.packetsIn;
        st.lastSeen = time;
        if (!nick.trimmed().isEmpty())
            playerNickByIp_[ip] = nick.trimmed();
        if (st.nick.isEmpty())
            st.nick = playerNickByIp_.value(ip);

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
        // A lista principal mostra somente jogadores com nickname confirmado.
        // Endpoints sem identidade continuam nas estatisticas internas/diagnostico.
        if (st.nick.isEmpty()) {
            if (row >= 0)
                table_->removeRow(row);
            status_->setText(QStringLiteral("Jogadores identificados: %1 | Endpoints em diagnostico: %2")
                                 .arg(table_->rowCount()).arg(stats_.size()));
            return;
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
            st.nick.isEmpty() ? QStringLiteral("—") : st.nick,
            ip, port,
            hostIp_.isEmpty() ? QStringLiteral("—")
                              : (ip == hostIp_ ? QStringLiteral("SIM") : QStringLiteral("NÃO"))
        };
        for (int c = 0; c < 4; ++c) {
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

    
    void applyNickToIp(const QString& ip, const QString& nick) {
        if (ip.isEmpty() || nick.isEmpty())
            return;
        playerNickByIp_[ip] = nick;
        // atualiza todas as linhas com esse IP
        for (int i = 0; i < table_->rowCount(); ++i) {
            if (table_->item(i, 1) && table_->item(i, 1)->text() == ip) {
                if (!table_->item(i, 0))
                    table_->setItem(i, 0, new QTableWidgetItem());
                table_->item(i, 0)->setText(nick);
                const QString port = table_->item(i, 2) ? table_->item(i, 2)->text() : QString();
                const QString key = ip + QLatin1Char(':') + port;
                if (stats_.contains(key))
                    stats_[key].nick = nick;
            }
        }
        // se ainda nao existe linha, registra nick para quando o endpoint aparecer
        for (auto it = stats_.begin(); it != stats_.end(); ++it) {
            if (it.key().startsWith(ip + QLatin1Char(':')))
                it.value().nick = nick;
        }
    }

    void refreshHostColumn() {
        for (int row = 0; row < table_->rowCount(); ++row) {
            if (!table_->item(row, 1))
                continue;
            const QString ip = table_->item(row, 1)->text();
            if (!table_->item(row, 3))
                table_->setItem(row, 3, new QTableWidgetItem());
            table_->item(row, 3)->setText(ip == hostIp_ ? QStringLiteral("SIM")
                                                        : QStringLiteral("NÃO"));
        }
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
        out << "Nickname,IP,Porta,Host\n";
        for (int r = 0; r < table_->rowCount(); ++r) {
            QStringList cols;
            for (int c = 0; c < 4; ++c) {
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
            for (int c = 0; c < 4 && !ok; ++c)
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
        // Nao promover candidato RIP a endereco gravavel.
        resolvedAddress_ = 0;
        forceHostStatus_->setText(
            QStringLiteral("PID %1 | %2-bit | candidato 0x%3 (nao validado)")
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
        // O candidato do AOB nao e um perfil validado de memoria.
        if (!resolvedAddress_.load()) {
            forceHostButton_->setChecked(false);
            forceHostStatus_->setText(QStringLiteral("Bloqueado: alvo nao validado para esta versao"));
            QMessageBox::warning(this, QStringLiteral("Force Host"),
                QStringLiteral("Force Host bloqueado: o AOB encontrado ainda nao valida o tipo e a estrutura do alvo.\\n"
                               "Nao sera feita escrita em endereco presumido. Precisamos de um perfil validado para esta versao do jogo."));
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
