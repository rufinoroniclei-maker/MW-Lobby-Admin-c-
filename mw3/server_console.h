#pragma once
#include "server_setup.h"
#include "server_status.h"
#include <QDir>
#include <QProcess>
#include <QRegularExpression>
#include <QFileInfo>
#include <windows.h>
#include <tlhelp32.h>
#include <vector>

namespace mw3host {

inline bool allowed(const QString& command) {
    if (command == "status" || command == "map_restart" || command == "map_rotate" ||
        command == "quit") return true;
    if (command.startsWith("map ")) return maps().contains(command.mid(4));
    static const QRegularExpression announcement(QStringLiteral(R"(\Asay [A-Za-z0-9][A-Za-z0-9 .,!?:_-]{0,89}\z)"));
    return announcement.match(command).hasMatch();
}

// Only Windows controls in the operator's local dedicated server. No remote
// commands, shell interpreter, console passwords or game memory.
struct Controls {
    DWORD pid = 0;
    HWND input = nullptr, output = nullptr;
    bool ambiguous = false;

    bool owns(HWND w) const {
        DWORD owner = 0;
        return w && pid && GetWindowThreadProcessId(w, &owner) && owner == pid;
    }

    static BOOL CALLBACK child(HWND w, LPARAM ctx) {
        auto& c = *reinterpret_cast<Controls*>(ctx);
        wchar_t name[64]{};
        if (!c.owns(w) || !GetClassNameW(w, name, 64) ||
            !(GetWindowLongPtrW(w, GWL_STYLE) & WS_VISIBLE)) return TRUE;
        const auto klass = QString::fromWCharArray(name).toLower();
        if (klass != "edit" && !klass.startsWith("richedit")) return TRUE;
        const auto style = GetWindowLongPtrW(w, GWL_STYLE);
        if (style & ES_PASSWORD) return TRUE;
        if (style & ES_MULTILINE) {
            if (c.output) c.ambiguous = true;
            c.output = w;
        } else if (!(style & ES_READONLY) && IsWindowEnabled(w)) {
            if (c.input) c.ambiguous = true;
            c.input = w;
        }
        return TRUE;
    }

    static BOOL CALLBACK top(HWND w, LPARAM ctx) {
        auto& c = *reinterpret_cast<Controls*>(ctx);
        if (!c.owns(w)) return TRUE;
        Controls candidate{c.pid};
        EnumChildWindows(w, child, reinterpret_cast<LPARAM>(&candidate));
        if (!candidate.input || !candidate.output || candidate.ambiguous) return TRUE;
        if (c.input) c.ambiguous = true;
        else c = candidate;
        return TRUE;
    }
    static Controls find(DWORD target) {
        Controls result{target};
        if (target) EnumWindows(top, reinterpret_cast<LPARAM>(&result));
        return result;
    }
    bool ready() const {
        return !ambiguous && owns(input) && owns(output) &&
            GetAncestor(input, GA_ROOT) == GetAncestor(output, GA_ROOT);
    }
    bool call(HWND w, UINT what, WPARAM a, LPARAM b, DWORD_PTR& result) const {
        return owns(w) && SendMessageTimeoutW(w, what, a, b,
            SMTO_ABORTIFHUNG | SMTO_BLOCK | SMTO_ERRORONEXIT, 250, &result);
    }
    bool read(HWND w, QString& result) const {
        DWORD_PTR count = 0, used = 0;
        if (!call(w, WM_GETTEXTLENGTH, 0, 0, count) || count > 512*1024) return false;
        std::vector<wchar_t> data(count+1, 0);
        if (!call(w, WM_GETTEXT, data.size(), reinterpret_cast<LPARAM>(data.data()), used)
            || used > count) return false;
        result = QString::fromWCharArray(data.data(), int(used));
        return true;
    }
    bool submit(const QString& command) const {
        if (!ready() || !allowed(command)) return false;
        QString existing;
        DWORD_PTR result = 0;
        // Do not replace anything the operator is typing.
        if (!read(input, existing) || !existing.isEmpty()) return false;
        const auto value = command.toStdWString();
        if (!call(input, WM_SETTEXT, 0, reinterpret_cast<LPARAM>(value.c_str()), result) ||
            !result || !read(input, existing) || existing != command) return false;
        return call(input, WM_CHAR, VK_RETURN, 1, result);
    }
};

inline QString executable(const QString& root) {
    if (root.isEmpty() || !QDir::isAbsolutePath(root)) return {};
    const QFileInfo file(QDir(root).filePath("iw5mp_server.exe"));
    if (!file.isFile() || file.isSymLink() || file.isJunction()) return {};
    return file.canonicalFilePath();
}

class LocalServer {
    HANDLE process = nullptr;
    DWORD id = 0;
    bool bind(DWORD pid, const QString& path) {
        if (process || !pid || path.isEmpty()) return false;
        HANDLE handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
        if (!handle) return false;
        wchar_t filename[32768]{};
        DWORD len = 32768;
        if (!QueryFullProcessImageNameW(handle, 0, filename, &len) ||
            QFileInfo(QString::fromWCharArray(filename, int(len))).canonicalFilePath().compare(path, Qt::CaseInsensitive) ||
            WaitForSingleObject(handle, 0) != WAIT_TIMEOUT) {
            CloseHandle(handle);
            return false;
        }
        process = handle;
        id = pid;
        return true;
    }
public:
    LocalServer() = default;
    LocalServer(const LocalServer&) = delete;
    LocalServer& operator=(const LocalServer&) = delete;
    ~LocalServer() { release(); }
    void release() {
        if (process) CloseHandle(process);
        process = nullptr;
        id = 0;
    }
    bool alive() const { return process && WaitForSingleObject(process, 0) == WAIT_TIMEOUT; }
    Controls controls() const { return alive() ? Controls::find(id) : Controls{}; }

    static QList<DWORD> instances() {
        QList<DWORD> found;
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE) return {0};
        PROCESSENTRY32W item{};
        item.dwSize = sizeof(item);
        if (Process32FirstW(snapshot, &item)) {
            do {
                if (!QString::fromWCharArray(item.szExeFile).compare("iw5mp_server.exe", Qt::CaseInsensitive))
                    found.append(item.th32ProcessID);
            } while (Process32NextW(snapshot, &item));
        } else found.append(0);
        CloseHandle(snapshot);
        return found;
    }

    bool attach(const QString& root) {
        const auto servers = instances();
        return servers.size() == 1 && bind(servers.first(), executable(root));
    }

    bool start(const QString& root, const QStringList& args, QString& error) {
        const auto file = executable(root);
        if (file.isEmpty() || process || args.isEmpty() || !instances().isEmpty()) {
            error = "Confira a instalação e se já há outro servidor aberto.";
            return false;
        }
        qint64 pid = 0;
        if (!QProcess::startDetached(file, args, root, &pid)) {
            error = "O Windows não iniciou o servidor. Verifique os arquivos na Steam.";
            return false;
        }
        if (!bind(DWORD(pid), file)) {
            error = "O servidor foi iniciado, mas o vínculo falhou. Confira a janela e use Conectar.";
            return false;
        }
        return true;
    }
};
}
